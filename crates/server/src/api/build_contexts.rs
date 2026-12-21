//! `kubeify build` (decision n88): uploading a build context and building
//! (and optionally deploying) a resource from it. The design is in
//! [`crate::deploy::cli_build`].

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures::StreamExt as _;
use http::{HeaderMap, StatusCode, header};
use kubeify_core::authz::Permission;
use kubeify_core::deploy::Trigger;
use kubeify_core::deploy::context::{self, Limits};
use kubeify_core::{Error as CoreError, ResourceId};
use kubeify_db::build_contexts::{self as cdb, CHUNK_BYTES};
use kubeify_db::deploy as db;
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::deploy_controls::DeploymentRequestView;
use super::deployments::{DeploymentView, not_found, view};
use super::resources::load_authorized;
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditExempt, Mutation};
use crate::deploy::cli_build::{self, CliBuild};
use crate::deploy::ops::{self, Request, resource_audit};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

/// Whether `path` is the upload route (exempt from `server.body_limit`
/// and `server.request_timeout`: it enforces `deploy.build_context_max_mb`
/// itself, while streaming).
#[must_use]
pub fn is_upload_path(path: &str) -> bool {
    path.strip_prefix("/api/v1/resources/")
        .and_then(|rest| rest.strip_suffix("/build-contexts"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// An uploaded build context.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildContextView {
    /// ID (pass as `context_id` to `POST /resources/{id}/builds`).
    pub id: Uuid,
    /// Resource it was uploaded for.
    pub resource_id: Uuid,
    /// Bytes stored (as uploaded).
    pub size_bytes: i64,
    /// SHA-256 (hex) of the uploaded bytes.
    pub sha256: String,
    /// `none`, `gzip` or `zstd`.
    pub compression: String,
    /// Files, directories and links.
    pub files: i64,
    /// Bytes of file content.
    pub unpacked_bytes: i64,
    /// Deleted after this unless a build uses it.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Reads the body stream (in the async world) for the archive check (on
/// a blocking thread).
struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    current: Bytes,
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(b) => self.current = b,
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.current.len());
        buf[..n].copy_from_slice(&self.current[..n]);
        let _ = self.current.split_to(n);
        Ok(n)
    }
}

fn too_large(cap: u64) -> ApiError {
    ApiError::http(
        StatusCode::PAYLOAD_TOO_LARGE,
        Some(format!(
            "the build context is larger than {} MiB (deploy.build_context_max_mb); add what the build does not need to .dockerignore",
            cap / (1024 * 1024)
        )),
    )
    .with_extension("reason", json!("context_too_large"))
}

fn invalid(e: &context::ContextError) -> ApiError {
    if matches!(
        e,
        context::ContextError::TooLarge(_) | context::ContextError::PathsTooLarge(_)
    ) {
        return ApiError::http(StatusCode::PAYLOAD_TOO_LARGE, Some(e.to_string()))
            .with_extension("reason", json!(e.code()));
    }
    ApiError::invalid_field("body", e.code(), e.to_string())
}

/// What streaming the body ended with.
enum Received {
    Done {
        size: u64,
        sha256: String,
    },
    TooLarge,
    /// The org's stored contexts reached `deploy.build_context_org_max_mb`.
    OverQuota,
    /// The upload's row went away meanwhile.
    Gone,
    Interrupted(String),
    Refused,
}

/// `429 context_uploads_busy`.
fn uploads_busy(state: &AppState) -> ApiError {
    ApiError::http(
        StatusCode::TOO_MANY_REQUESTS,
        Some(format!(
            "this organization already has {} build context uploads in progress (deploy.build_context_max_uploads); wait for one to finish",
            state.config.deploy.build_context_max_uploads
        )),
    )
    .with_extension("reason", json!("context_uploads_busy"))
}

/// `413 context_quota_exceeded`.
fn over_quota(cap: u64) -> ApiError {
    ApiError::http(
        StatusCode::PAYLOAD_TOO_LARGE,
        Some(format!(
            "this organization's stored build contexts would exceed {} MiB (deploy.build_context_org_max_mb); wait for its builds to end or unused uploads to expire",
            cap / (1024 * 1024)
        )),
    )
    .with_extension("reason", json!("context_quota_exceeded"))
}

/// Deletes an upload's row (and chunks) when dropped armed: the request
/// was cancelled before it finished.
struct Discard {
    pool: sqlx::PgPool,
    id: Uuid,
    armed: bool,
}

impl Drop for Discard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (pool, id) = (self.pool.clone(), self.id);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                if let Err(e) = cdb::delete(&pool, id).await {
                    tracing::warn!(error = %e, context = %id, "cannot delete a cancelled build context upload");
                }
            });
        }
    }
}

/// An uploaded build context as sent: the raw archive bytes (in the
/// OpenAPI document a binary string, not an array of numbers).
#[derive(Debug, ToSchema)]
#[schema(value_type = String, format = Binary)]
pub struct BuildContextArchive(pub Vec<u8>);

/// Uploads a build context for `kubeify build` (`deploy:create`): a tar
/// archive, plain, gzip- or zstd-compressed, streamed as the request body
/// (any media type; the format is detected). It is checked against the
/// extraction policy while it streams (no absolute paths, `..`,
/// devices or links leading outside; caps on entries and unpacked size)
/// and kept until a build uses it (or `deploy.build_context_ttl`).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/build-contexts", tag = "deployments", operation_id = "uploadBuildContext",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body(content = BuildContextArchive, content_type = "application/gzip", description = "The context: tar, tar.gz or tar.zst."),
    responses(
        (status = 201, description = "Stored.", body = BuildContextView),
        (status = 400, description = "The upload stopped before the body was complete, sent nothing for `deploy.build_context_idle_timeout` or took longer than `deploy.build_context_upload_timeout` (`context_incomplete`).", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "No, an invalid or an expired token.", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Missing deploy:create on the resource (a resource-scoped token for another resource included).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The resource cannot build from an upload (`source_not_buildable`), or a control-plane instance of an earlier release is running (`upload_needs_upgrade`).", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "Larger than `deploy.build_context_max_mb`, or unpacks beyond the caps (`context_too_large`) or the path budget (`context_paths_too_large`); or the organization's stored contexts would exceed `deploy.build_context_org_max_mb` (`context_quota_exceeded`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not a valid archive or refused by the extraction policy (`errors[].code`: `context_malformed`, `context_path_invalid`, `context_link_invalid`, `context_entry_type`, `context_too_many_files`).", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "The organization has `deploy.build_context_max_uploads` uploads in progress (`context_uploads_busy`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn upload_context(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<BuildContextView>), ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::DeployCreate,
    )
    .await?;
    let spec: kubeify_core::deploy::spec::ResourceSpec =
        serde_json::from_value(r.spec.clone()).map_err(CoreError::internal)?;
    cli_build::check_source(&spec)?;
    cli_build::check_control_planes(&state).await?;
    let cap = state.config.deploy.build_context_max_bytes;
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > cap) {
        return Err(too_large(cap));
    }
    let id = Uuid::now_v7();
    // The upload's lease covers its whole deadline (the TTL starts once it
    // is complete); a silent one is dead long before (`stale_upload`).
    let lease = time::Duration::try_from(
        state.config.deploy.build_context_upload_timeout
            + state.config.deploy.build_context_idle_timeout
            + std::time::Duration::from_secs(60),
    )
    .unwrap_or(time::Duration::HOUR);
    let org_cap = state.config.deploy.build_context_org_max_bytes;
    let created = cdb::create_limited(
        &state.pool,
        &cdb::NewContext {
            id,
            org_id: r.org_id,
            resource_id: r.id,
            uploaded_by: caller.user_id(),
            uploaded_label: &caller.label,
            expires_at: OffsetDateTime::now_utc() + lease,
        },
        i64::from(state.config.deploy.build_context_max_uploads),
        i64::try_from(org_cap).unwrap_or(i64::MAX),
        cli_build::stale_upload(&state),
    )
    .await?;
    match created {
        Ok(()) => {}
        Err(cdb::Refused::Busy) => return Err(uploads_busy(&state)),
        Err(cdb::Refused::Quota) => return Err(over_quota(org_cap)),
    }
    // A cancelled request (the client went away: the handler is dropped)
    // deletes what it stored.
    let mut discard = Discard {
        pool: state.pool.clone(),
        id,
        armed: true,
    };
    // The archive check reads the same bytes on a blocking thread.
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(16);
    let check = tokio::task::spawn_blocking(move || {
        context::walk::<_, std::io::Sink>(
            ChannelReader {
                rx,
                current: Bytes::new(),
            },
            &Limits::default(),
            None,
        )
    });
    let received = receive(&state, id, body, cap, tx).await;
    let checked = check
        .await
        .map_err(|e| ApiError::internal(std::io::Error::other(e.to_string())));
    let outcome = match (received, checked) {
        (Err(e), _) => Err(e),
        (Ok(Received::TooLarge), _) => Err(too_large(cap)),
        (Ok(Received::OverQuota), _) => Err(over_quota(org_cap)),
        (Ok(Received::Gone), _) => Err(cli_build::context_unavailable()),
        (Ok(Received::Interrupted(why)), _) => Err(crate::auth::with_reason(
            ApiError::invalid_field(
                "body",
                "context_incomplete",
                format!("the upload stopped before the whole context arrived: {why}"),
            ),
            "context_incomplete",
        )),
        (Ok(_), Err(e)) => Err(e),
        (Ok(_), Ok(Err(e))) => Err(invalid(&e)),
        (Ok(Received::Refused), Ok(Ok(_))) => Err(ApiError::invalid_field(
            "body",
            "context_malformed",
            "the build context ended before its archive did",
        )),
        (Ok(Received::Done { size, sha256 }), Ok(Ok(stats))) => Ok((size, sha256, stats)),
    };
    let (size, sha256, stats) = match outcome {
        Ok(v) => v,
        Err(e) => {
            discard.armed = false;
            if let Err(d) = cdb::delete(&state.pool, id).await {
                tracing::warn!(error = %d, context = %id, "cannot delete a refused build context");
            }
            return Err(e);
        }
    };
    let compression = stats.compression.unwrap_or(context::Compression::None);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let finished = cdb::finish(
        m.conn(),
        id,
        &cdb::Finished {
            compression: compression.as_str(),
            size_bytes: i64::try_from(size).unwrap_or(i64::MAX),
            sha256: &sha256,
            files: i64::try_from(stats.entries()).unwrap_or(i64::MAX),
            unpacked_bytes: i64::try_from(stats.unpacked_bytes).unwrap_or(i64::MAX),
        },
        state.config.deploy.build_context_ttl,
        cli_build::stale_upload(&state),
    )
    .await?;
    if !finished {
        return Err(cli_build::context_unavailable());
    }
    // Complete: kept (until a build uses it, or its TTL).
    discard.armed = false;
    m.commit(
        AuditEntry::new("build_context.upload", resource_audit(&r)).metadata(json!({
            "context_id": id,
            "size_bytes": size,
            "sha256": sha256,
            "files": stats.entries(),
            "unpacked_bytes": stats.unpacked_bytes,
        })),
    )
    .await?;
    let row = cdb::get(&state.pool, id)
        .await?
        .ok_or_else(cli_build::context_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(BuildContextView {
            id,
            resource_id: r.id.as_uuid(),
            size_bytes: row.size_bytes,
            sha256,
            compression: compression.as_str().to_owned(),
            files: row.files,
            unpacked_bytes: row.unpacked_bytes,
            expires_at: row.expires_at,
        }),
    ))
}

/// Streams the body into chunk rows (and the checker), counting and
/// hashing.
async fn receive(
    state: &AppState,
    id: Uuid,
    body: Body,
    cap: u64,
    tx: tokio::sync::mpsc::Sender<Bytes>,
) -> Result<Received, ApiError> {
    let mut stream = body.into_data_stream();
    let mut hash = Sha256::new();
    let mut size: u64 = 0;
    let mut seq: i32 = 0;
    let mut pending: Vec<u8> = Vec::with_capacity(CHUNK_BYTES);
    let mut refused = false;
    let idle = state.config.deploy.build_context_idle_timeout;
    let total = state.config.deploy.build_context_upload_timeout;
    let deadline = tokio::time::Instant::now() + total;
    let stale = cli_build::stale_upload(state);
    let org_cap =
        i64::try_from(state.config.deploy.build_context_org_max_bytes).unwrap_or(i64::MAX);
    let store = |seq: i32, data: Vec<u8>| {
        let pool = state.pool.clone();
        async move { cdb::append_chunk(&pool, id, seq, &data, org_cap, stale).await }
    };
    // Activity is recorded as bytes arrive, not only per stored chunk (a
    // slow upload may take minutes to fill one): at most every 10 s.
    let mut touched = tokio::time::Instant::now();
    loop {
        // Each piece within the idle timeout, the whole within the
        // upload timeout.
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(Received::Interrupted(format!(
                "it took longer than {} s (deploy.build_context_upload_timeout)",
                total.as_secs()
            )));
        }
        let wait = idle.min(deadline - now);
        let Ok(next) = tokio::time::timeout(wait, stream.next()).await else {
            return Ok(Received::Interrupted(if wait < idle {
                format!(
                    "it took longer than {} s (deploy.build_context_upload_timeout)",
                    total.as_secs()
                )
            } else {
                format!(
                    "nothing arrived for {} s (deploy.build_context_idle_timeout)",
                    idle.as_secs()
                )
            }));
        };
        let Some(item) = next else { break };
        let bytes = match item {
            Ok(b) => b,
            Err(e) => return Ok(Received::Interrupted(e.to_string())),
        };
        size += bytes.len() as u64;
        if size > cap {
            return Ok(Received::TooLarge);
        }
        hash.update(&bytes);
        if touched.elapsed() >= std::time::Duration::from_secs(10) {
            if !cdb::touch(&state.pool, id, stale).await? {
                return Ok(Received::Gone);
            }
            touched = tokio::time::Instant::now();
        }
        // The checker stopped (it refused the archive): its verdict wins.
        if !refused && tx.send(bytes.clone()).await.is_err() {
            refused = true;
        }
        if refused {
            return Ok(Received::Refused);
        }
        let mut rest: &[u8] = &bytes;
        while !rest.is_empty() {
            let take = (CHUNK_BYTES - pending.len()).min(rest.len());
            pending.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if pending.len() == CHUNK_BYTES {
                match store(seq, std::mem::take(&mut pending)).await? {
                    cdb::Appended::Stored => {}
                    cdb::Appended::OverQuota => return Ok(Received::OverQuota),
                    cdb::Appended::Gone => return Ok(Received::Gone),
                }
                seq += 1;
                pending = Vec::with_capacity(CHUNK_BYTES);
            }
        }
    }
    if !pending.is_empty() {
        match store(seq, pending).await? {
            cdb::Appended::Stored => {}
            cdb::Appended::OverQuota => return Ok(Received::OverQuota),
            cdb::Appended::Gone => return Ok(Received::Gone),
        }
    }
    drop(tx);
    if size == 0 {
        return Ok(Received::Interrupted("the body is empty".to_owned()));
    }
    Ok(Received::Done {
        size,
        sha256: hex::encode(hash.finalize()),
    })
}

/// A build from an uploaded context.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildRequest {
    /// The context (`POST /resources/{id}/build-contexts`); a context is
    /// used by one build.
    pub context_id: Uuid,
    /// Deploy the built image as a new release of the resource (trigger
    /// `deploy`, rollbackable like any release). Otherwise build only
    /// (trigger `build`): nothing rolls out.
    #[serde(default)]
    pub deploy: bool,
    /// Dockerfile path in the context (default `Dockerfile`).
    #[serde(default)]
    pub dockerfile: Option<String>,
    /// Target stage (default: the resource's).
    #[serde(default)]
    pub target: Option<String>,
    /// Build arguments on top of the resource's (and its build variables).
    #[serde(default)]
    pub build_args: BTreeMap<String, String>,
    /// BuildKit secrets for this build only, by id (`RUN
    /// --mount=type=secret,id=…`). Write-only: kept sealed, masked in
    /// logs, removed from the release once built.
    #[serde(default)]
    #[schema(value_type = BTreeMap<String, String>)]
    pub secrets: BTreeMap<String, kubeify_core::SecretString>,
    /// Platforms instead of the resource's (`linux/amd64`, ...).
    #[serde(default)]
    pub platforms: Option<Vec<String>>,
    /// No cached layers; base images are resolved again.
    #[serde(default)]
    pub no_cache: bool,
    /// Repeating a request with the same key returns the deployment it
    /// created.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Why (required with `override_freeze`).
    #[serde(default)]
    pub reason: Option<String>,
    /// With `deploy`: deploy despite an active freeze window
    /// (`deploy:override_freeze`).
    #[serde(default)]
    pub override_freeze: bool,
}

impl std::fmt::Debug for BuildRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildRequest")
            .field("context_id", &self.context_id)
            .field("deploy", &self.deploy)
            .field("dockerfile", &self.dockerfile)
            .field("target", &self.target)
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Most build arguments and secrets of one request.
const MAX_ENTRIES: usize = 100;
/// Largest build argument value.
const MAX_ARG_BYTES: usize = 16 * 1024;
/// Largest secret (BuildKit's own limit is 500 KiB).
const MAX_SECRET_BYTES: usize = 500 * 1024;

fn validate(req: &BuildRequest) -> Result<CliBuild, ApiError> {
    use kubeify_core::deploy::build::{
        check_platforms, check_repo_path, valid_arg_name, valid_target,
    };
    if let Some(d) = &req.dockerfile {
        check_repo_path(d).map_err(|m| ApiError::invalid_field("dockerfile", "invalid_path", m))?;
    }
    if let Some(t) = &req.target
        && !valid_target(t)
    {
        return Err(ApiError::invalid_field(
            "target",
            "invalid_target",
            "letters, digits, '.', '_' and '-' (at most 128)",
        ));
    }
    if req.build_args.len() > MAX_ENTRIES || req.secrets.len() > MAX_ENTRIES {
        return Err(ApiError::invalid_field(
            "build_args",
            "too_many",
            format!("at most {MAX_ENTRIES} build arguments and {MAX_ENTRIES} secrets"),
        ));
    }
    for (k, v) in &req.build_args {
        if !valid_arg_name(k) || v.len() > MAX_ARG_BYTES || v.contains('\0') {
            return Err(ApiError::invalid_field(
                format!("build_args/{k}"),
                "invalid_build_arg",
                format!(
                    "a name of letters, digits and '_' and a value of at most {MAX_ARG_BYTES} bytes"
                ),
            ));
        }
    }
    for (k, v) in &req.secrets {
        if !valid_arg_name(k) || v.len() > MAX_SECRET_BYTES {
            return Err(ApiError::invalid_field(
                format!("secrets/{k}"),
                "invalid_secret",
                format!(
                    "an id of letters, digits and '_' and a value of at most {MAX_SECRET_BYTES} bytes"
                ),
            ));
        }
    }
    if let Some(ps) = &req.platforms {
        if ps.is_empty() {
            return Err(ApiError::invalid_field(
                "platforms",
                "too_few",
                "one or more platforms (omit the field for the resource's own)",
            ));
        }
        // The stored spec's rules (unknown, duplicates, too many).
        if let Some((field, code, message)) = check_platforms(ps).into_iter().next() {
            return Err(ApiError::invalid_field(field, code, message));
        }
    }
    Ok(CliBuild {
        context_id: req.context_id,
        dockerfile: req.dockerfile.clone(),
        target: req.target.clone(),
        build_args: req.build_args.clone(),
        secrets: req
            .secrets
            .iter()
            .map(|(k, v)| (k.clone(), Zeroizing::new(v.expose().to_owned())))
            .collect(),
        platforms: req.platforms.clone(),
        no_cache: req.no_cache,
    })
}

/// Builds a resource from an uploaded context (`deploy:create`): a
/// deployment through the usual build pipeline whose log says the context
/// came from `kubeify build` and who uploaded it. With `deploy`, the image
/// rolls out as a new release (deploy controls apply; protected
/// environments refuse with `approval_required`); otherwise the
/// deployment ends after the push (trigger `build`) with the image digest
/// in `image_digest`.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/builds", tag = "deployments", operation_id = "buildFromContext",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = BuildRequest,
    responses(
        (status = 202, description = "Queued (or the deployment an idempotency key already created).", body = DeploymentView),
        (status = 401, description = "No, an invalid or an expired token.", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Missing deploy:create, or refused by a deploy control (`reason`: `source_not_allowed` for environments restricted to allowed repositories, `policy_violation`, `quota_exceeded`), or `deploy` of a resource with secret runtime variables or files without env:read_secret (`upload_deploy_needs_secret_read`).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A deployment is in progress, the context is not usable (`context_unavailable`), the source cannot build from an upload (`source_not_buildable`), a protected environment (`approval_required`), or a control-plane instance of an earlier release is running (`upload_needs_upgrade`).", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "A freeze window is active (with `deploy`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid fields.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn build_from_context(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<BuildRequest>,
) -> Result<Response, ApiError> {
    if let Some(k) = &req.idempotency_key
        && (k.is_empty() || k.len() > 200 || k.chars().any(char::is_control))
    {
        return Err(ApiError::invalid_field(
            "idempotency_key",
            "invalid_length",
            "1–200 printable characters",
        ));
    }
    let cli = validate(&req)?;
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::DeployCreate,
    )
    .await?;
    let project = tenancy::get_project(&state.pool, r.project_id)
        .await?
        .ok_or_else(|| not_found("project", r.project_id))?;
    let env = tenancy::get_environment(&state.pool, r.environment_id)
        .await?
        .ok_or_else(|| not_found("environment", r.environment_id))?;
    cli_build::check_control_planes(&state).await?;
    let trigger = if req.deploy {
        Trigger::Deploy
    } else {
        Trigger::Build
    };
    let outcome = ops::start(
        &state,
        &caller,
        &r,
        &project,
        &env,
        Request {
            idempotency_key: req.idempotency_key.clone(),
            reason: req.reason.clone(),
            override_freeze: req.override_freeze && req.deploy,
            upload: Some(cli),
            ..Request::new(trigger)
        },
    )
    .await?;
    let created = outcome.created();
    let mut resp = match outcome {
        ops::Outcome::Queued { deployment, .. } => {
            let fresh = db::get_resource(&state.pool, r.id).await?;
            let current = fresh.and_then(|x| x.current_deployment_id);
            (StatusCode::ACCEPTED, Json(view(&deployment, current)?)).into_response()
        }
        // Refused before any request is created (`approval_required`).
        ops::Outcome::AwaitingApproval { request, .. } => {
            let v: DeploymentRequestView =
                super::deploy_controls::request_view(&state, &caller, &request).await?;
            (StatusCode::CREATED, Json(v)).into_response()
        }
    };
    if !created {
        resp.extensions_mut().insert(AuditExempt);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_the_upload_path() {
        assert!(is_upload_path(
            "/api/v1/resources/0190c0de-0000-7000-8000-000000000000/build-contexts"
        ));
        assert!(!is_upload_path("/api/v1/resources//build-contexts"));
        assert!(!is_upload_path("/api/v1/resources/a/b/build-contexts"));
        assert!(!is_upload_path("/api/v1/resources/a/builds"));
    }
}
