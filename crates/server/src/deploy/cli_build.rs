//! `kubeify build` (decision n88): builds from a context uploaded by the
//! CLI instead of a Git checkout, through the same build job
//! ([`super::build::run`]) and agent command (`BuildImage`) as every other
//! build, so placement, caches, insights and platforms apply unchanged.
//!
//! ```text
//!  POST /resources/{id}/build-contexts   streamed tar(.gz/.zst), size cap, checked against the
//!                                        extraction policy (kubeify_core::deploy::context),
//!                                        stored in Postgres chunks (any instance can serve it)
//!  POST /resources/{id}/builds           a deployment: trigger `build` (build only) or `deploy`
//!                                        (--deploy), snapshot `upload` = the overrides (no
//!                                        secret values: those go into the sealed bundle),
//!                                        the context claimed by that deployment
//!  build job                             BuildImage.context instead of a Git source; the build
//!                                        server (and only it, while the deployment builds) may
//!                                        fetch the bytes over its mTLS control channel
//!                                        (AgentControl.FetchBuildContext)
//!  agent                                 verifies the SHA-256, re-checks every entry and unpacks
//!                                        a normalized archive into the build workspace
//! ```

use std::collections::BTreeMap;
use std::pin::Pin;

use futures::Stream;
use kubeify_core::deploy::context;
use kubeify_core::deploy::spec::{ResourceSpec, Source};
use kubeify_core::{DeploymentId, Error as CoreError, ErrorCode};
use kubeify_db::build_contexts::{self as cdb, BuildContext};
use kubeify_db::deploy::Deployment;
use kubeify_db::tenancy::Environment;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::snapshot::{self, SecretBundle};
use crate::error::ApiError;
use crate::state::AppState;

/// What this release's control plane understands, announced with its
/// heartbeat (`control_plane_instances.features`).
pub const CONTROL_PLANE_FEATURES: &[&str] = &[BUILD_ONLY_MARKER];

/// The feature of releases that read build-only deployments
/// (`config.build_only`) and run `deploy.upload` jobs (n88).
pub const BUILD_ONLY_MARKER: &str = "build_only_marker";

/// Refuses new uploads while a live control-plane instance runs a release
/// that does not understand them (`409 upload_needs_upgrade`): during a
/// rolling upgrade, or after rolling the control plane back, an older
/// instance would never claim the build's `deploy.upload` job (the
/// deployment would hold the resource's slot) and miscounts build-only
/// rows.
///
/// # Errors
/// The refusal, or a database error.
pub async fn check_control_planes(state: &AppState) -> Result<(), ApiError> {
    let since = time::OffsetDateTime::now_utc()
        - time::Duration::try_from(crate::agents::INSTANCE_STALE_AFTER)
            .unwrap_or(time::Duration::MINUTE);
    let old =
        kubeify_db::servers::live_instances_without(&state.pool, since, BUILD_ONLY_MARKER).await?;
    if old.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = old.iter().map(|(h, v)| format!("{h} ({v})")).collect();
    Err(crate::auth::with_reason(
        CoreError::Conflict(format!(
            "control-plane instances of an earlier release are running ({}); `kubeify build` works once every instance runs this release (finish the upgrade)",
            list.join(", ")
        )),
        "upload_needs_upgrade",
    ))
}

/// How long an upload may stay silent before it counts as dead (its
/// request is gone: a restarted control plane): the idle timeout and a
/// margin for the throttled activity updates.
#[must_use]
pub fn stale_upload(state: &AppState) -> std::time::Duration {
    state.config.deploy.build_context_idle_timeout + std::time::Duration::from_secs(30)
}

/// What a `kubeify build` asks for (the API request, validated).
#[derive(Clone, Default)]
pub struct CliBuild {
    /// The uploaded context.
    pub context_id: Uuid,
    /// Dockerfile path in the context (default `Dockerfile`).
    pub dockerfile: Option<String>,
    /// Target stage (default: the resource's).
    pub target: Option<String>,
    /// Build arguments on top of the resource's.
    pub build_args: BTreeMap<String, String>,
    /// BuildKit secrets for this build only (sealed, never stored in the
    /// snapshot's clear part, removed from the release after the build).
    pub secrets: BTreeMap<String, Zeroizing<String>>,
    /// Platforms instead of the resource's.
    pub platforms: Option<Vec<String>>,
    /// No cached layers, base images resolved again.
    pub no_cache: bool,
}

impl std::fmt::Debug for CliBuild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliBuild")
            .field("context_id", &self.context_id)
            .field("dockerfile", &self.dockerfile)
            .field("target", &self.target)
            .field("build_args", &self.build_args.keys().collect::<Vec<_>>())
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .field("platforms", &self.platforms)
            .field("no_cache", &self.no_cache)
            .finish()
    }
}

/// The snapshot's `upload` member: how a CLI build differs from the
/// resource's own build. Secret names only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UploadSpec {
    /// The uploaded context.
    pub context_id: Uuid,
    /// Dockerfile path in the context.
    pub dockerfile: String,
    /// Target stage (overrides the resource's).
    #[serde(default)]
    pub target: Option<String>,
    /// Build arguments on top of the resource's.
    #[serde(default)]
    pub build_args: BTreeMap<String, String>,
    /// Names of the build's own secrets (values in the sealed bundle).
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Platforms (overrides the resource's).
    #[serde(default)]
    pub platforms: Option<Vec<String>>,
    /// No cached layers.
    #[serde(default)]
    pub no_cache: bool,
    /// SHA-256 (hex) of the uploaded bytes.
    pub sha256: String,
    /// Bytes uploaded.
    pub size_bytes: i64,
    /// Entries of the context.
    pub files: i64,
    /// Who uploaded it.
    pub uploaded_by: String,
    /// The resource's secret build variables left out of this build: the
    /// caller may not read secrets (`env:read_secret`), and a Dockerfile
    /// they wrote could print them. Names only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withheld_secrets: Vec<String>,
    /// A fresh, random revision ID per uploaded secret (never derived
    /// from its value): Railpack's cache fingerprint changes with every
    /// upload of a secret, as it does with every write of a variable.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_revisions: BTreeMap<String, String>,
}

/// The CLI build a deployment's snapshot names, if any.
#[must_use]
pub fn of(config: &Value) -> Option<UploadSpec> {
    if config["upload"].is_null() {
        return None;
    }
    serde_json::from_value(config["upload"].clone()).ok()
}

/// The error for a resource that cannot build from an uploaded context.
fn not_buildable(msg: impl Into<String>) -> ApiError {
    crate::auth::with_reason(CoreError::Conflict(msg.into()), "source_not_buildable")
}

/// Refuses resources whose source does not build from a Dockerfile
/// (`409`, reason `source_not_buildable`): image sources (nothing is
/// built; a Dockerfile in the upload would replace what the resource
/// says it runs) and, for now, compose stacks (their file and every
/// built service come from the repository).
///
/// # Errors
/// The refusal.
pub fn check_source(spec: &ResourceSpec) -> Result<(), ApiError> {
    match &spec.source {
        Some(Source::Dockerfile(_) | Source::Git(_)) => Ok(()),
        Some(Source::Image { .. }) => Err(not_buildable(
            "this resource runs a prebuilt image, so there is nothing to build; change its source to a Dockerfile or Git repository to build it with `kubeify build`, or deploy a new image tag",
        )),
        Some(Source::Compose(_)) => Err(not_buildable(
            "compose resources build every service from their repository; `kubeify build` builds resources with a Dockerfile or Git source",
        )),
        None => Err(not_buildable("this resource has no source to build")),
    }
}

/// Refuses an environment restricted to allowed repositories (`403`,
/// reason `source_not_allowed`): a local context is no repository and no
/// branch, so it could deploy any code there.
///
/// # Errors
/// The refusal, or a database error.
pub async fn check_environment(state: &AppState, env: &Environment) -> Result<(), ApiError> {
    let restricted = kubeify_db::deploy_controls::environment_controls(&state.pool, env.id)
        .await?
        .is_some_and(|c| c.restrict_repositories);
    if restricted {
        return Err(ApiError::new(
            ErrorCode::PolicyViolation,
            format!(
                "{} only deploys from allowed repositories and branches; a build context uploaded with `kubeify build` is neither (allowed sources of {})",
                env.name, env.name
            ),
        )
        .with_extension("reason", json!("source_not_allowed"))
        .with_extension("source", json!({"kind": "upload", "value": "kubeify build"})));
    }
    Ok(())
}

/// Adds a CLI build to a new deployment's snapshot: `config.upload` and
/// the build's secrets in the sealed bundle (as secret build variables).
/// Unless the caller may read secrets (`may_read_secrets`), the
/// resource's own secret build variables are left out of the bundle (an
/// uploaded Dockerfile is the caller's code and could print them); their
/// names go into `upload.withheld_secrets` for the build log. With
/// `deploy`, the release runs the caller's code with the resource's
/// runtime secrets: refused unless they may read them
/// ([`check_runtime_secrets`]).
///
/// # Errors
/// The context is not usable (`409 context_unavailable`), the caller may
/// not deploy it with secrets (`403 upload_deploy_needs_secret_read`), or
/// sealing failed.
pub async fn add_to_snapshot(
    state: &AppState,
    resource: &kubeify_db::deploy::Resource,
    cli: &CliBuild,
    may_read_secrets: bool,
    deploy: bool,
    config: &mut Value,
    secrets: &mut Vec<u8>,
) -> Result<(), ApiError> {
    let ctx = cdb::get(&state.pool, cli.context_id)
        .await?
        .filter(|c| {
            c.resource_id == resource.id
                && c.state == "ready"
                && c.deployment_id.is_none()
                && c.expires_at > time::OffsetDateTime::now_utc()
        })
        .ok_or_else(context_unavailable)?;
    let mut bundle =
        snapshot::open_bundle(&state.keyring, resource.org_id, resource.id, secrets).await?;
    if deploy && !may_read_secrets {
        check_runtime_secrets(&bundle)?;
    }
    let withheld = if may_read_secrets {
        Vec::new()
    } else {
        withhold_secrets(&mut bundle, cli)
    };
    let upload = UploadSpec {
        context_id: ctx.id,
        dockerfile: cli
            .dockerfile
            .clone()
            .unwrap_or_else(|| "Dockerfile".to_owned()),
        target: cli.target.clone(),
        build_args: cli.build_args.clone(),
        secrets: cli.secrets.keys().cloned().collect(),
        platforms: cli.platforms.clone(),
        no_cache: cli.no_cache,
        sha256: ctx.sha256.clone().unwrap_or_default(),
        size_bytes: ctx.size_bytes,
        files: ctx.files,
        uploaded_by: ctx.uploaded_label.clone(),
        withheld_secrets: withheld.clone(),
        secret_revisions: cli
            .secrets
            .keys()
            .map(|k| (k.clone(), Uuid::now_v7().simple().to_string()))
            .collect(),
    };
    config["upload"] = serde_json::to_value(&upload).map_err(CoreError::internal)?;
    if !cli.secrets.is_empty() || !withheld.is_empty() {
        for (k, v) in &cli.secrets {
            bundle.build_env.insert(k.clone(), v.as_str().to_owned());
            if !bundle.build_secret.contains(k) {
                bundle.build_secret.push(k.clone());
            }
        }
        *secrets =
            snapshot::seal_bundle(&state.keyring, resource.org_id, resource.id, &bundle).await?;
    }
    Ok(())
}

/// Refuses deploying an upload whose release would run with secrets
/// (`403 upload_deploy_needs_secret_read`): the deployed code is the
/// caller's, so it could read every secret runtime variable and secret
/// file of the resource; only a caller who may read secrets
/// (`env:read_secret`) may do that. Names only in the message.
///
/// # Errors
/// The refusal.
pub fn check_runtime_secrets(bundle: &SecretBundle) -> Result<(), ApiError> {
    let mut names: Vec<&str> = bundle
        .secret_env
        .iter()
        .filter(|k| bundle.env.contains_key(*k))
        .map(String::as_str)
        .collect();
    names.extend(
        bundle
            .files
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.path.as_str()),
    );
    if names.is_empty() {
        return Ok(());
    }
    Err(ApiError::new(
        ErrorCode::PermissionDenied,
        format!(
            "deploying an uploaded build context runs your code with the resource's secrets ({}); that needs env:read_secret on the resource. Build without --deploy, deploy from the repository, or use a token that may read secrets",
            names.join(", ")
        ),
    )
    .with_extension("reason", json!("upload_deploy_needs_secret_read")))
}

/// Removes the resource's secret build variables from a CLI build's
/// bundle (the caller may not read them). Returns the names left out that
/// the build does not get from its own `--secret`s.
fn withhold_secrets(bundle: &mut SecretBundle, cli: &CliBuild) -> Vec<String> {
    let secret = std::mem::take(&mut bundle.build_secret);
    for k in &secret {
        bundle.build_env.remove(k);
    }
    secret
        .into_iter()
        .filter(|k| !cli.secrets.contains_key(k))
        .collect()
}

/// The build log's warning about secret build variables left out of an
/// upload's build (names only).
#[must_use]
pub fn withheld_line(upload: &UploadSpec) -> Option<String> {
    (!upload.withheld_secrets.is_empty()).then(|| {
        format!(
            "warning: the resource's secret build variables {} are not passed to this build: you may not read secrets (env:read_secret), and the uploaded Dockerfile could print them; pass what it needs with `kubeify build --secret`",
            upload.withheld_secrets.join(", ")
        )
    })
}

/// `409 context_unavailable`.
#[must_use]
pub fn context_unavailable() -> ApiError {
    crate::auth::with_reason(
        CoreError::Conflict(
            "the build context is not available: it expired, another build used it, it belongs to another resource, or its upload did not finish; upload it again".to_owned(),
        ),
        "context_unavailable",
    )
}

/// The build's secrets leave the release once it is built: a redeploy or
/// rollback reuses the image, never them.
pub fn strip_secrets(bundle: &mut SecretBundle, upload: &UploadSpec) {
    for k in &upload.secrets {
        bundle.build_env.remove(k);
    }
    bundle.build_secret.retain(|k| !upload.secrets.contains(k));
}

/// The build log's line naming where the context came from.
#[must_use]
pub fn origin_line(upload: &UploadSpec) -> String {
    format!(
        "build context uploaded with `kubeify build` by {}: {} entries, {} bytes (sha256 {})",
        upload.uploaded_by,
        upload.files,
        upload.size_bytes,
        upload.sha256.chars().take(16).collect::<String>()
    )
}

/// "This build server's agent cannot fetch uploaded contexts; update it."
pub async fn agent_outdated(
    state: &AppState,
    server: &kubeify_db::servers::Server,
) -> Result<Option<(String, String)>, kubeify_db::DbError> {
    let mut capable = true;
    // Fetching uploads, and building each on a daemon of its own.
    for cap in [context::CAPABILITY, context::EPHEMERAL_CAPABILITY] {
        capable &= kubeify_db::servers::with_capability(&state.pool, cap)
            .await?
            .contains(&server.id);
    }
    Ok((!capable).then(|| {
        (
            "agent_outdated".to_owned(),
            format!(
                "the agent on build server {}{} is too old to build a context uploaded with `kubeify build`; update that agent (Servers, {}, Update agent), or choose another build server",
                server.name,
                if server.agent_version.is_empty() {
                    String::new()
                } else {
                    format!(" (version {})", server.agent_version)
                },
                server.name
            ),
        )
    }))
}

/// The failure of a build whose context is gone.
#[must_use]
pub fn gone() -> (String, String) {
    (
        "context_unavailable".to_owned(),
        "the uploaded build context is gone (it expired or was deleted); run `kubeify build` again"
            .to_owned(),
    )
}

/// What the agent command names: the context `d` claimed. Build servers
/// are granted it one by one as their part of the build is dispatched
/// ([`grant`]): a build split by platform (n86) runs on several.
pub async fn context_ref(
    state: &AppState,
    upload: &UploadSpec,
    d: &Deployment,
) -> Result<Result<pb::BuildContextRef, (String, String)>, kubeify_db::DbError> {
    match cdb::get(&state.pool, upload.context_id).await? {
        Some(ctx) if ctx.deployment_id == Some(d.id) && ctx.state == "ready" => {
            Ok(Ok(reference(&ctx, d.id)))
        }
        _ => Ok(Err(gone())),
    }
}

/// Lets `server` (the build server one part of `d`'s build is dispatched
/// to) fetch the context. `false` when it is gone.
pub async fn grant(
    state: &AppState,
    r: &pb::BuildContextRef,
    d: DeploymentId,
    server: kubeify_core::ServerId,
) -> Result<bool, kubeify_db::DbError> {
    let Ok(id) = Uuid::parse_str(&r.context_id) else {
        return Ok(false);
    };
    cdb::grant(&state.pool, id, d, server).await
}

/// The cache branch of a build from an uploaded context (n87 × n88): one
/// per uploader, so neither the resource's Git branches nor another
/// user's uploads ever import what local, unreviewed code wrote. It
/// imports (read only) the resource's own branch, then the default
/// branch (`build_cache::Request::fallback_refs`). Shown as the cache
/// entry's branch.
#[must_use]
pub fn cache_ref(upload: &UploadSpec) -> String {
    format!("kubeify build ({})", upload.uploaded_by)
}

fn reference(ctx: &BuildContext, d: DeploymentId) -> pb::BuildContextRef {
    pb::BuildContextRef {
        context_id: ctx.id.to_string(),
        sha256: ctx.sha256.clone().unwrap_or_default(),
        size_bytes: u64::try_from(ctx.size_bytes).unwrap_or(0),
        max_unpacked_bytes: context::DEFAULT_MAX_UNPACKED_BYTES,
        max_files: context::DEFAULT_MAX_FILES,
        deployment_id: d.as_uuid().simple().to_string(),
    }
}

/// The stream of [`serve`].
pub type ContextStream =
    Pin<Box<dyn Stream<Item = Result<pb::BuildContextChunk, tonic::Status>> + Send>>;

/// `AgentControl.FetchBuildContext` for `server` (its verified client
/// certificate): the stored bytes in order, then `complete`. Only for a
/// build server the context was granted to (each platform group's, n86),
/// while its deployment builds.
///
/// # Errors
/// `invalid_argument`, `permission_denied` or `internal`.
pub async fn serve(
    pool: &sqlx::PgPool,
    server: kubeify_core::ServerId,
    req: &pb::BuildContextRequest,
) -> Result<ContextStream, tonic::Status> {
    let id = Uuid::parse_str(&req.context_id)
        .map_err(|_| tonic::Status::invalid_argument("invalid context"))?;
    let build = Uuid::parse_str(&req.build_id)
        .map_err(|_| tonic::Status::invalid_argument("invalid build"))?;
    let internal = |e: kubeify_db::DbError| {
        tracing::error!(error = %e, "cannot read a build context");
        tonic::Status::internal("internal error")
    };
    let Some((_, _, chunks)) = cdb::readable(pool, id, DeploymentId::from_uuid(build), server)
        .await
        .map_err(internal)?
    else {
        return Err(tonic::Status::permission_denied(
            "no build of this server uses that context",
        ));
    };
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    let pool = pool.clone();
    tokio::spawn(async move {
        for seq in 0..chunks {
            let Ok(seq) = i32::try_from(seq) else { return };
            let data = match cdb::chunk(&pool, id, seq).await {
                Ok(Some(d)) => d,
                Ok(None) => {
                    let _ = tx
                        .send(Err(tonic::Status::data_loss("the context changed")))
                        .await;
                    return;
                }
                Err(e) => {
                    let _ = tx.send(Err(internal(e))).await;
                    return;
                }
            };
            if tx
                .send(Ok(pb::BuildContextChunk {
                    data,
                    complete: false,
                }))
                .await
                .is_err()
            {
                return;
            }
        }
        let _ = tx
            .send(Ok(pb::BuildContextChunk {
                data: Vec::new(),
                complete: true,
            }))
            .await;
    });
    Ok(Box::pin(ReceiverStream::new(rx)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_snapshot_member_round_trips_and_absent_is_none() {
        assert!(of(&json!({})).is_none());
        assert!(of(&json!({"upload": null})).is_none());
        let u = UploadSpec {
            context_id: Uuid::nil(),
            dockerfile: "Dockerfile".into(),
            target: None,
            build_args: BTreeMap::new(),
            secrets: vec!["NPM".into()],
            platforms: None,
            no_cache: false,
            sha256: "ab".into(),
            size_bytes: 3,
            files: 1,
            uploaded_by: "ada@example.com".into(),
            withheld_secrets: Vec::new(),
            secret_revisions: BTreeMap::new(),
        };
        let v = json!({"upload": serde_json::to_value(&u).unwrap()});
        // Defaults stay out of the stored snapshot.
        assert!(v["upload"].get("withheld_secrets").is_none());
        assert!(v["upload"].get("secret_revisions").is_none());
        assert!(withheld_line(&u).is_none());
        assert_eq!(of(&v), Some(u.clone()));
        let mut b = SecretBundle::default();
        b.build_env.insert("NPM".into(), "s3cr3t".into());
        b.build_env.insert("KEEP".into(), "x".into());
        b.build_secret = vec!["NPM".into()];
        strip_secrets(&mut b, &u);
        assert_eq!(b.build_env.keys().collect::<Vec<_>>(), ["KEEP"]);
        assert!(b.build_secret.is_empty());
        assert!(!origin_line(&u).contains("s3cr3t"));
    }

    #[test]
    fn secret_build_variables_are_withheld_by_name() {
        let mut b = SecretBundle::default();
        b.build_env.insert("DB_PASSWORD".into(), "hunter2".into());
        b.build_env.insert("NPM".into(), "resource-npm".into());
        b.build_env.insert("PUBLIC".into(), "1".into());
        b.build_secret = vec!["DB_PASSWORD".into(), "NPM".into()];
        let mut cli = CliBuild::default();
        cli.secrets
            .insert("NPM".into(), Zeroizing::new("own".to_owned()));
        let withheld = withhold_secrets(&mut b, &cli);
        // The caller's own --secret NPM replaces the resource's: only
        // DB_PASSWORD is reported as left out.
        assert_eq!(withheld, ["DB_PASSWORD"]);
        assert!(b.build_secret.is_empty());
        assert_eq!(b.build_env.keys().collect::<Vec<_>>(), ["PUBLIC"]);
        let u = UploadSpec {
            context_id: Uuid::nil(),
            dockerfile: "Dockerfile".into(),
            target: None,
            build_args: BTreeMap::new(),
            secrets: vec!["NPM".into()],
            platforms: None,
            no_cache: false,
            sha256: String::new(),
            size_bytes: 0,
            files: 0,
            uploaded_by: "ada".into(),
            withheld_secrets: withheld,
            secret_revisions: BTreeMap::new(),
        };
        let line = withheld_line(&u).unwrap();
        assert!(
            line.contains("DB_PASSWORD") && !line.contains("hunter2"),
            "{line}"
        );
    }

    #[test]
    fn deploying_an_upload_with_runtime_secrets_needs_read_secret() {
        let mut b = SecretBundle::default();
        b.env.insert("PUBLIC".into(), "1".into());
        assert!(check_runtime_secrets(&b).is_ok());
        b.env.insert("DB_PASSWORD".into(), "hunter2".into());
        b.secret_env = vec!["DB_PASSWORD".into()];
        let e = check_runtime_secrets(&b).unwrap_err();
        assert_eq!(e.reason(), Some("upload_deploy_needs_secret_read"));
        let shown = format!("{e:?}");
        assert!(
            shown.contains("DB_PASSWORD") && !shown.contains("hunter2"),
            "{shown}"
        );
        // A listed name without a value is no secret.
        let mut b = SecretBundle::default();
        b.secret_env = vec!["GONE".into()];
        assert!(check_runtime_secrets(&b).is_ok());
    }

    #[test]
    fn debug_never_shows_secret_values() {
        let mut c = CliBuild::default();
        c.secrets
            .insert("TOKEN".into(), Zeroizing::new("hunter2".to_owned()));
        let d = format!("{c:?}");
        assert!(d.contains("TOKEN") && !d.contains("hunter2"), "{d}");
    }

    #[test]
    fn only_dockerfile_and_git_sources_build() {
        let spec = |source: Value| -> ResourceSpec {
            serde_json::from_value(json!({"source": source})).unwrap()
        };
        assert!(check_source(&spec(json!({"type": "image", "image": "nginx"}))).is_err());
        assert!(
            check_source(&spec(
                json!({"type": "git", "url": "https://example.com/a.git"})
            ))
            .is_ok()
        );
        assert!(check_source(&spec(json!({"type": "compose", "inline": "services: {}"}))).is_err());
        let e = check_source(&ResourceSpec::default()).unwrap_err();
        assert_eq!(e.reason(), Some("source_not_buildable"));
    }
}
