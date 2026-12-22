//! Backups (Phase 7): destinations, schedules with retention, backup
//! history, restores and restore tests. Guide: `docs/api.md` (Backups
//! screens).
//!
//! Permissions: destinations are org integrations (`backup:read` to list,
//! `provider:manage` to change; instance-scope destinations need instance
//! admin `instance:settings`); policies need `backup:manage` on the
//! resource; running a backup `backup:create`; restoring `backup:restore`
//! on the **target**; reading history `backup:read`.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_backup::destination::{
    DestinationConfig, local::LocalConfig, s3::S3Config, sftp::SftpConfig,
};
use kubeify_core::authz::{InstancePermission, Permission, Target};
use kubeify_core::ops::backup::Retention;
use kubeify_core::validate::CronSchedule;
use kubeify_core::{EnvironmentId, Error as CoreError, OrgId, ProjectId, ResourceId, ServerId};
use kubeify_db::backups::{self as db, Backup, Policy, Restore};
use kubeify_db::deploy::Resource;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::Fields;
use super::resources::{load_authorized, resource_target};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::backup::{destinations, restore as brestore, run, schedule};
use crate::deploy::ops::resource_audit;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    ApiError::from(CoreError::NotFound {
        kind,
        id: id.to_string(),
    })
}

fn conflict(msg: impl Into<String>) -> ApiError {
    ApiError::from(CoreError::Conflict(msg.into()))
}

// ============================================================ settings

/// Instance-wide backup settings.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct BackupSettingsView {
    /// Let S3 endpoints and SFTP hosts resolve to loopback, private
    /// (RFC 1918, CGNAT) or unique-local addresses. Cloud metadata and
    /// link-local addresses are always refused.
    pub allow_private_endpoints: bool,
    /// TCP port of the mesh backup store on storing servers (mesh
    /// address only).
    pub mesh_store_port: i32,
}

/// Backup settings (`instance:settings`).
#[utoipa::path(
    get, path = "/api/v1/instance/backup-settings", tag = "backups", operation_id = "getBackupSettings",
    responses((status = 200, description = "Settings.", body = BackupSettingsView)),
)]
pub async fn get_backup_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<BackupSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let s = db::get_settings(&state.pool).await?;
    Ok(Json(BackupSettingsView {
        allow_private_endpoints: s.allow_private_endpoints,
        mesh_store_port: s.mesh_store_port,
    }))
}

/// Changes the backup settings (`instance:settings`; audited).
#[utoipa::path(
    put, path = "/api/v1/instance/backup-settings", tag = "backups", operation_id = "putBackupSettings",
    request_body = BackupSettingsView,
    responses(
        (status = 200, description = "Saved.", body = BackupSettingsView),
        (status = 422, description = "Invalid port.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn put_backup_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<BackupSettingsView>,
) -> Result<Json<BackupSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    if !(1..=65_535).contains(&req.mesh_store_port) {
        return Err(ApiError::invalid_field(
            "mesh_store_port",
            "out_of_range",
            "Enter a port from 1 to 65535.",
        ));
    }
    // Not the managed registry's port: both listen on the mesh address.
    if kubeify_db::builds::managed_registry(&state.pool)
        .await?
        .port
        == req.mesh_store_port
    {
        return Err(ApiError::invalid_field(
            "mesh_store_port",
            "port_in_use",
            "The image registry already uses this port on the private network. Choose another port.",
        ));
    }
    let before = db::get_settings(&state.pool).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::update_settings(
        m.conn(),
        req.allow_private_endpoints,
        req.mesh_store_port,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "backup_settings.update",
            AuditTarget::instance("backup_settings", None, "backup settings"),
        )
        .diff(
            Some(&json!({"allow_private_endpoints": before.allow_private_endpoints, "mesh_store_port": before.mesh_store_port})),
            Some(&json!({"allow_private_endpoints": req.allow_private_endpoints, "mesh_store_port": req.mesh_store_port})),
        ),
    )
    .await?;
    Ok(Json(req))
}

// ========================================================== destinations

/// A destination's configuration as written by clients. Secret fields
/// are write-only: omit them on update to keep the stored value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DestinationInput {
    /// S3-compatible object storage (AWS, Cloudflare R2, Backblaze B2,
    /// MinIO).
    S3 {
        /// `https://s3.us-east-1.amazonaws.com`, `https://<account>.r2.cloudflarestorage.com`, ...
        endpoint: String,
        /// Signing region (`us-east-1`; R2: `auto`).
        region: String,
        /// Bucket.
        bucket: String,
        /// Key prefix.
        #[serde(default)]
        prefix: String,
        /// Path-style addressing (MinIO).
        #[serde(default)]
        path_style: bool,
        /// Access key ID.
        access_key_id: String,
        /// Secret access key (write-only).
        #[serde(default)]
        secret_access_key: Option<String>,
        /// Extra trusted CA certificates (PEM), for a private CA.
        #[serde(default)]
        ca_pem: Option<String>,
    },
    /// SFTP server. Pin its host key (from the connection test) before use.
    Sftp {
        /// Host.
        host: String,
        /// Port (22).
        #[serde(default)]
        port: Option<u16>,
        /// User.
        username: String,
        /// Password (write-only).
        #[serde(default)]
        password: Option<String>,
        /// OpenSSH private key, unencrypted (write-only).
        #[serde(default)]
        private_key: Option<String>,
        /// Remote directory.
        path: String,
        /// Pinned host key (`ssh-ed25519 AAAA...`).
        #[serde(default)]
        host_key: Option<String>,
    },
    /// A directory on `server_id`'s disk (backups of resources on that
    /// server only).
    Local {
        /// Absolute directory (system directories are refused).
        path: String,
    },
    /// Another server's agent over the private mesh (`server_id`).
    Mesh {},
}

impl DestinationInput {
    fn kind(&self) -> &'static str {
        match self {
            Self::S3 { .. } => "s3",
            Self::Sftp { .. } => "sftp",
            Self::Local { .. } => "local",
            Self::Mesh {} => "mesh",
        }
    }
}

/// Creates a destination.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDestinationRequest {
    /// Name (unique in the org).
    pub name: String,
    /// Configuration.
    pub config: DestinationInput,
    /// `local`: the server whose disk holds the backups; `mesh`: the
    /// server whose agent stores them.
    #[serde(default)]
    pub server_id: Option<Uuid>,
}

/// Changes a destination.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDestinationRequest {
    /// New name.
    #[serde(default)]
    pub name: Option<String>,
    /// New configuration (same kind; omitted secrets are kept).
    #[serde(default)]
    pub config: Option<DestinationInput>,
}

/// How a destination is used.
#[derive(Debug, Serialize, ToSchema)]
pub struct DestinationUsage {
    /// Schedules writing to it.
    pub policies: i64,
    /// Backups stored there.
    pub stored_backups: i64,
    /// The schedules writing to it (for the delete confirmation; at most
    /// 50, by resource then name).
    pub schedules: Vec<DestinationSchedule>,
    /// Kubeify self-backups write to it (instance destinations).
    pub self_backups: bool,
}

/// A schedule that writes to a destination.
#[derive(Debug, Serialize, ToSchema)]
pub struct DestinationSchedule {
    /// Schedule ID.
    pub id: Uuid,
    /// Schedule name.
    pub name: String,
    /// Its resource.
    pub resource_id: Uuid,
    /// The resource's name.
    pub resource_name: String,
}

/// A destination (secrets never included).
#[derive(Debug, Serialize, ToSchema)]
pub struct DestinationView {
    /// ID.
    pub id: Uuid,
    /// Org (`null`: instance scope, used by Kubeify self-backups).
    pub org_id: Option<Uuid>,
    /// Name.
    pub name: String,
    /// `s3`, `sftp`, `local`, `mesh`.
    pub kind: String,
    /// `local`/`mesh`: the server.
    pub server_id: Option<Uuid>,
    /// Configuration without secrets; secret fields appear as
    /// `<field>_set: true|false`.
    #[schema(value_type = Object)]
    pub config: Value,
    /// Last connection test.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_test_at: Option<OffsetDateTime>,
    /// Its outcome.
    pub last_test_ok: Option<bool>,
    /// Its message.
    pub last_test_message: Option<String>,
    /// Usage.
    pub usage: DestinationUsage,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Destinations.
#[derive(Debug, Serialize, ToSchema)]
pub struct DestinationList {
    /// By name.
    pub items: Vec<DestinationView>,
}

async fn destination_view(
    state: &AppState,
    d: db::Destination,
) -> Result<DestinationView, ApiError> {
    let (policies, stored) = db::destination_usage(&state.pool, d.id).await?;
    let schedules = db::destination_schedules(&state.pool, d.id, 50)
        .await?
        .into_iter()
        .map(|s| DestinationSchedule {
            id: s.id,
            name: s.name,
            resource_id: s.resource_id,
            resource_name: s.resource_name,
        })
        .collect();
    let self_backups = d.org_id.is_none()
        && kubeify_db::self_backup::destination_ids(&state.pool)
            .await?
            .contains(&d.id);
    Ok(DestinationView {
        id: d.id,
        org_id: d.org_id,
        name: d.name,
        kind: d.kind,
        server_id: d.server_id,
        config: d.public_config,
        last_test_at: d.last_test_at,
        last_test_ok: d.last_test_ok,
        last_test_message: d.last_test_message,
        usage: DestinationUsage {
            policies,
            schedules,
            self_backups,
            stored_backups: stored,
        },
        created_at: d.created_at,
        updated_at: d.updated_at,
    })
}

fn org_target(org: Uuid) -> Target {
    Target::Org {
        org_id: OrgId::from_uuid(org),
    }
}

/// Checks access to a destination row: `read` (else `manage`).
fn authorize_destination(
    caller: &Caller,
    d: &db::Destination,
    manage: bool,
) -> Result<(), ApiError> {
    match d.org_id {
        Some(o) => {
            let t = org_target(o);
            caller.ensure_visible(Permission::BackupRead, &t, "backup destination", d.id)?;
            if manage {
                caller.authorize(Permission::ProviderManage, &t)?;
            }
            Ok(())
        }
        None => caller
            .authorize_instance(InstancePermission::Settings)
            .map_err(|_| not_found("backup destination", d.id)),
    }
}

async fn load_destination(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    manage: bool,
) -> Result<db::Destination, ApiError> {
    let d = db::get_destination(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("backup destination", id))?;
    authorize_destination(caller, &d, manage)?;
    Ok(d)
}

/// Builds a configuration from input, keeping secrets of `previous`.
async fn build_config(
    state: &AppState,
    fields: &mut Fields,
    id: Uuid,
    input: DestinationInput,
    server: Option<Uuid>,
    previous: Option<&DestinationConfig>,
) -> Result<Option<DestinationConfig>, ApiError> {
    let mut cfg = match input {
        DestinationInput::S3 {
            endpoint,
            region,
            bucket,
            prefix,
            path_style,
            access_key_id,
            secret_access_key,
            ca_pem,
        } => DestinationConfig::S3(S3Config {
            endpoint: endpoint.trim().trim_end_matches('/').to_owned(),
            region: region.trim().to_owned(),
            bucket: bucket.trim().to_owned(),
            prefix,
            path_style,
            access_key_id: access_key_id.trim().to_owned(),
            secret_access_key: secret_access_key.unwrap_or_default(),
            ca_pem: ca_pem.filter(|p| !p.trim().is_empty()),
        }),
        DestinationInput::Sftp {
            host,
            port,
            username,
            password,
            private_key,
            path,
            host_key,
        } => DestinationConfig::Sftp(SftpConfig {
            host: host.trim().to_owned(),
            port: port.unwrap_or(22),
            username,
            password: password.filter(|p| !p.is_empty()),
            private_key: private_key.filter(|p| !p.is_empty()),
            path,
            host_key: host_key
                .map(|k| k.trim().to_owned())
                .filter(|k| !k.is_empty()),
        }),
        DestinationInput::Local { path } => DestinationConfig::Local(LocalConfig {
            path: path.trim().to_owned(),
        }),
        DestinationInput::Mesh {} => match previous {
            Some(DestinationConfig::Mesh(m)) => DestinationConfig::Mesh(m.clone()),
            _ => {
                let Some(s) = server else {
                    fields.push("server_id", "required", "the server storing the backups");
                    return Ok(None);
                };
                DestinationConfig::Mesh(
                    destinations::new_mesh_config(state, id, ServerId::from_uuid(s)).await?,
                )
            }
        },
    };
    if let Some(p) = previous {
        cfg.keep_secrets_from(p);
    }
    for (f, m) in cfg.validate() {
        fields.push(&format!("config/{f}"), "invalid", m);
    }
    Ok(Some(cfg))
}

async fn check_server(
    state: &AppState,
    fields: &mut Fields,
    kind: &str,
    server: Option<Uuid>,
) -> Result<(), ApiError> {
    match (kind, server) {
        ("local" | "mesh", None) => fields.push(
            "server_id",
            "required",
            "Select a server for local and private network destinations.",
        ),
        ("local" | "mesh", Some(s)) => {
            if kubeify_db::servers::get_server(&state.pool, ServerId::from_uuid(s))
                .await?
                .is_none_or(|sv| sv.removed_at.is_some())
            {
                fields.push("server_id", "not_found", "Choose an existing server.");
            }
        }
        (_, Some(_)) => fields.push(
            "server_id",
            "not_allowed",
            "Only local and private network destinations can specify a server.",
        ),
        _ => {}
    }
    Ok(())
}

fn check_name(fields: &mut Fields, name: &str) {
    let n = name.trim();
    if n.is_empty() || n.len() > 100 || n.chars().any(char::is_control) {
        fields.push("name", "name_invalid", "1–100 characters");
    }
}

/// Local and mesh destinations store files on a server of the shared pool
/// (servers are not owned by organizations), so an organization creating or
/// changing one also needs the instance permission over servers
/// (`instance:servers`). Instance-scope destinations already need
/// `instance:settings`.
fn authorize_host_destination(
    caller: &Caller,
    org: Option<Uuid>,
    kind: &str,
) -> Result<(), ApiError> {
    if org.is_some() && matches!(kind, "local" | "mesh") {
        caller.authorize_instance(InstancePermission::Servers)?;
    }
    Ok(())
}

async fn create_destination(
    state: &AppState,
    caller: &Caller,
    org: Option<Uuid>,
    req: CreateDestinationRequest,
) -> Result<DestinationView, ApiError> {
    let kind = req.config.kind();
    authorize_host_destination(caller, org, kind)?;
    let mut fields = Fields::default();
    check_name(&mut fields, &req.name);
    check_server(state, &mut fields, kind, req.server_id).await?;
    fields.finish()?;
    let id = Uuid::now_v7();
    let mut fields = Fields::default();
    let cfg = build_config(state, &mut fields, id, req.config, req.server_id, None).await?;
    fields.finish()?;
    let cfg = cfg.ok_or_else(|| conflict("Check the destination settings."))?;
    let row = db::Destination {
        id,
        org_id: org,
        name: req.name.trim().to_owned(),
        kind: kind.to_owned(),
        server_id: req.server_id,
        config_ciphertext: destinations::seal(state, org, id, &cfg).await?,
        public_config: cfg.redacted(),
        last_test_at: None,
        last_test_ok: None,
        last_test_message: None,
        created_by: caller.user_id().map(|u| u.as_uuid()),
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    let target = destination_audit(&row);
    let mut m = Mutation::begin(&state.pool, caller).await?;
    db::insert_destination(m.conn(), &row)
        .await
        .map_err(|e| super::common::conflict_on_unique(e, "backup destination", &row.name))?;
    m.commit(
        AuditEntry::new("backup_destination.create", target)
            .diff::<(), _>(None, Some(&json!({"name": row.name, "kind": row.kind, "server_id": row.server_id, "config": row.public_config}))),
    )
    .await?;
    if row.kind == "mesh"
        && let Some(s) = row.server_id
        && let Err(e) = destinations::sync_store(state, ServerId::from_uuid(s)).await
    {
        tracing::warn!(error = %e, "cannot configure the mesh backup store yet");
    }
    destination_view(state, row).await
}

fn destination_audit(d: &db::Destination) -> AuditTarget {
    match d.org_id {
        Some(o) => AuditTarget::org(OrgId::from_uuid(o), "backup_destination", d.id, &d.name),
        None => AuditTarget::instance("backup_destination", Some(d.id.to_string()), &d.name),
    }
}

/// Backup destinations of an org (`backup:read`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/backup-destinations", tag = "backups", operation_id = "listBackupDestinations",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses((status = 200, description = "Destinations.", body = DestinationList)),
)]
pub async fn list_org_destinations(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org): ApiPath<Uuid>,
) -> Result<Json<DestinationList>, ApiError> {
    caller.authorize(Permission::BackupRead, &org_target(org))?;
    let mut items = Vec::new();
    for d in db::list_destinations(&state.pool, Some(org)).await? {
        items.push(destination_view(&state, d).await?);
    }
    Ok(Json(DestinationList { items }))
}

/// Creates a backup destination (`provider:manage`; audited). Credentials
/// are encrypted with the org's key and never returned. Endpoints pass the
/// SSRF guard (`GET /instance/backup-settings`). SFTP: run the connection
/// test, compare the reported host key fingerprint and pin it with
/// `PATCH`; nothing connects before that. Mesh: the server must have a
/// private mesh address.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/backup-destinations", tag = "backups", operation_id = "createBackupDestination",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = CreateDestinationRequest,
    responses(
        (status = 201, description = "Created.", body = DestinationView),
        (status = 409, description = "Name taken, or the mesh server has no mesh address.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid configuration.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_org_destination(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateDestinationRequest>,
) -> Result<(StatusCode, Json<DestinationView>), ApiError> {
    caller.authorize(Permission::ProviderManage, &org_target(org))?;
    Ok((
        StatusCode::CREATED,
        Json(create_destination(&state, &caller, Some(org), req).await?),
    ))
}

/// Instance-scope destinations (Kubeify self-backups; `instance:settings`).
#[utoipa::path(
    get, path = "/api/v1/instance/backup-destinations", tag = "backups", operation_id = "listInstanceBackupDestinations",
    responses((status = 200, description = "Destinations.", body = DestinationList)),
)]
pub async fn list_instance_destinations(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<DestinationList>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let mut items = Vec::new();
    for d in db::list_destinations(&state.pool, None).await? {
        items.push(destination_view(&state, d).await?);
    }
    Ok(Json(DestinationList { items }))
}

/// Creates an instance-scope destination (`instance:settings`; audited).
#[utoipa::path(
    post, path = "/api/v1/instance/backup-destinations", tag = "backups", operation_id = "createInstanceBackupDestination",
    request_body = CreateDestinationRequest,
    responses(
        (status = 201, description = "Created.", body = DestinationView),
        (status = 422, description = "Invalid configuration.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_instance_destination(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<CreateDestinationRequest>,
) -> Result<(StatusCode, Json<DestinationView>), ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    Ok((
        StatusCode::CREATED,
        Json(create_destination(&state, &caller, None, req).await?),
    ))
}

/// A destination.
#[utoipa::path(
    get, path = "/api/v1/backup-destinations/{destination_id}", tag = "backups", operation_id = "getBackupDestination",
    params(("destination_id" = Uuid, Path, description = "Destination ID")),
    responses(
        (status = 200, description = "The destination.", body = DestinationView),
        (status = 404, description = "Not found (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_destination(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<DestinationView>, ApiError> {
    let d = load_destination(&state, &caller, id, false).await?;
    Ok(Json(destination_view(&state, d).await?))
}

/// Changes a destination (`provider:manage`, instance scope
/// `instance:settings`; audited). The kind and server stay; omitted
/// secrets are kept. Changing it clears the last test.
#[utoipa::path(
    patch, path = "/api/v1/backup-destinations/{destination_id}", tag = "backups", operation_id = "updateBackupDestination",
    params(("destination_id" = Uuid, Path, description = "Destination ID")),
    request_body = UpdateDestinationRequest,
    responses(
        (status = 200, description = "Updated.", body = DestinationView),
        (status = 422, description = "Invalid configuration (or another kind).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_destination(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateDestinationRequest>,
) -> Result<Json<DestinationView>, ApiError> {
    let d = load_destination(&state, &caller, id, true).await?;
    if req.config.is_some() {
        authorize_host_destination(&caller, d.org_id, &d.kind)?;
    }
    let previous = destinations::open_config(&state, &d).await?;
    let mut fields = Fields::default();
    let name = req
        .name
        .as_deref()
        .map_or(d.name.clone(), |n| n.trim().to_owned());
    check_name(&mut fields, &name);
    let cfg = match req.config {
        Some(input) => {
            if input.kind() != d.kind {
                fields.push(
                    "config/kind",
                    "kind_change",
                    "Create a new destination to use a different type.",
                );
                None
            } else {
                build_config(&state, &mut fields, id, input, d.server_id, Some(&previous)).await?
            }
        }
        None => Some(previous.clone()),
    };
    fields.finish()?;
    let cfg = cfg.ok_or_else(|| conflict("Check the destination settings."))?;
    let ct = destinations::seal(&state, d.org_id, id, &cfg).await?;
    let public = cfg.redacted();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::update_destination(m.conn(), id, &name, &ct, &public)
        .await
        .map_err(|e| super::common::conflict_on_unique(e, "backup destination", &name))?;
    m.commit(
        AuditEntry::new("backup_destination.update", destination_audit(&d)).diff(
            Some(&json!({"name": d.name, "config": d.public_config})),
            Some(&json!({"name": name, "config": public})),
        ),
    )
    .await?;
    let d = load_destination(&state, &caller, id, false).await?;
    Ok(Json(destination_view(&state, d).await?))
}

/// Confirmation of a destructive action.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ConfirmQuery {
    /// The object's name, typed by the user.
    #[serde(default)]
    pub confirm: Option<String>,
}

/// Deletes a destination (`provider:manage`; type its name as `confirm`;
/// audited). Schedules stop writing to it; backups stored there are **not**
/// deleted from the storage but are forgotten by Kubeify.
#[utoipa::path(
    delete, path = "/api/v1/backup-destinations/{destination_id}", tag = "backups", operation_id = "deleteBackupDestination",
    params(("destination_id" = Uuid, Path, description = "Destination ID"), ConfirmQuery),
    responses(
        (status = 204, description = "Deleted."),
        (status = 422, description = "Confirmation missing.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_destination(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ConfirmQuery>,
) -> Result<StatusCode, ApiError> {
    let d = load_destination(&state, &caller, id, true).await?;
    authorize_host_destination(&caller, d.org_id, &d.kind)?;
    super::common::check_confirm(q.confirm.as_deref().unwrap_or(""), &d.name)?;
    let (policies, stored) = db::destination_usage(&state.pool, id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::delete_destination(m.conn(), id).await?;
    m.commit(
        AuditEntry::new("backup_destination.delete", destination_audit(&d))
            .metadata(json!({"policies": policies, "stored_backups": stored, "kind": d.kind})),
    )
    .await?;
    if d.kind == "mesh"
        && let Some(s) = d.server_id
        && let Err(e) = destinations::sync_store(&state, ServerId::from_uuid(s)).await
    {
        tracing::warn!(error = %e, "cannot update the mesh backup store");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Tests a destination where it is used (`provider:manage`): writes,
/// reads back and deletes a probe object. SFTP without a pinned host key
/// only reports the key and its fingerprint.
#[utoipa::path(
    post, path = "/api/v1/backup-destinations/{destination_id}/test", tag = "backups", operation_id = "testBackupDestination",
    params(("destination_id" = Uuid, Path, description = "Destination ID")),
    responses((status = 200, description = "Outcome (also when the test failed).", body = destinations::TestOutcome)),
)]
pub async fn test_destination(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<destinations::TestOutcome>, ApiError> {
    let d = load_destination(&state, &caller, id, true).await?;
    authorize_host_destination(&caller, d.org_id, &d.kind)?;
    let out = destinations::test(&state, &d).await?;
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new("backup_destination.test", destination_audit(&d)).metadata(json!({
                "ok": out.ok, "message": out.message,
                "observed_host_key_fingerprint": out.observed_host_key_fingerprint,
            })),
        )
        .await?;
    Ok(Json(out))
}

// ============================================================= policies

/// How a backup is made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackupMethod {
    /// A dump or tar archive through the artifact pipeline (compressed,
    /// encrypted, written to the destinations). Default.
    #[default]
    Archive,
    /// A CSI VolumeSnapshot of a Kubernetes-mode volume, kept in the
    /// cluster: a fast restore point, **not** an off-site backup (no
    /// destinations, no encryption by Kubeify, no restore tests). Needs a
    /// VolumeSnapshotClass for the claim's CSI driver.
    Snapshot,
}

impl BackupMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Snapshot => "snapshot",
        }
    }

    fn of(s: &str) -> Self {
        if s == "snapshot" {
            Self::Snapshot
        } else {
            Self::Archive
        }
    }
}

/// Kubernetes-mode details of a backup.
#[derive(Debug, Serialize, ToSchema)]
pub struct KubernetesBackupView {
    /// Cluster it ran in.
    pub cluster_id: Option<Uuid>,
    /// Namespace.
    pub namespace: Option<String>,
    /// Claim (volume backups).
    pub claim: Option<String>,
    /// VolumeSnapshot (snapshots).
    pub snapshot: Option<String>,
    /// Its VolumeSnapshotClass.
    pub snapshot_class: Option<String>,
    /// Size a restore from the snapshot needs (`1Gi`).
    pub restore_size: Option<String>,
}

fn kubernetes_view(v: Option<&Value>) -> Option<KubernetesBackupView> {
    let v = v?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    Some(KubernetesBackupView {
        cluster_id: s("cluster_id").and_then(|c| c.parse().ok()),
        namespace: s("namespace"),
        claim: s("claim"),
        snapshot: s("snapshot"),
        snapshot_class: s("snapshot_class"),
        restore_size: s("restore_size"),
    })
}

/// Checks the method: snapshots back up volumes of Kubernetes-mode
/// resources with a CSI snapshot class, without destinations.
async fn check_method(
    state: &AppState,
    fields: &mut Fields,
    r: &Resource,
    method: BackupMethod,
    source: &str,
    volume: Option<&str>,
    dests: &[Uuid],
) -> Result<(), ApiError> {
    if method == BackupMethod::Archive {
        return check_destinations(state, fields, r, dests).await;
    }
    if source != "volume" {
        fields.push(
            "method",
            "unsupported",
            "Cluster snapshots copy storage volumes. Use a database export for a database.",
        );
        return Ok(());
    }
    if !dests.is_empty() {
        fields.push(
            "destination_ids",
            "not_allowed",
            "Snapshots stay in the cluster. Remove the backup destinations.",
        );
    }
    let site = crate::backup::kube::site(state, r.environment_id)
        .await
        .map_err(conflict)?;
    let Some(site) = site else {
        fields.push(
            "method",
            "unsupported",
            "Choose an environment connected to a Kubernetes cluster to take snapshots.",
        );
        return Ok(());
    };
    let claim = crate::backup::kube::claim_of(r, volume.unwrap_or("data"));
    if let Err(m) = crate::backup::kube::snapshot_class(&site.client, site.ns(), &claim).await {
        fields.push("method", "snapshot_unavailable", m);
    }
    Ok(())
}

/// What a policy backs up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// A logical dump of a one-click database.
    Database,
    /// A tar archive of a volume (crash-consistent).
    Volume,
}

/// Create or change a backup schedule (omitted fields keep their value on
/// change).
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequest {
    /// Name (unique per resource; required on create).
    #[serde(default)]
    pub name: Option<String>,
    /// `database` (default for databases) or `volume`.
    #[serde(default)]
    pub source: Option<SourceKind>,
    /// Volume: the mount name (apps/services, databases: `data`); `volume`
    /// resources need none.
    #[serde(default)]
    pub volume: Option<String>,
    /// `archive` (default) or `snapshot` (CSI, Kubernetes-mode volumes;
    /// no destinations).
    #[serde(default)]
    pub method: Option<BackupMethod>,
    /// Cron expression (5 fields or `@daily`, ...); `null` = on demand only.
    #[serde(default, with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub schedule: Option<Option<String>>,
    /// IANA time zone (default `UTC`).
    #[serde(default)]
    pub timezone: Option<String>,
    /// Enabled (default true).
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Retention (default: last 7, 7 daily, 4 weekly, 6 monthly).
    #[serde(default)]
    pub retention: Option<Retention>,
    /// Restore-test every backup in a throwaway container (default false).
    #[serde(default)]
    pub restore_test: Option<bool>,
    /// A slot not started within this many seconds is reported missed
    /// (60–86400, default 3600).
    #[serde(default)]
    pub missed_after_seconds: Option<i32>,
    /// Destinations (at least one for archives; none for snapshots; same
    /// org).
    #[serde(default)]
    pub destination_ids: Option<Vec<Uuid>>,
}

mod double_option {
    use serde::{Deserialize, Deserializer};

    pub(super) fn deserialize<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(d).map(Some)
    }
}

/// A backup schedule.
#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyView {
    /// ID.
    pub id: Uuid,
    /// Resource.
    pub resource_id: Uuid,
    /// The resource's name (empty when it cannot be read).
    pub resource_name: String,
    /// Name.
    pub name: String,
    /// What it backs up.
    pub source: SourceKind,
    /// Volume (volume backups).
    pub volume: Option<String>,
    /// How.
    pub method: BackupMethod,
    /// Cron expression (`null`: on demand only).
    pub schedule: Option<String>,
    /// IANA time zone.
    pub timezone: String,
    /// Enabled.
    pub enabled: bool,
    /// Retention.
    pub retention: Retention,
    /// Restore test after every backup.
    pub restore_test: bool,
    /// Missed-slot grace.
    pub missed_after_seconds: i32,
    /// Destinations.
    pub destination_ids: Vec<Uuid>,
    /// Next slot.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_run_at: Option<OffsetDateTime>,
    /// The latest backup.
    pub last_backup: Option<BackupSummary>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Schedules of a resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyList {
    /// By name.
    pub items: Vec<PolicyView>,
}

async fn policy_view(state: &AppState, p: Policy) -> Result<PolicyView, ApiError> {
    let dests = db::policy_destinations(&state.pool, p.id).await?;
    let last = db::list_backups(
        &state.pool,
        &db::BackupFilter {
            org_id: p.org_id,
            policy_id: Some(p.id),
            include_pruned: true,
            ..db::BackupFilter::default()
        },
        1,
    )
    .await?
    .into_iter()
    .next();
    let resource_name =
        kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(p.resource_id))
            .await?
            .map(|r| r.name)
            .unwrap_or_default();
    Ok(PolicyView {
        id: p.id,
        resource_id: p.resource_id,
        resource_name,
        retention: schedule::retention_of(&p),
        name: p.name,
        source: if p.source_kind == "volume" {
            SourceKind::Volume
        } else {
            SourceKind::Database
        },
        volume: p.volume,
        method: BackupMethod::of(&p.method),
        schedule: p.schedule,
        timezone: p.timezone,
        enabled: p.enabled,
        restore_test: p.restore_test,
        missed_after_seconds: p.missed_after_seconds,
        destination_ids: dests,
        next_run_at: p.next_run_at,
        last_backup: last.map(|b| summary(&b)),
        created_at: p.created_at,
    })
}

/// Checks what a resource can back up; returns `(source, volume)`.
fn check_source(
    fields: &mut Fields,
    r: &Resource,
    source: Option<SourceKind>,
    volume: Option<String>,
) -> (String, Option<String>) {
    let source = source.unwrap_or(if r.kind == "database" {
        SourceKind::Database
    } else {
        SourceKind::Volume
    });
    match source {
        SourceKind::Database => {
            if r.kind != "database" {
                fields.push(
                    "source",
                    "not_a_database",
                    "Only databases can be exported. Back up a storage volume instead.",
                );
            }
            ("database".into(), None)
        }
        SourceKind::Volume => {
            if r.kind == "volume" {
                return ("volume".into(), Some(r.slug.clone()));
            }
            let names: Vec<String> =
                serde_json::from_value::<kubeify_core::deploy::spec::ResourceSpec>(r.spec.clone())
                    .map(|s| {
                        s.volumes
                            .into_iter()
                            .filter(|v| !v.shared)
                            .map(|v| v.name)
                            .collect()
                    })
                    .unwrap_or_default();
            let v = volume.or_else(|| (r.kind == "database").then(|| "data".to_owned()));
            match v {
                Some(v) if names.contains(&v) || (r.kind == "database" && v == "data") => {
                    ("volume".into(), Some(v))
                }
                Some(_) => {
                    fields.push(
                        "volume",
                        "volume_unknown",
                        format!(
                            "Choose one of this resource’s storage volumes: {}",
                            names.join(", ")
                        ),
                    );
                    ("volume".into(), None)
                }
                None => {
                    fields.push(
                        "volume",
                        "required",
                        "Choose the storage volume to copy by name.",
                    );
                    ("volume".into(), None)
                }
            }
        }
    }
}

async fn check_destinations(
    state: &AppState,
    fields: &mut Fields,
    r: &Resource,
    ids: &[Uuid],
) -> Result<(), ApiError> {
    if ids.is_empty() {
        fields.push(
            "destination_ids",
            "required",
            "Choose at least one destination.",
        );
    }
    if ids.len() > 10 {
        fields.push(
            "destination_ids",
            "too_many",
            "Choose up to 10 destinations.",
        );
    }
    for id in ids {
        match db::get_destination(&state.pool, *id).await? {
            Some(d) if d.org_id == Some(r.org_id.as_uuid()) => {
                if let Some(server) = r.server_id
                    && let Err(m) = destinations::usable_from(&d, server)
                {
                    fields.push("destination_ids", "destination_unusable", m);
                }
            }
            _ => fields.push(
                "destination_ids",
                "destination_unknown",
                format!("Choose a destination in this organization. It doesn’t include {id}."),
            ),
        }
    }
    Ok(())
}

async fn load_backupable(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<Resource, ApiError> {
    let r = load_authorized(state, caller, ResourceId::from_uuid(id), permission).await?;
    if !matches!(r.kind.as_str(), "database" | "app" | "service" | "volume") {
        return Err(conflict(
            "Only databases, apps, background services and storage volumes support backups.",
        ));
    }
    Ok(r)
}

async fn load_policy(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<(Policy, Resource), ApiError> {
    let p = db::get_policy(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("backup policy", id))?;
    let r = load_authorized(
        state,
        caller,
        ResourceId::from_uuid(p.resource_id),
        permission,
    )
    .await
    .map_err(|e| {
        if e.status() == StatusCode::NOT_FOUND {
            not_found("backup policy", id)
        } else {
            e
        }
    })?;
    Ok((p, r))
}

fn validate_policy(fields: &mut Fields, p: &Policy) {
    if p.name.trim().is_empty() || p.name.len() > 100 {
        fields.push("name", "name_invalid", "1–100 characters");
    }
    if crate::ops::cron::time_zone(&p.timezone).is_none() {
        fields.push(
            "timezone",
            "timezone_unknown",
            "Enter a time zone such as Europe/Berlin or UTC.",
        );
    }
    for (f, m) in schedule::retention_of(p).validate() {
        fields.push(&format!("retention/{f}"), "out_of_range", m);
    }
    if !(60..=86_400).contains(&p.missed_after_seconds) {
        fields.push(
            "missed_after_seconds",
            "out_of_range",
            "Enter a number from 60 to 86400.",
        );
    }
}

fn apply_retention(p: &mut Policy, r: Retention) {
    let i = |v: u32| i32::try_from(v).unwrap_or(i32::MAX);
    p.keep_last = i(r.keep_last);
    p.keep_daily = i(r.keep_daily);
    p.keep_weekly = i(r.keep_weekly);
    p.keep_monthly = i(r.keep_monthly);
}

fn policy_snapshot(p: &Policy, dests: &[Uuid]) -> Value {
    json!({"name": p.name, "source": p.source_kind, "volume": p.volume, "schedule": p.schedule,
           "timezone": p.timezone, "enabled": p.enabled, "keep_last": p.keep_last,
           "keep_daily": p.keep_daily, "keep_weekly": p.keep_weekly, "keep_monthly": p.keep_monthly,
           "restore_test": p.restore_test, "missed_after_seconds": p.missed_after_seconds,
           "destination_ids": dests})
}

/// Backup schedules of a resource (`backup:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/backup-policies", tag = "backups", operation_id = "listBackupPolicies",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses((status = 200, description = "Schedules.", body = PolicyList)),
)]
pub async fn list_policies(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<PolicyList>, ApiError> {
    let r = load_backupable(&state, &caller, resource_id, Permission::BackupRead).await?;
    let mut items = Vec::new();
    for p in db::list_policies(&state.pool, r.id.as_uuid()).await? {
        items.push(policy_view(&state, p).await?);
    }
    Ok(Json(PolicyList { items }))
}

/// Schedules across an org (`backup:read`; only those of resources the
/// caller may read), by resource then name: the Backups page's schedule
/// list.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/backup-policies", tag = "backups", operation_id = "listOrgBackupPolicies",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses((status = 200, description = "Schedules.", body = PolicyList)),
)]
pub async fn list_org_policies(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org): ApiPath<Uuid>,
) -> Result<Json<PolicyList>, ApiError> {
    caller.ensure_visible(Permission::OrgRead, &org_target(org), "org", org)?;
    let mut resources: HashMap<Uuid, Option<Resource>> = HashMap::new();
    let mut items = Vec::new();
    for p in db::list_org_policies(&state.pool, org).await? {
        if let std::collections::hash_map::Entry::Vacant(slot) = resources.entry(p.resource_id) {
            let r =
                kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(p.resource_id))
                    .await?
                    .filter(|r| r.deleted_at.is_none());
            slot.insert(r);
        }
        let Some(Some(r)) = resources.get(&p.resource_id) else {
            continue;
        };
        if caller
            .authorize(Permission::BackupRead, &resource_target(r))
            .is_err()
        {
            continue;
        }
        items.push(policy_view(&state, p).await?);
    }
    items.sort_by(|a, b| {
        a.resource_name
            .cmp(&b.resource_name)
            .then(a.name.cmp(&b.name))
    });
    Ok(Json(PolicyList { items }))
}

/// Creates a backup schedule (`backup:manage`; audited).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/backup-policies", tag = "backups", operation_id = "createBackupPolicy",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = PolicyRequest,
    responses(
        (status = 201, description = "Created.", body = PolicyView),
        (status = 409, description = "Name taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid schedule, retention, source or destinations.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<PolicyRequest>,
) -> Result<(StatusCode, Json<PolicyView>), ApiError> {
    let r = load_backupable(&state, &caller, resource_id, Permission::BackupManage).await?;
    let mut fields = Fields::default();
    let (source, volume) = check_source(&mut fields, &r, req.source, req.volume.clone());
    let schedule = match req.schedule.clone().flatten() {
        Some(s) => fields
            .check("schedule", CronSchedule::parse(&s))
            .map(|s| s.as_str().to_owned()),
        None => None,
    };
    let dests = req.destination_ids.clone().unwrap_or_default();
    let method = req.method.unwrap_or_default();
    check_method(
        &state,
        &mut fields,
        &r,
        method,
        &source,
        volume.as_deref(),
        &dests,
    )
    .await?;
    let now = OffsetDateTime::now_utc();
    let mut p = Policy {
        id: Uuid::now_v7(),
        org_id: r.org_id.as_uuid(),
        resource_id: r.id.as_uuid(),
        name: req.name.clone().unwrap_or_default().trim().to_owned(),
        source_kind: source,
        volume,
        schedule,
        timezone: req.timezone.clone().unwrap_or_else(|| "UTC".into()),
        enabled: req.enabled.unwrap_or(true),
        keep_last: 7,
        keep_daily: 7,
        keep_weekly: 4,
        keep_monthly: 6,
        restore_test: req.restore_test.unwrap_or(false) && method == BackupMethod::Archive,
        method: method.as_str().to_owned(),
        missed_after_seconds: req.missed_after_seconds.unwrap_or(3600),
        next_run_at: None,
        created_by: caller.user_id().map(|u| u.as_uuid()),
        created_at: now,
        updated_at: now,
    };
    if let Some(ret) = req.retention {
        apply_retention(&mut p, ret);
    }
    validate_policy(&mut fields, &p);
    fields.finish()?;
    p.next_run_at = if p.enabled {
        schedule::next_of(&p, now)
    } else {
        None
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::upsert_policy(m.conn(), &p)
        .await
        .map_err(|e| super::common::conflict_on_unique(e, "backup policy", &p.name))?;
    db::set_policy_destinations(m.conn(), p.id, &dests).await?;
    m.commit(
        AuditEntry::new("backup_policy.create", resource_audit(&r))
            .diff::<(), _>(None, Some(&policy_snapshot(&p, &dests)))
            .metadata(json!({"policy_id": p.id})),
    )
    .await?;
    crate::wake::changed(&state, crate::wake::Scheduler::Backups);
    let p = db::get_policy(&state.pool, p.id)
        .await?
        .ok_or_else(|| not_found("backup policy", p.id))?;
    Ok((StatusCode::CREATED, Json(policy_view(&state, p).await?)))
}

/// A backup schedule (`backup:read`).
#[utoipa::path(
    get, path = "/api/v1/backup-policies/{policy_id}", tag = "backups", operation_id = "getBackupPolicy",
    params(("policy_id" = Uuid, Path, description = "Policy ID")),
    responses((status = 200, description = "The schedule.", body = PolicyView)),
)]
pub async fn get_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<PolicyView>, ApiError> {
    let (p, _) = load_policy(&state, &caller, id, Permission::BackupRead).await?;
    Ok(Json(policy_view(&state, p).await?))
}

/// Changes a backup schedule (`backup:manage`; audited).
#[utoipa::path(
    patch, path = "/api/v1/backup-policies/{policy_id}", tag = "backups", operation_id = "updateBackupPolicy",
    params(("policy_id" = Uuid, Path, description = "Policy ID")),
    request_body = PolicyRequest,
    responses(
        (status = 200, description = "Updated.", body = PolicyView),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<PolicyRequest>,
) -> Result<Json<PolicyView>, ApiError> {
    let (before, r) = load_policy(&state, &caller, id, Permission::BackupManage).await?;
    let before_dests = db::policy_destinations(&state.pool, id).await?;
    let mut fields = Fields::default();
    let mut p = before.clone();
    if let Some(n) = &req.name {
        n.trim().clone_into(&mut p.name);
    }
    if req.source.is_some() || req.volume.is_some() {
        let current = if before.source_kind == "volume" {
            SourceKind::Volume
        } else {
            SourceKind::Database
        };
        let (s, v) = check_source(
            &mut fields,
            &r,
            Some(req.source.unwrap_or(current)),
            req.volume.clone().or(before.volume.clone()),
        );
        p.source_kind = s;
        p.volume = v;
    }
    if let Some(s) = &req.schedule {
        p.schedule = match s {
            Some(s) => fields
                .check("schedule", CronSchedule::parse(s))
                .map(|s| s.as_str().to_owned()),
            None => None,
        };
    }
    if let Some(tz) = &req.timezone {
        tz.clone_into(&mut p.timezone);
    }
    if let Some(e) = req.enabled {
        p.enabled = e;
    }
    if let Some(ret) = req.retention {
        apply_retention(&mut p, ret);
    }
    if let Some(t) = req.restore_test {
        p.restore_test = t;
    }
    if let Some(m) = req.missed_after_seconds {
        p.missed_after_seconds = m;
    }
    if let Some(m) = req.method {
        m.as_str().clone_into(&mut p.method);
    }
    let method = BackupMethod::of(&p.method);
    if method == BackupMethod::Snapshot {
        p.restore_test = false;
    }
    let dests = req
        .destination_ids
        .clone()
        .unwrap_or_else(|| before_dests.clone());
    if req.destination_ids.is_some() || req.method.is_some() || req.volume.is_some() {
        check_method(
            &state,
            &mut fields,
            &r,
            method,
            &p.source_kind,
            p.volume.as_deref(),
            &dests,
        )
        .await?;
    }
    validate_policy(&mut fields, &p);
    fields.finish()?;
    if p.schedule != before.schedule
        || p.timezone != before.timezone
        || p.enabled != before.enabled
        || p.next_run_at.is_none()
    {
        p.next_run_at = if p.enabled {
            schedule::next_of(&p, OffsetDateTime::now_utc())
        } else {
            None
        };
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::upsert_policy(m.conn(), &p)
        .await
        .map_err(|e| super::common::conflict_on_unique(e, "backup policy", &p.name))?;
    db::set_policy_destinations(m.conn(), p.id, &dests).await?;
    m.commit(
        AuditEntry::new("backup_policy.update", resource_audit(&r))
            .diff(
                Some(&policy_snapshot(&before, &before_dests)),
                Some(&policy_snapshot(&p, &dests)),
            )
            .metadata(json!({"policy_id": p.id})),
    )
    .await?;
    crate::wake::changed(&state, crate::wake::Scheduler::Backups);
    let p = db::get_policy(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("backup policy", id))?;
    Ok(Json(policy_view(&state, p).await?))
}

/// Deletes a backup schedule (`backup:manage`; audited). Its backups stay
/// (and are no longer pruned).
#[utoipa::path(
    delete, path = "/api/v1/backup-policies/{policy_id}", tag = "backups", operation_id = "deleteBackupPolicy",
    params(("policy_id" = Uuid, Path, description = "Policy ID")),
    responses((status = 204, description = "Deleted.")),
)]
pub async fn delete_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (p, r) = load_policy(&state, &caller, id, Permission::BackupManage).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::delete_policy(m.conn(), id).await?;
    m.commit(
        AuditEntry::new("backup_policy.delete", resource_audit(&r))
            .metadata(json!({"policy_id": id, "name": p.name})),
    )
    .await?;
    crate::wake::changed(&state, crate::wake::Scheduler::Backups);
    Ok(StatusCode::NO_CONTENT)
}

/// Runs a schedule now (`backup:create`; audited).
#[utoipa::path(
    post, path = "/api/v1/backup-policies/{policy_id}/run", tag = "backups", operation_id = "runBackupPolicy",
    params(("policy_id" = Uuid, Path, description = "Policy ID")),
    responses(
        (status = 202, description = "Queued.", body = BackupView),
        (status = 409, description = "A backup of the resource is already running.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn run_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<BackupView>), ApiError> {
    let (p, r) = load_policy(&state, &caller, id, Permission::BackupCreate).await?;
    let dests = db::policy_destinations(&state.pool, id).await?;
    let nb = run::NewBackup {
        trigger: "manual",
        policy_id: Some(p.id),
        source_kind: p.source_kind.clone(),
        volume: p.volume.clone(),
        destinations: dests,
        scheduled_for: None,
        requested_by: caller.user_id().map(|u| u.as_uuid()),
        restore_test: p.restore_test,
        method: p.method.clone(),
    };
    let b = start_backup(&state, &caller, &r, &nb).await?;
    Ok((StatusCode::ACCEPTED, Json(backup_view(&state, b).await?)))
}

// ============================================================== backups

/// One copy of a backup.
#[derive(Debug, Serialize, ToSchema)]
pub struct CopyView {
    /// Destination.
    pub destination_id: Uuid,
    /// Its name (`null` once deleted).
    pub destination_name: Option<String>,
    /// Its kind.
    pub destination_kind: Option<String>,
    /// `pending`, `stored`, `failed`, `pruned`.
    pub status: String,
    /// Bytes stored.
    pub stored_bytes: i64,
    /// Why it failed.
    pub error: String,
}

/// One artifact of a backup.
#[derive(Debug, Serialize, ToSchema)]
pub struct ArtifactView {
    /// Name.
    pub name: String,
    /// MIME type of the plaintext.
    pub content_type: String,
    /// Bytes before compression and encryption.
    pub plaintext_size: u64,
    /// SHA-256 of the plaintext.
    pub plaintext_sha256: String,
    /// Bytes stored.
    pub stored_size: u64,
    /// SHA-256 of the stored object (checkable without keys).
    pub stored_sha256: String,
}

/// A backup in lists.
#[derive(Debug, Serialize, ToSchema)]
pub struct BackupSummary {
    /// ID.
    pub id: Uuid,
    /// `queued`, `running`, `succeeded`, `partial`, `failed`, `cancelled`.
    pub status: String,
    /// `schedule`, `manual`, `pre_restore`.
    pub trigger: String,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Stored bytes (per copy).
    pub stored_size: Option<i64>,
}

fn summary(b: &Backup) -> BackupSummary {
    BackupSummary {
        id: b.id,
        status: b.status.clone(),
        trigger: b.trigger.clone(),
        created_at: b.created_at,
        finished_at: b.finished_at,
        stored_size: b.stored_size,
    }
}

/// A backup.
#[derive(Debug, Serialize, ToSchema)]
pub struct BackupView {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Resource (`null` once deleted).
    pub resource_id: Option<Uuid>,
    /// Resource slug at backup time.
    pub resource_name: String,
    /// Schedule.
    pub policy_id: Option<Uuid>,
    /// The schedule's name (`null`: manual, or the schedule was deleted).
    pub policy_name: Option<String>,
    /// Server it ran on.
    pub server_id: Option<Uuid>,
    /// `schedule`, `manual`, `pre_restore`.
    pub trigger: String,
    /// What was backed up.
    pub source: SourceKind,
    /// Database engine.
    pub engine: Option<String>,
    /// Volume (mount name).
    pub volume: Option<String>,
    /// `archive` or `snapshot`.
    pub method: BackupMethod,
    /// Kubernetes mode: cluster, namespace, claim, snapshot.
    pub kubernetes: Option<KubernetesBackupView>,
    /// `queued`, `running`, `succeeded` (every destination), `partial`
    /// (some), `failed`, `cancelled`.
    pub status: String,
    /// The slot it ran for.
    #[serde(with = "time::serde::rfc3339::option")]
    pub scheduled_for: Option<OffsetDateTime>,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Duration in milliseconds.
    pub duration_ms: Option<i64>,
    /// Bytes before compression and encryption.
    pub plaintext_size: Option<i64>,
    /// Bytes stored per copy.
    pub stored_size: Option<i64>,
    /// Artifacts with checksums.
    pub artifacts: Vec<ArtifactView>,
    /// Holders of the content key (`org`, `recovery`).
    pub key_holders: Vec<String>,
    /// Copies per destination.
    pub copies: Vec<CopyView>,
    /// Why it failed (or which destinations failed).
    pub error: Option<String>,
    /// Restore test: `pending`, `running`, `passed`, `failed`, or `null`.
    pub restore_test_status: Option<String>,
    /// Restore test message.
    pub restore_test_message: Option<String>,
    /// Restore test verification output.
    pub restore_test_output: Option<String>,
    /// When it was tested.
    #[serde(with = "time::serde::rfc3339::option")]
    pub restore_test_at: Option<OffsetDateTime>,
    /// Removed from every destination (retention or deletion).
    #[serde(with = "time::serde::rfc3339::option")]
    pub pruned_at: Option<OffsetDateTime>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Backups.
#[derive(Debug, Serialize, ToSchema)]
pub struct BackupList {
    /// Newest first.
    pub items: Vec<BackupView>,
    /// Pass as `before` for the next page.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_before: Option<OffsetDateTime>,
}

async fn backup_views(state: &AppState, list: Vec<Backup>) -> Result<Vec<BackupView>, ApiError> {
    let ids: Vec<Uuid> = list.iter().map(|b| b.id).collect();
    let copies = db::list_copies(&state.pool, &ids).await?;
    let mut names: HashMap<Uuid, (String, String)> = HashMap::new();
    for c in &copies {
        if !names.contains_key(&c.destination_id)
            && let Some(d) = db::get_destination(&state.pool, c.destination_id).await?
        {
            names.insert(d.id, (d.name, d.kind));
        }
    }
    let mut policy_names: HashMap<Uuid, Option<String>> = HashMap::new();
    for pid in list.iter().filter_map(|b| b.policy_id) {
        if let std::collections::hash_map::Entry::Vacant(slot) = policy_names.entry(pid) {
            slot.insert(db::get_policy(&state.pool, pid).await?.map(|p| p.name));
        }
    }
    let mut by_backup: BTreeMap<Uuid, Vec<CopyView>> = BTreeMap::new();
    for c in copies {
        let n = names.get(&c.destination_id);
        by_backup.entry(c.backup_id).or_default().push(CopyView {
            destination_id: c.destination_id,
            destination_name: n.map(|n| n.0.clone()),
            destination_kind: n.map(|n| n.1.clone()),
            status: c.status,
            stored_bytes: c.stored_bytes,
            error: c.error,
        });
    }
    Ok(list
        .into_iter()
        .map(|b| {
            let manifest = b
                .manifest
                .clone()
                .and_then(|m| serde_json::from_value::<kubeify_backup::Manifest>(m).ok());
            BackupView {
                id: b.id,
                org_id: b.org_id,
                project_id: b.project_id,
                environment_id: b.environment_id,
                resource_id: b.resource_id,
                resource_name: b.resource_name,
                policy_id: b.policy_id,
                policy_name: b
                    .policy_id
                    .and_then(|p| policy_names.get(&p).cloned().flatten()),
                server_id: b.server_id,
                trigger: b.trigger,
                source: if b.source_kind == "volume" {
                    SourceKind::Volume
                } else {
                    SourceKind::Database
                },
                engine: b.engine,
                volume: b.volume,
                method: BackupMethod::of(&b.method),
                kubernetes: kubernetes_view(b.kubernetes.as_ref()),
                status: b.status,
                scheduled_for: b.scheduled_for,
                started_at: b.started_at,
                finished_at: b.finished_at,
                duration_ms: b
                    .started_at
                    .zip(b.finished_at)
                    .map(|(a, z)| i64::try_from((z - a).whole_milliseconds()).unwrap_or(0)),
                plaintext_size: b.plaintext_size,
                stored_size: b.stored_size,
                artifacts: manifest
                    .as_ref()
                    .map(|m| {
                        m.artifacts
                            .iter()
                            .map(|a| ArtifactView {
                                name: a.name.clone(),
                                content_type: a.content_type.clone(),
                                plaintext_size: a.plaintext_size,
                                plaintext_sha256: a.plaintext_sha256.clone(),
                                stored_size: a.stored_size,
                                stored_sha256: a.stored_sha256.clone(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                key_holders: manifest
                    .as_ref()
                    .map(|m| m.key_wraps.iter().map(|w| w.kind.clone()).collect())
                    .unwrap_or_default(),
                copies: by_backup.remove(&b.id).unwrap_or_default(),
                error: b.error,
                restore_test_status: b.restore_test_status,
                restore_test_message: b.restore_test_message,
                restore_test_output: b.restore_test_output,
                restore_test_at: b.restore_test_at,
                pruned_at: b.pruned_at,
                created_at: b.created_at,
            }
        })
        .collect())
}

async fn backup_view(state: &AppState, b: Backup) -> Result<BackupView, ApiError> {
    backup_views(state, vec![b])
        .await?
        .pop()
        .ok_or_else(|| conflict("backup vanished"))
}

fn backup_authz_target(b: &Backup) -> Target {
    match b.resource_id {
        Some(r) => Target::Resource {
            org_id: OrgId::from_uuid(b.org_id),
            project_id: ProjectId::from_uuid(b.project_id),
            environment_id: EnvironmentId::from_uuid(b.environment_id),
            resource_id: ResourceId::from_uuid(r),
        },
        None => Target::Environment {
            org_id: OrgId::from_uuid(b.org_id),
            project_id: ProjectId::from_uuid(b.project_id),
            environment_id: EnvironmentId::from_uuid(b.environment_id),
        },
    }
}

async fn load_backup(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<Backup, ApiError> {
    let b = db::get_backup(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("backup", id))?;
    let t = backup_authz_target(&b);
    caller.ensure_visible(Permission::BackupRead, &t, "backup", id)?;
    caller.authorize(permission, &t)?;
    Ok(b)
}

/// Backup history paging and filters.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct BackupsQuery {
    /// Page size (1–200, default 50).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Only backups older than this (RFC 3339; `next_before` of a page).
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub before: Option<OffsetDateTime>,
    /// Only this status.
    #[serde(default)]
    pub status: Option<String>,
    /// Only this schedule.
    #[serde(default)]
    pub policy_id: Option<Uuid>,
    /// Include backups retention removed (default false).
    #[serde(default)]
    pub include_pruned: Option<bool>,
}

async fn list_page(
    state: &AppState,
    filter: db::BackupFilter,
    q: &BackupsQuery,
    keep: impl Fn(&Backup) -> bool,
) -> Result<BackupList, ApiError> {
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let rows = db::list_backups(&state.pool, &filter, limit).await?;
    let next_before = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|b| b.created_at))
        .flatten();
    let rows: Vec<Backup> = rows.into_iter().filter(|b| keep(b)).collect();
    Ok(BackupList {
        items: backup_views(state, rows).await?,
        next_before,
    })
}

/// Backups of a resource, newest first (`backup:read`): point-in-time
/// selection for restores.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/backups", tag = "backups", operation_id = "listResourceBackups",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), BackupsQuery),
    responses((status = 200, description = "Backups.", body = BackupList)),
)]
pub async fn list_resource_backups(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<BackupsQuery>,
) -> Result<Json<BackupList>, ApiError> {
    let r = load_backupable(&state, &caller, resource_id, Permission::BackupRead).await?;
    let filter = db::BackupFilter {
        org_id: r.org_id.as_uuid(),
        resource_id: Some(r.id.as_uuid()),
        policy_id: q.policy_id,
        status: q.status.clone(),
        before: q.before,
        include_pruned: q.include_pruned.unwrap_or(false),
        ..db::BackupFilter::default()
    };
    Ok(Json(list_page(&state, filter, &q, |_| true).await?))
}

/// Backups across an org (`backup:read`; only those the caller may read):
/// the sidebar's Backups page.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/backups", tag = "backups", operation_id = "listOrgBackups",
    params(("org_id" = Uuid, Path, description = "Org ID"), BackupsQuery),
    responses((status = 200, description = "Backups.", body = BackupList)),
)]
pub async fn list_org_backups(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<BackupsQuery>,
) -> Result<Json<BackupList>, ApiError> {
    caller.ensure_visible(Permission::OrgRead, &org_target(org), "org", org)?;
    let filter = db::BackupFilter {
        org_id: org,
        policy_id: q.policy_id,
        status: q.status.clone(),
        before: q.before,
        include_pruned: q.include_pruned.unwrap_or(false),
        ..db::BackupFilter::default()
    };
    let c = caller.clone();
    Ok(Json(
        list_page(&state, filter, &q, move |b| {
            c.authorize(Permission::BackupRead, &backup_authz_target(b))
                .is_ok()
        })
        .await?,
    ))
}

/// Starts a backup now.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateBackupRequest {
    /// `database` (default for databases) or `volume`.
    #[serde(default)]
    pub source: Option<SourceKind>,
    /// Volume mount name (volume backups).
    #[serde(default)]
    pub volume: Option<String>,
    /// `archive` (default) or `snapshot` (CSI, Kubernetes-mode volumes).
    #[serde(default)]
    pub method: Option<BackupMethod>,
    /// Destinations (at least one for archives; none for snapshots).
    #[serde(default)]
    pub destination_ids: Vec<Uuid>,
    /// Restore-test the backup afterwards (archives).
    #[serde(default)]
    pub restore_test: bool,
}

async fn start_backup(
    state: &AppState,
    caller: &Caller,
    r: &Resource,
    nb: &run::NewBackup,
) -> Result<Backup, ApiError> {
    if nb.destinations.is_empty() && nb.method != "snapshot" {
        return Err(ApiError::invalid_field(
            "destination_ids",
            "required",
            "Choose at least one destination.",
        ));
    }
    let mut m = Mutation::begin(&state.pool, caller).await?;
    // Under the resource's backup lock (restores take it too): never next
    // to another backup or a restore of the same resource (DS F7).
    db::lock_resource_backups(m.conn(), r.id.as_uuid()).await?;
    if !db::active_backups(m.conn(), r.id.as_uuid())
        .await?
        .is_empty()
    {
        return Err(conflict(
            "Wait for the current backup of this resource to finish.",
        ));
    }
    if !db::active_restores(m.conn(), r.id.as_uuid())
        .await?
        .is_empty()
    {
        return Err(conflict(
            "A restore is waiting or running. Wait for it to finish before backing up this resource.",
        ));
    }
    let b = run::queue_backup(state, m.conn(), r, nb).await?;
    m.commit(
        AuditEntry::new("backup.create", resource_audit(r)).metadata(json!({
            "backup_id": b.id, "policy_id": nb.policy_id, "source": nb.source_kind,
            "volume": nb.volume, "destination_ids": nb.destinations, "method": nb.method,
        })),
    )
    .await?;
    Ok(b)
}

/// Backs a resource up now (`backup:create`; audited).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/backups", tag = "backups", operation_id = "createBackup",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = CreateBackupRequest,
    responses(
        (status = 202, description = "Queued.", body = BackupView),
        (status = 409, description = "A backup of the resource, or a restore into it, is already running.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid source or destinations.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_backup(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateBackupRequest>,
) -> Result<(StatusCode, Json<BackupView>), ApiError> {
    let r = load_backupable(&state, &caller, resource_id, Permission::BackupCreate).await?;
    let mut fields = Fields::default();
    let (source, volume) = check_source(&mut fields, &r, req.source, req.volume);
    let method = req.method.unwrap_or_default();
    check_method(
        &state,
        &mut fields,
        &r,
        method,
        &source,
        volume.as_deref(),
        &req.destination_ids,
    )
    .await?;
    fields.finish()?;
    let nb = run::NewBackup {
        trigger: "manual",
        policy_id: None,
        source_kind: source,
        volume,
        destinations: req.destination_ids,
        scheduled_for: None,
        requested_by: caller.user_id().map(|u| u.as_uuid()),
        restore_test: req.restore_test && method == BackupMethod::Archive,
        method: method.as_str().to_owned(),
    };
    let b = start_backup(&state, &caller, &r, &nb).await?;
    Ok((StatusCode::ACCEPTED, Json(backup_view(&state, b).await?)))
}

/// A backup with its copies, artifacts and checksums (`backup:read`).
#[utoipa::path(
    get, path = "/api/v1/backups/{backup_id}", tag = "backups", operation_id = "getBackup",
    params(("backup_id" = Uuid, Path, description = "Backup ID")),
    responses(
        (status = 200, description = "The backup.", body = BackupView),
        (status = 404, description = "Not found (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_backup(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<BackupView>, ApiError> {
    let b = load_backup(&state, &caller, id, Permission::BackupRead).await?;
    Ok(Json(backup_view(&state, b).await?))
}

/// Deletes a backup from every destination (`backup:manage`; type the
/// resource name as `confirm`; audited). The history row stays, marked
/// pruned.
#[utoipa::path(
    delete, path = "/api/v1/backups/{backup_id}", tag = "backups", operation_id = "deleteBackup",
    params(("backup_id" = Uuid, Path, description = "Backup ID"), ConfirmQuery),
    responses(
        (status = 200, description = "Deleted (or partly: see copies).", body = BackupView),
        (status = 409, description = "The backup is still running, in use by a restore, or being deleted.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_backup(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ConfirmQuery>,
) -> Result<Json<BackupView>, ApiError> {
    let b = load_backup(&state, &caller, id, Permission::BackupManage).await?;
    super::common::check_confirm(q.confirm.as_deref().unwrap_or(""), &b.resource_name)?;
    if matches!(b.status.as_str(), "queued" | "running") {
        return Err(conflict("Wait for the backup to finish."));
    }
    let complete = match schedule::prune_backup(&state, id, None).await? {
        schedule::Pruned::InUse => {
            return Err(conflict(
                "A restore or restore test is waiting or running. Wait for it to finish before deleting this backup.",
            ));
        }
        schedule::Pruned::InProgress => {
            return Err(conflict(
                "Kubeify is deleting this backup on schedule. Try again after it finishes.",
            ));
        }
        p => p == schedule::Pruned::Complete,
    };
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new("backup.delete", crate::backup::events::backup_target(&b))
                .metadata(json!({"backup_id": id, "complete": complete})),
        )
        .await?;
    let b = db::get_backup(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("backup", id))?;
    Ok(Json(backup_view(&state, b).await?))
}

/// Restore-tests a backup now (`backup:create`): restores it into a
/// throwaway container on the server it ran on and verifies it.
#[utoipa::path(
    post, path = "/api/v1/backups/{backup_id}/restore-test", tag = "backups", operation_id = "testBackupRestore",
    params(("backup_id" = Uuid, Path, description = "Backup ID")),
    responses(
        (status = 202, description = "Queued.", body = BackupView),
        (status = 409, description = "The backup did not succeed.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn restore_test(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<BackupView>), ApiError> {
    let b = load_backup(&state, &caller, id, Permission::BackupCreate).await?;
    if !matches!(b.status.as_str(), "succeeded" | "partial") || b.pruned_at.is_some() {
        return Err(conflict("Choose a completed, saved backup to test."));
    }
    if b.method == "snapshot" {
        return Err(conflict(
            "Snapshots stay in the cluster. To test a restore, choose a copy of the files instead.",
        ));
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::lock_for_restore(m.conn(), id).await? {
        return Err(conflict(
            "Kubeify is deleting this backup because its storage period ended.",
        ));
    }
    db::set_restore_test(m.conn(), id, "pending", None, None).await?;
    let q = state
        .queue
        .enqueue_in(
            m.conn(),
            &brestore::RestoreTestJob { backup_id: id },
            // Under the org's share of the `backup` class (DeepSeek final
            // F1): one org's tests never hold every slot.
            kubeify_db::queue::EnqueueOptions::new().fairness_key(crate::jobs::org_key(b.org_id)),
        )
        .await?;
    // The current test: its command is keyed by this job, so a re-test
    // on the same server runs again instead of returning the last result.
    db::set_restore_test_run(m.conn(), id, q.id().as_uuid()).await?;
    m.commit(
        AuditEntry::new(
            "backup.restore_test",
            crate::backup::events::backup_target(&b),
        )
        .metadata(json!({"backup_id": id})),
    )
    .await?;
    let b = db::get_backup(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("backup", id))?;
    Ok((StatusCode::ACCEPTED, Json(backup_view(&state, b).await?)))
}

// ============================================================= restores

/// Where to restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMode {
    /// Over the backed-up resource (type its name).
    Same,
    /// Into a new resource created for the restore: a database of the
    /// same engine and version, or (volume backups, Kubernetes
    /// environments) a new `volume` resource with its own claim.
    New,
    /// Into another existing resource, e.g. on another server or in
    /// another environment (type its name).
    Other,
}

/// The new resource of a `new` restore.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewTarget {
    /// Environment (same org).
    pub environment_id: Uuid,
    /// Name.
    pub name: String,
    /// Server (default: auto-placed).
    #[serde(default)]
    pub server_id: Option<Uuid>,
}

/// Restores a backup.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreRequest {
    /// `same`, `new` or `other`.
    pub mode: RestoreMode,
    /// `other`: the target resource.
    #[serde(default)]
    pub target_resource_id: Option<Uuid>,
    /// `new`: the database to create.
    #[serde(default)]
    pub new: Option<NewTarget>,
    /// `same`/`other`: the target resource's name (slug), typed by the user.
    #[serde(default)]
    pub confirm: Option<String>,
    /// Read from this destination (default: the best copy the target's
    /// server can read).
    #[serde(default)]
    pub destination_id: Option<Uuid>,
    /// Back the target up first (default true; `same`/`other` only).
    #[serde(default)]
    pub safety_backup: Option<bool>,
    /// Without a safety backup, volume and Redis targets lose their current
    /// data for good: type [`NO_SAFETY_BACKUP_PHRASE`] here to confirm.
    #[serde(default)]
    pub confirm_no_safety_backup: Option<String>,
    /// Volume backups: the target's volume (mount name) to overwrite
    /// (default: the backed-up volume's name; a `volume` resource has only
    /// its own). It must be one of the target's own volumes; the safety
    /// backup and the write both use it. In Kubernetes environments its
    /// claim must carry the target's ownership labels.
    #[serde(default)]
    pub target_volume: Option<String>,
}

/// The one volume (mount name) a volume restore backs up and overwrites
/// in `target` (final council Sol #3): `requested`, else the backed-up
/// volume's name; a `volume` resource's own volume; for apps and
/// databases one of the target's own (not shared) volumes. `None` for
/// database dumps.
fn restore_volume(
    b: &Backup,
    target: &Resource,
    requested: Option<&str>,
) -> Result<Option<String>, ApiError> {
    if b.source_kind != "volume" {
        if requested.is_some() {
            return Err(ApiError::invalid_field(
                "target_volume",
                "not_a_volume_backup",
                "Only backups of storage volumes let you choose where to restore the files.",
            ));
        }
        return Ok(None);
    }
    if target.kind == "volume" {
        return match requested {
            Some(v) if v != target.slug => Err(ApiError::invalid_field(
                "target_volume",
                "volume_unknown",
                format!(
                    "{} has only one storage volume. Restore the files there.",
                    target.slug
                ),
            )),
            _ => Ok(Some(target.slug.clone())),
        };
    }
    let mut names: Vec<String> =
        serde_json::from_value::<kubeify_core::deploy::spec::ResourceSpec>(target.spec.clone())
            .map(|s| {
                s.volumes
                    .into_iter()
                    .filter(|v| !v.shared)
                    .map(|v| v.name)
                    .collect()
            })
            .unwrap_or_default();
    if target.kind == "database" && !names.iter().any(|n| n == "data") {
        names.push("data".into());
    }
    let v = requested
        .map(str::to_owned)
        .or_else(|| b.volume.clone())
        .unwrap_or_else(|| "data".to_owned());
    if names.contains(&v) {
        Ok(Some(v))
    } else {
        Err(ApiError::invalid_field(
            "target_volume",
            "volume_unknown",
            if names.is_empty() {
                format!(
                    "{} has no storage volume of its own. Choose another resource.",
                    target.slug
                )
            } else {
                format!(
                    "Storage volume {v} doesn’t belong to {}. Choose one of these: {}",
                    target.slug,
                    names.join(", ")
                )
            },
        ))
    }
}

/// Typed to restore a volume or Redis backup over live data without a
/// safety backup (`confirm_no_safety_backup`).
pub const NO_SAFETY_BACKUP_PHRASE: &str = "no safety backup";

/// A restore.
#[derive(Debug, Serialize, ToSchema)]
pub struct RestoreView {
    /// ID.
    pub id: Uuid,
    /// The backup.
    pub backup_id: Uuid,
    /// Target resource.
    pub target_resource_id: Option<Uuid>,
    /// Target name.
    pub target_resource_name: String,
    /// `same`, `new`, `other`.
    pub mode: RestoreMode,
    /// Destination read from.
    pub destination_id: Option<Uuid>,
    /// `queued`, `running`, `succeeded`, `failed`, `cancelled`.
    pub status: String,
    /// Backup of the target taken first.
    pub safety_backup_id: Option<Uuid>,
    /// Why it failed.
    pub error: Option<String>,
    /// The durable job (progress: `GET /jobs/{id}`).
    pub job_id: Option<Uuid>,
    /// The agent command that verifies and writes the data (its log).
    pub agent_command_id: Option<Uuid>,
    /// Where it is: `prepare`, `safety_backup`, `restore`.
    pub steps: Vec<RestoreStepView>,
    /// A CSI snapshot restore that deleted the original claim and cannot
    /// complete the replacement yet (the cluster is unreachable, a claim
    /// that is not the snapshot's holds the name, or its workloads are not
    /// scaled back): why. It stays `running` (the target locked) and is
    /// retried; cancelling it needs `abandon_recovery=true`.
    pub recovery: Option<String>,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Restores.
#[derive(Debug, Serialize, ToSchema)]
pub struct RestoreList {
    /// Newest first.
    pub items: Vec<RestoreView>,
}

/// A step of a restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RestoreStepView {
    /// `prepare`, `safety_backup`, `restore`.
    pub key: String,
    /// Title.
    pub title: String,
    /// `pending`, `running`, `succeeded`, `failed`, `skipped`, `cancelled`.
    pub state: String,
}

/// The steps of a restore, from its recorded progress: the target is
/// prepared (a new database started), a safety backup of the data about to
/// be replaced is taken (not for `new`), then the agent verifies the whole
/// backup and writes it.
#[must_use]
pub fn restore_steps(r: &Restore) -> Vec<RestoreStepView> {
    let done = matches!(r.status.as_str(), "succeeded");
    let ended = matches!(r.status.as_str(), "failed" | "cancelled");
    let end_state = if r.status == "cancelled" {
        "cancelled"
    } else {
        "failed"
    };
    let restoring = r.agent_command_id.is_some();
    let safety_done = r.safety_backup_id.is_some();
    let past_prepare = restoring || safety_done || done;
    let st = |s: &str| s.to_owned();
    let prepare = if past_prepare {
        st("succeeded")
    } else if ended {
        st(end_state)
    } else if r.status == "running" {
        st("running")
    } else {
        st("pending")
    };
    let safety = if r.mode == "new" {
        st("skipped")
    } else if safety_done {
        st("succeeded")
    } else if restoring || done {
        st("skipped")
    } else if ended {
        if past_prepare {
            st(end_state)
        } else {
            st("skipped")
        }
    } else if r.status == "running" {
        st("running")
    } else {
        st("pending")
    };
    let restore = if done {
        st("succeeded")
    } else if ended {
        if restoring {
            st(end_state)
        } else {
            st("skipped")
        }
    } else if restoring {
        st("running")
    } else {
        st("pending")
    };
    vec![
        RestoreStepView {
            key: "prepare".into(),
            title: if r.mode == "new" {
                "Create and start the new resource".into()
            } else {
                "Prepare the destination".into()
            },
            state: prepare,
        },
        RestoreStepView {
            key: "safety_backup".into(),
            title: "Back up existing data".into(),
            state: safety,
        },
        RestoreStepView {
            key: "restore".into(),
            title: "Verify the backup and restore it".into(),
            state: restore,
        },
    ]
}

fn restore_view(r: Restore) -> RestoreView {
    let steps = restore_steps(&r);
    RestoreView {
        id: r.id,
        backup_id: r.backup_id,
        target_resource_id: r.target_resource_id,
        target_resource_name: r.target_resource_name,
        mode: match r.mode.as_str() {
            "new" => RestoreMode::New,
            "other" => RestoreMode::Other,
            _ => RestoreMode::Same,
        },
        destination_id: r.destination_id,
        status: r.status,
        safety_backup_id: r.safety_backup_id,
        error: r.error,
        job_id: r.job_id,
        agent_command_id: r.agent_command_id,
        steps,
        recovery: r.recovery,
        started_at: r.started_at,
        finished_at: r.finished_at,
        created_at: r.created_at,
    }
}

/// Restores a backup (`backup:restore` on the target and, for `other` and
/// `new`, also on the backup's own resource/environment; audited). Restoring
/// over existing data (`same`, `other`) requires typing the target's name
/// as `confirm` and takes a safety backup of it first unless
/// `safety_backup: false`. The agent verifies the backup completely
/// (manifest MAC, checksums, decryption) before it changes anything.
/// `new` creates a database (same engine and version; needs
/// `resource:create` and `deploy:create` in the environment) and restores
/// into it once it runs.
#[utoipa::path(
    post, path = "/api/v1/backups/{backup_id}/restore", tag = "backups", operation_id = "restoreBackup",
    params(("backup_id" = Uuid, Path, description = "Backup ID")),
    request_body = RestoreRequest,
    responses(
        (status = 202, description = "Queued.", body = RestoreView),
        (status = 409, description = "The backup is not restorable, the target is busy or of another kind.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation or target missing.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn restore_backup(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RestoreRequest>,
) -> Result<(StatusCode, Json<RestoreView>), ApiError> {
    let b = load_backup(&state, &caller, id, Permission::BackupRead).await?;
    // Copying a backup's data somewhere else (another or a new resource)
    // discloses it there: it needs `backup:restore` on the backup's own
    // scope too, not only on the target (a Viewer of production must not
    // restore production data into a staging database they administer).
    if !matches!(req.mode, RestoreMode::Same) {
        caller.authorize(Permission::BackupRestore, &backup_authz_target(&b))?;
    }
    if !matches!(b.status.as_str(), "succeeded" | "partial") || b.pruned_at.is_some() {
        return Err(conflict("Choose a completed, saved backup to restore."));
    }
    let target: Resource = match req.mode {
        RestoreMode::Same => {
            let rid = b.resource_id.ok_or_else(|| {
                conflict(
                    "The original resource was deleted. Restore to a new or different resource.",
                )
            })?;
            load_authorized(
                &state,
                &caller,
                ResourceId::from_uuid(rid),
                Permission::BackupRestore,
            )
            .await?
        }
        RestoreMode::Other => {
            let rid = req.target_resource_id.ok_or_else(|| {
                ApiError::invalid_field(
                    "target_resource_id",
                    "required",
                    "the resource to restore into",
                )
            })?;
            let t = load_authorized(
                &state,
                &caller,
                ResourceId::from_uuid(rid),
                Permission::BackupRestore,
            )
            .await?;
            if t.org_id.as_uuid() != b.org_id {
                return Err(not_found("resource", rid));
            }
            t
        }
        RestoreMode::New => {
            let nt = req.new.as_ref().ok_or_else(|| {
                ApiError::invalid_field("new", "required", "the database to create")
            })?;
            if b.source_kind == "database" {
                create_target_database(&state, &caller, &b, nt).await?
            } else {
                create_target_volume(&state, &caller, &b, nt).await?
            }
        }
    };
    // Snapshots restore within their namespace (the claim's data source
    // must be in the same namespace).
    if b.method == "snapshot" && target.environment_id.as_uuid() != b.environment_id {
        return Err(ApiError::invalid_field(
            "target_resource_id",
            "snapshot_other_namespace",
            "Restore this snapshot in its original environment. To restore elsewhere, use a copy of the files.",
        ));
    }
    let volume = restore_volume(&b, &target, req.target_volume.as_deref())?;
    if !matches!(req.mode, RestoreMode::New) {
        caller.authorize(Permission::BackupRestore, &resource_target(&target))?;
        // The typed name confirms the target; its message names the one
        // volume that is backed up and overwritten.
        if req.confirm.as_deref().unwrap_or("").trim() != target.slug {
            return Err(ApiError::invalid_field(
                "confirm",
                "confirmation_mismatch",
                match &volume {
                    Some(v) => format!(
                        "Type “{}” to back up and overwrite storage volume {v}.",
                        target.slug
                    ),
                    None => format!("Type “{}” to confirm.", target.slug),
                },
            ));
        }
        // A volume or Redis restore replaces the data in place: without a
        // safety backup nothing can bring it back (GLM R1 low 9).
        let unrecoverable =
            b.source_kind == "volume" || matches!(b.engine.as_deref(), Some("redis" | "valkey"));
        if req.safety_backup == Some(false)
            && unrecoverable
            && req.confirm_no_safety_backup.as_deref().map(str::trim)
                != Some(NO_SAFETY_BACKUP_PHRASE)
        {
            return Err(ApiError::invalid_field(
                "confirm_no_safety_backup",
                "required",
                format!(
                    "Without a safety backup, you can’t recover the current data in {}. Type “{NO_SAFETY_BACKUP_PHRASE}” to confirm.",
                    target.slug
                ),
            ));
        }
    }
    let r = Restore {
        id: Uuid::now_v7(),
        org_id: b.org_id,
        backup_id: b.id,
        target_resource_id: Some(target.id.as_uuid()),
        target_resource_name: target.slug.clone(),
        mode: match req.mode {
            RestoreMode::Same => "same",
            RestoreMode::New => "new",
            RestoreMode::Other => "other",
        }
        .into(),
        destination_id: req.destination_id,
        status: "queued".into(),
        safety_backup_id: None,
        error: None,
        job_id: None,
        agent_command_id: None,
        requested_by: caller.user_id().map(|u| u.as_uuid()),
        started_at: None,
        finished_at: None,
        created_at: OffsetDateTime::now_utc(),
        recovery: None,
    };
    let job = brestore::RestoreJob {
        restore_id: r.id,
        safety_backup: req.safety_backup.unwrap_or(true) && !matches!(req.mode, RestoreMode::New),
        target_volume: volume.clone(),
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Under the target's backup lock (backups take it too, DS F7).
    db::lock_resource_backups(m.conn(), target.id.as_uuid()).await?;
    if !db::active_restores(m.conn(), target.id.as_uuid())
        .await?
        .is_empty()
        || !db::active_backups(m.conn(), target.id.as_uuid())
            .await?
            .is_empty()
    {
        return Err(conflict(
            "Wait for the current backup or restore to finish.",
        ));
    }
    // Under the backup row's lock (retention takes it too): never queue a
    // restore of a backup that is being pruned.
    if !db::lock_for_restore(m.conn(), b.id).await? {
        return Err(conflict(
            "Kubeify is deleting this backup because its storage period ended.",
        ));
    }
    db::insert_restore(m.conn(), &r).await?;
    db::set_restore_target_volume(m.conn(), r.id, volume.as_deref()).await?;
    brestore::queue_restore(&state, m.conn(), &r, &job).await?;
    m.commit(
        AuditEntry::new("restore.create", resource_audit(&target)).metadata(json!({
            "restore_id": r.id, "backup_id": b.id, "mode": r.mode, "source_resource": b.resource_name,
            "backup_created_at": b.created_at.unix_timestamp(), "safety_backup": job.safety_backup,
            "target_volume": volume,
            "over_live_data": !matches!(req.mode, RestoreMode::New),
        })),
    )
    .await?;
    let r = db::get_restore(&state.pool, r.id)
        .await?
        .ok_or_else(|| not_found("restore", r.id))?;
    Ok((StatusCode::ACCEPTED, Json(restore_view(r))))
}

/// A new `volume` resource for a volume restore (Kubernetes environments:
/// the restore creates its claim). Snapshots restore within their own
/// environment.
async fn create_target_volume(
    state: &AppState,
    caller: &Caller,
    b: &Backup,
    nt: &NewTarget,
) -> Result<Resource, ApiError> {
    let env = EnvironmentId::from_uuid(nt.environment_id);
    if crate::backup::kube::site(state, env)
        .await
        .map_err(conflict)?
        .is_none()
    {
        return Err(ApiError::invalid_field(
            "mode",
            "unsupported",
            "Only Kubernetes can restore files to new storage. Choose an existing resource instead.",
        ));
    }
    if b.method == "snapshot" && nt.environment_id != b.environment_id {
        return Err(ApiError::invalid_field(
            "new.environment_id",
            "snapshot_other_namespace",
            "Restore this snapshot in its original environment.",
        ));
    }
    let env_row = kubeify_db::tenancy::get_environment(&state.pool, env)
        .await?
        .ok_or_else(|| not_found("environment", nt.environment_id))?;
    if env_row.org_id.as_uuid() != b.org_id {
        return Err(not_found("environment", nt.environment_id));
    }
    // Authorized before anything is created: a refusal must leave no
    // resource behind.
    caller.authorize(
        Permission::BackupRestore,
        &super::common::environment_target(&env_row),
    )?;
    let req: super::resources::CreateResourceRequest = serde_json::from_value(json!({
        "name": nt.name,
        "kind": "volume",
    }))
    .map_err(|e| ApiError::invalid_field("new", "invalid", e.to_string()))?;
    let (_, Json(view)) = super::resources::create_resource(
        State(state.clone()),
        caller.clone(),
        ApiPath(nt.environment_id),
        ApiJson(req),
    )
    .await?;
    let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(view.id))
        .await?
        .ok_or_else(|| not_found("resource", view.id))?;
    caller.authorize(Permission::BackupRestore, &resource_target(&r))?;
    Ok(r)
}

async fn create_target_database(
    state: &AppState,
    caller: &Caller,
    b: &Backup,
    nt: &NewTarget,
) -> Result<Resource, ApiError> {
    let source = b
        .resource_id
        .ok_or_else(|| conflict("The original database settings are missing."))?;
    let settings = kubeify_db::ops::get_database(&state.pool, source)
        .await?
        .ok_or_else(|| conflict("The original database settings are missing."))?;
    let engine = kubeify_core::ops::database::Engine::parse(&settings.engine)
        .ok_or_else(|| conflict("Choose a supported database type."))?;
    let env = kubeify_db::tenancy::get_environment(
        &state.pool,
        EnvironmentId::from_uuid(nt.environment_id),
    )
    .await?
    .ok_or_else(|| not_found("environment", nt.environment_id))?;
    if env.org_id.as_uuid() != b.org_id {
        return Err(not_found("environment", nt.environment_id));
    }
    // Authorized before the database is created and deployed: a refusal
    // must leave nothing behind.
    caller.authorize(
        Permission::BackupRestore,
        &super::common::environment_target(&env),
    )?;
    let req: super::databases::CreateDatabaseRequest = serde_json::from_value(json!({
        "name": nt.name,
        "engine": engine,
        "version": settings.version,
        "placement": {"server_id": nt.server_id},
        "deploy": true,
    }))
    .map_err(|e| ApiError::invalid_field("new", "invalid", e.to_string()))?;
    let (_, Json(view)) = super::databases::create_database(
        State(state.clone()),
        caller.clone(),
        ApiPath(nt.environment_id),
        ApiJson(req),
    )
    .await?;
    let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(view.id))
        .await?
        .ok_or_else(|| not_found("resource", view.id))?;
    caller.authorize(Permission::BackupRestore, &resource_target(&r))?;
    Ok(r)
}

/// Restores of a backup (`backup:read`).
#[utoipa::path(
    get, path = "/api/v1/backups/{backup_id}/restores", tag = "backups", operation_id = "listBackupRestores",
    params(("backup_id" = Uuid, Path, description = "Backup ID")),
    responses((status = 200, description = "Restores.", body = RestoreList)),
)]
pub async fn list_backup_restores(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<RestoreList>, ApiError> {
    let b = load_backup(&state, &caller, id, Permission::BackupRead).await?;
    let items = db::list_restores(&state.pool, b.org_id, Some(id), None, 100)
        .await?
        .into_iter()
        .map(restore_view)
        .collect();
    Ok(Json(RestoreList { items }))
}

/// Restores into a resource (`backup:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/restores", tag = "backups", operation_id = "listResourceRestores",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses((status = 200, description = "Restores.", body = RestoreList)),
)]
pub async fn list_resource_restores(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<RestoreList>, ApiError> {
    let r = load_backupable(&state, &caller, resource_id, Permission::BackupRead).await?;
    let items = db::list_restores(
        &state.pool,
        r.org_id.as_uuid(),
        None,
        Some(r.id.as_uuid()),
        100,
    )
    .await?
    .into_iter()
    .map(restore_view)
    .collect();
    Ok(Json(RestoreList { items }))
}

/// A restore (`backup:read` on its backup).
#[utoipa::path(
    get, path = "/api/v1/backup-restores/{restore_id}", tag = "backups", operation_id = "getBackupRestore",
    params(("restore_id" = Uuid, Path, description = "Restore ID")),
    responses((status = 200, description = "The restore.", body = RestoreView)),
)]
pub async fn get_restore(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<RestoreView>, ApiError> {
    let r = db::get_restore(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("restore", id))?;
    load_backup(&state, &caller, r.backup_id, Permission::BackupRead)
        .await
        .map_err(|_| not_found("restore", id))?;
    Ok(Json(restore_view(r)))
}

/// Cancels a queued or running backup (`backup:create`; audited). A
/// running backup stops on the agent and ends `cancelled`.
#[utoipa::path(
    post, path = "/api/v1/backups/{backup_id}/cancel", tag = "backups", operation_id = "cancelBackup",
    params(("backup_id" = Uuid, Path, description = "Backup ID")),
    responses(
        (status = 202, description = "Cancelled, or cancellation requested from the running backup.", body = BackupView),
        (status = 409, description = "The backup already finished.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cancel_backup(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<BackupView>), ApiError> {
    let b = load_backup(&state, &caller, id, Permission::BackupCreate).await?;
    if !matches!(b.status.as_str(), "queued" | "running") {
        return Err(conflict("The backup has already finished."));
    }
    let outcome = match b.job_id {
        Some(job) => Some(
            state
                .queue
                .cancel(
                    kubeify_core::JobId::from_uuid(job),
                    Some("Cancelled through the API."),
                )
                .await?,
        ),
        None => None,
    };
    // Never picked up (or its job is gone): finish it here.
    if !matches!(outcome, Some(kubeify_db::queue::CancelOutcome::Requested)) {
        let _ = run::finish(&state, &b, Err("cancelled".into())).await;
    }
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new("backup.cancel", crate::backup::events::backup_target(&b))
                .metadata(json!({ "backup_id": id })),
        )
        .await?;
    let b = db::get_backup(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("backup", id))?;
    Ok((StatusCode::ACCEPTED, Json(backup_view(&state, b).await?)))
}

/// Cancelling a restore.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CancelRestoreQuery {
    /// Give up on a restore pending recovery (`recovery` set): it is
    /// finished as failed and the target unlocked without the restored
    /// claim (audited as `restore.recovery_abandoned`).
    #[serde(default)]
    pub abandon_recovery: bool,
}

/// Cancels a restore (`backup:restore` on the target; audited). A queued
/// restore ends at once; a running one stops on the agent only while it
/// downloads and verifies — once it writes to the target it finishes (a
/// half-written target is worse), and its result says which happened. A
/// CSI snapshot restore pending recovery (`recovery`) is refused
/// (`409`, `reason: restore_recovering`) unless `abandon_recovery=true`.
#[utoipa::path(
    post, path = "/api/v1/backup-restores/{restore_id}/cancel", tag = "backups", operation_id = "cancelBackupRestore",
    params(("restore_id" = Uuid, Path, description = "Restore ID"), CancelRestoreQuery),
    responses(
        (status = 202, description = "Cancelled, cancellation requested from the running restore, or its recovery abandoned.", body = RestoreView),
        (status = 409, description = "The restore already finished, or it is pending recovery (`reason: restore_recovering`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cancel_restore(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<CancelRestoreQuery>,
) -> Result<(StatusCode, Json<RestoreView>), ApiError> {
    let r = db::get_restore(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("restore", id))?;
    let b = load_backup(&state, &caller, r.backup_id, Permission::BackupRead)
        .await
        .map_err(|_| not_found("restore", id))?;
    let target = match r.target_resource_id {
        Some(t) => kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(t)).await?,
        None => None,
    };
    match &target {
        Some(t) => caller.authorize(Permission::BackupRestore, &resource_target(t))?,
        None => caller.authorize(Permission::BackupRestore, &backup_authz_target(&b))?,
    }
    if !matches!(r.status.as_str(), "queued" | "running") {
        return Err(conflict("The restore has already finished."));
    }
    let audit_target = match &target {
        Some(t) => resource_audit(t),
        None => crate::backup::events::backup_target(&b),
    };
    // Its original claim is gone and the replacement is not complete
    // (final council round 2, Sol #3): cancelling would let the workloads
    // come back without their data. Only an explicit, audited abandon.
    if let Some(p) = crate::backup::restore::recovery_of(&state, id).await? {
        if !q.abandon_recovery {
            return Err(ApiError::new(
                kubeify_core::ErrorCode::Conflict,
                format!(
                    "The original storage was deleted. You can’t cancel while Kubeify recreates it from the snapshot ({}). To unlock the resource without restoring its storage, cancel with abandon_recovery=true.",
                    p.reason
                ),
            )
            .with_extension(
                "reason",
                serde_json::Value::String("restore_recovering".into()),
            ));
        }
        if crate::backup::restore::abandon_recovery(&state, &r)
            .await?
            .is_some()
        {
            Mutation::begin(&state.pool, &caller)
                .await?
                .commit(
                    AuditEntry::new("restore.recovery_abandoned", audit_target).metadata(json!({
                        "restore_id": id, "backup_id": b.id, "reason": p.reason,
                        "attempts": p.attempts,
                    })),
                )
                .await?;
            let r = db::get_restore(&state.pool, id)
                .await?
                .ok_or_else(|| not_found("restore", id))?;
            return Ok((StatusCode::ACCEPTED, Json(restore_view(r))));
        }
    }
    let outcome = match r.job_id {
        Some(job) => Some(
            state
                .queue
                .cancel(
                    kubeify_core::JobId::from_uuid(job),
                    Some("Cancelled through the API."),
                )
                .await?,
        ),
        None => None,
    };
    // No job to stop. A command an earlier attempt left running (the
    // agent may be writing the target) is asked to stop instead and the
    // scheduler's sweep finishes the row from its answer (DS 7–8 N12).
    if !matches!(outcome, Some(kubeify_db::queue::CancelOutcome::Requested))
        && !crate::backup::restore::cancel_orphaned(&state, &r).await?
    {
        db::finish_restore(
            &state.pool,
            id,
            "cancelled",
            Some("Cancelled before starting."),
        )
        .await?;
    }
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new("restore.cancel", audit_target)
                .metadata(json!({ "restore_id": id, "backup_id": b.id })),
        )
        .await?;
    let r = db::get_restore(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("restore", id))?;
    Ok((StatusCode::ACCEPTED, Json(restore_view(r))))
}

#[cfg(test)]
mod restore_step_tests {
    use super::*;

    fn r(status: &str, mode: &str, safety: bool, cmd: bool) -> Restore {
        Restore {
            id: Uuid::nil(),
            org_id: Uuid::nil(),
            backup_id: Uuid::nil(),
            target_resource_id: None,
            target_resource_name: String::new(),
            mode: mode.into(),
            destination_id: None,
            status: status.into(),
            safety_backup_id: safety.then(Uuid::nil),
            error: None,
            job_id: None,
            agent_command_id: cmd.then(Uuid::nil),
            requested_by: None,
            started_at: None,
            finished_at: None,
            created_at: OffsetDateTime::now_utc(),
            recovery: None,
        }
    }

    fn states(r: &Restore) -> Vec<String> {
        restore_steps(r).into_iter().map(|s| s.state).collect()
    }

    #[test]
    fn steps_follow_the_recorded_progress() {
        assert_eq!(states(&r("queued", "same", false, false)), ["pending"; 3]);
        assert_eq!(
            states(&r("running", "same", false, false)),
            ["running", "running", "pending"]
        );
        assert_eq!(
            states(&r("running", "same", true, true)),
            ["succeeded", "succeeded", "running"]
        );
        assert_eq!(
            states(&r("succeeded", "new", false, true)),
            ["succeeded", "skipped", "succeeded"]
        );
        assert_eq!(
            states(&r("failed", "same", true, true)),
            ["succeeded", "succeeded", "failed"]
        );
        assert_eq!(
            states(&r("failed", "same", false, false)),
            ["failed", "skipped", "skipped"]
        );
    }
}
