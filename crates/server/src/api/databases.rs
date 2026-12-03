//! One-click databases: Postgres, MySQL, MariaDB, MongoDB, Redis, Valkey.
//!
//! A database is a resource of kind `database` (deployed, restarted,
//! stopped, deleted like any resource) whose container spec, credentials
//! and connection strings Kubeify generates. Other resources reach it by
//! its slug on the environment network and reference its connection string
//! as `${{ <slug>.DATABASE_URL }}`.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::Permission;
use kubeify_core::deploy::Trigger;
use kubeify_core::deploy::spec::{Limits, Placement, ResourceKind, ResourceSpec};
use kubeify_core::ops::database::{self as catalogue, BackupHook, Engine};
use kubeify_core::{EnvironmentId, Error as CoreError, ResourceId};
use kubeify_db::deploy::{self as ddb, Resource};
use kubeify_db::ops as db;
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::{Fields, check_confirm, conflict_on_unique, load_environment, name_and_slug};
use super::resources::{load_authorized, load_resource, resource_target};
use crate::actor::Caller;
use crate::audit::{AuditEntry, Mutation, record_secret_read};
use crate::deploy::ops::{self as deploy_ops, resource_audit};
use crate::deploy::placement;
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::ops::databases as dbs;
use crate::state::AppState;

/// A version in the catalogue.
#[derive(Debug, Serialize, ToSchema)]
pub struct CatalogueVersion {
    /// Version key.
    pub version: String,
    /// Image, pinned by digest.
    pub image: String,
    /// The default.
    pub default: bool,
}

/// An engine in the catalogue.
#[derive(Debug, Serialize, ToSchema)]
pub struct CatalogueEngine {
    /// Engine.
    pub engine: Engine,
    /// Display name.
    pub label: String,
    /// Port.
    pub port: u16,
    /// Versions, newest first.
    pub versions: Vec<CatalogueVersion>,
    /// How Phase 7 backups will dump it.
    pub backup_method: String,
}

/// The curated catalogue.
#[derive(Debug, Serialize, ToSchema)]
pub struct Catalogue {
    /// Engines.
    pub engines: Vec<CatalogueEngine>,
}

/// The database engines and versions Kubeify can create (any signed-in
/// user).
#[utoipa::path(
    get, path = "/api/v1/databases/catalogue", tag = "databases", operation_id = "databaseCatalogue",
    responses((status = 200, description = "Engines and versions.", body = Catalogue)),
)]
pub async fn catalogue_view(_caller: Caller) -> Json<Catalogue> {
    Json(Catalogue {
        engines: Engine::ALL
            .iter()
            .map(|e| CatalogueEngine {
                engine: *e,
                label: e.label().to_owned(),
                port: e.port(),
                backup_method: catalogue::backup_hook(*e).method.to_owned(),
                versions: catalogue::CATALOGUE
                    .iter()
                    .filter(|v| v.engine == *e)
                    .map(|v| CatalogueVersion {
                        version: v.version.to_owned(),
                        image: v.image.to_owned(),
                        default: v.default,
                    })
                    .collect(),
            })
            .collect(),
    })
}

/// Connection information.
#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionInfo {
    /// Host other resources of the environment use (the slug).
    pub host: String,
    /// Port.
    pub port: u16,
    /// User (empty for Redis/Valkey).
    pub user: String,
    /// Database name (empty for Redis/Valkey).
    pub database: String,
    /// Password: `****` unless revealed (`env:read_secret`).
    pub password: String,
    /// Internal connection string (password masked unless revealed).
    pub url: String,
    /// How other resources reference it.
    pub reference: String,
    /// Public address and port while exposed.
    pub public_host: Option<String>,
    /// Public port while exposed.
    pub public_port: Option<i32>,
    /// Public connection string while exposed (masked unless revealed).
    pub public_url: Option<String>,
}

/// Backups (Phase 7).
#[derive(Debug, Serialize, ToSchema)]
pub struct BackupInfo {
    /// Not configurable yet.
    pub available: bool,
    /// What a backup will run.
    pub hook: BackupHook,
}

/// A database.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseView {
    /// Resource ID (use the resource endpoints to deploy, restart, stop,
    /// start, delete, see logs and containers).
    pub id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Name.
    pub name: String,
    /// Slug (its host name on the environment network).
    pub slug: String,
    /// Engine.
    pub engine: Engine,
    /// Version.
    pub version: String,
    /// Image.
    pub image: String,
    /// Server.
    pub server_id: Option<Uuid>,
    /// Published on the server's public address.
    pub public: bool,
    /// Status (`running`, `degraded`, `stopped`, `failed`) when reported.
    pub status: Option<String>,
    /// Connection information.
    pub connection: ConnectionInfo,
    /// Backups.
    pub backup: BackupInfo,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// The loud warning shown when a database is published.
pub const PUBLIC_WARNING: &str = "This database now accepts connections from the internet on the server's public address. Anyone who learns the password can read and change its data. Use a strong password, restrict the firewall to known addresses if you can, and turn public access off when you no longer need it.";

async fn view(state: &AppState, r: &Resource, reveal: bool) -> Result<DatabaseView, ApiError> {
    let (s, engine) = dbs::settings(state, r).await?.ok_or_else(|| {
        ApiError::from(CoreError::NotFound {
            kind: "database",
            id: r.id.to_string(),
        })
    })?;
    let creds = dbs::current_credentials(state, engine, r.id).await?;
    let host = r.slug.clone();
    let port = engine.port();
    let (url, password) = if reveal {
        (
            catalogue::connection_url(engine, &host, port, &creds),
            creds.password.clone(),
        )
    } else {
        (
            catalogue::masked_url(engine, &host, port, &creds),
            "****".to_owned(),
        )
    };
    let ports = ddb::resource_ports(&state.pool, r.id).await?;
    let public_port = ports
        .iter()
        .find(|p| p.container_port == i32::from(port))
        .map(|p| p.host_port);
    let (public_host, public_url) = match (s.public, public_port, r.server_id) {
        (true, Some(hp), Some(server)) => {
            let addr = dbs::server_address(state, server).await;
            let p = u16::try_from(hp).unwrap_or(0);
            let u = if reveal {
                catalogue::connection_url(engine, &addr, p, &creds)
            } else {
                catalogue::masked_url(engine, &addr, p, &creds)
            };
            (Some(addr), Some(u))
        }
        _ => (None, None),
    };
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone()).unwrap_or_default();
    Ok(DatabaseView {
        id: r.id.as_uuid(),
        environment_id: r.environment_id.as_uuid(),
        name: r.name.clone(),
        slug: r.slug.clone(),
        engine,
        version: s.version,
        image: spec.image().unwrap_or_default().to_owned(),
        server_id: r.server_id.map(|s| s.as_uuid()),
        public: s.public,
        status: r
            .status
            .as_ref()
            .and_then(|v| v["state"].as_str())
            .map(str::to_owned),
        connection: ConnectionInfo {
            reference: format!("${{{{ {}.{} }}}}", r.slug, catalogue::URL_VARIABLE),
            host,
            port,
            user: creds.user.clone(),
            database: creds.database.clone(),
            password,
            url,
            public_host,
            public_port: if s.public { public_port } else { None },
            public_url,
        },
        backup: BackupInfo {
            available: false,
            hook: catalogue::backup_hook(engine),
        },
        created_at: r.created_at,
    })
}

/// Create a database.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDatabaseRequest {
    /// Display name.
    pub name: String,
    /// Slug (its host name for other resources; derived from the name).
    #[serde(default)]
    pub slug: Option<String>,
    /// Engine.
    pub engine: Engine,
    /// Version from the catalogue (default: the engine's default).
    #[serde(default)]
    pub version: Option<String>,
    /// Placement (default: automatic).
    #[serde(default)]
    pub placement: Placement,
    /// CPU and memory limits.
    #[serde(default)]
    pub limits: Limits,
    /// Deploy right away (default true).
    #[serde(default = "yes")]
    pub deploy: bool,
}

const fn yes() -> bool {
    true
}

/// Creates a database (`resource:create`): generated credentials stored as
/// encrypted variables of the resource, a private data volume, a health
/// check, never public. Deploys it unless `deploy` is false.
#[utoipa::path(
    post, path = "/api/v1/environments/{environment_id}/databases", tag = "databases", operation_id = "createDatabase",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = CreateDatabaseRequest,
    responses(
        (status = 201, description = "Created (and deploying).", body = DatabaseView),
        (status = 403, description = "Missing resource:create.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken or no server available.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (unknown version, ...).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_database(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateDatabaseRequest>,
) -> Result<(StatusCode, Json<DatabaseView>), ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(
        Permission::ResourceCreate,
        &super::common::environment_target(&env),
    )?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(&mut fields, &req.name, req.slug.as_deref());
    if let Some(s) = &slug
        && kubeify_core::deploy::spec::RESERVED_RESOURCE_SLUGS.contains(&s.as_str())
    {
        fields.push(
            "slug",
            "name_reserved",
            format!("'{s}' is reserved for variable references"),
        );
    }
    let version = catalogue::lookup(req.engine, req.version.as_deref());
    if version.is_none() {
        fields.push(
            "version",
            "version_unknown",
            "not in the catalogue (GET /databases/catalogue)",
        );
    }
    if let Err(e) = kubeify_core::node::validate_labels(&req.placement.labels) {
        fields.push("placement/labels", "label_invalid", e.to_string());
    }
    let spec = version.map(|v| catalogue::spec(v, req.limits, None));
    if let Some(s) = &spec {
        for e in s.validate(ResourceKind::Database, "spec") {
            let field = if e.field.starts_with("spec/limits") {
                e.field.replacen("spec/", "", 1)
            } else {
                e.field
            };
            fields.push(&field, &e.code, e.message);
        }
    }
    fields.finish()?;
    let (Some(name), Some(slug), Some(version), Some(spec)) = (name, slug, version, spec) else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let id = ResourceId::generate();
    let spec_json =
        serde_json::to_value(&spec).map_err(|e| ApiError::from(CoreError::internal(e)))?;
    let placement_json =
        serde_json::to_value(&req.placement).map_err(|e| ApiError::from(CoreError::internal(e)))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    crate::deploy::controls::quota::enforce_subject(
        m.conn(),
        &crate::deploy::controls::quota::Subject {
            id,
            project_id: env.project_id,
            environment_id: env.id,
            kind: Some(ResourceKind::Database),
            spec: &spec,
            running: false,
        },
    )
    .await?;
    let server = placement::pick(m.conn(), &req.placement, &spec).await?;
    let r = ddb::insert_resource(
        m.conn(),
        &ddb::NewResource {
            id,
            org_id: env.org_id,
            project_id: env.project_id,
            environment_id: env.id,
            kind: ResourceKind::Database,
            slug: slug.as_str(),
            name: name.as_str(),
            description: &format!("{} {}", req.engine.label(), version.version),
            server_id: Some(server),
            placement: &placement_json,
            spec: &spec_json,
            created_by: caller.user_id(),
        },
    )
    .await
    .map_err(|e| conflict_on_unique(e, "resource", slug.as_str()))?;
    placement::sync_ports(m.conn(), r.id, Some(server), &spec).await?;
    db::insert_database(
        m.conn(),
        r.id.as_uuid(),
        req.engine.as_str(),
        version.version,
    )
    .await?;
    let creds = dbs::credentials(req.engine, slug.as_str());
    let vars = catalogue::variables(req.engine, slug.as_str(), &creds);
    dbs::store_variables(&state, m.conn(), &r, &vars, caller.user_id(), &caller.label).await?;
    m.commit(
        AuditEntry::new("database.create", resource_audit(&r)).metadata(json!({
            "engine": req.engine, "version": version.version, "image": version.image,
            "server_id": server, "public": false,
        })),
    )
    .await?;
    if req.deploy {
        let project = tenancy::get_project(&state.pool, r.project_id)
            .await?
            .ok_or_else(|| {
                ApiError::from(CoreError::NotFound {
                    kind: "project",
                    id: r.project_id.to_string(),
                })
            })?;
        let r2 = ddb::get_resource(&state.pool, id).await?.ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "resource",
                id: id.to_string(),
            })
        })?;
        deploy_ops::start(
            &state,
            &caller,
            &r2,
            &project,
            &env,
            deploy_ops::Request {
                idempotency_key: Some(format!("database-create:{id}")),
                ..deploy_ops::Request::new(Trigger::Deploy)
            },
        )
        .await?;
    }
    let r = ddb::get_resource(&state.pool, id).await?.ok_or_else(|| {
        ApiError::from(CoreError::NotFound {
            kind: "resource",
            id: id.to_string(),
        })
    })?;
    Ok((StatusCode::CREATED, Json(view(&state, &r, false).await?)))
}

/// Databases of an environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseList {
    /// Databases.
    pub items: Vec<DatabaseView>,
}

/// Databases of an environment the caller can see (`resource:read`
/// each; passwords masked).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/databases", tag = "databases", operation_id = "listDatabases",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses((status = 200, description = "Databases.", body = DatabaseList)),
)]
pub async fn list_databases(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<DatabaseList>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    let mut items = Vec::new();
    for s in db::list_databases(&state.pool, env.id.as_uuid()).await? {
        let Some(r) = ddb::get_resource(&state.pool, ResourceId::from_uuid(s.resource_id)).await?
        else {
            continue;
        };
        if caller
            .authorize(Permission::ResourceRead, &resource_target(&r))
            .is_ok()
        {
            items.push(view(&state, &r, false).await?);
        }
    }
    Ok(Json(DatabaseList { items }))
}

async fn load_database(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<Resource, ApiError> {
    let r = load_authorized(state, caller, ResourceId::from_uuid(id), permission).await?;
    if r.kind != ResourceKind::Database.as_str() {
        return Err(CoreError::NotFound {
            kind: "database",
            id: id.to_string(),
        }
        .into());
    }
    Ok(r)
}

/// A database (`resource:read`; password masked).
#[utoipa::path(
    get, path = "/api/v1/databases/{resource_id}", tag = "databases", operation_id = "getDatabase",
    params(("resource_id" = Uuid, Path, description = "Database (resource) ID")),
    responses(
        (status = 200, description = "The database.", body = DatabaseView),
        (status = 404, description = "No such database (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_database(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<DatabaseView>, ApiError> {
    let r = load_database(&state, &caller, resource_id, Permission::ResourceRead).await?;
    Ok(Json(view(&state, &r, false).await?))
}

/// The database with its password and connection strings in clear
/// (`env:read_secret`; audited as a secret read).
#[utoipa::path(
    post, path = "/api/v1/databases/{resource_id}/connection/reveal", tag = "databases", operation_id = "revealDatabaseConnection",
    params(("resource_id" = Uuid, Path, description = "Database (resource) ID")),
    responses(
        (status = 200, description = "Revealed.", body = DatabaseView),
        (status = 403, description = "Missing env:read_secret.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reveal_connection(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<DatabaseView>, ApiError> {
    let r = load_database(&state, &caller, resource_id, Permission::EnvReadSecret).await?;
    let v = view(&state, &r, true).await?;
    record_secret_read(
        &state.pool,
        &caller,
        resource_audit(&r),
        "database connection",
    )
    .await?;
    Ok(Json(v))
}

/// Change public exposure.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExposureRequest {
    /// Publish on the server's public address.
    pub public: bool,
    /// Host port (default: one from the server's port range).
    #[serde(default)]
    pub host_port: Option<u16>,
    /// To publish: the database's slug, typed to confirm.
    #[serde(default)]
    pub confirm: Option<String>,
}

/// Result of an exposure change.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExposureResult {
    /// The database.
    pub database: DatabaseView,
    /// The deployment applying it (absent in a protected environment: see
    /// `deployment_request_id`).
    pub deployment_id: Option<Uuid>,
    /// Protected environment: the deployment request waiting for approval.
    pub deployment_request_id: Option<Uuid>,
    /// Shown when public.
    pub warning: Option<String>,
}

/// The exposure state before a change.
struct Before {
    spec: serde_json::Value,
    ports: Vec<ddb::PortAllocation>,
    public: bool,
    public_url: Option<zeroize::Zeroizing<String>>,
}

/// Puts a database's exposure back as it was (the deploy applying a change
/// was refused).
async fn restore_exposure(
    state: &AppState,
    r: &Resource,
    version: &str,
    before: Before,
) -> Result<(), ApiError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    ddb::set_spec(&mut *tx, r.id, &before.spec).await?;
    if let Some(server) = r.server_id {
        ddb::lock_server_ports(&mut tx, server).await?;
    }
    ddb::release_ports(&mut tx, r.id).await?;
    for p in &before.ports {
        ddb::allocate_port(
            &mut tx,
            p.server_id,
            &p.protocol,
            p.host_port,
            r.id,
            p.container_port,
        )
        .await?;
    }
    db::update_database(&mut *tx, r.id.as_uuid(), version, before.public).await?;
    dbs::set_public_url(
        state,
        &mut tx,
        r,
        before.public_url.as_ref().map(|u| u.as_str()),
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(())
}

/// Publishes the database on its server's public address (or takes it off
/// again) — `resource:update` and `deploy:create`; audited. Off by default.
/// Publishing needs the slug in `confirm` and answers with a warning. The
/// change redeploys the database (it restarts: stop, then start) and the
/// host firewall follows the published port. A refused deploy (one in
/// flight, a freeze window, policy, quota) leaves the exposure unchanged;
/// in a protected environment the change is stored with the deployment
/// request that applies it.
#[utoipa::path(
    put, path = "/api/v1/databases/{resource_id}/exposure", tag = "databases", operation_id = "setDatabaseExposure",
    params(("resource_id" = Uuid, Path, description = "Database (resource) ID")),
    request_body = ExposureRequest,
    responses(
        (status = 200, description = "Applied (deploying).", body = ExposureResult),
        (status = 403, description = "Missing permissions.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A deployment is in progress or the port is taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Missing confirmation.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Refused by a deploy control (`reason`: `frozen`, …); nothing changed.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_exposure(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ExposureRequest>,
) -> Result<Json<ExposureResult>, ApiError> {
    let r = load_database(&state, &caller, resource_id, Permission::ResourceUpdate).await?;
    caller.authorize(Permission::DeployCreate, &resource_target(&r))?;
    if req.public {
        check_confirm(req.confirm.as_deref().unwrap_or(""), &r.slug)?;
    }
    let (s, engine) = dbs::settings(&state, &r).await?.ok_or_else(|| {
        ApiError::from(CoreError::NotFound {
            kind: "database",
            id: r.id.to_string(),
        })
    })?;
    let mut spec: ResourceSpec = serde_json::from_value(r.spec.clone())
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
    for p in &mut spec.ports {
        if p.container_port == engine.port() {
            p.publish = req.public.then_some(kubeify_core::deploy::spec::Publish {
                host_port: req.host_port,
            });
        }
    }
    let spec_json =
        serde_json::to_value(&spec).map_err(|e| ApiError::from(CoreError::internal(e)))?;
    // Refuse before changing anything while a deployment is in flight (the
    // deploy below would be refused, leaving the change unapplied).
    if let Some(active) = ddb::active_deployment(&state.pool, r.id).await? {
        return Err(CoreError::Conflict(format!(
            "deployment #{} is still {}; wait for it or cancel it",
            active.number, active.state
        ))
        .into());
    }
    // What to restore if the deploy is refused after the change is stored.
    let before = Before {
        spec: r.spec.clone(),
        ports: ddb::resource_ports(&state.pool, r.id).await?,
        public: s.public,
        public_url: dbs::public_url(&state, &r).await?,
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    ddb::set_spec(&mut *tx, r.id, &spec_json).await?;
    placement::sync_ports(&mut tx, r.id, r.server_id, &spec).await?;
    db::update_database(&mut *tx, r.id.as_uuid(), &s.version, req.public).await?;
    // The public connection string follows the allocation.
    let public_url = if req.public {
        let ports = ddb::resource_ports(&mut *tx, r.id).await?;
        match (
            ports
                .iter()
                .find(|p| p.container_port == i32::from(engine.port())),
            r.server_id,
        ) {
            (Some(p), Some(server)) => {
                let creds = dbs::current_credentials(&state, engine, r.id).await?;
                let addr = dbs::server_address(&state, server).await;
                Some(catalogue::connection_url(
                    engine,
                    &addr,
                    u16::try_from(p.host_port).unwrap_or(0),
                    &creds,
                ))
            }
            _ => None,
        }
    } else {
        None
    };
    dbs::set_public_url(&state, &mut tx, &r, public_url.as_deref()).await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    let original = r;
    let r = load_resource(&state, &caller, original.id, false).await?;
    let project = tenancy::get_project(&state.pool, r.project_id)
        .await?
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "project",
                id: r.project_id.to_string(),
            })
        })?;
    let env = tenancy::get_environment(&state.pool, r.environment_id)
        .await?
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "environment",
                id: r.environment_id.to_string(),
            })
        })?;
    let outcome = match deploy_ops::start(
        &state,
        &caller,
        &r,
        &project,
        &env,
        deploy_ops::Request::new(Trigger::Deploy),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            // Refused (deploy in flight, freeze, policy, quota, …): undo
            // the change so the stored exposure matches what runs.
            restore_exposure(&state, &original, &s.version, before).await?;
            return Err(e);
        }
    };
    let mut audit = AuditEntry::new(
        if req.public {
            "database.expose"
        } else {
            "database.unexpose"
        },
        resource_audit(&r),
    )
    .diff(
        Some(&json!({"public": s.public})),
        Some(&json!({"public": req.public, "host_port": req.host_port})),
    );
    if let deploy_ops::Outcome::AwaitingApproval { request, .. } = &outcome {
        audit = audit.metadata(json!({"deployment_request_id": request.id}));
    }
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(audit)
        .await?;
    let (deployment_id, deployment_request_id) = match &outcome {
        deploy_ops::Outcome::Queued { deployment, .. } => (Some(deployment.id.as_uuid()), None),
        deploy_ops::Outcome::AwaitingApproval { request, .. } => (None, Some(request.id)),
    };
    Ok(Json(ExposureResult {
        database: view(&state, &r, false).await?,
        deployment_id,
        deployment_request_id,
        warning: req.public.then(|| PUBLIC_WARNING.to_owned()),
    }))
}
