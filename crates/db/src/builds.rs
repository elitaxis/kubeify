//! Builds data access (Phase 3): Git credentials, pinned SSH host keys,
//! build results of deployments, compose port allocations, the managed
//! registry and per-org registry settings.
//!
//! Secret material (deploy keys, tokens, registry passwords and keys) only
//! ever arrives here already encrypted.

use kubeify_core::{DeploymentId, EnvironmentId, OrgId, ResourceId, ServerId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ---------------------------------------------------------- git credentials

/// A resource's Git credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCredentials {
    /// Resource.
    pub resource_id: ResourceId,
    /// Org (encryption owner).
    pub org_id: OrgId,
    /// `deploy_key` or `https_token`.
    pub kind: String,
    /// OpenSSH public key (deploy keys).
    pub public_key: Option<String>,
    /// `SHA256:...` (deploy keys).
    pub fingerprint: Option<String>,
    /// HTTPS user (tokens).
    pub https_user: Option<String>,
    /// Encrypted private key or token.
    pub ciphertext: Vec<u8>,
    /// Who created it.
    pub created_by: Option<UserId>,
    /// When.
    pub created_at: OffsetDateTime,
}

/// The credentials of a resource.
pub async fn git_credentials<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Option<GitCredentials>, DbError> {
    Ok(sqlx::query_as!(
        GitCredentials,
        r#"SELECT resource_id AS "resource_id: ResourceId", org_id AS "org_id: OrgId", kind,
                  public_key, fingerprint, https_user, ciphertext,
                  created_by AS "created_by: UserId", created_at
           FROM git_credentials WHERE resource_id = $1"#,
        resource as ResourceId,
    )
    .fetch_optional(e)
    .await?)
}

/// Stores (replaces) a resource's credentials.
pub async fn put_git_credentials(
    conn: &mut PgConnection,
    c: &GitCredentials,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO git_credentials
               (resource_id, org_id, kind, public_key, fingerprint, https_user, ciphertext,
                created_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
           ON CONFLICT (resource_id) DO UPDATE SET
               kind = EXCLUDED.kind, public_key = EXCLUDED.public_key,
               fingerprint = EXCLUDED.fingerprint, https_user = EXCLUDED.https_user,
               ciphertext = EXCLUDED.ciphertext, created_by = EXCLUDED.created_by,
               created_at = now()"#,
        c.resource_id as ResourceId,
        c.org_id as OrgId,
        c.kind,
        c.public_key,
        c.fingerprint,
        c.https_user,
        c.ciphertext,
        c.created_by as Option<UserId>,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Removes a resource's credentials.
pub async fn delete_git_credentials(
    conn: &mut PgConnection,
    resource: ResourceId,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "DELETE FROM git_credentials WHERE resource_id = $1",
        resource as ResourceId
    )
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

// ------------------------------------------------------------- host keys

/// A recorded SSH host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyRow {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Host.
    pub host: String,
    /// Port.
    pub port: i32,
    /// Key type.
    pub key_type: String,
    /// Base64 key.
    pub public_key: String,
    /// `SHA256:...`.
    pub fingerprint: String,
    /// Recorded.
    pub first_seen_at: OffsetDateTime,
    /// Resource whose build recorded it.
    pub first_seen_resource: Option<Uuid>,
    /// Last time a fetch used it.
    pub last_verified_at: Option<OffsetDateTime>,
}

/// Keys recorded for `host:port` in an org.
pub async fn host_keys<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    host: &str,
    port: i32,
) -> Result<Vec<HostKeyRow>, DbError> {
    Ok(sqlx::query_as!(
        HostKeyRow,
        r#"SELECT id, org_id AS "org_id: OrgId", host, port, key_type, public_key, fingerprint,
                  first_seen_at, first_seen_resource, last_verified_at
           FROM git_host_keys WHERE org_id = $1 AND host = $2 AND port = $3
           ORDER BY key_type"#,
        org as OrgId,
        host,
        port,
    )
    .fetch_all(e)
    .await?)
}

/// Every recorded key of an org.
pub async fn list_host_keys<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<HostKeyRow>, DbError> {
    Ok(sqlx::query_as!(
        HostKeyRow,
        r#"SELECT id, org_id AS "org_id: OrgId", host, port, key_type, public_key, fingerprint,
                  first_seen_at, first_seen_resource, last_verified_at
           FROM git_host_keys WHERE org_id = $1 ORDER BY host, port, key_type"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?)
}

/// Records host keys (first use; keys already recorded stay as they are).
/// Returns how many were new.
pub async fn record_host_keys(
    conn: &mut PgConnection,
    org: OrgId,
    host: &str,
    port: i32,
    keys: &[(String, String, String)],
    resource: Option<ResourceId>,
) -> Result<u64, DbError> {
    let mut n = 0;
    for (key_type, key, fingerprint) in keys {
        n += sqlx::query!(
            r#"INSERT INTO git_host_keys
                   (id, org_id, host, port, key_type, public_key, fingerprint,
                    first_seen_resource, last_verified_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
               ON CONFLICT (org_id, host, port, key_type) DO NOTHING"#,
            Uuid::now_v7(),
            org as OrgId,
            host,
            port,
            key_type,
            key,
            fingerprint,
            resource.map(|r| r.as_uuid()),
        )
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }
    Ok(n)
}

/// Notes a successful verification.
pub async fn touch_host_keys<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    host: &str,
    port: i32,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE git_host_keys SET last_verified_at = now() WHERE org_id = $1 AND host = $2 AND port = $3",
        org as OrgId,
        host,
        port,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets the keys of `host:port` (the next fetch records them again).
pub async fn delete_host_keys(
    conn: &mut PgConnection,
    org: OrgId,
    host: &str,
    port: i32,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM git_host_keys WHERE org_id = $1 AND host = $2 AND port = $3",
        org as OrgId,
        host,
        port,
    )
    .execute(conn)
    .await?
    .rows_affected())
}

// ------------------------------------------------------------ build state

/// Whether an environment allows builds on its resources' own servers
/// (`false`: it requires a dedicated build server). Default `true` (n54).
pub async fn builds_on_app_servers<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT builds_on_app_servers FROM environments WHERE id = $1",
        env as EnvironmentId
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(true))
}

/// Sets the environment flag.
pub async fn set_builds_on_app_servers(
    conn: &mut PgConnection,
    env: EnvironmentId,
    allow: bool,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE environments SET builds_on_app_servers = $2, updated_at = now() WHERE id = $1",
        env as EnvironmentId,
        allow,
    )
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Build results of a deployment.
#[derive(Debug, Clone, PartialEq)]
pub struct DeploymentBuild {
    /// Deployment.
    pub id: DeploymentId,
    /// Commit built.
    pub commit_sha: Option<String>,
    /// Where it was built.
    pub build_server_id: Option<ServerId>,
    /// Images pushed.
    pub built_images: Option<Value>,
}

/// Records a build's result on its deployment.
pub async fn set_deployment_build<'e>(
    e: impl PgExecutor<'e>,
    id: DeploymentId,
    commit: Option<&str>,
    build_server: Option<ServerId>,
    built_images: Option<&Value>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE deployments SET
               commit_sha = COALESCE($2, commit_sha),
               build_server_id = COALESCE($3, build_server_id),
               built_images = COALESCE($4, built_images)
           WHERE id = $1"#,
        id as DeploymentId,
        commit,
        build_server.map(|s| s.as_uuid()),
        built_images,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Build results of several deployments.
pub async fn deployment_builds<'e>(
    e: impl PgExecutor<'e>,
    ids: &[DeploymentId],
) -> Result<Vec<DeploymentBuild>, DbError> {
    let ids: Vec<Uuid> = ids.iter().map(|i| i.as_uuid()).collect();
    Ok(sqlx::query_as!(
        DeploymentBuild,
        r#"SELECT id AS "id: DeploymentId", commit_sha,
                  build_server_id AS "build_server_id: ServerId", built_images
           FROM deployments WHERE id = ANY($1)"#,
        &ids,
    )
    .fetch_all(e)
    .await?)
}

/// Builds in flight per build server (for choosing the least busy).
pub async fn running_builds<'e>(e: impl PgExecutor<'e>) -> Result<Vec<(ServerId, i64)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT build_server_id AS "server!: ServerId", count(*) AS "n!"
           FROM deployments
           WHERE state IN ('building', 'pushing') AND build_server_id IS NOT NULL
           GROUP BY build_server_id"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.server, r.n)).collect())
}

/// Source detections (`source_detect` agent commands) waiting or running,
/// per server.
pub async fn running_detections<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<(ServerId, i64)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT server_id AS "server!: ServerId", count(*) AS "n!"
           FROM agent_commands
           WHERE kind = 'source_detect' AND state IN ('pending', 'running')
             AND (deadline IS NULL OR deadline > now())
           GROUP BY server_id"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.server, r.n)).collect())
}

/// One deployment as registry garbage collection sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct GcDeployment {
    /// Deployment.
    pub id: DeploymentId,
    /// Resource.
    pub resource_id: ResourceId,
    /// Number.
    pub number: i32,
    /// State.
    pub state: String,
    /// Trigger.
    pub trigger: String,
    /// The resource's current release.
    pub current: bool,
    /// The resource's `keep_images` (from its spec).
    pub keep_images: Option<i64>,
    /// Pinned image.
    pub image_digest: Option<String>,
    /// Snapshot (`build.images` lists compose images).
    pub config: Value,
    /// Images it pushed.
    pub built_images: Option<Value>,
}

/// Deployments of resources that have built images (all of their history,
/// so references by digest are complete).
pub async fn gc_deployments<'e>(e: impl PgExecutor<'e>) -> Result<Vec<GcDeployment>, DbError> {
    Ok(sqlx::query_as!(
        GcDeployment,
        r#"SELECT d.id AS "id: DeploymentId", d.resource_id AS "resource_id: ResourceId",
                  d.number, d.state, d.trigger,
                  (r.current_deployment_id IS NOT DISTINCT FROM d.id) AS "current!",
                  (r.spec ->> 'keep_images')::BIGINT AS keep_images,
                  d.image_digest, d.config, d.built_images
           FROM deployments d JOIN resources r ON r.id = d.resource_id
           WHERE d.resource_id IN (SELECT DISTINCT resource_id FROM deployments
                                   WHERE built_images IS NOT NULL)
           ORDER BY d.resource_id, d.number"#
    )
    .fetch_all(e)
    .await?)
}

/// Built images of resources that no longer exist (all collectable).
pub async fn orphaned_built_images<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Value>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT d.built_images AS "built_images!" FROM deployments d
           JOIN resources r ON r.id = d.resource_id
           WHERE d.built_images IS NOT NULL AND r.deleted_at IS NOT NULL
             AND r.purge_after < now()"#
    )
    .fetch_all(e)
    .await?)
}

// ---------------------------------------------------------- compose ports

/// A port of a compose service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentPort {
    /// Service.
    pub component: String,
    /// `tcp` or `udp`.
    pub protocol: String,
    /// Container port.
    pub container_port: i32,
    /// Host port.
    pub host_port: i32,
}

/// Ports allocated to a resource's compose services.
pub async fn component_ports<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Vec<ComponentPort>, DbError> {
    Ok(sqlx::query_as!(
        ComponentPort,
        r#"SELECT component, protocol, container_port, host_port FROM port_allocations
           WHERE resource_id = $1 ORDER BY component, container_port, protocol"#,
        resource as ResourceId,
    )
    .fetch_all(e)
    .await?)
}

/// Releases one service port.
pub async fn release_component_port(
    conn: &mut PgConnection,
    resource: ResourceId,
    component: &str,
    protocol: &str,
    container_port: i32,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"DELETE FROM port_allocations WHERE resource_id = $1 AND component = $2
               AND protocol = $3 AND container_port = $4"#,
        resource as ResourceId,
        component,
        protocol,
        container_port,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Allocates a host port to a service (primary-key violation if taken).
pub async fn allocate_component_port(
    conn: &mut PgConnection,
    server: ServerId,
    resource: ResourceId,
    p: &ComponentPort,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO port_allocations
               (server_id, protocol, host_port, resource_id, container_port, component)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
        server as ServerId,
        p.protocol,
        p.host_port,
        resource as ResourceId,
        p.container_port,
        p.component,
    )
    .execute(conn)
    .await?;
    Ok(())
}

// ------------------------------------------------------------- registries

/// The managed registry row.
#[derive(Debug, Clone, PartialEq)]
pub struct ManagedRegistry {
    /// Builds push here unless an org chose an external registry.
    pub enabled: bool,
    /// Chosen server (`None`: the control-plane host).
    pub server_id: Option<ServerId>,
    /// Port on the mesh address.
    pub port: i32,
    /// Where it serves now.
    pub address: Option<String>,
    /// Server it runs on now.
    pub running_on: Option<ServerId>,
    /// TLS certificate chain (PEM).
    pub tls_cert_pem: Option<String>,
    /// TLS key (encrypted).
    pub tls_key_ciphertext: Option<Vec<u8>>,
    /// TLS expiry.
    pub tls_not_after: Option<OffsetDateTime>,
    /// Token-signing certificate (PEM).
    pub signer_cert_pem: Option<String>,
    /// Token-signing key (encrypted).
    pub signer_key_ciphertext: Option<Vec<u8>>,
    /// Configuration the registry runs with.
    pub config_hash: Option<String>,
    /// Last successful ensure.
    pub ensured_at: Option<OffsetDateTime>,
    /// Last ensure error.
    pub last_error: Option<String>,
    /// Garbage collection running since.
    pub gc_started_at: Option<OffsetDateTime>,
    /// Last garbage collection.
    pub gc_finished_at: Option<OffsetDateTime>,
    /// Its result.
    pub gc_result: Option<Value>,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// The managed registry.
pub async fn managed_registry<'e>(e: impl PgExecutor<'e>) -> Result<ManagedRegistry, DbError> {
    Ok(sqlx::query_as!(
        ManagedRegistry,
        r#"SELECT enabled, server_id AS "server_id: ServerId", port, address,
                  running_on AS "running_on: ServerId", tls_cert_pem, tls_key_ciphertext,
                  tls_not_after, signer_cert_pem, signer_key_ciphertext, config_hash,
                  ensured_at, last_error, gc_started_at, gc_finished_at, gc_result, updated_at
           FROM managed_registry WHERE id"#
    )
    .fetch_one(e)
    .await?)
}

/// Locks the managed registry row (ensure and garbage collection
/// serialize on it).
pub async fn lock_managed_registry(conn: &mut PgConnection) -> Result<ManagedRegistry, DbError> {
    Ok(sqlx::query_as!(
        ManagedRegistry,
        r#"SELECT enabled, server_id AS "server_id: ServerId", port, address,
                  running_on AS "running_on: ServerId", tls_cert_pem, tls_key_ciphertext,
                  tls_not_after, signer_cert_pem, signer_key_ciphertext, config_hash,
                  ensured_at, last_error, gc_started_at, gc_finished_at, gc_result, updated_at
           FROM managed_registry WHERE id FOR UPDATE"#
    )
    .fetch_one(conn)
    .await?)
}

/// Changes where the managed registry runs.
pub async fn set_managed_registry(
    conn: &mut PgConnection,
    enabled: bool,
    server: Option<ServerId>,
    port: i32,
    by: Option<UserId>,
) -> Result<(), DbError> {
    // The mesh store's legacy default depends on the registry's port.
    crate::backups::pin_legacy_mesh_store_port(&mut *conn).await?;
    sqlx::query!(
        r#"UPDATE managed_registry SET enabled = $1, server_id = $2, port = $3, updated_by = $4,
               updated_at = now() WHERE id"#,
        enabled,
        server.map(|s| s.as_uuid()),
        port,
        by.map(|u| u.as_uuid()),
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Key material of the managed registry.
#[derive(Debug, Clone, Copy)]
pub struct RegistryMaterial<'a> {
    /// TLS chain PEM.
    pub tls_cert_pem: &'a str,
    /// Encrypted TLS key.
    pub tls_key_ciphertext: &'a [u8],
    /// TLS expiry.
    pub tls_not_after: OffsetDateTime,
    /// Token-signing certificate PEM.
    pub signer_cert_pem: &'a str,
    /// Encrypted token-signing key.
    pub signer_key_ciphertext: &'a [u8],
}

/// Stores new key material.
pub async fn set_registry_material(
    conn: &mut PgConnection,
    m: &RegistryMaterial<'_>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE managed_registry SET tls_cert_pem = $1, tls_key_ciphertext = $2,
               tls_not_after = $3, signer_cert_pem = $4, signer_key_ciphertext = $5,
               updated_at = now() WHERE id"#,
        m.tls_cert_pem,
        m.tls_key_ciphertext,
        m.tls_not_after,
        m.signer_cert_pem,
        m.signer_key_ciphertext,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Records the outcome of an ensure.
pub async fn set_registry_state<'e>(
    e: impl PgExecutor<'e>,
    address: Option<&str>,
    running_on: Option<ServerId>,
    config_hash: Option<&str>,
    error: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE managed_registry SET
               address = COALESCE($1, address),
               running_on = COALESCE($2, running_on),
               config_hash = COALESCE($3, config_hash),
               ensured_at = CASE WHEN $4::TEXT IS NULL THEN now() ELSE ensured_at END,
               last_error = $4
           WHERE id"#,
        address,
        running_on.map(|s| s.as_uuid()),
        config_hash,
        error,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Starts garbage collection unless it runs already or a build is pushing
/// (both checked under the registry row lock). `true` when started.
pub async fn start_registry_gc(conn: &mut PgConnection) -> Result<bool, DbError> {
    let r = lock_managed_registry(&mut *conn).await?;
    if r.gc_started_at
        .is_some_and(|t| t > OffsetDateTime::now_utc() - time::Duration::hours(2))
    {
        return Ok(false);
    }
    let busy = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM deployments WHERE state IN ('queued', 'building', 'pushing')
                          AND build_server_id IS NOT NULL) AS "busy!""#
    )
    .fetch_one(&mut *conn)
    .await?;
    if busy {
        return Ok(false);
    }
    sqlx::query!("UPDATE managed_registry SET gc_started_at = now() WHERE id")
        .execute(conn)
        .await?;
    Ok(true)
}

/// Ends garbage collection.
pub async fn finish_registry_gc<'e>(e: impl PgExecutor<'e>, result: &Value) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE managed_registry SET gc_started_at = NULL, gc_finished_at = now(), gc_result = $1
           WHERE id"#,
        result,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Whether garbage collection is running (builds wait for it before
/// pushing).
pub async fn registry_gc_running<'e>(e: impl PgExecutor<'e>) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT (gc_started_at IS NOT NULL AND gc_started_at > now() - interval '2 hours')
               AS "running!" FROM managed_registry WHERE id"#
    )
    .fetch_one(e)
    .await?)
}

/// An org's registry choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRegistry {
    /// Org.
    pub org_id: OrgId,
    /// `managed` or `external`.
    pub mode: String,
    /// External registry `host[:port][/namespace]`.
    pub external_url: Option<String>,
    /// External user.
    pub external_username: Option<String>,
    /// Encrypted external password.
    pub credentials_ciphertext: Option<Vec<u8>>,
    /// Who changed it.
    pub updated_by: Option<UserId>,
    /// When.
    pub updated_at: OffsetDateTime,
}

/// An org's registry settings (`None`: the managed registry).
pub async fn org_registry<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Option<OrgRegistry>, DbError> {
    Ok(sqlx::query_as!(
        OrgRegistry,
        r#"SELECT org_id AS "org_id: OrgId", mode, external_url, external_username,
                  credentials_ciphertext, updated_by AS "updated_by: UserId", updated_at
           FROM registry_settings WHERE org_id = $1"#,
        org as OrgId,
    )
    .fetch_optional(e)
    .await?)
}

/// Stores an org's registry settings.
pub async fn put_org_registry(conn: &mut PgConnection, r: &OrgRegistry) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO registry_settings
               (org_id, mode, external_url, external_username, credentials_ciphertext,
                updated_by, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, now())
           ON CONFLICT (org_id) DO UPDATE SET mode = EXCLUDED.mode,
               external_url = EXCLUDED.external_url,
               external_username = EXCLUDED.external_username,
               credentials_ciphertext = EXCLUDED.credentials_ciphertext,
               updated_by = EXCLUDED.updated_by, updated_at = now()"#,
        r.org_id as OrgId,
        r.mode,
        r.external_url,
        r.external_username,
        r.credentials_ciphertext,
        r.updated_by as Option<UserId>,
    )
    .execute(conn)
    .await?;
    Ok(())
}
