//! Routing data access (Phase 5): domains, routing settings and the
//! per-server routing state.
//!
//! Thin and typed: validation, authorization, auditing and the generation
//! of each server's routing document live in `kubeify-server`
//! (`routing`).

use kubeify_core::{EnvironmentId, OrgId, ProjectId, ResourceId, ServerId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// A stored domain.
#[derive(Debug, Clone, PartialEq)]
pub struct Domain {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Target resource.
    pub resource_id: ResourceId,
    /// Compose service ('' = the resource itself).
    pub component: String,
    /// Host name.
    pub hostname: String,
    /// Path prefix.
    pub path_prefix: String,
    /// Strip the prefix.
    pub strip_prefix: bool,
    /// Container port.
    pub target_port: i32,
    /// HTTP → HTTPS.
    pub https_redirect: bool,
    /// `none`, `www_to_apex`, `apex_to_www`.
    pub www_redirect: String,
    /// Request headers (object).
    pub request_headers: Value,
    /// Response headers (object).
    pub response_headers: Value,
    /// Allowed CIDRs.
    pub ip_allowlist: Vec<String>,
    /// Rate limit average.
    pub rate_limit_average: Option<i32>,
    /// Rate limit burst.
    pub rate_limit_burst: Option<i32>,
    /// Basic-auth user names.
    pub basic_auth_users: Vec<String>,
    /// Sealed `user:hash` lines.
    pub basic_auth_sealed: Option<Vec<u8>>,
    /// `custom`, `generated`, `preview`.
    pub kind: String,
    /// Backend protocol (`http`, `https`).
    pub upstream_scheme: String,
    /// Skip the HTTPS backend's certificate check.
    pub upstream_insecure: bool,
    /// The stored choice: `public` or `tailscale` (decision n94).
    pub access: String,
    /// The project makes every domain in it Tailscale only.
    pub project_tailscale_only: bool,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

impl Domain {
    /// Whether only the server's tailnet may reach it: its own choice or
    /// its project's. Anything but `public` is private.
    #[must_use]
    pub fn tailscale(&self) -> bool {
        self.project_tailscale_only || self.access != "public"
    }
}

/// Everything written on create/update (IDs and ownership fixed on
/// create).
#[derive(Debug, Clone, PartialEq)]
pub struct DomainWrite {
    /// Compose service.
    pub component: String,
    /// Host name.
    pub hostname: String,
    /// Path prefix.
    pub path_prefix: String,
    /// Strip.
    pub strip_prefix: bool,
    /// Port.
    pub target_port: i32,
    /// HTTP → HTTPS.
    pub https_redirect: bool,
    /// www redirect.
    pub www_redirect: String,
    /// Request headers.
    pub request_headers: Value,
    /// Response headers.
    pub response_headers: Value,
    /// CIDRs.
    pub ip_allowlist: Vec<String>,
    /// Rate limit average.
    pub rate_limit_average: Option<i32>,
    /// Rate limit burst.
    pub rate_limit_burst: Option<i32>,
    /// Basic-auth user names.
    pub basic_auth_users: Vec<String>,
    /// Sealed lines.
    pub basic_auth_sealed: Option<Vec<u8>>,
    /// Backend protocol (`http`, `https`).
    pub upstream_scheme: String,
    /// Skip the HTTPS backend's certificate check.
    pub upstream_insecure: bool,
    /// `public` or `tailscale`.
    pub access: String,
}

/// Domains of a resource (hostname, path order).
pub async fn list_for_resource<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Vec<Domain>, DbError> {
    Ok(sqlx::query_as!(
        Domain,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId",
           resource_id AS "resource_id: ResourceId", component, hostname, path_prefix,
           strip_prefix, target_port, https_redirect, www_redirect, request_headers,
           response_headers, ip_allowlist, rate_limit_average, rate_limit_burst,
           basic_auth_users, basic_auth_sealed, kind, upstream_scheme, upstream_insecure,
           access, (SELECT p.tailscale_only FROM projects p WHERE p.id = domains.project_id)
               AS "project_tailscale_only!",
           created_by AS "created_by: UserId", created_at, updated_at
           FROM domains WHERE resource_id = $1 ORDER BY hostname, path_prefix, id"#,
        resource as ResourceId,
    )
    .fetch_all(e)
    .await?)
}

/// Domains of several resources.
pub async fn list_for_resources<'e>(
    e: impl PgExecutor<'e>,
    resources: &[ResourceId],
) -> Result<Vec<Domain>, DbError> {
    let ids: Vec<Uuid> = resources.iter().map(|r| r.as_uuid()).collect();
    Ok(sqlx::query_as!(
        Domain,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId",
           resource_id AS "resource_id: ResourceId", component, hostname, path_prefix,
           strip_prefix, target_port, https_redirect, www_redirect, request_headers,
           response_headers, ip_allowlist, rate_limit_average, rate_limit_burst,
           basic_auth_users, basic_auth_sealed, kind, upstream_scheme, upstream_insecure,
           access, (SELECT p.tailscale_only FROM projects p WHERE p.id = domains.project_id)
               AS "project_tailscale_only!",
           created_by AS "created_by: UserId", created_at, updated_at
           FROM domains WHERE resource_id = ANY($1)
           ORDER BY resource_id, hostname, path_prefix, id"#,
        &ids,
    )
    .fetch_all(e)
    .await?)
}

/// One domain.
pub async fn get<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Domain>, DbError> {
    Ok(sqlx::query_as!(
        Domain,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId",
           resource_id AS "resource_id: ResourceId", component, hostname, path_prefix,
           strip_prefix, target_port, https_redirect, www_redirect, request_headers,
           response_headers, ip_allowlist, rate_limit_average, rate_limit_burst,
           basic_auth_users, basic_auth_sealed, kind, upstream_scheme, upstream_insecure,
           access, (SELECT p.tailscale_only FROM projects p WHERE p.id = domains.project_id)
               AS "project_tailscale_only!",
           created_by AS "created_by: UserId", created_at, updated_at
           FROM domains WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// Domains using `hostname` (any path).
pub async fn by_hostname<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
) -> Result<Vec<Domain>, DbError> {
    Ok(sqlx::query_as!(
        Domain,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId",
           resource_id AS "resource_id: ResourceId", component, hostname, path_prefix,
           strip_prefix, target_port, https_redirect, www_redirect, request_headers,
           response_headers, ip_allowlist, rate_limit_average, rate_limit_burst,
           basic_auth_users, basic_auth_sealed, kind, upstream_scheme, upstream_insecure,
           access, (SELECT p.tailscale_only FROM projects p WHERE p.id = domains.project_id)
               AS "project_tailscale_only!",
           created_by AS "created_by: UserId", created_at, updated_at
           FROM domains WHERE hostname = $1 ORDER BY path_prefix"#,
        hostname,
    )
    .fetch_all(e)
    .await?)
}

/// Domains whose www alias is `hostname` (`www.<their apex>` or their
/// apex).
pub async fn alias_owners<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
) -> Result<Vec<Domain>, DbError> {
    Ok(sqlx::query_as!(
        Domain,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId",
           resource_id AS "resource_id: ResourceId", component, hostname, path_prefix,
           strip_prefix, target_port, https_redirect, www_redirect, request_headers,
           response_headers, ip_allowlist, rate_limit_average, rate_limit_burst,
           basic_auth_users, basic_auth_sealed, kind, upstream_scheme, upstream_insecure,
           access, (SELECT p.tailscale_only FROM projects p WHERE p.id = domains.project_id)
               AS "project_tailscale_only!",
           created_by AS "created_by: UserId", created_at, updated_at
           FROM domains
           WHERE (www_redirect = 'www_to_apex' AND 'www.' || hostname = $1)
              OR (www_redirect = 'apex_to_www' AND substr(hostname, 5) = $1)"#,
        hostname,
    )
    .fetch_all(e)
    .await?)
}

/// A name (domain host or www alias) of an org other than `org` exactly one
/// label under `base` — what `*.base` would cover.
pub async fn other_org_name_under<'e>(
    e: impl PgExecutor<'e>,
    base: &str,
    org: OrgId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH names AS (
               SELECT org_id, hostname AS name FROM domains
               UNION ALL
               SELECT org_id, 'www.' || hostname FROM domains WHERE www_redirect = 'www_to_apex'
               UNION ALL
               SELECT org_id, substr(hostname, 5) FROM domains WHERE www_redirect = 'apex_to_www'
           )
           SELECT name AS "name!" FROM names
           WHERE org_id <> $2
             AND name NOT LIKE '*.%'
             AND length(name) > length($1) + 1
             AND right(name, length($1) + 1) = '.' || $1
             AND strpos(left(name, length(name) - length($1) - 1), '.') = 0
           LIMIT 1"#,
        base,
        org as OrgId,
    )
    .fetch_optional(e)
    .await?)
}

/// Another org whose wildcard base override is `base`.
pub async fn other_org_with_base<'e>(
    e: impl PgExecutor<'e>,
    base: &str,
    org: OrgId,
) -> Result<Option<OrgId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT org_id AS "org_id: OrgId" FROM org_routing_settings
           WHERE preview_base_domain = $1 AND org_id <> $2 LIMIT 1"#,
        base,
        org as OrgId,
    )
    .fetch_optional(e)
    .await?)
}

/// Serializes changes to one host name (transaction-scoped).
pub async fn lock_hostname(conn: &mut PgConnection, hostname: &str) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify.domain:' || $1, 0))",
        hostname
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Creates a domain.
#[allow(clippy::too_many_arguments)]
pub async fn insert(
    conn: &mut PgConnection,
    id: Uuid,
    org: OrgId,
    project: ProjectId,
    environment: EnvironmentId,
    resource: ResourceId,
    kind: &str,
    w: &DomainWrite,
    created_by: Option<UserId>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO domains (id, org_id, project_id, environment_id, resource_id, component,
               hostname, path_prefix, strip_prefix, target_port, https_redirect, www_redirect,
               request_headers, response_headers, ip_allowlist, rate_limit_average,
               rate_limit_burst, basic_auth_users, basic_auth_sealed, kind, created_by,
               upstream_scheme, upstream_insecure, access)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                   $18, $19, $20, $21, $22, $23, $24)"#,
        id,
        org as OrgId,
        project as ProjectId,
        environment as EnvironmentId,
        resource as ResourceId,
        w.component,
        w.hostname,
        w.path_prefix,
        w.strip_prefix,
        w.target_port,
        w.https_redirect,
        w.www_redirect,
        w.request_headers,
        w.response_headers,
        &w.ip_allowlist,
        w.rate_limit_average,
        w.rate_limit_burst,
        &w.basic_auth_users,
        w.basic_auth_sealed,
        kind,
        created_by as Option<UserId>,
        w.upstream_scheme,
        w.upstream_insecure,
        w.access,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Replaces a domain's settings.
pub async fn update(conn: &mut PgConnection, id: Uuid, w: &DomainWrite) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE domains SET component = $2, hostname = $3, path_prefix = $4,
               strip_prefix = $5, target_port = $6, https_redirect = $7, www_redirect = $8,
               request_headers = $9, response_headers = $10, ip_allowlist = $11,
               rate_limit_average = $12, rate_limit_burst = $13, basic_auth_users = $14,
               basic_auth_sealed = $15, upstream_scheme = $16, upstream_insecure = $17,
               access = $18, updated_at = now()
           WHERE id = $1"#,
        id,
        w.component,
        w.hostname,
        w.path_prefix,
        w.strip_prefix,
        w.target_port,
        w.https_redirect,
        w.www_redirect,
        w.request_headers,
        w.response_headers,
        &w.ip_allowlist,
        w.rate_limit_average,
        w.rate_limit_burst,
        &w.basic_auth_users,
        w.basic_auth_sealed,
        w.upstream_scheme,
        w.upstream_insecure,
        w.access,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Deletes a domain.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!("DELETE FROM domains WHERE id = $1", id)
        .execute(conn)
        .await?
        .rows_affected()
        > 0)
}

/// Domains of live resources placed on `server` (resource, environment and
/// project not deleted).
pub async fn routed_on_server<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Vec<Domain>, DbError> {
    Ok(sqlx::query_as!(
        Domain,
        r#"SELECT d.id, d.org_id AS "org_id: OrgId", d.project_id AS "project_id: ProjectId",
           d.environment_id AS "environment_id: EnvironmentId",
           d.resource_id AS "resource_id: ResourceId", d.component, d.hostname, d.path_prefix,
           d.strip_prefix, d.target_port, d.https_redirect, d.www_redirect, d.request_headers,
           d.response_headers, d.ip_allowlist, d.rate_limit_average, d.rate_limit_burst,
           d.basic_auth_users, d.basic_auth_sealed, d.kind, d.upstream_scheme, d.upstream_insecure,
           d.access, p.tailscale_only AS project_tailscale_only,
           d.created_by AS "created_by: UserId", d.created_at, d.updated_at
           FROM domains d
           JOIN resources r ON r.id = d.resource_id
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           WHERE r.server_id = $1 AND r.deleted_at IS NULL AND en.deleted_at IS NULL
             AND p.deleted_at IS NULL AND r.kind <> 'database'
           ORDER BY d.hostname, d.path_prefix, d.id"#,
        server as ServerId,
    )
    .fetch_all(e)
    .await?)
}

/// A public database's domain on a server: `(domain, org, resource,
/// hostname)`. Routed as a TLS name only (its certificate is installed in
/// the database, the edge forwards its public port as TCP).
pub async fn database_domains_on_server<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Vec<(Uuid, OrgId, ResourceId, String)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT d.id, d.org_id AS "org_id: OrgId", d.resource_id AS "resource_id: ResourceId",
           d.hostname
           FROM domains d
           JOIN resources r ON r.id = d.resource_id
           JOIN database_settings ds ON ds.resource_id = r.id
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           WHERE r.server_id = $1 AND r.kind = 'database' AND ds.public
             AND r.deleted_at IS NULL AND en.deleted_at IS NULL AND p.deleted_at IS NULL
           ORDER BY d.hostname, d.id"#,
        server as ServerId,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.id, r.org_id, r.resource_id, r.hostname))
    .collect())
}

/// Servers that route any domain or may need routing (every server with a
/// routing row or a placed resource that has domains, plus control-plane
/// servers).
pub async fn servers_to_sync<'e>(e: impl PgExecutor<'e>) -> Result<Vec<ServerId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT s.id AS "id!: ServerId" FROM servers s
           WHERE s.status <> 'removed'
             AND (s.is_control_plane
                  OR EXISTS (SELECT 1 FROM server_routing sr WHERE sr.server_id = s.id)
                  OR EXISTS (SELECT 1 FROM resources r JOIN domains d ON d.resource_id = r.id
                             WHERE r.server_id = s.id)
                  -- Route from any server (n60): every app server's edge
                  -- forwards the others' domains.
                  OR ((SELECT route_from_any_server FROM routing_settings WHERE singleton)
                      AND s.purpose <> 'builds'
                      AND NOT EXISTS (SELECT 1 FROM cluster_nodes n
                                      WHERE n.server_id = s.id AND n.state <> 'removed')
                      AND EXISTS (SELECT 1 FROM domains)))
           ORDER BY s.id"#,
    )
    .fetch_all(e)
    .await?)
}

/// Every live HTTP domain with the server that owns it, for other servers'
/// forwarding (decision n60): domains of live resources placed on a server
/// (as [`routed_on_server`] lists them per server).
pub async fn routed_everywhere<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<(ServerId, Domain)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT r.server_id AS "server_id!: ServerId",
           d.id, d.org_id AS "org_id: OrgId", d.project_id AS "project_id: ProjectId",
           d.environment_id AS "environment_id: EnvironmentId",
           d.resource_id AS "resource_id: ResourceId", d.component, d.hostname, d.path_prefix,
           d.strip_prefix, d.target_port, d.https_redirect, d.www_redirect, d.request_headers,
           d.response_headers, d.ip_allowlist, d.rate_limit_average, d.rate_limit_burst,
           d.basic_auth_users, d.basic_auth_sealed, d.kind, d.upstream_scheme, d.upstream_insecure,
           d.access, p.tailscale_only AS project_tailscale_only,
           d.created_by AS "created_by: UserId", d.created_at, d.updated_at
           FROM domains d
           JOIN resources r ON r.id = d.resource_id
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           WHERE r.server_id IS NOT NULL AND r.deleted_at IS NULL AND en.deleted_at IS NULL
             AND p.deleted_at IS NULL AND r.kind <> 'database'
           ORDER BY d.hostname, d.path_prefix, d.id"#,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.server_id,
                Domain {
                    id: r.id,
                    org_id: r.org_id,
                    project_id: r.project_id,
                    environment_id: r.environment_id,
                    resource_id: r.resource_id,
                    component: r.component,
                    hostname: r.hostname,
                    path_prefix: r.path_prefix,
                    strip_prefix: r.strip_prefix,
                    target_port: r.target_port,
                    https_redirect: r.https_redirect,
                    www_redirect: r.www_redirect,
                    request_headers: r.request_headers,
                    response_headers: r.response_headers,
                    ip_allowlist: r.ip_allowlist,
                    rate_limit_average: r.rate_limit_average,
                    rate_limit_burst: r.rate_limit_burst,
                    basic_auth_users: r.basic_auth_users,
                    basic_auth_sealed: r.basic_auth_sealed,
                    kind: r.kind,
                    upstream_scheme: r.upstream_scheme,
                    upstream_insecure: r.upstream_insecure,
                    access: r.access,
                    project_tailscale_only: r.project_tailscale_only,
                    created_by: r.created_by,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                },
            )
        })
        .collect())
}

/// Servers that are nodes of a Kubernetes cluster (their own ingress owns
/// 80/443; their edge never forwards).
pub async fn cluster_node_servers<'e>(e: impl PgExecutor<'e>) -> Result<Vec<ServerId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT server_id AS "id!: ServerId" FROM cluster_nodes
           WHERE state <> 'removed' AND server_id IS NOT NULL"#,
    )
    .fetch_all(e)
    .await?)
}

// ------------------------------------------------------------- settings

/// `NOTIFY` channel: the instance routing settings changed (sent by
/// [`put_settings`], delivered on commit). Every instance re-reads what it
/// caches from them (the dashboard's public URL follows the panel domain).
pub const CHANNEL_SETTINGS: &str = "kubeify_routing_settings";

/// Instance routing settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingSettings {
    /// Panel domain.
    pub panel_domain: Option<String>,
    /// A new panel domain prepared while the bootstrap port is closed.
    pub panel_domain_pending: Option<String>,
    /// Bootstrap port closed for the dashboard.
    pub bootstrap_disabled: bool,
    /// Wildcard base.
    pub preview_base_domain: Option<String>,
    /// sslip.io-style fallback on.
    pub sslip_enabled: bool,
    /// Its DNS suffix.
    pub sslip_suffix: String,
    /// Every edge forwards every routed domain to its owner over the mesh
    /// (decision n60).
    pub route_from_any_server: bool,
    /// The host name app domains CNAME to (DNS hints and instructions).
    pub ingress_hostname: Option<String>,
    /// The instance is behind Cloudflare (decision n77).
    pub behind_cloudflare: bool,
}

/// The instance settings (the row always exists).
pub async fn settings<'e>(e: impl PgExecutor<'e>) -> Result<RoutingSettings, DbError> {
    Ok(sqlx::query_as!(
        RoutingSettings,
        r#"SELECT panel_domain, panel_domain_pending, bootstrap_disabled, preview_base_domain,
                  sslip_enabled, sslip_suffix, route_from_any_server, ingress_hostname,
                  behind_cloudflare
           FROM routing_settings WHERE singleton"#,
    )
    .fetch_one(e)
    .await?)
}

/// Writes the instance settings (and notifies [`CHANNEL_SETTINGS`]).
pub async fn put_settings(
    conn: &mut PgConnection,
    s: &RoutingSettings,
    by: Option<UserId>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE routing_settings SET panel_domain = $1, bootstrap_disabled = $2,
               preview_base_domain = $3, sslip_enabled = $4, sslip_suffix = $5,
               updated_at = now(), updated_by = $6, panel_domain_pending = $7,
               route_from_any_server = $8, ingress_hostname = $9, behind_cloudflare = $10
           WHERE singleton"#,
        s.panel_domain,
        s.bootstrap_disabled,
        s.preview_base_domain,
        s.sslip_enabled,
        s.sslip_suffix,
        by as Option<UserId>,
        s.panel_domain_pending,
        s.route_from_any_server,
        s.ingress_hostname,
        s.behind_cloudflare,
    )
    .execute(&mut *conn)
    .await?;
    crate::servers::notify(&mut *conn, CHANNEL_SETTINGS, "changed").await
}

/// A server's `cloudflare_only` setting (`auto`, `on`, `off`; decision
/// n77). `None`: no such server.
pub async fn server_cloudflare_only<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT cloudflare_only FROM servers WHERE id = $1",
        server as ServerId,
    )
    .fetch_optional(e)
    .await?)
}

/// Sets a server's `cloudflare_only` setting.
pub async fn set_server_cloudflare_only(
    conn: &mut PgConnection,
    server: ServerId,
    mode: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers SET cloudflare_only = $2 WHERE id = $1",
        server as ServerId,
        mode,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// An org's wildcard base override.
pub async fn org_base<'e>(e: impl PgExecutor<'e>, org: OrgId) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT preview_base_domain FROM org_routing_settings WHERE org_id = $1",
        org as OrgId,
    )
    .fetch_optional(e)
    .await?
    .flatten())
}

/// Sets (or clears) an org's wildcard base.
pub async fn put_org_base(
    conn: &mut PgConnection,
    org: OrgId,
    base: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO org_routing_settings (org_id, preview_base_domain) VALUES ($1, $2)
           ON CONFLICT (org_id) DO UPDATE SET preview_base_domain = $2, updated_at = now()"#,
        org as OrgId,
        base,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether an environment's apps get generated domains.
pub async fn auto_domains<'e>(e: impl PgExecutor<'e>, env: EnvironmentId) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT auto_domains FROM environment_routing WHERE environment_id = $1",
        env as EnvironmentId,
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
}

/// Turns generated domains of an environment on or off.
pub async fn put_auto_domains(
    conn: &mut PgConnection,
    env: EnvironmentId,
    on: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO environment_routing (environment_id, auto_domains) VALUES ($1, $2)
           ON CONFLICT (environment_id) DO UPDATE SET auto_domains = $2, updated_at = now()"#,
        env as EnvironmentId,
        on,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether generated names have a base for `org` without looking at a
/// server: the org's or the instance's wildcard base, or sslip.io-style
/// names turned on (those also need the server's public address).
pub async fn base_available<'e>(e: impl PgExecutor<'e>, org: OrgId) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM org_routing_settings
                          WHERE org_id = $1 AND preview_base_domain IS NOT NULL)
               OR EXISTS (SELECT 1 FROM routing_settings
                          WHERE singleton AND (preview_base_domain IS NOT NULL OR sslip_enabled))
               AS "available!""#,
        org as OrgId,
    )
    .fetch_one(e)
    .await?)
}

/// Records that someone removed a resource's generated name (so the
/// environment's automatic names leave it alone), or clears that when one
/// is generated on request.
pub async fn set_generated_declined(
    conn: &mut PgConnection,
    resource: ResourceId,
    declined: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE resources SET generated_domain_declined = $2 WHERE id = $1",
        resource as ResourceId,
        declined,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A resource that should have a generated domain but has none.
#[derive(Debug, Clone, PartialEq)]
pub struct GeneratedCandidate {
    /// Resource.
    pub resource_id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Resource slug.
    pub resource_slug: String,
    /// Environment slug.
    pub environment_slug: String,
    /// Project slug.
    pub project_slug: String,
    /// Server.
    pub server_id: ServerId,
    /// The resource spec.
    pub spec: Value,
    /// The environment is an active pull request preview.
    pub preview: bool,
    /// The project is Tailscale only (decision n94).
    pub tailscale_only: bool,
}

/// Resources placed on a server that have no generated or preview domain
/// yet and were not opted out (their generated name removed by hand):
/// apps of environments with generated domains, and apps and services of
/// active pull request previews. Services, meant for traffic between
/// resources, get one only on request (decision n55).
pub async fn generated_candidates<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<GeneratedCandidate>, DbError> {
    Ok(sqlx::query_as!(
        GeneratedCandidate,
        r#"SELECT r.id AS "resource_id: ResourceId", r.org_id AS "org_id: OrgId",
                  r.project_id AS "project_id: ProjectId",
                  r.environment_id AS "environment_id: EnvironmentId",
                  r.slug AS resource_slug, en.slug AS environment_slug, p.slug AS project_slug,
                  r.server_id AS "server_id!: ServerId", r.spec,
                  EXISTS (SELECT 1 FROM github_previews g
                          WHERE g.environment_id = r.environment_id AND g.state = 'active')
                      AS "preview!", p.tailscale_only
           FROM resources r
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           LEFT JOIN environment_routing er ON er.environment_id = r.environment_id
           WHERE r.deleted_at IS NULL AND en.deleted_at IS NULL AND p.deleted_at IS NULL
             AND r.server_id IS NOT NULL AND r.kind IN ('app', 'service')
             AND NOT r.generated_domain_declined
             AND ((COALESCE(er.auto_domains, FALSE) AND r.kind = 'app')
                  OR EXISTS (SELECT 1 FROM github_previews g
                             WHERE g.environment_id = r.environment_id AND g.state = 'active'))
             AND NOT EXISTS (SELECT 1 FROM domains d
                             WHERE d.resource_id = r.id AND d.kind IN ('generated', 'preview'))
           ORDER BY r.created_at
           LIMIT 200"#,
    )
    .fetch_all(e)
    .await?)
}

/// One resource as a [`GeneratedCandidate`], whatever its environment's
/// setting (a generated name made on request). `None` when it is deleted,
/// not placed, or not an app or service.
pub async fn generated_candidate<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Option<GeneratedCandidate>, DbError> {
    Ok(sqlx::query_as!(
        GeneratedCandidate,
        r#"SELECT r.id AS "resource_id: ResourceId", r.org_id AS "org_id: OrgId",
                  r.project_id AS "project_id: ProjectId",
                  r.environment_id AS "environment_id: EnvironmentId",
                  r.slug AS resource_slug, en.slug AS environment_slug, p.slug AS project_slug,
                  r.server_id AS "server_id!: ServerId", r.spec,
                  EXISTS (SELECT 1 FROM github_previews g
                          WHERE g.environment_id = r.environment_id AND g.state = 'active')
                      AS "preview!", p.tailscale_only
           FROM resources r
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           WHERE r.id = $1 AND r.deleted_at IS NULL AND en.deleted_at IS NULL
             AND p.deleted_at IS NULL AND r.server_id IS NOT NULL
             AND r.kind IN ('app', 'service')"#,
        resource as ResourceId,
    )
    .fetch_optional(e)
    .await?)
}

/// The first preview domain of an environment's resources.
pub async fn preview_hostname<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT d.hostname FROM domains d JOIN resources r ON r.id = d.resource_id
           WHERE d.environment_id = $1 AND d.kind IN ('preview', 'generated')
             AND r.deleted_at IS NULL
           ORDER BY (r.kind = 'app') DESC, r.created_at, d.created_at LIMIT 1"#,
        env as EnvironmentId,
    )
    .fetch_optional(e)
    .await?)
}

/// Points the URL of active previews of `env` at the environment's first
/// preview or generated name (the same choice as [`preview_hostname`] and
/// [`repoint_preview_url`]; `http` when it is served over plain HTTP), so
/// a preview whose resources get their names one by one always ends on the
/// same one. Leaves them alone while the environment has none. Returns how
/// many changed.
pub async fn set_preview_url(conn: &mut PgConnection, env: EnvironmentId) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"WITH first AS (
               SELECT CASE WHEN d.https_redirect THEN 'https://' ELSE 'http://' END
                      || d.hostname AS url
                 FROM domains d JOIN resources r ON r.id = d.resource_id
                WHERE d.environment_id = $1 AND d.kind IN ('preview', 'generated')
                  AND r.deleted_at IS NULL
                ORDER BY (r.kind = 'app') DESC, r.created_at, d.created_at LIMIT 1
           )
           UPDATE github_previews g SET url = first.url, updated_at = now()
             FROM first
            WHERE g.environment_id = $1 AND g.state = 'active'
              AND g.url IS DISTINCT FROM first.url"#,
        env as EnvironmentId,
    )
    .execute(conn)
    .await?
    .rows_affected())
}

/// After `removed` (a preview or generated name of `env`) is deleted:
/// active previews whose URL pointed at it point at the environment's next
/// preview or generated name instead (the same choice as
/// [`preview_hostname`]; `http` when it is served over plain HTTP), or at
/// nothing when it has none. Returns how many changed.
pub async fn repoint_preview_url(
    conn: &mut PgConnection,
    env: EnvironmentId,
    removed: &str,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE github_previews
              SET url = (SELECT CASE WHEN d.https_redirect THEN 'https://' ELSE 'http://' END
                                || d.hostname
                           FROM domains d JOIN resources r ON r.id = d.resource_id
                          WHERE d.environment_id = $1 AND d.kind IN ('preview', 'generated')
                            AND r.deleted_at IS NULL
                          ORDER BY (r.kind = 'app') DESC, r.created_at, d.created_at LIMIT 1),
                  updated_at = now()
            WHERE environment_id = $1 AND state = 'active'
              AND url IN ('https://' || $2, 'http://' || $2)"#,
        env as EnvironmentId,
        removed,
    )
    .execute(conn)
    .await?
    .rows_affected())
}

// ------------------------------------------------------ server routing

/// What was pushed to a server and what it reported.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerRouting {
    /// Server.
    pub server_id: ServerId,
    /// Public address override.
    pub public_address: Option<String>,
    /// Last pushed revision.
    pub revision: i64,
    /// Hash of the last pushed document.
    pub spec_hash: String,
    /// Revision the agent confirmed.
    pub applied_revision: i64,
    /// When.
    pub applied_at: Option<OffsetDateTime>,
    /// Last failure.
    pub last_error: Option<String>,
    /// `websecure` behind the installer's Traefik.
    pub front_door: bool,
    /// Agent warnings.
    pub warnings: Vec<String>,
    /// Published host ports.
    pub published: Vec<String>,
    /// Names the server may still answer on the internet: of the current
    /// document and of every one before it that it has not confirmed
    /// replaced (`None`: unknown).
    pub public_names: Option<Vec<String>>,
    /// The document [`Self::public_names`] was last brought up to date for.
    pub names_revision: Option<i64>,
}

/// The routing row of a server.
pub async fn server_routing<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<ServerRouting>, DbError> {
    Ok(sqlx::query_as!(
        ServerRouting,
        r#"SELECT server_id AS "server_id: ServerId", public_address, revision, spec_hash,
                  applied_revision, applied_at, last_error, front_door, warnings, published,
                  public_names, names_revision
           FROM server_routing WHERE server_id = $1"#,
        server as ServerId,
    )
    .fetch_optional(e)
    .await?)
}

/// Locks (creating it) the routing row of a server for a revision bump.
pub async fn lock_server_routing(
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<ServerRouting, DbError> {
    sqlx::query!(
        "INSERT INTO server_routing (server_id) VALUES ($1) ON CONFLICT (server_id) DO NOTHING",
        server as ServerId,
    )
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query_as!(
        ServerRouting,
        r#"SELECT server_id AS "server_id: ServerId", public_address, revision, spec_hash,
                  applied_revision, applied_at, last_error, front_door, warnings, published,
                  public_names, names_revision
           FROM server_routing WHERE server_id = $1 FOR UPDATE"#,
        server as ServerId,
    )
    .fetch_one(conn)
    .await?)
}

/// Records a new pushed revision.
pub async fn set_revision(
    conn: &mut PgConnection,
    server: ServerId,
    revision: i64,
    hash: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE server_routing SET revision = $2, spec_hash = $3, updated_at = now()
           WHERE server_id = $1"#,
        server as ServerId,
        revision,
        hash,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Records the public names of the document of `revision` (decision n94),
/// with the row as [`lock_server_routing`] read it: `public_names` keeps
/// those of earlier documents until the server confirms this one, and is
/// unknown when an older release wrote the document before it.
pub async fn set_public_names(
    conn: &mut PgConnection,
    before: &ServerRouting,
    revision: i64,
    names: &[String],
) -> Result<(), DbError> {
    let known = before.revision == 0 || before.names_revision == Some(before.revision);
    if known && before.revision == revision {
        return Ok(());
    }
    let mut all = if !known {
        // The same document, already confirmed: these names and no others.
        (before.revision == revision && before.applied_revision >= revision).then(Vec::new)
    } else if before.revision == 0 {
        Some(Vec::new())
    } else {
        before.public_names.clone()
    };
    if let Some(all) = &mut all {
        all.extend_from_slice(names);
        all.sort_unstable();
        all.dedup();
    }
    sqlx::query!(
        r#"UPDATE server_routing SET public_names = $2, document_names = $3, names_revision = $4
           WHERE server_id = $1"#,
        before.server_id as ServerId,
        all.as_deref(),
        names,
        revision,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Records the agent's answer (never moves `applied_revision` back). The
/// current document confirmed: no earlier one's names are served any more.
pub async fn record_applied<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    revision: i64,
    front_door: bool,
    warnings: &[String],
    published: &[String],
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE server_routing SET applied_revision = GREATEST(applied_revision, $2),
               applied_at = now(), last_error = NULL, front_door = $3, warnings = $4,
               published = $5, updated_at = now(),
               public_names = CASE WHEN $2 >= revision AND names_revision = revision
                                   THEN document_names ELSE public_names END
           WHERE server_id = $1"#,
        server as ServerId,
        revision,
        front_door,
        warnings,
        published,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records an edge status the agent reports between routing commands (the
/// installer's Traefik took or released the HTTPS port, or the agent
/// (re)connected): only while `revision` is still the applied one (a newer
/// push records its own). Returns None when it was not recorded (an older
/// revision), else whether the front door, warnings or published ports
/// changed.
pub async fn record_edge_report<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    revision: i64,
    front_door: bool,
    warnings: &[String],
    published: &[String],
) -> Result<Option<bool>, DbError> {
    let r = sqlx::query_scalar!(
        r#"WITH prev AS (
               SELECT server_id, front_door, warnings, published FROM server_routing
                WHERE server_id = $1 AND applied_revision = $2
                  FOR UPDATE
           )
           UPDATE server_routing r SET front_door = $3, warnings = $4, published = $5,
                  applied_at = now(), updated_at = now()
             FROM prev
            WHERE r.server_id = prev.server_id
        RETURNING (prev.front_door IS DISTINCT FROM $3
                   OR prev.warnings IS DISTINCT FROM $4
                   OR prev.published IS DISTINCT FROM $5) AS "changed!""#,
        server as ServerId,
        revision,
        front_door,
        warnings,
        published,
    )
    .fetch_optional(e)
    .await?;
    Ok(r)
}

/// Records a failed push.
pub async fn record_error<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    error: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE server_routing SET last_error = $2, updated_at = now() WHERE server_id = $1",
        server as ServerId,
        error,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets a server's public address override.
pub async fn set_public_address(
    conn: &mut PgConnection,
    server: ServerId,
    address: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO server_routing (server_id, public_address) VALUES ($1, $2)
           ON CONFLICT (server_id) DO UPDATE SET public_address = $2, updated_at = now()"#,
        server as ServerId,
        address,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Every control-plane server still in the pool.
pub async fn control_plane_servers<'e>(e: impl PgExecutor<'e>) -> Result<Vec<ServerId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id AS "id: ServerId" FROM servers
           WHERE is_control_plane AND status <> 'removed' ORDER BY id"#,
    )
    .fetch_all(e)
    .await?)
}

/// Whether any org's wildcard base override is `base`.
pub async fn any_org_with_base<'e>(e: impl PgExecutor<'e>, base: &str) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM org_routing_settings WHERE preview_base_domain = $1) AS "e!""#,
        base,
    )
    .fetch_one(e)
    .await?)
}

/// Org names (domain hosts and www aliases) exactly one label under
/// `base` (custom domains), at most `limit`.
pub async fn names_under<'e>(
    e: impl PgExecutor<'e>,
    base: &str,
    limit: i64,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT d.hostname AS "name!" FROM domains d
           WHERE d.kind = 'custom'
             AND d.hostname NOT LIKE '*.%'
             AND length(d.hostname) > length($1) + 1
             AND right(d.hostname, length($1) + 1) = '.' || $1
             AND strpos(left(d.hostname, length(d.hostname) - length($1) - 1), '.') = 0
           GROUP BY d.hostname ORDER BY d.hostname LIMIT $2"#,
        base,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Stores a panel identity probe (expires after `ttl_secs`).
pub async fn put_panel_probe<'e>(
    e: impl PgExecutor<'e>,
    nonce: &str,
    answer: &str,
    ttl_secs: i64,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO panel_probes (nonce, answer, expires_at)
           VALUES ($1, $2, now() + make_interval(secs => $3::bigint::double precision))"#,
        nonce,
        answer,
        ttl_secs,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The answer of a live probe.
pub async fn panel_probe_answer<'e>(
    e: impl PgExecutor<'e>,
    nonce: &str,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT answer FROM panel_probes WHERE nonce = $1 AND expires_at > now()",
        nonce,
    )
    .fetch_optional(e)
    .await?)
}

/// Removes a probe (and every expired one).
pub async fn delete_panel_probe<'e>(e: impl PgExecutor<'e>, nonce: &str) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM panel_probes WHERE nonce = $1 OR expires_at <= now()",
        nonce,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Remembers the mesh address of a control-plane host that worked.
pub async fn set_mesh_last_good<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    url: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO acme_mesh_last_good (server_id, url) VALUES ($1, $2)
           ON CONFLICT (server_id) DO UPDATE SET url = $2, updated_at = now()
           WHERE acme_mesh_last_good.url <> $2"#,
        server as ServerId,
        url,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The last mesh address of a control-plane host that worked.
pub async fn mesh_last_good<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT url FROM acme_mesh_last_good WHERE server_id = $1",
        server as ServerId,
    )
    .fetch_optional(e)
    .await?)
}
