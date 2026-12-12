//! Customer domains through Cloudflare for SaaS (decision n79): the
//! resources that have them switched on, the zones used for them, and each
//! customer domain (a Cloudflare custom hostname) with its validation
//! state.

use kubeify_core::{OrgId, ResourceId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ------------------------------------------------------------- settings

/// Customer domains switched on for a resource.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// Resource.
    pub resource_id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// Connection.
    pub connection_id: Uuid,
    /// Cloudflare zone ID.
    pub zone_id: String,
    /// Zone name.
    pub zone_name: String,
    /// The resource's domain used as custom origin and CNAME target.
    pub origin_hostname: String,
    /// `ready`, `unverified` (nothing blocks, but no HTTPS request through
    /// Cloudflare reached the app yet), `action_required`, `error`.
    pub status: String,
    /// `[{"kind", "message", "action_url"}]`.
    pub problems: Value,
    /// Last setup check.
    pub checked_at: Option<OffsetDateTime>,
    /// Who switched it on.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Last HTTPS request through Cloudflare to a customer domain that
    /// reached the app.
    pub tls_verified_at: Option<OffsetDateTime>,
    /// The last such request: `{host, status, at, detail}`.
    pub tls_probe: Option<Value>,
}

/// Input of [`upsert_settings`].
#[derive(Debug, Clone)]
pub struct NewSettings<'a> {
    /// Resource.
    pub resource_id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// Connection.
    pub connection_id: Uuid,
    /// Zone ID.
    pub zone_id: &'a str,
    /// Zone name.
    pub zone_name: &'a str,
    /// Origin domain.
    pub origin_hostname: &'a str,
    /// Who.
    pub created_by: Option<UserId>,
}

/// Switches customer domains on (or changes the zone/origin): the setup
/// state starts over (`action_required` until checked).
pub async fn upsert_settings(
    conn: &mut PgConnection,
    s: &NewSettings<'_>,
) -> Result<Settings, DbError> {
    Ok(sqlx::query_as!(
        Settings,
        r#"INSERT INTO customer_domain_settings
               (resource_id, org_id, connection_id, zone_id, zone_name, origin_hostname, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT (resource_id) DO UPDATE SET
               connection_id = EXCLUDED.connection_id, zone_id = EXCLUDED.zone_id,
               zone_name = EXCLUDED.zone_name, origin_hostname = EXCLUDED.origin_hostname,
               status = 'action_required', problems = '[]', checked_at = NULL, updated_at = now(),
               -- A new origin (or zone) has not been checked end to end.
               tls_verified_at = CASE
                   WHEN customer_domain_settings.origin_hostname = EXCLUDED.origin_hostname
                    AND customer_domain_settings.zone_id = EXCLUDED.zone_id
                   THEN customer_domain_settings.tls_verified_at END,
               tls_probe = CASE
                   WHEN customer_domain_settings.origin_hostname = EXCLUDED.origin_hostname
                    AND customer_domain_settings.zone_id = EXCLUDED.zone_id
                   THEN customer_domain_settings.tls_probe END
           RETURNING resource_id AS "resource_id: ResourceId", org_id AS "org_id: OrgId",
                     connection_id, zone_id, zone_name, origin_hostname, status, problems,
                     checked_at, created_by AS "created_by: UserId", created_at, updated_at,
                     tls_verified_at, tls_probe"#,
        s.resource_id as ResourceId,
        s.org_id as OrgId,
        s.connection_id,
        s.zone_id,
        s.zone_name,
        s.origin_hostname,
        s.created_by as Option<UserId>,
    )
    .fetch_one(conn)
    .await?)
}

/// The settings of a resource.
pub async fn get_settings<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Option<Settings>, DbError> {
    Ok(sqlx::query_as!(
        Settings,
        r#"SELECT resource_id AS "resource_id: ResourceId", org_id AS "org_id: OrgId",
                  connection_id, zone_id, zone_name, origin_hostname, status, problems,
                  checked_at, created_by AS "created_by: UserId", created_at, updated_at,
                  tls_verified_at, tls_probe
           FROM customer_domain_settings WHERE resource_id = $1"#,
        resource as ResourceId,
    )
    .fetch_optional(exec)
    .await?)
}

/// Settings whose setup should be checked again: not ready and not checked
/// since `before` (oldest first, at most `limit`).
pub async fn settings_due<'e>(
    exec: impl PgExecutor<'e>,
    ready_before: OffsetDateTime,
    other_before: OffsetDateTime,
    limit: i64,
) -> Result<Vec<Settings>, DbError> {
    Ok(sqlx::query_as!(
        Settings,
        r#"SELECT resource_id AS "resource_id: ResourceId", org_id AS "org_id: OrgId",
                  connection_id, zone_id, zone_name, origin_hostname, status, problems,
                  checked_at, created_by AS "created_by: UserId", created_at, updated_at,
                  tls_verified_at, tls_probe
           FROM customer_domain_settings
           WHERE checked_at IS NULL
              OR (status = 'ready' AND checked_at < $1)
              OR (status <> 'ready' AND checked_at < $2)
           ORDER BY checked_at NULLS FIRST, resource_id
           LIMIT $3"#,
        ready_before,
        other_before,
        limit,
    )
    .fetch_all(exec)
    .await?)
}

/// Records a setup check.
pub async fn record_setup<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
    status: &str,
    problems: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE customer_domain_settings
           SET status = $2, problems = $3, checked_at = now(), updated_at = now()
           WHERE resource_id = $1"#,
        resource as ResourceId,
        status,
        problems,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Records an end-to-end check of a resource's customer domains
/// (`verified`: the request reached the app through Cloudflare).
pub async fn record_probe<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
    probe: &Value,
    verified: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE customer_domain_settings
           SET tls_probe = $2,
               tls_verified_at = CASE WHEN $3 THEN now() ELSE tls_verified_at END
           WHERE resource_id = $1"#,
        resource as ResourceId,
        probe,
        verified,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Makes a resource's setup due for a check now.
pub async fn setup_due<'e>(exec: impl PgExecutor<'e>, resource: ResourceId) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE customer_domain_settings SET checked_at = NULL WHERE resource_id = $1",
        resource as ResourceId,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Switches customer domains off (the caller marked the hostnames
/// `deleting` first). Returns whether a row was removed.
pub async fn delete_settings<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM customer_domain_settings WHERE resource_id = $1",
        resource as ResourceId,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Settings of resources that are deleted (or in a deleted environment or
/// project): the sync job switches them off.
pub async fn settings_of_deleted_resources<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<ResourceId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT s.resource_id AS "id: ResourceId"
           FROM customer_domain_settings s
           JOIN resources r ON r.id = s.resource_id
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = en.project_id
           WHERE r.deleted_at IS NOT NULL OR en.deleted_at IS NOT NULL
              OR p.deleted_at IS NOT NULL"#,
    )
    .fetch_all(exec)
    .await?)
}

/// How many resources use a connection for customer domains.
pub async fn settings_using_connection<'e>(
    exec: impl PgExecutor<'e>,
    connection: Uuid,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM customer_domain_settings WHERE connection_id = $1"#,
        connection,
    )
    .fetch_one(exec)
    .await?)
}

/// How many resources use a zone, other than `except`.
pub async fn settings_in_zone<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
    except: ResourceId,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM customer_domain_settings
           WHERE zone_id = $1 AND resource_id <> $2"#,
        zone_id,
        except as ResourceId,
    )
    .fetch_one(exec)
    .await?)
}

/// Whether some resource's customer domains use `hostname` as their
/// origin (the domain must not go away under them).
pub async fn origin_users<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
    hostname: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM customer_domain_settings
                          WHERE resource_id = $1 AND origin_hostname = $2) AS "e!""#,
        resource as ResourceId,
        hostname,
    )
    .fetch_one(exec)
    .await?)
}

// ---------------------------------------------------------------- zones

/// A zone used for customer domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaasZone {
    /// Zone ID.
    pub zone_id: String,
    /// Connection that set it up.
    pub connection_id: Uuid,
    /// Zone name.
    pub zone_name: String,
    /// Fallback origin.
    pub fallback_origin: Option<String>,
    /// Kubeify set the fallback origin.
    pub fallback_set: bool,
    /// The fallback origin's record, when Kubeify created it.
    pub fallback_record_id: Option<String>,
    /// Cloudflare's status of the fallback origin.
    pub fallback_status: Option<String>,
    /// Kubeify's `ssl: full` rule for the zone's customer domains is wanted
    /// (a customer domain got `526` under Full (strict)).
    pub ssl_full_rule: bool,
    /// The host names the rule covers now.
    pub ssl_full_hosts: Vec<String>,
    /// `none`, `ok`, `missing_permission`, `error`.
    pub ssl_full_state: String,
    /// Why the last write failed.
    pub ssl_full_detail: Option<String>,
}

impl SaasZone {
    /// A zone row not stored yet.
    #[must_use]
    pub fn new(zone_id: &str, connection_id: Uuid, zone_name: &str) -> Self {
        Self {
            zone_id: zone_id.to_owned(),
            connection_id,
            zone_name: zone_name.to_owned(),
            fallback_origin: None,
            fallback_set: false,
            fallback_record_id: None,
            fallback_status: None,
            ssl_full_rule: false,
            ssl_full_hosts: Vec::new(),
            ssl_full_state: "none".to_owned(),
            ssl_full_detail: None,
        }
    }
}

/// A zone by ID.
pub async fn get_zone<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
) -> Result<Option<SaasZone>, DbError> {
    Ok(sqlx::query_as!(
        SaasZone,
        r#"SELECT zone_id, connection_id, zone_name, fallback_origin, fallback_set,
                  fallback_record_id, fallback_status, ssl_full_rule, ssl_full_hosts,
                  ssl_full_state, ssl_full_detail
           FROM cloudflare_saas_zones WHERE zone_id = $1"#,
        zone_id,
    )
    .fetch_optional(exec)
    .await?)
}

/// Zones whose `ssl: full` rule is wanted or still at Cloudflare.
pub async fn ssl_full_zones<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<SaasZone>, DbError> {
    Ok(sqlx::query_as!(
        SaasZone,
        r#"SELECT zone_id, connection_id, zone_name, fallback_origin, fallback_set,
                  fallback_record_id, fallback_status, ssl_full_rule, ssl_full_hosts,
                  ssl_full_state, ssl_full_detail
           FROM cloudflare_saas_zones
           WHERE ssl_full_rule OR cardinality(ssl_full_hosts) > 0 OR ssl_full_state <> 'none'
           ORDER BY zone_id"#,
    )
    .fetch_all(exec)
    .await?)
}

/// Asks for (or stops asking for) the zone's `ssl: full` rule.
pub async fn want_ssl_full<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
    on: bool,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE cloudflare_saas_zones SET ssl_full_rule = $2, updated_at = now()
           WHERE zone_id = $1 AND ssl_full_rule <> $2"#,
        zone_id,
        on,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Records the outcome of writing the zone's `ssl: full` rule.
pub async fn record_ssl_full<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
    hosts: &[String],
    state: &str,
    detail: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE cloudflare_saas_zones
           SET ssl_full_hosts = $2, ssl_full_state = $3, ssl_full_detail = $4, updated_at = now()
           WHERE zone_id = $1"#,
        zone_id,
        hosts,
        state,
        detail,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// The customer domains a zone's `ssl: full` rule covers: those at
/// Cloudflare (Kubeify's), not being removed.
pub async fn full_rule_hosts<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT hostname FROM custom_hostnames
           WHERE zone_id = $1 AND cf_id IS NOT NULL AND state NOT IN ('deleting', 'conflict')
           ORDER BY hostname"#,
        zone_id,
    )
    .fetch_all(exec)
    .await?)
}

/// Zones whose setup a connection holds (its fallback origin, its rule).
pub async fn zones_of_connection<'e>(
    exec: impl PgExecutor<'e>,
    connection: Uuid,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT zone_id FROM cloudflare_saas_zones WHERE connection_id = $1 ORDER BY zone_id",
        connection,
    )
    .fetch_all(exec)
    .await?)
}

/// Another connection customer domains use in `zone_id` (one that may take
/// over the zone's setup), if any.
pub async fn other_zone_connection<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
    except: Uuid,
) -> Result<Option<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT connection_id FROM customer_domain_settings
           WHERE zone_id = $1 AND connection_id <> $2
           ORDER BY created_at, resource_id LIMIT 1"#,
        zone_id,
        except,
    )
    .fetch_optional(exec)
    .await?)
}

/// Hands a zone's setup to another connection (the zone's objects are
/// Kubeify's, not the token's).
pub async fn move_zone<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
    connection: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cloudflare_saas_zones SET connection_id = $2, updated_at = now() WHERE zone_id = $1",
        zone_id,
        connection,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Stores what Kubeify knows about a zone's setup (the fallback origin
/// part; the SSL rule has its own writes).
pub async fn upsert_zone<'e>(exec: impl PgExecutor<'e>, z: &SaasZone) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO cloudflare_saas_zones
               (zone_id, connection_id, zone_name, fallback_origin, fallback_set,
                fallback_record_id, fallback_status)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT (zone_id) DO UPDATE SET
               connection_id = EXCLUDED.connection_id, zone_name = EXCLUDED.zone_name,
               fallback_origin = EXCLUDED.fallback_origin, fallback_set = EXCLUDED.fallback_set,
               fallback_record_id = EXCLUDED.fallback_record_id,
               fallback_status = EXCLUDED.fallback_status, updated_at = now()"#,
        z.zone_id,
        z.connection_id,
        z.zone_name,
        z.fallback_origin,
        z.fallback_set,
        z.fallback_record_id,
        z.fallback_status,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Zones no resource and no customer domain uses any more.
pub async fn unused_zones<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT z.zone_id FROM cloudflare_saas_zones z
           WHERE NOT EXISTS (SELECT 1 FROM customer_domain_settings s WHERE s.zone_id = z.zone_id)
             AND NOT EXISTS (SELECT 1 FROM custom_hostnames h WHERE h.zone_id = z.zone_id)"#
    )
    .fetch_all(exec)
    .await?)
}

/// A zone whose fallback origin the managed DNS reconciler (n78) keeps a
/// record for: the zone, the connection that set it up and its owner, the
/// fallback origin as last read, and an origin domain of a resource using
/// the zone (None: no resource uses it any more).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackZone {
    /// Zone ID.
    pub zone_id: String,
    /// Zone name.
    pub zone_name: String,
    /// Connection that set it up.
    pub connection_id: Uuid,
    /// The connection's org (None: instance).
    pub org_id: Option<OrgId>,
    /// Fallback origin as last read.
    pub fallback_origin: Option<String>,
    /// Kubeify set it.
    pub fallback_set: bool,
    /// The first origin domain of a resource using the zone.
    pub origin_hostname: Option<String>,
}

/// Every zone used for customer domains, for the DNS reconciler.
pub async fn fallback_zones<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<FallbackZone>, DbError> {
    Ok(sqlx::query_as!(
        FallbackZone,
        r#"SELECT z.zone_id, z.zone_name, z.connection_id, c.org_id AS "org_id: OrgId",
                  z.fallback_origin, z.fallback_set,
                  (SELECT s.origin_hostname FROM customer_domain_settings s
                   WHERE s.zone_id = z.zone_id
                   ORDER BY s.created_at, s.resource_id LIMIT 1) AS "origin_hostname?"
           FROM cloudflare_saas_zones z
           JOIN cloudflare_connections c ON c.id = z.connection_id
           ORDER BY z.zone_id"#,
    )
    .fetch_all(exec)
    .await?)
}

/// The origin domains customer domains ride on (n79; the reconciler of
/// n78 keeps them proxied).
pub async fn origin_hostnames<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT DISTINCT origin_hostname FROM customer_domain_settings ORDER BY origin_hostname"
    )
    .fetch_all(exec)
    .await?)
}

/// Whether some resource's customer domains use `hostname` (any resource)
/// as their origin.
pub async fn is_origin<'e>(exec: impl PgExecutor<'e>, hostname: &str) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM customer_domain_settings
                          WHERE origin_hostname = $1) AS "e!""#,
        hostname,
    )
    .fetch_one(exec)
    .await?)
}

/// Makes the setups in a zone due for a check now (something they wait
/// for changed, e.g. the fallback origin's record).
pub async fn setups_due_in_zone<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "UPDATE customer_domain_settings SET checked_at = NULL WHERE zone_id = $1",
        zone_id
    )
    .execute(exec)
    .await?
    .rows_affected())
}

/// Forgets a zone.
pub async fn delete_zone<'e>(exec: impl PgExecutor<'e>, zone_id: &str) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM cloudflare_saas_zones WHERE zone_id = $1",
        zone_id
    )
    .execute(exec)
    .await?;
    Ok(())
}

// ------------------------------------------------------------ hostnames

/// A customer domain.
#[derive(Debug, Clone, PartialEq)]
pub struct CustomHostname {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Resource (None: the resource is gone; removal pending).
    pub resource_id: Option<ResourceId>,
    /// Connection.
    pub connection_id: Option<Uuid>,
    /// Zone ID.
    pub zone_id: String,
    /// Host name.
    pub hostname: String,
    /// Cloudflare's ID.
    pub cf_id: Option<String>,
    /// `pending`, `active`, `failed`, `deleting`, `conflict` (Cloudflare
    /// has a custom hostname of this name Kubeify did not create).
    pub state: String,
    /// Cloudflare's hostname status.
    pub cf_status: Option<String>,
    /// Cloudflare's certificate status.
    pub ssl_status: Option<String>,
    /// `http` or `txt`.
    pub ssl_method: String,
    /// Ownership records.
    pub ownership: Value,
    /// Certificate validation records.
    pub ssl_records: Value,
    /// Cloudflare's errors.
    pub errors: Vec<String>,
    /// Certificate expiry.
    pub ssl_expires_at: Option<OffsetDateTime>,
    /// Polls since the last change.
    pub checks: i32,
    /// Next poll.
    pub next_check_at: OffsetDateTime,
    /// Last poll.
    pub last_checked_at: Option<OffsetDateTime>,
    /// Last poll's failure.
    pub last_error: Option<String>,
    /// Notifications sent.
    pub alerted: Vec<String>,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// When it became active.
    pub activated_at: Option<OffsetDateTime>,
    /// When Kubeify first asked Cloudflare to create it (the start of the
    /// window in which a custom hostname found there is Kubeify's).
    pub create_requested_at: Option<OffsetDateTime>,
    /// The custom origin that request named.
    pub create_origin: Option<String>,
}

/// Input of [`insert`].
#[derive(Debug, Clone)]
pub struct NewCustomHostname<'a> {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Resource.
    pub resource_id: ResourceId,
    /// Connection.
    pub connection_id: Uuid,
    /// Zone.
    pub zone_id: &'a str,
    /// Host name.
    pub hostname: &'a str,
    /// `http` or `txt`.
    pub ssl_method: &'a str,
    /// Creator.
    pub created_by: Option<UserId>,
}

/// Inserts a customer domain (state `pending`, not yet at Cloudflare). The
/// sync job leaves it alone for two minutes, while the request that
/// inserted it creates it at Cloudflare (it picks it up if that request
/// died half-way).
pub async fn insert(
    conn: &mut PgConnection,
    h: &NewCustomHostname<'_>,
) -> Result<CustomHostname, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"INSERT INTO custom_hostnames
               (id, org_id, resource_id, connection_id, zone_id, hostname, ssl_method, created_by,
                next_check_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + interval '2 minutes')
           RETURNING id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                     connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                     ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                     next_check_at, last_checked_at, last_error, alerted,
                     created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                     create_requested_at, create_origin"#,
        h.id,
        h.org_id as OrgId,
        h.resource_id as ResourceId,
        h.connection_id,
        h.zone_id,
        h.hostname,
        h.ssl_method,
        h.created_by as Option<UserId>,
    )
    .fetch_one(conn)
    .await?)
}

/// A customer domain by ID.
pub async fn get<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"SELECT id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                  connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                  ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                  next_check_at, last_checked_at, last_error, alerted,
                  created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                  create_requested_at, create_origin
           FROM custom_hostnames WHERE id = $1"#,
        id,
    )
    .fetch_optional(exec)
    .await?)
}

/// A customer domain by host name (any org, any state).
pub async fn by_hostname<'e>(
    exec: impl PgExecutor<'e>,
    hostname: &str,
) -> Result<Option<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"SELECT id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                  connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                  ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                  next_check_at, last_checked_at, last_error, alerted,
                  created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                  create_requested_at, create_origin
           FROM custom_hostnames WHERE hostname = $1"#,
        hostname,
    )
    .fetch_optional(exec)
    .await?)
}

/// A resource's customer domains (newest first; `deleting` ones too).
pub async fn list_for_resource<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Vec<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"SELECT id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                  connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                  ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                  next_check_at, last_checked_at, last_error, alerted,
                  created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                  create_requested_at, create_origin
           FROM custom_hostnames WHERE resource_id = $1
           ORDER BY created_at DESC, id DESC"#,
        resource as ResourceId,
    )
    .fetch_all(exec)
    .await?)
}

/// Customer domains counted against the caps: `(this resource, this org)`
/// (rows being removed do not count).
pub async fn counts<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
    org: OrgId,
) -> Result<(i64, i64), DbError> {
    let r = sqlx::query!(
        r#"SELECT count(*) FILTER (WHERE resource_id = $1) AS "resource!",
                  count(*) AS "org!"
           FROM custom_hostnames WHERE org_id = $2 AND state <> 'deleting'"#,
        resource as ResourceId,
        org as OrgId,
    )
    .fetch_one(exec)
    .await?;
    Ok((r.resource, r.org))
}

/// Customer domains due for a poll (at most `limit`, oldest first).
pub async fn due<'e>(
    exec: impl PgExecutor<'e>,
    limit: i64,
) -> Result<Vec<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"SELECT id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                  connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                  ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                  next_check_at, last_checked_at, last_error, alerted,
                  created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                  create_requested_at, create_origin
           FROM custom_hostnames WHERE next_check_at <= now()
           ORDER BY next_check_at, id LIMIT $1"#,
        limit,
    )
    .fetch_all(exec)
    .await?)
}

/// What Cloudflare reported for a customer domain.
#[derive(Debug, Clone)]
pub struct Observed<'a> {
    /// Cloudflare's ID.
    pub cf_id: Option<&'a str>,
    /// Kubeify's summary state.
    pub state: &'a str,
    /// Hostname status.
    pub cf_status: Option<&'a str>,
    /// Certificate status.
    pub ssl_status: Option<&'a str>,
    /// Ownership records.
    pub ownership: &'a Value,
    /// Certificate records.
    pub ssl_records: &'a Value,
    /// Errors.
    pub errors: &'a [String],
    /// Certificate expiry.
    pub ssl_expires_at: Option<OffsetDateTime>,
    /// Polls since the last change.
    pub checks: i32,
    /// Next poll.
    pub next_check_at: OffsetDateTime,
}

/// Records what Cloudflare reported (never revives a `deleting` row).
/// Returns the updated row (None: deleted or being deleted meanwhile).
pub async fn record_observed<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    o: &Observed<'_>,
) -> Result<Option<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"UPDATE custom_hostnames SET
               cf_id = COALESCE($2, cf_id), state = $3, cf_status = $4, ssl_status = $5,
               ownership = $6, ssl_records = $7, errors = $8, ssl_expires_at = $9,
               checks = $10, next_check_at = $11, last_checked_at = now(), last_error = NULL,
               activated_at = CASE WHEN $3 = 'active' THEN COALESCE(activated_at, now())
                                   ELSE activated_at END,
               updated_at = now()
           WHERE id = $1 AND state <> 'deleting'
           RETURNING id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                     connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                     ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                     next_check_at, last_checked_at, last_error, alerted,
                     created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                     create_requested_at, create_origin"#,
        id,
        o.cf_id,
        o.state,
        o.cf_status,
        o.ssl_status,
        o.ownership,
        o.ssl_records,
        o.errors,
        o.ssl_expires_at,
        o.checks,
        o.next_check_at,
    )
    .fetch_optional(exec)
    .await?)
}

/// Records a failed poll or removal (Cloudflare unreachable, token
/// refused): the row keeps its state.
pub async fn record_failure<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    error: &str,
    checks: i32,
    next_check_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE custom_hostnames SET last_error = $2, checks = $3, next_check_at = $4,
               last_checked_at = now(), updated_at = now()
           WHERE id = $1"#,
        id,
        error,
        checks,
        next_check_at,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Records that Kubeify is about to ask Cloudflare to create the custom
/// hostname (kept from the first attempt). Returns that moment (None: the
/// row is gone).
pub async fn mark_create_requested<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    origin: &str,
) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE custom_hostnames
           SET create_requested_at = COALESCE(create_requested_at, now()),
               create_origin = COALESCE(create_origin, $2), updated_at = now()
           WHERE id = $1
           RETURNING create_requested_at AS "at!""#,
        id,
        origin,
    )
    .fetch_optional(exec)
    .await?)
}

/// Records Cloudflare's ID of a custom hostname Kubeify created, also on a
/// row being removed meanwhile (so the removal finds it).
pub async fn record_cf_id<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    cf_id: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE custom_hostnames SET cf_id = $2 WHERE id = $1 AND cf_id IS NULL",
        id,
        cf_id,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Marks a customer domain as a `conflict`: Cloudflare has a custom
/// hostname of the name that Kubeify did not create (left alone).
pub async fn record_conflict<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    error: &str,
    next_check_at: OffsetDateTime,
) -> Result<Option<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"UPDATE custom_hostnames SET
               state = 'conflict', cf_status = NULL, ssl_status = NULL, ownership = '{}',
               ssl_records = '[]', errors = ARRAY[$2::text], checks = 0, next_check_at = $3,
               last_checked_at = now(), last_error = NULL, updated_at = now()
           WHERE id = $1 AND state <> 'deleting'
           RETURNING id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                     connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                     ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                     next_check_at, last_checked_at, last_error, alerted,
                     created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                     create_requested_at, create_origin"#,
        id,
        error,
        next_check_at,
    )
    .fetch_optional(exec)
    .await?)
}

/// Customer domains (any state) whose removal at Cloudflare goes through a
/// connection.
pub async fn using_connection<'e>(
    exec: impl PgExecutor<'e>,
    connection: Uuid,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM custom_hostnames WHERE connection_id = $1"#,
        connection,
    )
    .fetch_one(exec)
    .await?)
}

/// What an organization still has at Cloudflare through customer domains:
/// `(customer domains, zones set up through its connections)`.
pub async fn left_for_org<'e>(
    exec: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<(i64, i64), DbError> {
    let r = sqlx::query!(
        r#"SELECT (SELECT count(*) FROM custom_hostnames WHERE org_id = $1) AS "hostnames!",
                  (SELECT count(*) FROM cloudflare_saas_zones z
                   JOIN cloudflare_connections c ON c.id = z.connection_id
                   WHERE c.org_id = $1) AS "zones!""#,
        org as OrgId,
    )
    .fetch_one(exec)
    .await?;
    Ok((r.hostnames, r.zones))
}

/// A customer domain of any organization one label under `base` (what the
/// instance's generated names' wildcard `*.base` would cover), if any.
pub async fn any_org_under<'e>(
    exec: impl PgExecutor<'e>,
    base: &str,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT hostname FROM custom_hostnames
           WHERE length(hostname) > length($1) + 1
             AND right(hostname, length($1) + 1) = '.' || $1
             AND strpos(left(hostname, length(hostname) - length($1) - 1), '.') = 0
           ORDER BY hostname LIMIT 1"#,
        base,
    )
    .fetch_optional(exec)
    .await?)
}

/// A customer domain of another organization one label under `base` (what
/// a wildcard `*.base` would cover), if any.
pub async fn other_org_under<'e>(
    exec: impl PgExecutor<'e>,
    base: &str,
    org: OrgId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT hostname FROM custom_hostnames
           WHERE org_id <> $2
             AND length(hostname) > length($1) + 1
             AND right(hostname, length($1) + 1) = '.' || $1
             AND strpos(left(hostname, length(hostname) - length($1) - 1), '.') = 0
           ORDER BY hostname LIMIT 1"#,
        base,
        org as OrgId,
    )
    .fetch_optional(exec)
    .await?)
}

/// A resource's active customer domains (the end-to-end check's
/// candidates), longest active first.
pub async fn active_for_resource<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
    limit: i64,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT hostname FROM custom_hostnames
           WHERE resource_id = $1 AND state = 'active' AND cf_id IS NOT NULL
           ORDER BY activated_at NULLS LAST, hostname LIMIT $2"#,
        resource as ResourceId,
        limit,
    )
    .fetch_all(exec)
    .await?)
}

/// Asks for a poll now (e.g. after the customer changed DNS).
pub async fn poll_now<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE custom_hostnames SET next_check_at = now(), checks = 0 WHERE id = $1",
        id
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Marks a customer domain for removal (the sync job removes it at
/// Cloudflare, then the row). Returns whether it was live.
pub async fn mark_deleting<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE custom_hostnames SET state = 'deleting', next_check_at = now(), checks = 0,
               updated_at = now()
           WHERE id = $1 AND state <> 'deleting'"#,
        id
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Marks every customer domain of a resource for removal.
pub async fn mark_resource_deleting<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE custom_hostnames SET state = 'deleting', next_check_at = now(), checks = 0,
               updated_at = now()
           WHERE resource_id = $1 AND state <> 'deleting'"#,
        resource as ResourceId,
    )
    .execute(exec)
    .await?
    .rows_affected())
}

/// Marks customer domains whose resource is gone for removal.
pub async fn mark_orphans_deleting<'e>(exec: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE custom_hostnames SET state = 'deleting', next_check_at = now(), checks = 0,
               updated_at = now()
           WHERE resource_id IS NULL AND state <> 'deleting'"#,
    )
    .execute(exec)
    .await?
    .rows_affected())
}

/// Removes a row (after its removal at Cloudflare).
pub async fn delete_row<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM custom_hostnames WHERE id = $1", id)
        .execute(exec)
        .await?;
    Ok(())
}

/// Records a notification as sent; false when it already was.
pub async fn mark_alerted<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    key: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE custom_hostnames SET alerted = array_append(alerted, $2)
           WHERE id = $1 AND NOT ($2 = ANY (alerted))"#,
        id,
        key,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Forgets notifications whose state ended (so they are sent again if it
/// comes back).
pub async fn retain_alerted<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    keys: &[String],
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE custom_hostnames
           SET alerted = ARRAY(SELECT k FROM unnest(alerted) k WHERE k = ANY ($2))
           WHERE id = $1"#,
        id,
        keys,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// One routed customer domain: `(resource, origin host name, host name)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routed {
    /// Resource.
    pub resource_id: ResourceId,
    /// The resource's domain they ride on.
    pub origin_hostname: String,
    /// The customer's name.
    pub hostname: String,
}

/// Customer domains the edges route: accepted by Cloudflare, not being
/// removed, on a resource that still has customer domains switched on.
/// (Cloudflare only sends traffic for active ones; routing the rest early
/// avoids a gap until the next poll.)
pub async fn routed<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<Routed>, DbError> {
    Ok(sqlx::query_as!(
        Routed,
        r#"SELECT h.resource_id AS "resource_id!: ResourceId", s.origin_hostname, h.hostname
           FROM custom_hostnames h
           JOIN customer_domain_settings s ON s.resource_id = h.resource_id
           WHERE h.state <> 'deleting' AND h.cf_id IS NOT NULL
           ORDER BY h.hostname"#,
    )
    .fetch_all(exec)
    .await?)
}
