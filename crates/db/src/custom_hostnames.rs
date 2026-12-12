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
    /// An instance admin switched it on with an instance connection (an
    /// explicit delegation that outlives the single-organization rule).
    pub delegated: bool,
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
    /// See [`Settings::delegated`].
    pub delegated: bool,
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
               (resource_id, org_id, connection_id, zone_id, zone_name, origin_hostname, created_by,
                delegated)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (resource_id) DO UPDATE SET
               connection_id = EXCLUDED.connection_id, delegated = EXCLUDED.delegated, zone_id = EXCLUDED.zone_id,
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
                     tls_verified_at, tls_probe, delegated"#,
        s.resource_id as ResourceId,
        s.org_id as OrgId,
        s.connection_id,
        s.zone_id,
        s.zone_name,
        s.origin_hostname,
        s.created_by as Option<UserId>,
        s.delegated,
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
                  tls_verified_at, tls_probe, delegated
           FROM customer_domain_settings WHERE resource_id = $1"#,
        resource as ResourceId,
    )
    .fetch_optional(exec)
    .await?)
}

/// Every resource's settings in a zone (oldest first).
pub async fn settings_of_zone<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
) -> Result<Vec<Settings>, DbError> {
    Ok(sqlx::query_as!(
        Settings,
        r#"SELECT resource_id AS "resource_id: ResourceId", org_id AS "org_id: OrgId",
                  connection_id, zone_id, zone_name, origin_hostname, status, problems,
                  checked_at, created_by AS "created_by: UserId", created_at, updated_at,
                  tls_verified_at, tls_probe, delegated
           FROM customer_domain_settings WHERE zone_id = $1
           ORDER BY created_at, resource_id"#,
        zone_id,
    )
    .fetch_all(exec)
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
                  tls_verified_at, tls_probe, delegated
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

/// The resources (`(id, "project / resource")`) that use a connection for
/// customer domains, deleted ones included (their setting goes with their
/// purge).
pub async fn resources_using_connection<'e>(
    exec: impl PgExecutor<'e>,
    connection: Uuid,
) -> Result<Vec<(Uuid, String)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT s.resource_id, p.name AS project, r.name AS resource
           FROM customer_domain_settings s
           JOIN resources r ON r.id = s.resource_id
           JOIN projects p ON p.id = r.project_id
           WHERE s.connection_id = $1
           ORDER BY p.name, r.name"#,
        connection,
    )
    .fetch_all(exec)
    .await?
    .into_iter()
    .map(|r| (r.resource_id, format!("{} / {}", r.project, r.resource)))
    .collect())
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
    /// The fallback origin setting's `created_at` as Cloudflare returned
    /// it to Kubeify's own successful PUT (its identity, Sol H5).
    pub fallback_created_at: Option<OffsetDateTime>,
    /// Its `updated_at` then.
    pub fallback_updated_at: Option<OffsetDateTime>,
    /// The fallback origin Kubeify is setting (the record name), stored
    /// before its `PUT` and cleared once the outcome is known (Sol r4: a
    /// lost answer may hide a setting that took effect). Not ownership.
    pub fallback_attempt: Option<String>,
    /// When that attempt started.
    pub fallback_attempt_at: Option<OffsetDateTime>,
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
            fallback_created_at: None,
            fallback_updated_at: None,
            fallback_attempt: None,
            fallback_attempt_at: None,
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
                  fallback_record_id, fallback_status, fallback_created_at, fallback_updated_at,
                  fallback_attempt, fallback_attempt_at
           FROM cloudflare_saas_zones WHERE zone_id = $1"#,
        zone_id,
    )
    .fetch_optional(exec)
    .await?)
}

// ------------------------------------------------------ ssl: full rules

/// Kubeify's `ssl: full` rules of one zone written through one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullRule {
    /// Zone ID.
    pub zone_id: String,
    /// Connection.
    pub connection_id: Uuid,
    /// Zone name.
    pub zone_name: String,
    /// The host names the rules cover now.
    pub hosts: Vec<String>,
    /// `none`, `ok`, `missing_permission`, `error`.
    pub state: String,
    /// Why the last write failed.
    pub detail: Option<String>,
    /// Last write.
    pub updated_at: OffsetDateTime,
}

/// Every zone and connection with `ssl: full` rules (or a failed write).
pub async fn full_rules<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<FullRule>, DbError> {
    Ok(sqlx::query_as!(
        FullRule,
        r#"SELECT zone_id, connection_id, zone_name, hosts, state, detail, updated_at
           FROM custom_hostname_full_rules ORDER BY zone_id, connection_id"#,
    )
    .fetch_all(exec)
    .await?)
}

/// Records the outcome of writing a zone's rules through a connection.
pub async fn record_full_rule<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
    connection: Uuid,
    zone_name: &str,
    hosts: &[String],
    state: &str,
    detail: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO custom_hostname_full_rules
               (zone_id, connection_id, zone_name, hosts, state, detail)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (zone_id, connection_id) DO UPDATE SET
               zone_name = EXCLUDED.zone_name, hosts = EXCLUDED.hosts, state = EXCLUDED.state,
               detail = EXCLUDED.detail, updated_at = now()"#,
        zone_id,
        connection,
        zone_name,
        hosts,
        state,
        detail,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Asks for the zone's rules through a connection to be read and written
/// again at the next pass (a customer domain with the exception still got
/// Cloudflare's 526: a later rule may decide for it).
pub async fn full_rule_stale<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
    connection: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE custom_hostname_full_rules SET updated_at = now() - interval '1 day'
           WHERE zone_id = $1 AND connection_id = $2"#,
        zone_id,
        connection,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Forgets a zone's rules through a connection (removed at Cloudflare, or
/// left there explicitly).
pub async fn delete_full_rule<'e>(
    exec: impl PgExecutor<'e>,
    zone_id: &str,
    connection: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM custom_hostname_full_rules WHERE zone_id = $1 AND connection_id = $2",
        zone_id,
        connection,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// The zones where Kubeify keeps `ssl: full` rules through a connection.
pub async fn full_rules_of_connection<'e>(
    exec: impl PgExecutor<'e>,
    connection: Uuid,
) -> Result<Vec<ZoneObject>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT zone_id, zone_name, connection_id FROM custom_hostname_full_rules
           WHERE connection_id = $1 ORDER BY zone_name"#,
        connection,
    )
    .fetch_all(exec)
    .await?
    .into_iter()
    .map(|r| (r.zone_id, r.zone_name, r.connection_id))
    .collect())
}

/// A customer domain with Kubeify's `ssl: full` exception, and what it is
/// written through: the connection of its resource's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    /// Zone ID.
    pub zone_id: String,
    /// Zone name.
    pub zone_name: String,
    /// The settings' connection.
    pub connection_id: Uuid,
    /// The resource.
    pub resource_id: ResourceId,
    /// Host name.
    pub hostname: String,
}

/// Customer domains whose exception is on: at Cloudflare (Kubeify's), not
/// being removed, on a resource with customer domains switched on.
pub async fn exceptions<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<Exception>, DbError> {
    Ok(sqlx::query_as!(
        Exception,
        r#"SELECT h.zone_id, s.zone_name, s.connection_id,
                  h.resource_id AS "resource_id!: ResourceId", h.hostname
           FROM custom_hostnames h
           JOIN customer_domain_settings s ON s.resource_id = h.resource_id
           WHERE h.ssl_exception = 'on' AND h.cf_id IS NOT NULL
             AND h.state NOT IN ('deleting', 'conflict') AND s.zone_id = h.zone_id
           ORDER BY h.zone_id, s.connection_id, h.hostname"#,
    )
    .fetch_all(exec)
    .await?)
}

/// Sets a customer domain's exception (`none`, `on`, `declined`). Returns
/// whether it changed.
pub async fn set_ssl_exception<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    value: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE custom_hostnames
           SET ssl_exception = $2, ssl_exception_at = now(), strict_526_at = NULL,
               probe_next_at = now(), updated_at = now()
           WHERE id = $1 AND ssl_exception <> $2"#,
        id,
        value,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

// ---------------------------------------------------- end-to-end checks

/// The key of the end-to-end check's answers.
pub async fn probe_key<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<u8>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT key FROM custom_hostname_probe_key WHERE id")
            .fetch_one(exec)
            .await?,
    )
}

/// Active customer domains due for an end-to-end check (at most `limit`).
pub async fn probe_due<'e>(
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
                  create_requested_at, create_origin, op_token, op_until, create_answer_at,
                  conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                  probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                  strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate
           FROM custom_hostnames
           WHERE state = 'active' AND cf_id IS NOT NULL AND resource_id IS NOT NULL
             AND (probe_next_at IS NULL OR probe_next_at <= now())
           ORDER BY probe_next_at NULLS FIRST, id LIMIT $1"#,
        limit,
    )
    .fetch_all(exec)
    .await?)
}

/// What one end-to-end check found.
#[derive(Debug, Clone)]
pub struct HostProbe<'a> {
    /// `reached`, `cloudflare_526`, `edge_error`, `not_through`.
    pub result: &'a str,
    /// Detail.
    pub detail: Option<&'a str>,
    /// The first Cloudflare 526 of the current run (None: no run).
    pub strict_526_at: Option<OffsetDateTime>,
    /// Next check.
    pub next_at: OffsetDateTime,
}

/// Records an end-to-end check of a customer domain (a success sets
/// `tls_verified_at`).
pub async fn record_host_probe<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    p: &HostProbe<'_>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE custom_hostnames
           SET probe_result = $2, probe_detail = $3, probe_at = now(), strict_526_at = $4,
               probe_next_at = $5,
               tls_verified_at = CASE WHEN $2 = 'reached' THEN now() ELSE tls_verified_at END
           WHERE id = $1"#,
        id,
        p.result,
        p.detail,
        p.strict_526_at,
        p.next_at,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// A resource's customer domains' end-to-end checks: `(host, result,
/// detail, exception)` of active ones whose last check did not reach the
/// app, and whether any ever did.
pub async fn probe_summary<'e>(
    exec: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<ProbeSummary, DbError> {
    let rows = sqlx::query!(
        r#"SELECT hostname, probe_result, probe_detail, ssl_exception,
                  tls_verified_at IS NOT NULL AS "verified!"
           FROM custom_hostnames
           WHERE resource_id = $1 AND state = 'active' AND cf_id IS NOT NULL
           ORDER BY hostname"#,
        resource as ResourceId,
    )
    .fetch_all(exec)
    .await?;
    let mut out = ProbeSummary::default();
    for r in rows {
        out.active += 1;
        out.verified |= r.verified;
        if r.ssl_exception == "on" {
            out.exceptions.push(r.hostname.clone());
        }
        match r.probe_result.as_deref() {
            Some("reached") | None => {}
            Some(res) => out
                .failing
                .push((r.hostname, res.to_owned(), r.probe_detail)),
        }
    }
    Ok(out)
}

/// See [`probe_summary`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeSummary {
    /// Active customer domains.
    pub active: i64,
    /// Some check reached the app.
    pub verified: bool,
    /// Customer domains with the `ssl: full` exception.
    pub exceptions: Vec<String>,
    /// `(host, result, detail)` of those whose last check did not reach it.
    pub failing: Vec<(String, String, Option<String>)>,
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
                fallback_record_id, fallback_status, fallback_created_at, fallback_updated_at,
                fallback_attempt, fallback_attempt_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           ON CONFLICT (zone_id) DO UPDATE SET
               connection_id = EXCLUDED.connection_id, zone_name = EXCLUDED.zone_name,
               fallback_origin = EXCLUDED.fallback_origin, fallback_set = EXCLUDED.fallback_set,
               fallback_record_id = EXCLUDED.fallback_record_id,
               fallback_status = EXCLUDED.fallback_status,
               fallback_created_at = EXCLUDED.fallback_created_at,
               fallback_updated_at = EXCLUDED.fallback_updated_at,
               fallback_attempt = EXCLUDED.fallback_attempt,
               fallback_attempt_at = EXCLUDED.fallback_attempt_at, updated_at = now()"#,
        z.zone_id,
        z.connection_id,
        z.zone_name,
        z.fallback_origin,
        z.fallback_set,
        z.fallback_record_id,
        z.fallback_status,
        z.fallback_created_at,
        z.fallback_updated_at,
        z.fallback_attempt,
        z.fallback_attempt_at,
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
    /// A fallback origin Kubeify set out to set, outcome not known yet.
    pub fallback_attempt: Option<String>,
    /// The first origin domain of a resource using the zone.
    pub origin_hostname: Option<String>,
}

/// Every zone used for customer domains, for the DNS reconciler.
pub async fn fallback_zones<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<FallbackZone>, DbError> {
    Ok(sqlx::query_as!(
        FallbackZone,
        r#"SELECT z.zone_id, z.zone_name, z.connection_id, c.org_id AS "org_id: OrgId",
                  z.fallback_origin, z.fallback_set, z.fallback_attempt,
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
    /// The lease of the operation running on the row (see [`claim`]).
    pub op_token: Option<Uuid>,
    /// When that lease ends.
    pub op_until: Option<OffsetDateTime>,
    /// When the last create request answered, failed or timed out (the
    /// end of the window in which a custom hostname found later can be
    /// Kubeify's; set to the latest possible moment before the request).
    pub create_answer_at: Option<OffsetDateTime>,
    /// `existing` or `unproven` (state `conflict`).
    pub conflict_reason: Option<String>,
    /// Cloudflare's ID of the custom hostname found in a conflict.
    pub conflict_cf_id: Option<String>,
    /// Removal at Cloudflare failing since.
    pub cleanup_failing_since: Option<OffsetDateTime>,
    /// `auth` or `zone_gone`: the removal cannot succeed as things stand.
    pub cleanup_blocked: Option<String>,
    /// Next end-to-end check.
    pub probe_next_at: Option<OffsetDateTime>,
    /// `reached`, `cloudflare_526`, `edge_error`, `not_through`.
    pub probe_result: Option<String>,
    /// Last end-to-end check.
    pub probe_at: Option<OffsetDateTime>,
    /// Its detail.
    pub probe_detail: Option<String>,
    /// Last end-to-end check that reached the app.
    pub tls_verified_at: Option<OffsetDateTime>,
    /// First Cloudflare 526 of the current run.
    pub strict_526_at: Option<OffsetDateTime>,
    /// `none`, `on`, `declined`: Kubeify's `ssl: full` exception for it.
    pub ssl_exception: String,
    /// When the exception last changed.
    pub ssl_exception_at: Option<OffsetDateTime>,
    /// What Cloudflare reported of the custom hostname a conflict found
    /// (`id`, `custom_origin_server`, `custom_origin_sni`, `ssl_method`,
    /// `min_tls_version`, `created_at`, `status`), for the owner to decide.
    pub conflict_candidate: Option<Value>,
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
    /// The lease the inserting request holds (see [`claim`]).
    pub op_token: Uuid,
    /// Its length in seconds.
    pub lease_secs: f64,
}

/// Inserts a customer domain (state `pending`, not yet at Cloudflare) with
/// the inserting request holding its lease, so the sync job leaves it
/// alone while that request creates it at Cloudflare (and picks it up
/// once the lease ends, if that request died half-way).
pub async fn insert(
    conn: &mut PgConnection,
    h: &NewCustomHostname<'_>,
) -> Result<CustomHostname, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"INSERT INTO custom_hostnames
               (id, org_id, resource_id, connection_id, zone_id, hostname, ssl_method, created_by,
                next_check_at, op_token, op_until)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(secs => $10), $9,
                   now() + make_interval(secs => $10))
           RETURNING id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                     connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                     ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                     next_check_at, last_checked_at, last_error, alerted,
                     created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                     create_requested_at, create_origin, op_token, op_until, create_answer_at,
                  conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                  probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                  strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate"#,
        h.id,
        h.org_id as OrgId,
        h.resource_id as ResourceId,
        h.connection_id,
        h.zone_id,
        h.hostname,
        h.ssl_method,
        h.created_by as Option<UserId>,
        h.op_token,
        h.lease_secs,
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
                  create_requested_at, create_origin, op_token, op_until, create_answer_at,
                  conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                  probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                  strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate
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
                  create_requested_at, create_origin, op_token, op_until, create_answer_at,
                  conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                  probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                  strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate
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
                  create_requested_at, create_origin, op_token, op_until, create_answer_at,
                  conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                  probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                  strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate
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
                  create_requested_at, create_origin, op_token, op_until, create_answer_at,
                  conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                  probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                  strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate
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
               -- A customer domain turning active is checked end to end now.
               probe_next_at = CASE WHEN $3 = 'active' AND state <> 'active' THEN now()
                                    ELSE probe_next_at END,
               conflict_reason = NULL, conflict_cf_id = NULL, conflict_candidate = NULL,
               updated_at = now()
           WHERE id = $1 AND state <> 'deleting'
           RETURNING id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                     connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                     ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                     next_check_at, last_checked_at, last_error, alerted,
                     created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                     create_requested_at, create_origin, op_token, op_until, create_answer_at,
                  conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                  probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                  strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate"#,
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

/// Takes the lease of a customer domain for one operation (create, poll,
/// removal): `None` while another operation holds it (or the row is
/// gone). The API and the sync job never talk to Cloudflare about one
/// customer domain at the same time; an operation never outlives
/// `lease_secs`, so a crash lets the lease expire.
pub async fn claim<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    token: Uuid,
    lease_secs: f64,
) -> Result<Option<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"UPDATE custom_hostnames
           SET op_token = $2, op_until = now() + make_interval(secs => $3)
           WHERE id = $1 AND (op_until IS NULL OR op_until < now())
           RETURNING id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                     connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                     ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                     next_check_at, last_checked_at, last_error, alerted,
                     created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                     create_requested_at, create_origin, op_token, op_until, create_answer_at,
                     conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                     probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                     strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate"#,
        id,
        token,
        lease_secs,
    )
    .fetch_optional(exec)
    .await?)
}

/// Gives a lease back.
pub async fn release<'e>(exec: impl PgExecutor<'e>, id: Uuid, token: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE custom_hostnames SET op_token = NULL, op_until = NULL WHERE id = $1 AND op_token = $2",
        id,
        token,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Records a create attempt about to be sent under the lease `token`:
/// `at`, the moment of the pre-check that found no custom hostname of the
/// name (the window's start), and `latest`, the latest moment the request
/// can answer (the lease's end; replaced by the real moment through
/// [`record_create_answer`]). Returns false when the lease was lost.
pub async fn record_create_attempt<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    token: Uuid,
    at: OffsetDateTime,
    latest: OffsetDateTime,
    origin: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE custom_hostnames
           SET create_requested_at = $3, create_answer_at = $4, create_origin = $5,
               updated_at = now()
           WHERE id = $1 AND op_token = $2 AND cf_id IS NULL"#,
        id,
        token,
        at,
        latest,
        origin,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Records when the create request answered (or failed, or timed out).
pub async fn record_create_answer<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    token: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE custom_hostnames SET create_answer_at = now()
           WHERE id = $1 AND op_token = $2"#,
        id,
        token,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Removes a row whose create Cloudflare refused, while holding its lease
/// (nothing of Kubeify's is at Cloudflare: no ID, and the refused request
/// was the only one). Returns whether it was removed.
pub async fn delete_refused<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    token: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM custom_hostnames WHERE id = $1 AND op_token = $2 AND cf_id IS NULL",
        id,
        token,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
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
    reason: &str,
    found: Option<&str>,
    candidate: Option<&Value>,
) -> Result<Option<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"UPDATE custom_hostnames SET
               state = 'conflict', cf_status = NULL, ssl_status = NULL, ownership = '{}',
               ssl_records = '[]', errors = ARRAY[$2::text], checks = 0, next_check_at = $3,
               last_checked_at = now(), last_error = NULL, updated_at = now(),
               conflict_reason = $4, conflict_cf_id = $5, conflict_candidate = $6
           WHERE id = $1 AND state <> 'deleting' AND cf_id IS NULL
           RETURNING id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                     connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                     ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                     next_check_at, last_checked_at, last_error, alerted,
                     created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                     create_requested_at, create_origin, op_token, op_until, create_answer_at,
                  conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                  probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                  strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate"#,
        id,
        error,
        next_check_at,
        reason,
        found,
        candidate,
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

/// The owner's answer to a conflict: the custom hostname found (`cf_id`,
/// the one shown) is Kubeify's after all. Returns the row (None: not a
/// conflict any more, or another custom hostname was found since).
pub async fn adopt_conflict<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    cf_id: &str,
) -> Result<Option<CustomHostname>, DbError> {
    Ok(sqlx::query_as!(
        CustomHostname,
        r#"UPDATE custom_hostnames SET
               cf_id = $2, state = 'pending', errors = '{}', conflict_reason = NULL,
               conflict_cf_id = NULL, conflict_candidate = NULL, next_check_at = now(), checks = 0,
               updated_at = now()
           WHERE id = $1 AND state = 'conflict' AND cf_id IS NULL AND conflict_cf_id = $2
           RETURNING id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                     connection_id, zone_id, hostname, cf_id, state, cf_status, ssl_status,
                     ssl_method, ownership, ssl_records, errors, ssl_expires_at, checks,
                     next_check_at, last_checked_at, last_error, alerted,
                     created_by AS "created_by: UserId", created_at, updated_at, activated_at,
                     create_requested_at, create_origin, op_token, op_until, create_answer_at,
                     conflict_reason, conflict_cf_id, cleanup_failing_since, cleanup_blocked,
                     probe_next_at, probe_result, probe_at, probe_detail, tls_verified_at,
                     strict_526_at, ssl_exception, ssl_exception_at, conflict_candidate"#,
        id,
        cf_id,
    )
    .fetch_optional(exec)
    .await?)
}

/// A conflict whose custom hostname is gone at Cloudflare: pending again
/// (the next poll creates Kubeify's own).
pub async fn clear_conflict<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE custom_hostnames SET
               state = 'pending', errors = '{}', conflict_reason = NULL, conflict_cf_id = NULL,
               conflict_candidate = NULL, next_check_at = now(), checks = 0, updated_at = now()
           WHERE id = $1 AND state = 'conflict' AND cf_id IS NULL"#,
        id,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// The owner's answer to a conflict: the custom hostname found is not
/// Kubeify's; the row goes and nothing changes at Cloudflare. Returns
/// whether it went (only a conflict without an ID of Kubeify's).
pub async fn forget_conflict<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM custom_hostnames WHERE id = $1 AND state = 'conflict' AND cf_id IS NULL",
        id,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// A row being removed without Cloudflare's ID whose create may have
/// reached Cloudflare, where Cloudflare has a custom hostname of the name
/// (Sol H5): Kubeify cannot tell whether it is its own, so it is left
/// alone and shown to the owner (`cleanup_blocked = unproven`, the
/// candidate's ID and settings).
pub async fn record_unproven_removal<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    cf_id: &str,
    candidate: &Value,
    error: &str,
    checks: i32,
    next_check_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE custom_hostnames SET last_error = $4, cleanup_blocked = 'unproven',
               conflict_cf_id = $2, conflict_candidate = $3, checks = $5, next_check_at = $6,
               cleanup_failing_since = COALESCE(cleanup_failing_since, now()),
               last_checked_at = now(), updated_at = now()
           WHERE id = $1 AND state = 'deleting' AND cf_id IS NULL"#,
        id,
        cf_id,
        candidate,
        error,
        checks,
        next_check_at,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// The owner's answer to an unproven removal: the custom hostname shown
/// (`cf_id`) is the app's, so Kubeify removes it now. False: not such a
/// removal any more, or another one was found since.
pub async fn confirm_unproven_removal<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    cf_id: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE custom_hostnames SET cf_id = $2, cleanup_blocked = NULL,
               cleanup_failing_since = NULL, conflict_cf_id = NULL, conflict_candidate = NULL,
               last_error = NULL, checks = 0, next_check_at = now(), updated_at = now()
           WHERE id = $1 AND state = 'deleting' AND cf_id IS NULL
             AND cleanup_blocked = 'unproven' AND conflict_cf_id = $2"#,
        id,
        cf_id,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// The owner's other answer: not the app's; Kubeify forgets the row
/// (nothing changes at Cloudflare).
pub async fn forget_unproven_removal<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"DELETE FROM custom_hostnames
           WHERE id = $1 AND state = 'deleting' AND cf_id IS NULL
             AND cleanup_blocked = 'unproven'"#,
        id,
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Records a failed removal at Cloudflare (`blocked`: it cannot succeed
/// as things stand).
pub async fn record_cleanup_failure<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    error: &str,
    blocked: Option<&str>,
    checks: i32,
    next_check_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE custom_hostnames SET last_error = $2, cleanup_blocked = $3, checks = $4,
               next_check_at = $5, cleanup_failing_since = COALESCE(cleanup_failing_since, now()),
               last_checked_at = now(), updated_at = now()
           WHERE id = $1"#,
        id,
        error,
        blocked,
        checks,
        next_check_at,
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// A customer domain Kubeify still has to remove at Cloudflare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leftover {
    /// ID.
    pub id: Uuid,
    /// Host name.
    pub hostname: String,
    /// Zone.
    pub zone_id: String,
    /// Cloudflare's ID (None: Kubeify's create may or may not have
    /// reached Cloudflare).
    pub cf_id: Option<String>,
    /// The removal cannot succeed as things stand (`auth`, `zone_gone`),
    /// or has failed for more than a day.
    pub stuck: bool,
    /// Why it cannot succeed: `auth` (the token is refused), `zone_gone`
    /// (the zone is not in the account any more); None with `stuck`:
    /// failing for more than a day.
    pub blocked: Option<String>,
    /// Why it fails, when it does.
    pub last_error: Option<String>,
}

/// Customer domains whose removal at Cloudflare goes through `connection`
/// (any state), with whether their cleanup is stuck.
pub async fn leftovers_of_connection<'e>(
    exec: impl PgExecutor<'e>,
    connection: Uuid,
) -> Result<Vec<Leftover>, DbError> {
    Ok(sqlx::query_as!(
        Leftover,
        r#"SELECT id, hostname, zone_id, cf_id,
                  (cleanup_blocked IS NOT NULL
                   OR COALESCE(cleanup_failing_since < now() - interval '24 hours', FALSE))
                      AS "stuck!",
                  cleanup_blocked AS blocked, last_error
           FROM custom_hostnames WHERE connection_id = $1 ORDER BY hostname"#,
        connection,
    )
    .fetch_all(exec)
    .await?)
}

/// An organization's customer domains still at Cloudflare (any state).
pub async fn leftovers_of_org<'e>(
    exec: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<Leftover>, DbError> {
    Ok(sqlx::query_as!(
        Leftover,
        r#"SELECT id, hostname, zone_id, cf_id,
                  (cleanup_blocked IS NOT NULL
                   OR COALESCE(cleanup_failing_since < now() - interval '24 hours', FALSE))
                      AS "stuck!",
                  cleanup_blocked AS blocked, last_error
           FROM custom_hostnames WHERE org_id = $1 ORDER BY hostname"#,
        org as OrgId,
    )
    .fetch_all(exec)
    .await?)
}

/// Forgets customer domains the owner chose to leave at Cloudflare.
pub async fn forget_rows<'e>(exec: impl PgExecutor<'e>, ids: &[Uuid]) -> Result<u64, DbError> {
    Ok(
        sqlx::query!("DELETE FROM custom_hostnames WHERE id = ANY($1)", ids)
            .execute(exec)
            .await?
            .rows_affected(),
    )
}

/// A zone's customer domains setup, or a zone's `ssl: full` rules, kept
/// through one connection: `(zone id, zone name, connection)`.
pub type ZoneObject = (String, String, Uuid);

/// The zones set up for customer domains through an organization's
/// connections.
pub async fn org_saas_zones<'e>(
    exec: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<ZoneObject>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT z.zone_id, z.zone_name, z.connection_id FROM cloudflare_saas_zones z
           JOIN cloudflare_connections c ON c.id = z.connection_id
           WHERE c.org_id = $1 ORDER BY z.zone_name"#,
        org as OrgId,
    )
    .fetch_all(exec)
    .await?
    .into_iter()
    .map(|r| (r.zone_id, r.zone_name, r.connection_id))
    .collect())
}

/// The `ssl: full` rule records of an organization's connections.
pub async fn org_full_rules<'e>(
    exec: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<ZoneObject>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT r.zone_id, r.zone_name, r.connection_id FROM custom_hostname_full_rules r
           JOIN cloudflare_connections c ON c.id = r.connection_id
           WHERE c.org_id = $1 ORDER BY r.zone_name"#,
        org as OrgId,
    )
    .fetch_all(exec)
    .await?
    .into_iter()
    .map(|r| (r.zone_id, r.zone_name, r.connection_id))
    .collect())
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
