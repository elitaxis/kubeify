//! Managed DNS records behind Cloudflare (decision n78): the names whose
//! records Kubeify keeps at Cloudflare, per-zone state (Authenticated
//! Origin Pulls, Kubeify's SSL rules), proxy preferences.

use kubeify_core::{OrgId, ServerId};
use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ------------------------------------------------------------------ names

/// A name whose record Kubeify manages.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsName {
    /// Host name (`*.base` for a wildcard).
    pub hostname: String,
    /// `domain`, `alias`, `database`, `base`, `ingress`, `panel`,
    /// `panel_pending`, `fallback`.
    pub kind: String,
    /// Owning org (None: instance).
    pub org_id: Option<OrgId>,
    /// The domain row (domains, aliases, databases).
    pub domain_id: Option<Uuid>,
    /// Connection.
    pub connection_id: Uuid,
    /// Zone ID.
    pub zone_id: String,
    /// Zone name.
    pub zone_name: String,
    /// Wanted: proxied.
    pub proxied: bool,
    /// Wanted records (`[{"type", "content"}]`).
    pub desired: Value,
    /// `pending`, `ok`, `conflict`, `missing_permission`, `waiting`, `error`.
    pub state: String,
    /// Why (not ok).
    pub detail: Option<String>,
    /// Records Kubeify owns (`[{"id", "type", "content", "proxied"}]`).
    pub records: Value,
    /// Proxied at Cloudflare right now (last sync).
    pub proxied_live: bool,
    /// Conflicting records found at the last sync.
    pub conflicts: Value,
    /// An admin chose to take the conflicting records over.
    pub take_over: bool,
    /// `origin_ca` or `acme`.
    pub cert_mode: String,
    /// Last sync with Cloudflare.
    pub synced_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// What the reconciler wants for a name.
#[derive(Debug, Clone)]
pub struct Wanted<'a> {
    /// Host name.
    pub hostname: &'a str,
    /// Kind.
    pub kind: &'a str,
    /// Org.
    pub org_id: Option<OrgId>,
    /// Domain row.
    pub domain_id: Option<Uuid>,
    /// Connection.
    pub connection_id: Uuid,
    /// Zone ID.
    pub zone_id: &'a str,
    /// Zone name.
    pub zone_name: &'a str,
    /// Proxied.
    pub proxied: bool,
    /// Records.
    pub desired: &'a Value,
    /// Certificate source.
    pub cert_mode: &'a str,
}

/// Every managed name.
pub async fn list_names<'e>(e: impl PgExecutor<'e>) -> Result<Vec<DnsName>, DbError> {
    Ok(sqlx::query_as!(
        DnsName,
        r#"SELECT hostname, kind, org_id AS "org_id: OrgId", domain_id, connection_id, zone_id,
                  zone_name, proxied, desired, state, detail, records, proxied_live, conflicts,
                  take_over, cert_mode, synced_at, created_at, updated_at
           FROM cloudflare_dns_names ORDER BY hostname"#
    )
    .fetch_all(e)
    .await?)
}

/// One managed name.
pub async fn get_name<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
) -> Result<Option<DnsName>, DbError> {
    Ok(sqlx::query_as!(
        DnsName,
        r#"SELECT hostname, kind, org_id AS "org_id: OrgId", domain_id, connection_id, zone_id,
                  zone_name, proxied, desired, state, detail, records, proxied_live, conflicts,
                  take_over, cert_mode, synced_at, created_at, updated_at
           FROM cloudflare_dns_names WHERE hostname = $1"#,
        hostname
    )
    .fetch_optional(e)
    .await?)
}

/// Managed names of some domains (their own names and www aliases).
pub async fn names_for_domains<'e>(
    e: impl PgExecutor<'e>,
    domains: &[Uuid],
) -> Result<Vec<DnsName>, DbError> {
    Ok(sqlx::query_as!(
        DnsName,
        r#"SELECT hostname, kind, org_id AS "org_id: OrgId", domain_id, connection_id, zone_id,
                  zone_name, proxied, desired, state, detail, records, proxied_live, conflicts,
                  take_over, cert_mode, synced_at, created_at, updated_at
           FROM cloudflare_dns_names WHERE domain_id = ANY ($1) ORDER BY hostname"#,
        domains
    )
    .fetch_all(e)
    .await?)
}

/// Records what the reconciler wants for a name (creating the row). A
/// change of what it wants (records, proxy, zone, connection) makes the
/// name `pending` again. Returns the row and whether the wish changed.
pub async fn upsert_wanted<'e>(
    e: impl PgExecutor<'e>,
    w: &Wanted<'_>,
) -> Result<(DnsName, bool), DbError> {
    let r = sqlx::query!(
        r#"WITH prev AS (
               SELECT proxied, desired, connection_id, zone_id, kind
               FROM cloudflare_dns_names WHERE hostname = $1)
           INSERT INTO cloudflare_dns_names
               (hostname, kind, org_id, domain_id, connection_id, zone_id, zone_name, proxied,
                desired, cert_mode)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (hostname) DO UPDATE
           SET kind = EXCLUDED.kind, org_id = EXCLUDED.org_id, domain_id = EXCLUDED.domain_id,
               connection_id = EXCLUDED.connection_id, zone_id = EXCLUDED.zone_id,
               zone_name = EXCLUDED.zone_name, proxied = EXCLUDED.proxied,
               desired = EXCLUDED.desired, cert_mode = EXCLUDED.cert_mode,
               state = CASE
                   WHEN cloudflare_dns_names.proxied IS DISTINCT FROM EXCLUDED.proxied
                     OR cloudflare_dns_names.desired IS DISTINCT FROM EXCLUDED.desired
                     OR cloudflare_dns_names.connection_id IS DISTINCT FROM EXCLUDED.connection_id
                     OR cloudflare_dns_names.zone_id IS DISTINCT FROM EXCLUDED.zone_id
                   THEN 'pending' ELSE cloudflare_dns_names.state END,
               updated_at = CASE
                   WHEN cloudflare_dns_names.proxied IS DISTINCT FROM EXCLUDED.proxied
                     OR cloudflare_dns_names.desired IS DISTINCT FROM EXCLUDED.desired
                     OR cloudflare_dns_names.connection_id IS DISTINCT FROM EXCLUDED.connection_id
                     OR cloudflare_dns_names.zone_id IS DISTINCT FROM EXCLUDED.zone_id
                     OR cloudflare_dns_names.kind IS DISTINCT FROM EXCLUDED.kind
                     OR cloudflare_dns_names.cert_mode IS DISTINCT FROM EXCLUDED.cert_mode
                   THEN now() ELSE cloudflare_dns_names.updated_at END
           RETURNING NOT EXISTS (SELECT 1 FROM prev)
                     OR (SELECT proxied FROM prev) IS DISTINCT FROM $8
                     OR (SELECT desired FROM prev) IS DISTINCT FROM $9
                     OR (SELECT connection_id FROM prev) IS DISTINCT FROM $5
                     OR (SELECT zone_id FROM prev) IS DISTINCT FROM $6 AS "changed!""#,
        w.hostname,
        w.kind,
        w.org_id as Option<OrgId>,
        w.domain_id,
        w.connection_id,
        w.zone_id,
        w.zone_name,
        w.proxied,
        w.desired,
        w.cert_mode,
    )
    .fetch_one(e)
    .await?;
    Ok((
        DnsName {
            hostname: w.hostname.to_owned(),
            kind: w.kind.to_owned(),
            org_id: w.org_id,
            domain_id: w.domain_id,
            connection_id: w.connection_id,
            zone_id: w.zone_id.to_owned(),
            zone_name: w.zone_name.to_owned(),
            proxied: w.proxied,
            desired: w.desired.clone(),
            state: String::new(),
            detail: None,
            records: Value::Null,
            proxied_live: false,
            conflicts: Value::Null,
            take_over: false,
            cert_mode: w.cert_mode.to_owned(),
            synced_at: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        },
        r.changed,
    ))
}

/// The outcome of syncing a name with Cloudflare.
#[derive(Debug, Clone)]
pub struct Synced<'a> {
    /// State.
    pub state: &'a str,
    /// Why (not ok).
    pub detail: Option<&'a str>,
    /// Records Kubeify owns now.
    pub records: &'a Value,
    /// Proxied at Cloudflare now.
    pub proxied_live: bool,
    /// Conflicting records.
    pub conflicts: &'a Value,
}

/// Stores a sync's outcome. Returns whether `proxied_live` changed.
pub async fn record_sync<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    s: &Synced<'_>,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH prev AS (SELECT proxied_live FROM cloudflare_dns_names WHERE hostname = $1)
           UPDATE cloudflare_dns_names
           SET state = $2, detail = $3, records = $4, proxied_live = $5, conflicts = $6,
               synced_at = now()
           WHERE hostname = $1
           RETURNING (SELECT proxied_live FROM prev) IS DISTINCT FROM $5 AS "changed!""#,
        hostname,
        s.state,
        s.detail,
        s.records,
        s.proxied_live,
        s.conflicts,
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
}

/// Notes a state without touching the records (e.g. a missing
/// permission found before any call).
pub async fn set_state<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    state: &str,
    detail: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cloudflare_dns_names SET state = $2, detail = $3 WHERE hostname = $1",
        hostname,
        state,
        detail
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks a name for take-over of its conflicting records (and a new sync).
pub async fn set_take_over<'e>(e: impl PgExecutor<'e>, hostname: &str) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE cloudflare_dns_names SET take_over = TRUE, state = 'pending', updated_at = now()
           WHERE hostname = $1"#,
        hostname
    )
    .execute(e)
    .await?
    .rows_affected()
        > 0)
}

/// Forgets a name (its records were removed).
pub async fn delete_name<'e>(e: impl PgExecutor<'e>, hostname: &str) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM cloudflare_dns_names WHERE hostname = $1",
        hostname
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Makes every name `pending` (a connection's token or setting changed).
pub async fn mark_connection_pending<'e>(
    e: impl PgExecutor<'e>,
    connection: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cloudflare_dns_names SET state = 'pending' WHERE connection_id = $1",
        connection
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------ zone state

/// Per-zone state.
#[derive(Debug, Clone, PartialEq)]
pub struct ZoneState {
    /// Zone ID.
    pub zone_id: String,
    /// Connection.
    pub connection_id: Uuid,
    /// Zone name.
    pub zone_name: String,
    /// `on`, `off`, `denied`, `error`, `unknown`.
    pub aop: String,
    /// Why (not on).
    pub aop_detail: Option<String>,
    /// The zone's own SSL mode.
    pub ssl_mode: Option<String>,
    /// The `http_config_settings` entry point.
    pub ruleset_id: Option<String>,
    /// Kubeify's rules (`[{"id", "ref", "hosts"}]`).
    pub rules: Value,
    /// `none`, `ok`, `missing_permission`, `error`.
    pub rules_state: String,
    /// Why.
    pub rules_detail: Option<String>,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// Every zone's state.
pub async fn list_zone_states<'e>(e: impl PgExecutor<'e>) -> Result<Vec<ZoneState>, DbError> {
    Ok(sqlx::query_as!(
        ZoneState,
        r#"SELECT zone_id, connection_id, zone_name, aop, aop_detail, ssl_mode, ruleset_id, rules,
                  rules_state, rules_detail, updated_at
           FROM cloudflare_zone_state ORDER BY zone_name"#
    )
    .fetch_all(e)
    .await?)
}

/// Writes a zone's state.
pub async fn put_zone_state<'e>(e: impl PgExecutor<'e>, z: &ZoneState) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO cloudflare_zone_state
               (zone_id, connection_id, zone_name, aop, aop_detail, ssl_mode, ruleset_id, rules,
                rules_state, rules_detail, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
           ON CONFLICT (zone_id) DO UPDATE
           SET connection_id = $2, zone_name = $3, aop = $4, aop_detail = $5, ssl_mode = $6,
               ruleset_id = $7, rules = $8, rules_state = $9, rules_detail = $10,
               updated_at = now()"#,
        z.zone_id,
        z.connection_id,
        z.zone_name,
        z.aop,
        z.aop_detail,
        z.ssl_mode,
        z.ruleset_id,
        z.rules,
        z.rules_state,
        z.rules_detail,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets a zone's state.
pub async fn delete_zone_state<'e>(e: impl PgExecutor<'e>, zone_id: &str) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM cloudflare_zone_state WHERE zone_id = $1",
        zone_id
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------ preferences

/// The instance names' proxy preferences (None: automatic).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NamePrefs {
    /// Panel domain.
    pub panel: Option<bool>,
    /// Ingress host name.
    pub ingress: Option<bool>,
    /// Wildcard base of generated names.
    pub base: Option<bool>,
}

/// Reads the instance names' preferences.
pub async fn name_prefs<'e>(e: impl PgExecutor<'e>) -> Result<NamePrefs, DbError> {
    let rows = sqlx::query!("SELECT kind, proxied FROM cloudflare_name_prefs")
        .fetch_all(e)
        .await?;
    let mut p = NamePrefs::default();
    for r in rows {
        match r.kind.as_str() {
            "panel" => p.panel = r.proxied,
            "ingress" => p.ingress = r.proxied,
            "base" => p.base = r.proxied,
            _ => {}
        }
    }
    Ok(p)
}

/// Writes the instance names' preferences.
pub async fn put_name_prefs(conn: &mut sqlx::PgConnection, p: &NamePrefs) -> Result<(), DbError> {
    for (kind, v) in [("panel", p.panel), ("ingress", p.ingress), ("base", p.base)] {
        sqlx::query!(
            r#"INSERT INTO cloudflare_name_prefs (kind, proxied) VALUES ($1, $2)
               ON CONFLICT (kind) DO UPDATE SET proxied = $2"#,
            kind,
            v
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// A domain's proxy preference.
pub async fn domain_proxied<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<bool>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT cloudflare_proxied FROM domains WHERE id = $1", id)
            .fetch_optional(e)
            .await?
            .flatten(),
    )
}

/// Proxy preferences of some domains (`None` entries: automatic).
pub async fn domains_proxied<'e>(
    e: impl PgExecutor<'e>,
    ids: &[Uuid],
) -> Result<Vec<(Uuid, Option<bool>)>, DbError> {
    Ok(sqlx::query!(
        "SELECT id, cloudflare_proxied FROM domains WHERE id = ANY ($1)",
        ids
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.id, r.cloudflare_proxied))
    .collect())
}

/// Sets a domain's proxy preference.
pub async fn set_domain_proxied<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    proxied: Option<bool>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE domains SET cloudflare_proxied = $2 WHERE id = $1",
        id,
        proxied
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------- connections

/// Whether a connection manages DNS records.
pub async fn manage_dns<'e>(e: impl PgExecutor<'e>, connection: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT manage_dns FROM cloudflare_connections WHERE id = $1",
        connection
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
}

/// Connections that manage DNS records.
pub async fn managing_connections<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT id FROM cloudflare_connections WHERE manage_dns ORDER BY id")
            .fetch_all(e)
            .await?,
    )
}

/// Turns a connection's DNS management on or off.
pub async fn set_manage_dns<'e>(
    e: impl PgExecutor<'e>,
    connection: Uuid,
    on: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cloudflare_connections SET manage_dns = $2 WHERE id = $1",
        connection,
        on
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------ domain names

/// A routed domain's name, as the DNS reconciler needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedName {
    /// Domain.
    pub domain_id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Server the resource runs on.
    pub server_id: ServerId,
    /// Host name.
    pub hostname: String,
    /// `none`, `www_to_apex`, `apex_to_www`.
    pub www_redirect: String,
    /// `custom`, `generated`, `preview`.
    pub kind: String,
    /// A public database's domain (always DNS only).
    pub database: bool,
    /// Proxy preference.
    pub proxied: Option<bool>,
}

/// Every live domain on a Docker server: HTTP domains of resources and
/// public databases' domains.
pub async fn routed_names<'e>(e: impl PgExecutor<'e>) -> Result<Vec<RoutedName>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT d.id, d.org_id AS "org_id: OrgId", r.server_id AS "server_id!: ServerId",
                  d.hostname, d.www_redirect, d.kind, (r.kind = 'database') AS "database!",
                  d.cloudflare_proxied
           FROM domains d
           JOIN resources r ON r.id = d.resource_id
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           LEFT JOIN database_settings ds ON ds.resource_id = r.id
           WHERE r.server_id IS NOT NULL AND r.deleted_at IS NULL AND en.deleted_at IS NULL
             AND p.deleted_at IS NULL
             AND (r.kind <> 'database' OR COALESCE(ds.public, FALSE))
           ORDER BY d.hostname, d.id"#,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| RoutedName {
        domain_id: r.id,
        org_id: r.org_id,
        server_id: r.server_id,
        hostname: r.hostname,
        www_redirect: r.www_redirect,
        kind: r.kind,
        database: r.database,
        proxied: r.cloudflare_proxied,
    })
    .collect())
}
