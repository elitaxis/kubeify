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
    /// `pending`, `ok`, `conflict`, `missing_permission`, `waiting`,
    /// `error`, `released` (no write authority any more; observed only).
    pub state: String,
    /// Why (not ok).
    pub detail: Option<String>,
    /// Records Kubeify owns (`[{"id", "type", "content", "proxied"}]`).
    pub records: Value,
    /// Proxied at Cloudflare right now (last sync).
    pub proxied_live: bool,
    /// Conflicting records found at the last sync.
    pub conflicts: Value,
    /// The record IDs an admin approved taking over (one-shot: consumed by
    /// the next successful sync).
    pub take_over_ids: Value,
    /// A record Kubeify adopted or took over was proxied: `auto` keeps it
    /// proxied.
    pub keep_proxied: bool,
    /// `origin_ca` or `acme`.
    pub cert_mode: String,
    /// Last sync with Cloudflare.
    pub synced_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Kubeify's last look at the name's records found nothing it does
    /// not own: its SSL rule and origin-pull association may be written.
    pub authority: bool,
    /// Kubeify adopted DNS-only records here: `auto` keeps them DNS only.
    pub adopted_grey: bool,
    /// When Cloudflare stopped proxying it.
    pub proxied_off_at: Option<OffsetDateTime>,
    /// Names under an explicit wildcard route's base Kubeify does not
    /// manage (Cloudflare's wildcard operator would match them too).
    pub wildcard_overlap: Value,
    /// The overlapping names an admin accepted ("apply anyway").
    pub wildcard_approved: Value,
    /// Another client certificate's origin-pull association an admin
    /// approved replacing with Kubeify's (its certificate ID; one-shot).
    pub aop_take_over: Option<String>,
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
                  take_over_ids, keep_proxied, cert_mode, synced_at, created_at, updated_at,
                  authority, adopted_grey, proxied_off_at, wildcard_overlap, wildcard_approved,
                  aop_take_over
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
                  take_over_ids, keep_proxied, cert_mode, synced_at, created_at, updated_at,
                  authority, adopted_grey, proxied_off_at, wildcard_overlap, wildcard_approved,
                  aop_take_over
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
                  take_over_ids, keep_proxied, cert_mode, synced_at, created_at, updated_at,
                  authority, adopted_grey, proxied_off_at, wildcard_overlap, wildcard_approved,
                  aop_take_over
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
               SELECT proxied, desired, connection_id, zone_id, kind, state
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
               authority = cloudflare_dns_names.authority
                   AND cloudflare_dns_names.connection_id = EXCLUDED.connection_id
                   AND cloudflare_dns_names.zone_id = EXCLUDED.zone_id,
               state = CASE
                   WHEN cloudflare_dns_names.state = 'released'
                     OR cloudflare_dns_names.proxied IS DISTINCT FROM EXCLUDED.proxied
                     OR cloudflare_dns_names.desired IS DISTINCT FROM EXCLUDED.desired
                     OR cloudflare_dns_names.connection_id IS DISTINCT FROM EXCLUDED.connection_id
                     OR cloudflare_dns_names.zone_id IS DISTINCT FROM EXCLUDED.zone_id
                   THEN 'pending' ELSE cloudflare_dns_names.state END,
               updated_at = CASE
                   WHEN cloudflare_dns_names.state = 'released'
                     OR cloudflare_dns_names.proxied IS DISTINCT FROM EXCLUDED.proxied
                     OR cloudflare_dns_names.desired IS DISTINCT FROM EXCLUDED.desired
                     OR cloudflare_dns_names.connection_id IS DISTINCT FROM EXCLUDED.connection_id
                     OR cloudflare_dns_names.zone_id IS DISTINCT FROM EXCLUDED.zone_id
                     OR cloudflare_dns_names.kind IS DISTINCT FROM EXCLUDED.kind
                     OR cloudflare_dns_names.cert_mode IS DISTINCT FROM EXCLUDED.cert_mode
                   THEN now() ELSE cloudflare_dns_names.updated_at END
           RETURNING NOT EXISTS (SELECT 1 FROM prev)
                     OR (SELECT state FROM prev) = 'released'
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
            take_over_ids: Value::Null,
            keep_proxied: false,
            cert_mode: w.cert_mode.to_owned(),
            synced_at: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            authority: false,
            adopted_grey: false,
            proxied_off_at: None,
            wildcard_overlap: Value::Null,
            wildcard_approved: Value::Null,
            aop_take_over: None,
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
    /// The approved take-over was handled: forget it (one-shot).
    pub consume_take_over: bool,
    /// Records adopted or taken over that were proxied: keep them so.
    pub keep_proxied: bool,
    /// Whether Kubeify has authority over the name's records now (None:
    /// unchanged, e.g. Cloudflare could not be read).
    pub authority: Option<bool>,
    /// DNS-only records were adopted under `auto`: they stay DNS only
    /// until the owner switches the proxy on.
    pub adopted_grey: bool,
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
               take_over_ids = CASE WHEN $7 THEN '[]'::jsonb ELSE take_over_ids END,
               keep_proxied = keep_proxied OR $8,
               adopted_grey = adopted_grey OR $10,
               -- An adopted or taken-over proxied record is meant to stay
               -- proxied from now on (the next pass wants it so too); an
               -- adopted DNS-only one stays DNS only under `auto`.
               proxied = CASE WHEN $10 THEN FALSE ELSE proxied OR $8 END,
               authority = COALESCE($9, authority),
               proxied_off_at = CASE
                   WHEN $5 THEN NULL
                   WHEN proxied_live THEN now()
                   ELSE proxied_off_at END,
               synced_at = now()
           WHERE hostname = $1
           RETURNING (SELECT proxied_live FROM prev) IS DISTINCT FROM $5 AS "changed!""#,
        hostname,
        s.state,
        s.detail,
        s.records,
        s.proxied_live,
        s.conflicts,
        s.consume_take_over,
        s.keep_proxied,
        s.authority,
        s.adopted_grey,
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

/// Approves taking over exactly the records `ids` at a name (one-shot:
/// the next successful sync consumes it; records found later are a
/// conflict again), and asks for a new sync. Only when `ids` are exactly
/// the records the name's conflict lists now (the ones the admin was
/// shown, Sol R2-9): checked in the same statement, so a conflict the
/// reconciler refreshed meanwhile makes it return `false`.
pub async fn set_take_over<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    ids: &[String],
) -> Result<bool, DbError> {
    let mut sorted = ids.to_vec();
    sorted.sort();
    sorted.dedup();
    Ok(sqlx::query!(
        r#"UPDATE cloudflare_dns_names
           SET take_over_ids = to_jsonb($2::text[]), state = 'pending', updated_at = now()
           WHERE hostname = $1 AND state = 'conflict'
             AND COALESCE((SELECT array_agg(DISTINCT x ->> 'id' ORDER BY x ->> 'id')
                           FROM jsonb_array_elements(conflicts) x), '{}') = $2::text[]"#,
        hostname,
        &sorted
    )
    .execute(e)
    .await?
    .rows_affected()
        > 0)
}

/// Approves replacing someone else's per-hostname origin-pull association
/// of a name with Kubeify's (Sol H4; one-shot): only the one with the
/// certificate `cert_id` that was shown.
pub async fn set_aop_take_over<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    cert_id: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE cloudflare_dns_names SET aop_take_over = $2, updated_at = now()
           WHERE hostname = $1"#,
        hostname,
        cert_id
    )
    .execute(e)
    .await?
    .rows_affected()
        > 0)
}

/// Forgets an approved origin-pull take-over (used, or the association
/// changed since it was shown).
pub async fn clear_aop_take_over<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cloudflare_dns_names SET aop_take_over = NULL WHERE hostname = $1",
        hostname
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Releases a name: Kubeify stops changing its records (they stay at
/// Cloudflare as they are) but keeps observing its proxy state, meant to
/// stay as it is now (its Origin CA certificate stays in use while
/// Cloudflare proxies it).
pub async fn release_name<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    detail: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE cloudflare_dns_names
           SET state = 'released', detail = $2, proxied = proxied_live, take_over_ids = '[]',
               authority = FALSE, updated_at = now()
           WHERE hostname = $1"#,
        hostname,
        detail
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Notes what was observed of a released name.
pub async fn observe_released<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    proxied_live: bool,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH prev AS (SELECT proxied_live FROM cloudflare_dns_names WHERE hostname = $1)
           UPDATE cloudflare_dns_names
           SET proxied_live = $2, proxied = $2, synced_at = now()
           WHERE hostname = $1 AND state = 'released'
           RETURNING (SELECT proxied_live FROM prev) IS DISTINCT FROM $2 AS "changed!""#,
        hostname,
        proxied_live
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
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
    /// Last actual read of the zone's settings and rules at Cloudflare.
    pub refreshed_at: Option<OffsetDateTime>,
    /// `own` (Kubeify's client certificate per host name), `shared`
    /// (Cloudflare's shared certificate), `none`.
    pub aop_mode: String,
    /// The CA of Kubeify's client certificates for this zone (PEM).
    pub aop_ca: Option<String>,
    /// Kubeify's client certificates uploaded to Cloudflare
    /// (`[{"id", "pem", "hosts"}]`).
    pub aop_certs: Value,
    /// Per-hostname association state (`{"host": "active" | ...}`).
    pub aop_hosts: Value,
    /// Last time Kubeify read the zone's rules and found its SSL rules in
    /// place, after every other rule setting the SSL mode.
    pub rules_verified_at: Option<OffsetDateTime>,
    /// Other rules set the SSL mode: `some`, `none`, `unknown`.
    pub ssl_overrides: String,
    /// The zone's status at Cloudflare as last read (`active`, `pending`, ...).
    pub zone_status: Option<String>,
    /// When it was read.
    pub zone_status_at: Option<OffsetDateTime>,
    /// Names wait because Kubeify cannot write SSL rules and the zone is
    /// not Full (strict).
    pub strict_blocked: bool,
    /// Names wait because the zone is not active at Cloudflare yet.
    pub inactive_blocked: bool,
    /// When Kubeify last read the zone's configuration rules and found
    /// what `ssl_overrides` says (None: not read, or the read failed).
    pub overrides_checked_at: Option<OffsetDateTime>,
}

/// Every zone's state.
pub async fn list_zone_states<'e>(e: impl PgExecutor<'e>) -> Result<Vec<ZoneState>, DbError> {
    Ok(sqlx::query_as!(
        ZoneState,
        r#"SELECT zone_id, connection_id, zone_name, aop, aop_detail, ssl_mode, ruleset_id, rules,
                  rules_state, rules_detail, updated_at, refreshed_at, aop_mode, aop_ca,
                  aop_certs, aop_hosts, rules_verified_at, ssl_overrides, zone_status,
                  zone_status_at, strict_blocked, inactive_blocked, overrides_checked_at
           FROM cloudflare_zone_state ORDER BY zone_name, connection_id"#
    )
    .fetch_all(e)
    .await?)
}

/// Writes a zone's state.
pub async fn put_zone_state<'e>(e: impl PgExecutor<'e>, z: &ZoneState) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO cloudflare_zone_state
               (zone_id, connection_id, zone_name, aop, aop_detail, ssl_mode, ruleset_id, rules,
                rules_state, rules_detail, updated_at, refreshed_at, aop_mode, aop_ca, aop_certs,
                aop_hosts, rules_verified_at, ssl_overrides, zone_status, zone_status_at,
                strict_blocked, inactive_blocked, overrides_checked_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), $11, $12, $13, $14, $15, $16,
                   $17, $18, $19, $20, $21, $22)
           ON CONFLICT (zone_id, connection_id) DO UPDATE
           SET zone_name = $3, aop = $4, aop_detail = $5, ssl_mode = $6,
               ruleset_id = $7, rules = $8, rules_state = $9, rules_detail = $10,
               updated_at = now(), refreshed_at = $11, aop_mode = $12, aop_ca = $13,
               aop_certs = $14, aop_hosts = $15, rules_verified_at = $16, ssl_overrides = $17,
               zone_status = $18, zone_status_at = $19, strict_blocked = $20,
               inactive_blocked = $21, overrides_checked_at = $22"#,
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
        z.refreshed_at,
        z.aop_mode,
        z.aop_ca,
        z.aop_certs,
        z.aop_hosts,
        z.rules_verified_at,
        z.ssl_overrides,
        z.zone_status,
        z.zone_status_at,
        z.strict_blocked,
        z.inactive_blocked,
        z.overrides_checked_at,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets a connection's state in a zone.
pub async fn delete_zone_state<'e>(
    e: impl PgExecutor<'e>,
    zone_id: &str,
    connection: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM cloudflare_zone_state WHERE zone_id = $1 AND connection_id = $2",
        zone_id,
        connection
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
    /// Only the server's tailnet reaches it (decision n94): its record
    /// names the tailnet addresses and is never proxied.
    pub tailscale: bool,
}

/// Every live domain on a Docker server: HTTP domains of resources and
/// public databases' domains.
pub async fn routed_names<'e>(e: impl PgExecutor<'e>) -> Result<Vec<RoutedName>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT d.id, d.org_id AS "org_id: OrgId", r.server_id AS "server_id!: ServerId",
                  d.hostname, d.www_redirect, d.kind, (r.kind = 'database') AS "database!",
                  d.cloudflare_proxied, (d.access <> 'public' OR p.tailscale_only) AS "tailscale!"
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
        tailscale: r.tailscale,
    })
    .collect())
}

// ---------------------------------------------------------------- marker

/// This installation's marker on the objects it creates at Cloudflare.
pub async fn instance_marker<'e>(e: impl PgExecutor<'e>) -> Result<String, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT marker FROM cloudflare_instance WHERE singleton")
            .fetch_one(e)
            .await?,
    )
}

// --------------------------------------------------------------- evidence

/// Evidence that a name Kubeify does not manage is proxied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// Host name.
    pub hostname: String,
    /// It resolved only to Cloudflare's addresses.
    pub proxied: bool,
    /// What it resolved to.
    pub resolved: Vec<String>,
    /// When.
    pub checked_at: OffsetDateTime,
    /// The last lookup failed then (the observation above is older).
    pub failed_at: Option<OffsetDateTime>,
}

/// Every name's evidence.
pub async fn list_evidence<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Evidence>, DbError> {
    Ok(sqlx::query_as!(
        Evidence,
        "SELECT hostname, proxied, resolved, checked_at, failed_at FROM cloudflare_name_evidence ORDER BY hostname"
    )
    .fetch_all(e)
    .await?)
}

/// Stores a lookup's evidence. Returns whether `proxied` changed (or is
/// new).
pub async fn put_evidence<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    proxied: bool,
    resolved: &[String],
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH prev AS (SELECT proxied FROM cloudflare_name_evidence WHERE hostname = $1)
           INSERT INTO cloudflare_name_evidence (hostname, proxied, resolved, checked_at)
           VALUES ($1, $2, $3, now())
           ON CONFLICT (hostname) DO UPDATE
           SET proxied = $2, resolved = $3, checked_at = now(), failed_at = NULL
           RETURNING (SELECT proxied FROM prev) IS DISTINCT FROM $2 AS "changed!""#,
        hostname,
        proxied,
        resolved
    )
    .fetch_one(e)
    .await?)
}

/// Notes that a name's lookup failed (unknown: what was observed before
/// stays, with its time, and ages out). A name never observed gets
/// `checked_at` = the Unix epoch (long stale; `-infinity` cannot be read
/// back into an `OffsetDateTime`).
pub async fn evidence_failed<'e>(e: impl PgExecutor<'e>, hostname: &str) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO cloudflare_name_evidence (hostname, proxied, checked_at, failed_at)
           VALUES ($1, FALSE, 'epoch', now())
           ON CONFLICT (hostname) DO UPDATE SET failed_at = now()"#,
        hostname
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets the evidence of names not in `keep`.
pub async fn prune_evidence<'e>(e: impl PgExecutor<'e>, keep: &[String]) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM cloudflare_name_evidence WHERE NOT (hostname = ANY ($1))",
        keep
    )
    .execute(e)
    .await?
    .rows_affected())
}

// ------------------------------------------------------- what is at Cloudflare

/// What Kubeify keeps at Cloudflare through a connection: names it manages
/// (not released) with records, zones with its configuration rules or
/// client certificates, Origin CA certificates it issued there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionObjects {
    /// Managed names with records there.
    pub names: Vec<String>,
    /// Released names (records left as they are; observed only).
    pub released: Vec<String>,
    /// Zones with Kubeify's configuration rules or client certificates.
    pub zones: Vec<String>,
    /// Origin CA certificates issued through it (their names).
    pub certificates: Vec<String>,
    /// Zone-wide settings Kubeify turned on through it
    /// (`tls_client_auth in <zone>`).
    pub zone_settings: Vec<String>,
    /// The same with Cloudflare's IDs, for the audit entry of leaving them
    /// there: `dns_records` (`hostname`, `zone_id`, `record_ids`),
    /// `zones` (`zone_id`, `zone_name`, `rule_ids`,
    /// `client_certificate_ids`), `origin_ca_certificates` (`name`,
    /// `cloudflare_id`).
    pub ids: Value,
}

impl ConnectionObjects {
    /// Nothing left at Cloudflare that Kubeify still manages.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
            && self.zones.is_empty()
            && self.certificates.is_empty()
            && self.zone_settings.is_empty()
    }

    fn build(
        names: Vec<(String, String, String, Value)>,
        zones: Vec<(String, String, Value, Value)>,
        certificates: Vec<(String, Option<String>)>,
        settings: Vec<ZoneSettingSet>,
    ) -> Self {
        fn ids(v: &Value) -> Vec<Value> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|r| r.get("id").filter(|i| i.is_string()).cloned())
                        .collect()
                })
                .unwrap_or_default()
        }
        let mut out = Self::default();
        let mut records = Vec::new();
        for (hostname, zone_id, state, recs) in names {
            if state == "released" {
                out.released.push(hostname);
            } else if recs.as_array().is_some_and(|a| !a.is_empty()) {
                records.push(serde_json::json!({
                    "hostname": hostname, "zone_id": zone_id, "record_ids": ids(&recs),
                }));
                out.names.push(hostname);
            }
        }
        let zones: Vec<Value> = zones
            .into_iter()
            .map(|(zone_id, zone_name, rules, certs)| {
                out.zones.push(zone_name.clone());
                serde_json::json!({
                    "zone_id": zone_id, "zone_name": zone_name,
                    "rule_ids": ids(&rules), "client_certificate_ids": ids(&certs),
                })
            })
            .collect();
        let certs: Vec<Value> = certificates
            .into_iter()
            .map(|(name, id)| {
                out.certificates.push(name.clone());
                serde_json::json!({"name": name, "cloudflare_id": id})
            })
            .collect();
        let settings: Vec<Value> = settings
            .into_iter()
            .map(|z| {
                out.zone_settings
                    .push(format!("{} in {}", z.setting, z.zone_name));
                serde_json::json!({
                    "zone_id": z.zone_id, "zone_name": z.zone_name,
                    "setting": z.setting, "value_before": z.previous,
                })
            })
            .collect();
        out.ids = serde_json::json!({
            "dns_records": records,
            "released_names": out.released,
            "zones": zones,
            "origin_ca_certificates": certs,
            "zone_settings": settings,
        });
        out
    }
}

// ------------------------------------------------- zone settings changed

/// A zone-wide setting Kubeify changed at Cloudflare (it restores
/// `previous` when no name needs it any more).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneSettingSet {
    /// Zone ID.
    pub zone_id: String,
    /// Setting (`tls_client_auth`).
    pub setting: String,
    /// The connection it was changed through.
    pub connection_id: Uuid,
    /// Zone name.
    pub zone_name: String,
    /// The value before.
    pub previous: Value,
}

/// Records that Kubeify is about to change (or changed) `setting` in a
/// zone; the first record is kept (its `previous` is the owner's value).
pub async fn record_setting_set<'e>(
    e: impl PgExecutor<'e>,
    z: &ZoneSettingSet,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO cloudflare_zone_settings_set (zone_id, setting, connection_id, zone_name, previous)
           VALUES ($1, $2, $3, $4, $5) ON CONFLICT (zone_id, setting) DO NOTHING"#,
        z.zone_id,
        z.setting,
        z.connection_id,
        z.zone_name,
        z.previous,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Every zone-wide setting Kubeify changed.
pub async fn settings_set<'e>(e: impl PgExecutor<'e>) -> Result<Vec<ZoneSettingSet>, DbError> {
    Ok(sqlx::query_as!(
        ZoneSettingSet,
        r#"SELECT zone_id, setting, connection_id, zone_name, previous
           FROM cloudflare_zone_settings_set ORDER BY zone_name, setting"#
    )
    .fetch_all(e)
    .await?)
}

/// Forgets a changed setting (restored, or found changed by someone else).
pub async fn forget_setting_set<'e>(
    e: impl PgExecutor<'e>,
    zone_id: &str,
    setting: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM cloudflare_zone_settings_set WHERE zone_id = $1 AND setting = $2",
        zone_id,
        setting
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks global Authenticated Origin Pulls off in every stored state of a
/// zone (after Kubeify turned it off there).
pub async fn set_zone_aop_off<'e>(e: impl PgExecutor<'e>, zone_id: &str) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cloudflare_zone_state SET aop = 'off', aop_detail = NULL WHERE zone_id = $1 AND aop = 'on'",
        zone_id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// [`ConnectionObjects`] of a connection.
pub async fn connection_objects(
    conn: &mut sqlx::PgConnection,
    connection: Uuid,
) -> Result<ConnectionObjects, DbError> {
    let names = sqlx::query!(
        r#"SELECT hostname, zone_id, state, records FROM cloudflare_dns_names
           WHERE connection_id = $1 ORDER BY hostname"#,
        connection
    )
    .fetch_all(&mut *conn)
    .await?;
    let zones = sqlx::query!(
        r#"SELECT zone_id, zone_name, rules, aop_certs FROM cloudflare_zone_state
           WHERE connection_id = $1
             AND (jsonb_array_length(rules) > 0 OR jsonb_array_length(aop_certs) > 0)
           ORDER BY zone_name"#,
        connection
    )
    .fetch_all(&mut *conn)
    .await?;
    let certificates = sqlx::query!(
        r#"SELECT name AS "name!", cloudflare_cert_id FROM certificates
           WHERE source = 'origin_ca' AND dns_provider_id = $1 AND cloudflare_cert_id IS NOT NULL
           UNION ALL SELECT name, cloudflare_id FROM cloudflare_origin_revocations WHERE connection_id = $1
           ORDER BY 1"#,
        connection
    )
    .fetch_all(&mut *conn)
    .await?;
    let settings = sqlx::query_as!(
        ZoneSettingSet,
        r#"SELECT zone_id, setting, connection_id, zone_name, previous
           FROM cloudflare_zone_settings_set WHERE connection_id = $1 ORDER BY zone_name, setting"#,
        connection
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(ConnectionObjects::build(
        names
            .into_iter()
            .map(|n| (n.hostname, n.zone_id, n.state, n.records))
            .collect(),
        zones
            .into_iter()
            .map(|z| (z.zone_id, z.zone_name, z.rules, z.aop_certs))
            .collect(),
        certificates
            .into_iter()
            .map(|c| (c.name, c.cloudflare_cert_id))
            .collect(),
        settings,
    ))
}

/// Hands a zone's customer domains fallback records (`kind = 'fallback'`)
/// from one connection to another (their zone's setup moved there): the
/// records are the installation's, found again by their stored IDs.
pub async fn move_fallback_names(
    conn: &mut sqlx::PgConnection,
    zone_id: &str,
    from: Uuid,
    to: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE cloudflare_dns_names SET connection_id = $3, updated_at = now()
           WHERE kind = 'fallback' AND zone_id = $1 AND connection_id = $2"#,
        zone_id,
        from,
        to
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

// ------------------------------------------------------------- wildcards

/// Stores what an explicit wildcard route's base holds that Kubeify does
/// not manage (`[]`: nothing).
pub async fn set_wildcard_overlap<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    names: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cloudflare_dns_names SET wildcard_overlap = $2 WHERE hostname = $1",
        hostname,
        names
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Accepts the wildcard SSL rule over the names shown (`names`, exactly
/// the overlap stored now; else `false`: look again).
pub async fn approve_wildcard<'e>(
    e: impl PgExecutor<'e>,
    hostname: &str,
    names: &[String],
) -> Result<bool, DbError> {
    let mut sorted = names.to_vec();
    sorted.sort();
    sorted.dedup();
    Ok(sqlx::query!(
        r#"UPDATE cloudflare_dns_names
           SET wildcard_approved = to_jsonb($2::text[]), state = 'pending', updated_at = now()
           WHERE hostname = $1
             AND jsonb_typeof(wildcard_overlap) = 'array'
             AND COALESCE((SELECT array_agg(DISTINCT x ORDER BY x)
                           FROM jsonb_array_elements_text(
                               CASE WHEN jsonb_typeof(wildcard_overlap) = 'array'
                                    THEN wildcard_overlap ELSE '[]'::jsonb END) x),
                          '{}') = $2::text[]
             AND cardinality($2::text[]) > 0"#,
        hostname,
        &sorted
    )
    .execute(e)
    .await?
    .rows_affected()
        > 0)
}

/// Lets `auto` proxy names whose DNS-only records Kubeify adopted (the
/// owner switched them). Returns the names changed.
pub async fn proxy_adopted<'e>(
    e: impl PgExecutor<'e>,
    connection: Uuid,
    hostnames: &[String],
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE cloudflare_dns_names
           SET adopted_grey = FALSE, state = 'pending', updated_at = now()
           WHERE connection_id = $1 AND hostname = ANY ($2) AND adopted_grey
             AND state <> 'released'
           RETURNING hostname"#,
        connection,
        hostnames
    )
    .fetch_all(e)
    .await?)
}

// -------------------------------------------------- forgetting (escape hatch)

/// What Kubeify keeps at Cloudflare for an org's names and through its
/// connections (what deleting the org with `leave_at_cloudflare` leaves).
pub async fn org_objects(
    conn: &mut sqlx::PgConnection,
    org: OrgId,
) -> Result<ConnectionObjects, DbError> {
    let names = sqlx::query!(
        r#"SELECT hostname, zone_id, state, records FROM cloudflare_dns_names
           WHERE org_id = $1 ORDER BY hostname"#,
        org as OrgId
    )
    .fetch_all(&mut *conn)
    .await?;
    let zones = sqlx::query!(
        r#"SELECT z.zone_id, z.zone_name, z.rules, z.aop_certs FROM cloudflare_zone_state z
           JOIN cloudflare_connections c ON c.id = z.connection_id
           WHERE c.org_id = $1
             AND (jsonb_array_length(z.rules) > 0 OR jsonb_array_length(z.aop_certs) > 0)
           ORDER BY z.zone_name"#,
        org as OrgId
    )
    .fetch_all(&mut *conn)
    .await?;
    let certificates = sqlx::query!(
        r#"SELECT name AS "name!", cloudflare_cert_id FROM certificates
           WHERE org_id = $1 AND source = 'origin_ca' AND cloudflare_cert_id IS NOT NULL
           UNION ALL SELECT name, cloudflare_id FROM cloudflare_origin_revocations WHERE org_id = $1
           ORDER BY 1"#,
        org as OrgId
    )
    .fetch_all(&mut *conn)
    .await?;
    let settings = sqlx::query_as!(
        ZoneSettingSet,
        r#"SELECT s.zone_id, s.setting, s.connection_id, s.zone_name, s.previous
           FROM cloudflare_zone_settings_set s
           JOIN cloudflare_connections c ON c.id = s.connection_id
           WHERE c.org_id = $1 ORDER BY s.zone_name, s.setting"#,
        org as OrgId
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(ConnectionObjects::build(
        names
            .into_iter()
            .map(|n| (n.hostname, n.zone_id, n.state, n.records))
            .collect(),
        zones
            .into_iter()
            .map(|z| (z.zone_id, z.zone_name, z.rules, z.aop_certs))
            .collect(),
        certificates
            .into_iter()
            .map(|c| (c.name, c.cloudflare_cert_id))
            .collect(),
        settings,
    ))
}

/// Forgets what Kubeify keeps at Cloudflare for an org (the objects stay
/// there as they are; an explicit, audited choice).
pub async fn forget_org_objects(conn: &mut sqlx::PgConnection, org: OrgId) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM cloudflare_dns_names WHERE org_id = $1",
        org as OrgId
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"DELETE FROM cloudflare_zone_state z USING cloudflare_connections c
           WHERE c.id = z.connection_id AND c.org_id = $1"#,
        org as OrgId
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"UPDATE certificates SET cloudflare_cert_id = NULL
           WHERE org_id = $1 AND source = 'origin_ca'"#,
        org as OrgId
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"DELETE FROM cloudflare_zone_settings_set s USING cloudflare_connections c
           WHERE c.id = s.connection_id AND c.org_id = $1"#,
        org as OrgId
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// What resetting the installation's Cloudflare ownership forgot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnershipReset {
    /// The new marker.
    pub marker: String,
    /// Managed names forgotten.
    pub names: u64,
    /// Zones whose rules and client certificates were forgotten.
    pub zones: u64,
    /// Origin CA certificates no longer revoked by Kubeify.
    pub certificates: u64,
    /// Customer domains whose Cloudflare objects were forgotten (now
    /// conflicts: their owner decides "This is ours" / "Not ours").
    pub custom_hostnames: u64,
    /// Customer domains being removed that were forgotten (their custom
    /// hostnames are the original installation's: never removed from
    /// here).
    pub custom_hostnames_dropped: u64,
    /// Records of `ssl: full` rules for customer domains forgotten.
    pub full_rules: u64,
}

/// A Cloudflare writer's pass in progress (Sol H10): holds the shared
/// [`crate::lock::LockKey::CLOUDFLARE_WRITERS`] advisory lock on a
/// connection of its own, so the ownership reset (exclusive) waits until
/// no pass is running and no pass starts until it committed: no writer
/// ever works under the old marker or with forgotten IDs after a reset.
/// Release it with [`WriterFence::release`]; dropped without (a cancelled
/// pass), its connection is closed, which ends the lock.
///
/// Acquisition is cancellation-safe (Sol r5): a caller that gives up while
/// the lock is still awaited (an API request's time budget) closes the
/// connection instead of returning it to the pool. Returned, it would be
/// drained with the lock request still pending, get the lock once the
/// reset ended, and sit in the pool holding it with nobody left to release
/// it.
#[derive(Debug)]
pub struct WriterFence {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
}

/// A pooled connection closed (never returned to the pool) when dropped
/// before [`Closing::keep`].
struct Closing(Option<sqlx::pool::PoolConnection<sqlx::Postgres>>);

impl Closing {
    fn keep(mut self) -> Option<sqlx::pool::PoolConnection<sqlx::Postgres>> {
        self.0.take()
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            drop(conn.detach());
        }
    }
}

impl WriterFence {
    /// Takes the shared lock (waits while a reset holds it).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn acquire(pool: &sqlx::PgPool) -> Result<Self, DbError> {
        let mut guard = Closing(Some(pool.acquire().await?));
        let key = crate::lock::LockKey::CLOUDFLARE_WRITERS;
        if let Some(conn) = guard.0.as_mut() {
            // Cancelled or failed here: `guard` closes the connection.
            sqlx::query("SELECT pg_advisory_lock_shared($1, $2)")
                .bind(key.namespace)
                .bind(key.id)
                .execute(&mut **conn)
                .await?;
        }
        Ok(Self { conn: guard.keep() })
    }

    /// Ends the pass: unlocks (the connection goes back to the pool), or
    /// closes the connection when that fails.
    pub async fn release(mut self) {
        let Some(mut conn) = self.conn.take() else {
            return;
        };
        let key = crate::lock::LockKey::CLOUDFLARE_WRITERS;
        let r = sqlx::query("SELECT pg_advisory_unlock_shared($1, $2)")
            .bind(key.namespace)
            .bind(key.id)
            .execute(&mut *conn)
            .await;
        if r.is_err() {
            drop(conn.detach());
        }
    }
}

impl Drop for WriterFence {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // Never back to the pool with the lock held: closing the
            // connection ends it.
            drop(conn.detach());
        }
    }
}

/// How long the ownership reset waits for running Cloudflare passes (its
/// `lock_timeout`).
pub const RESET_WAIT: &str = "20s";

/// Takes the [`WriterFence`] lock exclusively for the rest of the
/// transaction: waits (up to [`RESET_WAIT`]) for running DNS and customer
/// domain passes, and none starts before the transaction ends. False:
/// still held by a pass after that (nothing taken; the caller rolls back).
/// Run it inside a transaction.
///
/// # Errors
///
/// Database errors.
pub async fn fence_exclusive(conn: &mut sqlx::PgConnection) -> Result<bool, DbError> {
    sqlx::query("SET LOCAL lock_timeout = '20s'")
        .execute(&mut *conn)
        .await?;
    let key = crate::lock::LockKey::CLOUDFLARE_WRITERS;
    match sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(key.namespace)
        .bind(key.id)
        .execute(&mut *conn)
        .await
    {
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("55P03") => Ok(false),
        r => {
            r?;
            Ok(true)
        }
    }
}

/// Gives this installation a new marker and forgets every Cloudflare
/// object ID it stored (a database cloned from another installation, Opus
/// L-e): the copied installation's records, rules, client certificates,
/// Origin CA certificates, custom hostnames, fallback origins and `ssl:
/// full` rules are never changed or deleted from here; Kubeify starts over
/// and treats what it finds as someone else's.
///
/// Customer domains are left in states the customer domains state machine
/// (n79) handles: one with a Cloudflare ID, or whose create may have
/// reached Cloudflare, becomes a `conflict` (`existing`, the forgotten ID
/// as the one found, or `unproven`), looked at again now — "This is ours"
/// adopts it, "Not ours" forgets it, and one gone at Cloudflare turns
/// pending (Kubeify creates its own); its create window, end-to-end check
/// and `ssl: full` exception are forgotten. One being removed is dropped
/// (removing it would delete the original's). Fallback origins are no
/// longer Kubeify's, and the records of its `ssl: full` rules go (rules
/// are found by their ref, which carries the old marker: another
/// installation's from now on).
///
/// Fenced against the Cloudflare writers (Sol H10): it takes the
/// [`WriterFence`] lock exclusively for the rest of the transaction, so
/// it waits (up to [`RESET_WAIT`]) for running DNS and customer domain
/// passes, and none starts before it committed. Run it inside a
/// transaction.
///
/// None (nothing changed; the caller rolls back): a Cloudflare pass is
/// still running after [`RESET_WAIT`], or a customer domain operation
/// holds its lease (it may be talking to Cloudflare right now); try again
/// once it ended (at most [`OPERATION_LEASE_SECS`]).
pub async fn reset_ownership(
    conn: &mut sqlx::PgConnection,
) -> Result<Option<OwnershipReset>, DbError> {
    if !fence_exclusive(&mut *conn).await? {
        return Ok(None);
    }
    // Every customer domain row is locked first: no operation can take a
    // lease until this commits, and none holds one now (an operation
    // under way could otherwise record the forgotten ID again).
    let busy = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM
               (SELECT op_until FROM custom_hostnames FOR UPDATE) h
           WHERE op_until > now()"#
    )
    .fetch_one(&mut *conn)
    .await?;
    if busy > 0 {
        return Ok(None);
    }
    let marker = sqlx::query_scalar!(
        r#"UPDATE cloudflare_instance
           SET marker = left(replace(gen_random_uuid()::text, '-', ''), 10)
           WHERE singleton RETURNING marker"#
    )
    .fetch_one(&mut *conn)
    .await?;
    let names = sqlx::query!("DELETE FROM cloudflare_dns_names")
        .execute(&mut *conn)
        .await?
        .rows_affected();
    let zones = sqlx::query!("DELETE FROM cloudflare_zone_state")
        .execute(&mut *conn)
        .await?
        .rows_affected();
    let certificates = sqlx::query!(
        r#"UPDATE certificates SET cloudflare_cert_id = NULL
           WHERE source = 'origin_ca' AND cloudflare_cert_id IS NOT NULL"#
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let certificates = certificates
        + sqlx::query!("DELETE FROM cloudflare_origin_revocations")
            .execute(&mut *conn)
            .await?
            .rows_affected();
    sqlx::query!("DELETE FROM cloudflare_origin_deliveries")
        .execute(&mut *conn)
        .await?;
    let custom_hostnames_dropped =
        sqlx::query!("DELETE FROM custom_hostnames WHERE state = 'deleting'")
            .execute(&mut *conn)
            .await?
            .rows_affected();
    let custom_hostnames = sqlx::query!(
        r#"UPDATE custom_hostnames SET
               state = 'conflict',
               conflict_reason = CASE WHEN cf_id IS NOT NULL THEN 'existing' ELSE 'unproven' END,
               conflict_cf_id = cf_id,
               conflict_candidate = CASE WHEN cf_id IS NOT NULL
                                         THEN jsonb_build_object('id', cf_id) END,
               cf_id = NULL, cf_status = NULL, ssl_status = NULL, ownership = '{}',
               ssl_records = '[]',
               errors = ARRAY['Kubeify forgot this customer domain''s Cloudflare object (Cloudflare ownership was reset for a copied database): say whether the custom hostname at Cloudflare is this app''s'],
               create_requested_at = NULL, create_answer_at = NULL, create_origin = NULL,
               op_token = NULL, op_until = NULL,
               cleanup_failing_since = NULL, cleanup_blocked = NULL, last_error = NULL,
               probe_next_at = NULL, probe_result = NULL, probe_at = NULL, probe_detail = NULL,
               tls_verified_at = NULL, strict_526_at = NULL,
               ssl_exception = CASE WHEN ssl_exception = 'on' THEN 'none' ELSE ssl_exception END,
               checks = 0, next_check_at = now(), updated_at = now()
           WHERE cf_id IS NOT NULL OR create_requested_at IS NOT NULL"#
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    // Leases of the rest are gone too (none is live, see above).
    sqlx::query!(
        "UPDATE custom_hostnames SET op_token = NULL, op_until = NULL WHERE op_token IS NOT NULL"
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"UPDATE cloudflare_saas_zones
           SET fallback_set = FALSE, fallback_record_id = NULL, fallback_created_at = NULL,
               fallback_updated_at = NULL, fallback_attempt = NULL, fallback_attempt_at = NULL,
               updated_at = now()"#
    )
    .execute(&mut *conn)
    .await?;
    let full_rules = sqlx::query!("DELETE FROM custom_hostname_full_rules")
        .execute(&mut *conn)
        .await?
        .rows_affected();
    Ok(Some(OwnershipReset {
        marker,
        names,
        zones,
        certificates,
        custom_hostnames,
        custom_hostnames_dropped,
        full_rules,
    }))
}

/// The longest a customer domain operation holds its lease (n79's
/// `saas::LEASE`), for the message when a reset has to wait.
pub const OPERATION_LEASE_SECS: u64 = 180;
