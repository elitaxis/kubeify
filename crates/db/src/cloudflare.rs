//! Cloudflare (decision n76): connections (one API token each, owned by an
//! org or the instance; the token arrives here already encrypted) and the
//! last fetched copy of Cloudflare's edge address ranges.

use kubeify_core::{OrgId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ---------------------------------------------------------- connections

/// A Cloudflare connection.
#[derive(Debug, Clone, PartialEq)]
pub struct Connection {
    /// ID.
    pub id: Uuid,
    /// Owning org (None: instance-owned).
    pub org_id: Option<OrgId>,
    /// Name.
    pub name: String,
    /// Encrypted token.
    pub token: Vec<u8>,
    /// `token` or `dns_provider` (how [`Self::token`] is sealed).
    pub token_format: String,
    /// Cloudflare's token ID (last check).
    pub token_id: Option<String>,
    /// `user` or `account` (last check).
    pub token_kind: Option<String>,
    /// `active`, `disabled`, `expired` (last check).
    pub token_status: Option<String>,
    /// When the token expires (last check; None: never or unknown).
    pub token_expires_at: Option<OffsetDateTime>,
    /// Accounts the token sees.
    pub accounts: Value,
    /// Zones the token sees, with capability results.
    pub zones: Value,
    /// `unchecked`, `ok`, `limited`, `failed`, `error`.
    pub status: String,
    /// Last check.
    pub last_check_at: Option<OffsetDateTime>,
    /// Its error.
    pub last_check_error: Option<String>,
    /// Last check that found the token working.
    pub last_ok_at: Option<OffsetDateTime>,
    /// Notifications already sent for the current state.
    pub alerted: Vec<String>,
    /// Kubeify manages DNS records in its zones (decision n78).
    pub manage_dns: bool,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// A new connection.
#[derive(Debug, Clone)]
pub struct NewConnection<'a> {
    /// ID.
    pub id: Uuid,
    /// Org (None: instance).
    pub org_id: Option<OrgId>,
    /// Name.
    pub name: &'a str,
    /// Encrypted token (format `token`).
    pub token: &'a [u8],
    /// Creator.
    pub created_by: Option<UserId>,
}

/// Inserts a connection (status `unchecked`).
pub async fn insert_connection(
    conn: &mut PgConnection,
    c: &NewConnection<'_>,
) -> Result<Connection, DbError> {
    Ok(sqlx::query_as!(
        Connection,
        r#"INSERT INTO cloudflare_connections (id, org_id, name, token, created_by, manage_dns)
           VALUES ($1, $2, $3, $4, $5, TRUE)
           RETURNING id, org_id AS "org_id: OrgId", name, token, token_format, token_id,
                     token_kind, token_status, token_expires_at, accounts, zones, status,
                     last_check_at, last_check_error, last_ok_at, alerted, manage_dns,
                     created_by AS "created_by: UserId", created_at, updated_at"#,
        c.id,
        c.org_id as Option<OrgId>,
        c.name,
        c.token,
        c.created_by as Option<UserId>,
    )
    .fetch_one(conn)
    .await?)
}

/// A connection by ID.
pub async fn get_connection<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<Connection>, DbError> {
    Ok(sqlx::query_as!(
        Connection,
        r#"SELECT id, org_id AS "org_id: OrgId", name, token, token_format, token_id,
                  token_kind, token_status, token_expires_at, accounts, zones, status,
                  last_check_at, last_check_error, last_ok_at, alerted, manage_dns,
                  created_by AS "created_by: UserId", created_at, updated_at
           FROM cloudflare_connections WHERE id = $1"#,
        id
    )
    .fetch_optional(exec)
    .await?)
}

/// Connections of an org (`Some`) or the instance (`None`).
pub async fn list_connections<'e>(
    exec: impl PgExecutor<'e>,
    org_id: Option<OrgId>,
) -> Result<Vec<Connection>, DbError> {
    Ok(sqlx::query_as!(
        Connection,
        r#"SELECT id, org_id AS "org_id: OrgId", name, token, token_format, token_id,
                  token_kind, token_status, token_expires_at, accounts, zones, status,
                  last_check_at, last_check_error, last_ok_at, alerted, manage_dns,
                  created_by AS "created_by: UserId", created_at, updated_at
           FROM cloudflare_connections WHERE org_id IS NOT DISTINCT FROM $1
           ORDER BY lower(name), id"#,
        org_id as Option<OrgId>
    )
    .fetch_all(exec)
    .await?)
}

/// Connections due for a check: never checked, or last checked before
/// `before` (oldest first, at most `limit`).
pub async fn connections_due<'e>(
    exec: impl PgExecutor<'e>,
    before: OffsetDateTime,
    limit: i64,
) -> Result<Vec<Connection>, DbError> {
    Ok(sqlx::query_as!(
        Connection,
        r#"SELECT id, org_id AS "org_id: OrgId", name, token, token_format, token_id,
                  token_kind, token_status, token_expires_at, accounts, zones, status,
                  last_check_at, last_check_error, last_ok_at, alerted, manage_dns,
                  created_by AS "created_by: UserId", created_at, updated_at
           FROM cloudflare_connections
           WHERE last_check_at IS NULL OR last_check_at < $1
           ORDER BY last_check_at NULLS FIRST, id
           LIMIT $2"#,
        before,
        limit
    )
    .fetch_all(exec)
    .await?)
}

/// Renames a connection and/or replaces its token (`None` keeps it). A new
/// token is stored in the `token` format and resets the check results.
pub async fn update_connection(
    conn: &mut PgConnection,
    id: Uuid,
    name: &str,
    token: Option<&[u8]>,
) -> Result<Option<Connection>, DbError> {
    Ok(sqlx::query_as!(
        Connection,
        r#"UPDATE cloudflare_connections
           SET name = $2,
               token = COALESCE($3, token),
               token_format = CASE WHEN $3::bytea IS NULL THEN token_format ELSE 'token' END,
               status = CASE WHEN $3::bytea IS NULL THEN status ELSE 'unchecked' END,
               token_id = CASE WHEN $3::bytea IS NULL THEN token_id END,
               token_kind = CASE WHEN $3::bytea IS NULL THEN token_kind END,
               token_status = CASE WHEN $3::bytea IS NULL THEN token_status END,
               token_expires_at = CASE WHEN $3::bytea IS NULL THEN token_expires_at END,
               last_check_at = CASE WHEN $3::bytea IS NULL THEN last_check_at END,
               last_check_error = CASE WHEN $3::bytea IS NULL THEN last_check_error END,
               alerted = CASE WHEN $3::bytea IS NULL THEN alerted ELSE '{}' END,
               updated_at = now()
           WHERE id = $1
           RETURNING id, org_id AS "org_id: OrgId", name, token, token_format, token_id,
                     token_kind, token_status, token_expires_at, accounts, zones, status,
                     last_check_at, last_check_error, last_ok_at, alerted, manage_dns,
                     created_by AS "created_by: UserId", created_at, updated_at"#,
        id,
        name,
        token,
    )
    .fetch_optional(conn)
    .await?)
}

/// Replaces a migrated connection's token sealing (same token, new
/// format), unless the token changed meanwhile.
pub async fn reseal_token<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    old: &[u8],
    new: &[u8],
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE cloudflare_connections SET token = $3, token_format = 'token'
           WHERE id = $1 AND token = $2 AND token_format = 'dns_provider'"#,
        id,
        old,
        new
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// The outcome of a check.
#[derive(Debug, Clone)]
pub struct CheckResult<'a> {
    /// `ok`, `limited`, `failed`, `error`.
    pub status: &'a str,
    /// Error (failed/error).
    pub error: Option<&'a str>,
    /// Token facts (None: keep what is stored, e.g. when Cloudflare could
    /// not be reached).
    pub token: Option<TokenFacts<'a>>,
    /// Accounts (None: keep).
    pub accounts: Option<&'a Value>,
    /// Zones (None: keep).
    pub zones: Option<&'a Value>,
}

/// What Cloudflare said about the token.
#[derive(Debug, Clone, Copy)]
pub struct TokenFacts<'a> {
    /// Token ID.
    pub id: Option<&'a str>,
    /// `user` or `account`.
    pub kind: Option<&'a str>,
    /// `active`, `disabled`, `expired`.
    pub status: Option<&'a str>,
    /// Expiry.
    pub expires_at: Option<OffsetDateTime>,
}

/// Records a check, unless the token was replaced since `token` was read
/// (then the newer token's check wins). Returns the updated row.
pub async fn record_check<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    token: &[u8],
    r: &CheckResult<'_>,
) -> Result<Option<Connection>, DbError> {
    let facts = r.token.is_some();
    let t = r.token.unwrap_or(TokenFacts {
        id: None,
        kind: None,
        status: None,
        expires_at: None,
    });
    Ok(sqlx::query_as!(
        Connection,
        r#"UPDATE cloudflare_connections
           SET status = $3, last_check_at = now(), last_check_error = $4,
               last_ok_at = CASE WHEN $3 IN ('ok', 'limited') THEN now() ELSE last_ok_at END,
               token_id = CASE WHEN $5 THEN $6 ELSE token_id END,
               token_kind = CASE WHEN $5 THEN $7 ELSE token_kind END,
               token_status = CASE WHEN $5 THEN $8 ELSE token_status END,
               token_expires_at = CASE WHEN $5 THEN $9 ELSE token_expires_at END,
               accounts = COALESCE($10, accounts),
               zones = COALESCE($11, zones)
           WHERE id = $1 AND token = $2
           RETURNING id, org_id AS "org_id: OrgId", name, token, token_format, token_id,
                     token_kind, token_status, token_expires_at, accounts, zones, status,
                     last_check_at, last_check_error, last_ok_at, alerted, manage_dns,
                     created_by AS "created_by: UserId", created_at, updated_at"#,
        id,
        token,
        r.status,
        r.error,
        facts,
        t.id,
        t.kind,
        t.status,
        t.expires_at,
        r.accounts,
        r.zones,
    )
    .fetch_optional(exec)
    .await?)
}

/// Sets the zones of a connection that has none yet (zone names given
/// through the DNS provider API while Cloudflare could not list them; the
/// next successful check replaces them).
pub async fn seed_zones<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    zones: &Value,
) -> Result<Option<Connection>, DbError> {
    Ok(sqlx::query_as!(
        Connection,
        r#"UPDATE cloudflare_connections SET zones = $2
           WHERE id = $1 AND zones = '[]'::jsonb
           RETURNING id, org_id AS "org_id: OrgId", name, token, token_format, token_id,
                     token_kind, token_status, token_expires_at, accounts, zones, status,
                     last_check_at, last_check_error, last_ok_at, alerted, manage_dns,
                     created_by AS "created_by: UserId", created_at, updated_at"#,
        id,
        zones
    )
    .fetch_optional(exec)
    .await?)
}

/// Marks `key` as notified (false if it already was).
pub async fn mark_alerted<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    key: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE cloudflare_connections SET alerted = array_append(alerted, $2)
           WHERE id = $1 AND NOT ($2 = ANY (alerted))"#,
        id,
        key
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Forgets notifications whose state is over (keeps only `keep`).
pub async fn retain_alerted<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    keep: &[String],
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE cloudflare_connections
           SET alerted = ARRAY(SELECT a FROM unnest(alerted) AS a WHERE a = ANY ($2))
           WHERE id = $1 AND NOT (alerted <@ $2)"#,
        id,
        keep
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Deletes a connection and clears certificates that named it.
pub async fn delete_connection(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    sqlx::query!(
        "UPDATE certificates SET dns_provider_id = NULL WHERE dns_provider_id = $1",
        id
    )
    .execute(&mut *conn)
    .await?;
    Ok(
        sqlx::query!("DELETE FROM cloudflare_connections WHERE id = $1", id)
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

// ------------------------------------------------------------ IP ranges

/// Cloudflare's edge ranges as last fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRanges {
    /// IPv4 CIDRs.
    pub ipv4: Vec<String>,
    /// IPv6 CIDRs.
    pub ipv6: Vec<String>,
    /// Cloudflare's digest of the list.
    pub etag: Option<String>,
    /// Last successful fetch.
    pub fetched_at: OffsetDateTime,
    /// When the list last changed.
    pub changed_at: OffsetDateTime,
    /// Last attempt.
    pub last_attempt_at: OffsetDateTime,
    /// Last attempt's error (None: it worked).
    pub last_error: Option<String>,
}

/// The stored ranges (None before the first successful fetch).
pub async fn ip_ranges<'e>(exec: impl PgExecutor<'e>) -> Result<Option<IpRanges>, DbError> {
    Ok(sqlx::query_as!(
        IpRanges,
        r#"SELECT ipv4, ipv6, etag, fetched_at, changed_at, last_attempt_at, last_error
           FROM cloudflare_ip_ranges WHERE id"#
    )
    .fetch_optional(exec)
    .await?)
}

/// Stores a successful fetch; returns whether the list changed.
pub async fn store_ip_ranges<'e>(
    exec: impl PgExecutor<'e>,
    ipv4: &[String],
    ipv6: &[String],
    etag: Option<&str>,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH prev AS (SELECT ipv4, ipv6 FROM cloudflare_ip_ranges WHERE id)
           INSERT INTO cloudflare_ip_ranges
               (id, ipv4, ipv6, etag, fetched_at, changed_at, last_attempt_at, last_error)
           VALUES (TRUE, $1, $2, $3, now(), now(), now(), NULL)
           ON CONFLICT (id) DO UPDATE
           SET ipv4 = EXCLUDED.ipv4, ipv6 = EXCLUDED.ipv6, etag = EXCLUDED.etag,
               fetched_at = now(), last_attempt_at = now(), last_error = NULL,
               changed_at = CASE
                   WHEN cloudflare_ip_ranges.ipv4 = EXCLUDED.ipv4
                        AND cloudflare_ip_ranges.ipv6 = EXCLUDED.ipv6
                   THEN cloudflare_ip_ranges.changed_at ELSE now() END
           RETURNING NOT EXISTS (SELECT 1 FROM prev)
                     OR (SELECT ipv4 FROM prev) IS DISTINCT FROM $1
                     OR (SELECT ipv6 FROM prev) IS DISTINCT FROM $2 AS "changed!""#,
        ipv4,
        ipv6,
        etag
    )
    .fetch_one(exec)
    .await?)
}

/// Records a failed fetch (the stored list stays).
pub async fn record_ip_ranges_failure<'e>(
    exec: impl PgExecutor<'e>,
    error: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cloudflare_ip_ranges SET last_attempt_at = now(), last_error = $1 WHERE id",
        error
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// A connection deleted through this release's API takes the previous
/// release's Cloudflare DNS provider with the same ID with it (while both
/// releases run, before the contract migration): the contract migration
/// would otherwise copy it back (Sol R2-12). No-op once providers are gone.
pub async fn delete_legacy_provider(conn: &mut PgConnection, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM dns_providers WHERE id = $1 AND kind = 'cloudflare'",
        id
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Whether the previous release's Cloudflare DNS provider with this ID
/// still exists (before the contract migration).
pub async fn has_legacy_provider<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM dns_providers WHERE id = $1 AND kind = 'cloudflare') AS "e!""#,
        id
    )
    .fetch_one(exec)
    .await?)
}

/// A token rotated through this release's API reaches the previous
/// release's Cloudflare DNS provider with the same ID (`sealed`: in the
/// provider's format), so a previous release still running and the
/// contract migration's copy never keep the old token (Sol R2-12).
pub async fn set_legacy_provider_credentials(
    conn: &mut PgConnection,
    id: Uuid,
    sealed: &[u8],
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE dns_providers SET credentials = $2, updated_at = now()
           WHERE id = $1 AND kind = 'cloudflare'"#,
        id,
        sealed
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}
