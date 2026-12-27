//! Apps connected to a user's account through OAuth (Kubeify as the
//! authorization server of its MCP endpoint).
//!
//! A grant is an `api_tokens` row plus an `oauth_grants` row: the first says
//! who, what and until when (and is what gets revoked), the second how the
//! app identifies itself and its authorization code. `oauth_tokens` holds
//! the access and refresh tokens. Only SHA-256 hashes are stored.
//!
//! Lock order: whatever redeems a code, rotates a refresh token or ends a
//! grant because of one locks the `oauth_grants` row first ([`lock_grant`])
//! and reads the rest afterwards, in statements of their own. A single
//! statement that locks and reads would see the other tables as they were
//! before it waited for the lock, so two requests could both find a token
//! unused.

use kubeify_core::{ApiTokenId, UserId};
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;
use crate::auth::ApiTokenRow;

/// Input of [`insert_grant`].
#[derive(Debug, Clone)]
pub struct NewGrant<'a> {
    /// The grant's `api_tokens` row.
    pub api_token_id: ApiTokenId,
    /// The app's client ID.
    pub client_id: &'a str,
    /// The app's name.
    pub client_name: &'a str,
    /// The redirect URI of the authorization request.
    pub redirect_uri: &'a str,
    /// The MCP URL the tokens are for.
    pub resource: &'a str,
    /// SHA-256 of the authorization code.
    pub code_hash: &'a [u8],
    /// The PKCE S256 challenge.
    pub code_challenge: &'a str,
    /// How long the code is valid.
    pub code_ttl: std::time::Duration,
}

/// Stores the OAuth side of a grant, with its authorization code.
pub async fn insert_grant<'e>(e: impl PgExecutor<'e>, g: &NewGrant<'_>) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO oauth_grants (api_token_id, client_id, client_name, redirect_uri, resource,
                                   code_hash, code_challenge, code_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(secs => $8))",
    )
    .bind(g.api_token_id)
    .bind(g.client_id)
    .bind(g.client_name)
    .bind(g.redirect_uri)
    .bind(g.resource)
    .bind(g.code_hash)
    .bind(g.code_challenge)
    .bind(g.code_ttl.as_secs_f64())
    .execute(e)
    .await?;
    Ok(())
}

/// The grant an authorization code belongs to (whatever the code's state).
pub async fn grant_of_code<'e>(
    e: impl PgExecutor<'e>,
    code_hash: &[u8],
) -> Result<Option<ApiTokenId>, DbError> {
    Ok(
        sqlx::query_scalar("SELECT api_token_id FROM oauth_grants WHERE code_hash = $1")
            .bind(code_hash)
            .fetch_optional(e)
            .await?,
    )
}

/// The grant an unexpired access or refresh token belongs to (a used
/// refresh token included).
pub async fn grant_of_token<'e>(
    e: impl PgExecutor<'e>,
    token_hash: &[u8],
) -> Result<Option<ApiTokenId>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT api_token_id FROM oauth_tokens WHERE token_hash = $1 AND expires_at > now()",
    )
    .bind(token_hash)
    .fetch_optional(e)
    .await?)
}

/// A grant, read while it is locked.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Grant {
    /// The grant's `api_tokens` row.
    pub api_token_id: ApiTokenId,
    /// The user who connected the app.
    pub user_id: UserId,
    /// Their email (audit label).
    pub user_email: String,
    /// The app's client ID.
    pub client_id: String,
    /// The app's name.
    pub client_name: String,
    /// The redirect URI of the authorization request.
    pub redirect_uri: String,
    /// The MCP URL the tokens are for.
    pub resource: String,
    /// The PKCE S256 challenge.
    pub code_challenge: String,
    /// The authorization code can no longer be redeemed because of its age.
    pub code_expired: bool,
    /// The authorization code was redeemed.
    pub code_used: bool,
    /// Not revoked, not expired, the user active.
    pub live: bool,
    /// Org permissions granted.
    pub permissions: Vec<String>,
    /// Instance permissions granted.
    pub instance_permissions: Vec<String>,
}

/// Locks a grant until the transaction ends and reads it. `None`: gone.
pub async fn lock_grant(conn: &mut PgConnection, id: ApiTokenId) -> Result<Option<Grant>, DbError> {
    let locked = sqlx::query("SELECT 1 FROM oauth_grants WHERE api_token_id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    if locked.is_none() {
        return Ok(None);
    }
    Ok(sqlx::query_as::<_, Grant>(
        "SELECT g.api_token_id, a.user_id, u.email AS user_email, g.client_id, g.client_name,
                g.redirect_uri, g.resource, g.code_challenge,
                g.code_expires_at <= now() AS code_expired,
                g.code_used_at IS NOT NULL AS code_used,
                (a.revoked_at IS NULL AND a.expires_at > now()
                 AND u.status = 'active' AND u.deleted_at IS NULL) AS live,
                a.permissions, a.instance_permissions
         FROM oauth_grants g
         JOIN api_tokens a ON a.id = g.api_token_id
         JOIN users u ON u.id = a.user_id
         WHERE g.api_token_id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

/// Marks a grant's code as redeemed (the grant is locked).
pub async fn code_used<'e>(e: impl PgExecutor<'e>, id: ApiTokenId) -> Result<(), DbError> {
    sqlx::query("UPDATE oauth_grants SET code_used_at = now() WHERE api_token_id = $1")
        .bind(id)
        .execute(e)
        .await?;
    Ok(())
}

/// State of a presented refresh token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshState {
    /// Never used.
    Fresh,
    /// Used a moment ago (within the grace period).
    JustUsed,
    /// Used longer ago: somebody has a copy.
    Reused,
}

/// Reads a refresh token of a **locked** grant. `None`: not one of its
/// refresh tokens, or expired.
pub async fn refresh_state(
    conn: &mut PgConnection,
    id: ApiTokenId,
    token_hash: &[u8],
    grace: std::time::Duration,
) -> Result<Option<RefreshState>, DbError> {
    let row: Option<(bool, bool)> = sqlx::query_as(
        "SELECT used_at IS NOT NULL,
                COALESCE(used_at < now() - make_interval(secs => $3), false)
         FROM oauth_tokens
         WHERE api_token_id = $1 AND token_hash = $2 AND kind = 'refresh' AND expires_at > now()",
    )
    .bind(id)
    .bind(token_hash)
    .bind(grace.as_secs_f64())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(used, late)| match (used, late) {
        (false, _) => RefreshState::Fresh,
        (true, false) => RefreshState::JustUsed,
        (true, true) => RefreshState::Reused,
    }))
}

/// Records a refresh token's first use (the grant is locked).
pub async fn refresh_used<'e>(e: impl PgExecutor<'e>, token_hash: &[u8]) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE oauth_tokens SET used_at = now()
         WHERE token_hash = $1 AND kind = 'refresh' AND used_at IS NULL",
    )
    .bind(token_hash)
    .execute(e)
    .await?;
    Ok(())
}

/// Stores a new access token (valid for `access_ttl`, never past the end of
/// the grant) and refresh token (until the grant ends). Returns when the
/// access token expires.
pub async fn insert_tokens(
    conn: &mut PgConnection,
    id: ApiTokenId,
    access_hash: &[u8],
    refresh_hash: &[u8],
    access_ttl: std::time::Duration,
) -> Result<OffsetDateTime, DbError> {
    let expires_at: OffsetDateTime = sqlx::query_scalar(
        "INSERT INTO oauth_tokens (id, api_token_id, kind, token_hash, expires_at)
         SELECT $1, a.id, 'access', $2, least(now() + make_interval(secs => $3), a.expires_at)
         FROM api_tokens a WHERE a.id = $4
         RETURNING expires_at",
    )
    .bind(Uuid::now_v7())
    .bind(access_hash)
    .bind(access_ttl.as_secs_f64())
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_tokens (id, api_token_id, kind, token_hash, expires_at)
         SELECT $1, a.id, 'refresh', $2, a.expires_at FROM api_tokens a WHERE a.id = $3",
    )
    .bind(Uuid::now_v7())
    .bind(refresh_hash)
    .bind(id)
    .execute(conn)
    .await?;
    Ok(expires_at)
}

/// The grant behind a usable access token.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AccessToken {
    /// The grant's `api_tokens` row.
    #[sqlx(flatten)]
    pub token: ApiTokenRow,
    /// The MCP URL the token is for.
    pub resource: String,
}

/// A usable access token by hash: not expired, its grant neither revoked nor
/// expired, the user active.
pub async fn lookup_access_token<'e>(
    e: impl PgExecutor<'e>,
    token_hash: &[u8],
) -> Result<Option<AccessToken>, DbError> {
    Ok(sqlx::query_as::<_, AccessToken>(
        "SELECT a.id, a.user_id, a.name, a.prefix, a.permissions, a.instance_permissions,
                a.expires_at, a.created_at, a.last_used_at, host(a.last_used_ip) AS last_used_ip,
                a.revoked_at, a.resource_id, g.resource
         FROM oauth_tokens t
         JOIN oauth_grants g ON g.api_token_id = t.api_token_id
         JOIN api_tokens a ON a.id = g.api_token_id
         JOIN users u ON u.id = a.user_id
         WHERE t.token_hash = $1 AND t.kind = 'access' AND t.expires_at > now()
           AND a.revoked_at IS NULL AND a.expires_at > now()
           AND u.status = 'active' AND u.deleted_at IS NULL",
    )
    .bind(token_hash)
    .fetch_optional(e)
    .await?)
}

/// The app behind one of a user's API tokens.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ConnectedApp {
    /// The grant's `api_tokens` row.
    pub api_token_id: ApiTokenId,
    /// The app's client ID.
    pub client_id: String,
    /// The redirect URI of the authorization request.
    pub redirect_uri: String,
    /// The app never redeemed its authorization code and no longer can: the
    /// grant is over (housekeeping ends it).
    pub abandoned: bool,
}

/// The apps connected to `user`'s account (ended ones included).
pub async fn list_connected_apps<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Vec<ConnectedApp>, DbError> {
    Ok(sqlx::query_as::<_, ConnectedApp>(
        "SELECT g.api_token_id, g.client_id, g.redirect_uri,
                (g.code_used_at IS NULL AND g.code_expires_at <= now()) AS abandoned
         FROM oauth_grants g JOIN api_tokens a ON a.id = g.api_token_id
         WHERE a.user_id = $1",
    )
    .bind(user)
    .fetch_all(e)
    .await?)
}

/// What [`purge`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Purged {
    /// Grants ended because their code was never redeemed.
    pub grants: u64,
    /// Tokens deleted.
    pub tokens: u64,
}

/// Ends grants whose authorization code expired unredeemed (they would be
/// listed as connected apps), then deletes expired access tokens and every
/// token of ended grants. Used refresh tokens of live grants stay: they are
/// how a stolen one is noticed.
pub async fn purge<'e>(e: impl PgExecutor<'e> + Copy) -> Result<Purged, DbError> {
    // A minute's margin: a redemption that started in time finishes first.
    let grants = sqlx::query(
        "UPDATE api_tokens a SET revoked_at = now()
         FROM oauth_grants g
         WHERE g.api_token_id = a.id AND a.revoked_at IS NULL
           AND g.code_used_at IS NULL AND g.code_expires_at < now() - interval '1 minute'",
    )
    .execute(e)
    .await?
    .rows_affected();
    let tokens = sqlx::query(
        "DELETE FROM oauth_tokens t USING api_tokens a
         WHERE a.id = t.api_token_id
           AND ((t.kind = 'access' AND t.expires_at < now())
                OR a.revoked_at IS NOT NULL OR a.expires_at <= now())",
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(Purged { grants, tokens })
}
