//! Authentication data access: auth settings, password hashes, sessions,
//! ceremony challenges, TOTP and recovery codes, passkeys, sign-in
//! providers and linked identities, API tokens, emailed single-use tokens
//! and sign-in throttling.
//!
//! Like [`crate::tenancy`], this is a thin typed layer over SQL. Every
//! secret column holds a hash or an envelope-encrypted value produced by
//! `kubeify-server`; nothing here sees plaintext credentials.

use std::net::IpAddr;

use kubeify_core::authz::{BuiltinRole, Scope};
use kubeify_core::{
    ApiTokenId, AuthProviderId, IdentityId, MembershipId, OrgId, PasskeyId, ResourceId, RoleId,
    SessionId, UserId,
};
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

fn ip_text(ip: Option<IpAddr>) -> Option<String> {
    ip.map(|ip| ip.to_canonical().to_string())
}

fn clip(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

// ---------------------------------------------------------------- settings

/// Install-wide sign-in settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSettings {
    /// Email + password sign-in is allowed.
    pub password_enabled: bool,
    /// Passkey sign-in and registration are allowed.
    pub passkeys_enabled: bool,
    /// Every user must have TOTP or a passkey.
    pub require_two_factor: bool,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// Reads the auth settings.
pub async fn get_settings<'e>(e: impl PgExecutor<'e>) -> Result<AuthSettings, DbError> {
    Ok(sqlx::query_as!(
        AuthSettings,
        "SELECT password_enabled, passkeys_enabled, require_two_factor, updated_at FROM auth_settings"
    )
    .fetch_one(e)
    .await?)
}

/// Replaces the auth settings.
pub async fn update_settings<'e>(
    e: impl PgExecutor<'e>,
    s: &AuthSettings,
    by: Option<UserId>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE auth_settings SET password_enabled = $1, passkeys_enabled = $2,
               require_two_factor = $3, updated_at = now(), updated_by = $4"#,
        s.password_enabled,
        s.passkeys_enabled,
        s.require_two_factor,
        by as Option<UserId>,
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------- users

/// Whether a self-registered user still has to confirm their email before
/// signing in.
pub async fn must_verify_email<'e>(e: impl PgExecutor<'e>, user: UserId) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT must_verify_email FROM users WHERE id = $1",
        user as UserId
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
}

/// Sets or clears the sign-up verification requirement.
pub async fn set_must_verify_email<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    value: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE users SET must_verify_email = $2 WHERE id = $1",
        user as UserId,
        value
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Changes a user's display name.
pub async fn set_display_name<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    name: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE users SET display_name = $2, updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
        user as UserId,
        name.trim(),
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Active instance admins (ID, email, display name).
pub async fn list_instance_admins<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<(UserId, String, String)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id: UserId", email, display_name FROM users
           WHERE instance_admin AND status = 'active' AND deleted_at IS NULL
           ORDER BY created_at"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.id, r.email, r.display_name))
        .collect())
}

/// Whether first-admin setup is permanently unavailable: it completed
/// once (recorded in `instance_settings`), or any org or Owner exists.
pub async fn any_owner_exists<'e>(e: impl PgExecutor<'e>) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT (EXISTS (SELECT 1 FROM memberships WHERE role_id = $1)
                   OR EXISTS (SELECT 1 FROM orgs)
                   OR EXISTS (SELECT 1 FROM instance_settings
                              WHERE setup_completed_at IS NOT NULL)) AS "exists!""#,
        BuiltinRole::Owner.id() as RoleId,
    )
    .fetch_one(e)
    .await?)
}

/// Records that first-admin setup completed (never cleared).
pub async fn mark_setup_completed<'e>(e: impl PgExecutor<'e>) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE instance_settings SET setup_completed_at = now() WHERE setup_completed_at IS NULL"
    )
    .execute(e)
    .await?;
    Ok(())
}

// --------------------------------------------------------------- passwords

/// The user's argon2id hash, if they have a password.
pub async fn password_hash<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT hash FROM user_passwords WHERE user_id = $1",
        user as UserId
    )
    .fetch_optional(e)
    .await?)
}

/// Sets (or replaces) the user's password hash.
pub async fn set_password_hash<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    hash: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO user_passwords (user_id, hash) VALUES ($1, $2)
           ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash, updated_at = now()"#,
        user as UserId,
        hash,
    )
    .execute(e)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- sessions

/// A session (without its token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// ID.
    pub id: SessionId,
    /// User.
    pub user_id: UserId,
    /// How the user authenticated.
    pub auth_methods: Vec<String>,
    /// Client IP at sign-in or last activity.
    pub ip: Option<String>,
    /// User agent.
    pub user_agent: Option<String>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Last activity (updated at most once a minute).
    pub last_seen_at: OffsetDateTime,
    /// Idle expiry.
    pub idle_expires_at: OffsetDateTime,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
}

/// Input of [`create_session`].
#[derive(Debug, Clone)]
pub struct NewSession<'a> {
    /// User.
    pub user_id: UserId,
    /// SHA-256 of the cookie token.
    pub token_hash: &'a [u8],
    /// How the user authenticated.
    pub auth_methods: &'a [String],
    /// Client IP.
    pub ip: Option<IpAddr>,
    /// User agent.
    pub user_agent: Option<&'a str>,
    /// Idle expiry.
    pub idle_expires_at: OffsetDateTime,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
}

/// Creates a session.
pub async fn create_session<'e>(
    e: impl PgExecutor<'e>,
    s: &NewSession<'_>,
) -> Result<SessionId, DbError> {
    let id = SessionId::generate();
    sqlx::query!(
        r#"INSERT INTO sessions (id, user_id, token_hash, auth_methods, ip, user_agent,
                                 idle_expires_at, expires_at)
           VALUES ($1, $2, $3, $4, $5::text::inet, $6, $7, $8)"#,
        id as SessionId,
        s.user_id as UserId,
        s.token_hash,
        s.auth_methods,
        ip_text(s.ip),
        s.user_agent.map(|u| clip(u, 512)),
        s.idle_expires_at,
        s.expires_at,
    )
    .execute(e)
    .await?;
    Ok(id)
}

/// What the authentication middleware needs about a live session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLookup {
    /// Session.
    pub id: SessionId,
    /// User.
    pub user_id: UserId,
    /// Created (re-authentication freshness).
    pub created_at: OffsetDateTime,
    /// Last activity.
    pub last_seen_at: OffsetDateTime,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
    /// The user has a confirmed TOTP or at least one passkey.
    pub has_two_factor: bool,
    /// The instance requires two-factor authentication.
    pub require_two_factor: bool,
}

/// A live session by token hash: not revoked, not expired (idle or
/// absolute), user active and not deleted.
pub async fn lookup_session<'e>(
    e: impl PgExecutor<'e>,
    token_hash: &[u8],
) -> Result<Option<SessionLookup>, DbError> {
    Ok(sqlx::query_as!(
        SessionLookup,
        r#"SELECT s.id AS "id: SessionId", s.user_id AS "user_id: UserId", s.created_at,
                  s.last_seen_at, s.expires_at,
                  (EXISTS (SELECT 1 FROM totp_credentials t
                           WHERE t.user_id = s.user_id AND t.confirmed_at IS NOT NULL)
                   OR EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = s.user_id)) AS "has_two_factor!",
                  (SELECT require_two_factor FROM auth_settings) AS "require_two_factor!"
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = $1 AND s.revoked_at IS NULL
             AND s.expires_at > now() AND s.idle_expires_at > now()
             AND u.status = 'active' AND u.deleted_at IS NULL"#,
        token_hash,
    )
    .fetch_optional(e)
    .await?)
}

/// Whether the instance requires two-factor authentication and `user` has
/// neither a confirmed TOTP nor a passkey (their API tokens then stop
/// working until they enroll).
pub async fn two_factor_setup_required<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT ((SELECT require_two_factor FROM auth_settings)
                   AND NOT EXISTS (SELECT 1 FROM totp_credentials t
                                   WHERE t.user_id = $1 AND t.confirmed_at IS NOT NULL)
                   AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = $1)) AS "required!""#,
        user as UserId,
    )
    .fetch_one(e)
    .await?)
}

/// Whether `user` signed in from this IP and user agent within the last 90
/// days (new-device sign-in notices are skipped then), and whether the
/// user ever had a session.
pub async fn known_device<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    ip: Option<IpAddr>,
    user_agent: Option<&str>,
) -> Result<(bool, bool), DbError> {
    let r = sqlx::query!(
        r#"SELECT EXISTS (SELECT 1 FROM sessions WHERE user_id = $1
                          AND ip IS NOT DISTINCT FROM $2::text::inet
                          AND user_agent IS NOT DISTINCT FROM $3
                          AND created_at > now() - interval '90 days') AS "known!",
                  EXISTS (SELECT 1 FROM sessions WHERE user_id = $1) AS "any!""#,
        user as UserId,
        ip_text(ip),
        user_agent.map(|u| clip(u, 512)),
    )
    .fetch_one(e)
    .await?;
    Ok((r.known, r.any))
}

/// Records activity (sliding idle expiry, never past the absolute expiry).
pub async fn touch_session<'e>(
    e: impl PgExecutor<'e>,
    id: SessionId,
    idle_expires_at: OffsetDateTime,
    ip: Option<IpAddr>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE sessions SET last_seen_at = now(),
               idle_expires_at = LEAST($2, expires_at),
               ip = COALESCE($3::text::inet, ip)
           WHERE id = $1 AND revoked_at IS NULL"#,
        id as SessionId,
        idle_expires_at,
        ip_text(ip),
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Replaces a session's token (rotation on privilege change).
pub async fn rotate_session<'e>(
    e: impl PgExecutor<'e>,
    id: SessionId,
    token_hash: &[u8],
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE sessions SET token_hash = $2, rotated_at = now() WHERE id = $1 AND revoked_at IS NULL",
        id as SessionId,
        token_hash,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Adds authentication methods to a session (e.g. after a step-up).
pub async fn add_session_methods<'e>(
    e: impl PgExecutor<'e>,
    id: SessionId,
    methods: &[String],
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE sessions SET auth_methods = ARRAY(SELECT DISTINCT unnest(auth_methods || $2))
           WHERE id = $1"#,
        id as SessionId,
        methods,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Revokes one session of `user`.
pub async fn revoke_session<'e>(
    e: impl PgExecutor<'e>,
    id: SessionId,
    user: UserId,
    reason: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE sessions SET revoked_at = now(), revoked_reason = $3
           WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL"#,
        id as SessionId,
        user as UserId,
        clip(reason, 100),
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Revokes every live session of `user` except `keep`. Returns how many.
pub async fn revoke_user_sessions<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    keep: Option<SessionId>,
    reason: &str,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE sessions SET revoked_at = now(), revoked_reason = $3
           WHERE user_id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id <> $2)"#,
        user as UserId,
        keep as Option<SessionId>,
        clip(reason, 100),
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// The user's live sessions, newest first.
pub async fn list_sessions<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Vec<Session>, DbError> {
    Ok(sqlx::query_as!(
        Session,
        r#"SELECT id AS "id: SessionId", user_id AS "user_id: UserId", auth_methods,
                  host(ip) AS ip, user_agent, created_at, last_seen_at, idle_expires_at, expires_at
           FROM sessions
           WHERE user_id = $1 AND revoked_at IS NULL
             AND expires_at > now() AND idle_expires_at > now()
           ORDER BY last_seen_at DESC, id DESC"#,
        user as UserId,
    )
    .fetch_all(e)
    .await?)
}

/// One session by ID (live or not).
pub async fn get_session<'e>(
    e: impl PgExecutor<'e>,
    id: SessionId,
) -> Result<Option<Session>, DbError> {
    Ok(sqlx::query_as!(
        Session,
        r#"SELECT id AS "id: SessionId", user_id AS "user_id: UserId", auth_methods,
                  host(ip) AS ip, user_agent, created_at, last_seen_at, idle_expires_at, expires_at
           FROM sessions WHERE id = $1"#,
        id as SessionId,
    )
    .fetch_optional(e)
    .await?)
}

// -------------------------------------------------------------- challenges

/// A pending ceremony.
#[derive(Debug, Clone, PartialEq)]
pub struct Challenge {
    /// ID.
    pub id: Uuid,
    /// Kind (`mfa`, `passkey_login`, `passkey_register`, `oauth`).
    pub kind: String,
    /// User, when known.
    pub user_id: Option<UserId>,
    /// Session, for ceremonies started by a signed-in user.
    pub session_id: Option<SessionId>,
    /// Ceremony state.
    pub state: serde_json::Value,
    /// Failed attempts so far.
    pub attempts: i32,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Expiry.
    pub expires_at: OffsetDateTime,
}

/// Input of [`create_challenge`].
#[derive(Debug, Clone)]
pub struct NewChallenge<'a> {
    /// Kind.
    pub kind: &'a str,
    /// SHA-256 of the client's token.
    pub token_hash: &'a [u8],
    /// User.
    pub user_id: Option<UserId>,
    /// Session.
    pub session_id: Option<SessionId>,
    /// State.
    pub state: &'a serde_json::Value,
    /// Expiry.
    pub expires_at: OffsetDateTime,
}

/// Stores a ceremony.
pub async fn create_challenge<'e>(
    e: impl PgExecutor<'e>,
    c: &NewChallenge<'_>,
) -> Result<Uuid, DbError> {
    let id = Uuid::now_v7();
    sqlx::query!(
        r#"INSERT INTO auth_challenges (id, kind, token_hash, user_id, session_id, state, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
        id,
        c.kind,
        c.token_hash,
        c.user_id as Option<UserId>,
        c.session_id as Option<SessionId>,
        c.state,
        c.expires_at,
    )
    .execute(e)
    .await?;
    Ok(id)
}

/// Locks a pending, unexpired, unconsumed ceremony of `kind` by token hash.
pub async fn lock_challenge(
    conn: &mut PgConnection,
    kind: &str,
    token_hash: &[u8],
) -> Result<Option<Challenge>, DbError> {
    Ok(sqlx::query_as!(
        Challenge,
        r#"SELECT id, kind, user_id AS "user_id: UserId", session_id AS "session_id: SessionId",
                  state, attempts, created_at, expires_at
           FROM auth_challenges
           WHERE token_hash = $1 AND kind = $2 AND consumed_at IS NULL AND expires_at > now()
           FOR UPDATE"#,
        token_hash,
        kind,
    )
    .fetch_optional(conn)
    .await?)
}

/// Marks a ceremony used (single use).
pub async fn consume_challenge<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE auth_challenges SET consumed_at = now() WHERE id = $1",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Counts a failed attempt; returns the new count.
pub async fn fail_challenge<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<i32, DbError> {
    Ok(sqlx::query_scalar!(
        "UPDATE auth_challenges SET attempts = attempts + 1 WHERE id = $1 RETURNING attempts",
        id
    )
    .fetch_one(e)
    .await?)
}

/// Replaces a ceremony's state.
pub async fn set_challenge_state<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    state: &serde_json::Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE auth_challenges SET state = $2 WHERE id = $1",
        id,
        state
    )
    .execute(e)
    .await?;
    Ok(())
}

// -------------------------------------------------------------------- TOTP

/// A TOTP credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Totp {
    /// Encrypted secret.
    pub secret: Vec<u8>,
    /// Confirmed (enrollment finished).
    pub confirmed_at: Option<OffsetDateTime>,
    /// Last accepted time step.
    pub last_used_step: i64,
}

/// The user's TOTP credential (pending or confirmed).
pub async fn get_totp<'e>(e: impl PgExecutor<'e>, user: UserId) -> Result<Option<Totp>, DbError> {
    Ok(sqlx::query_as!(
        Totp,
        "SELECT secret, confirmed_at, last_used_step FROM totp_credentials WHERE user_id = $1",
        user as UserId,
    )
    .fetch_optional(e)
    .await?)
}

/// Starts (or restarts) a pending enrollment. Does nothing if a confirmed
/// credential exists (returns false).
pub async fn put_pending_totp<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    secret: &[u8],
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"INSERT INTO totp_credentials (user_id, secret) VALUES ($1, $2)
           ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, created_at = now(),
               last_used_step = 0
           WHERE totp_credentials.confirmed_at IS NULL"#,
        user as UserId,
        secret,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Accepts `step` if it is later than the last accepted one (replay
/// protection) and, for a pending credential, confirms it. Returns false
/// when the step was already used.
pub async fn accept_totp_step<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    step: i64,
    confirm: bool,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE totp_credentials
           SET last_used_step = $2,
               confirmed_at = CASE WHEN $3 THEN COALESCE(confirmed_at, now()) ELSE confirmed_at END
           WHERE user_id = $1 AND last_used_step < $2
             AND (confirmed_at IS NOT NULL OR $3)"#,
        user as UserId,
        step,
        confirm,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Removes TOTP (and the user's recovery codes). Returns whether a
/// confirmed credential existed.
pub async fn delete_totp(conn: &mut PgConnection, user: UserId) -> Result<bool, DbError> {
    let confirmed = sqlx::query_scalar!(
        "DELETE FROM totp_credentials WHERE user_id = $1 RETURNING confirmed_at IS NOT NULL AS \"c!\"",
        user as UserId,
    )
    .fetch_optional(&mut *conn)
    .await?
    .unwrap_or(false);
    sqlx::query!(
        "DELETE FROM recovery_codes WHERE user_id = $1",
        user as UserId
    )
    .execute(&mut *conn)
    .await?;
    Ok(confirmed)
}

/// Replaces the user's recovery codes.
pub async fn replace_recovery_codes(
    conn: &mut PgConnection,
    user: UserId,
    hashes: &[[u8; 32]],
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM recovery_codes WHERE user_id = $1",
        user as UserId
    )
    .execute(&mut *conn)
    .await?;
    for h in hashes {
        sqlx::query!(
            "INSERT INTO recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)",
            Uuid::now_v7(),
            user as UserId,
            h.as_slice(),
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Uses a recovery code (single use). Returns whether it was valid.
pub async fn use_recovery_code<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    hash: &[u8],
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE recovery_codes SET used_at = now()
           WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL"#,
        user as UserId,
        hash,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Unused recovery codes.
pub async fn count_recovery_codes<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL"#,
        user as UserId,
    )
    .fetch_one(e)
    .await?)
}

// ---------------------------------------------------------------- passkeys

/// A stored passkey.
#[derive(Debug, Clone, PartialEq)]
pub struct PasskeyRow {
    /// ID.
    pub id: PasskeyId,
    /// User.
    pub user_id: UserId,
    /// WebAuthn credential ID.
    pub credential_id: Vec<u8>,
    /// Serialized credential.
    pub credential: serde_json::Value,
    /// Name.
    pub name: String,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Last used.
    pub last_used_at: Option<OffsetDateTime>,
}

/// The user's passkeys, oldest first.
pub async fn list_passkeys<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Vec<PasskeyRow>, DbError> {
    Ok(sqlx::query_as!(
        PasskeyRow,
        r#"SELECT id AS "id: PasskeyId", user_id AS "user_id: UserId", credential_id, credential,
                  name, created_at, last_used_at
           FROM passkeys WHERE user_id = $1 ORDER BY created_at, id"#,
        user as UserId,
    )
    .fetch_all(e)
    .await?)
}

/// A passkey by credential ID.
pub async fn get_passkey_by_credential<'e>(
    e: impl PgExecutor<'e>,
    credential_id: &[u8],
) -> Result<Option<PasskeyRow>, DbError> {
    Ok(sqlx::query_as!(
        PasskeyRow,
        r#"SELECT id AS "id: PasskeyId", user_id AS "user_id: UserId", credential_id, credential,
                  name, created_at, last_used_at
           FROM passkeys WHERE credential_id = $1"#,
        credential_id,
    )
    .fetch_optional(e)
    .await?)
}

/// Stores a new passkey (unique credential ID: `passkeys_credential_key`).
pub async fn insert_passkey<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    credential_id: &[u8],
    credential: &serde_json::Value,
    name: &str,
) -> Result<PasskeyId, DbError> {
    let id = PasskeyId::generate();
    sqlx::query!(
        r#"INSERT INTO passkeys (id, user_id, credential_id, credential, name)
           VALUES ($1, $2, $3, $4, $5)"#,
        id as PasskeyId,
        user as UserId,
        credential_id,
        credential,
        name,
    )
    .execute(e)
    .await?;
    Ok(id)
}

/// Records a use (updated counter/flags).
pub async fn passkey_used<'e>(
    e: impl PgExecutor<'e>,
    id: PasskeyId,
    credential: Option<&serde_json::Value>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE passkeys SET last_used_at = now(), credential = COALESCE($2, credential)
           WHERE id = $1"#,
        id as PasskeyId,
        credential,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Renames a passkey of `user`.
pub async fn rename_passkey<'e>(
    e: impl PgExecutor<'e>,
    id: PasskeyId,
    user: UserId,
    name: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE passkeys SET name = $3 WHERE id = $1 AND user_id = $2",
        id as PasskeyId,
        user as UserId,
        name,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Deletes a passkey of `user`.
pub async fn delete_passkey<'e>(
    e: impl PgExecutor<'e>,
    id: PasskeyId,
    user: UserId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "DELETE FROM passkeys WHERE id = $1 AND user_id = $2 RETURNING name",
        id as PasskeyId,
        user as UserId,
    )
    .fetch_optional(e)
    .await?)
}

/// Deletes every passkey of `user`; returns how many.
pub async fn delete_all_passkeys<'e>(e: impl PgExecutor<'e>, user: UserId) -> Result<u64, DbError> {
    Ok(
        sqlx::query!("DELETE FROM passkeys WHERE user_id = $1", user as UserId)
            .execute(e)
            .await?
            .rows_affected(),
    )
}

/// A user's sign-in methods at a glance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Factors {
    /// Has a password.
    pub password: bool,
    /// Confirmed TOTP.
    pub totp: bool,
    /// Number of passkeys.
    pub passkeys: i64,
    /// Number of linked identities.
    pub identities: i64,
    /// Unused recovery codes.
    pub recovery_codes: i64,
}

impl Factors {
    /// Has a second factor (TOTP or a passkey).
    #[must_use]
    pub fn two_factor(&self) -> bool {
        self.totp || self.passkeys > 0
    }
}

/// The user's sign-in methods.
/// Locks a user's row: serializes changes to the user's sign-in factors
/// (removing a passkey, unlinking an identity), so that each re-reads them
/// after the other committed. Returns false for an unknown user.
pub async fn lock_user(conn: &mut PgConnection, user: UserId) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT 1 AS \"one!\" FROM users WHERE id = $1 FOR UPDATE",
        user as UserId
    )
    .fetch_optional(conn)
    .await?
    .is_some())
}

pub async fn factors<'e>(e: impl PgExecutor<'e>, user: UserId) -> Result<Factors, DbError> {
    let r = sqlx::query!(
        r#"SELECT EXISTS (SELECT 1 FROM user_passwords WHERE user_id = $1) AS "password!",
                  EXISTS (SELECT 1 FROM totp_credentials
                          WHERE user_id = $1 AND confirmed_at IS NOT NULL) AS "totp!",
                  (SELECT count(*) FROM passkeys WHERE user_id = $1) AS "passkeys!",
                  (SELECT count(*) FROM user_identities WHERE user_id = $1) AS "identities!",
                  (SELECT count(*) FROM recovery_codes
                   WHERE user_id = $1 AND used_at IS NULL) AS "recovery_codes!""#,
        user as UserId,
    )
    .fetch_one(e)
    .await?;
    Ok(Factors {
        password: r.password,
        totp: r.totp,
        passkeys: r.passkeys,
        identities: r.identities,
        recovery_codes: r.recovery_codes,
    })
}

// --------------------------------------------------------------- providers

/// A sign-in provider row.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderRow {
    /// ID.
    pub id: AuthProviderId,
    /// Kind (`github`, `google`, `gitlab`, `microsoft`, `discord`, `oidc`).
    pub kind: String,
    /// Slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Enabled.
    pub enabled: bool,
    /// OAuth client ID.
    pub client_id: String,
    /// Encrypted client secret.
    pub client_secret: Option<Vec<u8>>,
    /// Kind-specific settings.
    pub settings: serde_json::Value,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// Every provider, by name.
pub async fn list_providers<'e>(e: impl PgExecutor<'e>) -> Result<Vec<ProviderRow>, DbError> {
    Ok(sqlx::query_as!(
        ProviderRow,
        r#"SELECT id AS "id: AuthProviderId", kind, slug, name, enabled, client_id, client_secret,
                  settings, created_at, updated_at
           FROM auth_providers ORDER BY name, id"#
    )
    .fetch_all(e)
    .await?)
}

/// A provider by ID.
pub async fn get_provider<'e>(
    e: impl PgExecutor<'e>,
    id: AuthProviderId,
) -> Result<Option<ProviderRow>, DbError> {
    Ok(sqlx::query_as!(
        ProviderRow,
        r#"SELECT id AS "id: AuthProviderId", kind, slug, name, enabled, client_id, client_secret,
                  settings, created_at, updated_at
           FROM auth_providers WHERE id = $1"#,
        id as AuthProviderId,
    )
    .fetch_optional(e)
    .await?)
}

/// A provider by slug.
pub async fn get_provider_by_slug<'e>(
    e: impl PgExecutor<'e>,
    slug: &str,
) -> Result<Option<ProviderRow>, DbError> {
    Ok(sqlx::query_as!(
        ProviderRow,
        r#"SELECT id AS "id: AuthProviderId", kind, slug, name, enabled, client_id, client_secret,
                  settings, created_at, updated_at
           FROM auth_providers WHERE slug = $1"#,
        slug,
    )
    .fetch_optional(e)
    .await?)
}

/// Inserts or replaces a provider (by ID). Unique slug: `auth_providers_slug_key`.
pub async fn upsert_provider<'e>(
    e: impl PgExecutor<'e>,
    p: &ProviderRow,
    by: Option<UserId>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO auth_providers (id, kind, slug, name, enabled, client_id, client_secret,
                                       settings, updated_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           ON CONFLICT (id) DO UPDATE SET slug = EXCLUDED.slug, name = EXCLUDED.name,
               enabled = EXCLUDED.enabled, client_id = EXCLUDED.client_id,
               client_secret = EXCLUDED.client_secret, settings = EXCLUDED.settings,
               updated_at = now(), updated_by = EXCLUDED.updated_by"#,
        p.id as AuthProviderId,
        p.kind,
        p.slug,
        p.name,
        p.enabled,
        p.client_id,
        p.client_secret.as_deref(),
        p.settings,
        by as Option<UserId>,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Deletes a provider (and, by cascade, every identity linked through it).
pub async fn delete_provider<'e>(
    e: impl PgExecutor<'e>,
    id: AuthProviderId,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "DELETE FROM auth_providers WHERE id = $1",
        id as AuthProviderId
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

// -------------------------------------------------------------- identities

/// A linked identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRow {
    /// ID.
    pub id: IdentityId,
    /// User.
    pub user_id: UserId,
    /// Provider.
    pub provider_id: AuthProviderId,
    /// Provider slug.
    pub provider_slug: String,
    /// Provider name.
    pub provider_name: String,
    /// Provider subject.
    pub subject: String,
    /// Email reported by the provider.
    pub email: Option<String>,
    /// Whether the provider verified it.
    pub email_verified: bool,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Last sign-in.
    pub last_login_at: Option<OffsetDateTime>,
}

/// The identity for `(provider, subject)`.
pub async fn find_identity<'e>(
    e: impl PgExecutor<'e>,
    provider: AuthProviderId,
    subject: &str,
) -> Result<Option<IdentityRow>, DbError> {
    Ok(sqlx::query_as!(
        IdentityRow,
        r#"SELECT i.id AS "id: IdentityId", i.user_id AS "user_id: UserId",
                  i.provider_id AS "provider_id: AuthProviderId", p.slug AS provider_slug,
                  p.name AS provider_name, i.subject, i.email, i.email_verified, i.created_at,
                  i.last_login_at
           FROM user_identities i JOIN auth_providers p ON p.id = i.provider_id
           WHERE i.provider_id = $1 AND i.subject = $2"#,
        provider as AuthProviderId,
        subject,
    )
    .fetch_optional(e)
    .await?)
}

/// The user's identities.
pub async fn list_identities<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Vec<IdentityRow>, DbError> {
    Ok(sqlx::query_as!(
        IdentityRow,
        r#"SELECT i.id AS "id: IdentityId", i.user_id AS "user_id: UserId",
                  i.provider_id AS "provider_id: AuthProviderId", p.slug AS provider_slug,
                  p.name AS provider_name, i.subject, i.email, i.email_verified, i.created_at,
                  i.last_login_at
           FROM user_identities i JOIN auth_providers p ON p.id = i.provider_id
           WHERE i.user_id = $1 ORDER BY i.created_at, i.id"#,
        user as UserId,
    )
    .fetch_all(e)
    .await?)
}

/// Input of [`link_identity`].
#[derive(Debug, Clone)]
pub struct NewIdentity<'a> {
    /// User.
    pub user_id: UserId,
    /// Provider.
    pub provider_id: AuthProviderId,
    /// Subject.
    pub subject: &'a str,
    /// Email.
    pub email: Option<&'a str>,
    /// Verified by the provider.
    pub email_verified: bool,
    /// Name.
    pub display_name: Option<&'a str>,
}

/// Links an identity (unique per provider subject and per user+provider).
pub async fn link_identity<'e>(
    e: impl PgExecutor<'e>,
    i: &NewIdentity<'_>,
) -> Result<IdentityId, DbError> {
    let id = IdentityId::generate();
    sqlx::query!(
        r#"INSERT INTO user_identities (id, user_id, provider_id, subject, email, email_verified,
                                        display_name, last_login_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, now())"#,
        id as IdentityId,
        i.user_id as UserId,
        i.provider_id as AuthProviderId,
        i.subject,
        i.email.map(|s| clip(s, 254)),
        i.email_verified,
        i.display_name.map(|s| clip(s, 200)),
    )
    .execute(e)
    .await?;
    Ok(id)
}

/// Records a sign-in through an identity (refreshing provider data).
pub async fn identity_used<'e>(
    e: impl PgExecutor<'e>,
    id: IdentityId,
    email: Option<&str>,
    email_verified: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE user_identities SET last_login_at = now(), email = $2, email_verified = $3
           WHERE id = $1"#,
        id as IdentityId,
        email.map(|s| clip(s, 254)),
        email_verified,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Unlinks an identity of `user`.
pub async fn unlink_identity<'e>(
    e: impl PgExecutor<'e>,
    id: IdentityId,
    user: UserId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"DELETE FROM user_identities i USING auth_providers p
           WHERE i.id = $1 AND i.user_id = $2 AND p.id = i.provider_id
           RETURNING p.slug"#,
        id as IdentityId,
        user as UserId,
    )
    .fetch_optional(e)
    .await?)
}

/// The provider an identity of `user` is linked through.
pub async fn identity_provider<'e>(
    e: impl PgExecutor<'e>,
    id: IdentityId,
    user: UserId,
) -> Result<Option<AuthProviderId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT provider_id AS "provider_id: AuthProviderId" FROM user_identities
           WHERE id = $1 AND user_id = $2"#,
        id as IdentityId,
        user as UserId,
    )
    .fetch_optional(e)
    .await?)
}

// ------------------------------------------------------ managed membership

/// The default org's ID.
pub async fn default_org<'e>(e: impl PgExecutor<'e>) -> Result<Option<OrgId>, DbError> {
    Ok(
        sqlx::query_scalar!(r#"SELECT id AS "id: OrgId" FROM orgs WHERE is_default"#)
            .fetch_optional(e)
            .await?,
    )
}

/// A user's org-scope membership in `org`: (ID, role, managing provider).
pub async fn org_membership<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    org: OrgId,
) -> Result<Option<(MembershipId, RoleId, Option<AuthProviderId>)>, DbError> {
    let r = sqlx::query!(
        r#"SELECT id AS "id: MembershipId", role_id AS "role_id: RoleId",
                  managed_by_provider AS "managed_by_provider: AuthProviderId"
           FROM memberships
           WHERE user_id = $1 AND org_id = $2 AND project_id IS NULL AND environment_id IS NULL"#,
        user as UserId,
        org as OrgId,
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| (r.id, r.role_id, r.managed_by_provider)))
}

/// Creates an org-scope membership maintained by a provider's group mapping.
pub async fn create_managed_membership<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    org: OrgId,
    role: RoleId,
    provider: AuthProviderId,
) -> Result<MembershipId, DbError> {
    let id = MembershipId::generate();
    let scope = Scope::Org { org_id: org };
    sqlx::query!(
        r#"INSERT INTO memberships (id, user_id, org_id, role_id, managed_by_provider)
           VALUES ($1, $2, $3, $4, $5)"#,
        id as MembershipId,
        user as UserId,
        scope.org_id() as OrgId,
        role as RoleId,
        provider as AuthProviderId,
    )
    .execute(e)
    .await?;
    Ok(id)
}

/// Changes the role of a provider-managed membership (keeps it managed).
pub async fn update_managed_membership<'e>(
    e: impl PgExecutor<'e>,
    id: MembershipId,
    role: RoleId,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE memberships SET role_id = $2, updated_at = now() WHERE id = $1 AND managed_by_provider IS NOT NULL",
        id as MembershipId,
        role as RoleId,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Most groups stored per identity, and the longest group name kept.
const MAX_GROUPS: usize = 500;
const MAX_GROUP_LEN: usize = 255;

/// Records the groups the provider reported for `user`'s identity at
/// `provider` (at sign-in).
pub async fn set_identity_groups<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    provider: AuthProviderId,
    groups: &[String],
) -> Result<(), DbError> {
    let groups: Vec<String> = groups
        .iter()
        .take(MAX_GROUPS)
        .map(|g| clip(g, MAX_GROUP_LEN))
        .collect();
    sqlx::query!(
        r#"UPDATE user_identities SET groups = $3, groups_synced_at = now()
           WHERE user_id = $1 AND provider_id = $2"#,
        user as UserId,
        provider as AuthProviderId,
        &groups,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A provider by ID, locked for update (configuration changes).
pub async fn lock_provider(
    conn: &mut PgConnection,
    id: AuthProviderId,
) -> Result<Option<ProviderRow>, DbError> {
    Ok(sqlx::query_as!(
        ProviderRow,
        r#"SELECT id AS "id: AuthProviderId", kind, slug, name, enabled, client_id, client_secret,
                  settings, created_at, updated_at
           FROM auth_providers WHERE id = $1 FOR UPDATE"#,
        id as AuthProviderId,
    )
    .fetch_optional(conn)
    .await?)
}

/// A provider by ID, share-locked: applying its group mapping. Holds off a
/// concurrent configuration change (which locks it for update) until the
/// caller's transaction ends, so the mapping applied is the current one.
pub async fn share_lock_provider(
    conn: &mut PgConnection,
    id: AuthProviderId,
) -> Result<Option<ProviderRow>, DbError> {
    Ok(sqlx::query_as!(
        ProviderRow,
        r#"SELECT id AS "id: AuthProviderId", kind, slug, name, enabled, client_id, client_secret,
                  settings, created_at, updated_at
           FROM auth_providers WHERE id = $1 FOR SHARE"#,
        id as AuthProviderId,
    )
    .fetch_optional(conn)
    .await?)
}

/// Share-locks every provider (in ID order) before the default org
/// changes: providers are always locked before orgs.
pub async fn share_lock_all_providers(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query_scalar!(
        r#"SELECT id AS "id: AuthProviderId" FROM auth_providers ORDER BY id FOR SHARE"#
    )
    .fetch_all(conn)
    .await?;
    Ok(())
}

/// Orgs (in ID order) that hold memberships managed by `provider`.
pub async fn managed_membership_orgs<'e>(
    e: impl PgExecutor<'e>,
    provider: AuthProviderId,
) -> Result<Vec<OrgId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT org_id AS "org_id!: OrgId" FROM memberships
           WHERE managed_by_provider = $1 ORDER BY 1"#,
        provider as AuthProviderId,
    )
    .fetch_all(e)
    .await?)
}

/// Orgs (in ID order) where `provider` manages a membership of `user`.
pub async fn user_managed_membership_orgs<'e>(
    e: impl PgExecutor<'e>,
    provider: AuthProviderId,
    user: UserId,
) -> Result<Vec<OrgId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT org_id AS "org_id!: OrgId" FROM memberships
           WHERE managed_by_provider = $1 AND user_id = $2 ORDER BY 1"#,
        provider as AuthProviderId,
        user as UserId,
    )
    .fetch_all(e)
    .await?)
}

/// Turns the memberships still managed by `provider` into manual ones
/// (only the last owner of an org, which reconciliation keeps); returns
/// their IDs.
pub async fn unmanage_memberships<'e>(
    e: impl PgExecutor<'e>,
    provider: AuthProviderId,
) -> Result<Vec<MembershipId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE memberships SET managed_by_provider = NULL, updated_at = now()
           WHERE managed_by_provider = $1 RETURNING id AS "id: MembershipId""#,
        provider as AuthProviderId,
    )
    .fetch_all(e)
    .await?)
}

/// A membership maintained by a provider's group mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedMembership {
    /// Membership.
    pub id: MembershipId,
    /// Member.
    pub user_id: UserId,
    /// Member's email (audit label).
    pub email: String,
    /// Org.
    pub org_id: OrgId,
    /// Current role.
    pub role_id: RoleId,
    /// Managing provider.
    pub provider_id: AuthProviderId,
    /// Groups the provider reported at the member's last sign-in. `None`
    /// when they are unknown (recorded before the groups were tracked);
    /// empty when no identity through the provider remains.
    pub groups: Option<Vec<String>>,
}

/// Every membership managed by `provider`, locked for update. Lock the
/// orgs they belong to (see [`managed_membership_orgs`]) first.
pub async fn lock_managed_memberships(
    conn: &mut PgConnection,
    provider: AuthProviderId,
) -> Result<Vec<ManagedMembership>, DbError> {
    Ok(sqlx::query_as!(
        ManagedMembership,
        r#"SELECT m.id AS "id: MembershipId", m.user_id AS "user_id: UserId", u.email,
                  m.org_id AS "org_id: OrgId", m.role_id AS "role_id: RoleId",
                  m.managed_by_provider AS "provider_id!: AuthProviderId",
                  CASE WHEN i.id IS NULL THEN '{}'::text[]
                       WHEN i.groups_synced_at IS NULL THEN NULL
                       ELSE i.groups END AS "groups?: Vec<String>"
           FROM memberships m
           JOIN users u ON u.id = m.user_id
           LEFT JOIN user_identities i ON i.user_id = m.user_id AND i.provider_id = m.managed_by_provider
           WHERE m.managed_by_provider = $1
           ORDER BY m.created_at, m.id
           FOR UPDATE OF m"#,
        provider as AuthProviderId,
    )
    .fetch_all(&mut *conn)
    .await?)
}

/// The memberships of `user` managed by `provider`, locked for update
/// (like [`lock_managed_memberships`], for one user). Lock their orgs
/// ([`user_managed_membership_orgs`]) first.
pub async fn lock_user_managed_memberships(
    conn: &mut PgConnection,
    provider: AuthProviderId,
    user: UserId,
) -> Result<Vec<ManagedMembership>, DbError> {
    Ok(sqlx::query_as!(
        ManagedMembership,
        r#"SELECT m.id AS "id: MembershipId", m.user_id AS "user_id: UserId", u.email,
                  m.org_id AS "org_id: OrgId", m.role_id AS "role_id: RoleId",
                  m.managed_by_provider AS "provider_id!: AuthProviderId",
                  CASE WHEN i.id IS NULL THEN '{}'::text[]
                       WHEN i.groups_synced_at IS NULL THEN NULL
                       ELSE i.groups END AS "groups?: Vec<String>"
           FROM memberships m
           JOIN users u ON u.id = m.user_id
           LEFT JOIN user_identities i ON i.user_id = m.user_id AND i.provider_id = m.managed_by_provider
           WHERE m.managed_by_provider = $1 AND m.user_id = $2
           ORDER BY m.created_at, m.id
           FOR UPDATE OF m"#,
        provider as AuthProviderId,
        user as UserId,
    )
    .fetch_all(&mut *conn)
    .await?)
}

/// IDs of every provider that manages at least one membership.
pub async fn providers_with_managed_memberships<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<AuthProviderId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT managed_by_provider AS "id!: AuthProviderId" FROM memberships
           WHERE managed_by_provider IS NOT NULL"#,
    )
    .fetch_all(e)
    .await?)
}

// -------------------------------------------------------------- API tokens

/// An API token (without its secret).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ApiTokenRow {
    /// ID.
    pub id: ApiTokenId,
    /// User.
    pub user_id: UserId,
    /// Name.
    pub name: String,
    /// Display prefix.
    pub prefix: String,
    /// Org permission strings.
    pub permissions: Vec<String>,
    /// Instance permission strings.
    pub instance_permissions: Vec<String>,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Last use.
    pub last_used_at: Option<OffsetDateTime>,
    /// IP of the last use.
    pub last_used_ip: Option<String>,
    /// Revoked.
    pub revoked_at: Option<OffsetDateTime>,
    /// Only this resource (None: everything the permissions allow).
    pub resource_id: Option<ResourceId>,
}

/// Input of [`insert_api_token`].
#[derive(Debug, Clone)]
pub struct NewApiToken<'a> {
    /// User.
    pub user_id: UserId,
    /// Name.
    pub name: &'a str,
    /// Display prefix.
    pub prefix: &'a str,
    /// SHA-256 of the token.
    pub token_hash: &'a [u8],
    /// Org permissions.
    pub permissions: &'a [String],
    /// Instance permissions.
    pub instance_permissions: &'a [String],
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Only this resource.
    pub resource_id: Option<ResourceId>,
}

/// Stores a token.
pub async fn insert_api_token<'e>(
    e: impl PgExecutor<'e>,
    t: &NewApiToken<'_>,
) -> Result<ApiTokenRow, DbError> {
    Ok(sqlx::query_as!(
        ApiTokenRow,
        r#"INSERT INTO api_tokens (id, user_id, name, prefix, token_hash, permissions,
                                   instance_permissions, expires_at, resource_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           RETURNING id AS "id: ApiTokenId", user_id AS "user_id: UserId", name, prefix,
                     permissions, instance_permissions, expires_at, created_at, last_used_at,
                     host(last_used_ip) AS last_used_ip, revoked_at,
                     resource_id AS "resource_id: ResourceId""#,
        ApiTokenId::generate() as ApiTokenId,
        t.user_id as UserId,
        t.name,
        t.prefix,
        t.token_hash,
        t.permissions,
        t.instance_permissions,
        t.expires_at,
        t.resource_id as Option<ResourceId>,
    )
    .fetch_one(e)
    .await?)
}

/// The user's tokens (including revoked and expired ones), newest first.
pub async fn list_api_tokens<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Vec<ApiTokenRow>, DbError> {
    Ok(sqlx::query_as!(
        ApiTokenRow,
        r#"SELECT id AS "id: ApiTokenId", user_id AS "user_id: UserId", name, prefix, permissions,
                  instance_permissions, expires_at, created_at, last_used_at,
                  host(last_used_ip) AS last_used_ip, revoked_at,
                  resource_id AS "resource_id: ResourceId"
           FROM api_tokens WHERE user_id = $1 ORDER BY created_at DESC, id DESC"#,
        user as UserId,
    )
    .fetch_all(e)
    .await?)
}

/// A usable token by hash: not revoked, not expired, user active.
pub async fn lookup_api_token<'e>(
    e: impl PgExecutor<'e>,
    token_hash: &[u8],
) -> Result<Option<ApiTokenRow>, DbError> {
    Ok(sqlx::query_as!(
        ApiTokenRow,
        r#"SELECT t.id AS "id: ApiTokenId", t.user_id AS "user_id: UserId", t.name, t.prefix,
                  t.permissions, t.instance_permissions, t.expires_at, t.created_at,
                  t.last_used_at, host(t.last_used_ip) AS last_used_ip, t.revoked_at,
                  t.resource_id AS "resource_id: ResourceId"
           FROM api_tokens t JOIN users u ON u.id = t.user_id
           WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > now()
             AND u.status = 'active' AND u.deleted_at IS NULL"#,
        token_hash,
    )
    .fetch_optional(e)
    .await?)
}

/// Records a use (at most once a minute).
pub async fn api_token_used<'e>(
    e: impl PgExecutor<'e>,
    id: ApiTokenId,
    ip: Option<IpAddr>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE api_tokens SET last_used_at = now(), last_used_ip = $2::text::inet
           WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')"#,
        id as ApiTokenId,
        ip_text(ip),
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Revokes a token of `user`; returns its name.
pub async fn revoke_api_token<'e>(
    e: impl PgExecutor<'e>,
    id: ApiTokenId,
    user: UserId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE api_tokens SET revoked_at = now()
           WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL RETURNING name"#,
        id as ApiTokenId,
        user as UserId,
    )
    .fetch_optional(e)
    .await?)
}

/// Revokes every live (unrevoked, unexpired) API token of `user`; returns
/// how many were revoked. Expired tokens are left as they are.
pub async fn revoke_user_api_tokens<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE api_tokens SET revoked_at = now()
           WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()"#,
        user as UserId,
    )
    .execute(e)
    .await?
    .rows_affected())
}

// ------------------------------------------------------- single-use tokens

/// Purpose of an emailed token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserTokenPurpose {
    /// Confirm an email address.
    EmailVerification,
    /// Choose a new password.
    PasswordReset,
}

impl UserTokenPurpose {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailVerification => "email_verification",
            Self::PasswordReset => "password_reset",
        }
    }
}

/// A valid single-use token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserToken {
    /// ID.
    pub id: Uuid,
    /// User.
    pub user_id: UserId,
    /// Address being verified.
    pub email: Option<String>,
}

/// Issues a token, invalidating earlier unused tokens of the same purpose.
pub async fn issue_user_token(
    conn: &mut PgConnection,
    user: UserId,
    purpose: UserTokenPurpose,
    token_hash: &[u8],
    email: Option<&str>,
    expires_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE user_tokens SET used_at = now()
           WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL"#,
        user as UserId,
        purpose.as_str(),
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"INSERT INTO user_tokens (id, user_id, purpose, token_hash, email, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
        Uuid::now_v7(),
        user as UserId,
        purpose.as_str(),
        token_hash,
        email,
        expires_at,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Consumes a valid token (single use): unused, unexpired, of `purpose`.
pub async fn consume_user_token<'e>(
    e: impl PgExecutor<'e>,
    purpose: UserTokenPurpose,
    token_hash: &[u8],
) -> Result<Option<UserToken>, DbError> {
    Ok(sqlx::query_as!(
        UserToken,
        r#"UPDATE user_tokens SET used_at = now()
           WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now()
           RETURNING id, user_id AS "user_id: UserId", email"#,
        token_hash,
        purpose.as_str(),
    )
    .fetch_optional(e)
    .await?)
}

// --------------------------------------------------------------- throttle

/// The latest active lock among `keys`, if any.
pub async fn locked_until<'e>(
    e: impl PgExecutor<'e>,
    keys: &[String],
) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT max(locked_until) FROM auth_throttle WHERE key = ANY($1) AND locked_until > now()"#,
        keys,
    )
    .fetch_one(e)
    .await?)
}

/// Counts a failure for `key` (the counter restarts after `window_secs`
/// without failures). Returns the failure count.
pub async fn record_failure<'e>(
    e: impl PgExecutor<'e>,
    key: &str,
    window_secs: i64,
) -> Result<i32, DbError> {
    Ok(sqlx::query_scalar!(
        r#"INSERT INTO auth_throttle (key, failures) VALUES ($1, 1)
           ON CONFLICT (key) DO UPDATE SET
               failures = CASE WHEN auth_throttle.last_failure_at < now() - $2 * interval '1 second'
                               THEN 1 ELSE auth_throttle.failures + 1 END,
               first_failure_at = CASE WHEN auth_throttle.last_failure_at < now() - $2 * interval '1 second'
                                       THEN now() ELSE auth_throttle.first_failure_at END,
               last_failure_at = now()
           RETURNING failures"#,
        clip(key, 200),
        window_secs as f64,
    )
    .fetch_one(e)
    .await?)
}

/// Locks `key` until `until`.
pub async fn lock_key<'e>(
    e: impl PgExecutor<'e>,
    key: &str,
    until: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE auth_throttle SET locked_until = $2 WHERE key = $1",
        clip(key, 200),
        until
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A throttle counter, read under a row lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThrottleRow {
    /// Failures in the current window.
    pub failures: i32,
    /// Last failure (or creation of the row).
    pub last_failure_at: OffsetDateTime,
    /// Active or past lock.
    pub locked_until: Option<OffsetDateTime>,
}

/// Locks the counter row of `key` for the rest of the transaction,
/// creating an empty one first if needed. Concurrent attempts on the same
/// key therefore see each other's reservations (see
/// `kubeify_server::auth::throttle`).
pub async fn lock_throttle(conn: &mut PgConnection, key: &str) -> Result<ThrottleRow, DbError> {
    let key = clip(key, 200);
    sqlx::query!(
        "INSERT INTO auth_throttle (key, failures) VALUES ($1, 0) ON CONFLICT (key) DO NOTHING",
        key,
    )
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query_as!(
        ThrottleRow,
        r#"SELECT failures, last_failure_at, locked_until FROM auth_throttle
           WHERE key = $1 FOR UPDATE"#,
        key,
    )
    .fetch_one(&mut *conn)
    .await?)
}

/// Stores the counter of `key` (after [`lock_throttle`] in the same
/// transaction). `restart` starts a new window.
pub async fn set_throttle(
    conn: &mut PgConnection,
    key: &str,
    failures: i32,
    restart: bool,
    locked_until: Option<OffsetDateTime>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE auth_throttle SET
               failures = $2,
               first_failure_at = CASE WHEN $3 THEN now() ELSE first_failure_at END,
               last_failure_at = now(),
               locked_until = $4
           WHERE key = $1"#,
        clip(key, 200),
        failures,
        restart,
        locked_until,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Takes back one reserved attempt of `key`: decrements the counter and
/// lifts the lock `reserved_lock` if that reservation set it (and nothing
/// replaced it since), restoring `previous_lock`.
pub async fn release_throttle<'e>(
    e: impl PgExecutor<'e>,
    key: &str,
    reserved_lock: Option<OffsetDateTime>,
    previous_lock: Option<OffsetDateTime>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE auth_throttle SET
               failures = GREATEST(failures - 1, 0),
               locked_until = CASE WHEN $2::timestamptz IS NOT NULL AND locked_until = $2
                                   THEN $3 ELSE locked_until END
           WHERE key = $1"#,
        clip(key, 200),
        reserved_lock,
        previous_lock,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets failures of `key` (successful sign-in, admin reset).
pub async fn clear_key<'e>(e: impl PgExecutor<'e>, key: &str) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM auth_throttle WHERE key = $1", clip(key, 200))
        .execute(e)
        .await?;
    Ok(())
}

// ----------------------------------------------------------------- cleanup

/// What [`purge_expired`] removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthPurge {
    /// Sessions.
    pub sessions: u64,
    /// Challenges.
    pub challenges: u64,
    /// Emailed tokens.
    pub user_tokens: u64,
    /// Throttle rows.
    pub throttle: u64,
    /// OAuth grants never completed, and tokens of connected apps.
    pub oauth: crate::oauth_server::Purged,
}

/// Deletes expired/revoked sessions (after a week), finished or expired
/// ceremonies, used or expired emailed tokens, stale throttle counters and
/// OAuth tokens nothing accepts any more ([`crate::oauth_server::purge`]).
pub async fn purge_expired<'e>(e: impl PgExecutor<'e> + Copy) -> Result<AuthPurge, DbError> {
    let sessions = sqlx::query!(
        r#"DELETE FROM sessions
           WHERE expires_at < now() - interval '7 days'
              OR idle_expires_at < now() - interval '7 days'
              OR revoked_at < now() - interval '7 days'"#
    )
    .execute(e)
    .await?
    .rows_affected();
    let challenges = sqlx::query!(
        "DELETE FROM auth_challenges WHERE expires_at < now() - interval '1 hour' OR consumed_at < now() - interval '1 hour'"
    )
    .execute(e)
    .await?
    .rows_affected();
    let user_tokens = sqlx::query!(
        "DELETE FROM user_tokens WHERE expires_at < now() - interval '7 days' OR used_at < now() - interval '7 days'"
    )
    .execute(e)
    .await?
    .rows_affected();
    let throttle = sqlx::query!(
        r#"DELETE FROM auth_throttle WHERE last_failure_at < now() - interval '1 day'
             AND (locked_until IS NULL OR locked_until < now())"#
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(AuthPurge {
        sessions,
        challenges,
        user_tokens,
        throttle,
        oauth: crate::oauth_server::purge(e).await?,
    })
}
