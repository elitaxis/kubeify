//! Sign-in completion shared by every flow (password, OAuth/OIDC, setup):
//! the second-factor step, second-factor verification and
//! re-authentication for sensitive account changes.
//!
//! After a first factor (password, OAuth identity), a user who has TOTP or
//! a passkey gets an `mfa_token` instead of a session: a 10-minute,
//! single-use ceremony handle allowing 5 wrong codes. Passkey-only sign-in
//! skips this step (a passkey with user verification is already
//! multi-factor).

use kubeify_core::{Error as CoreError, ErrorCode, SecretString, UserId};
use kubeify_db::auth::{self as db, Challenge, NewChallenge};
use kubeify_db::tenancy::User;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;
use utoipa::ToSchema;
use webauthn_rs::prelude::{Passkey, PasskeyAuthentication, PublicKeyCredential};

use super::session::{IssuedSession, SessionContext};
use super::{passkey, tokens, totp};
use crate::actor::RequestMeta;
use crate::error::ApiError;
use crate::secrets::SecretContext;
use crate::state::AppState;

/// Encryption context of a user's TOTP secret.
#[must_use]
pub fn totp_context(user: UserId) -> SecretContext {
    SecretContext::instance("auth.totp_secret").for_object(user)
}

/// A second factor the user can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MfaMethod {
    /// A code from an authenticator app.
    Totp,
    /// A passkey (start with `POST /auth/login/mfa/passkey`).
    Passkey,
    /// A single-use recovery code.
    RecoveryCode,
}

/// Sign-in needs a second factor.
#[derive(Debug)]
pub struct MfaPending {
    /// Handle for `POST /auth/login/mfa` (single use, 10 minutes).
    pub mfa_token: SecretString,
    /// Usable second factors.
    pub methods: Vec<MfaMethod>,
    /// Expiry.
    pub expires_at: OffsetDateTime,
}

/// Outcome of a first factor.
#[derive(Debug)]
pub enum SignIn {
    /// Signed in.
    Session(IssuedSession),
    /// A second factor is required.
    Mfa(MfaPending),
}

/// State of an `mfa` challenge.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MfaState {
    /// First-factor methods already proven.
    pub first: Vec<String>,
    /// Pending passkey authentication state, once started.
    #[serde(default)]
    pub passkey: Option<serde_json::Value>,
}

/// The user's usable second factors.
pub async fn second_factors(
    state: &AppState,
    conn: &mut PgConnection,
    user: UserId,
) -> Result<Vec<MfaMethod>, ApiError> {
    let f = db::factors(&mut *conn, user).await?;
    let mut methods = Vec::new();
    if f.totp {
        methods.push(MfaMethod::Totp);
    }
    if f.passkeys > 0 && state.auth.webauthn.is_some() {
        methods.push(MfaMethod::Passkey);
    }
    if f.two_factor() && f.recovery_codes > 0 {
        methods.push(MfaMethod::RecoveryCode);
    }
    if f.two_factor() && methods.is_empty() {
        // Only passkeys, and passkeys are unavailable: never downgrade to one factor.
        return Err(super::with_reason(
            CoreError::Unavailable(
                "You use a passkey for two-factor authentication, but passkeys aren’t available here. Ask a Kubeify admin to run `kubeify admin reset`.".to_owned(),
            ),
            "passkeys_unavailable",
        ));
    }
    Ok(methods)
}

/// Completes a first factor: a session, or a second-factor step.
pub async fn after_first_factor(
    state: &AppState,
    conn: &mut PgConnection,
    user: &User,
    first_factor: &str,
    meta: &RequestMeta,
) -> Result<SignIn, ApiError> {
    let methods = second_factors(state, conn, user.id).await?;
    if methods.is_empty() {
        let session =
            super::session::start(state, conn, user, &[first_factor.to_owned()], meta).await?;
        return Ok(SignIn::Session(session));
    }
    let (token, hash) = tokens::generate(tokens::CHALLENGE)?;
    let expires_at = OffsetDateTime::now_utc() + super::CHALLENGE_TTL;
    let st = serde_json::to_value(MfaState {
        first: vec![first_factor.to_owned()],
        passkey: None,
    })
    .map_err(CoreError::internal)?;
    db::create_challenge(
        &mut *conn,
        &NewChallenge {
            kind: "mfa",
            token_hash: &hash,
            user_id: Some(user.id),
            session_id: None,
            state: &st,
            expires_at,
        },
    )
    .await?;
    Ok(SignIn::Mfa(MfaPending {
        mfa_token: token,
        methods,
        expires_at,
    }))
}

/// The generic "second-factor step expired" failure.
#[must_use]
pub fn invalid_challenge() -> ApiError {
    super::with_reason(
        ApiError::new(
            ErrorCode::Unauthenticated,
            "This sign-in attempt expired or is invalid. Sign in again.",
        ),
        "challenge_invalid",
    )
}

/// Locks a pending challenge of `kind` by the client's token.
pub async fn lock_challenge(
    conn: &mut PgConnection,
    kind: &str,
    token: &str,
) -> Result<Challenge, ApiError> {
    if !tokens::has_shape(token, tokens::CHALLENGE) {
        return Err(invalid_challenge());
    }
    db::lock_challenge(conn, kind, &tokens::hash(token))
        .await?
        .ok_or_else(invalid_challenge)
}

/// Checks a TOTP code (and records its step, so it cannot be replayed).
/// `confirm` also accepts (and confirms) a pending enrollment.
pub async fn check_totp(
    state: &AppState,
    conn: &mut PgConnection,
    user: UserId,
    code: &str,
    confirm: bool,
) -> Result<bool, ApiError> {
    let Some(t) = db::get_totp(&mut *conn, user).await? else {
        return Ok(false);
    };
    if t.confirmed_at.is_none() && !confirm {
        return Ok(false);
    }
    let secret = state
        .keyring
        .decrypt(&totp_context(user), &t.secret)
        .await
        .map_err(CoreError::from)?;
    let now = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0);
    let Some(step) = totp::verify(secret.expose(), code, now) else {
        return Ok(false);
    };
    let step = i64::try_from(step).unwrap_or(i64::MAX);
    Ok(db::accept_totp_step(&mut *conn, user, step, confirm).await?)
}

/// Verifies a passkey assertion against `auth_state` (from
/// `start_passkey_authentication`); updates the credential's counter.
/// Returns false when the assertion is invalid or belongs to someone else.
pub async fn check_passkey(
    state: &AppState,
    conn: &mut PgConnection,
    user: UserId,
    auth_state: &serde_json::Value,
    credential: &PublicKeyCredential,
) -> Result<bool, ApiError> {
    let Some(rp) = &state.auth.webauthn else {
        return Ok(false);
    };
    let Ok(pending) = serde_json::from_value::<PasskeyAuthentication>(auth_state.clone()) else {
        return Ok(false);
    };
    let Ok(result) = rp
        .webauthn()
        .finish_passkey_authentication(credential, &pending)
    else {
        return Ok(false);
    };
    let Some(row) = db::get_passkey_by_credential(&mut *conn, result.cred_id().as_ref()).await?
    else {
        return Ok(false);
    };
    if row.user_id != user {
        return Ok(false);
    }
    let updated = passkey::decode(&row.credential).and_then(|mut pk: Passkey| {
        pk.update_credential(&result)
            .and_then(|changed| changed.then(|| serde_json::to_value(&pk).ok()))
            .flatten()
    });
    db::passkey_used(&mut *conn, row.id, updated.as_ref()).await?;
    Ok(true)
}

/// Starts a passkey assertion for one user's passkeys (second factor or
/// re-authentication). Returns the browser options and the state to keep.
pub async fn start_passkey_assertion(
    state: &AppState,
    conn: &mut PgConnection,
    user: UserId,
) -> Result<(serde_json::Value, serde_json::Value), ApiError> {
    let rp = state
        .auth
        .webauthn
        .as_ref()
        .ok_or_else(passkeys_unavailable_error(state))?;
    let keys: Vec<Passkey> = db::list_passkeys(&mut *conn, user)
        .await?
        .iter()
        .filter_map(|r| passkey::decode(&r.credential))
        .collect();
    if keys.is_empty() {
        return Err(ApiError::new(
            ErrorCode::PreconditionFailed,
            "You have no passkeys.",
        ));
    }
    let (rcr, pending) = rp
        .webauthn()
        .start_passkey_authentication(&keys)
        .map_err(|e| CoreError::internal(std::io::Error::other(e.to_string())))?;
    let options = serde_json::to_value(&rcr).map_err(CoreError::internal)?;
    let st = serde_json::to_value(&pending).map_err(CoreError::internal)?;
    Ok((options, st))
}

/// The "passkeys unavailable" error with the configured reason.
pub fn passkeys_unavailable_error(state: &AppState) -> impl FnOnce() -> ApiError + '_ {
    move || {
        super::with_reason(
            ApiError::new(
                ErrorCode::PreconditionFailed,
                format!(
                    "Passkeys are unavailable: {}.",
                    state
                        .auth
                        .passkeys_unavailable
                        .as_deref()
                        .unwrap_or("disabled by an administrator")
                        .trim_end()
                        .trim_end_matches('.')
                ),
            ),
            "passkeys_unavailable",
        )
    }
}

/// A passkey assertion confirming a sensitive account change.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasskeyProof {
    /// From `POST /me/reauth/passkey` (single use, bound to this session).
    pub challenge_token: String,
    /// The assertion (`navigator.credentials.get()` result,
    /// `PublicKeyCredential.toJSON()`).
    #[schema(value_type = Object)]
    pub credential: PublicKeyCredential,
}

/// Proof of identity for sensitive account changes.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Reauth {
    /// The current password.
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub current_password: Option<SecretString>,
    /// A current TOTP code.
    #[serde(default)]
    pub totp_code: Option<String>,
    /// A passkey assertion (start with `POST /me/reauth/passkey`).
    #[serde(default)]
    pub passkey: Option<PasskeyProof>,
}

/// Challenge kind of a passkey step-up.
const REAUTH_PASSKEY: &str = "reauth_passkey";

/// Starts a passkey step-up for `session`: the browser options and the
/// single-use handle to send back as [`PasskeyProof::challenge_token`].
pub async fn start_reauth_passkey(
    state: &AppState,
    user: &User,
    session: &SessionContext,
) -> Result<(serde_json::Value, SecretString, OffsetDateTime), ApiError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let (options, pending) = start_passkey_assertion(state, &mut conn, user.id).await?;
    let (token, hash) = tokens::generate(tokens::CHALLENGE)?;
    let expires_at = OffsetDateTime::now_utc() + super::CHALLENGE_TTL;
    db::create_challenge(
        &mut *conn,
        &NewChallenge {
            kind: REAUTH_PASSKEY,
            token_hash: &hash,
            user_id: Some(user.id),
            session_id: Some(session.id),
            state: &pending,
            expires_at,
        },
    )
    .await?;
    Ok((options, token, expires_at))
}

/// Verifies a passkey step-up: the challenge must be this session's and
/// unused (it is used up either way), and the passkey the user's.
async fn check_reauth_passkey(
    state: &AppState,
    user: &User,
    session: &SessionContext,
    proof: &PasskeyProof,
) -> Result<bool, ApiError> {
    if !tokens::has_shape(&proof.challenge_token, tokens::CHALLENGE) {
        return Ok(false);
    }
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let Some(ch) = db::lock_challenge(
        &mut tx,
        REAUTH_PASSKEY,
        &tokens::hash(&proof.challenge_token),
    )
    .await?
    else {
        return Ok(false);
    };
    db::consume_challenge(&mut *tx, ch.id).await?;
    let ok = ch.user_id == Some(user.id)
        && ch.session_id == Some(session.id)
        && check_passkey(state, &mut tx, user.id, &ch.state, &proof.credential).await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(ok)
}

/// Requires the current password, a TOTP code or a passkey, unless the
/// session signed in within the last 10 minutes. Accounts with none of
/// them (signed in through a provider only) sign in again instead.
pub async fn reauthenticate(
    state: &AppState,
    user: &User,
    session: &SessionContext,
    proof: &Reauth,
    meta: &RequestMeta,
) -> Result<(), ApiError> {
    let failed = || {
        super::with_reason(
            ApiError::new(
                ErrorCode::PermissionDenied,
                "Confirm with your current password, an authenticator code or a passkey.",
            ),
            "reauthentication_failed",
        )
    };
    if let Some(pw) = &proof.current_password {
        let attempt = state
            .auth
            .throttle
            .reserve(state, Some(&user.email), None, meta.ip)
            .await?;
        let hash = db::password_hash(&state.pool, user.id).await?;
        let v = state.auth.hasher.verify(pw, hash.as_deref()).await?;
        if v.ok {
            attempt.release(state).await?;
            return Ok(());
        }
        attempt
            .failed(state, Some(&user.email), "reauth_password", meta)
            .await?;
        return Err(failed());
    }
    if let Some(code) = &proof.totp_code {
        let attempt = state
            .auth
            .throttle
            .reserve(state, Some(&user.email), Some(user.id), meta.ip)
            .await?;
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        if check_totp(state, &mut conn, user.id, code, false).await? {
            attempt.release(state).await?;
            return Ok(());
        }
        drop(conn);
        attempt
            .failed(state, Some(&user.email), "reauth_totp", meta)
            .await?;
        return Err(failed());
    }
    if let Some(passkey) = &proof.passkey {
        let attempt = state
            .auth
            .throttle
            .reserve(state, Some(&user.email), Some(user.id), meta.ip)
            .await?;
        if check_reauth_passkey(state, user, session, passkey).await? {
            attempt.release(state).await?;
            return Ok(());
        }
        attempt
            .failed(state, Some(&user.email), "reauth_passkey", meta)
            .await?;
        return Err(failed());
    }
    if session.is_fresh() {
        return Ok(());
    }
    Err(super::with_reason(
        ApiError::new(
            ErrorCode::PermissionDenied,
            "Confirm with your current password, an authenticator code or a passkey (or sign in again).",
        ),
        "reauthentication_required",
    ))
}

/// JSON body helper for audit metadata of sign-in methods.
#[must_use]
pub fn methods_json(methods: &[String]) -> serde_json::Value {
    json!(methods)
}
