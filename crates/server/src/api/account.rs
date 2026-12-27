//! The signed-in user's account: profile, password, two-factor (TOTP,
//! recovery codes, passkeys), linked identities, sessions, API tokens and
//! invite acceptance.
//!
//! Everything except `GET /me` and `GET /me/invites` needs a browser
//! session ([`SessionCaller`], or for invite acceptance a caller that is
//! not an API token): API tokens get `403` (`reason: session_required`),
//! so a leaked token cannot change credentials, sessions or other tokens.
//! Removing a factor or changing the password needs re-authentication
//! (current password or TOTP code, or a sign-in within the last 10
//! minutes). Credential changes rotate the session token (new cookies in
//! the response).

use std::collections::HashMap;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, Permission, PermissionSet};
use kubeify_core::validate::DisplayName;
use kubeify_core::{
    ApiTokenId, Error as CoreError, ErrorCode, IdentityId, PasskeyId, SecretString, SessionId,
};
use kubeify_db::auth::{self as db, NewApiToken, NewChallenge};
use kubeify_db::tenancy::{self, User};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;
use webauthn_rs::prelude::{PasskeyRegistration, RegisterPublicKeyCredential};

use super::auth::{Accepted, PasskeyOptions, SessionUser, StatusReply};
use super::common::Fields;
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditExempt, AuditTarget, Mutation};
use crate::auth::login::{self, PasskeyProof, Reauth};
use crate::auth::session::{self, SessionCaller};
use crate::auth::{self, paths, tokens, totp};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::mail::Template;
use crate::state::AppState;

fn user_target(user: &User) -> AuditTarget {
    AuditTarget::instance("user", Some(user.id.to_string()), &user.email)
}

/// The caller's user.
pub(super) async fn me(state: &AppState, caller: &Caller) -> Result<User, ApiError> {
    let id = caller.user_id().ok_or(CoreError::Unauthenticated)?;
    tenancy::get_user(&state.pool, id)
        .await?
        .ok_or_else(|| CoreError::Unauthenticated.into())
}

fn conflict(reason: &str, msg: &str) -> ApiError {
    auth::with_reason(CoreError::Conflict(msg.to_owned()), reason)
}

// ---------------------------------------------------------------- profile

/// Two-factor status.
#[derive(Debug, Serialize, ToSchema)]
pub struct TwoFactorView {
    /// TOTP or at least one passkey.
    pub enabled: bool,
    /// Authenticator app configured.
    pub totp: bool,
    /// Registered passkeys.
    pub passkeys: i64,
    /// Unused recovery codes.
    pub recovery_codes_remaining: i64,
    /// The instance requires two-factor authentication.
    pub required: bool,
}

/// The caller's account.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountView {
    /// The user.
    pub user: SessionUser,
    /// Whether a password is set.
    pub has_password: bool,
    /// Two-factor status.
    pub two_factor: TwoFactorView,
    /// Linked identities.
    pub identities: i64,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

async fn account_view(state: &AppState, user: &User) -> Result<AccountView, ApiError> {
    let f = db::factors(&state.pool, user.id).await?;
    let settings = db::get_settings(&state.pool).await?;
    Ok(AccountView {
        user: user.into(),
        has_password: f.password,
        two_factor: TwoFactorView {
            enabled: f.two_factor(),
            totp: f.totp,
            passkeys: f.passkeys,
            recovery_codes_remaining: f.recovery_codes,
            required: settings.require_two_factor,
        },
        identities: f.identities,
        created_at: user.created_at,
    })
}

/// The caller's account and security status.
#[utoipa::path(
    get, path = "/api/v1/me", tag = "account", operation_id = "getAccount",
    responses(
        (status = 200, description = "Account.", body = AccountView),
        (status = 401, description = "Not signed in.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_account(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<AccountView>, ApiError> {
    let user = me(&state, &caller).await?;
    Ok(Json(account_view(&state, &user).await?))
}

/// Profile changes.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateAccountRequest {
    /// New display name.
    pub display_name: String,
}

/// Changes the caller's display name.
#[utoipa::path(
    patch, path = "/api/v1/me", tag = "account", operation_id = "updateAccount",
    request_body = UpdateAccountRequest,
    responses(
        (status = 200, description = "Updated.", body = AccountView),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_account(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
    ApiJson(req): ApiJson<UpdateAccountRequest>,
) -> Result<Json<AccountView>, ApiError> {
    let user = me(&state, &caller).await?;
    let name = DisplayName::parse(&req.display_name)
        .map_err(|e| CoreError::invalid("display_name", &e))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_display_name(m.conn(), user.id, name.as_str()).await?;
    m.commit(AuditEntry::new("user.update", user_target(&user)).diff(
        Some(&json!({"display_name": user.display_name})),
        Some(&json!({"display_name": name.as_str()})),
    ))
    .await?;
    let user = me(&state, &caller).await?;
    Ok(Json(account_view(&state, &user).await?))
}

/// Re-sends the verification email for the caller's address.
#[utoipa::path(
    post, path = "/api/v1/me/email/verification", tag = "account", operation_id = "sendMyVerification",
    responses(
        (status = 202, description = "Sent (or already verified: `status: already_verified`).", body = Accepted),
        (status = 412, description = "Mail is not configured.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn send_my_verification(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    let status = if user.email_verified_at.is_some() {
        Mutation::begin(&state.pool, &caller)
            .await?
            .commit(AuditEntry::new(
                "auth.verification_skip",
                user_target(&user),
            ))
            .await?;
        "already_verified"
    } else {
        let mut m = Mutation::begin(&state.pool, &caller).await?;
        let (token, hash) = tokens::generate(tokens::EMAIL_VERIFICATION)?;
        db::issue_user_token(
            m.conn(),
            user.id,
            db::UserTokenPurpose::EmailVerification,
            &hash,
            Some(&user.email),
            OffsetDateTime::now_utc() + auth::VERIFY_TTL,
        )
        .await?;
        state
            .mail
            .enqueue(
                m.conn(),
                &user.email,
                &Template::EmailVerification {
                    name: user.display_name.clone(),
                    verify_url: format!(
                        "{}#token={}",
                        auth::link(&state, paths::VERIFY_EMAIL),
                        token.expose()
                    ),
                    expires_in: auth::human_duration(auth::VERIFY_TTL),
                },
            )
            .await
            .map_err(CoreError::from)?;
        m.commit(AuditEntry::new(
            "auth.verification_sent",
            user_target(&user),
        ))
        .await?;
        "sent"
    };
    Ok((
        StatusCode::ACCEPTED,
        Json(Accepted {
            status: status.to_owned(),
        }),
    )
        .into_response())
}

// --------------------------------------------------------------- password

/// Change (or set) the password.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordRequest {
    /// The current password (required when one is set; otherwise a TOTP
    /// code or a recent sign-in).
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub current_password: Option<SecretString>,
    /// A TOTP code (accounts without a password).
    #[serde(default)]
    pub totp_code: Option<String>,
    /// A passkey assertion (accounts without a password; start with
    /// `POST /me/reauth/passkey`).
    #[serde(default)]
    pub passkey: Option<PasskeyProof>,
    /// The new password.
    #[schema(value_type = String, format = Password)]
    pub new_password: SecretString,
}

/// Reply carrying the rotated session's CSRF token.
#[derive(Debug, Serialize, ToSchema)]
pub struct RotatedReply {
    /// What happened.
    pub status: String,
    /// The new CSRF token (the session was rotated; cookies are set).
    pub csrf_token: Option<String>,
}

fn csrf_of(cookies: &auth::SetCookies, state: &AppState) -> Option<String> {
    let prefix = format!("{}=", state.auth.cookies.csrf);
    cookies.0.iter().find_map(|v| {
        v.to_str()
            .ok()?
            .strip_prefix(&prefix)?
            .split(';')
            .next()
            .map(str::to_owned)
    })
}

/// Changes the password: signs out every other session and rotates this
/// one.
#[utoipa::path(
    post, path = "/api/v1/me/password", tag = "account", operation_id = "changePassword",
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "Changed.", body = RotatedReply),
        (status = 403, description = "Wrong current password (`reason: reauthentication_failed`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Password policy.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn change_password(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<ChangePasswordRequest>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    let has_password = db::password_hash(&state.pool, user.id).await?.is_some();
    if has_password && req.current_password.is_none() {
        return Err(ApiError::invalid_field(
            "current_password",
            "required",
            "Enter your current password.",
        ));
    }
    login::reauthenticate(
        &state,
        &user,
        &session,
        &Reauth {
            current_password: req.current_password.clone(),
            totp_code: req.totp_code.clone(),
            passkey: req.passkey.clone(),
        },
        &caller.meta,
    )
    .await?;
    let mut fields = Fields::default();
    if let Err(e) = auth::password::check_policy(req.new_password.expose(), &user.email) {
        fields.push("new_password", &e.code, e.message);
    }
    fields.finish()?;
    let hash = state.auth.hasher.hash(&req.new_password).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_password_hash(m.conn(), user.id, &hash).await?;
    let revoked =
        db::revoke_user_sessions(m.conn(), user.id, Some(session.id), "password_change").await?;
    let cookies = session::rotate(&state, m.conn(), &session).await?;
    m.commit(
        AuditEntry::new(
            if has_password {
                "auth.password_change"
            } else {
                "auth.password_set"
            },
            user_target(&user),
        )
        .metadata(json!({"sessions_revoked": revoked})),
    )
    .await?;
    let csrf = csrf_of(&cookies, &state);
    Ok((
        cookies,
        Json(RotatedReply {
            status: "password_changed".to_owned(),
            csrf_token: csrf,
        }),
    )
        .into_response())
}

// ------------------------------------------------------------------- TOTP

/// A pending TOTP enrollment.
#[derive(Debug, Serialize, ToSchema)]
pub struct TotpEnrollment {
    /// Base32 secret (for manual entry).
    pub secret: String,
    /// `otpauth://` URI (render as a QR code).
    pub otpauth_uri: String,
}

/// Starts TOTP enrollment (confirm with `POST /me/totp/confirm`).
/// Re-authentication required (current password or, within 10 minutes of
/// signing in, nothing).
#[utoipa::path(
    post, path = "/api/v1/me/totp", tag = "account", operation_id = "startTotp",
    request_body = Reauth,
    responses(
        (status = 200, description = "Scan this secret.", body = TotpEnrollment),
        (status = 403, description = "Re-authentication failed or required.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "TOTP is already enabled.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Secrets encryption is not configured.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn start_totp(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<Reauth>,
) -> Result<Json<TotpEnrollment>, ApiError> {
    let user = me(&state, &caller).await?;
    // Adding a sign-in factor to someone else's session would let a thief
    // keep access after the password changes.
    login::reauthenticate(&state, &user, &session, &req, &caller.meta).await?;
    let secret = totp::generate_secret()?;
    let sealed = state
        .keyring
        .encrypt(&login::totp_context(user.id), secret.expose())
        .await
        .map_err(CoreError::from)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::put_pending_totp(m.conn(), user.id, &sealed).await? {
        return Err(conflict(
            "totp_already_enabled",
            "Remove the existing authenticator app before adding another.",
        ));
    }
    m.commit(AuditEntry::new(
        "auth.totp_enroll_start",
        user_target(&user),
    ))
    .await?;
    let b32 = totp::base32(secret.expose());
    Ok(Json(TotpEnrollment {
        otpauth_uri: totp::otpauth_uri(&user.email, &b32).expose().to_owned(),
        secret: b32,
    }))
}

/// A TOTP code.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TotpConfirmRequest {
    /// The 6-digit code.
    pub code: String,
}

/// Recovery codes (shown once).
#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCodes {
    /// Single-use codes; store them somewhere safe.
    pub recovery_codes: Vec<String>,
    /// The new CSRF token (the session was rotated), if rotated.
    pub csrf_token: Option<String>,
}

fn invalid_code() -> ApiError {
    ApiError::invalid_field(
        "code",
        "invalid_code",
        "That code didn’t work. Check the code and try again.",
    )
}

/// Confirms TOTP enrollment with a code; returns recovery codes.
#[utoipa::path(
    post, path = "/api/v1/me/totp/confirm", tag = "account", operation_id = "confirmTotp",
    request_body = TotpConfirmRequest,
    responses(
        (status = 200, description = "Enabled.", body = RecoveryCodes),
        (status = 422, description = "Wrong code.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn confirm_totp(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<TotpConfirmRequest>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    let pending = db::get_totp(&state.pool, user.id).await?;
    if pending.as_ref().is_some_and(|t| t.confirmed_at.is_some()) {
        return Err(conflict(
            "totp_already_enabled",
            "You already have an authenticator app set up.",
        ));
    }
    if pending.is_none() {
        return Err(ApiError::new(
            ErrorCode::PreconditionFailed,
            "Start setting up an authenticator app first.",
        ));
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !login::check_totp(&state, m.conn(), user.id, &req.code, true).await? {
        return Err(invalid_code());
    }
    let (codes, hashes) = totp::generate_recovery_codes()?;
    db::replace_recovery_codes(m.conn(), user.id, &hashes).await?;
    notify_factor_added(&state, m.conn(), &user, "an authenticator app").await?;
    let cookies = session::rotate(&state, m.conn(), &session).await?;
    m.commit(AuditEntry::new("auth.totp_enable", user_target(&user)))
        .await?;
    let csrf = csrf_of(&cookies, &state);
    Ok((
        cookies,
        Json(RecoveryCodes {
            recovery_codes: codes.iter().map(|c| c.expose().to_owned()).collect(),
            csrf_token: csrf,
        }),
    )
        .into_response())
}

async fn two_factor_removal_allowed(
    state: &AppState,
    user: &User,
    removing_totp: bool,
    removing_passkey: bool,
) -> Result<bool, ApiError> {
    let f = db::factors(&state.pool, user.id).await?;
    let totp_left = f.totp && !removing_totp;
    let passkeys_left = f.passkeys - i64::from(removing_passkey);
    let still = totp_left || passkeys_left > 0;
    if !still && db::get_settings(&state.pool).await?.require_two_factor {
        return Err(conflict(
            "two_factor_required",
            "This Kubeify requires two-factor authentication. Add another method before removing this one.",
        ));
    }
    Ok(still)
}

async fn notify_factor_added(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    user: &User,
    factor: &str,
) -> Result<(), ApiError> {
    crate::notify::emit(
        &mut *conn,
        crate::notify::sources::security(
            "security.factor_added",
            user.id.as_uuid(),
            &user.email,
            "New way to sign in",
            &format!("Added: {factor}."),
            json!({"factor": factor}),
        ),
    )
    .await?;
    auth::notify(
        state,
        conn,
        &user.email,
        &Template::SignInFactorAdded {
            name: user.display_name.clone(),
            factor: factor.to_owned(),
            when: auth::when_now(),
            security_url: auth::link(state, paths::SECURITY),
        },
    )
    .await
    .map(|_| ())
}

async fn notify_two_factor_disabled(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    user: &User,
) -> Result<(), ApiError> {
    crate::notify::emit(
        &mut *conn,
        crate::notify::sources::security(
            "security.two_factor_disabled",
            user.id.as_uuid(),
            &user.email,
            "Two-factor authentication turned off",
            "This account no longer requires two-factor authentication.",
            json!({}),
        ),
    )
    .await?;
    auth::notify(
        state,
        conn,
        &user.email,
        &Template::TwoFactorDisabled {
            name: user.display_name.clone(),
            when: auth::when_now(),
            security_url: auth::link(state, paths::SECURITY),
        },
    )
    .await
    .map(|_| ())
}

/// Removes TOTP and the recovery codes (re-authentication required).
#[utoipa::path(
    delete, path = "/api/v1/me/totp", tag = "account", operation_id = "disableTotp",
    request_body = Reauth,
    responses(
        (status = 200, description = "Removed.", body = RotatedReply),
        (status = 403, description = "Re-authentication failed or required.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "TOTP is not enabled.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Two-factor is mandatory (`reason: two_factor_required`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn disable_totp(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<Reauth>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    login::reauthenticate(&state, &user, &session, &req, &caller.meta).await?;
    let still = two_factor_removal_allowed(&state, &user, true, false).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::delete_totp(m.conn(), user.id).await? {
        return Err(CoreError::NotFound {
            kind: "authenticator app",
            id: "totp".to_owned(),
        }
        .into());
    }
    if !still {
        notify_two_factor_disabled(&state, m.conn(), &user).await?;
    }
    let cookies = session::rotate(&state, m.conn(), &session).await?;
    m.commit(
        AuditEntry::new("auth.totp_disable", user_target(&user))
            .metadata(json!({"two_factor_still_enabled": still})),
    )
    .await?;
    let csrf = csrf_of(&cookies, &state);
    Ok((
        cookies,
        Json(RotatedReply {
            status: "totp_disabled".to_owned(),
            csrf_token: csrf,
        }),
    )
        .into_response())
}

/// Replaces the recovery codes (re-authentication required).
#[utoipa::path(
    post, path = "/api/v1/me/recovery-codes", tag = "account", operation_id = "regenerateRecoveryCodes",
    request_body = Reauth,
    responses(
        (status = 200, description = "New codes (old ones stop working).", body = RecoveryCodes),
        (status = 412, description = "Two-factor is not enabled.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<Reauth>,
) -> Result<Json<RecoveryCodes>, ApiError> {
    let user = me(&state, &caller).await?;
    login::reauthenticate(&state, &user, &session, &req, &caller.meta).await?;
    if !db::factors(&state.pool, user.id).await?.two_factor() {
        return Err(ApiError::new(
            ErrorCode::PreconditionFailed,
            "Set up an authenticator app or a passkey first.",
        ));
    }
    let (codes, hashes) = totp::generate_recovery_codes()?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::replace_recovery_codes(m.conn(), user.id, &hashes).await?;
    m.commit(AuditEntry::new(
        "auth.recovery_codes_regenerate",
        user_target(&user),
    ))
    .await?;
    Ok(Json(RecoveryCodes {
        recovery_codes: codes.iter().map(|c| c.expose().to_owned()).collect(),
        csrf_token: None,
    }))
}

// --------------------------------------------------------------- passkeys

/// A registered passkey.
#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyView {
    /// ID.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// Registered.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last used to sign in.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

impl From<db::PasskeyRow> for PasskeyView {
    fn from(r: db::PasskeyRow) -> Self {
        Self {
            id: r.id.as_uuid(),
            name: r.name,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
        }
    }
}

/// The caller's passkeys.
#[utoipa::path(
    get, path = "/api/v1/me/passkeys", tag = "account", operation_id = "listPasskeys",
    responses((status = 200, description = "Passkeys.", body = [PasskeyView])),
)]
pub async fn list_passkeys(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
) -> Result<Json<Vec<PasskeyView>>, ApiError> {
    let user = me(&state, &caller).await?;
    Ok(Json(
        db::list_passkeys(&state.pool, user.id)
            .await?
            .into_iter()
            .map(PasskeyView::from)
            .collect(),
    ))
}

/// Starts a passkey step-up: confirming a sensitive account change with a
/// passkey instead of the password or an authenticator code. Send the
/// assertion as `passkey: {challenge_token, credential}` with the change
/// (single use, bound to this session, 10 minutes).
#[utoipa::path(
    post, path = "/api/v1/me/reauth/passkey", tag = "account", operation_id = "reauthPasskeyOptions",
    responses(
        (status = 200, description = "Options for navigator.credentials.get().", body = PasskeyOptions),
        (status = 412, description = "No passkeys, or passkeys unavailable.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reauth_passkey_options(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    let (options, token, expires_at) = login::start_reauth_passkey(&state, &user, &session).await?;
    // Starting a ceremony changes nothing worth auditing.
    let mut response = Json(PasskeyOptions {
        challenge_token: Some(token.expose().to_owned()),
        options,
        expires_at,
    })
    .into_response();
    response.extensions_mut().insert(AuditExempt);
    Ok(response)
}

/// Starts registering a passkey. Re-authentication required (current
/// password, an authenticator code or, within 10 minutes of signing in,
/// nothing).
#[utoipa::path(
    post, path = "/api/v1/me/passkeys/options", tag = "account", operation_id = "passkeyRegistrationOptions",
    request_body = Reauth,
    responses(
        (status = 200, description = "Options for navigator.credentials.create().", body = PasskeyOptions),
        (status = 403, description = "Re-authentication failed or required.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Passkeys unavailable.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn passkey_registration_options(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<Reauth>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    login::reauthenticate(&state, &user, &session, &req, &caller.meta).await?;
    if !db::get_settings(&state.pool).await?.passkeys_enabled {
        return Err(auth::with_reason(
            ApiError::new(
                ErrorCode::PermissionDenied,
                "Passkeys are turned off in this Kubeify.",
            ),
            "passkeys_disabled",
        ));
    }
    let rp = state
        .auth
        .webauthn
        .as_ref()
        .ok_or_else(login::passkeys_unavailable_error(&state))?;
    let existing = db::list_passkeys(&state.pool, user.id)
        .await?
        .into_iter()
        .map(|r| r.credential_id)
        .collect();
    let (options, pending) = rp
        .start_registration(user.id.as_uuid(), &user.email, &user.display_name, existing)
        .map_err(|e| CoreError::internal(std::io::Error::other(e.to_string())))?;
    let (token, hash) = tokens::generate(tokens::CHALLENGE)?;
    let expires_at = OffsetDateTime::now_utc() + auth::CHALLENGE_TTL;
    db::create_challenge(
        &state.pool,
        &NewChallenge {
            kind: "passkey_register",
            token_hash: &hash,
            user_id: Some(user.id),
            session_id: Some(session.id),
            state: &serde_json::to_value(&pending).map_err(CoreError::internal)?,
            expires_at,
        },
    )
    .await?;
    // Starting a ceremony changes nothing worth auditing; completing it is.
    let mut response = Json(PasskeyOptions {
        challenge_token: Some(token.expose().to_owned()),
        options,
        expires_at,
    })
    .into_response();
    response.extensions_mut().insert(AuditExempt);
    Ok(response)
}

/// Finish registering a passkey.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterPasskeyRequest {
    /// From `POST /me/passkeys/options`.
    pub challenge_token: String,
    /// A name ("MacBook Touch ID").
    pub name: String,
    /// `navigator.credentials.create()` result (`PublicKeyCredential.toJSON()`).
    #[schema(value_type = Object)]
    pub credential: RegisterPublicKeyCredential,
}

/// Registered passkey, plus the rotated session's CSRF token.
#[derive(Debug, Serialize, ToSchema)]
pub struct RegisteredPasskey {
    /// The passkey.
    pub passkey: PasskeyView,
    /// New CSRF token (session rotated).
    pub csrf_token: Option<String>,
}

fn check_name(name: &str) -> Result<String, ApiError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 100 || n.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "name",
            "invalid_name",
            "Use 1 to 100 characters without control characters.",
        ));
    }
    Ok(n.to_owned())
}

/// Completes passkey registration.
#[utoipa::path(
    post, path = "/api/v1/me/passkeys", tag = "account", operation_id = "registerPasskey",
    request_body = RegisterPasskeyRequest,
    responses(
        (status = 201, description = "Registered.", body = RegisteredPasskey),
        (status = 409, description = "This passkey is already registered.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "The browser's response was rejected.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn register_passkey(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<RegisterPasskeyRequest>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    let name = check_name(&req.name)?;
    let rp = state
        .auth
        .webauthn
        .clone()
        .ok_or_else(login::passkeys_unavailable_error(&state))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let ch = login::lock_challenge(m.conn(), "passkey_register", &req.challenge_token).await?;
    if ch.user_id != Some(user.id) || ch.session_id != Some(session.id) {
        return Err(login::invalid_challenge());
    }
    db::consume_challenge(m.conn(), ch.id).await?;
    let pending: PasskeyRegistration =
        serde_json::from_value(ch.state).map_err(|_| login::invalid_challenge())?;
    let key = rp
        .webauthn()
        .finish_passkey_registration(&req.credential, &pending)
        .map_err(|e| {
            ApiError::invalid_field(
                "credential",
                "passkey_rejected",
                format!("Kubeify couldn’t verify the passkey. Try again. Details: {e}"),
            )
        })?;
    let credential = serde_json::to_value(&key).map_err(CoreError::internal)?;
    let id = match db::insert_passkey(
        m.conn(),
        user.id,
        key.cred_id().as_ref(),
        &credential,
        &name,
    )
    .await
    {
        Ok(id) => id,
        Err(e) if e.unique_violation().is_some() => {
            return Err(conflict(
                "passkey_exists",
                "This passkey is already registered.",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    notify_factor_added(
        &state,
        m.conn(),
        &user,
        &format!("a passkey named “{name}”"),
    )
    .await?;
    let cookies = session::rotate(&state, m.conn(), &session).await?;
    m.commit(
        AuditEntry::new(
            "auth.passkey_add",
            AuditTarget::instance("passkey", Some(id.to_string()), &name),
        )
        .metadata(json!({"user_id": user.id})),
    )
    .await?;
    let row = db::list_passkeys(&state.pool, user.id)
        .await?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| CoreError::internal(std::io::Error::other("passkey vanished")))?;
    let csrf = csrf_of(&cookies, &state);
    Ok((
        StatusCode::CREATED,
        cookies,
        Json(RegisteredPasskey {
            passkey: row.into(),
            csrf_token: csrf,
        }),
    )
        .into_response())
}

/// Rename a passkey.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameRequest {
    /// New name.
    pub name: String,
}

/// Renames a passkey.
#[utoipa::path(
    patch, path = "/api/v1/me/passkeys/{passkey_id}", tag = "account", operation_id = "renamePasskey",
    params(("passkey_id" = Uuid, Path, description = "Passkey.")),
    request_body = RenameRequest,
    responses(
        (status = 200, description = "Renamed.", body = PasskeyView),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn rename_passkey(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RenameRequest>,
) -> Result<Json<PasskeyView>, ApiError> {
    let user = me(&state, &caller).await?;
    let name = check_name(&req.name)?;
    let id = PasskeyId::from_uuid(id);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::rename_passkey(m.conn(), id, user.id, &name).await? {
        return Err(CoreError::NotFound {
            kind: "passkey",
            id: id.to_string(),
        }
        .into());
    }
    m.commit(AuditEntry::new(
        "auth.passkey_rename",
        AuditTarget::instance("passkey", Some(id.to_string()), &name),
    ))
    .await?;
    db::list_passkeys(&state.pool, user.id)
        .await?
        .into_iter()
        .find(|r| r.id == id)
        .map(|r| Json(r.into()))
        .ok_or_else(|| {
            CoreError::NotFound {
                kind: "passkey",
                id: id.to_string(),
            }
            .into()
        })
}

/// Removes a passkey (refused if it is the account's last way to sign in,
/// or the last second factor while two-factor is mandatory).
#[utoipa::path(
    delete, path = "/api/v1/me/passkeys/{passkey_id}", tag = "account", operation_id = "deletePasskey",
    params(("passkey_id" = Uuid, Path, description = "Passkey.")),
    request_body = Reauth,
    responses(
        (status = 200, description = "Removed.", body = RotatedReply),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Last sign-in method or mandatory 2FA.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_passkey(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<Reauth>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    login::reauthenticate(&state, &user, &session, &req, &caller.meta).await?;
    let f = db::factors(&state.pool, user.id).await?;
    if !f.password && f.identities == 0 && f.passkeys <= 1 {
        return Err(conflict(
            "last_sign_in_method",
            "This is your only way to sign in. Set a password or link an account first.",
        ));
    }
    let still = two_factor_removal_allowed(&state, &user, false, true).await?;
    let id = PasskeyId::from_uuid(id);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Re-check under the user's row lock: a concurrent removal of another
    // factor (unlinking the last identity) must not leave no way to sign in.
    db::lock_user(m.conn(), user.id).await?;
    let f = db::factors(m.conn(), user.id).await?;
    if !f.password && f.identities == 0 && f.passkeys <= 1 {
        return Err(conflict(
            "last_sign_in_method",
            "This is your only way to sign in. Set a password or link an account first.",
        ));
    }
    let Some(name) = db::delete_passkey(m.conn(), id, user.id).await? else {
        return Err(CoreError::NotFound {
            kind: "passkey",
            id: id.to_string(),
        }
        .into());
    };
    if !still {
        notify_two_factor_disabled(&state, m.conn(), &user).await?;
    }
    let cookies = session::rotate(&state, m.conn(), &session).await?;
    m.commit(
        AuditEntry::new(
            "auth.passkey_remove",
            AuditTarget::instance("passkey", Some(id.to_string()), &name),
        )
        .metadata(json!({"user_id": user.id, "two_factor_still_enabled": still})),
    )
    .await?;
    let csrf = csrf_of(&cookies, &state);
    Ok((
        cookies,
        Json(RotatedReply {
            status: "passkey_removed".to_owned(),
            csrf_token: csrf,
        }),
    )
        .into_response())
}

// ------------------------------------------------------------- identities

/// A linked identity.
#[derive(Debug, Serialize, ToSchema)]
pub struct IdentityView {
    /// ID.
    pub id: Uuid,
    /// Provider slug.
    pub provider: String,
    /// Provider name.
    pub provider_name: String,
    /// Email at the provider.
    pub email: Option<String>,
    /// Linked.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last sign-in through it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<OffsetDateTime>,
}

/// The caller's linked identities (link more with
/// `POST /auth/oauth/{slug}/start` and `mode: link`).
#[utoipa::path(
    get, path = "/api/v1/me/identities", tag = "account", operation_id = "listIdentities",
    responses((status = 200, description = "Identities.", body = [IdentityView])),
)]
pub async fn list_identities(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
) -> Result<Json<Vec<IdentityView>>, ApiError> {
    let user = me(&state, &caller).await?;
    Ok(Json(
        db::list_identities(&state.pool, user.id)
            .await?
            .into_iter()
            .map(|i| IdentityView {
                id: i.id.as_uuid(),
                provider: i.provider_slug,
                provider_name: i.provider_name,
                email: i.email,
                created_at: i.created_at,
                last_login_at: i.last_login_at,
            })
            .collect(),
    ))
}

/// Unlinks an identity (refused if it is the last way to sign in).
#[utoipa::path(
    delete, path = "/api/v1/me/identities/{identity_id}", tag = "account", operation_id = "unlinkIdentity",
    params(("identity_id" = Uuid, Path, description = "Identity.")),
    responses(
        (status = 204, description = "Unlinked."),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Last sign-in method.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn unlink_identity(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let user = me(&state, &caller).await?;
    let f = db::factors(&state.pool, user.id).await?;
    if !f.password && f.passkeys == 0 && f.identities <= 1 {
        return Err(conflict(
            "last_sign_in_method",
            "This is your only way to sign in. Set a password or add a passkey first.",
        ));
    }
    let id = IdentityId::from_uuid(id);
    let not_found = || -> ApiError {
        CoreError::NotFound {
            kind: "identity",
            id: id.to_string(),
        }
        .into()
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Lock order of sign-in's group mapping: the provider (share), the
    // identity, then orgs by ID and memberships.
    let provider = db::identity_provider(m.conn(), id, user.id)
        .await?
        .ok_or_else(not_found)?;
    db::share_lock_provider(m.conn(), provider).await?;
    // Re-check under the user's row lock (after the provider, like
    // sign-in): a concurrent removal of another factor (the last passkey)
    // must not leave no way to sign in.
    db::lock_user(m.conn(), user.id).await?;
    let f = db::factors(m.conn(), user.id).await?;
    if !f.password && f.passkeys == 0 && f.identities <= 1 {
        return Err(conflict(
            "last_sign_in_method",
            "This is your only way to sign in. Set a password or add a passkey first.",
        ));
    }
    let Some(slug) = db::unlink_identity(m.conn(), id, user.id).await? else {
        return Err(not_found());
    };
    // Memberships the provider's group mapping gave this user are only
    // justified by the identity: they go with it, in this transaction.
    let removed =
        crate::auth::oauth::remove_unlinked_memberships(m.conn(), provider, &slug, user.id).await?;
    let mut entries = vec![
        AuditEntry::new("auth.identity_unlink", user_target(&user)).metadata(json!({
            "identity_id": id,
            "provider": slug,
            "memberships_removed": removed.len(),
        })),
    ];
    entries.extend(removed);
    m.commit_many(entries).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --------------------------------------------------------------- sessions

/// A signed-in session.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionInfo {
    /// ID.
    pub id: Uuid,
    /// This request's session.
    pub current: bool,
    /// Signed in.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last activity (minute precision).
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    /// Last known IP.
    pub ip: Option<String>,
    /// Browser / client.
    pub user_agent: Option<String>,
    /// How the user signed in (`password`, `totp`, `passkey`, `oauth:<slug>`, ...).
    pub auth_methods: Vec<String>,
    /// Absolute expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// The caller's active sessions.
#[utoipa::path(
    get, path = "/api/v1/me/sessions", tag = "account", operation_id = "listSessions",
    responses((status = 200, description = "Sessions, most recently active first.", body = [SessionInfo])),
)]
pub async fn list_sessions(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
) -> Result<Json<Vec<SessionInfo>>, ApiError> {
    let user = me(&state, &caller).await?;
    Ok(Json(
        db::list_sessions(&state.pool, user.id)
            .await?
            .into_iter()
            .map(|s| SessionInfo {
                id: s.id.as_uuid(),
                current: s.id == session.id,
                created_at: s.created_at,
                last_seen_at: s.last_seen_at,
                ip: s.ip,
                user_agent: s.user_agent,
                auth_methods: s.auth_methods,
                expires_at: s.expires_at,
            })
            .collect(),
    ))
}

/// Signs out one session (remote revoke).
#[utoipa::path(
    delete, path = "/api/v1/me/sessions/{session_id}", tag = "account", operation_id = "revokeSession",
    params(("session_id" = Uuid, Path, description = "Session.")),
    responses(
        (status = 204, description = "Revoked (cookies cleared if it was this session)."),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn revoke_session(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    let id = SessionId::from_uuid(id);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::revoke_session(m.conn(), id, user.id, "revoked").await? {
        return Err(CoreError::NotFound {
            kind: "session",
            id: id.to_string(),
        }
        .into());
    }
    m.commit(AuditEntry::new(
        "auth.session_revoke",
        AuditTarget::instance("session", Some(id.to_string()), &user.email),
    ))
    .await?;
    Ok(if id == session.id {
        (StatusCode::NO_CONTENT, session::clear_cookies(&state), ()).into_response()
    } else {
        StatusCode::NO_CONTENT.into_response()
    })
}

/// Sign out everywhere.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeAllRequest {
    /// Keep this session (default true).
    #[serde(default)]
    pub keep_current: Option<bool>,
    /// Also revoke every live API token (default false; the dashboard
    /// offers it checked).
    #[serde(default)]
    pub revoke_tokens: Option<bool>,
}

/// How many sessions (and API tokens) were ended.
#[derive(Debug, Serialize, ToSchema)]
pub struct RevokedCount {
    /// Sessions revoked.
    pub revoked: u64,
    /// API tokens revoked (`0` unless `revoke_tokens` was set).
    pub tokens_revoked: u64,
}

/// Signs out every session (optionally keeping this one), and optionally
/// revokes every API token too.
#[utoipa::path(
    post, path = "/api/v1/me/sessions/revoke-all", tag = "account", operation_id = "revokeAllSessions",
    request_body = RevokeAllRequest,
    responses((status = 200, description = "Revoked.", body = RevokedCount)),
)]
pub async fn revoke_all_sessions(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<RevokeAllRequest>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    let keep = req.keep_current.unwrap_or(true);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let revoked = db::revoke_user_sessions(
        m.conn(),
        user.id,
        keep.then_some(session.id),
        "sign_out_everywhere",
    )
    .await?;
    let tokens_revoked = if req.revoke_tokens.unwrap_or(false) {
        db::revoke_user_api_tokens(m.conn(), user.id).await?
    } else {
        0
    };
    m.commit(
        AuditEntry::new("auth.sessions_revoke_all", user_target(&user)).metadata(json!({
            "revoked": revoked,
            "kept_current": keep,
            "tokens_revoked": tokens_revoked,
        })),
    )
    .await?;
    let body = Json(RevokedCount {
        revoked,
        tokens_revoked,
    });
    Ok(if keep {
        body.into_response()
    } else {
        (session::clear_cookies(&state), body).into_response()
    })
}

// ------------------------------------------------------------- API tokens

/// An API token (the secret is never returned after creation).
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiTokenView {
    /// ID.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// Non-secret prefix (`kbt_` + 8 characters) to recognize it.
    pub prefix: String,
    /// Org permissions it may use (never more than you hold).
    pub permissions: Vec<String>,
    /// Instance permissions it may use (instance admins only).
    pub instance_permissions: Vec<String>,
    /// `active`, `expired` or `revoked`.
    pub status: String,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last used.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    /// IP of the last use.
    pub last_used_ip: Option<String>,
    /// The only resource the token may act on (None: every target its
    /// permissions allow).
    pub resource_id: Option<Uuid>,
    /// The app this token stands for, connected through OAuth: revoking the
    /// token disconnects it. `null` for a token made by hand.
    pub connected_app: Option<ConnectedApp>,
}

/// An app connected to the account through OAuth (an MCP client).
#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectedApp {
    /// The app's client ID.
    pub client_id: String,
    /// Where the app received its authorization: a host, or `scheme:` for an
    /// app opened by its own link type.
    pub redirect_host: String,
}

impl ApiTokenView {
    /// Adds the app a connected app's token stands for.
    fn connected(mut self, app: kubeify_db::oauth_server::ConnectedApp) -> Self {
        if app.abandoned && self.status == "active" {
            // Never completed, and no longer possible to.
            "expired".clone_into(&mut self.status);
        }
        self.connected_app = Some(ConnectedApp {
            redirect_host: auth::oauth_server::redirect_host(&app.redirect_uri),
            client_id: app.client_id,
        });
        self
    }
}

impl From<db::ApiTokenRow> for ApiTokenView {
    fn from(t: db::ApiTokenRow) -> Self {
        let status = if t.revoked_at.is_some() {
            "revoked"
        } else if t.expires_at <= OffsetDateTime::now_utc() {
            "expired"
        } else {
            "active"
        };
        Self {
            id: t.id.as_uuid(),
            name: t.name,
            prefix: t.prefix,
            permissions: t.permissions,
            instance_permissions: t.instance_permissions,
            status: status.to_owned(),
            expires_at: t.expires_at,
            created_at: t.created_at,
            last_used_at: t.last_used_at,
            last_used_ip: t.last_used_ip,
            resource_id: t.resource_id.map(|r| r.as_uuid()),
            connected_app: None,
        }
    }
}

/// The caller's API tokens, including those of apps connected through OAuth.
#[utoipa::path(
    get, path = "/api/v1/me/tokens", tag = "account", operation_id = "listApiTokens",
    responses((status = 200, description = "Tokens, newest first.", body = [ApiTokenView])),
)]
pub async fn list_tokens(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
) -> Result<Json<Vec<ApiTokenView>>, ApiError> {
    let user = me(&state, &caller).await?;
    let mut apps: HashMap<ApiTokenId, _> =
        kubeify_db::oauth_server::list_connected_apps(&state.pool, user.id)
            .await?
            .into_iter()
            .map(|app| (app.api_token_id, app))
            .collect();
    Ok(Json(
        db::list_api_tokens(&state.pool, user.id)
            .await?
            .into_iter()
            .map(|t| {
                let app = apps.remove(&t.id);
                let view = ApiTokenView::from(t);
                match app {
                    Some(app) => view.connected(app),
                    None => view,
                }
            })
            .collect(),
    ))
}

/// Create an API token.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateTokenRequest {
    /// Name (what it is for).
    pub name: String,
    /// Org permission strings (see `GET /permissions`).
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Instance permission strings (instance admins only).
    #[serde(default)]
    pub instance_permissions: Vec<String>,
    /// Lifetime in days (1–365).
    pub expires_in_days: u32,
    /// Restrict the token to one resource: it grants nothing anywhere else,
    /// takes only resource permissions the caller holds on that resource,
    /// and no instance permissions (e.g. an app's own token with
    /// `custom_hostname:manage` for its customer domains).
    #[serde(default)]
    pub resource_id: Option<Uuid>,
    /// Re-authentication: the current password (not needed within 10
    /// minutes of signing in).
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub current_password: Option<SecretString>,
    /// Re-authentication: a current TOTP code.
    #[serde(default)]
    pub totp_code: Option<String>,
    /// Re-authentication: a passkey assertion (start with
    /// `POST /me/reauth/passkey`).
    #[serde(default)]
    pub passkey: Option<PasskeyProof>,
}

/// A new token: `token` is shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedToken {
    /// Send as `Authorization: Bearer <token>`. Shown only now.
    pub token: String,
    /// The token's details.
    #[serde(flatten)]
    pub details: ApiTokenView,
}

/// The org and instance permissions a new token of `user` may carry, each
/// once; what it may not carry is recorded in `fields`. Shared by API tokens
/// and apps connected through OAuth.
///
/// No escalation: a token may only carry org permissions the user holds in
/// at least one grant (it is further intersected with the user's grants at
/// every check), and instance permissions only for instance admins.
pub(super) fn check_token_permissions(
    caller: &Caller,
    user: &User,
    permissions: &[String],
    instance_permissions: &[String],
    fields: &mut Fields,
) -> (Vec<String>, Vec<String>) {
    let held = caller
        .actor
        .grants()
        .iter()
        .fold(PermissionSet::EMPTY, |s, g| s.union(g.permissions));
    let mut perms: Vec<String> = Vec::new();
    for (i, p) in permissions.iter().enumerate() {
        match p.parse::<Permission>() {
            Ok(p) if !held.contains(p) => fields.push(
                &format!("permissions/{i}"),
                "permission_not_held",
                format!(
                    "You don’t have “{}” in any organization, project or environment.",
                    p.as_str()
                ),
            ),
            Ok(p) if !perms.iter().any(|x| x == p.as_str()) => perms.push(p.as_str().to_owned()),
            Ok(_) => {}
            Err(_) => fields.push(
                &format!("permissions/{i}"),
                "unknown_permission",
                format!("Kubeify doesn’t recognize the permission “{p}”."),
            ),
        }
    }
    let mut instance: Vec<String> = Vec::new();
    for (i, p) in instance_permissions.iter().enumerate() {
        match p.parse::<InstancePermission>() {
            Ok(p) if !instance.iter().any(|x| x == p.as_str()) => {
                instance.push(p.as_str().to_owned());
            }
            Ok(_) => {}
            Err(_) => fields.push(
                &format!("instance_permissions/{i}"),
                "unknown_permission",
                format!("Kubeify doesn’t recognize the admin permission “{p}”."),
            ),
        }
    }
    if !instance.is_empty() && !user.instance_admin {
        fields.push(
            "instance_permissions",
            "not_instance_admin",
            "Only Kubeify admins can create tokens with Kubeify-wide permissions.",
        );
    }
    if perms.is_empty() && instance.is_empty() {
        fields.push("permissions", "required", "Choose at least one permission.");
    }
    (perms, instance)
}

/// When a new token of `days` days expires (1 to 365, else recorded in
/// `fields`).
pub(super) fn check_token_lifetime(days: u32, fields: &mut Fields) -> OffsetDateTime {
    if !(1..=365).contains(&days) {
        fields.push(
            "expires_in_days",
            "out_of_range",
            "Choose a duration of 1 to 365 days.",
        );
    }
    OffsetDateTime::now_utc() + time::Duration::days(i64::from(days.min(365)))
}

/// Stores a checked token in the caller's transaction and tells the user
/// (notification event and email). Returns the audit entry to commit it
/// with. `app`: the app the token stands for (see
/// [`super::oauth_server`]), described for the audit log.
pub(super) async fn store_token(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    user: &User,
    token: &NewApiToken<'_>,
    app: Option<serde_json::Value>,
) -> Result<(db::ApiTokenRow, AuditEntry), ApiError> {
    let name = token.name;
    let row = db::insert_api_token(&mut *conn, token).await?;
    let title = if app.is_some() {
        "App connected"
    } else {
        "API token created"
    };
    crate::notify::emit(
        &mut *conn,
        crate::notify::sources::security(
            "security.token_created",
            user.id.as_uuid(),
            &user.email,
            title,
            &format!("Token “{name}” expires {}.", token.expires_at.date()),
            json!({"token_id": row.id, "token_name": name}),
        ),
    )
    .await?;
    auth::notify(
        state,
        &mut *conn,
        &user.email,
        &Template::ApiTokenCreated {
            name: user.display_name.clone(),
            token_name: name.to_owned(),
            when: auth::when_now(),
            tokens_url: auth::link(state, paths::TOKENS),
        },
    )
    .await?;
    let mut metadata = json!({
        "permissions": token.permissions,
        "instance_permissions": token.instance_permissions,
        "expires_at": token.expires_at.unix_timestamp(),
        "resource_id": token.resource_id,
    });
    if let Some(app) = app {
        metadata["connected_app"] = app;
    }
    let entry = AuditEntry::new(
        "api_token.create",
        AuditTarget::instance("api_token", Some(row.id.to_string()), name),
    )
    .metadata(metadata);
    Ok((row, entry))
}

/// Creates a scoped, expiring API token (shown once). Needs
/// re-authentication (current password or TOTP code, or a sign-in within
/// the last 10 minutes), and only permissions the caller holds somewhere
/// (org permissions) or as an instance admin. The user is notified by
/// email.
#[utoipa::path(
    post, path = "/api/v1/me/tokens", tag = "account", operation_id = "createApiToken",
    request_body = CreateTokenRequest,
    responses(
        (status = 201, description = "Created.", body = CreatedToken),
        (status = 403, description = "Re-authentication failed or required.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (including `permission_not_held`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_token(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(req): ApiJson<CreateTokenRequest>,
) -> Result<Response, ApiError> {
    let user = me(&state, &caller).await?;
    // A token outlives the session: minting one is a credential change.
    login::reauthenticate(
        &state,
        &user,
        &session,
        &Reauth {
            current_password: req.current_password.clone(),
            totp_code: req.totp_code.clone(),
            passkey: req.passkey.clone(),
        },
        &caller.meta,
    )
    .await?;
    let mut fields = Fields::default();
    let name = req.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        fields.push(
            "name",
            "invalid_name",
            "Use 1 to 100 characters without control characters.",
        );
    }
    let (perms, instance) = check_token_permissions(
        &caller,
        &user,
        &req.permissions,
        &req.instance_permissions,
        &mut fields,
    );
    let resource = match req.resource_id {
        None => None,
        Some(id) => {
            let id = kubeify_core::ResourceId::from_uuid(id);
            let target = crate::api::resources::load_resource(&state, &caller, id, false)
                .await
                .map(|r| crate::api::resources::resource_target(&r));
            match target {
                Ok(target) => {
                    for (i, p) in req.permissions.iter().enumerate() {
                        let Ok(p) = p.parse::<Permission>() else {
                            continue;
                        };
                        if p.level() != kubeify_core::authz::ScopeLevel::Resource {
                            fields.push(
                                &format!("permissions/{i}"),
                                "not_a_resource_permission",
                                format!(
                                    "Remove “{}”. A token for one resource can only have resource permissions.",
                                    p.as_str()
                                ),
                            );
                        } else if !caller.actor.permissions_at(&target).contains(p) {
                            fields.push(
                                &format!("permissions/{i}"),
                                "permission_not_held",
                                format!("You don’t have “{}” on this resource.", p.as_str()),
                            );
                        }
                    }
                    if !instance.is_empty() {
                        fields.push(
                            "instance_permissions",
                            "not_allowed",
                            "Remove Kubeify-wide permissions from a token limited to one resource.",
                        );
                    }
                    Some(id)
                }
                Err(_) => {
                    fields.push("resource_id", "not_found", "Choose an existing resource.");
                    None
                }
            }
        }
    };
    let expires_at = check_token_lifetime(req.expires_in_days, &mut fields);
    fields.finish()?;
    let (token, hash) = tokens::generate(tokens::API_TOKEN)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let (row, entry) = store_token(
        &state,
        m.conn(),
        &user,
        &NewApiToken {
            user_id: user.id,
            name: &name,
            prefix: &tokens::display_prefix(token.expose()),
            token_hash: &hash,
            permissions: &perms,
            instance_permissions: &instance,
            expires_at,
            resource_id: resource,
        },
        None,
    )
    .await?;
    m.commit(entry).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedToken {
            token: token.expose().to_owned(),
            details: row.into(),
        }),
    )
        .into_response())
}

/// Revokes an API token.
#[utoipa::path(
    delete, path = "/api/v1/me/tokens/{token_id}", tag = "account", operation_id = "revokeApiToken",
    params(("token_id" = Uuid, Path, description = "Token.")),
    responses(
        (status = 204, description = "Revoked."),
        (status = 404, description = "Not found (or already revoked).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn revoke_token(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let user = me(&state, &caller).await?;
    let id = ApiTokenId::from_uuid(id);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let Some(name) = db::revoke_api_token(m.conn(), id, user.id).await? else {
        return Err(CoreError::NotFound {
            kind: "API token",
            id: id.to_string(),
        }
        .into());
    };
    m.commit(AuditEntry::new(
        "api_token.revoke",
        AuditTarget::instance("api_token", Some(id.to_string()), &name),
    ))
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- invites

/// The org of a pending invite.
#[derive(Debug, Serialize, ToSchema)]
pub struct MyInviteOrg {
    /// Org ID.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// Slug.
    pub slug: String,
}

/// The role a pending invite grants.
#[derive(Debug, Serialize, ToSchema)]
pub struct MyInviteRole {
    /// Role ID.
    pub id: Uuid,
    /// Key (`admin`, ...).
    pub key: String,
    /// Name.
    pub name: String,
}

/// A pending invite addressed to the signed-in user.
#[derive(Debug, Serialize, ToSchema)]
pub struct MyInvite {
    /// Invite ID.
    pub id: Uuid,
    /// The org.
    pub org: MyInviteOrg,
    /// Where the role is granted.
    pub scope: super::common::ScopeView,
    /// Project name (project and environment scopes).
    pub project_name: Option<String>,
    /// Environment name (environment scope).
    pub environment_name: Option<String>,
    /// The role.
    pub role: MyInviteRole,
    /// Who sent it (their email; null when that account is gone).
    pub invited_by: Option<String>,
    /// Sent.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Pending invites addressed to the signed-in user.
#[derive(Debug, Serialize, ToSchema)]
pub struct MyInviteList {
    /// Newest first.
    pub items: Vec<MyInvite>,
    /// Whether the user's email is verified (accepting here needs it).
    pub email_verified: bool,
}

/// Lists pending invites addressed to the caller's primary email (an org
/// admin adding an existing user creates one; nobody joins an org without
/// accepting).
#[utoipa::path(
    get, path = "/api/v1/me/invites", tag = "account", operation_id = "listMyInvites",
    responses(
        (status = 200, description = "Pending invites.", body = MyInviteList),
    ),
)]
pub async fn list_my_invites(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<MyInviteList>, ApiError> {
    let user = me(&state, &caller).await?;
    let items = tenancy::pending_invites_for_email(&state.pool, &user.email)
        .await?
        .into_iter()
        .map(|p| MyInvite {
            id: p.invite.id.as_uuid(),
            org: MyInviteOrg {
                id: p.invite.scope.org_id().as_uuid(),
                name: p.org_name,
                slug: p.org_slug,
            },
            scope: p.invite.scope.into(),
            project_name: p.project_name,
            environment_name: p.environment_name,
            role: MyInviteRole {
                id: p.invite.role_id.as_uuid(),
                key: p.role_key,
                name: p.role_name,
            },
            invited_by: p.inviter_email,
            created_at: p.invite.created_at,
            expires_at: p.invite.expires_at,
        })
        .collect();
    Ok(Json(MyInviteList {
        items,
        email_verified: user.email_verified_at.is_some(),
    }))
}

/// What accepting an invite granted.
#[derive(Debug, Serialize, ToSchema)]
pub struct AcceptedMyInvite {
    /// `accepted`.
    pub status: String,
    /// The new membership.
    pub membership_id: Uuid,
    /// Its org.
    pub org_id: Uuid,
}

/// A signed-in browser session, not an API token: accepting or declining
/// an invite changes what the account (and so its tokens) may do.
fn no_token(caller: &Caller) -> Result<(), ApiError> {
    if caller.actor.token_id().is_some() {
        return Err(auth::with_reason(
            ApiError::new(
                ErrorCode::PermissionDenied,
                "Sign in through your browser to accept or decline this invitation. An API token can’t do that.",
            ),
            "session_required",
        ));
    }
    Ok(())
}

/// Accepts a pending invite addressed to the caller (needs a verified
/// email; the inviter must still be allowed to grant the role; a browser
/// session, not an API token).
#[utoipa::path(
    post, path = "/api/v1/me/invites/{invite_id}/accept", tag = "account", operation_id = "acceptMyInvite",
    params(("invite_id" = Uuid, Path, description = "Invite ID")),
    responses(
        (status = 200, description = "Accepted.", body = AcceptedMyInvite),
        (status = 403, description = "An API token (`reason: session_required`).", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such invite for you.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "You already have a role there.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "`reason`: `email_not_verified`, `invite_invalid` (expired, revoked or used) or `inviter_lacks_rights`.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn accept_my_invite(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(invite_id): ApiPath<Uuid>,
) -> Result<Json<AcceptedMyInvite>, ApiError> {
    no_token(&caller)?;
    let user = me(&state, &caller).await?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let accepted = crate::tenancy::accept_invite_by_id(
        &mut tx,
        kubeify_core::InviteId::from_uuid(invite_id),
        &user,
        &caller.meta,
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    caller.mark.set();
    Ok(Json(AcceptedMyInvite {
        status: "accepted".to_owned(),
        membership_id: accepted.membership_id.as_uuid(),
        org_id: accepted.scope.org_id().as_uuid(),
    }))
}

/// Declines a pending invite addressed to the caller (its link stops
/// working too).
#[utoipa::path(
    post, path = "/api/v1/me/invites/{invite_id}/decline", tag = "account", operation_id = "declineMyInvite",
    params(("invite_id" = Uuid, Path, description = "Invite ID")),
    responses(
        (status = 204, description = "Declined."),
        (status = 403, description = "An API token (`reason: session_required`).", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such invite for you.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Already accepted, revoked or expired (`reason: invite_invalid`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn decline_my_invite(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(invite_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    no_token(&caller)?;
    let user = me(&state, &caller).await?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    crate::tenancy::decline_invite(
        &mut tx,
        kubeify_core::InviteId::from_uuid(invite_id),
        &user,
        &caller.meta,
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    caller.mark.set();
    Ok(StatusCode::NO_CONTENT)
}

/// Accept an invite.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInviteRequest {
    /// The invite token (`kbi_...`, from the link's fragment).
    #[schema(value_type = String, format = Password)]
    pub token: SecretString,
}

/// Accepts an invite addressed to the caller's email.
#[utoipa::path(
    post, path = "/api/v1/me/invites/accept", tag = "account", operation_id = "acceptInvite",
    request_body = AcceptInviteRequest,
    responses(
        (status = 200, description = "Accepted (`status: accepted`).", body = StatusReply),
        (status = 404, description = "Unknown invite.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "You already have a role there.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Expired, revoked, used, or for another email.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn accept_invite(
    State(state): State<AppState>,
    SessionCaller { caller, .. }: SessionCaller,
    ApiJson(req): ApiJson<AcceptInviteRequest>,
) -> Result<Json<StatusReply>, ApiError> {
    let user = me(&state, &caller).await?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    crate::tenancy::accept_invite(&mut tx, req.token.expose(), &user, &caller.meta).await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    // `accept_invite` wrote the audit entry in the transaction.
    caller.mark.set();
    Ok(Json(StatusReply {
        status: "accepted".to_owned(),
    }))
}
