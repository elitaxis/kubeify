//! Unauthenticated authentication flows: first-admin setup, sign-in
//! (password → second factor, passkey-only), sign-up, email verification,
//! password reset, OAuth/OIDC redirects, and the current session.
//!
//! These routes sit behind the stricter authentication rate limit
//! (`auth.rate_limit.*`) as well as the general one. Errors carry a
//! machine-readable `reason` next to the stable `code` (see
//! `docs/api.md`, "Frontend integration").

use axum::Json;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::{HeaderMap, StatusCode};
use kubeify_core::registration::RegistrationPolicy;
use kubeify_core::validate::DisplayName;
use kubeify_core::{Error as CoreError, ErrorCode, FieldError, SecretString};
use kubeify_db::auth::{self as db, NewChallenge, UserTokenPurpose};
use kubeify_db::tenancy::{self, NewUser, User, UserStatus};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;
use webauthn_rs::prelude::{DiscoverableAuthentication, Passkey, PublicKeyCredential};

use super::common::Fields;
use crate::actor::RequestMeta;
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::auth::account_mail::{AccountMail, AccountMailJob};
use crate::auth::login::{self, MfaMethod, MfaState, Reauth, SignIn};
use crate::auth::oauth::{self, Callback, FlowMode};
use crate::auth::session::{self, MaybeSession};
use crate::auth::{
    self, IssuedSession, cookies, passkey as pk, paths, setup, throttle, tokens, totp,
};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::mail::{Template, parse_email};
use crate::state::AppState;

fn db_err(e: sqlx::Error) -> ApiError {
    kubeify_db::DbError::from(e).into()
}

// ------------------------------------------------------------------ views

/// The signed-in user.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SessionUser {
    /// ID.
    pub id: Uuid,
    /// Primary email.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Whether the email is verified.
    pub email_verified: bool,
    /// Instance admin (D4).
    pub instance_admin: bool,
}

impl From<&User> for SessionUser {
    fn from(u: &User) -> Self {
        Self {
            id: u.id.as_uuid(),
            email: u.email.clone(),
            display_name: u.display_name.clone(),
            email_verified: u.email_verified_at.is_some(),
            instance_admin: u.instance_admin,
        }
    }
}

/// Result of a sign-in step.
#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignInResponse {
    /// Signed in: the session and CSRF cookies are set.
    SignedIn {
        /// The user.
        user: SessionUser,
        /// The CSRF token (also in the CSRF cookie): send it as
        /// `X-CSRF-Token` on every non-GET request.
        csrf_token: String,
        /// Session expiry (absolute).
        #[serde(with = "time::serde::rfc3339")]
        expires_at: OffsetDateTime,
    },
    /// A second factor is required: `POST /auth/login/mfa`.
    MfaRequired {
        /// Single-use handle (10 minutes, 5 attempts).
        mfa_token: String,
        /// Usable second factors.
        methods: Vec<MfaMethod>,
        /// Handle expiry.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: OffsetDateTime,
    },
}

fn signed_in(state: &AppState, s: &IssuedSession, user: &User, status: StatusCode) -> Response {
    (
        status,
        s.cookies(state),
        Json(SignInResponse::SignedIn {
            user: user.into(),
            csrf_token: s.csrf_token.clone(),
            expires_at: s.expires_at,
        }),
    )
        .into_response()
}

fn sign_in_response(state: &AppState, result: &SignIn, user: &User) -> Response {
    match result {
        SignIn::Session(s) => signed_in(state, s, user, StatusCode::OK),
        SignIn::Mfa(m) => Json(SignInResponse::MfaRequired {
            mfa_token: m.mfa_token.expose().to_owned(),
            methods: m.methods.clone(),
            expires_at: m.expires_at,
        })
        .into_response(),
    }
}

fn invalid_token(what: &str) -> ApiError {
    auth::with_reason(
        ApiError::new(
            ErrorCode::PreconditionFailed,
            format!("This {what} link is invalid, expired or was already used."),
        ),
        "token_invalid",
    )
}

fn check_password_policy(fields: &mut Fields, password: &SecretString, email: &str) {
    if let Err(e) = auth::password::check_policy(password.expose(), email) {
        fields.push(&e.field, &e.code, e.message);
    }
}

fn parse_email_field(fields: &mut Fields, field: &str, email: &str) -> String {
    match parse_email(email) {
        Ok(e) => e,
        Err(_) => {
            fields.push(field, "invalid_email", "Enter an email address.");
            String::new()
        }
    }
}

async fn password_enabled(state: &AppState) -> Result<(), ApiError> {
    if db::get_settings(&state.pool).await?.password_enabled {
        Ok(())
    } else {
        Err(auth::with_reason(
            ApiError::new(
                ErrorCode::PermissionDenied,
                "Password sign-in is off. Use another way to sign in.",
            ),
            "password_sign_in_disabled",
        ))
    }
}

// ------------------------------------------------------------------ setup

/// Setup availability.
#[derive(Debug, Serialize, ToSchema)]
pub struct SetupStatusView {
    /// Whether the setup screen should be shown.
    pub available: bool,
    /// `available`, `completed` (an owner exists; setup is permanently
    /// disabled) or `no_token` (the installer's setup token is missing).
    pub status: String,
}

/// Whether first-admin setup is available.
#[utoipa::path(
    get, path = "/api/v1/setup", tag = "auth", operation_id = "getSetupStatus",
    responses((status = 200, description = "Setup status.", body = SetupStatusView)),
)]
pub async fn setup_status(
    State(state): State<AppState>,
) -> Result<Json<SetupStatusView>, ApiError> {
    let s = setup::status(&state).await?;
    Ok(Json(SetupStatusView {
        available: s == setup::Status::Available,
        status: s.as_str().to_owned(),
    }))
}

/// Create the first admin.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    /// The one-time setup token printed by the installer.
    #[schema(value_type = String, format = Password)]
    pub token: SecretString,
    /// Owner's email.
    pub email: String,
    /// Owner's password (12+ characters).
    #[schema(value_type = String, format = Password)]
    pub password: SecretString,
    /// Owner's display name.
    pub display_name: String,
    /// Name of the default organization.
    pub org_name: String,
}

/// Completes first-admin setup and signs the owner in. Permanently
/// disabled once an owner exists.
#[utoipa::path(
    post, path = "/api/v1/setup", tag = "auth", operation_id = "completeSetup",
    request_body = SetupRequest,
    responses(
        (status = 201, description = "Owner created and signed in (cookies set).", body = SignInResponse),
        (status = 401, description = "Wrong setup token (`reason: invalid_setup_token`).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Setup already completed.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "No setup token configured.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limited or locked.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn complete_setup(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<SetupRequest>,
) -> Result<Response, ApiError> {
    match setup::status(&state).await? {
        setup::Status::Completed => {
            return Err(auth::with_reason(
                CoreError::Conflict("Setup is complete. Sign in to continue.".to_owned()),
                "setup_completed",
            ));
        }
        setup::Status::NoToken => {
            return Err(auth::with_reason(
                CoreError::PreconditionFailed(
                    "The setup token is missing. Run `kubeify install --new-setup-token` on the main Kubeify server.".to_owned(),
                ),
                "setup_token_missing",
            ));
        }
        setup::Status::Available => {}
    }
    let expected = setup::expected_hash(&state).ok_or_else(|| {
        ApiError::from(CoreError::PreconditionFailed(
            "No setup token is set.".to_owned(),
        ))
    })?;
    let attempt = state
        .auth
        .throttle
        .reserve(&state, None, None, meta.ip)
        .await?;
    if !setup::token_matches(req.token.expose(), &expected) {
        attempt.failed(&state, None, "setup_token", &meta).await?;
        return Err(auth::with_reason(
            ApiError::new(ErrorCode::Unauthenticated, "The setup token is incorrect."),
            "invalid_setup_token",
        ));
    }
    attempt.release(&state).await?;
    let mut fields = Fields::default();
    let email = parse_email_field(&mut fields, "email", &req.email);
    let display = fields.check("display_name", DisplayName::parse(&req.display_name));
    if DisplayName::parse(&req.org_name).is_err() {
        fields.push(
            "org_name",
            "invalid_name",
            "Use 1 to 100 characters without control characters.",
        );
    }
    check_password_policy(&mut fields, &req.password, &email);
    fields.finish()?;
    let Some(display) = display else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let hash = state.auth.hasher.hash(&req.password).await?;

    let mut tx = state.pool.begin().await.map_err(db_err)?;
    setup::lock_and_check(&mut tx).await?;
    let user = tenancy::create_user(
        &mut *tx,
        &NewUser {
            email,
            display_name: display.as_str().to_owned(),
            instance_admin: false,
            email_verified: false,
        },
    )
    .await?;
    db::set_password_hash(&mut *tx, user.id, &hash).await?;
    let org = crate::tenancy::bootstrap_first_owner(&mut tx, &user, &req.org_name, &meta).await?;
    // Persisted, so setup stays closed even if every org is deleted later.
    db::mark_setup_completed(&mut *tx).await?;
    audit::record(
        &mut tx,
        &auth::user_principal(user.id),
        &user.email,
        &meta,
        AuditEntry::new(
            "auth.setup_complete",
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        )
        .metadata(json!({"org_id": org.id, "org_slug": org.slug})),
    )
    .await?;
    let user = tenancy::get_user(&mut *tx, user.id)
        .await?
        .ok_or_else(|| CoreError::internal(std::io::Error::other("user vanished")))?;
    let issued = session::start(&state, &mut tx, &user, &["setup".to_owned()], &meta).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(signed_in(&state, &issued, &user, StatusCode::CREATED))
}

// ---------------------------------------------------------------- session

/// The current session.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionView {
    /// Whether the request is signed in.
    pub authenticated: bool,
    /// The user.
    pub user: Option<SessionUser>,
    /// The CSRF token to send as `X-CSRF-Token` (also readable from the
    /// CSRF cookie).
    pub csrf_token: Option<String>,
    /// Session ID.
    pub session_id: Option<Uuid>,
    /// Absolute expiry.
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// The instance requires 2FA and the user must enroll TOTP or a
    /// passkey before anything else works.
    pub two_factor_setup_required: bool,
}

/// Who is signed in (never `401`: `authenticated` is false instead).
#[utoipa::path(
    get, path = "/api/v1/auth/session", tag = "auth", operation_id = "getSession",
    responses((status = 200, description = "The session.", body = SessionView)),
)]
pub async fn get_session(
    State(state): State<AppState>,
    MaybeSession(session): MaybeSession,
) -> Result<Json<SessionView>, ApiError> {
    let Some(s) = session else {
        return Ok(Json(SessionView {
            authenticated: false,
            user: None,
            csrf_token: None,
            session_id: None,
            expires_at: None,
            two_factor_setup_required: false,
        }));
    };
    let user = tenancy::get_user(&state.pool, s.user_id).await?;
    Ok(Json(SessionView {
        authenticated: user.is_some(),
        user: user.as_ref().map(SessionUser::from),
        csrf_token: Some(s.csrf_token.clone()),
        session_id: Some(s.id.as_uuid()),
        expires_at: Some(s.expires_at),
        two_factor_setup_required: s.two_factor_setup_required,
    }))
}

/// Ends the current session.
#[utoipa::path(
    post, path = "/api/v1/auth/logout", tag = "auth", operation_id = "logout",
    responses((status = 204, description = "Signed out; cookies cleared.")),
)]
pub async fn logout(
    State(state): State<AppState>,
    meta: RequestMeta,
    MaybeSession(session): MaybeSession,
) -> Result<Response, ApiError> {
    if let Some(s) = session {
        let mut tx = state.pool.begin().await.map_err(db_err)?;
        if db::revoke_session(&mut *tx, s.id, s.user_id, "sign_out").await?
            && let Some(user) = tenancy::get_user(&mut *tx, s.user_id).await?
        {
            audit::record(
                &mut tx,
                &auth::user_principal(user.id),
                &user.email,
                &meta,
                AuditEntry::new(
                    "auth.sign_out",
                    AuditTarget::instance("session", Some(s.id.to_string()), &user.email),
                ),
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
    }
    Ok((StatusCode::NO_CONTENT, session::clear_cookies(&state), ()).into_response())
}

/// A sign-in provider shown on the sign-in page.
#[derive(Debug, Serialize, ToSchema)]
pub struct PublicProvider {
    /// URL key (`/auth/oauth/{slug}/start`).
    pub slug: String,
    /// Kind.
    pub kind: oauth::ProviderKind,
    /// Button label.
    pub name: String,
}

/// What the sign-in page can offer.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignInOptions {
    /// Email + password sign-in.
    pub password: bool,
    /// Passkey sign-in (enabled and available on this URL).
    pub passkeys: bool,
    /// Who may sign up.
    pub registration_mode: crate::api::instance::RegistrationModeDto,
    /// Enabled OAuth/OIDC providers.
    pub providers: Vec<PublicProvider>,
    /// Whether first-admin setup is pending (show the setup screen).
    pub setup_available: bool,
}

/// Sign-in methods offered by this instance.
#[utoipa::path(
    get, path = "/api/v1/auth/providers", tag = "auth", operation_id = "getSignInOptions",
    responses((status = 200, description = "Options.", body = SignInOptions)),
)]
pub async fn sign_in_options(
    State(state): State<AppState>,
) -> Result<Json<SignInOptions>, ApiError> {
    let settings = db::get_settings(&state.pool).await?;
    let instance = tenancy::get_instance_settings(&state.pool).await?;
    let providers = db::list_providers(&state.pool)
        .await?
        .into_iter()
        .filter(|p| p.enabled)
        // A provider whose stored settings cannot be read cannot be used
        // (sign-in fails closed), so it is not offered either.
        .filter(|p| oauth::stored_settings(p).is_ok())
        .filter_map(|p| {
            Some(PublicProvider {
                kind: oauth::ProviderKind::parse(&p.kind)?,
                slug: p.slug,
                name: p.name,
            })
        })
        .collect();
    Ok(Json(SignInOptions {
        password: settings.password_enabled,
        passkeys: settings.passkeys_enabled && state.auth.webauthn.is_some(),
        registration_mode: instance.registration_mode.into(),
        providers,
        setup_available: setup::status(&state).await? == setup::Status::Available,
    }))
}

// ------------------------------------------------------------- password

/// Sign in with email and password.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    /// Email.
    pub email: String,
    /// Password.
    #[schema(value_type = String, format = Password)]
    pub password: SecretString,
}

/// Password sign-in. Answers with a session (cookies set) or a
/// second-factor step. Failures are generic (`401`, `reason:
/// invalid_credentials`) and never reveal whether the account exists.
#[utoipa::path(
    post, path = "/api/v1/auth/login", tag = "auth", operation_id = "login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Signed in or second factor required.", body = SignInResponse),
        (status = 401, description = "Invalid credentials.", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Password sign-in disabled.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Email not verified yet (`reason: email_not_verified`).", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts (`reason: locked`, `Retry-After`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn login(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<LoginRequest>,
) -> Result<Response, ApiError> {
    password_enabled(&state).await?;
    let email = req.email.trim().to_owned();
    if email.is_empty() || email.len() > 254 {
        return Err(auth::invalid_credentials());
    }
    // Counted as a failure before the (slow) password check, so concurrent
    // guesses cannot all pass the lockout check first.
    let attempt = state
        .auth
        .throttle
        .reserve(&state, Some(&email), None, meta.ip)
        .await?;
    let user = tenancy::find_user_by_email(&state.pool, &email).await?;
    let hash = match &user {
        Some(u) => db::password_hash(&state.pool, u.id).await?,
        None => None,
    };
    let verified = state
        .auth
        .hasher
        .verify(&req.password, hash.as_deref())
        .await?;
    let user = match user {
        Some(u) if verified.ok && u.status == UserStatus::Active => u,
        _ => {
            attempt
                .failed(&state, Some(&email), "password", &meta)
                .await?;
            return Err(auth::invalid_credentials());
        }
    };
    // A correct password gives the attempt back but does not clear the
    // account counter: wrong second factors count there too, and only an
    // issued session clears it.
    attempt.release(&state).await?;
    if verified.needs_rehash
        && let Ok(h) = state.auth.hasher.hash(&req.password).await
    {
        db::set_password_hash(&state.pool, user.id, &h).await?;
    }
    if user.email_verified_at.is_none() && db::must_verify_email(&state.pool, user.id).await? {
        return Err(auth::with_reason(
            CoreError::PreconditionFailed(
                "Open the link we emailed you to confirm your address first.".to_owned(),
            ),
            "email_not_verified",
        ));
    }
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let result = login::after_first_factor(&state, &mut tx, &user, "password", &meta).await?;
    tx.commit().await.map_err(db_err)?;
    if let SignIn::Session(_) = result {
        state
            .auth
            .throttle
            .succeed(&state, &user.email, user.id)
            .await?;
    }
    Ok(sign_in_response(&state, &result, &user))
}

/// Second factor.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MfaRequest {
    /// The `mfa_token` from the first step.
    pub mfa_token: String,
    /// Which factor.
    pub method: MfaMethod,
    /// TOTP code or recovery code.
    #[serde(default)]
    pub code: Option<String>,
    /// Passkey assertion (`navigator.credentials.get` result, JSON-encoded
    /// as by `PublicKeyCredential.toJSON()`), for `method: passkey`.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub credential: Option<PublicKeyCredential>,
}

fn invalid_code() -> ApiError {
    auth::with_reason(
        ApiError::new(
            ErrorCode::Unauthenticated,
            "That code didn’t work. Check the code and try again.",
        ),
        "invalid_code",
    )
}

/// Completes sign-in with a second factor (TOTP, recovery code or
/// passkey). 5 wrong attempts end the attempt.
#[utoipa::path(
    post, path = "/api/v1/auth/login/mfa", tag = "auth", operation_id = "loginMfa",
    request_body = MfaRequest,
    responses(
        (status = 200, description = "Signed in.", body = SignInResponse),
        (status = 401, description = "Wrong code (`reason: invalid_code`) or expired attempt (`reason: challenge_invalid`).", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Locked.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn login_mfa(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<MfaRequest>,
) -> Result<Response, ApiError> {
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let ch = login::lock_challenge(&mut tx, "mfa", &req.mfa_token).await?;
    let user = match ch.user_id {
        Some(id) => tenancy::get_user(&mut *tx, id).await?,
        None => None,
    }
    .filter(|u| u.status == UserStatus::Active)
    .ok_or_else(login::invalid_challenge)?;
    // Counts against the account, the user's second factor and the network
    // before the code is checked (a correct password never resets these).
    let attempt = state
        .auth
        .throttle
        .reserve(&state, Some(&user.email), Some(user.id), meta.ip)
        .await?;
    let st: MfaState = serde_json::from_value(ch.state.clone()).unwrap_or_default();
    let ok = match req.method {
        MfaMethod::Totp => match &req.code {
            Some(code) => login::check_totp(&state, &mut tx, user.id, code, false).await?,
            None => false,
        },
        MfaMethod::RecoveryCode => match &req.code {
            Some(code) => {
                db::use_recovery_code(&mut *tx, user.id, &totp::hash_recovery_code(code)).await?
            }
            None => false,
        },
        MfaMethod::Passkey => match (&st.passkey, &req.credential) {
            (Some(ps), Some(cred)) => {
                login::check_passkey(&state, &mut tx, user.id, ps, cred).await?
            }
            _ => false,
        },
    };
    let method = serde_json::to_value(req.method)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    if !ok {
        let attempts = db::fail_challenge(&mut *tx, ch.id).await?;
        if attempts >= auth::MAX_CHALLENGE_ATTEMPTS {
            db::consume_challenge(&mut *tx, ch.id).await?;
        }
        tx.commit().await.map_err(db_err)?;
        attempt
            .failed(&state, Some(&user.email), &method, &meta)
            .await?;
        return Err(invalid_code());
    }
    attempt.release(&state).await?;
    db::consume_challenge(&mut *tx, ch.id).await?;
    if req.method == MfaMethod::RecoveryCode {
        let left = db::count_recovery_codes(&mut *tx, user.id).await?;
        audit::record(
            &mut tx,
            &auth::user_principal(user.id),
            &user.email,
            &meta,
            AuditEntry::new(
                "auth.recovery_code_used",
                AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
            )
            .metadata(json!({"remaining": left})),
        )
        .await?;
    }
    // A provider sign-in: the provider may have been disabled or deleted
    // since the first step. Re-checked under a share lock held until the
    // session is issued (a concurrent change waits for it).
    for first in &st.first {
        let Some(slug) = first.strip_prefix("oauth:") else {
            continue;
        };
        let usable = match db::get_provider_by_slug(&mut *tx, slug).await? {
            Some(p) => db::share_lock_provider(&mut tx, p.id)
                .await?
                .is_some_and(|p| p.enabled && p.slug == slug),
            None => false,
        };
        if !usable {
            tx.commit().await.map_err(db_err)?;
            return Err(auth::with_reason(
                ApiError::new(
                    ErrorCode::Unauthenticated,
                    "This sign-in provider is no longer available. Sign in another way.",
                ),
                auth::oauth::reasons::PROVIDER_UNAVAILABLE,
            ));
        }
    }
    let mut methods = st.first.clone();
    methods.push(method);
    let issued = session::start(&state, &mut tx, &user, &methods, &meta).await?;
    tx.commit().await.map_err(db_err)?;
    state
        .auth
        .throttle
        .succeed(&state, &user.email, user.id)
        .await?;
    Ok(signed_in(&state, &issued, &user, StatusCode::OK))
}

/// Start a passkey second factor.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MfaPasskeyRequest {
    /// The `mfa_token` from the first step.
    pub mfa_token: String,
}

/// WebAuthn options for the browser.
#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyOptions {
    /// Handle for the verify step (absent when bound to an `mfa_token`).
    pub challenge_token: Option<String>,
    /// Pass to `navigator.credentials.get()` / `.create()` (as
    /// `PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey)`
    /// or equivalent).
    #[schema(value_type = Object)]
    pub options: serde_json::Value,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Starts a passkey assertion for the second-factor step.
#[utoipa::path(
    post, path = "/api/v1/auth/login/mfa/passkey", tag = "auth", operation_id = "loginMfaPasskeyOptions",
    request_body = MfaPasskeyRequest,
    responses(
        (status = 200, description = "Options for navigator.credentials.get().", body = PasskeyOptions),
        (status = 401, description = "Expired attempt.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "No passkeys / passkeys unavailable.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn login_mfa_passkey(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<MfaPasskeyRequest>,
) -> Result<Json<PasskeyOptions>, ApiError> {
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let ch = login::lock_challenge(&mut tx, "mfa", &req.mfa_token).await?;
    let user = ch.user_id.ok_or_else(login::invalid_challenge)?;
    let (options, pending) = login::start_passkey_assertion(&state, &mut tx, user).await?;
    let mut st: MfaState = serde_json::from_value(ch.state).unwrap_or_default();
    st.passkey = Some(pending);
    db::set_challenge_state(
        &mut *tx,
        ch.id,
        &serde_json::to_value(&st).map_err(CoreError::internal)?,
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(PasskeyOptions {
        challenge_token: None,
        options,
        expires_at: ch.expires_at,
    }))
}

// -------------------------------------------------------------- passkeys

async fn passkeys_usable(state: &AppState) -> Result<&auth::passkey::RelyingParty, ApiError> {
    if !db::get_settings(&state.pool).await?.passkeys_enabled {
        return Err(auth::with_reason(
            ApiError::new(
                ErrorCode::PermissionDenied,
                "Passkeys are turned off in this Kubeify.",
            ),
            "passkeys_disabled",
        ));
    }
    state
        .auth
        .webauthn
        .as_ref()
        .ok_or_else(login::passkeys_unavailable_error(state))
}

/// Starts passkey-only sign-in (discoverable credentials: no email needed).
#[utoipa::path(
    post, path = "/api/v1/auth/passkey/options", tag = "auth", operation_id = "passkeySignInOptions",
    responses(
        (status = 200, description = "Options for navigator.credentials.get().", body = PasskeyOptions),
        (status = 403, description = "Passkeys disabled.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Passkeys unavailable (no domain).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn passkey_options(
    State(state): State<AppState>,
) -> Result<Json<PasskeyOptions>, ApiError> {
    let rp = passkeys_usable(&state).await?;
    let (rcr, pending) = rp
        .webauthn()
        .start_discoverable_authentication()
        .map_err(|e| CoreError::internal(std::io::Error::other(e.to_string())))?;
    let (token, hash) = tokens::generate(tokens::CHALLENGE)?;
    let expires_at = OffsetDateTime::now_utc() + auth::CHALLENGE_TTL;
    db::create_challenge(
        &state.pool,
        &NewChallenge {
            kind: "passkey_login",
            token_hash: &hash,
            user_id: None,
            session_id: None,
            state: &serde_json::to_value(&pending).map_err(CoreError::internal)?,
            expires_at,
        },
    )
    .await?;
    Ok(Json(PasskeyOptions {
        challenge_token: Some(token.expose().to_owned()),
        options: serde_json::to_value(&rcr).map_err(CoreError::internal)?,
        expires_at,
    }))
}

/// Finish passkey-only sign-in.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasskeyVerifyRequest {
    /// From `POST /auth/passkey/options`.
    pub challenge_token: String,
    /// The assertion (`PublicKeyCredential.toJSON()`).
    #[schema(value_type = Object)]
    pub credential: PublicKeyCredential,
}

/// Completes passkey-only sign-in (a passkey with user verification is
/// multi-factor: no further step).
#[utoipa::path(
    post, path = "/api/v1/auth/passkey/verify", tag = "auth", operation_id = "passkeySignIn",
    request_body = PasskeyVerifyRequest,
    responses(
        (status = 200, description = "Signed in.", body = SignInResponse),
        (status = 401, description = "Assertion rejected (`reason: invalid_passkey`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn passkey_verify(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<PasskeyVerifyRequest>,
) -> Result<Response, ApiError> {
    let rp = passkeys_usable(&state).await?.clone();
    let attempt = state
        .auth
        .throttle
        .reserve(&state, None, None, meta.ip)
        .await?;
    let rejected = || {
        auth::with_reason(
            ApiError::new(ErrorCode::Unauthenticated, "The passkey was not accepted."),
            "invalid_passkey",
        )
    };
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let ch = login::lock_challenge(&mut tx, "passkey_login", &req.challenge_token).await?;
    db::consume_challenge(&mut *tx, ch.id).await?;
    tx.commit().await.map_err(db_err)?;
    let Ok(pending) = serde_json::from_value::<DiscoverableAuthentication>(ch.state) else {
        return Err(rejected());
    };
    let verified = async {
        let (user_uuid, cred_id) = rp
            .webauthn()
            .identify_discoverable_authentication(&req.credential)
            .ok()?;
        let row = db::get_passkey_by_credential(&state.pool, cred_id)
            .await
            .ok()??;
        if row.user_id.as_uuid() != user_uuid {
            return None;
        }
        let mut key: Passkey = pk::decode(&row.credential)?;
        let result = rp
            .webauthn()
            .finish_discoverable_authentication_v2(&req.credential, pending, &key)
            .ok()?;
        let updated = key
            .update_credential(&result)
            .filter(|changed| *changed)
            .and_then(|_| serde_json::to_value(&key).ok());
        Some((row, updated))
    }
    .await;
    let Some((row, updated)) = verified else {
        attempt.failed(&state, None, "passkey", &meta).await?;
        return Err(rejected());
    };
    attempt.release(&state).await?;
    let user = tenancy::get_user(&state.pool, row.user_id)
        .await?
        .filter(|u| u.status == UserStatus::Active)
        .ok_or_else(rejected)?;
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    db::passkey_used(&mut *tx, row.id, updated.as_ref()).await?;
    let issued = session::start(&state, &mut tx, &user, &["passkey".to_owned()], &meta).await?;
    tx.commit().await.map_err(db_err)?;
    state
        .auth
        .throttle
        .succeed(&state, &user.email, user.id)
        .await?;
    Ok(signed_in(&state, &issued, &user, StatusCode::OK))
}

// ---------------------------------------------------------------- sign-up

/// Create an account (when registration allows it).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignupRequest {
    /// Email.
    pub email: String,
    /// Password (12+ characters).
    #[schema(value_type = String, format = Password)]
    pub password: SecretString,
    /// Display name.
    pub display_name: String,
    /// An invite token (`kbi_...`) addressed to this email, if any.
    #[serde(default)]
    pub invite_token: Option<String>,
}

/// Outcome of a request that never reveals whether an account exists.
#[derive(Debug, Serialize, ToSchema)]
pub struct Accepted {
    /// Sign-up: `verification_required` (check your email for a link) or
    /// `sign_in` (sign in with the email and password just chosen). The
    /// value depends only on the instance's settings and the invite, never
    /// on whether the email is already registered. Other routes:
    /// `sent_if_applicable`.
    pub status: String,
}

fn accepted(status: &str) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(Accepted {
            status: status.to_owned(),
        }),
    )
        .into_response()
}

pub(crate) async fn send_verification(
    state: &AppState,
    conn: &mut PgConnection,
    user: &User,
) -> Result<bool, ApiError> {
    let (token, hash) = tokens::generate(tokens::EMAIL_VERIFICATION)?;
    db::issue_user_token(
        conn,
        user.id,
        UserTokenPurpose::EmailVerification,
        &hash,
        Some(&user.email),
        OffsetDateTime::now_utc() + auth::VERIFY_TTL,
    )
    .await?;
    auth::notify(
        state,
        conn,
        &user.email,
        &Template::EmailVerification {
            name: user.display_name.clone(),
            verify_url: format!(
                "{}#token={}",
                auth::link(state, paths::VERIFY_EMAIL),
                token.expose()
            ),
            expires_in: auth::human_duration(auth::VERIFY_TTL),
        },
    )
    .await
}

/// Self sign-up, subject to the registration policy (public sign-up is
/// disabled by default; a valid invite addressed to the email always
/// works). Without an invite the address must be verified, so sign-up
/// needs a mail provider in every mode (`412 mail_not_configured`). Never signs in and never reveals whether the email is already
/// registered: the answer is `202` with `status: verification_required`
/// (a link was mailed; without an invite, when mail is configured) or
/// `status: sign_in` (the account can be used now: sign in with
/// `POST /auth/login`), identical for new and existing addresses.
#[utoipa::path(
    post, path = "/api/v1/auth/signup", tag = "auth", operation_id = "signup",
    request_body = SignupRequest,
    responses(
        (status = 202, description = "Accepted (`status: verification_required` or `sign_in`).", body = Accepted),
        (status = 403, description = "Registration closed (`reason: registration_closed`).", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Email verification needed but mail is not configured.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (password policy codes).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn signup(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<SignupRequest>,
) -> Result<Response, ApiError> {
    password_enabled(&state).await?;
    let mut fields = Fields::default();
    let email = parse_email_field(&mut fields, "email", &req.email);
    let display = fields.check("display_name", DisplayName::parse(&req.display_name));
    check_password_policy(&mut fields, &req.password, &email);
    fields.finish()?;
    let Some(display) = display else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    // Hash before looking anything up, so both paths take the same time.
    let hash = state.auth.hasher.hash(&req.password).await?;
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let invite_hash = req
        .invite_token
        .as_deref()
        .map(crate::tenancy::hash_invite_token);
    let has_invite = match &invite_hash {
        Some(h) => crate::tenancy::valid_invite_for(&mut tx, h, &email).await?,
        None => false,
    };
    let settings = tenancy::get_instance_settings(&mut *tx).await?;
    let policy = RegistrationPolicy {
        mode: settings.registration_mode,
        domains: settings.registration_domains,
    };
    if let Err(denied) = policy.check(&email, has_invite) {
        return Err(auth::with_reason(
            ApiError::new(ErrorCode::PermissionDenied, denied.to_string()),
            "registration_closed",
        ));
    }
    let mail_ready =
        state.keyring.is_configured() && kubeify_db::mail::get(&mut *tx).await?.is_some();
    // Without an invite, every self sign-up proves its address first, in
    // every mode (`open` too): an unverified account could squat someone
    // else's address and later be granted that person's roles.
    if !has_invite && !mail_ready {
        return Err(auth::with_reason(
            CoreError::PreconditionFailed(
                "Sign-up requires a verified email address. Ask a Kubeify admin to set up email first."
                    .to_owned(),
            ),
            "mail_not_configured",
        ));
    }
    // Decided before looking the email up, so new and existing addresses
    // get the same answer.
    let must_verify = !has_invite && mail_ready;
    let outcome = if must_verify {
        "verification_required"
    } else {
        "sign_in"
    };
    if tenancy::find_user_by_email(&mut *tx, &email)
        .await?
        .is_some()
    {
        // The same work as for a new account, rolled back, so the answer
        // takes as long for an existing address.
        rehearse_signup(
            &state,
            &mut tx,
            display.as_str(),
            &hash,
            mail_ready,
            must_verify,
            &meta,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        return Ok(accepted(outcome));
    }
    let user = match tenancy::create_user(
        &mut *tx,
        &NewUser {
            email,
            display_name: display.as_str().to_owned(),
            instance_admin: false,
            email_verified: false,
        },
    )
    .await
    {
        Ok(u) => u,
        Err(e) if e.unique_violation().is_some() => return Ok(accepted(outcome)),
        Err(e) => return Err(e.into()),
    };
    db::set_password_hash(&mut *tx, user.id, &hash).await?;
    audit::record(
        &mut tx,
        &auth::user_principal(user.id),
        &user.email,
        &meta,
        AuditEntry::new(
            "auth.sign_up",
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        )
        .metadata(json!({"method": "password", "invite": has_invite})),
    )
    .await?;
    if mail_ready {
        send_verification(&state, &mut tx, &user).await?;
    }
    if let (true, Some(token)) = (has_invite, req.invite_token.as_deref()) {
        crate::tenancy::accept_invite(&mut tx, token, &user, &meta).await?;
    }
    if must_verify {
        db::set_must_verify_email(&mut *tx, user.id, true).await?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(accepted(outcome))
}

/// For a sign-up with an address that already has an account: the
/// writes a new account causes (user, password hash, audit record,
/// verification token and mail), for a throwaway address inside a
/// savepoint that is then rolled back. Nothing of it remains and no mail
/// is sent; the response just takes as long as a real sign-up, so its
/// timing does not tell that the address is registered. (Accepting an
/// invite is not rehearsed: an invite names its address already.)
async fn rehearse_signup(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    display: &str,
    hash: &str,
    mail_ready: bool,
    must_verify: bool,
    meta: &RequestMeta,
) -> Result<(), ApiError> {
    use sqlx::Connection as _;
    let mut sp = (**tx).begin().await.map_err(db_err)?;
    let user = tenancy::create_user(
        &mut *sp,
        &NewUser {
            email: format!(
                "signup-rehearsal-{}@kubeify.invalid",
                Uuid::now_v7().simple()
            ),
            display_name: display.to_owned(),
            instance_admin: false,
            email_verified: false,
        },
    )
    .await?;
    db::set_password_hash(&mut *sp, user.id, hash).await?;
    audit::record(
        &mut sp,
        &auth::user_principal(user.id),
        &user.email,
        meta,
        AuditEntry::new(
            "auth.sign_up",
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        )
        .metadata(json!({"method": "password", "invite": false})),
    )
    .await?;
    if mail_ready {
        send_verification(state, &mut sp, &user).await?;
    }
    if must_verify {
        db::set_must_verify_email(&mut *sp, user.id, true).await?;
    }
    sp.rollback().await.map_err(db_err)?;
    Ok(())
}

/// A single-use token from an emailed link.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenRequest {
    /// The token from the link's fragment (`#token=...`).
    #[schema(value_type = String, format = Password)]
    pub token: SecretString,
}

/// Status reply.
#[derive(Debug, Serialize, ToSchema)]
pub struct StatusReply {
    /// What happened.
    pub status: String,
}

/// Confirms an email address from the emailed link.
#[utoipa::path(
    post, path = "/api/v1/auth/email/verify", tag = "auth", operation_id = "verifyEmail",
    request_body = TokenRequest,
    responses(
        (status = 200, description = "Verified (`status: verified`).", body = StatusReply),
        (status = 412, description = "Invalid or expired link (`reason: token_invalid`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn verify_email(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<TokenRequest>,
) -> Result<Json<StatusReply>, ApiError> {
    if !tokens::has_shape(req.token.expose(), tokens::EMAIL_VERIFICATION) {
        return Err(invalid_token("verification"));
    }
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let t = db::consume_user_token(
        &mut *tx,
        UserTokenPurpose::EmailVerification,
        &tokens::hash(req.token.expose()),
    )
    .await?
    .ok_or_else(|| invalid_token("verification"))?;
    let user = tenancy::get_user(&mut *tx, t.user_id)
        .await?
        .ok_or_else(|| invalid_token("verification"))?;
    // The address may have changed since the link was sent.
    if !t
        .email
        .as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case(&user.email))
    {
        return Err(invalid_token("verification"));
    }
    tenancy::mark_email_verified(&mut *tx, user.id).await?;
    db::set_must_verify_email(&mut *tx, user.id, false).await?;
    audit::record(
        &mut tx,
        &auth::user_principal(user.id),
        &user.email,
        &meta,
        AuditEntry::new(
            "auth.email_verified",
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        ),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(StatusReply {
        status: "verified".to_owned(),
    }))
}

/// An email address.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailRequest {
    /// Email.
    pub email: String,
}

/// Re-sends the verification email. Always `202` (never reveals whether
/// the account exists, neither by the answer nor by its timing: the mail
/// is prepared by a queued job). At most 5 per address and 30 per client
/// network per hour; requests beyond that are answered the same but send
/// nothing.
#[utoipa::path(
    post, path = "/api/v1/auth/email/resend", tag = "auth", operation_id = "resendVerification",
    request_body = EmailRequest,
    responses((status = 202, description = "Sent if the account exists and is unverified.", body = Accepted)),
)]
pub async fn resend_verification(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<EmailRequest>,
) -> Result<Response, ApiError> {
    queue_account_mail(&state, &meta, AccountMail::Verification, &req.email).await
}

/// Queues an account mail ([`AccountMailJob`]) within the send limits.
/// The same work for every address, so neither the answer nor its timing
/// tells whether an account exists: the job looks the account up, issues
/// the token and queues the mail.
async fn queue_account_mail(
    state: &AppState,
    meta: &RequestMeta,
    mail: AccountMail,
    email: &str,
) -> Result<Response, ApiError> {
    let email = email.trim();
    // Nothing that long is an address (RFC 5321 caps a path at 256).
    if email.is_empty() || email.len() > 320 {
        return Ok(accepted("sent_if_applicable"));
    }
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let Some(slot) = throttle::reserve_send(&mut tx, mail.send_kind(), email, meta.ip).await?
    else {
        return Ok(accepted("sent_if_applicable"));
    };
    state
        .queue
        .enqueue_in(
            &mut tx,
            &AccountMailJob {
                mail,
                email: email.to_owned(),
                ip: meta.ip,
                user_agent: meta.user_agent.clone(),
                request_id: meta.request_id.clone(),
            },
            kubeify_db::queue::EnqueueOptions::new(),
        )
        .await?;
    // The client network is counted now; the address once the job has
    // queued a mail.
    slot.count(&mut tx, false).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(accepted("sent_if_applicable"))
}

/// Emails a password reset link. Always `202`, and the same work for every
/// address (the token and the mail are prepared by a queued job, so the
/// timing does not tell whether the account exists). At most 5 per
/// address and 30 per client network per hour; requests beyond that are
/// answered the same but send nothing.
#[utoipa::path(
    post, path = "/api/v1/auth/password/forgot", tag = "auth", operation_id = "forgotPassword",
    request_body = EmailRequest,
    responses((status = 202, description = "Sent if the account exists.", body = Accepted)),
)]
pub async fn forgot_password(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<EmailRequest>,
) -> Result<Response, ApiError> {
    queue_account_mail(&state, &meta, AccountMail::PasswordReset, &req.email).await
}

/// Choose a new password with a reset token.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResetPasswordRequest {
    /// The token from the link (`#token=kbr_...`) or from `admin reset`.
    #[schema(value_type = String, format = Password)]
    pub token: SecretString,
    /// The new password.
    #[schema(value_type = String, format = Password)]
    pub password: SecretString,
}

/// Sets a new password with a reset token. Signs the user out everywhere,
/// revokes their live API tokens and clears their sign-in lockout; they
/// then sign in normally (second factor included).
#[utoipa::path(
    post, path = "/api/v1/auth/password/reset", tag = "auth", operation_id = "resetPassword",
    request_body = ResetPasswordRequest,
    responses(
        (status = 200, description = "Password changed (`status: password_reset`).", body = StatusReply),
        (status = 412, description = "Invalid or expired link (`reason: token_invalid`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Password policy.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reset_password(
    State(state): State<AppState>,
    meta: RequestMeta,
    ApiJson(req): ApiJson<ResetPasswordRequest>,
) -> Result<Json<StatusReply>, ApiError> {
    if !tokens::has_shape(req.token.expose(), tokens::PASSWORD_RESET) {
        return Err(invalid_token("password reset"));
    }
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let t = db::consume_user_token(
        &mut *tx,
        UserTokenPurpose::PasswordReset,
        &tokens::hash(req.token.expose()),
    )
    .await?
    .ok_or_else(|| invalid_token("password reset"))?;
    let user = tenancy::get_user(&mut *tx, t.user_id)
        .await?
        .filter(|u| u.status == UserStatus::Active)
        .ok_or_else(|| invalid_token("password reset"))?;
    // A policy failure rolls back, so the link stays usable.
    let mut fields = Fields::default();
    check_password_policy(&mut fields, &req.password, &user.email);
    fields.finish()?;
    let hash = state.auth.hasher.hash(&req.password).await?;
    db::set_password_hash(&mut *tx, user.id, &hash).await?;
    let revoked = db::revoke_user_sessions(&mut *tx, user.id, None, "password_reset").await?;
    // Whoever triggered the reset may not have created the account's API
    // tokens; a recovered account starts without them.
    let tokens_revoked = db::revoke_user_api_tokens(&mut *tx, user.id).await?;
    db::clear_key(&mut *tx, &throttle::account_key(&user.email)).await?;
    audit::record(
        &mut tx,
        &auth::user_principal(user.id),
        &user.email,
        &meta,
        AuditEntry::new(
            "auth.password_reset",
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        )
        .metadata(json!({"sessions_revoked": revoked, "tokens_revoked": tokens_revoked})),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(StatusReply {
        status: "password_reset".to_owned(),
    }))
}

// ------------------------------------------------------------------ OAuth

/// Start an OAuth/OIDC flow.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthStartRequest {
    /// `login` (default) or `link` (needs a signed-in session).
    #[serde(default)]
    pub mode: Option<FlowMode>,
    /// Invite token for sign-up through the provider.
    #[serde(default)]
    pub invite_token: Option<String>,
    /// In-app path to return to (`/...`); default `/`.
    #[serde(default)]
    pub return_to: Option<String>,
    /// `link` only — re-authentication: the current password (not needed
    /// within 10 minutes of signing in).
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub current_password: Option<SecretString>,
    /// `link` only — re-authentication: a current TOTP code.
    #[serde(default)]
    pub totp_code: Option<String>,
    /// `link` only — re-authentication: a passkey assertion (start with
    /// `POST /me/reauth/passkey`).
    #[serde(default)]
    pub passkey: Option<login::PasskeyProof>,
}

/// Where to send the browser.
#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthStartResponse {
    /// Set `window.location` to this URL.
    pub authorize_url: String,
}

/// Starts sign-in (or linking) with a provider. Sets a short-lived
/// browser-binding cookie; the browser must then navigate to
/// `authorize_url`. Linking adds a sign-in method, so it needs a session
/// and re-authentication (current password or TOTP code, or a sign-in
/// within the last 10 minutes), and only that session can complete it.
#[utoipa::path(
    post, path = "/api/v1/auth/oauth/{slug}/start", tag = "auth", operation_id = "oauthStart",
    params(("slug" = String, Path, description = "Provider slug.")),
    request_body = OAuthStartRequest,
    responses(
        (status = 200, description = "Authorization URL.", body = OAuthStartResponse),
        (status = 401, description = "`link` without a session.", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "`link`: re-authentication failed or required.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or disabled provider.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Provider unreachable (`reason: oauth_failed`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn oauth_start(
    State(state): State<AppState>,
    MaybeSession(session): MaybeSession,
    meta: RequestMeta,
    ApiPath(slug): ApiPath<String>,
    ApiJson(req): ApiJson<OAuthStartRequest>,
) -> Result<Response, ApiError> {
    let p = oauth::load(&state, &slug)
        .await?
        .filter(|p| p.row.enabled)
        .ok_or_else(|| CoreError::NotFound {
            kind: "sign-in provider",
            id: slug.clone(),
        })?;
    let mode = req.mode.unwrap_or(FlowMode::Login);
    let link = match mode {
        FlowMode::Login => None,
        FlowMode::Link => {
            let session = session.ok_or(CoreError::Unauthenticated)?;
            let user = tenancy::get_user(&state.pool, session.user_id)
                .await?
                .filter(|u| u.status == UserStatus::Active)
                .ok_or(CoreError::Unauthenticated)?;
            login::reauthenticate(
                &state,
                &user,
                &session,
                &Reauth {
                    current_password: req.current_password.clone(),
                    totp_code: req.totp_code.clone(),
                    passkey: req.passkey.clone(),
                },
                &meta,
            )
            .await?;
            Some(session)
        }
    };
    let started = oauth::start(
        &state,
        &p,
        mode,
        link.as_ref(),
        req.invite_token.as_deref(),
        req.return_to.as_deref(),
    )
    .await?;
    Ok((
        auth::SetCookies::default().with(started.binding_cookie),
        Json(OAuthStartResponse {
            authorize_url: started.authorize_url,
        }),
    )
        .into_response())
}

/// The provider's redirect parameters.
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    /// Authorization code.
    pub code: Option<String>,
    /// Our state.
    pub state: Option<String>,
    /// Provider error.
    pub error: Option<String>,
    /// The provider's explanation of the error (only logged).
    pub error_description: Option<String>,
}

fn with_param(path: &str, key: &str, value: &str) -> String {
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}{key}={value}")
}

/// The provider redirects the browser here. Answers with a `303` redirect
/// into the dashboard: the return path (signed in or linked, with
/// `?linked=<slug>`), `/login/mfa#mfa_token=...&methods=...` (second
/// factor), or `/login?error=<reason>`.
#[utoipa::path(
    get, path = "/api/v1/auth/oauth/{slug}/callback", tag = "auth", operation_id = "oauthCallback",
    params(
        ("slug" = String, Path, description = "Provider slug."),
        ("code" = Option<String>, Query, description = "Authorization code."),
        ("state" = Option<String>, Query, description = "Flow state."),
        ("error" = Option<String>, Query, description = "Provider error."),
        ("error_description" = Option<String>, Query, description = "The provider's explanation of the error (logged for administrators, never shown)."),
    ),
    responses((status = 303, description = "Redirect into the dashboard.")),
)]
pub async fn oauth_callback(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    MaybeSession(session): MaybeSession,
    ApiPath(slug): ApiPath<String>,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    let binding = cookies::read(&headers, state.auth.cookies.oauth);
    let redirected = oauth::Redirected {
        code: q.code,
        state: q.state,
        error: q.error,
        error_description: q.error_description,
        binding_cookie: binding,
    };
    let (back, mode, outcome) =
        oauth::callback(&state, &slug, redirected, session.as_ref(), &meta).await?;
    let clear = cookies::set_cookie(
        state.auth.cookies.oauth,
        "",
        true,
        None,
        state.auth.insecure_cookies,
    );
    let response = match outcome {
        Callback::SignedIn(s) => {
            (s.cookies(&state).with(clear), Redirect::to(&back)).into_response()
        }
        Callback::Mfa(m) => {
            let methods: Vec<String> = m
                .methods
                .iter()
                .filter_map(|x| serde_json::to_value(x).ok())
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            (
                auth::SetCookies::default().with(clear),
                Redirect::to(&format!(
                    "{}#mfa_token={}&methods={}",
                    paths::LOGIN_MFA,
                    m.mfa_token.expose(),
                    methods.join(",")
                )),
            )
                .into_response()
        }
        Callback::Linked { cookies } => (
            cookies.unwrap_or_default().with(clear),
            Redirect::to(&with_param(&back, "linked", &slug)),
        )
            .into_response(),
        Callback::Error(reason) => {
            let to = match mode {
                FlowMode::Link => with_param(&back, "error", reason),
                FlowMode::Login => with_param(paths::LOGIN, "error", reason),
            };
            (auth::SetCookies::default().with(clear), Redirect::to(&to)).into_response()
        }
    };
    Ok(response)
}

/// Field error helper (used by account routes).
#[must_use]
pub fn field_error(field: &str, code: &str, message: &str) -> FieldError {
    FieldError {
        field: field.to_owned(),
        code: code.to_owned(),
        message: message.to_owned(),
    }
}
