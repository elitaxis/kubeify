//! Authentication: who is calling, proven by a session cookie or an API
//! token, plus every flow that establishes one (first-admin setup,
//! password, TOTP, recovery codes, passkeys, OAuth/OIDC) and the account
//! security features around them.
//!
//! The only output towards the rest of the server is the hand-off
//! contract of `docs/architecture.md`: [`session::layer`] inserts exactly
//! one [`kubeify_core::authz::Identity`] into the request extensions;
//! [`crate::actor::Caller`] does the rest.
//!
//! - [`tokens`]: opaque random tokens and their hashes.
//! - [`cookies`]: cookie names/flags and the CSRF token.
//! - [`password`]: argon2id hashing and the password policy.
//! - [`totp`]: RFC 6238 codes and recovery codes.
//! - [`throttle`]: per-account and per-network lockout, brute-force alerts.
//! - [`session`]: the authentication middleware and issuing sessions.
//! - [`passkey`]: WebAuthn relying-party configuration.
//! - [`oauth`]: OAuth 2.0 / OpenID Connect sign-in providers.
//! - [`oauth_server`]: Kubeify as the OAuth 2.1 server of its MCP endpoint.
//! - [`setup`]: first-admin setup with the installer's one-time token.
//! - [`recovery`]: `kubeify-server admin reset`.

pub mod account_mail;
pub mod cookies;
pub mod live;
pub mod login;
pub mod oauth;
pub mod oauth_server;
pub mod passkey;
pub mod password;
pub mod recovery;
pub mod session;
pub mod setup;
pub mod throttle;
pub mod tokens;
pub mod totp;

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use http::HeaderValue;
use kubeify_core::authz::{Identity, Principal};
use kubeify_core::{Error as CoreError, UserId};
use kubeify_db::tenancy::User;
use sqlx::PgConnection;

use crate::config::Config;
use crate::error::ApiError;
use crate::http::rate_limit::RateLimiter;
use crate::mail::{MailError, Template};
use crate::metrics::Metrics;
use crate::state::AppState;

pub use session::{IssuedSession, SessionContext};

/// Dashboard paths used in emails and redirects (the web app serves them).
pub mod paths {
    /// Sign-in page (`?error=<code>` after a failed OAuth sign-in).
    pub const LOGIN: &str = "/login";
    /// Second-factor step (`#mfa_token=...` after an OAuth sign-in).
    pub const LOGIN_MFA: &str = "/login/mfa";
    /// Password reset (`#token=kbr_...`).
    pub const RESET_PASSWORD: &str = "/reset-password";
    /// Email verification (`#token=kbv_...`).
    pub const VERIFY_EMAIL: &str = "/verify-email";
    /// Account security (password, two-factor, passkeys, linked identities).
    pub const SECURITY: &str = "/account/security";
    /// Active sessions.
    pub const SESSIONS: &str = "/account/sessions";
    /// API tokens.
    pub const TOKENS: &str = "/account/tokens";
}

/// Registers the account mail job ([`account_mail::AccountMailJob`]).
///
/// # Errors
///
/// Duplicate registration.
pub fn register(
    registry: &mut kubeify_db::queue::JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), kubeify_db::DbError> {
    registry.register(crate::jobs::Instrumented::new(
        account_mail::AccountMailHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Validity of password reset links.
pub const RESET_TTL: Duration = Duration::from_secs(3600);
/// Validity of email verification links.
pub const VERIFY_TTL: Duration = Duration::from_secs(24 * 3600);
/// Validity of a pending second-factor step, passkey or OAuth ceremony.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(10 * 60);
/// Failed attempts allowed on one second-factor challenge.
pub const MAX_CHALLENGE_ATTEMPTS: i32 = 5;
/// How recent a sign-in must be to stand in for re-authentication.
pub const FRESH_SESSION: Duration = Duration::from_secs(10 * 60);

/// A `reqwest` client for talking to identity providers: no redirects
/// (OAuth endpoints never need them, and following them invites SSRF),
/// bounded time.
fn provider_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .user_agent(concat!("Kubeify/", env!("CARGO_PKG_VERSION")))
        .build()
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "cannot build the identity-provider HTTP client");
            reqwest::Client::new()
        })
}

/// Authentication state shared by handlers (cheap to clone).
#[derive(Debug, Clone)]
pub struct Auth {
    /// Password hashing.
    pub hasher: password::PasswordHasher,
    /// WebAuthn relying party (None: passkeys unavailable, see `passkeys_unavailable`).
    pub webauthn: Option<passkey::RelyingParty>,
    /// Why passkeys are unavailable, if they are.
    pub passkeys_unavailable: Option<String>,
    /// Stricter limiter for sign-in, sign-up, setup and recovery routes.
    pub limiter: Option<RateLimiter>,
    /// HTTP client for identity providers.
    pub http: reqwest::Client,
    /// Cookie names.
    pub cookies: cookies::CookieNames,
    /// Plain-HTTP development cookies.
    pub insecure_cookies: bool,
    /// Lockout policy.
    pub throttle: throttle::Throttle,
}

impl Auth {
    /// Builds the authentication state from configuration.
    #[must_use]
    pub fn new(
        config: &Config,
        metrics: Arc<Metrics>,
        cloudflare: crate::http::rate_limit::CloudflareTrust,
    ) -> Self {
        let cfg = &config.auth;
        let (webauthn, passkeys_unavailable) = match passkey::RelyingParty::from_config(config) {
            Ok(rp) => (Some(rp), None),
            Err(reason) => {
                tracing::info!(%reason, "passkeys are unavailable");
                (None, Some(reason))
            }
        };
        let limiter = config.server.rate_limit.enabled.then(|| {
            RateLimiter::per_minute(
                NonZeroU32::new(cfg.rate_limit_per_minute).unwrap_or(NonZeroU32::MIN),
                NonZeroU32::new(cfg.rate_limit_burst).unwrap_or(NonZeroU32::MIN),
                config.server.rate_limit.trusted_proxies.clone(),
                metrics,
            )
            .with_cloudflare(cloudflare)
        });
        Self {
            hasher: password::PasswordHasher::new(cfg),
            webauthn,
            passkeys_unavailable,
            limiter,
            http: provider_http_client(),
            cookies: cookies::names(cfg.insecure_cookies),
            insecure_cookies: cfg.insecure_cookies,
            throttle: throttle::Throttle::from_config(cfg),
        }
    }
}

/// An absolute dashboard link (the effective public URL + `path`: the
/// panel domain once one is set, see [`crate::public_url`]), or the bare
/// path when there is no public URL.
#[must_use]
pub fn link(state: &AppState, path: &str) -> String {
    format!("{}{path}", state.public_base_url().unwrap_or_default())
}

/// The audit principal for a user.
#[must_use]
pub fn user_principal(user: UserId) -> Principal {
    Principal::Identity(Identity::User { user_id: user })
}

/// Adds a machine-readable `reason` to a problem (the `code` stays one of
/// the stable error codes).
#[must_use]
pub fn with_reason(err: impl Into<ApiError>, reason: &str) -> ApiError {
    err.into()
        .with_extension("reason", serde_json::Value::String(reason.to_owned()))
}

/// The generic sign-in failure: never says whether the account exists,
/// the password was wrong or the account is disabled.
#[must_use]
pub fn invalid_credentials() -> ApiError {
    with_reason(
        ApiError::new(
            kubeify_core::ErrorCode::Unauthenticated,
            "The email address or password is incorrect.",
        ),
        "invalid_credentials",
    )
}

/// Queues a security/notification mail in the caller's transaction.
/// Missing mail configuration (or no master key) is not an error: the
/// message is skipped. Database errors propagate (the transaction is
/// unusable then).
pub async fn notify(
    state: &AppState,
    conn: &mut PgConnection,
    to: &str,
    template: &Template,
) -> Result<bool, ApiError> {
    match state.mail.enqueue(conn, to, template).await {
        Ok(_) => Ok(true),
        Err(MailError::NotConfigured | MailError::Crypto(_) | MailError::Invalid(_)) => {
            tracing::debug!(template = template.name(), "mail skipped (not configured)");
            Ok(false)
        }
        Err(MailError::Db(e)) => Err(e.into()),
        Err(e) => Err(CoreError::from(e).into()),
    }
}

/// Human-readable time for emails (RFC 3339, UTC).
#[must_use]
pub fn when_now() -> String {
    time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// Display of a duration in emails (`1 hour`, `24 hours`).
#[must_use]
pub fn human_duration(d: Duration) -> String {
    let h = d.as_secs() / 3600;
    match h {
        0 => format!("{} minutes", d.as_secs() / 60),
        1 => "1 hour".to_owned(),
        n => format!("{n} hours"),
    }
}

/// `Set-Cookie` header values attached to a response.
#[derive(Debug, Default)]
pub struct SetCookies(pub Vec<HeaderValue>);

impl SetCookies {
    /// Adds one.
    #[must_use]
    pub fn with(mut self, v: HeaderValue) -> Self {
        self.0.push(v);
        self
    }
}

impl axum::response::IntoResponseParts for SetCookies {
    type Error = std::convert::Infallible;

    fn into_response_parts(
        self,
        mut res: axum::response::ResponseParts,
    ) -> Result<axum::response::ResponseParts, Self::Error> {
        for v in self.0 {
            res.headers_mut().append(http::header::SET_COOKIE, v);
        }
        Ok(res)
    }
}

/// The user, or a generic failure.
pub async fn load_active_user(state: &AppState, id: UserId) -> Result<Option<User>, ApiError> {
    Ok(kubeify_db::tenancy::get_user(&state.pool, id)
        .await?
        .filter(|u| u.status == kubeify_db::tenancy::UserStatus::Active))
}
