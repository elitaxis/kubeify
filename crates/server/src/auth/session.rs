//! The authentication middleware and session issuing.
//!
//! [`layer`] runs on every `/api` route and implements the hand-off
//! contract (`docs/architecture.md`): it inserts exactly one
//! [`Identity`] into the request extensions when a credential checks out.
//!
//! 1. **Cross-origin writes**: an unsafe request (anything but
//!    `GET`/`HEAD`/`OPTIONS`) whose `Origin` header is present and not the
//!    dashboard's origin is refused (`403`, reason `cross_origin`). This
//!    protects unauthenticated endpoints (sign-in, setup) from login CSRF;
//!    non-browser clients send no `Origin`.
//! 2. **`Authorization: Bearer kbt_...`**: an API token. Valid →
//!    [`Identity::ApiToken`] with the token's scopes; present but invalid,
//!    expired or revoked → `401` (reason `invalid_token`). OAuth access
//!    tokens (`kba_...`) are refused the same way: they are for the MCP
//!    endpoint only (`super::oauth_server::authenticate_mcp`).
//! 3. **Session cookie**: valid → [`Identity::User`] plus a
//!    [`SessionContext`]. Unsafe requests must carry the session's CSRF
//!    token in `X-CSRF-Token` (`403`, reason `csrf`). Activity slides the
//!    idle expiry (written at most once a minute). An unknown or expired
//!    cookie is ignored (the request proceeds unauthenticated).
//! 4. **Mandatory two-factor**: when the instance requires it and the user
//!    has neither TOTP nor a passkey, only the sign-in, session and
//!    two-factor enrollment routes are allowed (`403`, reason
//!    `two_factor_setup_required`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, header};
use kubeify_core::authz::{
    Identity, InstancePermission, InstanceScopes, PermissionSet, TokenScopes,
};
use kubeify_core::{ErrorCode, SecretString, SessionId, UserId};
use kubeify_db::auth::{self as db, NewSession};
use kubeify_db::tenancy::User;
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;

use super::cookies::{self, set_cookie};
use super::tokens;
use crate::actor::{Caller, RequestMeta};
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::error::ApiError;
use crate::http::origin;
use crate::http::rate_limit::client_ip_behind;
use crate::mail::Template;
use crate::state::AppState;

/// The signed-in session of a request (request extension).
#[derive(Debug, Clone)]
pub struct SessionContext {
    /// Session.
    pub id: SessionId,
    /// User.
    pub user_id: UserId,
    /// Sign-in time.
    pub created_at: OffsetDateTime,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
    /// The CSRF token of this session.
    pub csrf_token: String,
    /// The instance requires 2FA and the user has none yet.
    pub two_factor_setup_required: bool,
}

impl SessionContext {
    /// Whether the sign-in is recent enough to stand in for
    /// re-authentication.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        OffsetDateTime::now_utc() - self.created_at
            < time::Duration::try_from(super::FRESH_SESSION).unwrap_or(time::Duration::ZERO)
    }
}

/// Paths reachable while two-factor enrollment is mandatory but missing.
fn allowed_without_two_factor(path: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "/api/v1/auth/",
        "/api/v1/me/totp",
        "/api/v1/me/passkeys",
        "/api/v1/me/recovery-codes",
        "/api/v1/me/sessions",
    ];
    matches!(
        path,
        "/api/v1/me" | "/api/v1/version" | "/api/v1/health" | "/api/v1/ready" | "/api/v1/setup"
    ) || PREFIXES.iter().any(|p| path.starts_with(p))
}

fn reject(code: ErrorCode, detail: &str, reason: &str) -> Response {
    super::with_reason(ApiError::new(code, detail), reason).into_response()
}

/// The client's address (through trusted proxies).
pub(crate) fn peer_ip(req: &Request, state: &AppState) -> Option<IpAddr> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())?;
    let ip = client_ip_behind(
        peer,
        req.headers(),
        &state.config.server.rate_limit.trusted_proxies,
        &state.cloudflare_trust,
    );
    (ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED)).then_some(ip)
}

/// The `Authorization: Bearer` credential; `Some(Err)` for a header that is
/// not one.
pub(crate) fn bearer(headers: &HeaderMap) -> Option<Result<String, ()>> {
    let v = headers.get(header::AUTHORIZATION)?;
    let parsed = v
        .to_str()
        .ok()
        .and_then(|s| {
            let (scheme, token) = s.trim().split_once(' ')?;
            scheme
                .eq_ignore_ascii_case("bearer")
                .then(|| token.trim().to_owned())
        })
        .ok_or(());
    Some(parsed)
}

/// Parses stored scope strings (unknown ones, written by a newer release,
/// grant nothing).
#[must_use]
pub fn token_scopes(permissions: &[String], instance: &[String]) -> TokenScopes {
    let (permissions, _) = PermissionSet::parse_lenient(permissions);
    let instance = instance
        .iter()
        .filter_map(|s| s.parse::<InstancePermission>().ok())
        .fold(InstanceScopes::NONE, InstanceScopes::with);
    TokenScopes {
        permissions,
        instance,
        resource: None,
    }
}

/// Why a token does not authenticate a request.
#[derive(Debug)]
pub(crate) enum TokenRefusal {
    /// Unknown, expired or revoked, or the user is not active.
    Invalid,
    /// Two-factor authentication is mandatory and the user has none
    /// (applies to tokens too: they work again once the user enrolls).
    TwoFactor,
    /// The check itself failed.
    Failed(ApiError),
}

impl From<kubeify_db::DbError> for TokenRefusal {
    fn from(e: kubeify_db::DbError) -> Self {
        Self::Failed(e.into())
    }
}

impl TokenRefusal {
    /// The refusal as a problem response.
    pub(crate) fn into_response(self) -> Response {
        match self {
            Self::Invalid => reject(
                ErrorCode::Unauthenticated,
                "The API token is invalid, expired or revoked.",
                "invalid_token",
            ),
            Self::TwoFactor => reject(
                ErrorCode::PermissionDenied,
                "This Kubeify requires two-factor authentication. The token owner must add an authenticator app or passkey before using the token.",
                "two_factor_setup_required",
            ),
            Self::Failed(e) => e.into_response(),
        }
    }
}

/// Authenticates an API token (`kbt_...`): the caller it stands for.
pub(crate) async fn authenticate_api_token(
    state: &AppState,
    token: &str,
    ip: Option<IpAddr>,
) -> Result<Identity, TokenRefusal> {
    if !tokens::has_shape(token, tokens::API_TOKEN) {
        return Err(TokenRefusal::Invalid);
    }
    let row = db::lookup_api_token(&state.pool, &tokens::hash(token))
        .await?
        .ok_or(TokenRefusal::Invalid)?;
    admit_token(state, &row, ip).await
}

/// The rules every looked-up (live) token row passes, an API token's own
/// and the one behind an OAuth access token: mandatory two-factor, then the
/// use is recorded.
pub(crate) async fn admit_token(
    state: &AppState,
    row: &db::ApiTokenRow,
    ip: Option<IpAddr>,
) -> Result<Identity, TokenRefusal> {
    if db::two_factor_setup_required(&state.pool, row.user_id).await? {
        return Err(TokenRefusal::TwoFactor);
    }
    // At most one write a minute (the statement checks again).
    let recent = row
        .last_used_at
        .is_some_and(|t| OffsetDateTime::now_utc() - t < time::Duration::MINUTE);
    if !recent && let Err(e) = db::api_token_used(&state.pool, row.id, ip).await {
        tracing::warn!(error = %e, "cannot record API token use");
    }
    Ok(Identity::ApiToken {
        token_id: row.id,
        user_id: row.user_id,
        scopes: TokenScopes {
            resource: row.resource_id,
            ..token_scopes(&row.permissions, &row.instance_permissions)
        },
    })
}

/// The authentication middleware (see module docs).
pub async fn layer(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if unsafe_method
        && !origin::allowed(
            req.headers(),
            state.config.server.public_base_url.as_deref(),
            state.auth.insecure_cookies,
        )
    {
        return reject(
            ErrorCode::PermissionDenied,
            "Cross-origin requests are not accepted.",
            "cross_origin",
        );
    }
    let ip = peer_ip(&req, &state);

    if let Some(parsed) = bearer(req.headers()) {
        let authenticated = match parsed {
            Ok(token) => authenticate_api_token(&state, &token, ip).await,
            Err(()) => Err(TokenRefusal::Invalid),
        };
        return match authenticated {
            Ok(identity) => {
                req.extensions_mut().insert(identity);
                next.run(req).await
            }
            Err(refusal) => refusal.into_response(),
        };
    }

    if let Some(token) = cookies::read(req.headers(), state.auth.cookies.session)
        && tokens::has_shape(&token, tokens::SESSION)
    {
        let found = match db::lookup_session(&state.pool, &tokens::hash(&token)).await {
            Ok(found) => found,
            Err(e) => return ApiError::from(e).into_response(),
        };
        if let Some(s) = found {
            if unsafe_method && !cookies::csrf_matches(req.headers(), &token) {
                return reject(
                    ErrorCode::PermissionDenied,
                    "Missing or invalid CSRF token: send the value of the CSRF cookie in the X-CSRF-Token header.",
                    "csrf",
                );
            }
            let now = OffsetDateTime::now_utc();
            if now - s.last_seen_at > time::Duration::MINUTE {
                let idle = now + state.config.auth.session_idle_timeout;
                if let Err(e) = db::touch_session(&state.pool, s.id, idle, ip).await {
                    tracing::warn!(error = %e, "cannot record session activity");
                }
            }
            let ctx = SessionContext {
                id: s.id,
                user_id: s.user_id,
                created_at: s.created_at,
                expires_at: s.expires_at,
                csrf_token: cookies::csrf_token(&token),
                two_factor_setup_required: s.require_two_factor && !s.has_two_factor,
            };
            if ctx.two_factor_setup_required && !allowed_without_two_factor(req.uri().path()) {
                return reject(
                    ErrorCode::PermissionDenied,
                    "This Kubeify requires two-factor authentication. Add an authenticator app or a passkey.",
                    "two_factor_setup_required",
                );
            }
            req.extensions_mut()
                .insert(Identity::User { user_id: s.user_id });
            req.extensions_mut().insert(ctx);
        }
    }
    next.run(req).await
}

/// The current session, if the request is signed in with a cookie.
#[derive(Debug, Clone)]
pub struct MaybeSession(pub Option<SessionContext>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeSession {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<SessionContext>().cloned()))
    }
}

/// A caller signed in with a browser session (account-security routes:
/// API tokens cannot manage credentials, sessions or other tokens).
#[derive(Debug, Clone)]
pub struct SessionCaller {
    /// The caller.
    pub caller: Caller,
    /// The session.
    pub session: SessionContext,
}

impl FromRequestParts<AppState> for SessionCaller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let caller = Caller::from_request_parts(parts, state).await?;
        let session = parts.extensions.get::<SessionContext>().cloned().ok_or_else(|| {
            super::with_reason(
                ApiError::new(
                    ErrorCode::PermissionDenied,
                    "This endpoint is only available to a signed-in browser session, not to API tokens.",
                ),
                "session_required",
            )
        })?;
        Ok(Self { caller, session })
    }
}

/// A session just issued: the token goes into the cookie, once.
#[derive(Debug)]
pub struct IssuedSession {
    /// Session ID.
    pub id: SessionId,
    /// The signed-in user.
    pub user_id: UserId,
    /// The cookie token.
    pub token: SecretString,
    /// The CSRF token.
    pub csrf_token: String,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
}

impl IssuedSession {
    /// The `Set-Cookie` values (session + CSRF).
    #[must_use]
    pub fn cookies(&self, state: &AppState) -> super::SetCookies {
        let auth = &state.auth;
        let age = (self.expires_at - OffsetDateTime::now_utc())
            .try_into()
            .unwrap_or(std::time::Duration::ZERO);
        super::SetCookies::default()
            .with(set_cookie(
                auth.cookies.session,
                self.token.expose(),
                true,
                Some(age),
                auth.insecure_cookies,
            ))
            .with(set_cookie(
                auth.cookies.csrf,
                &self.csrf_token,
                false,
                Some(age),
                auth.insecure_cookies,
            ))
    }
}

/// `Set-Cookie` values that delete the session and CSRF cookies.
#[must_use]
pub fn clear_cookies(state: &AppState) -> super::SetCookies {
    let auth = &state.auth;
    super::SetCookies::default()
        .with(set_cookie(
            auth.cookies.session,
            "",
            true,
            None,
            auth.insecure_cookies,
        ))
        .with(set_cookie(
            auth.cookies.csrf,
            "",
            false,
            None,
            auth.insecure_cookies,
        ))
}

/// Creates a session for `user` on `conn` (the caller's transaction),
/// audits the sign-in (`auth.sign_in` with the methods used) and queues a
/// new-device notice.
pub async fn start(
    state: &AppState,
    conn: &mut PgConnection,
    user: &User,
    methods: &[String],
    meta: &RequestMeta,
) -> Result<IssuedSession, ApiError> {
    let (token, hash) = tokens::generate(tokens::SESSION)?;
    let now = OffsetDateTime::now_utc();
    let cfg = &state.config.auth;
    let expires_at = now + cfg.session_lifetime;
    let idle_expires_at = (now + cfg.session_idle_timeout).min(expires_at);
    let (known_device, had_session) =
        db::known_device(&mut *conn, user.id, meta.ip, meta.user_agent.as_deref()).await?;
    let id = db::create_session(
        &mut *conn,
        &NewSession {
            user_id: user.id,
            token_hash: &hash,
            auth_methods: methods,
            ip: meta.ip,
            user_agent: meta.user_agent.as_deref(),
            idle_expires_at,
            expires_at,
        },
    )
    .await?;
    audit::record(
        conn,
        &super::user_principal(user.id),
        &user.email,
        meta,
        AuditEntry::new(
            "auth.sign_in",
            AuditTarget::instance("session", Some(id.to_string()), &user.email),
        )
        .metadata(json!({"methods": methods, "new_device": !known_device})),
    )
    .await?;
    if had_session && !known_device {
        crate::notify::emit(
            &mut *conn,
            crate::notify::sources::security(
                "security.new_sign_in",
                user.id.as_uuid(),
                &user.email,
                "New sign-in",
                &format!(
                    "Signed in from {} ({}).",
                    meta.ip
                        .map_or_else(|| "an unknown address".to_owned(), |ip| ip.to_string()),
                    meta.user_agent.as_deref().unwrap_or("unknown client"),
                ),
                json!({"session_id": id, "ip": meta.ip.map(|ip| ip.to_string())}),
            ),
        )
        .await?;
    }
    if cfg.notify_new_sign_in && had_session && !known_device {
        super::notify(
            state,
            conn,
            &user.email,
            &Template::NewSignIn {
                name: user.display_name.clone(),
                when: super::when_now(),
                ip: meta
                    .ip
                    .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string()),
                user_agent: meta
                    .user_agent
                    .clone()
                    .unwrap_or_else(|| "unknown".to_owned()),
                sessions_url: super::link(state, super::paths::SESSIONS),
            },
        )
        .await?;
    }
    Ok(IssuedSession {
        id,
        user_id: user.id,
        csrf_token: cookies::csrf_token(token.expose()),
        token,
        expires_at,
    })
}

/// Issues a new token for an existing session (after a privilege or
/// credential change), invalidating the old cookie.
pub async fn rotate(
    state: &AppState,
    conn: &mut PgConnection,
    session: &SessionContext,
) -> Result<super::SetCookies, ApiError> {
    let (token, hash) = tokens::generate(tokens::SESSION)?;
    if !db::rotate_session(&mut *conn, session.id, &hash).await? {
        // Revoked (signed out elsewhere) while this request ran: the change
        // must not go through on a session that no longer exists.
        return Err(super::with_reason(
            ApiError::new(
                ErrorCode::Unauthenticated,
                "This session was signed out. Sign in again.",
            ),
            "session_revoked",
        )
        .with_cookies(clear_cookies(state).0));
    }
    Ok(IssuedSession {
        id: session.id,
        user_id: session.user_id,
        csrf_token: cookies::csrf_token(token.expose()),
        token,
        expires_at: session.expires_at,
    }
    .cookies(state))
}

/// Value of a header as `HeaderValue` (for tests and redirects).
#[must_use]
pub fn header_value(s: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_factor_allowlist() {
        for ok in [
            "/api/v1/auth/session",
            "/api/v1/auth/logout",
            "/api/v1/me",
            "/api/v1/me/totp",
            "/api/v1/me/totp/confirm",
            "/api/v1/me/passkeys/options",
        ] {
            assert!(allowed_without_two_factor(ok), "{ok}");
        }
        for no in [
            "/api/v1/orgs",
            "/api/v1/me/tokens",
            "/api/v1/me/permissions",
        ] {
            assert!(!allowed_without_two_factor(no), "{no}");
        }
    }

    #[test]
    fn bearer_parsing() {
        let mut h = HeaderMap::new();
        assert!(bearer(&h).is_none());
        h.insert(header::AUTHORIZATION, "Bearer kbt_abc".parse().unwrap());
        assert_eq!(bearer(&h), Some(Ok("kbt_abc".to_owned())));
        h.insert(header::AUTHORIZATION, "Basic xyz".parse().unwrap());
        assert_eq!(bearer(&h), Some(Err(())));
    }

    #[test]
    fn scopes_ignore_unknown_strings() {
        let s = token_scopes(
            &["project:read".into(), "future:thing".into()],
            &["instance:mail".into(), "instance:nope".into()],
        );
        assert!(
            s.permissions
                .contains(kubeify_core::authz::Permission::ProjectRead)
        );
        assert_eq!(s.permissions.iter().count(), 1);
        assert!(s.instance.contains(InstancePermission::Mail));
        assert_eq!(s.instance.iter().count(), 1);
    }
}
