//! Sign-in with OAuth 2.0 / OpenID Connect providers.
//!
//! | Kind | Protocol | Endpoints |
//! |---|---|---|
//! | `github` | OAuth 2.0 + REST | github.com, or GitHub Enterprise (`base_url`) |
//! | `discord` | OAuth 2.0 + REST | discord.com |
//! | `google` | OIDC | issuer `https://accounts.google.com` |
//! | `gitlab` | OIDC | issuer `https://gitlab.com` or a self-managed `issuer_url` |
//! | `microsoft` | OIDC | issuer `https://login.microsoftonline.com/<tenant>/v2.0` (one tenant) |
//! | `oidc` | OIDC | any issuer by discovery (`issuer_url`) |
//!
//! Every flow is the authorization-code flow with **PKCE (S256)**, a random
//! `state` (only its hash is stored, single use, 10 minutes), a **nonce**
//! checked in the ID token (OIDC), and a browser-binding cookie
//! (`__Host-kubeify_oauth`) so a callback URL cannot be replayed in another
//! browser (login CSRF). ID tokens are verified by `openidconnect`
//! (signature against the issuer's JWKS, issuer, audience, expiry, nonce).
//! The HTTP client follows no redirects.
//!
//! # Linking rules (account takeover prevention)
//!
//! 1. A known identity (provider + subject) signs in its user.
//! 2. `mode=link` from a signed-in session links the identity to that user.
//! 3. Otherwise the provider must report the email as **verified**
//!    (`email_verified`, GitHub's verified emails, Discord's `verified`; or
//!    the provider's `assume_email_verified` setting). Then:
//!    - an existing account with that email is linked **only if its own
//!      email is verified** too, and **never** by a provider with
//!      `assume_email_verified` (its email claim is only as trustworthy as
//!      whoever controls the identity provider); otherwise
//!      `account_exists`: sign in and link from settings;
//!    - else a new account is created if the registration policy allows it
//!      (an invite started with the flow counts).
//!
//! Unverified emails never link and never create accounts. Users with
//! TOTP or passkeys still complete their second factor after a provider
//! sign-in.

use std::future::Future;
use std::pin::Pin;

use base64::Engine as _;
use http::HeaderValue;
use kubeify_core::authz::BuiltinRole;
use kubeify_core::registration::RegistrationPolicy;
use kubeify_core::validate::DisplayName;
use kubeify_core::{
    AuthProviderId, Error as CoreError, ErrorCode, OrgId, SecretString, SessionId, UserId,
};
use kubeify_db::auth::{self as db, NewChallenge, NewIdentity, ProviderRow};
use kubeify_db::tenancy::{self, NewUser, User, UserStatus};
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope as OAuthScope, TokenResponse as _, TokenUrl,
};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata,
};
use openidconnect::{IssuerUrl, Nonce};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::login::{self, SignIn};
use super::session::{self as sessions, SessionContext};
use super::{cookies, paths, tokens};
use crate::actor::RequestMeta;
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::error::ApiError;
use crate::secrets::SecretContext;
use crate::state::AppState;

/// Encryption purpose of provider client secrets.
pub const CLIENT_SECRET_PURPOSE: &str = "auth.provider_client_secret";

/// Largest provider response read (bytes).
const MAX_RESPONSE: usize = 1024 * 1024;

/// Provider kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// GitHub (or GitHub Enterprise Server with `base_url`).
    Github,
    /// Google (OIDC).
    Google,
    /// GitLab.com or self-managed GitLab (OIDC).
    Gitlab,
    /// Microsoft Entra ID, one tenant (OIDC).
    Microsoft,
    /// Discord.
    Discord,
    /// Any OpenID Connect issuer.
    Oidc,
}

impl ProviderKind {
    /// Every kind.
    pub const ALL: &'static [Self] = &[
        Self::Github,
        Self::Google,
        Self::Gitlab,
        Self::Microsoft,
        Self::Discord,
        Self::Oidc,
    ];

    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Google => "google",
            Self::Gitlab => "gitlab",
            Self::Microsoft => "microsoft",
            Self::Discord => "discord",
            Self::Oidc => "oidc",
        }
    }

    /// Parses a database value.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.as_str() == s)
    }

    /// Default display name.
    #[must_use]
    pub const fn default_name(self) -> &'static str {
        match self {
            Self::Github => "GitHub",
            Self::Google => "Google",
            Self::Gitlab => "GitLab",
            Self::Microsoft => "Microsoft",
            Self::Discord => "Discord",
            Self::Oidc => "Single sign-on",
        }
    }

    /// Whether the kind speaks OpenID Connect.
    #[must_use]
    pub const fn is_oidc(self) -> bool {
        matches!(
            self,
            Self::Google | Self::Gitlab | Self::Microsoft | Self::Oidc
        )
    }
}

/// Which claims carry the user's attributes (OIDC).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClaimMapping {
    /// Email claim (default `email`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Email-verified claim (default `email_verified`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<String>,
    /// Display-name claim (default `name`, then `preferred_username`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Groups claim (default `groups`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<String>,
}

/// One group → role rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupRoleMapping {
    /// Group name as it appears in the groups claim.
    pub group: String,
    /// Built-in role granted at the default org (`admin`, `maintainer`,
    /// `deployer`, `viewer`). `owner` is refused: ownership is only ever
    /// granted by an owner inside Kubeify.
    pub role: String,
}

/// Kind-specific, non-secret provider settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderSettings {
    /// OIDC issuer (or its discovery URL ending in
    /// `/.well-known/openid-configuration`). Required for `oidc`; the
    /// GitLab instance for `gitlab` (default `https://gitlab.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_url: Option<String>,
    /// GitHub Enterprise Server URL (`github` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Entra tenant ID or domain (`microsoft`, required).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Extra scopes to request (`openid email profile` are always
    /// requested for OIDC).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Claim names (OIDC).
    #[serde(default)]
    pub claims: ClaimMapping,
    /// Treat the provider's email as verified even without an
    /// `email_verified` claim (only for identity providers you control).
    #[serde(default)]
    pub assume_email_verified: bool,
    /// Group → role rules applied at every sign-in, into the default org
    /// (OIDC kinds).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_roles: Vec<GroupRoleMapping>,
}

/// A loaded provider with its decrypted client secret.
#[derive(Debug, Clone)]
pub struct Provider {
    /// Row.
    pub row: ProviderRow,
    /// Kind.
    pub kind: ProviderKind,
    /// Settings.
    pub settings: ProviderSettings,
    /// Client secret.
    pub client_secret: Option<SecretString>,
}

/// Encryption context of a provider's client secret.
#[must_use]
pub fn secret_context(id: AuthProviderId) -> SecretContext {
    SecretContext::instance(CLIENT_SECRET_PURPOSE).for_object(id)
}

/// The redirect URI to register at the provider: on the panel domain
/// once one is set, else on `server.public_base_url` (see
/// [`crate::public_url`]). A started flow keeps the one it was started
/// with ([`FlowState::redirect_uri`]).
#[must_use]
pub fn redirect_uri(state: &AppState, slug: &str) -> Option<String> {
    state
        .public_base_url()
        .map(|base| format!("{base}/api/v1/auth/oauth/{slug}/callback"))
}

/// Whether a provider URL is acceptable: `https`, or `http` to a loopback
/// host (local development and tests). No credentials, no fragment.
pub fn check_url(s: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(s.trim()).map_err(|e| format!("not a valid URL: {e}"))?;
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err("must not contain credentials or a fragment".to_owned());
    }
    let loopback = match u.host() {
        Some(url::Host::Domain(d)) => d == "localhost" || d.ends_with(".localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => return Err("has no host".to_owned()),
    };
    match u.scheme() {
        "https" => Ok(u),
        "http" if loopback => Ok(u),
        _ => Err("must use https".to_owned()),
    }
}

/// The OIDC issuer of a provider.
fn issuer(p: &Provider) -> Result<String, String> {
    let raw = match p.kind {
        ProviderKind::Google => "https://accounts.google.com".to_owned(),
        ProviderKind::Microsoft => {
            let tenant = p.settings.tenant.as_deref().ok_or("a tenant is required")?;
            format!("https://login.microsoftonline.com/{tenant}/v2.0")
        }
        ProviderKind::Gitlab => p
            .settings
            .issuer_url
            .clone()
            .unwrap_or_else(|| "https://gitlab.com".to_owned()),
        ProviderKind::Oidc => p
            .settings
            .issuer_url
            .clone()
            .ok_or("an issuer URL is required")?,
        ProviderKind::Github | ProviderKind::Discord => return Err("not an OIDC provider".into()),
    };
    Ok(raw
        .trim()
        .trim_end_matches("/.well-known/openid-configuration")
        .trim_end_matches('/')
        .to_owned())
}

/// OAuth 2.0 endpoints of the non-OIDC kinds: (authorize, token, API base).
fn oauth2_endpoints(p: &Provider) -> Result<(String, String, String), String> {
    match p.kind {
        ProviderKind::Github => {
            let base = p
                .settings
                .base_url
                .as_deref()
                .unwrap_or("https://github.com")
                .trim_end_matches('/')
                .to_owned();
            let api = if base == "https://github.com" {
                "https://api.github.com".to_owned()
            } else {
                format!("{base}/api/v3")
            };
            Ok((
                format!("{base}/login/oauth/authorize"),
                format!("{base}/login/oauth/access_token"),
                api,
            ))
        }
        ProviderKind::Discord => Ok((
            "https://discord.com/oauth2/authorize".to_owned(),
            "https://discord.com/api/oauth2/token".to_owned(),
            "https://discord.com/api".to_owned(),
        )),
        _ => Err("not an OAuth 2.0 provider".to_owned()),
    }
}

/// Validates provider settings for `kind` (field errors use `settings/...`).
pub fn validate_settings(kind: ProviderKind, s: &ProviderSettings) -> Vec<(String, String)> {
    let mut errs = Vec::new();
    let mut url_field = |field: &str, v: &Option<String>| {
        if let Some(u) = v
            && let Err(e) = check_url(u)
        {
            errs.push((format!("settings/{field}"), e));
        }
    };
    url_field("issuer_url", &s.issuer_url);
    url_field("base_url", &s.base_url);
    if kind == ProviderKind::Oidc && s.issuer_url.is_none() {
        errs.push((
            "settings/issuer_url".to_owned(),
            "required for OpenID Connect".to_owned(),
        ));
    }
    if kind == ProviderKind::Microsoft {
        match s.tenant.as_deref() {
            None => errs.push(("settings/tenant".to_owned(), "required".to_owned())),
            Some(t)
                if matches!(t, "common" | "organizations" | "consumers")
                    || t.is_empty()
                    || t.len() > 100
                    || !t
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') =>
            {
                errs.push((
                    "settings/tenant".to_owned(),
                    "a tenant ID or domain (multi-tenant 'common', 'organizations' and 'consumers' are not supported)".to_owned(),
                ));
            }
            Some(_) => {}
        }
    }
    if s.base_url.is_some() && kind != ProviderKind::Github {
        errs.push(("settings/base_url".to_owned(), "only for github".to_owned()));
    }
    if s.tenant.is_some() && kind != ProviderKind::Microsoft {
        errs.push((
            "settings/tenant".to_owned(),
            "only for microsoft".to_owned(),
        ));
    }
    if s.issuer_url.is_some() && !matches!(kind, ProviderKind::Oidc | ProviderKind::Gitlab) {
        errs.push((
            "settings/issuer_url".to_owned(),
            "only for oidc and gitlab".to_owned(),
        ));
    }
    if !s.group_roles.is_empty() && !kind.is_oidc() {
        errs.push((
            "settings/group_roles".to_owned(),
            "group mapping needs an OpenID Connect provider".to_owned(),
        ));
    }
    for (i, m) in s.group_roles.iter().enumerate() {
        if m.group.trim().is_empty() || m.group.len() > 200 {
            errs.push((
                format!("settings/group_roles/{i}/group"),
                "1-200 characters".into(),
            ));
        }
        match m.role.parse::<BuiltinRole>() {
            Ok(r) if r != BuiltinRole::Owner => {}
            Ok(_) => errs.push((
                format!("settings/group_roles/{i}/role"),
                "a group mapping cannot grant owner (admin is the most it can grant)".into(),
            )),
            Err(_) => errs.push((
                format!("settings/group_roles/{i}/role"),
                "admin, maintainer, deployer or viewer".into(),
            )),
        }
    }
    if s.group_roles.len() > 50 {
        errs.push((
            "settings/group_roles".to_owned(),
            "at most 50 rules".to_owned(),
        ));
    }
    for (i, sc) in s.scopes.iter().enumerate() {
        if sc.is_empty()
            || sc.len() > 200
            || sc.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            errs.push((
                format!("settings/scopes/{i}"),
                "a single scope token".into(),
            ));
        }
    }
    for (field, v) in [
        ("email", &s.claims.email),
        ("email_verified", &s.claims.email_verified),
        ("name", &s.claims.name),
        ("groups", &s.claims.groups),
    ] {
        if v.as_ref().is_some_and(|c| c.is_empty() || c.len() > 100) {
            errs.push((
                format!("settings/claims/{field}"),
                "1-100 characters".into(),
            ));
        }
    }
    errs
}

/// A stored provider's settings. Unreadable settings are an error, never
/// silently "no settings" (that would read as "no group rules" and take
/// away every membership the provider manages).
pub fn stored_settings(row: &ProviderRow) -> Result<ProviderSettings, ApiError> {
    serde_json::from_value(row.settings.clone()).map_err(|e| {
        CoreError::internal(std::io::Error::other(format!(
            "stored settings of sign-in provider {} are unreadable: {e}",
            row.slug
        )))
        .into()
    })
}

/// Loads a provider by slug with its secret.
pub async fn load(state: &AppState, slug: &str) -> Result<Option<Provider>, ApiError> {
    let Some(row) = db::get_provider_by_slug(&state.pool, slug).await? else {
        return Ok(None);
    };
    let Some(kind) = ProviderKind::parse(&row.kind) else {
        return Ok(None);
    };
    let settings = stored_settings(&row)?;
    let client_secret = match &row.client_secret {
        Some(ct) => Some(
            state
                .keyring
                .decrypt_str(&secret_context(row.id), ct)
                .await
                .map_err(CoreError::from)?,
        ),
        None => None,
    };
    Ok(Some(Provider {
        row,
        kind,
        settings,
        client_secret,
    }))
}

// ------------------------------------------------------------------- HTTP

/// HTTP failures talking to a provider.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// Transport.
    #[error(transparent)]
    Reqwest(#[from] reqwest::Error),
    /// Building the response.
    #[error(transparent)]
    Http(#[from] http::Error),
    /// Response body too large.
    #[error("response too large")]
    TooLarge,
}

type HttpFuture = Pin<Box<dyn Future<Output = Result<oauth2::HttpResponse, HttpError>> + Send>>;

/// Our HTTP client as an `oauth2`/`openidconnect` client.
#[derive(Debug, Clone)]
struct Http(reqwest::Client);

impl<'c> oauth2::AsyncHttpClient<'c> for Http {
    type Error = HttpError;
    type Future = HttpFuture;

    fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
        send(self.0.clone(), request)
    }
}

/// Sends one request for `oauth2`/`openidconnect` with our client.
fn send(client: reqwest::Client, req: oauth2::HttpRequest) -> HttpFuture {
    Box::pin(async move {
        let (parts, body) = req.into_parts();
        let resp = client
            .request(parts.method, parts.uri.to_string())
            .headers(parts.headers)
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = read_limited(resp).await?;
        let mut out = http::Response::builder().status(status).body(bytes)?;
        *out.headers_mut() = headers;
        Ok(out)
    })
}

async fn read_limited(mut resp: reqwest::Response) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len() + chunk.len() > MAX_RESPONSE {
            return Err(HttpError::TooLarge);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn get_json(
    client: &reqwest::Client,
    url: &str,
    access_token: &str,
) -> Result<Value, String> {
    let resp = client
        .get(url)
        .bearer_auth(access_token)
        .header(http::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("{url} answered {}", resp.status()));
    }
    let bytes = read_limited(resp).await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{url}: {e}"))
}

/// GET of a public JSON document (no credentials).
async fn get_json_public(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = client
        .get(url)
        .header(http::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("{url} answered {}", resp.status()));
    }
    let bytes = read_limited(resp).await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{url}: {e}"))
}

// ------------------------------------------------------------------ flows

/// Why the browser was sent back with `?error=`.
pub mod reasons {
    /// The provider reported an error (it refused the sign-in, or the
    /// user cancelled it), or sent no authorization code.
    pub const DENIED: &str = "oauth_denied";
    /// Unknown, expired or replayed state, or a different browser.
    pub const INVALID_STATE: &str = "oauth_invalid_state";
    /// Talking to the provider failed (token exchange, ID token, user info).
    pub const FAILED: &str = "oauth_failed";
    /// The provider is disabled or unknown.
    pub const PROVIDER_UNAVAILABLE: &str = "provider_unavailable";
    /// The provider gave no email address.
    pub const EMAIL_MISSING: &str = "email_missing";
    /// The provider did not verify the email address.
    pub const EMAIL_NOT_VERIFIED: &str = "email_not_verified";
    /// An account with this email exists but cannot be linked automatically.
    pub const ACCOUNT_EXISTS: &str = "account_exists";
    /// The account is disabled.
    pub const ACCOUNT_DISABLED: &str = "account_disabled";
    /// The registration policy does not allow a new account.
    pub const REGISTRATION_CLOSED: &str = "registration_closed";
    /// The identity is already linked to another user.
    pub const IDENTITY_IN_USE: &str = "identity_in_use";
    /// Linking: the provider's verified email belongs to another account.
    pub const IDENTITY_BELONGS_TO_OTHER_ACCOUNT: &str = "identity_belongs_to_other_account";
}

/// Login or link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlowMode {
    /// Sign in (or sign up).
    Login,
    /// Link the identity to the signed-in user.
    Link,
}

/// What is kept between start and callback (in `auth_challenges`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FlowState {
    provider_id: AuthProviderId,
    mode: FlowMode,
    pkce_verifier: String,
    nonce: String,
    binding_hash: String,
    return_to: String,
    #[serde(default)]
    invite_hash: Option<String>,
    #[serde(default)]
    link_user: Option<UserId>,
    /// The session that started a link flow (it must complete it).
    #[serde(default)]
    link_session: Option<SessionId>,
    /// The redirect URI sent with the authorization request: the token
    /// exchange must send the same one (RFC 6749 §4.1.3), even when the
    /// public URL changed in between (a panel domain set). Absent in
    /// flows started by an older release (the current one is used).
    #[serde(default)]
    redirect_uri: Option<String>,
}

/// A started flow.
#[derive(Debug)]
pub struct Started {
    /// Where to send the browser.
    pub authorize_url: String,
    /// The browser-binding cookie.
    pub binding_cookie: HeaderValue,
}

/// Longest return path kept. The consent page's (an OAuth authorization
/// request with a client ID of up to 2 KiB) is the long one; it is stored
/// in the flow's JSON state, which has no limit of its own.
const MAX_RETURN_TO: usize = 4096;

/// A safe in-app return path (`/...`, not `//...`), else `/`.
#[must_use]
pub fn safe_return_to(s: Option<&str>) -> String {
    match s {
        Some(p)
            if p.starts_with('/')
                && !p.starts_with("//")
                && !p.starts_with("/\\")
                && p.len() <= MAX_RETURN_TO
                && !p.chars().any(|c| c.is_control() || c == '\\') =>
        {
            p.to_owned()
        }
        _ => "/".to_owned(),
    }
}

fn failed(msg: impl std::fmt::Display) -> ApiError {
    tracing::warn!(error = %msg, "sign-in provider request failed");
    super::with_reason(
        CoreError::Unavailable("the sign-in provider could not be reached".to_owned()),
        reasons::FAILED,
    )
}

/// Checks the endpoints a discovery document points to before any of them
/// is contacted: each must pass [`check_url`] (no credentials, `https`, or
/// `http` only to loopback) and use the issuer's scheme, so a compromised
/// or misconfigured discovery document cannot turn the server into a
/// proxy for plain-HTTP or internal targets.
pub fn check_discovered_endpoints(
    issuer: &url::Url,
    endpoints: &[(&str, Option<&str>)],
) -> Result<(), String> {
    for (name, url) in endpoints {
        let Some(url) = url else { continue };
        let u = check_url(url).map_err(|e| format!("{name} {e}"))?;
        if u.scheme() != issuer.scheme() {
            return Err(format!(
                "{name} must use the issuer's scheme ({})",
                issuer.scheme()
            ));
        }
    }
    Ok(())
}

async fn oidc_metadata(state: &AppState, p: &Provider) -> Result<CoreProviderMetadata, ApiError> {
    let issuer = issuer(p).map_err(failed)?;
    let issuer_parsed = check_url(&issuer).map_err(failed)?;
    let issuer_url = IssuerUrl::new(issuer).map_err(failed)?;
    // Discovery by hand (instead of `discover_async`), so the endpoints are
    // validated before the JWKS (or anything else) is fetched.
    let config_url = format!(
        "{}/.well-known/openid-configuration",
        issuer_url.as_str().trim_end_matches('/')
    );
    let doc = get_json_public(&state.auth.http, &config_url)
        .await
        .map_err(failed)?;
    let metadata: CoreProviderMetadata = serde_json::from_value(doc).map_err(failed)?;
    if metadata.issuer() != &issuer_url {
        return Err(failed(format!(
            "unexpected issuer `{}` in the discovery document",
            metadata.issuer().as_str()
        )));
    }
    check_discovered_endpoints(
        &issuer_parsed,
        &[
            (
                "authorization_endpoint",
                Some(metadata.authorization_endpoint().as_str()),
            ),
            (
                "token_endpoint",
                metadata.token_endpoint().map(|u| u.as_str()),
            ),
            (
                "userinfo_endpoint",
                metadata.userinfo_endpoint().map(|u| u.as_str()),
            ),
            ("jwks_uri", Some(metadata.jwks_uri().as_str())),
        ],
    )
    .map_err(failed)?;
    let http = Http(state.auth.http.clone());
    let jwks = openidconnect::JsonWebKeySet::fetch_async(metadata.jwks_uri(), &http)
        .await
        .map_err(failed)?;
    Ok(metadata.set_jwks(jwks))
}

/// Starts a flow: stores the state and returns the authorization URL.
/// `link` is the session starting a link flow (already re-authenticated).
pub async fn start(
    state: &AppState,
    p: &Provider,
    mode: FlowMode,
    link: Option<&SessionContext>,
    invite_token: Option<&str>,
    return_to: Option<&str>,
) -> Result<Started, ApiError> {
    let redirect = redirect_uri(state, &p.row.slug).ok_or_else(|| {
        ApiError::new(
            ErrorCode::PreconditionFailed,
            "Sign-in providers need a public Kubeify address. Ask a Kubeify admin to set the dashboard domain or run kubeify install again with --public-url to set server.public_base_url.",
        )
    })?;
    let link_user = link.map(|s| s.user_id);
    let link_session = link.map(|s| s.id);
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (state_token, state_hash) = tokens::generate(tokens::CHALLENGE)?;
    let nonce = tokens::b64(tokens::random::<24>()?.as_ref());
    let binding = tokens::b64(tokens::random::<32>()?.as_ref());
    let binding_hash = hex::encode(Sha256::digest(binding.as_bytes()));
    let csrf = state_token.expose().to_owned();

    let authorize_url = if p.kind.is_oidc() {
        let metadata = oidc_metadata(state, p).await?;
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(p.row.client_id.clone()),
            p.client_secret
                .as_ref()
                .map(|s| ClientSecret::new(s.expose().to_owned())),
        )
        .set_redirect_uri(RedirectUrl::new(redirect.clone()).map_err(failed)?);
        let nonce = nonce.clone();
        let mut req = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(csrf),
                move || Nonce::new(nonce),
            )
            .add_scope(OAuthScope::new("email".to_owned()))
            .add_scope(OAuthScope::new("profile".to_owned()))
            .set_pkce_challenge(pkce_challenge);
        for s in &p.settings.scopes {
            req = req.add_scope(OAuthScope::new(s.clone()));
        }
        req.url().0.to_string()
    } else {
        let (auth, token, _) = oauth2_endpoints(p).map_err(failed)?;
        let client = oauth2::basic::BasicClient::new(ClientId::new(p.row.client_id.clone()))
            .set_auth_uri(AuthUrl::new(auth).map_err(failed)?)
            .set_token_uri(TokenUrl::new(token).map_err(failed)?)
            .set_redirect_uri(RedirectUrl::new(redirect.clone()).map_err(failed)?);
        let default_scopes: &[&str] = match p.kind {
            ProviderKind::Github => &["read:user", "user:email"],
            _ => &["identify", "email"],
        };
        let mut req = client
            .authorize_url(move || CsrfToken::new(csrf))
            .set_pkce_challenge(pkce_challenge);
        for s in default_scopes {
            req = req.add_scope(OAuthScope::new((*s).to_owned()));
        }
        for s in &p.settings.scopes {
            req = req.add_scope(OAuthScope::new(s.clone()));
        }
        req.url().0.to_string()
    };

    let flow = FlowState {
        provider_id: p.row.id,
        mode,
        pkce_verifier: pkce_verifier.secret().clone(),
        nonce,
        binding_hash,
        return_to: safe_return_to(return_to),
        invite_hash: invite_token.map(|t| hex::encode(crate::tenancy::hash_invite_token(t))),
        link_user,
        link_session,
        redirect_uri: Some(redirect),
    };
    let st = serde_json::to_value(&flow).map_err(CoreError::internal)?;
    db::create_challenge(
        &state.pool,
        &NewChallenge {
            kind: "oauth",
            token_hash: &state_hash,
            user_id: link_user,
            session_id: link_session,
            state: &st,
            expires_at: OffsetDateTime::now_utc() + super::CHALLENGE_TTL,
        },
    )
    .await?;
    Ok(Started {
        authorize_url,
        binding_cookie: cookies::set_cookie(
            state.auth.cookies.oauth,
            &binding,
            true,
            Some(super::CHALLENGE_TTL),
            state.auth.insecure_cookies,
        ),
    })
}

/// What the provider says about the user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalIdentity {
    /// Stable subject.
    pub subject: String,
    /// Email.
    pub email: Option<String>,
    /// The provider verified the email.
    pub email_verified: bool,
    /// Display name.
    pub name: Option<String>,
    /// Groups (OIDC).
    pub groups: Vec<String>,
}

fn claim_str(claims: &Value, name: &str) -> Option<String> {
    match claims.get(name)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn claim_bool(claims: &Value, name: &str) -> bool {
    match claims.get(name) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn claim_list(claims: &Value, name: &str) -> Vec<String> {
    match claims.get(name) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .take(1000)
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// Maps raw claims through the provider's claim mapping.
#[must_use]
pub fn map_claims(
    settings: &ProviderSettings,
    subject: String,
    claims: &Value,
) -> ExternalIdentity {
    let m = &settings.claims;
    let email = claim_str(claims, m.email.as_deref().unwrap_or("email"));
    let verified = claim_bool(
        claims,
        m.email_verified.as_deref().unwrap_or("email_verified"),
    ) || settings.assume_email_verified;
    let name = claim_str(claims, m.name.as_deref().unwrap_or("name"))
        .or_else(|| claim_str(claims, "preferred_username"));
    ExternalIdentity {
        subject,
        email,
        email_verified: verified,
        name,
        groups: claim_list(claims, m.groups.as_deref().unwrap_or("groups")),
    }
}

/// The verified payload of a JWT (call only after signature verification).
fn jwt_payload(jwt: &str) -> Option<Value> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

async fn exchange_oidc(
    state: &AppState,
    p: &Provider,
    code: String,
    flow: &FlowState,
    redirect: String,
) -> Result<ExternalIdentity, ApiError> {
    let metadata = oidc_metadata(state, p).await?;
    let userinfo_url = metadata.userinfo_endpoint().map(|u| u.url().to_string());
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(p.row.client_id.clone()),
        p.client_secret
            .as_ref()
            .map(|s| ClientSecret::new(s.expose().to_owned())),
    )
    .set_redirect_uri(RedirectUrl::new(redirect).map_err(failed)?);
    let http = Http(state.auth.http.clone());
    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .map_err(failed)?
        .set_pkce_verifier(PkceCodeVerifier::new(flow.pkce_verifier.clone()))
        .request_async(&http)
        .await
        .map_err(failed)?;
    let id_token = token
        .extra_fields()
        .id_token()
        .ok_or_else(|| failed("the provider returned no ID token"))?;
    let verifier = client.id_token_verifier().set_allowed_algs([
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
        CoreJwsSigningAlgorithm::RsaSsaPssSha256,
        CoreJwsSigningAlgorithm::EcdsaP256Sha256,
        CoreJwsSigningAlgorithm::EcdsaP384Sha384,
        CoreJwsSigningAlgorithm::EdDsa,
    ]);
    let claims = id_token
        .claims(&verifier, &Nonce::new(flow.nonce.clone()))
        .map_err(failed)?;
    let subject = claims.subject().to_string();
    // Raw claims of the (now verified) ID token, for claim mapping.
    let mut raw = jwt_payload(&id_token.to_string()).unwrap_or_else(|| json!({}));
    if let Some(url) = userinfo_url
        && let Ok(info) = get_json(&state.auth.http, &url, token.access_token().secret()).await
        && info.get("sub").and_then(Value::as_str) == Some(subject.as_str())
        && let (Some(base), Value::Object(extra)) = (raw.as_object_mut(), info)
    {
        // The signed ID token wins; userinfo only fills gaps.
        for (k, v) in extra {
            base.entry(k).or_insert(v);
        }
    }
    Ok(map_claims(&p.settings, subject, &raw))
}

async fn exchange_oauth2(
    state: &AppState,
    p: &Provider,
    code: String,
    flow: &FlowState,
    redirect: String,
) -> Result<ExternalIdentity, ApiError> {
    let (auth, token_url, api) = oauth2_endpoints(p).map_err(failed)?;
    let mut client = oauth2::basic::BasicClient::new(ClientId::new(p.row.client_id.clone()))
        .set_auth_uri(AuthUrl::new(auth).map_err(failed)?)
        .set_token_uri(TokenUrl::new(token_url).map_err(failed)?)
        .set_redirect_uri(RedirectUrl::new(redirect).map_err(failed)?);
    if let Some(s) = &p.client_secret {
        client = client.set_client_secret(ClientSecret::new(s.expose().to_owned()));
    }
    let http = Http(state.auth.http.clone());
    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(PkceCodeVerifier::new(flow.pkce_verifier.clone()))
        .request_async(&http)
        .await
        .map_err(failed)?;
    let access = token.access_token().secret();
    let h = &state.auth.http;
    match p.kind {
        ProviderKind::Github => {
            let user = get_json(h, &format!("{api}/user"), access)
                .await
                .map_err(failed)?;
            let subject = claim_str(&user, "id").ok_or_else(|| failed("GitHub returned no id"))?;
            let emails = get_json(h, &format!("{api}/user/emails"), access)
                .await
                .unwrap_or(Value::Null);
            let list = emails.as_array().cloned().unwrap_or_default();
            let pick = list
                .iter()
                .find(|e| claim_bool(e, "primary") && claim_bool(e, "verified"))
                .or_else(|| list.iter().find(|e| claim_bool(e, "verified")));
            let (email, verified) = match pick {
                Some(e) => (claim_str(e, "email"), true),
                // No verified address: report the primary one as unverified.
                None => (
                    list.iter()
                        .find(|e| claim_bool(e, "primary"))
                        .and_then(|e| claim_str(e, "email"))
                        .or_else(|| claim_str(&user, "email")),
                    false,
                ),
            };
            Ok(ExternalIdentity {
                subject,
                email,
                email_verified: verified,
                name: claim_str(&user, "name").or_else(|| claim_str(&user, "login")),
                groups: Vec::new(),
            })
        }
        ProviderKind::Discord => {
            let user = get_json(h, &format!("{api}/users/@me"), access)
                .await
                .map_err(failed)?;
            let subject = claim_str(&user, "id").ok_or_else(|| failed("Discord returned no id"))?;
            Ok(ExternalIdentity {
                subject,
                email: claim_str(&user, "email"),
                email_verified: claim_bool(&user, "verified"),
                name: claim_str(&user, "global_name").or_else(|| claim_str(&user, "username")),
                groups: Vec::new(),
            })
        }
        _ => Err(failed("not an OAuth 2.0 provider")),
    }
}

/// The result of a callback.
#[derive(Debug)]
pub enum Callback {
    /// Signed in.
    SignedIn(super::IssuedSession),
    /// A second factor is needed.
    Mfa(login::MfaPending),
    /// The identity was linked (link mode); `cookies` carry the rotated
    /// session when a new identity was added.
    Linked {
        /// The rotated session's cookies.
        cookies: Option<super::SetCookies>,
    },
    /// Failed with a reason code.
    Error(&'static str),
}

/// The provider's redirect, as received.
#[derive(Debug, Default)]
pub struct Redirected {
    /// Authorization code.
    pub code: Option<String>,
    /// Our state parameter.
    pub state: Option<String>,
    /// Provider error (`error`; untrusted).
    pub error: Option<String>,
    /// The provider's explanation (`error_description`; untrusted, only
    /// logged).
    pub error_description: Option<String>,
    /// The browser-binding cookie.
    pub binding_cookie: Option<String>,
}

/// Longest provider `error` code kept in the log.
const MAX_PROVIDER_ERROR: usize = 64;
/// Longest provider `error_description` kept in the log.
const MAX_PROVIDER_ERROR_DESCRIPTION: usize = 300;

/// Provider-supplied text made safe to log: control characters (line
/// breaks that could forge log lines, terminal escapes) and bidirectional
/// or invisible formatting characters dropped, at most `max` characters
/// (`…` marks a cut).
#[must_use]
pub fn untrusted(s: &str, max: usize) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{feff}'
            )
    };
    let mut out = String::new();
    for (n, c) in s.chars().filter(|c| !hidden(*c)).enumerate() {
        if n == max {
            out.push('…');
            break;
        }
        out.push(c);
    }
    out
}

/// Handles the provider's redirect. Returns where to send the browser and
/// what happened. `session` is the browser's current session (a link flow
/// must be completed by the session that started it).
pub async fn callback(
    state: &AppState,
    slug: &str,
    redirected: Redirected,
    session: Option<&SessionContext>,
    meta: &RequestMeta,
) -> Result<(String, FlowMode, Callback), ApiError> {
    let Redirected {
        code,
        state: state_param,
        error: provider_error,
        error_description,
        binding_cookie,
    } = redirected;
    // 1. The flow state: single use, same provider, same browser.
    let Some(state_param) = state_param else {
        return Ok((
            "/".to_owned(),
            FlowMode::Login,
            Callback::Error(reasons::INVALID_STATE),
        ));
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let Ok(challenge) = login::lock_challenge(&mut tx, "oauth", &state_param).await else {
        return Ok((
            "/".to_owned(),
            FlowMode::Login,
            Callback::Error(reasons::INVALID_STATE),
        ));
    };
    db::consume_challenge(&mut *tx, challenge.id).await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    let Ok(flow) = serde_json::from_value::<FlowState>(challenge.state) else {
        return Ok((
            "/".to_owned(),
            FlowMode::Login,
            Callback::Error(reasons::INVALID_STATE),
        ));
    };
    let back = flow.return_to.clone();
    let mode = flow.mode;
    let bound = binding_cookie.is_some_and(|b| {
        kubeify_core::secret::constant_time_eq(
            hex::encode(Sha256::digest(b.as_bytes())).as_bytes(),
            flow.binding_hash.as_bytes(),
        )
    });
    if !bound {
        return Ok((back, mode, Callback::Error(reasons::INVALID_STATE)));
    }
    // Linking adds a sign-in method: only the (re-authenticated) session
    // that started the flow may finish it.
    let link_session = match mode {
        FlowMode::Login => None,
        FlowMode::Link => {
            let Some(s) = session
                .filter(|s| Some(s.id) == flow.link_session && Some(s.user_id) == flow.link_user)
            else {
                return Ok((back, mode, Callback::Error(reasons::INVALID_STATE)));
            };
            Some(s)
        }
    };
    let Some(p) = load(state, slug).await? else {
        return Ok((back, mode, Callback::Error(reasons::PROVIDER_UNAVAILABLE)));
    };
    if p.row.id != flow.provider_id {
        return Ok((back, mode, Callback::Error(reasons::INVALID_STATE)));
    }
    if !p.row.enabled {
        return Ok((back, mode, Callback::Error(reasons::PROVIDER_UNAVAILABLE)));
    }
    if let Some(error) = &provider_error {
        // Why the provider refused (for example "the user is not allowed
        // to use this application") is only in its `error_description`:
        // logged for the administrator, never shown on the page.
        tracing::warn!(
            provider = %slug,
            error = %untrusted(error, MAX_PROVIDER_ERROR),
            error_description = %error_description
                .as_deref()
                .map(|d| untrusted(d, MAX_PROVIDER_ERROR_DESCRIPTION))
                .unwrap_or_default(),
            "the sign-in provider returned an error instead of an authorization code"
        );
        return Ok((back, mode, Callback::Error(reasons::DENIED)));
    }
    let Some(code) = code else {
        tracing::warn!(provider = %slug, "the sign-in provider returned no authorization code");
        return Ok((back, mode, Callback::Error(reasons::DENIED)));
    };
    // The redirect URI the flow was started with (the token exchange must
    // repeat it), else (an older flow) the current one.
    let Some(redirect) = flow
        .redirect_uri
        .clone()
        .or_else(|| redirect_uri(state, slug))
    else {
        return Ok((back, mode, Callback::Error(reasons::PROVIDER_UNAVAILABLE)));
    };

    // 2. Talk to the provider (no transaction held).
    let ext = if p.kind.is_oidc() {
        exchange_oidc(state, &p, code, &flow, redirect).await
    } else {
        exchange_oauth2(state, &p, code, &flow, redirect).await
    };
    let ext = match ext {
        Ok(ext) => ext,
        Err(_) => return Ok((back, mode, Callback::Error(reasons::FAILED))),
    };

    // 3. Link or sign in.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    // The provider may have been disabled or deleted while the user was
    // at it: re-checked under a share lock held until this transaction
    // ends (a concurrent change waits for it), so no session or link is
    // issued through a provider that is no longer enabled. Locked first:
    // providers come before everything else.
    let current = db::share_lock_provider(&mut tx, p.row.id).await?;
    if !current.is_some_and(|c| c.enabled) {
        tx.rollback().await.map_err(kubeify_db::DbError::from)?;
        return Ok((back, mode, Callback::Error(reasons::PROVIDER_UNAVAILABLE)));
    }
    let outcome = resolve(state, &mut tx, &p, &flow, &ext, link_session, meta).await?;
    match &outcome {
        Callback::Error(_) => tx.rollback().await.map_err(kubeify_db::DbError::from)?,
        _ => tx.commit().await.map_err(kubeify_db::DbError::from)?,
    }
    // Only an issued session clears the lockout, and only of the account
    // that actually signed in (never of the address the provider claims).
    // After a second-factor step, `POST /auth/login/mfa` clears it.
    if let Callback::SignedIn(s) = &outcome
        && let Some(user) = tenancy::get_user(&state.pool, s.user_id).await?
    {
        state
            .auth
            .throttle
            .succeed(state, &user.email, user.id)
            .await?;
    }
    Ok((back, mode, outcome))
}

async fn notify_identity_linked(
    state: &AppState,
    conn: &mut PgConnection,
    p: &Provider,
    user: &User,
) -> Result<(), ApiError> {
    crate::notify::emit(
        &mut *conn,
        crate::notify::sources::security(
            "security.factor_added",
            user.id.as_uuid(),
            &user.email,
            "Sign-in factor added",
            &format!("Added: sign-in with {}.", p.row.name),
            serde_json::json!({"factor": "identity", "provider": p.row.name}),
        ),
    )
    .await?;
    super::notify(
        state,
        conn,
        &user.email,
        &crate::mail::Template::SignInFactorAdded {
            name: user.display_name.clone(),
            factor: format!("sign-in with {}", p.row.name),
            when: super::when_now(),
            security_url: super::link(state, paths::SECURITY),
        },
    )
    .await
    .map(|_| ())
}

async fn resolve(
    state: &AppState,
    conn: &mut PgConnection,
    p: &Provider,
    flow: &FlowState,
    ext: &ExternalIdentity,
    link_session: Option<&SessionContext>,
    meta: &RequestMeta,
) -> Result<Callback, ApiError> {
    let method = format!("oauth:{}", p.row.slug);
    let email = ext
        .email
        .as_deref()
        .and_then(|e| crate::mail::parse_email(e).ok());
    let provider_email = email.clone();
    let identity_audit = |user: &User, action: &str, auto: bool| {
        AuditEntry::new(
            action.to_owned(),
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        )
        .metadata(json!({
            "provider": p.row.slug,
            "subject": ext.subject,
            "provider_email": provider_email,
            "automatic": auto,
        }))
    };

    if let Some(identity) = db::find_identity(&mut *conn, p.row.id, &ext.subject).await? {
        if flow.mode == FlowMode::Link {
            return Ok(if Some(identity.user_id) == flow.link_user {
                Callback::Linked { cookies: None }
            } else {
                Callback::Error(reasons::IDENTITY_IN_USE)
            });
        }
        let Some(user) = tenancy::get_user(&mut *conn, identity.user_id).await? else {
            return Ok(Callback::Error(reasons::ACCOUNT_DISABLED));
        };
        if user.status != UserStatus::Active {
            return Ok(Callback::Error(reasons::ACCOUNT_DISABLED));
        }
        db::identity_used(
            &mut *conn,
            identity.id,
            email.as_deref(),
            ext.email_verified,
        )
        .await?;
        return sign_in(state, conn, p, &user, ext, &method, meta).await;
    }

    if flow.mode == FlowMode::Link {
        let Some(user_id) = flow.link_user else {
            return Ok(Callback::Error(reasons::INVALID_STATE));
        };
        // The account may have been disabled while the user was at the
        // provider.
        let Some(user) = tenancy::get_user(&mut *conn, user_id)
            .await?
            .filter(|u| u.status == UserStatus::Active)
        else {
            return Ok(Callback::Error(reasons::ACCOUNT_DISABLED));
        };
        // An identity whose verified email is another account's belongs to
        // that account: never attach it here.
        if ext.email_verified
            && let Some(email) = &email
            && tenancy::find_user_by_email(&mut *conn, email)
                .await?
                .is_some_and(|other| other.id != user.id)
        {
            return Ok(Callback::Error(reasons::IDENTITY_BELONGS_TO_OTHER_ACCOUNT));
        }
        let linked = db::link_identity(
            &mut *conn,
            &NewIdentity {
                user_id: user.id,
                provider_id: p.row.id,
                subject: &ext.subject,
                email: email.as_deref(),
                email_verified: ext.email_verified,
                display_name: ext.name.as_deref(),
            },
        )
        .await;
        if let Err(e) = linked {
            if e.unique_violation().is_some() {
                return Ok(Callback::Error(reasons::IDENTITY_IN_USE));
            }
            return Err(e.into());
        }
        if p.kind.is_oidc() {
            db::set_identity_groups(&mut *conn, user.id, p.row.id, &ext.groups).await?;
        }
        notify_identity_linked(state, conn, p, &user).await?;
        // A credential change: the session gets a new token.
        let cookies = match link_session {
            Some(s) => Some(sessions::rotate(state, conn, s).await?),
            None => None,
        };
        audit::record(
            conn,
            &super::user_principal(user.id),
            &user.email,
            meta,
            identity_audit(&user, "auth.identity_link", false),
        )
        .await?;
        return Ok(Callback::Linked { cookies });
    }

    let Some(email) = email else {
        return Ok(Callback::Error(reasons::EMAIL_MISSING));
    };
    if !ext.email_verified {
        return Ok(Callback::Error(reasons::EMAIL_NOT_VERIFIED));
    }
    let link = |user: UserId| NewIdentity {
        user_id: user,
        provider_id: p.row.id,
        subject: &ext.subject,
        email: Some(&email),
        email_verified: true,
        display_name: ext.name.as_deref(),
    };
    if let Some(existing) = tenancy::find_user_by_email(&mut *conn, &email).await? {
        // A provider whose emails are merely assumed verified must never
        // take over an existing account: linking then needs that account's
        // own session (`mode: link`).
        if existing.email_verified_at.is_none() || p.settings.assume_email_verified {
            return Ok(Callback::Error(reasons::ACCOUNT_EXISTS));
        }
        if existing.status != UserStatus::Active {
            return Ok(Callback::Error(reasons::ACCOUNT_DISABLED));
        }
        if let Err(e) = db::link_identity(&mut *conn, &link(existing.id)).await {
            // Already linked to another identity of this provider.
            if e.unique_violation().is_some() {
                return Ok(Callback::Error(reasons::ACCOUNT_EXISTS));
            }
            return Err(e.into());
        }
        notify_identity_linked(state, conn, p, &existing).await?;
        audit::record(
            conn,
            &super::user_principal(existing.id),
            &existing.email,
            meta,
            identity_audit(&existing, "auth.identity_link", true),
        )
        .await?;
        return sign_in(state, conn, p, &existing, ext, &method, meta).await;
    }

    // A new account.
    let settings = tenancy::get_instance_settings(&mut *conn).await?;
    let invite_hash = flow
        .invite_hash
        .as_deref()
        .and_then(|h| hex::decode(h).ok());
    let has_invite = match &invite_hash {
        Some(h) => crate::tenancy::valid_invite_for(conn, h, &email).await?,
        None => false,
    };
    let policy = RegistrationPolicy {
        mode: settings.registration_mode,
        domains: settings.registration_domains,
    };
    if policy.check(&email, has_invite).is_err() {
        return Ok(Callback::Error(reasons::REGISTRATION_CLOSED));
    }
    let display = ext
        .name
        .as_deref()
        .and_then(|n| DisplayName::parse(&n.chars().take(100).collect::<String>()).ok())
        .map_or_else(
            || email.split('@').next().unwrap_or("user").to_owned(),
            |n| n.as_str().to_owned(),
        );
    let user = match tenancy::create_user(
        &mut *conn,
        &NewUser {
            email: email.clone(),
            display_name: display,
            instance_admin: false,
            email_verified: true,
        },
    )
    .await
    {
        Ok(u) => u,
        Err(e) if e.unique_violation().is_some() => {
            return Ok(Callback::Error(reasons::ACCOUNT_EXISTS));
        }
        Err(e) => return Err(e.into()),
    };
    db::link_identity(&mut *conn, &link(user.id)).await?;
    audit::record(
        conn,
        &super::user_principal(user.id),
        &user.email,
        meta,
        AuditEntry::new(
            "auth.sign_up",
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        )
        .metadata(json!({"method": method, "invite": has_invite})),
    )
    .await?;
    if has_invite && let Some(h) = &invite_hash {
        crate::tenancy::accept_invite_by_hash(conn, h, &user, meta).await?;
    }
    sign_in(state, conn, p, &user, ext, &method, meta).await
}

async fn sign_in(
    state: &AppState,
    conn: &mut PgConnection,
    p: &Provider,
    user: &User,
    ext: &ExternalIdentity,
    method: &str,
    meta: &RequestMeta,
) -> Result<Callback, ApiError> {
    sync_groups(conn, p, user, &ext.groups, meta).await?;
    Ok(
        match login::after_first_factor(state, conn, user, method, meta).await? {
            SignIn::Session(s) => Callback::SignedIn(s),
            SignIn::Mfa(m) => Callback::Mfa(m),
        },
    )
}

/// The role the groups map to (most privileged match). Never Owner, even
/// for a rule stored before that was refused.
#[must_use]
pub fn mapped_role(settings: &ProviderSettings, groups: &[String]) -> Option<BuiltinRole> {
    settings
        .group_roles
        .iter()
        .filter(|m| groups.iter().any(|g| g == &m.group))
        .filter_map(|m| m.role.parse::<BuiltinRole>().ok())
        .filter(|r| *r != BuiltinRole::Owner)
        .min()
}

/// The default org, locked. Re-checked after the lock: a concurrent
/// default-org change may have committed while this waited for it.
async fn lock_default_org(conn: &mut PgConnection) -> Result<Option<OrgId>, ApiError> {
    for _ in 0..3 {
        let Some(org) = db::default_org(&mut *conn).await? else {
            return Ok(None);
        };
        if tenancy::lock_org(&mut *conn, org)
            .await?
            .is_some_and(|o| o.is_default)
        {
            return Ok(Some(org));
        }
    }
    Err(CoreError::Conflict("the default organization is changing; try again".to_owned()).into())
}

/// Applies the provider's group → role rules to the user's org-scope
/// membership in the default org. Memberships assigned by hand are never
/// touched; a provider-managed one follows the groups (and is removed when
/// no rule matches), except that the last owner is never removed.
///
/// The rules applied are the provider's current ones, re-read under a
/// share lock in the caller's transaction (not the ones loaded when the
/// sign-in started): a rule removed, or the provider disabled, while the
/// user was at the provider is never applied, and a concurrent change
/// waits for this transaction and then reconciles its result. Lock order
/// everywhere: provider, then orgs (by ID), then memberships.
pub async fn sync_groups(
    conn: &mut PgConnection,
    p: &Provider,
    user: &User,
    groups: &[String],
    meta: &RequestMeta,
) -> Result<(), ApiError> {
    if !p.kind.is_oidc() {
        return Ok(());
    }
    let Some(current) = db::share_lock_provider(&mut *conn, p.row.id).await? else {
        return Ok(());
    };
    // Kept so mapping changes can be reconciled before the next sign-in.
    db::set_identity_groups(&mut *conn, user.id, p.row.id, groups).await?;
    if !current.enabled {
        return Ok(());
    }
    let settings = stored_settings(&current)?;
    if settings.group_roles.is_empty() {
        return Ok(());
    }
    let Some(org) = lock_default_org(conn).await? else {
        return Ok(());
    };
    let desired = mapped_role(&settings, groups);
    let current = db::org_membership(&mut *conn, user.id, org).await?;
    let principal = super::user_principal(user.id);
    let entry = |action: &str, id: kubeify_core::MembershipId, role: Option<BuiltinRole>| {
        AuditEntry::new(
            action.to_owned(),
            AuditTarget::org(org, "membership", id, &user.email),
        )
        .metadata(json!({
            "user_id": user.id,
            "role": role.map(BuiltinRole::key),
            "provider": p.row.slug,
            "reason": "group_mapping",
        }))
    };
    match (current, desired) {
        (None, Some(role)) => {
            let id = db::create_managed_membership(&mut *conn, user.id, org, role.id(), p.row.id)
                .await?;
            audit::record(
                conn,
                &principal,
                &user.email,
                meta,
                entry("member.sync_add", id, Some(role)),
            )
            .await?;
        }
        (Some((id, current_role, Some(by))), Some(role))
            if by == p.row.id && current_role != role.id() =>
        {
            let was_owner = current_role == BuiltinRole::Owner.id();
            if was_owner && tenancy::count_org_owners_except(&mut *conn, org, id).await? == 0 {
                return Ok(());
            }
            db::update_managed_membership(&mut *conn, id, role.id()).await?;
            audit::record(
                conn,
                &principal,
                &user.email,
                meta,
                entry("member.sync_role_change", id, Some(role)),
            )
            .await?;
        }
        (Some((id, current_role, Some(by))), None) if by == p.row.id => {
            let was_owner = current_role == BuiltinRole::Owner.id();
            if was_owner && tenancy::count_org_owners_except(&mut *conn, org, id).await? == 0 {
                return Ok(());
            }
            tenancy::delete_membership(&mut *conn, id).await?;
            audit::record(
                conn,
                &principal,
                &user.email,
                meta,
                entry("member.sync_remove", id, None),
            )
            .await?;
        }
        _ => {}
    }
    Ok(())
}

/// What a provider's group mapping currently justifies, for
/// [`reconcile_managed_memberships`].
#[derive(Debug, Clone, Copy)]
pub enum MappingState<'a> {
    /// The provider was deleted or disabled: nothing is justified.
    Gone,
    /// The provider is enabled with these kind and settings.
    Active(ProviderKind, &'a ProviderSettings),
}

/// Brings every membership managed by `provider` in line with what its
/// group mapping justifies now, without waiting for the members' next
/// sign-in (spec §10, decisions D4):
///
/// - provider gone (deleted, disabled), not OIDC, or without rules, or the
///   membership is outside the default org: removed;
/// - otherwise the role that the groups recorded at the member's last
///   sign-in map to: none → removed; a less privileged role → downgraded.
///   More privileged roles are only granted at sign-in. When those groups
///   are unknown (recorded before groups were tracked), the membership is
///   left alone and re-evaluated at the member's next sign-in.
///
/// The last org owner is never removed or downgraded. Lock the provider
/// row first (as [`sync_groups`] does); the affected orgs are locked here,
/// in ID order, before the memberships. Runs in the caller's transaction
/// and returns the audit entries to record with it (`reason` says why,
/// e.g. `provider_deleted`).
pub async fn reconcile_managed_memberships(
    conn: &mut PgConnection,
    provider_id: AuthProviderId,
    provider_slug: &str,
    mapping: MappingState<'_>,
    reason: &str,
) -> Result<Vec<AuditEntry>, ApiError> {
    reconcile(conn, provider_id, provider_slug, mapping, reason, None).await
}

/// Removes the memberships of `user` managed by `provider` after the
/// user's identity there was unlinked (reason `identity_unlinked`): with
/// no identity, the provider's groups justify nothing. The last owner of
/// an org is kept. Lock the provider row first and delete the identity
/// before calling (the lock order of [`sync_groups`]: provider, identity,
/// orgs by ID, memberships). Returns the audit entries.
pub async fn remove_unlinked_memberships(
    conn: &mut PgConnection,
    provider_id: AuthProviderId,
    provider_slug: &str,
    user: UserId,
) -> Result<Vec<AuditEntry>, ApiError> {
    reconcile(
        conn,
        provider_id,
        provider_slug,
        MappingState::Gone,
        "identity_unlinked",
        Some(user),
    )
    .await
}

async fn reconcile(
    conn: &mut PgConnection,
    provider_id: AuthProviderId,
    provider_slug: &str,
    mapping: MappingState<'_>,
    reason: &str,
    user: Option<UserId>,
) -> Result<Vec<AuditEntry>, ApiError> {
    let orgs = match user {
        Some(user) => db::user_managed_membership_orgs(&mut *conn, provider_id, user).await?,
        None => db::managed_membership_orgs(&mut *conn, provider_id).await?,
    };
    if orgs.is_empty() {
        return Ok(Vec::new());
    }
    for org in &orgs {
        tenancy::lock_org(&mut *conn, *org).await?;
    }
    let members = match user {
        Some(user) => db::lock_user_managed_memberships(&mut *conn, provider_id, user).await?,
        None => db::lock_managed_memberships(&mut *conn, provider_id).await?,
    };
    let default_org = db::default_org(&mut *conn).await?;
    let mut entries = Vec::new();
    for m in members {
        // Created after the orgs were read: made under the current
        // mapping, and its org is not locked here.
        if !orgs.contains(&m.org_id) {
            continue;
        }
        let current = BuiltinRole::from_id(m.role_id);
        let desired = match mapping {
            MappingState::Active(kind, settings)
                if kind.is_oidc()
                    && !settings.group_roles.is_empty()
                    && Some(m.org_id) == default_org =>
            {
                match &m.groups {
                    Some(groups) => mapped_role(settings, groups),
                    // Only the groups decide here, and they are unknown.
                    None => continue,
                }
            }
            _ => None,
        };
        // Only ever take away: keep the role if it is already at most as
        // privileged as the mapping justifies (smaller = more privileged).
        let action = match (desired, current) {
            (Some(want), Some(have)) if want <= have => continue,
            (Some(want), _) => Some(want),
            (None, _) => None,
        };
        if current == Some(BuiltinRole::Owner)
            && tenancy::count_org_owners_except(&mut *conn, m.org_id, m.id).await? == 0
        {
            continue;
        }
        let (verb, role) = match action {
            Some(role) => {
                db::update_managed_membership(&mut *conn, m.id, role.id()).await?;
                ("member.sync_role_change", Some(role))
            }
            None => {
                tenancy::delete_membership(&mut *conn, m.id).await?;
                ("member.sync_remove", None)
            }
        };
        entries.push(
            AuditEntry::new(
                verb.to_owned(),
                AuditTarget::org(m.org_id, "membership", m.id, &m.email),
            )
            .metadata(json!({
                "user_id": m.user_id,
                "role": role.map(BuiltinRole::key),
                "provider": provider_slug,
                "reason": reason,
            })),
        );
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_errors_are_made_safe_to_log() {
        assert_eq!(untrusted("access_denied", 64), "access_denied");
        assert_eq!(
            untrusted("not allowed\r\nFAKE log line\u{1b}[31m\u{202e}x", 300),
            "not allowedFAKE log line[31mx"
        );
        assert_eq!(untrusted("abcdef", 3), "abc…");
        assert_eq!(untrusted("ééé", 3), "ééé", "counts characters, not bytes");
        assert_eq!(untrusted(&"x".repeat(10_000), 300).chars().count(), 301);
    }

    #[test]
    fn return_paths_stay_in_the_app() {
        assert_eq!(
            safe_return_to(Some("/account/security")),
            "/account/security"
        );
        for bad in [
            "//evil.example",
            "https://evil.example",
            "/\\evil",
            "",
            "javascript:x",
        ] {
            assert_eq!(safe_return_to(Some(bad)), "/", "{bad}");
        }
        assert_eq!(safe_return_to(None), "/");
        // The consent page's long query survives a provider sign-in.
        let consent = format!("/oauth/authorize?client_id={}", "a".repeat(3000));
        assert_eq!(safe_return_to(Some(&consent)), consent);
        let long = format!("/{}", "a".repeat(MAX_RETURN_TO));
        assert_eq!(safe_return_to(Some(&long)), "/");
    }

    #[test]
    fn discovered_endpoints_are_checked() {
        let https = url::Url::parse("https://id.example.com").unwrap();
        assert!(
            check_discovered_endpoints(
                &https,
                &[
                    ("token_endpoint", Some("https://id.example.com/token")),
                    ("userinfo_endpoint", None),
                ],
            )
            .is_ok()
        );
        // Downgrade to plain HTTP, internal plain-HTTP targets, credentials.
        for bad in [
            "http://id.example.com/token",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5/jwks",
            "https://u:p@id.example.com/token",
            "file:///etc/passwd",
        ] {
            assert!(
                check_discovered_endpoints(&https, &[("jwks_uri", Some(bad))]).is_err(),
                "{bad}"
            );
        }
        // A loopback (development) issuer may use http, but its endpoints
        // must then also be loopback.
        let dev = url::Url::parse("http://127.0.0.1:8080").unwrap();
        assert!(
            check_discovered_endpoints(&dev, &[("jwks_uri", Some("http://127.0.0.1:8080/k"))])
                .is_ok()
        );
        assert!(
            check_discovered_endpoints(&dev, &[("jwks_uri", Some("http://10.0.0.5/k"))]).is_err()
        );
        assert!(
            check_discovered_endpoints(&dev, &[("jwks_uri", Some("https://id.example.com/k"))])
                .is_err()
        );
    }

    #[test]
    fn provider_urls() {
        assert!(check_url("https://id.example.com/realms/x").is_ok());
        assert!(check_url("http://127.0.0.1:8080").is_ok());
        assert!(check_url("http://localhost:9000").is_ok());
        assert!(check_url("http://id.example.com").is_err());
        assert!(check_url("https://u:p@id.example.com").is_err());
        assert!(check_url("ftp://id.example.com").is_err());
    }

    #[test]
    fn claims_and_groups() {
        let s = ProviderSettings {
            claims: ClaimMapping {
                email: Some("mail".into()),
                groups: Some("roles".into()),
                ..ClaimMapping::default()
            },
            group_roles: vec![
                GroupRoleMapping {
                    group: "devs".into(),
                    role: "maintainer".into(),
                },
                GroupRoleMapping {
                    group: "ops".into(),
                    role: "admin".into(),
                },
            ],
            ..ProviderSettings::default()
        };
        let claims = json!({"mail": "a@b.c", "email_verified": "true", "preferred_username": "ab", "roles": ["devs", "ops"]});
        let ext = map_claims(&s, "sub1".into(), &claims);
        assert_eq!(ext.email.as_deref(), Some("a@b.c"));
        assert!(ext.email_verified);
        assert_eq!(ext.name.as_deref(), Some("ab"));
        assert_eq!(mapped_role(&s, &ext.groups), Some(BuiltinRole::Admin));
        assert_eq!(
            mapped_role(&s, &["devs".into()]),
            Some(BuiltinRole::Maintainer)
        );
        assert_eq!(mapped_role(&s, &[]), None);
        let unverified = map_claims(
            &ProviderSettings::default(),
            "x".into(),
            &json!({"email": "a@b.c"}),
        );
        assert!(!unverified.email_verified);
    }

    #[test]
    fn settings_validation() {
        let ok = ProviderSettings {
            issuer_url: Some("https://id.example.com".into()),
            ..ProviderSettings::default()
        };
        assert!(validate_settings(ProviderKind::Oidc, &ok).is_empty());
        assert!(!validate_settings(ProviderKind::Oidc, &ProviderSettings::default()).is_empty());
        let ms = ProviderSettings {
            tenant: Some("common".into()),
            ..ProviderSettings::default()
        };
        assert!(!validate_settings(ProviderKind::Microsoft, &ms).is_empty());
        let gh = ProviderSettings {
            group_roles: vec![GroupRoleMapping {
                group: "x".into(),
                role: "admin".into(),
            }],
            ..ProviderSettings::default()
        };
        assert!(!validate_settings(ProviderKind::Github, &gh).is_empty());
        // Group mappings top out at Admin.
        let owner = ProviderSettings {
            issuer_url: Some("https://id.example.com".into()),
            group_roles: vec![GroupRoleMapping {
                group: "x".into(),
                role: "owner".into(),
            }],
            ..ProviderSettings::default()
        };
        let errs = validate_settings(ProviderKind::Oidc, &owner);
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(errs[0].0, "settings/group_roles/0/role");
        assert_eq!(mapped_role(&owner, &["x".into()]), None);
        let admin = ProviderSettings {
            group_roles: vec![GroupRoleMapping {
                group: "x".into(),
                role: "admin".into(),
            }],
            ..owner
        };
        assert!(validate_settings(ProviderKind::Oidc, &admin).is_empty());
    }
}
