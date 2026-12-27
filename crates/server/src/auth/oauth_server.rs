//! Kubeify as the OAuth 2.1 authorization server of its own MCP endpoint
//! (`/api/mcp`): how an app (an MCP client) gets access to a user's account
//! without handling an API token.
//!
//! ```text
//!  app ── 401 at /api/mcp ──▶ /.well-known/oauth-protected-resource
//!      ──▶ /.well-known/oauth-authorization-server
//!  app ── (POST /api/oauth/register) ──▶ client_id
//!  browser ── {base}/oauth/authorize?… ──▶ consent page (dashboard)
//!      ── POST /api/v1/oauth/authorize ──▶ grant + code ──▶ redirect URI
//!  app ── POST /api/oauth/token (code + PKCE verifier) ──▶ access + refresh
//!  app ── /api/mcp, Authorization: Bearer kba_… ──▶ [`authenticate_mcp`]
//! ```
//!
//! **A grant is an API token.** Consent creates an `api_tokens` row with the
//! permissions the user chose, whose secret nobody receives, so permission
//! checks, audit, revocation, expiry and "revoke all tokens" need no second
//! implementation. The OAuth parts live in `kubeify_db::oauth_server`.
//!
//! **Audience.** Access tokens (`kba_…`) work at the MCP endpoint only: the
//! REST API's middleware refuses them, and a token carries the MCP URL it
//! was issued for, which must still be one of this Kubeify's.
//!
//! **Clients are public** (no client secrets): what protects a code is PKCE
//! (S256, mandatory), the exact redirect URI and the user's consent. A
//! client ID is either
//! - an `https` URL serving a metadata document (fetched only while a
//!   signed-in user is on the consent page, behind the guard against
//!   requests into private networks), or
//! - `kbd_` + the registered name and redirect URIs themselves, from the
//!   open registration endpoint. Nothing is stored, so an anonymous caller
//!   has nothing to fill up. It needs no signature either: anyone may
//!   register anything and registration grants nothing, so an ID somebody
//!   composed by hand is worth exactly as much as one Kubeify returned.
//!
//! An invalid authorization request is answered with an error and never
//! with a redirect: until the client and its redirect URI check out,
//! redirecting would send the user wherever a link's author wants.

use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use http::uri::Authority;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use kubeify_backup::destination::OpenContext;
use kubeify_core::authz::{Identity, InstancePermission, Permission, Principal, TokenScopes};
use kubeify_core::secret::constant_time_eq;
use kubeify_core::{Error as CoreError, ErrorCode, SecretString};
use kubeify_db::DbError;
use kubeify_db::oauth_server::{self as db, Grant, RefreshState};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use time::OffsetDateTime;
use url::Url;
use utoipa::ToSchema;

use super::session::{self, TokenRefusal};
use super::tokens;
use crate::actor::RequestMeta;
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::error::ApiError;
use crate::http::RawError;
use crate::state::AppState;

/// The MCP endpoint (the only place access tokens are accepted).
pub const MCP_PATH: &str = "/api/mcp";
/// The protected resource's metadata (RFC 9728), also served with
/// [`MCP_PATH`] appended.
pub const RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
/// The consent page (dashboard).
pub const CONSENT_PATH: &str = "/oauth/authorize";

/// Validity of an authorization code.
pub const CODE_TTL: Duration = Duration::from_secs(120);
/// Validity of an access token.
pub const ACCESS_TTL: Duration = Duration::from_secs(3600);
/// How long after its first use a refresh token still gets a new pair: one
/// app may refresh from several processes at once, or lose an answer.
pub const REFRESH_GRACE: Duration = Duration::from_secs(30);

/// Display prefix of the `api_tokens` rows of connected apps.
pub const GRANT_PREFIX: &str = "oauth";
/// Prefix of stateless client registrations.
const REGISTRATION: &str = "kbd_";
/// Longest `kbd_` client ID.
const MAX_CLIENT_ID: usize = 2048;
/// Longest metadata document URL.
const MAX_CLIENT_URL: usize = 1024;
/// Longest redirect URI (and `oauth_grants.redirect_uri`).
const MAX_REDIRECT_URI: usize = 1024;
/// Longest `state` passed back to the app.
const MAX_STATE: usize = 2048;
/// Longest client name (`api_tokens.name`).
const MAX_CLIENT_NAME: usize = 100;
/// Whole fetch of a client metadata document.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest client metadata document.
const MAX_DOCUMENT: usize = 64 * 1024;

/// Schemes of well-known desktop MCP clients that are not reverse-domain
/// names (RFC 8252 asks for those; these came first).
const APP_SCHEMES: &[&str] = &["cursor", "vscode", "vscode-insiders", "windsurf"];

// ---------------------------------------------------------------- addresses

/// The public address a request was made to: the configured
/// `server.public_base_url` when its `Host` names that, else the effective
/// one (the panel domain once set). Both are valid issuers, and discovery
/// must answer with the one the app asked. No trailing `/`. `None`: this
/// Kubeify has no public address.
#[must_use]
pub fn base_for(state: &AppState, headers: &HeaderMap) -> Option<String> {
    pick_base(
        state.config.server.public_base_url.as_deref(),
        state.public_base_url(),
        headers,
    )
}

fn pick_base(
    configured: Option<&str>,
    effective: Option<String>,
    headers: &HeaderMap,
) -> Option<String> {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.parse::<Authority>().ok());
    let is_host = |base: &str| {
        let (Some(host), Ok(url)) = (&host, Url::parse(base)) else {
            return false;
        };
        let default = if url.scheme() == "http" { 80 } else { 443 };
        url.host_str()
            .is_some_and(|b| b.eq_ignore_ascii_case(host.host()))
            && url.port().unwrap_or(default) == host.port_u16().unwrap_or(default)
    };
    let base = match configured {
        Some(c) if is_host(c) => c.to_owned(),
        _ => effective?,
    };
    Some(base.trim_end_matches('/').to_owned())
}

/// A resource identifier in one spelling (lowercase host, no default port,
/// no trailing `/`).
fn canonical_resource(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    let plain = matches!(url.scheme(), "http" | "https")
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    plain.then(|| url.as_str().trim_end_matches('/').to_owned())
}

/// The MCP URL below `base`, canonical.
fn mcp_url(base: &str) -> Option<String> {
    canonical_resource(&format!("{}{MCP_PATH}", base.trim_end_matches('/')))
}

/// Whether `resource` (canonical) is the MCP endpoint of this Kubeify at
/// one of its current addresses.
fn is_own_resource(state: &AppState, resource: &str) -> bool {
    let is = |base: &str| mcp_url(base).as_deref() == Some(resource);
    state
        .config
        .server
        .public_base_url
        .as_deref()
        .is_some_and(is)
        || state.public_base_url().as_deref().is_some_and(is)
}

/// The protected resource metadata document (RFC 9728). No
/// `scopes_supported`: apps would ask for all of them, and the user picks
/// the permissions on the consent page anyway.
#[must_use]
pub fn resource_metadata(base: &str) -> serde_json::Value {
    json!({
        "resource": format!("{base}{MCP_PATH}"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "resource_name": "Kubeify",
    })
}

/// The authorization server metadata document (RFC 8414).
#[must_use]
pub fn server_metadata(base: &str) -> serde_json::Value {
    json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}{CONSENT_PATH}"),
        "token_endpoint": format!("{base}/api/oauth/token"),
        "registration_endpoint": format!("{base}/api/oauth/register"),
        "revocation_endpoint": format!("{base}/api/oauth/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    })
}

// ------------------------------------------------------------ redirect URIs

fn is_loopback(url: &Url) -> bool {
    url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// Checks a redirect URI: `https`, `http` to this computer only, or an
/// app's own scheme; no fragment and no sign-in details. Browser schemes
/// (`javascript:`, `data:`, …) are none of these.
fn check_redirect_uri(raw: &str) -> Result<Url, &'static str> {
    // Only what every parser reads alike: the URL parser drops tabs and
    // line breaks and turns backslashes into slashes.
    if raw.len() > MAX_REDIRECT_URI || !raw.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return Err("A redirect URI is too long or has invalid characters.");
    }
    if raw.contains('#') {
        return Err("A redirect URI can’t have a fragment.");
    }
    let url = Url::parse(raw).map_err(|_| "A redirect URI is not a valid URL.")?;
    let authority = raw
        .strip_prefix(url.scheme())
        .and_then(|r| r.strip_prefix("://"))
        .map(|r| r.split(['/', '?']).next().unwrap_or_default());
    if authority.is_some_and(|a| a.contains('@')) {
        return Err("A redirect URI can’t have sign-in details.");
    }
    let has_host = authority.is_some_and(|a| !a.is_empty());
    let allowed = match url.scheme() {
        "https" => has_host,
        "http" => has_host && is_loopback(&url),
        // Exactly as written: `scheme()` is lowercase.
        app => raw.starts_with(app) && (APP_SCHEMES.contains(&app) || app.contains('.')),
    };
    if !allowed {
        return Err(
            "A redirect URI must start with https://, point to this computer (http://localhost, http://127.0.0.1 or http://[::1]), or use an app’s own scheme such as com.example.app.",
        );
    }
    Ok(url)
}

/// Whether a request's (checked) redirect URI is the registered one:
/// identical, or on this computer and different only in the port, which an
/// app picks when it starts listening (RFC 8252 §7.3).
fn redirect_matches(registered: &str, raw: &str, url: &Url) -> bool {
    registered == raw
        || (is_loopback(url)
            && check_redirect_uri(registered).is_ok_and(|r| {
                is_loopback(&r)
                    && r.host_str() == url.host_str()
                    && r.path() == url.path()
                    && r.query() == url.query()
            }))
}

/// Where a redirect URI leads, for people: the host, or `scheme:` for an
/// app's own scheme.
#[must_use]
pub fn redirect_host(uri: &str) -> String {
    match Url::parse(uri) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => {
            url.host_str().unwrap_or_default().to_owned()
        }
        Ok(url) => format!("{}:", url.scheme()),
        Err(_) => String::new(),
    }
}

/// `uri` (no fragment) with parameters added after any it already has.
fn with_params(uri: &str, params: &[(&str, &str)]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.extend_pairs(params);
    let sep = match uri.split_once('?') {
        None => "?",
        Some((_, rest)) if rest.is_empty() || rest.ends_with('&') => "",
        Some(_) => "&",
    };
    format!("{uri}{sep}{}", query.finish())
}

// ------------------------------------------------------------------ clients

/// An app asking for access. Everything here is the app's own claim.
#[derive(Debug, Clone)]
pub struct Client {
    /// Client ID.
    pub id: String,
    /// Name, safe to show and to store.
    pub name: String,
    /// The host serving its metadata document (`None`: registered).
    pub host: Option<String>,
    redirect_uris: Vec<String>,
}

/// What a `kbd_` client ID carries.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    name: String,
    redirect_uris: Vec<String>,
}

/// Fallback name of an app that sent none.
const UNNAMED: &str = "MCP client";

/// A client's name made safe to show, log and store: no control, invisible
/// or text-direction characters (which could make it read as something
/// else), one line, at most [`MAX_CLIENT_NAME`] characters. `None`: nothing
/// is left.
fn clean_name(raw: &str) -> Option<String> {
    let hidden = |c: char| {
        matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
    };
    let visible: String = raw.chars().filter(|c| !hidden(*c)).collect();
    let line = super::oauth::untrusted(&visible, usize::MAX)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // One less: a cut is marked with an ellipsis.
    Some(super::oauth::untrusted(&line, MAX_CLIENT_NAME - 1)).filter(|n| !n.is_empty())
}

/// Why a registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationError {
    /// `invalid_redirect_uri`.
    RedirectUri(&'static str),
    /// `invalid_client_metadata`.
    Metadata(&'static str),
}

/// A registration as answered to the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    /// The client ID.
    pub id: String,
    /// The name as Kubeify will show it.
    pub name: String,
    /// The redirect URIs that count.
    pub redirect_uris: Vec<String>,
}

/// "Registers" a client: packs its metadata into the client ID (see the
/// module docs). Redirect URIs Kubeify does not accept are left out (RFC
/// 7591 lets a server change the metadata, and the answer says what counts):
/// apps register all they may use, and one is enough.
pub fn register_client(
    name: Option<&str>,
    mut redirect_uris: Vec<String>,
) -> Result<Registered, RegistrationError> {
    let mut why = "Send at least one redirect URI.";
    redirect_uris.retain(|uri| match check_redirect_uri(uri) {
        Ok(_) => true,
        Err(e) => {
            why = e;
            false
        }
    });
    if redirect_uris.is_empty() {
        return Err(RegistrationError::RedirectUri(why));
    }
    let name = name
        .and_then(clean_name)
        .unwrap_or_else(|| UNNAMED.to_owned());
    let packed = serde_json::to_vec(&Registration {
        name: name.clone(),
        redirect_uris: redirect_uris.clone(),
    })
    .map_err(|_| RegistrationError::Metadata("The metadata can’t be stored."))?;
    let id = format!("{REGISTRATION}{}", tokens::b64(&packed));
    if id.len() > MAX_CLIENT_ID {
        return Err(RegistrationError::Metadata(
            "The client name and redirect URIs are too long. Register fewer redirect URIs.",
        ));
    }
    Ok(Registered {
        id,
        name,
        redirect_uris,
    })
}

/// Unpacks a `kbd_` client ID. It may be hand-made, so everything
/// registration checks is checked again.
fn registered_client(id: &str) -> Option<Client> {
    if id.len() > MAX_CLIENT_ID {
        return None;
    }
    let packed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id.strip_prefix(REGISTRATION)?)
        .ok()?;
    let r: Registration = serde_json::from_slice(&packed).ok()?;
    if r.redirect_uris.is_empty()
        || r.redirect_uris
            .iter()
            .any(|u| check_redirect_uri(u).is_err())
    {
        return None;
    }
    Some(Client {
        id: id.to_owned(),
        name: clean_name(&r.name).unwrap_or_else(|| UNNAMED.to_owned()),
        host: None,
        redirect_uris: r.redirect_uris,
    })
}

/// A client metadata document's URL: `https` on the standard port, with a
/// path, and written the way every parser writes it (no sign-in details,
/// dot segments, default port or uppercase host).
fn document_url(id: &str) -> Option<Url> {
    if id.len() > MAX_CLIENT_URL {
        return None;
    }
    let url = Url::parse(id).ok()?;
    (url.as_str() == id
        && url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.path() != "/")
        .then_some(url)
}

/// The members of a client metadata document Kubeify uses.
#[derive(Deserialize)]
struct ClientDocument {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
}

/// Downloads a client metadata document. The URL comes from whoever wrote
/// the link the user followed, so the guard of other user-supplied
/// addresses applies: no private, metadata or own address, a connection to
/// exactly the addresses that were checked, no proxy, no redirects, bounded
/// size (and time, by the caller).
async fn fetch_document(state: &AppState, url: &Url) -> Result<Vec<u8>, String> {
    let host = url.host_str().ok_or("no host")?.trim_matches(['[', ']']);
    let ctx = OpenContext {
        refused_networks: crate::deploy::git::internal_networks(state)
            .await
            .map_err(|e| e.to_string())?,
        ..OpenContext::default()
    };
    let addrs = kubeify_backup::net::resolve_checked(host, 443, &ctx)
        .await
        .map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addrs)
        .timeout(FETCH_TIMEOUT)
        .user_agent(concat!("Kubeify/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let response = client
        .get(url.clone())
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if response.status() != StatusCode::OK {
        return Err(format!("status {}", response.status().as_u16()));
    }
    crate::outbound::read_capped(response, MAX_DOCUMENT)
        .await
        .map_err(|e| e.to_string())
}

/// The client whose ID is a metadata document's URL.
async fn document_client(state: &AppState, id: &str) -> Result<Client, ApiError> {
    let url = document_url(id)
        .ok_or_else(|| invalid("The app’s client ID is not a valid https address."))?;
    let host = url.host_str().unwrap_or_default().to_owned();
    let unreadable = || {
        invalid(format!(
            "Kubeify couldn’t load the app’s details from {host}. Try again, or contact the app’s developer."
        ))
    };
    let document = tokio::time::timeout(FETCH_TIMEOUT, fetch_document(state, &url))
        .await
        .unwrap_or_else(|_| Err("timed out".to_owned()))
        .map_err(|error| {
            tracing::info!(client_host = %host, %error, "cannot load an OAuth client's metadata document");
            unreadable()
        })?;
    let document: ClientDocument = serde_json::from_slice(&document).map_err(|_| unreadable())?;
    if document.client_id != id {
        return Err(invalid(format!(
            "The app’s details at {host} belong to another client ID."
        )));
    }
    let name = clean_name(&document.client_name)
        .ok_or_else(|| invalid(format!("The app’s details at {host} have no usable name.")))?;
    Ok(Client {
        id: id.to_owned(),
        name,
        host: Some(host),
        redirect_uris: document.redirect_uris,
    })
}

// --------------------------------------------------- authorization requests

/// An app's authorization request: the query parameters the consent page
/// was opened with.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OauthRequest {
    /// Client ID.
    pub client_id: String,
    /// Where to send the browser afterwards.
    pub redirect_uri: String,
    /// Must be `code`.
    pub response_type: String,
    /// PKCE challenge.
    pub code_challenge: String,
    /// Must be `S256`.
    pub code_challenge_method: String,
    /// Permissions the app asks for, separated by spaces (unknown ones are
    /// ignored). They only preselect: the user decides.
    #[serde(default)]
    pub scope: Option<String>,
    /// Passed back to the app unchanged.
    #[serde(default)]
    pub state: Option<String>,
    /// The MCP URL the app wants to use (default: this Kubeify's).
    #[serde(default)]
    pub resource: Option<String>,
}

/// An authorization request that checked out: only these redirect.
#[derive(Debug, Clone)]
pub struct ValidRequest {
    /// The app.
    pub client: Client,
    /// The redirect URI, as sent.
    pub redirect_uri: String,
    /// The redirect URI leads to this computer.
    pub redirect_loopback: bool,
    /// The PKCE challenge.
    pub code_challenge: String,
    /// The MCP URL (canonical).
    pub resource: String,
    /// Org permissions the app asks for.
    pub permissions: Vec<Permission>,
    /// Instance permissions the app asks for.
    pub instance_permissions: Vec<InstancePermission>,
    issuer: String,
    state: Option<String>,
}

impl ValidRequest {
    /// The authorization response: the redirect URI with `outcome` (`code`
    /// or `error`), the app's `state` and this server's `iss` (RFC 9207).
    #[must_use]
    pub fn respond(&self, outcome: (&str, &str)) -> String {
        let mut params = vec![outcome];
        if let Some(state) = &self.state {
            params.push(("state", state.as_str()));
        }
        params.push(("iss", self.issuer.as_str()));
        with_params(&self.redirect_uri, &params)
    }
}

fn invalid(detail: impl Into<String>) -> ApiError {
    super::with_reason(
        ApiError::new(ErrorCode::InvalidInput, detail),
        "invalid_oauth_request",
    )
}

/// Whether `s` is an S256 challenge (base64url of 32 bytes).
fn is_challenge(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `verifier` is well-formed (RFC 7636 §4.1) and belongs to the S256
/// `challenge` (constant time).
fn verifier_matches(verifier: &str, challenge: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        && constant_time_eq(
            tokens::b64(&Sha256::digest(verifier.as_bytes())).as_bytes(),
            challenge.as_bytes(),
        )
}

/// Validates an authorization request. Showing the consent page, approving
/// and denying all start here, each from scratch: nothing the page was told
/// earlier is trusted.
///
/// # Errors
///
/// `422` with a sentence for the user. Never answer it with a redirect.
pub async fn validate(
    state: &AppState,
    headers: &HeaderMap,
    req: &OauthRequest,
) -> Result<ValidRequest, ApiError> {
    let issuer = base_for(state, headers).ok_or_else(|| {
        invalid(
            "Connecting apps needs a public Kubeify address. Ask a Kubeify admin to set the dashboard domain.",
        )
    })?;
    let redirect = check_redirect_uri(&req.redirect_uri).map_err(invalid)?;
    let client = if req.client_id.starts_with(REGISTRATION) {
        registered_client(&req.client_id)
            .ok_or_else(|| invalid("The app’s client ID is damaged. Connect the app again."))?
    } else if req.client_id.starts_with("https://") {
        document_client(state, &req.client_id).await?
    } else {
        return Err(invalid(
            "Kubeify doesn’t know this app. Remove the connection in the app and add it again.",
        ));
    };
    if !client
        .redirect_uris
        .iter()
        .any(|r| redirect_matches(r, &req.redirect_uri, &redirect))
    {
        return Err(invalid(
            "The app asked to be sent to an address it isn’t registered with.",
        ));
    }
    if req.response_type != "code" {
        return Err(invalid(
            "The app asked for a kind of authorization Kubeify doesn’t support (response_type must be “code”).",
        ));
    }
    if req.code_challenge_method != "S256" || !is_challenge(&req.code_challenge) {
        return Err(invalid(
            "The app doesn’t protect the connection as Kubeify requires (PKCE with S256).",
        ));
    }
    let state_param = req.state.clone().filter(|s| !s.is_empty());
    if state_param.as_ref().is_some_and(|s| s.len() > MAX_STATE) {
        return Err(invalid("The app’s state parameter is too long."));
    }
    let resource = match req.resource.as_deref().filter(|r| !r.is_empty()) {
        Some(r) => canonical_resource(r).filter(|r| is_own_resource(state, r)),
        None => mcp_url(&issuer),
    }
    .ok_or_else(|| invalid("The app asked for access to a different server than this Kubeify."))?;
    let mut permissions = Vec::new();
    let mut instance_permissions = Vec::new();
    for name in req.scope.as_deref().unwrap_or_default().split_whitespace() {
        if let Ok(p) = name.parse::<Permission>() {
            if !permissions.contains(&p) {
                permissions.push(p);
            }
        } else if let Ok(p) = name.parse::<InstancePermission>()
            && !instance_permissions.contains(&p)
        {
            instance_permissions.push(p);
        }
    }
    Ok(ValidRequest {
        redirect_loopback: is_loopback(&redirect),
        redirect_uri: req.redirect_uri.clone(),
        code_challenge: req.code_challenge.clone(),
        client,
        resource,
        permissions,
        instance_permissions,
        issuer,
        state: state_param,
    })
}

// ------------------------------------------------------------------- tokens

/// An OAuth error response (RFC 6749 §5.2): `{error, error_description}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OauthError {
    status: StatusCode,
    error: &'static str,
    description: &'static str,
}

impl OauthError {
    /// A `400` with this error code.
    #[must_use]
    pub fn new(error: &'static str, description: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error,
            description,
        }
    }

    fn internal(error: &CoreError) -> Self {
        tracing::error!(error = %crate::error::ErrorChain(error), "OAuth request failed");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error",
            description: "Kubeify could not process the request. Try again.",
        }
    }
}

impl From<CoreError> for OauthError {
    fn from(e: CoreError) -> Self {
        Self::internal(&e)
    }
}

impl From<DbError> for OauthError {
    fn from(e: DbError) -> Self {
        Self::internal(&e.into())
    }
}

impl From<RegistrationError> for OauthError {
    fn from(e: RegistrationError) -> Self {
        match e {
            RegistrationError::RedirectUri(d) => Self::new("invalid_redirect_uri", d),
            RegistrationError::Metadata(d) => Self::new("invalid_client_metadata", d),
        }
    }
}

impl IntoResponse for OauthError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({"error": self.error, "error_description": self.description})),
        )
            .into_response();
        response.extensions_mut().insert(RawError);
        response
    }
}

/// Tokens just issued.
#[derive(Debug)]
pub struct IssuedTokens {
    /// Access token.
    pub access: SecretString,
    /// Refresh token.
    pub refresh: SecretString,
    /// Seconds until the access token expires.
    pub expires_in: i64,
    /// The granted permissions, separated by spaces.
    pub scope: String,
}

/// Issues an access and a refresh token for a locked, live grant.
async fn issue(conn: &mut PgConnection, grant: &Grant) -> Result<IssuedTokens, OauthError> {
    let (access, access_hash) = tokens::generate(tokens::OAUTH_ACCESS)?;
    let (refresh, refresh_hash) = tokens::generate(tokens::OAUTH_REFRESH)?;
    let expires_at = db::insert_tokens(
        conn,
        grant.api_token_id,
        &access_hash,
        &refresh_hash,
        ACCESS_TTL,
    )
    .await?;
    let longest = i64::try_from(ACCESS_TTL.as_secs()).unwrap_or(i64::MAX);
    Ok(IssuedTokens {
        access,
        refresh,
        expires_in: (expires_at - OffsetDateTime::now_utc())
            .whole_seconds()
            .clamp(0, longest),
        scope: grant
            .permissions
            .iter()
            .chain(&grant.instance_permissions)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" "),
    })
}

/// Who ends a grant from the app's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndedBy {
    /// The app itself (revocation endpoint).
    App,
    /// Kubeify, because a code or refresh token was used again.
    Reuse(&'static str),
}

/// Ends a locked grant (audited): its tokens stop working when the
/// transaction commits. Nothing happens if it already ended.
async fn end_grant(
    conn: &mut PgConnection,
    grant: &Grant,
    by: EndedBy,
    meta: &RequestMeta,
) -> Result<(), DbError> {
    let id = grant.api_token_id;
    if kubeify_db::auth::revoke_api_token(&mut *conn, id, grant.user_id)
        .await?
        .is_none()
    {
        return Ok(());
    }
    let (principal, label, reason) = match by {
        EndedBy::App => (
            Principal::Identity(Identity::ApiToken {
                token_id: id,
                user_id: grant.user_id,
                scopes: session::token_scopes(&grant.permissions, &grant.instance_permissions),
            }),
            grant.user_email.as_str(),
            "revoked_by_app",
        ),
        EndedBy::Reuse(reason) => {
            tracing::warn!(token_id = %id, reason, "a connected app was disconnected");
            (Principal::System, "system", reason)
        }
    };
    audit::record(
        conn,
        &principal,
        label,
        meta,
        AuditEntry::new(
            "api_token.revoke",
            AuditTarget::instance("api_token", Some(id.to_string()), &grant.client_name),
        )
        .metadata(json!({"reason": reason, "user_id": grant.user_id})),
    )
    .await
}

/// The `resource` of a token request must be the grant's, and the grant's
/// still an address of this Kubeify (else the app has to connect again, not
/// refresh tokens nothing accepts).
fn check_resource(
    state: &AppState,
    grant: &Grant,
    requested: Option<&str>,
) -> Result<(), OauthError> {
    if requested.is_some_and(|r| canonical_resource(r).as_deref() != Some(grant.resource.as_str()))
    {
        return Err(OauthError::new(
            "invalid_target",
            "The resource is not the one this authorization is for.",
        ));
    }
    if !is_own_resource(state, &grant.resource) {
        return Err(OauthError::new(
            "invalid_grant",
            "This Kubeify’s address changed. Connect again.",
        ));
    }
    Ok(())
}

/// What an app sends to redeem an authorization code.
#[derive(Clone, Copy)]
pub struct CodeRequest<'a> {
    /// The authorization code.
    pub code: &'a str,
    /// The PKCE verifier.
    pub verifier: &'a str,
    /// The client ID.
    pub client_id: &'a str,
    /// The redirect URI. OAuth 2.1 dropped it from this request (PKCE does
    /// its job), OAuth 2.0 clients send it: checked when present.
    pub redirect_uri: Option<&'a str>,
    /// The resource.
    pub resource: Option<&'a str>,
}

impl std::fmt::Debug for CodeRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeRequest")
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

/// Redeems an authorization code for tokens, once. A second valid request
/// (right client, right verifier) means the code or the app's secrets were
/// copied: it ends the grant, and that is committed although the request
/// fails. A request without the right verifier changes nothing, so somebody
/// who only saw the code cannot disconnect the app.
pub async fn redeem_code(
    state: &AppState,
    req: CodeRequest<'_>,
    meta: &RequestMeta,
) -> Result<IssuedTokens, OauthError> {
    let refused = OauthError::new(
        "invalid_grant",
        "The authorization code is invalid, expired, already used or for another client.",
    );
    if !tokens::has_shape(req.code, tokens::OAUTH_CODE) {
        return Err(refused);
    }
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let id = db::grant_of_code(&mut *tx, &tokens::hash(req.code))
        .await?
        .ok_or(refused)?;
    let grant = db::lock_grant(&mut tx, id).await?.ok_or(refused)?;
    if grant.client_id != req.client_id
        || req.redirect_uri.is_some_and(|r| r != grant.redirect_uri)
        || !verifier_matches(req.verifier, &grant.code_challenge)
    {
        return Err(refused);
    }
    if grant.code_used {
        end_grant(&mut tx, &grant, EndedBy::Reuse("code_reused"), meta).await?;
        tx.commit().await.map_err(DbError::from)?;
        return Err(refused);
    }
    if grant.code_expired || !grant.live {
        return Err(refused);
    }
    check_resource(state, &grant, req.resource)?;
    db::code_used(&mut *tx, id).await?;
    let issued = issue(&mut tx, &grant).await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(issued)
}

/// Exchanges a refresh token for a new pair. Each is for one use; using one
/// again more than [`REFRESH_GRACE`] later ends the grant (committed
/// although the request fails): the app or a thief holds an old copy, and
/// there is no telling which.
pub async fn refresh(
    state: &AppState,
    token: &str,
    client_id: &str,
    resource: Option<&str>,
    meta: &RequestMeta,
) -> Result<IssuedTokens, OauthError> {
    let refused = OauthError::new(
        "invalid_grant",
        "The refresh token is invalid, expired, revoked or for another client.",
    );
    if !tokens::has_shape(token, tokens::OAUTH_REFRESH) {
        return Err(refused);
    }
    let hash = tokens::hash(token);
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let id = db::grant_of_token(&mut *tx, &hash).await?.ok_or(refused)?;
    let grant = db::lock_grant(&mut tx, id).await?.ok_or(refused)?;
    if grant.client_id != client_id || !grant.live {
        return Err(refused);
    }
    match db::refresh_state(&mut tx, id, &hash, REFRESH_GRACE).await? {
        None => return Err(refused),
        Some(RefreshState::Reused) => {
            let by = EndedBy::Reuse("refresh_token_reused");
            end_grant(&mut tx, &grant, by, meta).await?;
            tx.commit().await.map_err(DbError::from)?;
            return Err(refused);
        }
        Some(RefreshState::Fresh) => {
            check_resource(state, &grant, resource)?;
            db::refresh_used(&mut *tx, &hash).await?;
        }
        // The first use stays the one the grace period counts from.
        Some(RefreshState::JustUsed) => check_resource(state, &grant, resource)?,
    }
    let issued = issue(&mut tx, &grant).await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(issued)
}

/// Revokes a token on the app's request (RFC 7009). Either kind ends the
/// whole grant: the app is disconnecting, and a refresh token left behind
/// would keep it connected. Unknown tokens are no error.
pub async fn revoke(
    state: &AppState,
    token: &str,
    client_id: Option<&str>,
    meta: &RequestMeta,
) -> Result<(), OauthError> {
    if !tokens::has_shape(token, tokens::OAUTH_ACCESS)
        && !tokens::has_shape(token, tokens::OAUTH_REFRESH)
    {
        return Ok(());
    }
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let Some(id) = db::grant_of_token(&mut *tx, &tokens::hash(token)).await? else {
        return Ok(());
    };
    let Some(grant) = db::lock_grant(&mut tx, id).await? else {
        return Ok(());
    };
    if client_id.is_some_and(|c| c != grant.client_id) {
        return Err(OauthError::new(
            "invalid_grant",
            "The token was issued to another client.",
        ));
    }
    end_grant(&mut tx, &grant, EndedBy::App, meta).await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(())
}

// ------------------------------------------------------------- MCP requests

/// Authenticates a request to the MCP endpoint: `Authorization: Bearer`
/// with an API token (`kbt_…`) or an OAuth access token (`kba_…`), and
/// nothing else, the session cookie in particular (the endpoint has no CSRF
/// protection). Records the token's use.
///
/// # Errors
///
/// The finished response: `401` telling the app where to get a token
/// (`WWW-Authenticate`, RFC 9728 §5.1), `403` while the user has to set up
/// mandatory two-factor authentication, or a `5xx`.
pub async fn authenticate_mcp(
    state: &AppState,
    headers: &HeaderMap,
    ip: Option<IpAddr>,
) -> Result<Identity, Response> {
    let Some(Ok(token)) = session::bearer(headers) else {
        return Err(challenge(state, headers, false));
    };
    match authenticate_token(state, &token, ip).await {
        Ok(identity) => Ok(identity),
        Err(TokenRefusal::Invalid) => Err(challenge(state, headers, true)),
        Err(other) => Err(other.into_response()),
    }
}

async fn authenticate_token(
    state: &AppState,
    token: &str,
    ip: Option<IpAddr>,
) -> Result<Identity, TokenRefusal> {
    if !tokens::has_shape(token, tokens::OAUTH_ACCESS) {
        return session::authenticate_api_token(state, token, ip).await;
    }
    let found = db::lookup_access_token(&state.pool, &tokens::hash(token))
        .await?
        .ok_or(TokenRefusal::Invalid)?;
    if !is_own_resource(state, &found.resource) {
        return Err(TokenRefusal::Invalid);
    }
    session::admit_token(state, &found.token, ip).await
}

/// `401` with the `WWW-Authenticate` challenge; `refused`: a token was sent.
fn challenge(state: &AppState, headers: &HeaderMap, refused: bool) -> Response {
    let mut params = Vec::new();
    if let Some(base) = base_for(state, headers) {
        params.push(format!(
            "resource_metadata=\"{base}{RESOURCE_METADATA_PATH}{MCP_PATH}\""
        ));
    }
    let error = if refused {
        params.push("error=\"invalid_token\"".to_owned());
        super::with_reason(
            ApiError::new(
                ErrorCode::Unauthenticated,
                "The access token is invalid, expired or revoked.",
            ),
            "invalid_token",
        )
    } else {
        ApiError::new(
            ErrorCode::Unauthenticated,
            "Connect with OAuth, or send an API token as “Authorization: Bearer”.",
        )
    };
    let mut response = error.into_response();
    if let Ok(v) = HeaderValue::from_str(format!("Bearer {}", params.join(", ")).trim_end()) {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    response
}

/// The address a connected app's requests came to; `None` for a request
/// with an API token (or none).
pub(crate) fn connected_app_base(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let Some(Ok(token)) = session::bearer(headers) else {
        return None;
    };
    tokens::has_shape(&token, tokens::OAUTH_ACCESS)
        .then(|| base_for(state, headers))
        .flatten()
}

/// The `WWW-Authenticate` value of a `403` for a connected app that lacks
/// the permission `missing` (RFC 6750 §3.1). The scope repeats what it was
/// given, so that the consent page starts from the same permissions plus
/// the new one. Those that show secrets or cover all of Kubeify are only
/// named there: the user ticks them again.
pub(crate) fn scope_challenge(base: &str, granted: &TokenScopes, missing: &str) -> String {
    let mut scope: Vec<&str> = granted.permissions.iter().map(|p| p.as_str()).collect();
    scope.extend(granted.instance.iter().map(|p| p.as_str()));
    if !scope.contains(&missing) {
        scope.push(missing);
    }
    format!(
        "Bearer error=\"insufficient_scope\", scope=\"{}\", resource_metadata=\"{base}{RESOURCE_METADATA_PATH}{MCP_PATH}\"",
        scope.join(" ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(h: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, h.parse().unwrap());
        headers
    }

    #[test]
    fn the_base_url_follows_the_host() {
        let configured = Some("https://203.0.113.7:8443");
        let panel = || Some("https://panel.example.com".to_owned());
        let pick = |h: &str| pick_base(configured, panel(), &host(h)).unwrap();
        assert_eq!(pick("203.0.113.7:8443"), "https://203.0.113.7:8443");
        assert_eq!(pick("panel.example.com"), "https://panel.example.com");
        // Another port, or an unknown host, is never echoed.
        assert_eq!(pick("203.0.113.7"), "https://panel.example.com");
        assert_eq!(pick("evil.example"), "https://panel.example.com");
        assert_eq!(
            pick_base(configured, panel(), &HeaderMap::new()).unwrap(),
            "https://panel.example.com"
        );
        // Default ports and case.
        assert_eq!(
            pick_base(
                Some("https://kubeify.test"),
                panel(),
                &host("KUBEIFY.test:443")
            )
            .unwrap(),
            "https://kubeify.test"
        );
        assert_eq!(
            pick_base(
                Some("https://[2001:db8::1]:8443/"),
                panel(),
                &host("[2001:db8::1]:8443")
            )
            .unwrap(),
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(pick_base(None, None, &host("x")), None);
    }

    #[test]
    fn resources_have_one_spelling() {
        let want = Some("https://kubeify.test/api/mcp".to_owned());
        assert_eq!(mcp_url("https://kubeify.test/"), want);
        for same in [
            "https://kubeify.test/api/mcp",
            "https://KUBEIFY.test:443/api/mcp/",
        ] {
            assert_eq!(canonical_resource(same), want, "{same}");
        }
        for other in [
            "https://kubeify.test/api/mcp?x=1",
            "https://kubeify.test/api/mcp#x",
            "https://u@kubeify.test/api/mcp",
            "kubeify.test",
            "",
        ] {
            assert_eq!(canonical_resource(other), None, "{other}");
        }
        assert_ne!(canonical_resource("https://kubeify.test"), want);
    }

    #[test]
    fn redirect_uris_are_https_loopback_or_an_app_scheme() {
        for ok in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://app.example.com:8443/cb?tenant=1",
            "http://localhost:3118/callback",
            "http://127.0.0.1/",
            "http://[::1]:9/cb",
            "cursor://anysphere.cursor-mcp/oauth/callback",
            "vscode://vscode.microsoft-authentication",
            "com.example.app:/oauth",
        ] {
            assert!(check_redirect_uri(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/relative",
            "http://example.com/cb",
            "http://localhost.evil.example/cb",
            "http://localhost@evil.example/cb",
            "https://user:pw@app.example.com/cb",
            "https://@app.example.com/cb",
            "https://app.example.com/cb#frag",
            "https:app.example.com/cb",
            "https:///app.example.com/cb",
            "HTTPS://app.example.com/cb",
            "https://app.example.com\\@evil.example/",
            "https://app.example.com/a b",
            "https://app.example.com/\ncb",
            "https://bücher.example/cb",
            "javascript:alert(1)//.",
            "data:text/html,x.y",
            "file:///etc/passwd",
            "myapp://callback",
            "CURSOR://x",
        ] {
            assert!(check_redirect_uri(bad).is_err(), "{bad}");
        }
        assert!(check_redirect_uri(&format!("https://a.example/{}", "x".repeat(1100))).is_err());
    }

    #[test]
    fn redirect_uris_match_exactly_except_the_loopback_port() {
        let matches = |registered: &str, requested: &str| {
            redirect_matches(
                registered,
                requested,
                &check_redirect_uri(requested).unwrap(),
            )
        };
        assert!(matches("https://a.example/cb", "https://a.example/cb"));
        assert!(matches("http://127.0.0.1/cb", "http://127.0.0.1:5000/cb"));
        assert!(matches("http://localhost:1/cb", "http://localhost:2/cb"));
        assert!(matches("cursor://x/cb", "cursor://x/cb"));
        for (registered, requested) in [
            ("https://a.example/cb", "https://a.example/cb/"),
            ("https://a.example/cb", "https://a.example/cb?x=1"),
            ("https://a.example/cb", "https://a.example:8443/cb"),
            ("https://a.example/cb", "https://b.example/cb"),
            ("http://localhost/cb", "http://127.0.0.1/cb"),
            ("http://localhost/cb", "http://localhost/other"),
            ("http://localhost/cb", "http://localhost/cb?x=1"),
            ("https://localhost/cb", "http://localhost/cb"),
            ("cursor://x/cb", "cursor://y/cb"),
        ] {
            assert!(!matches(registered, requested), "{registered} {requested}");
        }
    }

    #[test]
    fn redirects_keep_the_query_and_encode_values() {
        assert_eq!(
            with_params(
                "https://a.example/cb",
                &[("code", "c"), ("state", "a&b=c d")]
            ),
            "https://a.example/cb?code=c&state=a%26b%3Dc+d"
        );
        assert_eq!(
            with_params("https://a.example/cb?t=1", &[("code", "c")]),
            "https://a.example/cb?t=1&code=c"
        );
        assert_eq!(
            with_params("https://a.example/cb?", &[("code", "c")]),
            "https://a.example/cb?code=c"
        );
        assert_eq!(
            with_params("com.example.app:/cb", &[("iss", "https://k.test")]),
            "com.example.app:/cb?iss=https%3A%2F%2Fk.test"
        );
        assert_eq!(redirect_host("https://a.example:8443/cb"), "a.example");
        assert_eq!(redirect_host("http://[::1]:9/cb"), "[::1]");
        assert_eq!(redirect_host("cursor://x/cb"), "cursor:");
    }

    #[test]
    fn registrations_round_trip_in_the_client_id() {
        let uris = vec!["http://localhost/cb".to_owned()];
        let Registered { id, name, .. } =
            register_client(Some("Claude Code"), uris.clone()).unwrap();
        assert_eq!(name, "Claude Code");
        assert!(id.starts_with("kbd_"));
        let c = registered_client(&id).unwrap();
        assert_eq!((c.id, c.name, c.host), (id, name, None));
        assert_eq!(c.redirect_uris, uris);

        assert_eq!(register_client(None, uris.clone()).unwrap().name, UNNAMED);
        // What Kubeify does not accept is left out, not a reason to refuse.
        let mixed = vec!["myapp://cb".to_owned(), uris[0].clone()];
        let kept = register_client(None, mixed).unwrap();
        assert_eq!(kept.redirect_uris, uris);
        assert_eq!(registered_client(&kept.id).unwrap().redirect_uris, uris);
        assert!(matches!(
            register_client(None, Vec::new()),
            Err(RegistrationError::RedirectUri(_))
        ));
        assert!(matches!(
            register_client(None, vec!["http://evil.example/".to_owned()]),
            Err(RegistrationError::RedirectUri(_))
        ));
        let long = format!("https://a.example/{}", "x".repeat(900));
        assert!(matches!(
            register_client(None, vec![long.clone(), long]),
            Err(RegistrationError::Metadata(_))
        ));
        // Hand-made IDs pass the same checks.
        let made = |v: serde_json::Value| format!("kbd_{}", tokens::b64(v.to_string().as_bytes()));
        for bad in [
            made(json!({"name": "x", "redirect_uris": []})),
            made(json!({"name": "x", "redirect_uris": ["javascript:alert(1)"]})),
            made(json!({"name": "x"})),
            "kbd_".to_owned(),
            "kbd_!!!".to_owned(),
        ] {
            assert!(registered_client(&bad).is_none(), "{bad}");
        }
        let sly = made(json!({"name": "a\u{202e}b", "redirect_uris": uris}));
        assert_eq!(registered_client(&sly).unwrap().name, "ab");
    }

    #[test]
    fn asking_for_more_keeps_what_was_given() {
        let granted = session::token_scopes(
            &["org:read".to_owned(), "project:read".to_owned()],
            &["instance:mail".to_owned()],
        );
        let challenge = scope_challenge("https://k.test", &granted, "deploy:create");
        assert!(challenge.starts_with("Bearer error=\"insufficient_scope\", "));
        assert!(
            challenge.contains("scope=\"org:read project:read instance:mail deploy:create\""),
            "{challenge}"
        );
        assert!(challenge.ends_with(
            "resource_metadata=\"https://k.test/.well-known/oauth-protected-resource/api/mcp\""
        ));
    }

    #[test]
    fn client_names_are_safe_to_show_and_store() {
        assert_eq!(
            clean_name("  Claude\n Code ").as_deref(),
            Some("Claude Code")
        );
        assert_eq!(
            clean_name("safe\u{202e}\u{2066}\u{200b}\u{61c}\u{1b}[31m").as_deref(),
            Some("safe[31m")
        );
        assert_eq!(clean_name("\u{200b}\u{0} \t"), None);
        let long = clean_name(&"é".repeat(500)).unwrap();
        assert_eq!(long.chars().count(), MAX_CLIENT_NAME);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn metadata_document_urls_are_strict() {
        assert!(document_url("https://claude.ai/oauth/client-metadata").is_some());
        for bad in [
            "https://app.example.com",
            "https://app.example.com/",
            "http://app.example.com/c.json",
            "https://app.example.com:8443/c.json",
            "https://app.example.com:443/c.json",
            "https://user@app.example.com/c.json",
            "https://app.example.com/a/../c.json",
            "https://APP.example.com/c.json",
            "https://app.example.com/c.json#x",
        ] {
            assert!(document_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn pkce_accepts_only_the_right_well_formed_verifier() {
        // RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(is_challenge(challenge));
        assert!(verifier_matches(verifier, challenge));
        assert!(!verifier_matches(&verifier.to_lowercase(), challenge));
        assert!(!verifier_matches(challenge, challenge));
        assert!(!is_challenge("short"));
        assert!(!is_challenge(&"=".repeat(43)));
        let challenge_of = |v: &str| tokens::b64(&Sha256::digest(v.as_bytes()));
        for (v, ok) in [
            ("a".repeat(42), false),
            ("a".repeat(43), true),
            ("a".repeat(128), true),
            ("a".repeat(129), false),
            (format!("{} ", "a".repeat(43)), false),
            (format!("{}é", "a".repeat(43)), false),
        ] {
            assert_eq!(verifier_matches(&v, &challenge_of(&v)), ok, "{v}");
        }
    }
}
