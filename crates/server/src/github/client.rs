//! A small GitHub REST client: manifest conversion, installation tokens
//! (cached in memory only, scrubbed on drop), repositories, commit
//! statuses and pull request comments.
//!
//! **SSRF**: the API URL is admin-supplied (GitHub Enterprise Server), so
//! every request resolves the host through [`GuardedResolver`], which
//! drops loopback, link-local/metadata and Kubeify's own private networks
//! (the mesh overlay, the control plane's internal network) unless the
//! host is on `deploy.allowed_internal_hosts`; IP-literal hosts are checked
//! the same way before sending. Redirects are never followed, and proxy
//! variables from the environment are ignored (a proxy would resolve the
//! host again, past the guard). Tokens and
//! JWTs only travel in the `Authorization` header and never appear in
//! errors or logs.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use kubeify_core::validate::net;
use kubeify_db::github::GithubApp;
use reqwest::Method;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::app::{AppKey, Credentials};
use crate::state::AppState;

/// A GitHub API failure (never contains credentials).
#[derive(Debug, thiserror::Error)]
pub enum GithubError {
    /// The host is not allowed (SSRF guard).
    #[error("{0}")]
    HostRefused(String),
    /// Network failure.
    #[error("cannot reach GitHub: {0}")]
    Network(String),
    /// GitHub answered with an error status.
    #[error("GitHub answered {status}: {message}")]
    Status {
        /// HTTP status.
        status: u16,
        /// GitHub's `message`.
        message: String,
    },
    /// The live GitHub repository cannot use this reservation.
    #[error("GitHub runner repository is no longer eligible")]
    RunnerRepositoryChanged,
    /// No authoritative answer about the job. Preserve queued demand.
    #[error("GitHub returned incomplete runner job details")]
    InvalidRunnerJob,
    /// The repository response could not establish eligibility.
    #[error("GitHub returned incomplete runner repository details")]
    InvalidRunnerRepository,
    /// An accepted request whose answer lacks what it should hold, so its
    /// outcome is unknown: look before repeating it.
    #[error("GitHub returned an incomplete answer")]
    InvalidAnswer,
    /// The installation policy no longer authorizes a pending report.
    #[error("GitHub remediation paused by installation policy")]
    RemediationPaused,
    /// Unusable answer or local failure.
    #[error("{0}")]
    Other(String),
}

impl GithubError {
    /// GitHub answered 404 (or 410).
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::Status {
                status: 404 | 410,
                ..
            }
        )
    }

    /// Worth retrying (network, rate limit, server error).
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Network(_)
            | Self::InvalidRunnerJob
            | Self::InvalidRunnerRepository
            | Self::InvalidAnswer => true,
            // GitHub also reports rate limits as 403.
            Self::Status { status, message } => {
                *status == 429
                    || *status >= 500
                    || (*status == 403 && message.to_ascii_lowercase().contains("rate limit"))
            }
            _ => false,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct Guard {
    internal: Vec<String>,
    allowed: Vec<String>,
    /// Whether `internal` was ever loaded (until then nothing is sent).
    ready: bool,
}

fn guard() -> &'static RwLock<Guard> {
    static G: OnceLock<RwLock<Guard>> = OnceLock::new();
    G.get_or_init(|| RwLock::new(Guard::default()))
}

/// The current guard (a poisoned lock still holds the last one written).
fn current_guard() -> Guard {
    guard()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Why an address may not be contacted as `host:port` (`None`: allowed).
/// An allowlist entry `host:port` allows that port only.
fn refused(host: &str, port: u16, ip: IpAddr, g: &Guard) -> Option<&'static str> {
    // Integration tests talk to an in-process mock on loopback.
    if cfg!(feature = "test-auth") && ip.is_loopback() {
        return None;
    }
    if !g.ready {
        return Some("unknown: Kubeify's private networks could not be loaded");
    }
    net::guarded_reason(host, port, ip, &g.internal, &g.allowed)
}

/// DNS resolution that drops addresses Kubeify must not contact. The
/// shared client never allows Kubeify's private networks; an allowlisted
/// `host:port` gets a client that does (the resolver does not see the
/// port).
#[derive(Debug, Default)]
struct GuardedResolver {
    allow_internal: bool,
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let allow_internal = self.allow_internal;
        Box::pin(async move {
            let g = current_guard();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| {
                    let ip = a.ip();
                    if cfg!(feature = "test-auth") && ip.is_loopback() {
                        return true;
                    }
                    g.ready
                        && net::fixed_reason(ip).is_none()
                        && (allow_internal || net::refused_reason(ip, &g.internal).is_none())
                })
                .collect();
            if addrs.is_empty() {
                return Err(format!(
                    "{host} resolves only to addresses Kubeify does not contact (loopback, link-local or its private networks)"
                )
                .into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn build_client(allow_internal: bool) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        // A proxy would resolve the host itself, past the guard.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(5))
        .dns_resolver(Arc::new(GuardedResolver { allow_internal }))
        .user_agent(concat!("Kubeify/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.without_url().to_string())
}

/// The guarded client for `url` (fails closed: never an unguarded one).
fn http_for(url: &url::Url, g: &Guard) -> Result<reqwest::Client, GithubError> {
    static SHARED: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    // Allowlisted hosts: a client whose resolver admits private addresses.
    // Kept too (its resolver reads the current guard at every lookup), so
    // their sends keep pooled connections instead of a TLS handshake each
    // (GLM 9 N3, DS P4 N3).
    static INTERNAL: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(443);
    let built = if net::host_allowed(host, port, &g.allowed) {
        INTERNAL.get_or_init(|| build_client(true)).clone()
    } else {
        SHARED.get_or_init(|| build_client(false)).clone()
    };
    built.map_err(|e| {
        tracing::error!(error = %e, "cannot build the GitHub HTTP client");
        GithubError::Other("the GitHub HTTP client could not be set up".into())
    })
}

/// Refreshes the SSRF guard from the current configuration. When the
/// private networks cannot be loaded the last good guard is kept; with
/// none, requests are refused.
async fn refresh_guard(state: &AppState) -> Result<Guard, GithubError> {
    match crate::deploy::git::internal_networks(state).await {
        Ok(internal) => {
            let mut g = guard()
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.internal = internal;
            g.allowed
                .clone_from(&state.config.deploy.allowed_internal_hosts);
            g.ready = true;
            Ok(g.clone())
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot load Kubeify's private networks for the GitHub SSRF guard");
            let g = current_guard();
            if g.ready {
                Ok(g)
            } else {
                Err(GithubError::Network(
                    "Kubeify's private networks could not be loaded; try again".into(),
                ))
            }
        }
    }
}

/// Checks an IP-literal host before sending (names go through the
/// resolver).
fn check_literal(u: &url::Url, g: &Guard) -> Result<(), GithubError> {
    let ip = match u.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => return Ok(()),
    };
    let port = u.port_or_known_default().unwrap_or(443);
    match refused(&ip.to_string(), port, ip, g) {
        Some(r) => Err(GithubError::HostRefused(format!(
            "{ip} is {r}; Kubeify does not send requests there"
        ))),
        None => Ok(()),
    }
}

/// Most bytes of a GitHub answer read.
const MAX_BODY: usize = 8 * 1024 * 1024;

async fn send(
    state: &AppState,
    method: Method,
    url: &str,
    auth: Option<&str>,
    body: Option<&Value>,
) -> Result<Value, GithubError> {
    let g = refresh_guard(state).await?;
    let parsed = url::Url::parse(url).map_err(|e| GithubError::Other(format!("bad URL: {e}")))?;
    check_literal(&parsed, &g)?;
    let mut req = http_for(&parsed, &g)?
        .request(method, parsed)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(a) = auth {
        req = req.header("Authorization", a);
    }
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| GithubError::Network(e.without_url().to_string()))?;
    let status = resp.status();
    let bytes = read_capped(resp, MAX_BODY).await?;
    let v: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    if !status.is_success() {
        let message: String = v["message"]
            .as_str()
            .unwrap_or_else(|| status.canonical_reason().unwrap_or("error"))
            .chars()
            .filter(|c| !c.is_control())
            .take(300)
            .collect();
        return Err(GithubError::Status {
            status: status.as_u16(),
            message,
        });
    }
    Ok(v)
}

/// Reads an answer chunk by chunk, refusing it as soon as it grows past
/// `cap` (a misbehaving server cannot make Kubeify buffer without bound).
async fn read_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, GithubError> {
    if resp.content_length().is_some_and(|n| n > cap as u64) {
        return Err(GithubError::Other("GitHub's answer is too large".into()));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| GithubError::Network(e.without_url().to_string()))?
    {
        if out.len() + chunk.len() > cap {
            return Err(GithubError::Other("GitHub's answer is too large".into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn api(app: &GithubApp, path: &str) -> String {
    format!("{}{path}", app.api_url.trim_end_matches('/'))
}

/// What a manifest conversion returns.
#[derive(Deserialize)]
pub struct Conversion {
    /// App ID.
    pub id: i64,
    /// Slug.
    pub slug: String,
    /// Name.
    pub name: String,
    /// Client ID.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Client secret.
    #[serde(default)]
    pub client_secret: Option<Zeroizing<String>>,
    /// Webhook secret.
    #[serde(default)]
    pub webhook_secret: Option<Zeroizing<String>>,
    /// Private key.
    pub pem: Zeroizing<String>,
    /// App page.
    #[serde(default)]
    pub html_url: Option<String>,
    /// Owner.
    #[serde(default)]
    pub owner: Option<Value>,
}

impl std::fmt::Debug for Conversion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conversion")
            .field("id", &self.id)
            .field("slug", &self.slug)
            .finish_non_exhaustive()
    }
}

/// Exchanges a manifest `code` for the app's credentials
/// (`POST /app-manifests/{code}/conversions`, unauthenticated).
pub async fn convert_manifest(
    state: &AppState,
    app: &GithubApp,
    code: &str,
) -> Result<Conversion, GithubError> {
    if code.is_empty()
        || code.len() > 100
        || !code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(GithubError::Other("the code is malformed".into()));
    }
    let v = send(
        state,
        Method::POST,
        &api(app, &format!("/app-manifests/{code}/conversions")),
        None,
        None,
    )
    .await?;
    serde_json::from_value(v).map_err(|e| GithubError::Other(format!("unexpected answer: {e}")))
}

/// An app JWT.
fn app_jwt(app: &GithubApp, creds: &Credentials) -> Result<Zeroizing<String>, GithubError> {
    let app_id = app
        .app_id
        .ok_or_else(|| GithubError::Other("the app is not registered yet".into()))?;
    let key = AppKey::from_pem(&creds.pem).map_err(GithubError::Other)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    key.jwt(app_id, now)
        .map(|j| Zeroizing::new(format!("Bearer {j}")))
        .map_err(GithubError::Other)
}

/// The app itself (`GET /app`), to check credentials.
pub async fn get_app(state: &AppState, app: &GithubApp) -> Result<Value, GithubError> {
    let creds = super::app::open(state, app)
        .await
        .map_err(|e| GithubError::Other(e.to_string()))?;
    let jwt = app_jwt(app, &creds)?;
    send(state, Method::GET, &api(app, "/app"), Some(&jwt), None).await
}

/// The app's webhook URL at GitHub (`GET /app/hook/config`, app JWT).
pub async fn hook_url(state: &AppState, app: &GithubApp) -> Result<String, GithubError> {
    let creds = super::app::open(state, app)
        .await
        .map_err(|e| GithubError::Other(e.to_string()))?;
    let jwt = app_jwt(app, &creds)?;
    let v = send(
        state,
        Method::GET,
        &api(app, "/app/hook/config"),
        Some(&jwt),
        None,
    )
    .await?;
    Ok(v["url"].as_str().unwrap_or_default().to_owned())
}

/// Points the app's webhook at `url` (`PATCH /app/hook/config`, app JWT;
/// only the URL changes: the secret, content type and TLS check stay).
pub async fn set_hook_url(state: &AppState, app: &GithubApp, url: &str) -> Result<(), GithubError> {
    let creds = super::app::open(state, app)
        .await
        .map_err(|e| GithubError::Other(e.to_string()))?;
    let jwt = app_jwt(app, &creds)?;
    let body = serde_json::json!({ "url": url });
    let v = send(
        state,
        Method::PATCH,
        &api(app, "/app/hook/config"),
        Some(&jwt),
        Some(&body),
    )
    .await?;
    match v["url"].as_str() {
        Some(now) if now != url => Err(GithubError::Other(format!(
            "GitHub kept the webhook URL {now}"
        ))),
        _ => Ok(()),
    }
}

/// The app's installations (`GET /app/installations`).
pub async fn list_app_installations(
    state: &AppState,
    app: &GithubApp,
) -> Result<Vec<Value>, GithubError> {
    let creds = super::app::open(state, app)
        .await
        .map_err(|e| GithubError::Other(e.to_string()))?;
    let jwt = app_jwt(app, &creds)?;
    let mut out = Vec::new();
    for page in 1..=10 {
        let v = send(
            state,
            Method::GET,
            &api(app, &format!("/app/installations?per_page=100&page={page}")),
            Some(&jwt),
            None,
        )
        .await?;
        let items = v.as_array().cloned().unwrap_or_default();
        let n = items.len();
        out.extend(items);
        if n < 100 {
            break;
        }
    }
    Ok(out)
}

/// A cached installation token.
struct Cached {
    token: Zeroizing<String>,
    until: Instant,
}

type TokenKey = (Uuid, i64, String);

fn cache() -> &'static Mutex<HashMap<TokenKey, Cached>> {
    static C: OnceLock<Mutex<HashMap<TokenKey, Cached>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drops every cached token of an app (credentials changed, app removed).
pub fn forget_app(app: Uuid) {
    if let Ok(mut c) = cache().lock() {
        c.retain(|k, _| k.0 != app);
    }
    super::webhook::forget_secret(app);
}

/// An installation access token (cached until five minutes before it
/// expires). `repository`: scope the token to one repository with
/// `contents: read` (for clones); `None`: the installation's permissions.
pub async fn installation_token(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    repository: Option<i64>,
) -> Result<Zeroizing<String>, GithubError> {
    match repository {
        Some(r) => {
            scoped_token(
                state,
                app,
                installation_id,
                Some(serde_json::json!({"repository_ids": [r],
                    "permissions": {"contents": "read", "metadata": "read"}})),
                format!("clone:{r}"),
            )
            .await
        }
        None => scoped_token(state, app, installation_id, None, "installation".into()).await,
    }
}

/// A token for one repository (`owner/name`) with exactly `permissions`
/// (e.g. `statuses: write`): reporting to one repository never holds a
/// token that could write to the installation's others.
pub async fn repository_token(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    repository: &str,
    permissions: &[(&str, &str)],
) -> Result<Zeroizing<String>, GithubError> {
    let name = repository
        .split_once('/')
        .map(|(_, n)| n)
        .filter(|n| !n.is_empty() && !n.contains('/'))
        .ok_or_else(|| GithubError::Other(format!("not a repository: {repository}")))?;
    let perms: serde_json::Map<String, Value> = permissions
        .iter()
        .map(|(k, v)| ((*k).to_owned(), Value::String((*v).to_owned())))
        .collect();
    let scope = format!(
        "repo:{}:{}",
        repository.to_ascii_lowercase(),
        permissions
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    scoped_token(
        state,
        app,
        installation_id,
        Some(serde_json::json!({"repositories": [name], "permissions": perms})),
        scope,
    )
    .await
}

async fn scoped_token(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    body: Option<Value>,
    scope: String,
) -> Result<Zeroizing<String>, GithubError> {
    let key = (app.id, installation_id, scope);
    if let Ok(mut c) = cache().lock() {
        let now = Instant::now();
        c.retain(|_, v| v.until > now);
        if let Some(t) = c.get(&key) {
            return Ok(t.token.clone());
        }
    }
    let creds = super::app::open(state, app)
        .await
        .map_err(|e| GithubError::Other(e.to_string()))?;
    let jwt = app_jwt(app, &creds)?;
    let v = send(
        state,
        Method::POST,
        &api(
            app,
            &format!("/app/installations/{installation_id}/access_tokens"),
        ),
        Some(&jwt),
        body.as_ref(),
    )
    .await?;
    let token = Zeroizing::new(
        v["token"]
            .as_str()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| GithubError::Other("GitHub returned no token".into()))?
            .to_owned(),
    );
    let lifetime = v["expires_at"]
        .as_str()
        .and_then(|s| {
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
        })
        .map_or(Duration::from_secs(3600), |t| {
            Duration::try_from(t - time::OffsetDateTime::now_utc()).unwrap_or_default()
        });
    let keep = lifetime.saturating_sub(Duration::from_secs(300));
    if !keep.is_zero()
        && let Ok(mut c) = cache().lock()
    {
        c.insert(
            key,
            Cached {
                token: token.clone(),
                until: Instant::now() + keep,
            },
        );
    }
    Ok(token)
}

/// A request as the installation, with a token for one repository.
async fn as_repository(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    (repository, permissions): (&str, &[(&str, &str)]),
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, GithubError> {
    let token = repository_token(state, app, installation_id, repository, permissions).await?;
    let auth = Zeroizing::new(format!("token {}", token.as_str()));
    send(state, method, &api(app, path), Some(&auth), body).await
}

async fn as_installation(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, GithubError> {
    let token = installation_token(state, app, installation_id, None).await?;
    let auth = Zeroizing::new(format!("token {}", token.as_str()));
    send(state, method, &api(app, path), Some(&auth), body).await
}

/// Every repository an installation can access
/// (`GET /installation/repositories`, up to 1000).
pub async fn installation_repositories(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
) -> Result<Vec<Value>, GithubError> {
    let mut out = Vec::new();
    for page in 1..=10 {
        let v = as_installation(
            state,
            app,
            installation_id,
            Method::GET,
            &format!("/installation/repositories?per_page=100&page={page}"),
            None,
        )
        .await?;
        let items = v["repositories"].as_array().cloned().unwrap_or_default();
        let n = items.len();
        out.extend(items);
        if n < 100 {
            break;
        }
    }
    Ok(out)
}

/// An `Authorization` value with exactly `permissions`, pinned to the
/// immutable repository ID so a rename followed by reuse of the old name
/// cannot redirect it.
async fn repository_id_auth(
    state: &AppState,
    app: &GithubApp,
    installation: i64,
    repo_id: i64,
    permissions: &[(&str, &str)],
) -> Result<Zeroizing<String>, GithubError> {
    let mut scope = format!("id:{repo_id}");
    let mut granted = serde_json::Map::new();
    for (name, access) in permissions {
        scope.push_str(&format!(":{name}={access}"));
        granted.insert((*name).to_owned(), Value::from(*access));
    }
    let token = scoped_token(
        state,
        app,
        installation,
        Some(serde_json::json!({"repository_ids": [repo_id], "permissions": granted})),
        scope,
    )
    .await?;
    Ok(Zeroizing::new(format!("token {}", token.as_str())))
}

async fn runner_auth(
    state: &AppState,
    app: &GithubApp,
    installation: i64,
    repo_id: i64,
) -> Result<Zeroizing<String>, GithubError> {
    let permissions = [("actions", "read"), ("administration", "write")];
    repository_id_auth(state, app, installation, repo_id, &permissions).await
}

/// One repository's REST API, with a token holding only the permissions
/// it was opened with.
pub(super) struct RepositoryApi<'a> {
    state: &'a AppState,
    base: String,
    auth: Zeroizing<String>,
}

impl<'a> RepositoryApi<'a> {
    /// GitHub refuses the token (422) when the installation lacks one of
    /// `permissions`.
    pub(super) async fn open(
        state: &'a AppState,
        app: &GithubApp,
        installation: i64,
        repo: &kubeify_db::github::Repository,
        permissions: &[(&str, &str)],
    ) -> Result<Self, GithubError> {
        if !kubeify_core::deploy::spec::valid_github_repository(&repo.full_name) {
            return Err(GithubError::Other("invalid repository name".into()));
        }
        Ok(Self {
            state,
            base: api(app, &format!("/repos/{}", repo.full_name)),
            auth: repository_id_auth(state, app, installation, repo.repository_id, permissions)
                .await?,
        })
    }

    /// `path` follows `/repos/{owner}/{name}`.
    pub(super) async fn get(&self, path: &str) -> Result<Value, GithubError> {
        let url = format!("{}{path}", self.base);
        send(self.state, Method::GET, &url, Some(&self.auth), None).await
    }

    /// `path` follows `/repos/{owner}/{name}`.
    pub(super) async fn post(&self, path: &str, body: &Value) -> Result<Value, GithubError> {
        let url = format!("{}{path}", self.base);
        send(self.state, Method::POST, &url, Some(&self.auth), Some(body)).await
    }
}

pub(super) struct Registration {
    pub id: i64,
    pub private: bool,
    pub config: Zeroizing<String>,
}

/// Check current demand before registering, including on redelivery or
/// after a lost completion webhook. Check visibility live, since a private
/// repository can become public without a fresh installation listing.
pub(super) async fn register_runner(
    state: &AppState,
    app: &GithubApp,
    lease: &kubeify_db::github_runner_jobs::Lease,
    name: &str,
) -> Result<Option<Registration>, GithubError> {
    let repo = &lease.full_name;
    if !kubeify_core::deploy::spec::valid_github_repository(repo) {
        return Err(GithubError::Other("invalid runner repository".into()));
    }
    let auth = runner_auth(state, app, lease.installation_id, lease.repository_id).await?;
    let metadata = send(
        state,
        Method::GET,
        &api(app, &format!("/repos/{repo}")),
        Some(&auth),
        None,
    )
    .await?;
    let (Some(repo_id), Some(private), Some(archived)) = (
        metadata["id"].as_i64(),
        metadata["private"].as_bool(),
        metadata["archived"].as_bool(),
    ) else {
        return Err(GithubError::InvalidRunnerRepository);
    };
    if repo_id != lease.repository_id
        || archived
        || (!private && (!lease.allow_public || lease.docker_build || lease.services))
    {
        return Err(GithubError::RunnerRepositoryChanged);
    }
    let job = send(
        state,
        Method::GET,
        &api(app, &format!("/repos/{repo}/actions/jobs/{}", lease.job_id)),
        Some(&auth),
        None,
    )
    .await?;
    if job["id"].as_i64() != Some(lease.job_id) {
        return Err(GithubError::InvalidRunnerJob);
    }
    match job["status"].as_str() {
        Some("completed" | "in_progress") => return Ok(None),
        Some("queued")
            if super::runners::pool(&job["labels"]) == Some(super::runners::label(lease)) => {}
        Some("queued")
            if job["labels"].as_array().is_some_and(|labels| {
                !labels.is_empty()
                    && labels
                        .iter()
                        .all(|l| l.as_str().is_some_and(|s| !s.is_empty()))
            }) =>
        {
            return Ok(None);
        }
        _ => return Err(GithubError::InvalidRunnerJob),
    }
    let mut response = send(
        state,
        Method::POST,
        &api(
            app,
            &format!("/repos/{repo}/actions/runners/generate-jitconfig"),
        ),
        Some(&auth),
        Some(&serde_json::json!({
            "name": name, "runner_group_id": 1, "labels": [super::runners::label(lease)], "work_folder": "_work"
        })),
    )
    .await?;
    let id = response["runner"]["id"]
        .as_i64()
        .filter(|id| *id > 0)
        .ok_or_else(|| GithubError::Other("GitHub returned no runner ID".into()))?;
    // No credential is needed to retry a later DELETE. Record the ID
    // before even parsing the configuration, so malformed responses are
    // cleaned up after release too. If persistence fails, never dispatch.
    if kubeify_db::github_runner_jobs::remember(&state.pool, lease, id)
        .await
        .is_err()
    {
        let _ = remove_runner(
            state,
            app,
            lease.installation_id,
            lease.repository_id,
            repo,
            id,
        )
        .await;
        return Err(GithubError::Other(
            "cannot record runner registration".into(),
        ));
    }
    match response["encoded_jit_config"].take() {
        Value::String(config) if !config.is_empty() && config.len() <= 64 * 1024 => {
            Ok(Some(Registration {
                id,
                private,
                config: Zeroizing::new(config),
            }))
        }
        _ => Err(GithubError::Other(
            "GitHub returned no usable JIT configuration".into(),
        )),
    }
}

/// Best effort cleanup of a registration that never started a job.
pub(super) async fn remove_runner(
    state: &AppState,
    app: &GithubApp,
    installation: i64,
    repo_id: i64,
    repo: &str,
    id: i64,
) -> Result<(), GithubError> {
    if !kubeify_core::deploy::spec::valid_github_repository(repo) {
        return Err(GithubError::Other("invalid runner repository".into()));
    }
    let auth = runner_auth(state, app, installation, repo_id).await?;
    match send(
        state,
        Method::DELETE,
        &api(app, &format!("/repos/{repo}/actions/runners/{id}")),
        Some(&auth),
        None,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => Ok(()),
        Err(e) => Err(e),
    }
}

/// Sets a commit status (`POST /repos/{repo}/statuses/{sha}`).
pub async fn create_status(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    repository: &str,
    sha: &str,
    body: &Value,
) -> Result<(), GithubError> {
    as_repository(
        state,
        app,
        installation_id,
        (repository, &[("statuses", "write")]),
        Method::POST,
        &format!("/repos/{repository}/statuses/{sha}"),
        Some(body),
    )
    .await
    .map(|_| ())
}

/// Creates a pull request comment; returns its ID.
pub async fn create_comment(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    repository: &str,
    number: i64,
    body: &str,
) -> Result<i64, GithubError> {
    let v = as_repository(
        state,
        app,
        installation_id,
        (repository, &[("pull_requests", "write")]),
        Method::POST,
        &format!("/repos/{repository}/issues/{number}/comments"),
        Some(&serde_json::json!({"body": body})),
    )
    .await?;
    v["id"]
        .as_i64()
        .ok_or_else(|| GithubError::Other("GitHub returned no comment ID".into()))
}

/// Replaces a comment's body.
pub async fn update_comment(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    repository: &str,
    comment_id: i64,
    body: &str,
) -> Result<(), GithubError> {
    as_repository(
        state,
        app,
        installation_id,
        (repository, &[("pull_requests", "write")]),
        Method::PATCH,
        &format!("/repos/{repository}/issues/comments/{comment_id}"),
        Some(&serde_json::json!({"body": body})),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_refuses_internal_addresses() {
        let g = Guard {
            internal: vec!["10.210.0.0/16".into()],
            allowed: vec!["ghe.internal:443".into()],
            ready: true,
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let refused = |h: &str, ip: IpAddr, g: &Guard| super::refused(h, 443, ip, g);
        // The allowlisted port only.
        assert!(super::refused("ghe.internal", 8080, ip("10.210.3.4"), &g).is_some());
        // Not loaded yet: nothing is contacted (outside loopback in tests).
        let unloaded = Guard::default();
        assert!(refused("x", ip("140.82.112.3"), &unloaded).is_some());
        assert!(
            check_literal(
                &url::Url::parse("https://140.82.112.3/api/v3").unwrap(),
                &unloaded
            )
            .is_err()
        );
        assert!(refused("x", ip("169.254.169.254"), &g).is_some());
        assert!(refused("x", ip("10.210.3.4"), &g).is_some());
        assert!(refused("ghe.internal", ip("10.210.3.4"), &g).is_none());
        assert!(refused("ghe.internal", ip("169.254.169.254"), &g).is_some());
        assert!(refused("x", ip("192.168.1.10"), &g).is_none());
        assert!(refused("x", ip("140.82.112.3"), &g).is_none());
        assert_eq!(
            refused("x", ip("127.0.0.1"), &g).is_none(),
            cfg!(feature = "test-auth")
        );
    }

    /// Accepts connections on 127.0.0.1 and counts them, answering each
    /// with `{}`.
    fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read as _, Write as _};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = n.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0_u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
            }
        });
        (port, n)
    }

    /// Child half of [`proxy_env_is_ignored`]: runs only with the
    /// variables the parent sets.
    #[tokio::test]
    #[ignore = "run by proxy_env_is_ignored in a child process"]
    async fn proxy_env_child() {
        let Ok(port) = std::env::var("KUBEIFY_GITHUB_PROXY_TEST_PORT") else {
            return;
        };
        // A name, so the guarded resolver is in play. It refuses loopback
        // (outside `test-auth` builds), so the request must fail without
        // reaching anything; through a proxy it would reach the proxy.
        if let Ok(mut g) = guard().write() {
            g.ready = true;
        }
        let url = url::Url::parse(&format!("http://localhost:{port}/api/v3")).unwrap();
        let r = http_for(&url, &current_guard())
            .unwrap()
            .get(url)
            .send()
            .await;
        if cfg!(feature = "test-auth") {
            assert_eq!(r.unwrap().status().as_u16(), 200);
        } else {
            assert!(r.is_err(), "loopback must be refused");
        }
    }

    /// Proxy variables never route GitHub (Enterprise Server) traffic past
    /// the guarded resolver (the child process gets them; tests cannot set
    /// the environment).
    #[test]
    fn proxy_env_is_ignored() {
        let (port, hits) = counting_listener();
        let (proxy_port, proxy_hits) = counting_listener();
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "github::client::tests::proxy_env_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("KUBEIFY_GITHUB_PROXY_TEST_PORT", port.to_string())
            .env("HTTP_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env("HTTPS_PROXY", &proxy)
            .env("ALL_PROXY", &proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        assert_eq!(proxy_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            cfg!(feature = "test-auth")
        );
    }

    #[test]
    fn transient_errors() {
        assert!(GithubError::Network("x".into()).is_transient());
        assert!(
            GithubError::Status {
                status: 502,
                message: String::new()
            }
            .is_transient()
        );
        assert!(
            GithubError::Status {
                status: 429,
                message: String::new()
            }
            .is_transient()
        );
        let forbidden = |message: &str| GithubError::Status {
            status: 403,
            message: message.into(),
        };
        assert!(forbidden("You have exceeded a secondary rate limit").is_transient());
        assert!(!forbidden("Resource not accessible by integration").is_transient());
        assert!(GithubError::InvalidAnswer.is_transient());
        assert!(
            !GithubError::Status {
                status: 422,
                message: String::new()
            }
            .is_transient()
        );
        assert!(
            GithubError::Status {
                status: 404,
                message: String::new()
            }
            .is_not_found()
        );
    }
}

#[cfg(test)]
mod read_tests {
    use super::*;

    fn response(body: Vec<u8>) -> reqwest::Response {
        reqwest::Response::from(http::Response::new(body))
    }

    #[tokio::test]
    async fn answers_are_read_up_to_a_cap() {
        assert_eq!(
            read_capped(response(vec![1; 10]), 10).await.unwrap().len(),
            10
        );
        assert!(matches!(
            read_capped(response(vec![1; 11]), 10).await,
            Err(GithubError::Other(_))
        ));
    }
}
