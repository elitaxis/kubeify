//! A small client for Cloudflare's API v4, covering what Kubeify uses:
//! token verification (user and account tokens), accounts, zones, DNS
//! records, Origin CA certificates, rulesets (phase entry points and single
//! rules), zone settings, custom hostnames with the fallback origin, and
//! the public `/ips` list.
//!
//! Every answer is read with a size cap ([`crate::outbound::read_capped`]);
//! lists are paginated up to [`MAX_ITEMS`] items; a `429` (and, for
//! requests that are safe to repeat, a `5xx` or a network error) is retried
//! with backoff, honouring `Retry-After`; failures map to [`CfError`]
//! variants that never contain the token.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Most bytes of one answer read.
pub const MAX_ANSWER: usize = 8 * 1024 * 1024;
/// Most items a paginated list returns (more is an error, not a silent cut).
pub const MAX_ITEMS: usize = 20_000;
/// Longest wait for one retry (a longer `Retry-After` fails the call).
const MAX_RETRY_WAIT: Duration = Duration::from_secs(60);

/// Comment that marks DNS records Kubeify manages (Cloudflare allows 100
/// characters on the Free plan; tags need a paid plan, so the comment is
/// the marker).
pub const MANAGED_COMMENT_PREFIX: &str = "Managed by Kubeify";

/// One entry of Cloudflare's `errors` (or `messages`) array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiMessage {
    /// Cloudflare's error code (0 when absent).
    #[serde(default)]
    pub code: i64,
    /// Message.
    #[serde(default)]
    pub message: String,
}

/// Cloudflare's error list, displayed as `message (code N); ...`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApiErrors(pub Vec<ApiMessage>);

impl std::fmt::Display for ApiErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return f.write_str("no details");
        }
        for (i, e) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            let msg: String = e.message.chars().take(300).collect();
            if e.code == 0 {
                write!(f, "{msg}")?;
            } else {
                write!(f, "{msg} (code {})", e.code)?;
            }
        }
        Ok(())
    }
}

impl ApiErrors {
    /// Whether any error has `code`.
    #[must_use]
    pub fn has(&self, code: i64) -> bool {
        self.0.iter().any(|e| e.code == code)
    }

    /// Whether any message contains `needle` (case-insensitive).
    #[must_use]
    pub fn mentions(&self, needle: &str) -> bool {
        let needle = needle.to_ascii_lowercase();
        self.0
            .iter()
            .any(|e| e.message.to_ascii_lowercase().contains(&needle))
    }
}

/// Codes Cloudflare uses for a token it does not accept at all (as opposed
/// to a valid token without the permission): invalid token, invalid or
/// missing `Authorization` header.
const TOKEN_REJECTED_CODES: &[i64] = &[1000, 1001, 6003, 6111, 9106, 9103];

/// Codes Cloudflare answers with 403 when a feature is not provisioned on
/// the zone (Cloudflare for SaaS; "Custom hostnames" status codes,
/// verified 2026-12-12): 1404 no quota allocated, 1413 no custom metadata
/// access, 1414 no custom origin server access. (1405, quota exceeded, is
/// a limit, not a missing feature.)
const NOT_ENTITLED_403_CODES: &[i64] = &[1404, 1413, 1414];
/// Codes that say a feature is not provisioned whatever the status: 1456
/// "Access to configure this resource has not been granted for this zone.
/// This feature is available with SSL for SaaS." (401, the fallback
/// origin; seen on a real zone without SaaS, 2026-12-12, not documented).
const NOT_ENTITLED_CODES: &[i64] = &[1456];

/// A failed Cloudflare call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CfError {
    /// The token is invalid, disabled or expired (401, or a token error
    /// code).
    #[error("Cloudflare refused the API token: {0}")]
    Auth(ApiErrors),
    /// The token works but lacks the permission (403).
    #[error("the API token lacks the permission: {0}")]
    Forbidden(ApiErrors),
    /// The feature is not provisioned on the zone (Cloudflare for SaaS not
    /// enabled: [`NOT_ENTITLED_403_CODES`], [`NOT_ENTITLED_CODES`]): never a
    /// permission or token problem.
    #[error("not available on this zone at Cloudflare: {0}")]
    NotEntitled(ApiErrors),
    /// No such object (404).
    #[error("not found at Cloudflare: {0}")]
    NotFound(ApiErrors),
    /// The object exists already or changed meanwhile (409).
    #[error("conflict at Cloudflare: {0}")]
    Conflict(ApiErrors),
    /// Cloudflare refused the request (400, 405, 413, 422, ...).
    #[error("Cloudflare refused the request: {errors}")]
    Invalid {
        /// HTTP status.
        status: u16,
        /// Errors.
        errors: ApiErrors,
    },
    /// Still rate limited after the retries.
    #[error("Cloudflare's rate limit was hit; try again in a few minutes")]
    RateLimited {
        /// What `Retry-After` asked for.
        retry_after: Option<Duration>,
    },
    /// Cloudflare failed (5xx).
    #[error("Cloudflare failed (HTTP {status}): {errors}")]
    Server {
        /// HTTP status.
        status: u16,
        /// Errors.
        errors: ApiErrors,
    },
    /// Cloudflare could not be reached.
    #[error("cannot reach Cloudflare: {0}")]
    Network(String),
    /// The answer (or list) was larger than allowed.
    #[error("Cloudflare's answer is larger than Kubeify accepts")]
    TooLarge,
    /// The answer was not what the API documents.
    #[error("unexpected answer from Cloudflare: {0}")]
    Decode(String),
}

impl CfError {
    /// Cloudflare's errors, when it sent some.
    #[must_use]
    pub fn errors(&self) -> Option<&ApiErrors> {
        match self {
            Self::Auth(e)
            | Self::Forbidden(e)
            | Self::NotEntitled(e)
            | Self::NotFound(e)
            | Self::Conflict(e) => Some(e),
            Self::Invalid { errors, .. } | Self::Server { errors, .. } => Some(errors),
            _ => None,
        }
    }
}

/// Retry behaviour (tests shorten it).
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// Retries after the first attempt.
    pub max_retries: u32,
    /// First backoff (doubles each retry, with jitter).
    pub base_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 4,
            base_delay: Duration::from_millis(500),
        }
    }
}

/// Pagination facts of a list answer.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ResultInfo {
    /// Page number.
    #[serde(default)]
    pub page: Option<u64>,
    /// Pages in total.
    #[serde(default)]
    pub total_pages: Option<u64>,
    /// Items on this page.
    #[serde(default)]
    pub count: Option<u64>,
    /// Cursor for the next page (cursor-paginated lists).
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Envelope {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<ApiMessage>,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

/// A Cloudflare API client for one token (or none: `/ips` only).
#[derive(Clone)]
pub struct Client {
    base: String,
    token: Option<Zeroizing<String>>,
    http: reqwest::Client,
    retry: RetryPolicy,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

/// The shared HTTP client (bounded, no redirects, no proxy surprises).
#[must_use]
pub fn http() -> &'static reqwest::Client {
    static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("Kubeify/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, "cannot build the Cloudflare HTTP client");
                reqwest::Client::new()
            })
    })
}

fn is_idempotent(m: &Method) -> bool {
    matches!(
        *m,
        Method::GET | Method::PUT | Method::DELETE | Method::HEAD
    )
}

fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

fn backoff(policy: RetryPolicy, attempt: u32) -> Duration {
    let base = policy
        .base_delay
        .saturating_mul(1_u32 << attempt.min(6))
        .min(MAX_RETRY_WAIT);
    // Up to 25 % jitter so parallel callers spread out.
    let jitter_ms = u64::try_from(base.as_millis() / 4).unwrap_or(0);
    let jitter = if jitter_ms == 0 {
        0
    } else {
        rand::random::<u64>() % jitter_ms
    };
    base + Duration::from_millis(jitter)
}

/// Maps a non-success answer to an error.
#[must_use]
pub fn classify(status: StatusCode, errors: Vec<ApiMessage>) -> CfError {
    let errors = ApiErrors(errors);
    if NOT_ENTITLED_CODES.iter().any(|c| errors.has(*c))
        || (status == StatusCode::FORBIDDEN
            && NOT_ENTITLED_403_CODES.iter().any(|c| errors.has(*c)))
    {
        return CfError::NotEntitled(errors);
    }
    if TOKEN_REJECTED_CODES.iter().any(|c| errors.has(*c)) || status == StatusCode::UNAUTHORIZED {
        return CfError::Auth(errors);
    }
    match status {
        StatusCode::FORBIDDEN => CfError::Forbidden(errors),
        StatusCode::NOT_FOUND => CfError::NotFound(errors),
        StatusCode::CONFLICT => CfError::Conflict(errors),
        StatusCode::TOO_MANY_REQUESTS => CfError::RateLimited { retry_after: None },
        s if s.is_server_error() => CfError::Server {
            status: s.as_u16(),
            errors,
        },
        s => CfError::Invalid {
            status: s.as_u16(),
            errors,
        },
    }
}

fn decode<T: DeserializeOwned>(v: Value) -> Result<T, CfError> {
    serde_json::from_value(v).map_err(|e| CfError::Decode(e.to_string()))
}

impl Client {
    /// A client for `base` (`https://api.cloudflare.com/client/v4`) with
    /// `token` (None: unauthenticated calls only).
    #[must_use]
    pub fn new(base: &str, token: Option<&str>) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            token: token.map(|t| Zeroizing::new(t.trim().to_owned())),
            http: http().clone(),
            retry: RetryPolicy::default(),
        }
    }

    /// The same client with another retry policy.
    #[must_use]
    pub const fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// The same client with another HTTP client (tests).
    #[must_use]
    pub fn with_http(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self
    }

    fn url(&self, path: &str, query: &[(&str, String)]) -> Result<reqwest::Url, CfError> {
        let mut u = reqwest::Url::parse(&format!("{}/{}", self.base, path.trim_start_matches('/')))
            .map_err(|_| CfError::Decode("invalid Cloudflare API URL".into()))?;
        if !query.is_empty() {
            u.query_pairs_mut()
                .extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())));
        }
        Ok(u)
    }

    /// One call (with retries); returns the envelope's `result` and
    /// `result_info`.
    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<(Value, Option<ResultInfo>), CfError> {
        let url = self.url(path, query)?;
        let mut attempt = 0;
        loop {
            let mut req = self.http.request(method.clone(), url.clone());
            if let Some(t) = &self.token {
                req = req.bearer_auth(t.as_str());
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            let outcome = match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let wait = retry_after(&resp);
                    match crate::outbound::read_capped(resp, MAX_ANSWER).await {
                        Ok(bytes) => Ok((status, wait, bytes)),
                        Err(crate::outbound::ReadError::TooLarge(_)) => {
                            return Err(CfError::TooLarge);
                        }
                        Err(crate::outbound::ReadError::Network(e)) => Err(e.to_string()),
                    }
                }
                Err(e) => Err(e.without_url().to_string()),
            };
            let retries_left = attempt < self.retry.max_retries;
            match outcome {
                Err(net) => {
                    if retries_left && is_idempotent(&method) {
                        tokio::time::sleep(backoff(self.retry, attempt)).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(CfError::Network(net));
                }
                Ok((status, wait, bytes)) => {
                    if status == StatusCode::TOO_MANY_REQUESTS
                        || (status.is_server_error()
                            && status != StatusCode::NOT_IMPLEMENTED
                            && is_idempotent(&method))
                    {
                        let delay = wait.unwrap_or_else(|| backoff(self.retry, attempt));
                        if retries_left && delay <= MAX_RETRY_WAIT {
                            tracing::debug!(%status, ?delay, "Cloudflare asked to retry");
                            tokio::time::sleep(delay).await;
                            attempt += 1;
                            continue;
                        }
                        if status == StatusCode::TOO_MANY_REQUESTS {
                            return Err(CfError::RateLimited { retry_after: wait });
                        }
                    }
                    let env: Option<Envelope> = serde_json::from_slice(&bytes).ok();
                    return match env {
                        Some(env) if status.is_success() && env.success => {
                            Ok((env.result, env.result_info))
                        }
                        Some(env) => Err(classify(
                            if status.is_success() {
                                StatusCode::BAD_REQUEST
                            } else {
                                status
                            },
                            env.errors,
                        )),
                        None if status.is_success() => Err(CfError::Decode(
                            "Cloudflare answered something other than JSON".into(),
                        )),
                        None => Err(classify(status, Vec::new())),
                    };
                }
            }
        }
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, CfError> {
        decode(self.call(Method::GET, path, query, None).await?.0)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &Value,
    ) -> Result<T, CfError> {
        decode(self.call(method, path, &[], Some(body)).await?.0)
    }

    async fn delete(&self, path: &str) -> Result<(), CfError> {
        self.call(Method::DELETE, path, &[], None).await.map(|_| ())
    }

    /// Every page of a page-numbered list.
    async fn list<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        per_page: u32,
    ) -> Result<Vec<T>, CfError> {
        let mut out: Vec<T> = Vec::new();
        let mut page: u64 = 1;
        loop {
            let mut q = query.to_vec();
            q.push(("page", page.to_string()));
            q.push(("per_page", per_page.to_string()));
            let (result, info) = self.call(Method::GET, path, &q, None).await?;
            let items: Vec<T> = decode(result)?;
            let n = items.len();
            out.extend(items);
            if out.len() > MAX_ITEMS {
                return Err(CfError::TooLarge);
            }
            let total = info.as_ref().and_then(|i| i.total_pages);
            let more = match total {
                Some(t) => page < t,
                None => n >= per_page as usize,
            };
            if !more || n == 0 {
                return Ok(out);
            }
            page += 1;
        }
    }

    // ------------------------------------------------------------ tokens

    /// Verifies a user-owned token (`GET /user/tokens/verify`).
    pub async fn verify_user_token(&self) -> Result<TokenStatus, CfError> {
        self.get("user/tokens/verify", &[]).await
    }

    /// Verifies an account-owned token
    /// (`GET /accounts/{account_id}/tokens/verify`).
    pub async fn verify_account_token(&self, account_id: &str) -> Result<TokenStatus, CfError> {
        self.get(&format!("accounts/{}/tokens/verify", seg(account_id)), &[])
            .await
    }

    /// Verifies the token, user-owned or account-owned: the user endpoint
    /// first; when it refuses the token, the account endpoint of
    /// `account_hint` and of every account the token can list.
    pub async fn verify_token(&self, account_hint: Option<&str>) -> Result<TokenInfo, CfError> {
        let user_err = match self.verify_user_token().await {
            Ok(s) => {
                return Ok(TokenInfo {
                    kind: TokenKind::User,
                    account_id: None,
                    status: s,
                });
            }
            Err(e @ CfError::Auth(_)) => e,
            Err(e) => return Err(e),
        };
        let mut candidates: Vec<String> = account_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .into_iter()
            .collect();
        if candidates.is_empty() {
            // An account token can usually list the account it belongs to.
            if let Ok(accounts) = self.accounts().await {
                candidates.extend(accounts.into_iter().map(|a| a.id));
            }
        }
        for id in candidates.iter().take(10) {
            match self.verify_account_token(id).await {
                Ok(s) => {
                    return Ok(TokenInfo {
                        kind: TokenKind::Account,
                        account_id: Some(id.clone()),
                        status: s,
                    });
                }
                Err(CfError::Auth(_) | CfError::Forbidden(_) | CfError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(user_err)
    }

    // -------------------------------------------------- accounts, zones

    /// Accounts the token sees.
    pub async fn accounts(&self) -> Result<Vec<Account>, CfError> {
        self.list("accounts", &[], 50).await
    }

    /// Zones the token sees (optionally only `name`).
    pub async fn zones(&self, name: Option<&str>) -> Result<Vec<Zone>, CfError> {
        let q: Vec<(&str, String)> = name.map(|n| ("name", n.to_owned())).into_iter().collect();
        self.list("zones", &q, 50).await
    }

    /// One zone.
    pub async fn zone(&self, zone_id: &str) -> Result<Zone, CfError> {
        self.get(&format!("zones/{}", seg(zone_id)), &[]).await
    }

    // ------------------------------------------------------- DNS records

    /// DNS records of a zone matching `filter`.
    pub async fn dns_records(
        &self,
        zone_id: &str,
        filter: &DnsRecordFilter,
    ) -> Result<Vec<DnsRecord>, CfError> {
        let mut q: Vec<(&str, String)> = Vec::new();
        if let Some(n) = &filter.name {
            q.push(("name.exact", n.clone()));
        }
        if let Some(t) = &filter.record_type {
            q.push(("type", t.clone()));
        }
        if let Some(c) = &filter.comment_startswith {
            q.push(("comment.startswith", c.clone()));
        }
        if let Some(n) = &filter.name_endswith {
            q.push(("name.endswith", n.clone()));
        }
        self.list(&format!("zones/{}/dns_records", seg(zone_id)), &q, 500)
            .await
    }

    /// Creates a DNS record.
    pub async fn create_dns_record(
        &self,
        zone_id: &str,
        record: &NewDnsRecord,
    ) -> Result<DnsRecord, CfError> {
        self.send(
            Method::POST,
            &format!("zones/{}/dns_records", seg(zone_id)),
            &to_value(record)?,
        )
        .await
    }

    /// Replaces a DNS record (every field; `PUT`).
    pub async fn update_dns_record(
        &self,
        zone_id: &str,
        record_id: &str,
        record: &NewDnsRecord,
    ) -> Result<DnsRecord, CfError> {
        self.send(
            Method::PUT,
            &format!("zones/{}/dns_records/{}", seg(zone_id), seg(record_id)),
            &to_value(record)?,
        )
        .await
    }

    /// Changes some fields of a DNS record (`PATCH`).
    pub async fn patch_dns_record(
        &self,
        zone_id: &str,
        record_id: &str,
        fields: &Value,
    ) -> Result<DnsRecord, CfError> {
        self.send(
            Method::PATCH,
            &format!("zones/{}/dns_records/{}", seg(zone_id), seg(record_id)),
            fields,
        )
        .await
    }

    /// Deletes a DNS record (gone already counts as done).
    pub async fn delete_dns_record(&self, zone_id: &str, record_id: &str) -> Result<(), CfError> {
        self.remove_dns_record(zone_id, record_id).await.map(|_| ())
    }

    /// Returns true only for a deletion, so retries do not audit a 404.
    pub(super) async fn remove_dns_record(
        &self,
        zone_id: &str,
        record_id: &str,
    ) -> Result<bool, CfError> {
        match self
            .delete(&format!(
                "zones/{}/dns_records/{}",
                seg(zone_id),
                seg(record_id)
            ))
            .await
        {
            Err(CfError::NotFound(_)) => Ok(false),
            r => r.map(|()| true),
        }
    }

    // -------------------------------------------- Origin CA certificates

    /// Issues an Origin CA certificate for `csr` (`POST /certificates`;
    /// needs Zone → SSL and Certificates → Edit on the names' zones).
    pub async fn create_origin_certificate(
        &self,
        req: &NewOriginCertificate,
    ) -> Result<OriginCertificate, CfError> {
        self.send(Method::POST, "certificates", &to_value(req)?)
            .await
    }

    /// Origin CA certificates of a zone.
    pub async fn origin_certificates(
        &self,
        zone_id: &str,
    ) -> Result<Vec<OriginCertificate>, CfError> {
        self.list("certificates", &[("zone_id", zone_id.to_owned())], 50)
            .await
    }

    /// One Origin CA certificate.
    pub async fn origin_certificate(&self, id: &str) -> Result<OriginCertificate, CfError> {
        self.get(&format!("certificates/{}", seg(id)), &[]).await
    }

    /// Revokes an Origin CA certificate (gone already counts as done).
    pub async fn revoke_origin_certificate(&self, id: &str) -> Result<(), CfError> {
        match self.delete(&format!("certificates/{}", seg(id))).await {
            Err(CfError::NotFound(_)) => Ok(()),
            r => r,
        }
    }

    // ---------------------------------------------------------- rulesets

    /// A zone's entry point ruleset of `phase` (None: the zone has none
    /// yet).
    pub async fn phase_entrypoint(
        &self,
        zone_id: &str,
        phase: &str,
    ) -> Result<Option<Ruleset>, CfError> {
        match self
            .get(
                &format!(
                    "zones/{}/rulesets/phases/{}/entrypoint",
                    seg(zone_id),
                    seg(phase)
                ),
                &[],
            )
            .await
        {
            Ok(r) => Ok(Some(r)),
            Err(CfError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Replaces the rules of a zone's `phase` entry point (creating it).
    /// Replaces **every** rule: callers send back the rules they did not
    /// create unchanged.
    pub async fn put_phase_entrypoint(
        &self,
        zone_id: &str,
        phase: &str,
        rules: &[Rule],
    ) -> Result<Ruleset, CfError> {
        self.send(
            Method::PUT,
            &format!(
                "zones/{}/rulesets/phases/{}/entrypoint",
                seg(zone_id),
                seg(phase)
            ),
            &json!({ "rules": rules }),
        )
        .await
    }

    /// Creates a zone ruleset (the first entry point of a phase).
    pub async fn create_zone_ruleset(
        &self,
        zone_id: &str,
        name: &str,
        phase: &str,
        rules: &[Rule],
    ) -> Result<Ruleset, CfError> {
        self.send(
            Method::POST,
            &format!("zones/{}/rulesets", seg(zone_id)),
            &json!({ "name": name, "kind": "zone", "phase": phase, "rules": rules }),
        )
        .await
    }

    /// Adds one rule to a ruleset (returns the ruleset).
    pub async fn add_rule(
        &self,
        zone_id: &str,
        ruleset_id: &str,
        rule: &Rule,
    ) -> Result<Ruleset, CfError> {
        self.send(
            Method::POST,
            &format!("zones/{}/rulesets/{}/rules", seg(zone_id), seg(ruleset_id)),
            &to_value(rule)?,
        )
        .await
    }

    /// Changes one rule of a ruleset (returns the ruleset).
    pub async fn update_rule(
        &self,
        zone_id: &str,
        ruleset_id: &str,
        rule_id: &str,
        rule: &Rule,
    ) -> Result<Ruleset, CfError> {
        self.send(
            Method::PATCH,
            &format!(
                "zones/{}/rulesets/{}/rules/{}",
                seg(zone_id),
                seg(ruleset_id),
                seg(rule_id)
            ),
            &to_value(rule)?,
        )
        .await
    }

    /// Deletes one rule of a ruleset (gone already counts as done).
    pub async fn delete_rule(
        &self,
        zone_id: &str,
        ruleset_id: &str,
        rule_id: &str,
    ) -> Result<(), CfError> {
        match self
            .delete(&format!(
                "zones/{}/rulesets/{}/rules/{}",
                seg(zone_id),
                seg(ruleset_id),
                seg(rule_id)
            ))
            .await
        {
            Err(CfError::NotFound(_)) => Ok(()),
            r => r,
        }
    }

    /// Moves one rule to the end of its ruleset (only its position
    /// changes).
    pub async fn move_rule_last(
        &self,
        zone_id: &str,
        ruleset_id: &str,
        rule_id: &str,
    ) -> Result<Ruleset, CfError> {
        self.send(
            Method::PATCH,
            &format!(
                "zones/{}/rulesets/{}/rules/{}",
                seg(zone_id),
                seg(ruleset_id),
                seg(rule_id)
            ),
            &json!({ "position": { "after": "" } }),
        )
        .await
    }

    // ------------------------------------- per-hostname origin pull certs

    /// Uploads a client certificate for per-hostname Authenticated Origin
    /// Pulls (`POST /zones/{id}/origin_tls_client_auth/hostnames/certificates`).
    pub async fn upload_hostname_client_cert(
        &self,
        zone_id: &str,
        certificate: &str,
        private_key: &str,
    ) -> Result<HostnameCert, CfError> {
        self.send(
            Method::POST,
            &format!(
                "zones/{}/origin_tls_client_auth/hostnames/certificates",
                seg(zone_id)
            ),
            &json!({ "certificate": certificate, "private_key": private_key }),
        )
        .await
    }

    /// The zone's per-hostname client certificates.
    pub async fn hostname_client_certs(&self, zone_id: &str) -> Result<Vec<HostnameCert>, CfError> {
        self.list(
            &format!(
                "zones/{}/origin_tls_client_auth/hostnames/certificates",
                seg(zone_id)
            ),
            &[],
            50,
        )
        .await
    }

    /// Deletes a per-hostname client certificate (gone counts as done).
    pub async fn delete_hostname_client_cert(
        &self,
        zone_id: &str,
        id: &str,
    ) -> Result<(), CfError> {
        match self
            .delete(&format!(
                "zones/{}/origin_tls_client_auth/hostnames/certificates/{}",
                seg(zone_id),
                seg(id)
            ))
            .await
        {
            Err(CfError::NotFound(_)) => Ok(()),
            r => r,
        }
    }

    /// Associates host names with client certificates (`enabled: None`
    /// removes an association).
    pub async fn set_hostname_client_auth(
        &self,
        zone_id: &str,
        config: &[HostnameAuthConfig],
    ) -> Result<Vec<HostnameAuth>, CfError> {
        self.send(
            Method::PUT,
            &format!("zones/{}/origin_tls_client_auth/hostnames", seg(zone_id)),
            &json!({ "config": config }),
        )
        .await
    }

    /// One host name's association.
    pub async fn hostname_client_auth(
        &self,
        zone_id: &str,
        hostname: &str,
    ) -> Result<HostnameAuth, CfError> {
        let mut reply: Value = self
            .get(
                &format!(
                    "zones/{}/origin_tls_client_auth/hostnames/{}",
                    seg(zone_id),
                    seg(hostname)
                ),
                &[],
            )
            .await?;
        // Cloudflare retains the hostname and its old cert_id after
        // removal. Only an explicit null with a deleted certificate is
        // inert. A disabled or unreadable foreign certificate still owns
        // its association.
        if reply.get("enabled") == Some(&Value::Null) && reply["cert_status"] == "deleted" {
            reply["cert_id"] = Value::Null;
        }
        decode(reply)
    }

    // ------------------------------------------------------ zone settings

    /// One zone setting (`tls_client_auth`, `ssl`, ...).
    pub async fn zone_setting(&self, zone_id: &str, setting: &str) -> Result<ZoneSetting, CfError> {
        self.get(
            &format!("zones/{}/settings/{}", seg(zone_id), seg(setting)),
            &[],
        )
        .await
    }

    /// Changes one zone setting.
    pub async fn set_zone_setting(
        &self,
        zone_id: &str,
        setting: &str,
        value: &Value,
    ) -> Result<ZoneSetting, CfError> {
        self.send(
            Method::PATCH,
            &format!("zones/{}/settings/{}", seg(zone_id), seg(setting)),
            &json!({ "value": value }),
        )
        .await
    }

    // --------------------------------------------------- custom hostnames

    /// Custom hostnames of a zone (optionally only `hostname`).
    pub async fn custom_hostnames(
        &self,
        zone_id: &str,
        hostname: Option<&str>,
    ) -> Result<Vec<CustomHostname>, CfError> {
        let q: Vec<(&str, String)> = hostname
            .map(|h| ("hostname", h.to_owned()))
            .into_iter()
            .collect();
        self.list(&format!("zones/{}/custom_hostnames", seg(zone_id)), &q, 50)
            .await
    }

    /// Creates a custom hostname.
    pub async fn create_custom_hostname(
        &self,
        zone_id: &str,
        req: &NewCustomHostname,
    ) -> Result<CustomHostname, CfError> {
        self.send(
            Method::POST,
            &format!("zones/{}/custom_hostnames", seg(zone_id)),
            &to_value(req)?,
        )
        .await
    }

    /// One custom hostname.
    pub async fn custom_hostname(
        &self,
        zone_id: &str,
        id: &str,
    ) -> Result<CustomHostname, CfError> {
        self.get(
            &format!("zones/{}/custom_hostnames/{}", seg(zone_id), seg(id)),
            &[],
        )
        .await
    }

    /// Changes a custom hostname (e.g. to re-run validation).
    pub async fn patch_custom_hostname(
        &self,
        zone_id: &str,
        id: &str,
        fields: &Value,
    ) -> Result<CustomHostname, CfError> {
        self.send(
            Method::PATCH,
            &format!("zones/{}/custom_hostnames/{}", seg(zone_id), seg(id)),
            fields,
        )
        .await
    }

    /// Deletes a custom hostname (gone already counts as done).
    pub async fn delete_custom_hostname(&self, zone_id: &str, id: &str) -> Result<(), CfError> {
        match self
            .delete(&format!(
                "zones/{}/custom_hostnames/{}",
                seg(zone_id),
                seg(id)
            ))
            .await
        {
            Err(CfError::NotFound(_)) => Ok(()),
            r => r,
        }
    }

    /// The zone's fallback origin for custom hostnames (None: not set).
    pub async fn fallback_origin(&self, zone_id: &str) -> Result<Option<FallbackOrigin>, CfError> {
        match self
            .get::<FallbackOrigin>(
                &format!("zones/{}/custom_hostnames/fallback_origin", seg(zone_id)),
                &[],
            )
            .await
        {
            Ok(f) if f.origin.as_deref().is_some_and(|o| !o.is_empty()) => Ok(Some(f)),
            Ok(_) | Err(CfError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Sets the fallback origin (a proxied record in the zone).
    pub async fn set_fallback_origin(
        &self,
        zone_id: &str,
        origin: &str,
    ) -> Result<FallbackOrigin, CfError> {
        self.send(
            Method::PUT,
            &format!("zones/{}/custom_hostnames/fallback_origin", seg(zone_id)),
            &json!({ "origin": origin }),
        )
        .await
    }

    /// Removes the fallback origin.
    pub async fn delete_fallback_origin(&self, zone_id: &str) -> Result<(), CfError> {
        match self
            .delete(&format!(
                "zones/{}/custom_hostnames/fallback_origin",
                seg(zone_id)
            ))
            .await
        {
            Err(CfError::NotFound(_)) => Ok(()),
            r => r,
        }
    }

    // ---------------------------------------------------------------- IPs

    /// Cloudflare's edge ranges (`GET /ips`, no token needed).
    pub async fn ips(&self) -> Result<IpList, CfError> {
        self.get("ips", &[]).await
    }

    /// A raw call for probes: the error, or the `result` on success.
    pub async fn raw(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Value, CfError> {
        self.call(method, path, query, body).await.map(|(v, _)| v)
    }
}

/// Encodes an ID for use as one path segment (Cloudflare IDs are hex or
/// UUIDs; anything else is percent-encoded rather than trusted).
fn seg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn to_value<T: Serialize>(v: &T) -> Result<Value, CfError> {
    serde_json::to_value(v).map_err(|e| CfError::Decode(e.to_string()))
}

// ================================================================ types

/// `GET .../tokens/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenStatus {
    /// Token ID.
    #[serde(default)]
    pub id: String,
    /// `active`, `disabled` or `expired`.
    #[serde(default)]
    pub status: String,
    /// Expiry (RFC 3339), if any.
    #[serde(default)]
    pub expires_on: Option<String>,
    /// Not valid before (RFC 3339), if set.
    #[serde(default)]
    pub not_before: Option<String>,
}

/// Who owns a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// A user's token (`/user/tokens`).
    User,
    /// An account-owned token (`/accounts/{id}/tokens`).
    Account,
}

impl TokenKind {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Account => "account",
        }
    }
}

/// A verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    /// User or account token.
    pub kind: TokenKind,
    /// The account (account tokens).
    pub account_id: Option<String>,
    /// What Cloudflare reported.
    pub status: TokenStatus,
}

/// An account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// ID.
    pub id: String,
    /// Name.
    #[serde(default)]
    pub name: String,
}

/// A zone's account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneAccount {
    /// Account ID.
    #[serde(default)]
    pub id: String,
    /// Account name.
    #[serde(default)]
    pub name: String,
}

/// A zone's plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZonePlan {
    /// Plan name (`Free Website`, `Pro Website`, ...).
    #[serde(default)]
    pub name: String,
}

/// A zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    /// ID.
    pub id: String,
    /// Name (`example.com`).
    pub name: String,
    /// `active`, `pending`, `initializing`, `moved`, ...
    #[serde(default)]
    pub status: String,
    /// Owning account.
    #[serde(default)]
    pub account: ZoneAccount,
    /// Plan.
    #[serde(default)]
    pub plan: Option<ZonePlan>,
    /// Paused (Cloudflare serves DNS only). None: the answer did not say
    /// (the field is optional in Cloudflare's API): unknown, never
    /// evidence that the zone is not paused (Sol r5 H2).
    #[serde(default)]
    pub paused: Option<bool>,
}

/// Filter of [`Client::dns_records`].
#[derive(Debug, Clone, Default)]
pub struct DnsRecordFilter {
    /// Exact name.
    pub name: Option<String>,
    /// Type (`A`, `CNAME`, ...).
    pub record_type: Option<String>,
    /// Comment prefix.
    pub comment_startswith: Option<String>,
    /// Name suffix (`name.endswith`: records under a name).
    pub name_endswith: Option<String>,
}

/// A DNS record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    /// ID.
    pub id: String,
    /// Full name.
    #[serde(default)]
    pub name: String,
    /// Type.
    #[serde(default, rename = "type")]
    pub record_type: String,
    /// Content.
    #[serde(default)]
    pub content: String,
    /// Proxied through Cloudflare.
    #[serde(default)]
    pub proxied: Option<bool>,
    /// TTL (1: automatic).
    #[serde(default)]
    pub ttl: Option<u32>,
    /// Comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// Tags (`name:value`; paid plans).
    #[serde(default)]
    pub tags: Vec<String>,
}

impl DnsRecord {
    /// Who marked it, as seen by the installation with `marker`.
    #[must_use]
    pub fn owner(&self, marker: &str) -> MarkOwner {
        comment_owner(self.comment.as_deref(), marker)
    }
}

/// Whose marker an object carries, from one installation's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkOwner {
    /// This installation's marker.
    Ours,
    /// Another Kubeify installation's marker: never this one's.
    OtherInstance,
    /// Kubeify's comment without an installation marker (written before
    /// markers existed): treated like a record nobody marked.
    Legacy,
    /// No Kubeify marker.
    None,
}

/// Whether an installation marker looks right (10 lower-case letters or
/// digits).
#[must_use]
pub fn valid_marker(m: &str) -> bool {
    m.len() == 10
        && m.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Who marked a record comment (`Managed by Kubeify <marker> (…)`).
#[must_use]
pub fn comment_owner(comment: Option<&str>, marker: &str) -> MarkOwner {
    let Some(rest) = comment.and_then(|c| c.strip_prefix(MANAGED_COMMENT_PREFIX)) else {
        return MarkOwner::None;
    };
    let rest = rest.trim_start();
    let word = rest.split([' ', '(']).next().unwrap_or_default();
    if valid_marker(word) {
        if word == marker {
            MarkOwner::Ours
        } else {
            MarkOwner::OtherInstance
        }
    } else if rest.is_empty() || rest.starts_with('(') {
        MarkOwner::Legacy
    } else {
        MarkOwner::None
    }
}

/// A record to create or replace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewDnsRecord {
    /// Type.
    #[serde(rename = "type")]
    pub record_type: String,
    /// Full name.
    pub name: String,
    /// Content.
    pub content: String,
    /// TTL (1: automatic).
    pub ttl: u32,
    /// Proxied (A/AAAA/CNAME only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    /// Comment (Kubeify's marker).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Tags (paid plans only; empty is not sent).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// This installation's comment for a record it manages (`marker`: the
/// installation's, see `kubeify_db::cloudflare_dns::instance_marker`), at
/// most 100 characters (Cloudflare's Free-plan limit).
#[must_use]
pub fn owned_comment(marker: &str, detail: &str) -> String {
    let full = if detail.is_empty() {
        format!("{MANAGED_COMMENT_PREFIX} {marker}")
    } else {
        format!("{MANAGED_COMMENT_PREFIX} {marker} ({detail})")
    };
    full.chars().take(100).collect()
}

/// An Origin CA certificate request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewOriginCertificate {
    /// PEM CSR.
    pub csr: String,
    /// Names (FQDNs or `*.zone`).
    pub hostnames: Vec<String>,
    /// `origin-rsa` or `origin-ecc`.
    pub request_type: String,
    /// Days: 7, 30, 90, 365, 730, 1095 or 5475.
    pub requested_validity: u32,
}

/// Validity periods (days) the Origin CA accepts.
pub const ORIGIN_CA_VALIDITY_DAYS: [u32; 7] = [7, 30, 90, 365, 730, 1095, 5475];

/// An Origin CA certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginCertificate {
    /// ID (the serial number).
    pub id: String,
    /// PEM certificate.
    #[serde(default)]
    pub certificate: String,
    /// Names.
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// Expiry (Cloudflare's text form).
    #[serde(default)]
    pub expires_on: Option<String>,
    /// Request type.
    #[serde(default)]
    pub request_type: Option<String>,
    /// Revocation time, when revoked.
    #[serde(default)]
    pub revoked_at: Option<String>,
}

/// A ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ruleset {
    /// ID.
    pub id: String,
    /// Name.
    #[serde(default)]
    pub name: String,
    /// `zone`, `root`, ...
    #[serde(default)]
    pub kind: String,
    /// Phase.
    #[serde(default)]
    pub phase: String,
    /// Version.
    #[serde(default)]
    pub version: Option<String>,
    /// Rules, in order.
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// A rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// ID (set by Cloudflare).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Stable reference chosen by the creator (Kubeify's rules start with
    /// `kubeify_`).
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Filter expression.
    pub expression: String,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Action (`set_config`, ...).
    pub action: String,
    /// Action parameters.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub action_parameters: Value,
    /// Enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// A per-hostname Authenticated Origin Pulls client certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostnameCert {
    /// ID.
    pub id: String,
    /// PEM certificate.
    #[serde(default)]
    pub certificate: Option<String>,
    /// `initializing`, `pending_deployment`, `active`, ...
    #[serde(default)]
    pub status: Option<String>,
}

/// One host name's client certificate association (request).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostnameAuthConfig {
    /// Host name.
    pub hostname: String,
    /// Certificate ID.
    pub cert_id: String,
    /// On, off, or `None` to remove the association.
    pub enabled: Option<bool>,
}

/// One host name's client certificate association.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostnameAuth {
    /// Host name.
    #[serde(default)]
    pub hostname: String,
    /// Certificate ID.
    #[serde(default)]
    pub cert_id: Option<String>,
    /// On.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// `initializing`, `pending_deployment`, `active`, ...
    #[serde(default)]
    pub status: Option<String>,
}

/// A zone setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneSetting {
    /// Setting ID.
    pub id: String,
    /// Value.
    #[serde(default)]
    pub value: Value,
    /// Whether it can be changed.
    #[serde(default)]
    pub editable: Option<bool>,
}

/// A custom hostname's ownership check record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipVerification {
    /// `txt`.
    #[serde(default, rename = "type")]
    pub record_type: Option<String>,
    /// Record name.
    #[serde(default)]
    pub name: Option<String>,
    /// Record value.
    #[serde(default)]
    pub value: Option<String>,
}

/// A custom hostname's ownership check by HTTP (a token the origin serves).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipVerificationHttp {
    /// URL Cloudflare fetches.
    #[serde(default)]
    pub http_url: Option<String>,
    /// Body it expects.
    #[serde(default)]
    pub http_body: Option<String>,
}

/// A certificate validation record of a custom hostname.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationRecord {
    /// TXT name.
    #[serde(default)]
    pub txt_name: Option<String>,
    /// TXT value.
    #[serde(default)]
    pub txt_value: Option<String>,
    /// HTTP URL.
    #[serde(default)]
    pub http_url: Option<String>,
    /// HTTP body.
    #[serde(default)]
    pub http_body: Option<String>,
    /// CNAME.
    #[serde(default)]
    pub cname: Option<String>,
    /// CNAME target.
    #[serde(default)]
    pub cname_target: Option<String>,
    /// Status.
    #[serde(default)]
    pub status: Option<String>,
}

/// A custom hostname's certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomHostnameSsl {
    /// ID.
    #[serde(default)]
    pub id: Option<String>,
    /// `initializing`, `pending_validation`, `active`, ...
    #[serde(default)]
    pub status: Option<String>,
    /// `http`, `txt`, `email`.
    #[serde(default)]
    pub method: Option<String>,
    /// `dv`.
    #[serde(default, rename = "type")]
    pub cert_type: Option<String>,
    /// Records to put in place.
    #[serde(default)]
    pub validation_records: Vec<ValidationRecord>,
    /// Validation errors.
    #[serde(default)]
    pub validation_errors: Vec<Value>,
    /// Expiry.
    #[serde(default)]
    pub expires_on: Option<String>,
    /// TLS settings (`min_tls_version`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Value>,
}

/// A custom hostname (Cloudflare for SaaS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomHostname {
    /// ID.
    pub id: String,
    /// Host name.
    pub hostname: String,
    /// `pending`, `active`, `moved`, `blocked`, ...
    #[serde(default)]
    pub status: Option<String>,
    /// Certificate.
    #[serde(default)]
    pub ssl: Option<CustomHostnameSsl>,
    /// Ownership TXT record.
    #[serde(default)]
    pub ownership_verification: Option<OwnershipVerification>,
    /// Ownership by HTTP token.
    #[serde(default)]
    pub ownership_verification_http: Option<OwnershipVerificationHttp>,
    /// Ownership check errors.
    #[serde(default)]
    pub verification_errors: Vec<String>,
    /// Custom origin.
    #[serde(default)]
    pub custom_origin_server: Option<String>,
    /// Custom origin SNI.
    #[serde(default)]
    pub custom_origin_sni: Option<String>,
    /// Creator's metadata.
    #[serde(default)]
    pub custom_metadata: Option<Value>,
    /// Created.
    #[serde(default)]
    pub created_at: Option<String>,
}

/// A custom hostname's certificate request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewCustomHostnameSsl {
    /// `http` or `txt`.
    pub method: String,
    /// `dv`.
    #[serde(rename = "type")]
    pub cert_type: String,
    /// Settings (`min_tls_version`, ...).
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub settings: Value,
}

/// A custom hostname to create.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewCustomHostname {
    /// Host name.
    pub hostname: String,
    /// Certificate.
    pub ssl: NewCustomHostnameSsl,
    /// Custom origin (else the zone's fallback origin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_origin_server: Option<String>,
    /// SNI sent to the origin (custom origin; plan-dependent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_origin_sni: Option<String>,
    /// Metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_metadata: Option<Value>,
}

/// The fallback origin of a zone's custom hostnames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackOrigin {
    /// Origin name.
    #[serde(default)]
    pub origin: Option<String>,
    /// `initializing`, `pending_deployment`, `active`, ...
    #[serde(default)]
    pub status: Option<String>,
    /// Activation problems.
    #[serde(default)]
    pub errors: Vec<String>,
    /// When the setting was created (RFC 3339).
    #[serde(default)]
    pub created_at: Option<String>,
    /// When it last changed (RFC 3339).
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// `GET /ips`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpList {
    /// IPv4 CIDRs.
    #[serde(default)]
    pub ipv4_cidrs: Vec<String>,
    /// IPv6 CIDRs.
    #[serde(default)]
    pub ipv6_cidrs: Vec<String>,
    /// Digest of the list.
    #[serde(default)]
    pub etag: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live test (2026-12-12, second run): a zone without Cloudflare for
    /// SaaS answers custom hostname calls with 403 code 1404 ("No quota has
    /// been allocated…", with a sales link) and the fallback origin read
    /// with 401 code 1456. Neither is a permission or token problem; a 404
    /// with 1404 elsewhere stays "not found".
    #[test]
    fn saas_entitlement_codes_are_not_permission_problems() {
        let m = |code: i64, message: &str| {
            vec![ApiMessage {
                code,
                message: message.into(),
            }]
        };
        let quota = classify(
            StatusCode::FORBIDDEN,
            m(
                1404,
                "No quota has been allocated for this zone or for this account. If you're not yet enrolled, please fill out this form: https://www.cloudflare.com/plans/enterprise/contact/.",
            ),
        );
        assert!(matches!(quota, CfError::NotEntitled(_)), "{quota:?}");
        assert!(!quota.to_string().contains("permission"), "{quota}");
        let fallback = classify(
            StatusCode::UNAUTHORIZED,
            m(
                1456,
                "Access to configure this resource has not been granted for this zone. This feature is available with SSL for SaaS.",
            ),
        );
        assert!(matches!(fallback, CfError::NotEntitled(_)), "{fallback:?}");
        for code in [1413, 1414] {
            assert!(matches!(
                classify(StatusCode::FORBIDDEN, m(code, "x")),
                CfError::NotEntitled(_)
            ));
        }
        assert!(matches!(
            classify(StatusCode::NOT_FOUND, m(1404, "hostname not found")),
            CfError::NotFound(_)
        ));
        assert!(matches!(
            classify(StatusCode::FORBIDDEN, m(1405, "Quota exceeded")),
            CfError::Forbidden(_)
        ));
    }

    #[test]
    fn errors_map_to_variants() {
        let e = |code: i64| {
            vec![ApiMessage {
                code,
                message: "m".into(),
            }]
        };
        assert!(matches!(
            classify(StatusCode::UNAUTHORIZED, e(1)),
            CfError::Auth(_)
        ));
        assert!(matches!(
            classify(StatusCode::BAD_REQUEST, e(6003)),
            CfError::Auth(_)
        ));
        assert!(matches!(
            classify(StatusCode::FORBIDDEN, e(1000)),
            CfError::Auth(_)
        ));
        assert!(matches!(
            classify(StatusCode::FORBIDDEN, e(10000)),
            CfError::Forbidden(_)
        ));
        assert!(matches!(
            classify(StatusCode::NOT_FOUND, e(7003)),
            CfError::NotFound(_)
        ));
        assert!(matches!(
            classify(StatusCode::CONFLICT, e(81057)),
            CfError::Conflict(_)
        ));
        assert!(matches!(
            classify(StatusCode::BAD_REQUEST, e(9005)),
            CfError::Invalid { status: 400, .. }
        ));
        assert!(matches!(
            classify(StatusCode::BAD_GATEWAY, e(0)),
            CfError::Server { status: 502, .. }
        ));
        let shown = classify(StatusCode::BAD_REQUEST, e(9005)).to_string();
        assert!(shown.contains("m (code 9005)"), "{shown}");
    }

    #[test]
    fn helpers() {
        assert_eq!(seg("abc-123_x.y"), "abc-123_x.y");
        assert_eq!(seg("a/../b?c"), "a%2F..%2Fb%3Fc");
        let ours = owned_comment("abcde12345", "app domain");
        assert_eq!(ours, "Managed by Kubeify abcde12345 (app domain)");
        assert_eq!(
            owned_comment("abcde12345", &"x".repeat(200))
                .chars()
                .count(),
            100
        );
        assert_eq!(comment_owner(Some(&ours), "abcde12345"), MarkOwner::Ours);
        assert_eq!(
            comment_owner(Some(&ours), "zzzzz99999"),
            MarkOwner::OtherInstance
        );
        assert_eq!(
            comment_owner(Some("Managed by Kubeify (app domain)"), "abcde12345"),
            MarkOwner::Legacy
        );
        assert_eq!(
            comment_owner(Some("Managed by Kubeify"), "abcde12345"),
            MarkOwner::Legacy
        );
        assert_eq!(comment_owner(Some("mine"), "abcde12345"), MarkOwner::None);
        assert_eq!(comment_owner(None, "abcde12345"), MarkOwner::None);
        assert!(valid_marker("abcde12345") && !valid_marker("ABCDE12345") && !valid_marker("abc"));
        let rec = DnsRecord {
            id: "1".into(),
            name: "a.example.com".into(),
            record_type: "A".into(),
            content: "192.0.2.1".into(),
            proxied: Some(true),
            ttl: Some(1),
            comment: Some(owned_comment("abcde12345", "app web")),
            tags: vec![],
        };
        assert_eq!(rec.owner("abcde12345"), MarkOwner::Ours);
        assert_eq!(rec.owner("zzzzz99999"), MarkOwner::OtherInstance);
        let body = serde_json::to_value(NewDnsRecord {
            record_type: "A".into(),
            name: "a.example.com".into(),
            content: "192.0.2.1".into(),
            ttl: 1,
            proxied: Some(true),
            comment: None,
            tags: vec![],
        })
        .unwrap();
        assert_eq!(
            body,
            json!({"type": "A", "name": "a.example.com", "content": "192.0.2.1", "ttl": 1, "proxied": true})
        );
        let rule = Rule {
            id: None,
            reference: Some("kubeify_ssl_x".into()),
            expression: "http.host eq \"a.example.com\"".into(),
            description: None,
            action: "set_config".into(),
            action_parameters: json!({"ssl": "strict"}),
            enabled: None,
        };
        assert_eq!(serde_json::to_value(&rule).unwrap()["ref"], "kubeify_ssl_x");
        let dbg = format!("{:?}", Client::new("https://x", Some("secret-token")));
        assert!(!dbg.contains("secret-token"));
    }
}
