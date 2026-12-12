//! A stateful mock of Cloudflare's API v4 for tests (n76 and later
//! Cloudflare phases): tokens (user and account, with per-zone
//! permissions), accounts, zones, DNS records, Origin CA certificates,
//! rulesets, zone settings, custom hostnames with the fallback origin, and
//! `/ips`.
//!
//! It mimics the behaviour Kubeify relies on: a token's permission is
//! checked before the request body (403, code 10000), Origin CA answers a
//! zone it cannot access with 400 code 1010, lists are page-numbered with
//! `result_info`, and `throttle(n)` makes the next `n` requests answer 429
//! with `Retry-After: 0`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use serde_json::{Value, json};

/// Zone-level permissions of a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Perm {
    /// Zone → Zone → Read (listing).
    ZoneRead,
    /// Zone → DNS → Edit.
    Dns,
    /// Zone → SSL and Certificates → Edit.
    Ssl,
    /// Zone → Config Rules → Edit.
    ConfigRules,
    /// Zone → Zone Settings → Edit.
    ZoneSettings,
    /// Zone → Config Rules → Read (no edit).
    ConfigRulesRead,
    /// Zone → SSL and Certificates → Read (no edit): reads per-hostname
    /// origin-pull associations.
    SslRead,
}

/// Every zone permission.
pub const ALL_PERMS: [Perm; 5] = [
    Perm::ZoneRead,
    Perm::Dns,
    Perm::Ssl,
    Perm::ConfigRules,
    Perm::ZoneSettings,
];

/// A token the mock knows.
#[derive(Debug, Clone)]
pub struct Token {
    /// Cloudflare's token ID.
    pub id: String,
    /// `Some(account)`: an account-owned token.
    pub account: Option<String>,
    /// `active`, `disabled`, `expired`.
    pub status: String,
    /// RFC 3339 expiry.
    pub expires_on: Option<String>,
    /// Permissions per zone ID.
    pub perms: BTreeMap<String, BTreeSet<Perm>>,
}

/// A zone.
#[derive(Debug, Clone)]
pub struct Zone {
    /// ID.
    pub id: String,
    /// Name.
    pub name: String,
    /// Account ID.
    pub account: String,
    /// Cloudflare for SaaS enabled.
    pub saas: bool,
    /// `active` (default), `pending`, ...
    pub status: String,
    /// Cloudflare is paused for the zone.
    pub paused: bool,
}

/// Mutable state.
#[derive(Debug, Default)]
pub struct Inner {
    /// Tokens by secret.
    pub tokens: BTreeMap<String, Token>,
    /// Accounts `(id, name)`.
    pub accounts: Vec<(String, String)>,
    /// Zones.
    pub zones: Vec<Zone>,
    /// DNS records by ID (each has `zone_id`).
    pub records: BTreeMap<String, Value>,
    /// Origin CA certificates by ID.
    pub origin_certs: BTreeMap<String, Value>,
    /// Rulesets by ID (each has `zone_id`).
    pub rulesets: BTreeMap<String, Value>,
    /// Zone settings `(zone, setting)` → value.
    pub settings: BTreeMap<(String, String), Value>,
    /// Custom hostnames by ID (each has `zone_id`).
    pub custom_hostnames: BTreeMap<String, Value>,
    /// Fallback origin per zone.
    pub fallback: BTreeMap<String, String>,
    /// When each fallback origin was created (set by a `PUT` that found
    /// none; RFC 3339). Missing: answered without timestamps.
    pub fallback_created: BTreeMap<String, String>,
    /// The next fallback origin `PUT`s take effect but answer 500.
    pub lose_fallback_answers: u32,
    /// Fallback origin reads (`GET`) fail (503).
    pub fail_fallback_reads: bool,
    /// Fallback origin answers carry no timestamps.
    pub fallback_without_times: bool,
    /// Zone reads (`GET /zones/{id}`) fail (503).
    pub fail_zone_reads: bool,
    /// Zone answers (`GET /zones`, `GET /zones/{id}`) omit the optional
    /// `paused` field.
    pub zone_without_paused: bool,
    /// The next `n` DNS record writes (`POST`/`PUT`) are answered only
    /// after the given delay (`(n, delay)`).
    pub slow_record_writes: (u32, std::time::Duration),
    /// DNS record IDs whose `PUT` is refused (400).
    pub refuse_record_updates: BTreeSet<String>,
    /// Record IDs whose deletion fails.
    pub refuse_record_deletes: BTreeSet<String>,
    /// Record listings under a name (`name.endswith`) fail (400).
    pub fail_endswith: bool,
    /// Host names someone else creates (with exactly the settings of the
    /// request) right before Kubeify's create of them arrives: the create
    /// then gets Cloudflare's duplicate answer.
    pub race_creates: BTreeSet<String>,
    /// Per-hostname origin-pull client certificates by ID (each has
    /// `zone_id`).
    pub aop_certs: BTreeMap<String, Value>,
    /// Per-hostname origin-pull associations by (zone, host).
    pub aop_hosts: BTreeMap<(String, String), Value>,
    /// Per-hostname origin-pull uploads are refused (no entitlement).
    pub aop_refused: bool,
    /// Host names whose per-hostname origin-pull association Cloudflare
    /// refuses (400).
    pub aop_refused_hosts: BTreeSet<String>,
    /// Origin CA revocations fail (500).
    pub revoke_fails: bool,
    /// `/ips` answer (`None`: 500).
    pub ips: Option<Value>,
    /// Requests left to answer with 429.
    pub throttle: u32,
    /// Every request, `METHOD path`.
    pub calls: Vec<String>,
    /// Custom hostname creates still to "lose" their answer: created, but
    /// answered with a 500.
    pub lose_create_answers: u32,
    /// `/probe/{host}/…` answers Cloudflare's own 526 for an active custom
    /// hostname whose effective SSL mode is Full (strict) (Cloudflare
    /// checking the origin certificate against the customer's `Host` with
    /// a custom origin).
    pub strict_checks_host: bool,
    /// Where `/probe/{host}/…` sends the request when it "reaches the
    /// origin" (the Kubeify server under test: `http://addr`); `None`:
    /// answers `200 probe` (an origin that is not Kubeify's route).
    pub origin: Option<String>,
    /// Host names whose probes answer an application's own 526 (with
    /// `cf-ray`, but not Cloudflare's structured error).
    pub app_526: BTreeSet<String>,
    next_id: u64,
}

/// The mock (cheap to clone).
#[derive(Debug, Clone, Default)]
pub struct MockCloudflare {
    /// State.
    pub inner: Arc<Mutex<Inner>>,
}

fn ok(result: Value) -> Response {
    (
        StatusCode::OK,
        axum::Json(json!({"success": true, "errors": [], "messages": [], "result": result})),
    )
        .into_response()
}

fn err(status: StatusCode, code: i64, message: &str) -> Response {
    (
        status,
        axum::Json(json!({"success": false, "errors": [{"code": code, "message": message}], "messages": [], "result": null})),
    )
        .into_response()
}

fn denied() -> Response {
    err(StatusCode::FORBIDDEN, 10000, "Authentication error")
}

fn page(items: Vec<Value>, q: &BTreeMap<String, String>) -> Response {
    let per: usize = q.get("per_page").and_then(|p| p.parse().ok()).unwrap_or(20);
    let page: usize = q
        .get("page")
        .and_then(|p| p.parse().ok())
        .unwrap_or(1)
        .max(1);
    let total = items.len();
    let pages = total.div_ceil(per.max(1)).max(1);
    let slice: Vec<Value> = items.into_iter().skip((page - 1) * per).take(per).collect();
    (
        StatusCode::OK,
        axum::Json(json!({"success": true, "errors": [], "messages": [], "result": slice,
            "result_info": {"page": page, "per_page": per, "count": slice.len(), "total_count": total, "total_pages": pages}})),
    )
        .into_response()
}

impl MockCloudflare {
    /// An empty mock.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an account.
    pub fn account(&self, id: &str, name: &str) -> &Self {
        self.inner
            .lock()
            .unwrap()
            .accounts
            .push((id.into(), name.into()));
        self
    }

    /// Adds a zone (ID `zone-<name>`).
    pub fn zone(&self, name: &str, account: &str, saas: bool) -> String {
        let id = format!("zone-{}", name.replace('.', "-"));
        self.inner.lock().unwrap().zones.push(Zone {
            id: id.clone(),
            name: name.into(),
            account: account.into(),
            saas,
            status: "active".into(),
            paused: false,
        });
        id
    }

    /// Pauses (or resumes) Cloudflare for a zone.
    pub fn set_zone_paused(&self, zone: &str, paused: bool) {
        for z in &mut self.inner.lock().unwrap().zones {
            if z.id == zone {
                z.paused = paused;
            }
        }
    }

    /// Refuses `PUT`s of a DNS record from now on (or accepts them again).
    pub fn refuse_record_update(&self, id: &str, on: bool) {
        let mut i = self.inner.lock().unwrap();
        if on {
            i.refuse_record_updates.insert(id.to_owned());
        } else {
            i.refuse_record_updates.remove(id);
        }
    }

    /// Sets a zone's status (`pending` until its nameservers point at
    /// Cloudflare, `active`).
    pub fn set_zone_status(&self, zone: &str, status: &str) {
        for z in &mut self.inner.lock().unwrap().zones {
            if z.id == zone {
                z.status = status.into();
            }
        }
    }

    /// Adds an association of a host name with a client certificate
    /// someone else uploaded (per-hostname origin pulls).
    pub fn add_foreign_aop(&self, zone: &str, host: &str) -> String {
        let mut i = self.inner.lock().unwrap();
        i.next_id += 1;
        let id = format!("ext-aopc{:04}", i.next_id);
        i.aop_certs.insert(
            id.clone(),
            json!({"id": id, "zone_id": zone, "certificate": "FOREIGN", "status": "active"}),
        );
        i.aop_hosts.insert(
            (zone.to_owned(), host.to_owned()),
            json!({"hostname": host, "cert_id": id, "enabled": true, "status": "active", "zone_id": zone}),
        );
        id
    }

    /// Changes a DNS record in place.
    pub fn edit_record(&self, id: &str, f: impl FnOnce(&mut Value)) {
        if let Some(r) = self.inner.lock().unwrap().records.get_mut(id) {
            f(r);
        }
    }

    /// Adds a token with `perms` on each of `zones` (zone IDs).
    pub fn token(&self, secret: &str, account: Option<&str>, zones: &[(&str, &[Perm])]) {
        let n = self.inner.lock().unwrap().tokens.len();
        self.inner.lock().unwrap().tokens.insert(
            secret.into(),
            Token {
                id: format!("tok{n}"),
                account: account.map(Into::into),
                status: "active".into(),
                expires_on: None,
                perms: zones
                    .iter()
                    .map(|(z, p)| ((*z).to_owned(), p.iter().copied().collect()))
                    .collect(),
            },
        );
    }

    /// Changes a token.
    pub fn edit_token(&self, secret: &str, f: impl FnOnce(&mut Token)) {
        if let Some(t) = self.inner.lock().unwrap().tokens.get_mut(secret) {
            f(t);
        }
    }

    /// Makes the next `n` requests answer 429.
    pub fn throttle(&self, n: u32) {
        self.inner.lock().unwrap().throttle = n;
    }

    /// Requests seen so far.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.inner.lock().unwrap().calls.clone()
    }

    /// Adds a custom hostname someone else created (`created_at`
    /// RFC 3339) with `origin` as its custom origin and HTTP validation.
    pub fn add_custom_hostname(
        &self,
        zone: &str,
        host: &str,
        origin: &str,
        created_at: &str,
    ) -> String {
        let mut i = self.inner.lock().unwrap();
        i.next_id += 1;
        let id = format!("ext-ch{:04}", i.next_id);
        let h = json!({"id": id, "zone_id": zone, "hostname": host, "status": "active",
            "ssl": {"id": format!("ssl-{id}"), "status": "active", "method": "http", "type": "dv",
                    "settings": {"min_tls_version": "1.2"}, "validation_records": []},
            "custom_origin_server": origin, "custom_origin_sni": null,
            "verification_errors": [], "created_at": created_at});
        i.custom_hostnames.insert(id.clone(), h);
        id
    }

    /// Sets a custom hostname's statuses (`status`, `ssl.status`).
    pub fn set_hostname_status(&self, hostname: &str, status: &str, ssl_status: &str) {
        let mut i = self.inner.lock().unwrap();
        for h in i.custom_hostnames.values_mut() {
            if h["hostname"] == hostname {
                h["status"] = json!(status);
                h["ssl"]["status"] = json!(ssl_status);
                if status == "active" {
                    h["ownership_verification"] = Value::Null;
                }
            }
        }
    }

    /// A custom hostname by name, as the mock holds it.
    #[must_use]
    pub fn hostname(&self, hostname: &str) -> Option<Value> {
        self.inner
            .lock()
            .unwrap()
            .custom_hostnames
            .values()
            .find(|h| h["hostname"] == hostname)
            .cloned()
    }

    /// Where probes that reach the origin go (the server under test).
    pub fn set_origin(&self, url: &str) {
        self.inner.lock().unwrap().origin = Some(url.to_owned());
    }

    /// Removes a zone (deleted or moved to another account): every request
    /// for it answers 404 from now on.
    pub fn remove_zone(&self, zone: &str) {
        self.inner.lock().unwrap().zones.retain(|z| z.id != zone);
    }

    /// Enables Cloudflare for SaaS on a zone.
    pub fn enable_saas(&self, zone: &str) {
        for z in &mut self.inner.lock().unwrap().zones {
            if z.id == zone {
                z.saas = true;
            }
        }
    }

    /// Sets the `/ips` answer (`None`: fails).
    pub fn set_ips(&self, v4: &[&str], v6: &[&str]) {
        self.inner.lock().unwrap().ips =
            Some(json!({"ipv4_cidrs": v4, "ipv6_cidrs": v6, "etag": "e1"}));
    }

    /// Every DNS record (each has `zone_id`).
    #[must_use]
    pub fn records(&self) -> Vec<Value> {
        self.inner
            .lock()
            .unwrap()
            .records
            .values()
            .cloned()
            .collect()
    }

    /// The A/AAAA/CNAME records named `name`.
    #[must_use]
    pub fn records_named(&self, name: &str) -> Vec<Value> {
        self.records()
            .into_iter()
            .filter(|r| {
                r["name"] == name && matches!(r["type"].as_str(), Some("A" | "AAAA" | "CNAME"))
            })
            .collect()
    }

    /// Adds a record someone else created (no Kubeify comment).
    pub fn add_record(&self, zone: &str, record_type: &str, name: &str, content: &str) -> String {
        let mut i = self.inner.lock().unwrap();
        i.next_id += 1;
        let id = format!("ext{:04}", i.next_id);
        i.records.insert(
            id.clone(),
            json!({"id": id, "zone_id": zone, "type": record_type, "name": name,
                   "content": content, "proxied": false, "ttl": 1, "tags": []}),
        );
        id
    }

    /// Sets a zone setting (`ssl`, `tls_client_auth`, ...).
    pub fn set_setting(&self, zone: &str, setting: &str, value: Value) {
        self.inner
            .lock()
            .unwrap()
            .settings
            .insert((zone.to_owned(), setting.to_owned()), value);
    }

    /// A zone setting (`off` when never set).
    #[must_use]
    pub fn setting(&self, zone: &str, setting: &str) -> Value {
        self.inner
            .lock()
            .unwrap()
            .settings
            .get(&(zone.to_owned(), setting.to_owned()))
            .cloned()
            .unwrap_or(json!("off"))
    }

    /// The rules of a zone's `phase` entry point.
    #[must_use]
    pub fn phase_rules(&self, zone: &str, phase: &str) -> Vec<Value> {
        self.inner
            .lock()
            .unwrap()
            .rulesets
            .values()
            .find(|r| r["zone_id"] == zone && r["phase"] == phase)
            .and_then(|r| r["rules"].as_array().cloned())
            .unwrap_or_default()
    }

    /// Adds a rule someone else created to a zone's `phase` entry point
    /// (creating it).
    pub fn add_foreign_rule(&self, zone: &str, phase: &str, rule: Value) {
        let mut i = self.inner.lock().unwrap();
        let existing = i
            .rulesets
            .iter()
            .find(|(_, r)| r["zone_id"] == zone && r["phase"] == phase)
            .map(|(k, _)| k.clone());
        let id = existing.unwrap_or_else(|| {
            i.next_id += 1;
            format!("rs{:04}", i.next_id)
        });
        let mut r = rule;
        r["id"] = json!(format!("foreign-{}", rules_len_hint()));
        let set = i.rulesets.entry(id.clone()).or_insert_with(|| {
            json!({"id": id, "zone_id": zone, "name": "default", "kind": "zone", "phase": phase, "rules": []})
        });
        set["rules"].as_array_mut().unwrap().push(r);
    }

    /// Per-hostname origin-pull associations (`hostname`, `cert_id`,
    /// `enabled`, `status`, `zone_id`).
    #[must_use]
    pub fn aop_hosts(&self) -> Vec<Value> {
        self.inner
            .lock()
            .unwrap()
            .aop_hosts
            .values()
            .cloned()
            .collect()
    }

    /// Per-hostname origin-pull client certificates uploaded.
    #[must_use]
    pub fn aop_certs(&self) -> Vec<Value> {
        self.inner
            .lock()
            .unwrap()
            .aop_certs
            .values()
            .cloned()
            .collect()
    }

    /// Refuses per-hostname origin-pull uploads from now on.
    pub fn refuse_aop(&self) {
        self.inner.lock().unwrap().aop_refused = true;
    }

    /// Refuses associating `host` with a per-hostname client certificate.
    pub fn refuse_aop_host(&self, host: &str) {
        self.inner
            .lock()
            .unwrap()
            .aop_refused_hosts
            .insert(host.to_owned());
    }

    /// Makes Origin CA revocations fail (or work again).
    pub fn fail_revocations(&self, on: bool) {
        self.inner.lock().unwrap().revoke_fails = on;
    }

    /// Origin CA certificates issued so far.
    #[must_use]
    pub fn origin_certs(&self) -> Vec<Value> {
        self.inner
            .lock()
            .unwrap()
            .origin_certs
            .values()
            .cloned()
            .collect()
    }

    /// Serves on a free local port; returns `http://127.0.0.1:<port>`.
    pub async fn serve(&self) -> String {
        let app = Router::new()
            .route("/ips", get(ips))
            .route("/probe/{host}/{*rest}", get(probe))
            .fallback(any(dispatch))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }
}

/// An HTTPS request to a customer domain "through Cloudflare": answered
/// (with `cf-ray`) only for an active custom hostname; Cloudflare's own
/// structured `526` when [`Inner::strict_checks_host`] is set and the
/// effective SSL mode is strict (the zone's mode, then each `ssl` rule
/// naming the host, in order); else passed on to [`Inner::origin`] with
/// the customer's `Host` (the edge routing the end-to-end check's path to
/// the control plane), or `200 probe`.
async fn probe(
    State(m): State<MockCloudflare>,
    Path((host, rest)): Path<(String, String)>,
) -> Response {
    let (status, origin, app_526) = {
        let mut i = m.inner.lock().unwrap();
        i.calls.push(format!("PROBE {host}"));
        let Some(h) = i
            .custom_hostnames
            .values()
            .find(|h| h["hostname"] == host.as_str() && h["status"] == "active")
            .cloned()
        else {
            return (StatusCode::NOT_FOUND, "not through Cloudflare").into_response();
        };
        let zone = h["zone_id"].as_str().unwrap_or_default().to_owned();
        let mut mode = i
            .settings
            .get(&(zone.clone(), "ssl".to_owned()))
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "full".to_owned());
        if let Some(rs) = i
            .rulesets
            .values()
            .find(|r| r["zone_id"] == zone.as_str() && r["phase"] == "http_config_settings")
        {
            for r in rs["rules"].as_array().cloned().unwrap_or_default() {
                if r["expression"]
                    .as_str()
                    .is_some_and(|e| e.contains(&format!("\"{host}\"")))
                    && let Some(m) = r["action_parameters"]["ssl"].as_str()
                {
                    mode = m.to_owned();
                }
            }
        }
        let strict = i.strict_checks_host && mode == "strict";
        (strict, i.origin.clone(), i.app_526.contains(&host))
    };
    if status {
        return (
            StatusCode::from_u16(526).unwrap(),
            [("cf-ray", "mock-ray"), ("content-type", "application/problem+json")],
            json!({"type": "https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/error-526/",
                   "title": "Error 526: Invalid SSL certificate", "status": 526,
                   "error_code": 526, "error_name": "invalid_ssl_certificate",
                   "cloudflare_error": true, "ray_id": "mock-ray"})
            .to_string(),
        )
            .into_response();
    }
    if app_526 {
        return (
            StatusCode::from_u16(526).unwrap(),
            [("cf-ray", "mock-ray")],
            "the app's own 526",
        )
            .into_response();
    }
    let Some(origin) = origin else {
        return (StatusCode::OK, [("cf-ray", "mock-ray")], "probe").into_response();
    };
    let resp = reqwest::Client::new()
        .get(format!("{origin}/{rest}"))
        .header("host", &host)
        .send()
        .await;
    match resp {
        Ok(r) => {
            let status = r.status();
            let body = r.text().await.unwrap_or_default();
            (status, [("cf-ray", "mock-ray")], body).into_response()
        }
        Err(_) => (
            StatusCode::from_u16(522).unwrap(),
            [("cf-ray", "mock-ray")],
            json!({"cloudflare_error": true, "error_code": 522}).to_string(),
        )
            .into_response(),
    }
}

async fn ips(State(m): State<MockCloudflare>) -> Response {
    let mut i = m.inner.lock().unwrap();
    i.calls.push("GET /ips".into());
    match i.ips.clone() {
        Some(v) => ok(v),
        None => err(StatusCode::INTERNAL_SERVER_ERROR, 0, "unavailable"),
    }
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn is_ipv4(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

fn balanced(expr: &str) -> bool {
    let mut depth = 0_i32;
    for c in expr.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return false;
        }
    }
    depth == 0 && !expr.trim().is_empty()
}

/// Routes everything except `/ips` (so per-request auth and permission
/// checks live in one place).
#[allow(clippy::too_many_lines)]
async fn dispatch(
    State(m): State<MockCloudflare>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().trim_start_matches('/').to_owned();
    let body: Value = {
        let bytes = axum::body::to_bytes(req.into_body(), 1 << 20)
            .await
            .unwrap_or_default();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    let delay = {
        let mut i = m.inner.lock().unwrap();
        if matches!(method.as_str(), "POST" | "PUT")
            && path.contains("/dns_records")
            && i.slow_record_writes.0 > 0
        {
            i.slow_record_writes.0 -= 1;
            Some(i.slow_record_writes.1)
        } else {
            None
        }
    };
    if let Some(d) = delay {
        tokio::time::sleep(d).await;
    }
    let mut i = m.inner.lock().unwrap();
    i.calls.push(format!("{method} /{path}"));
    if i.throttle > 0 {
        i.throttle -= 1;
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "0")],
            axum::Json(json!({"success": false, "errors": [{"code": 971, "message": "Please wait and consider throttling your request speed"}]})),
        )
            .into_response();
    }
    let secret = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned();
    let Some(tok) = i.tokens.get(&secret).cloned() else {
        return err(StatusCode::UNAUTHORIZED, 1000, "Invalid API Token");
    };
    let seg: Vec<&str> = path.split('/').collect();
    let can = |zone: &str, p: Perm| tok.perms.get(zone).is_some_and(|s| s.contains(&p));
    let next_id = |i: &mut Inner, prefix: &str| {
        i.next_id += 1;
        format!("{prefix}{:04}", i.next_id)
    };
    if tok.status != "active" && !path.ends_with("tokens/verify") {
        return err(StatusCode::UNAUTHORIZED, 1000, "Invalid API Token");
    }
    let verify = || ok(json!({"id": tok.id, "status": tok.status, "expires_on": tok.expires_on}));
    match (method.as_str(), seg.as_slice()) {
        ("GET", ["user", "tokens", "verify"]) => {
            if tok.account.is_some() {
                return err(StatusCode::UNAUTHORIZED, 1000, "Invalid API Token");
            }
            verify()
        }
        ("GET", ["accounts", acc, "tokens", "verify"]) => {
            if tok.account.as_deref() != Some(*acc) {
                return err(StatusCode::UNAUTHORIZED, 1000, "Invalid API Token");
            }
            verify()
        }
        ("GET", ["accounts"]) => {
            let mut ids: BTreeSet<String> = tok.account.iter().cloned().collect();
            for z in &i.zones {
                if tok.perms.contains_key(&z.id) {
                    ids.insert(z.account.clone());
                }
            }
            let items = i
                .accounts
                .iter()
                .filter(|(id, _)| ids.contains(id))
                .map(|(id, name)| json!({"id": id, "name": name}))
                .collect();
            page(items, &q)
        }
        ("GET", ["zones"]) => {
            let items = i
                .zones
                .iter()
                .filter(|z| can(&z.id, Perm::ZoneRead))
                .filter(|z| q.get("name").is_none_or(|n| *n == z.name))
                .map(|z| {
                    let acc = i.accounts.iter().find(|(id, _)| *id == z.account);
                    let mut v = json!({"id": z.id, "name": z.name, "status": z.status, "paused": z.paused,
                           "account": {"id": z.account, "name": acc.map(|a| a.1.clone()).unwrap_or_default()},
                           "plan": {"name": "Free Website"}});
                    if i.zone_without_paused {
                        v.as_object_mut().map(|o| o.remove("paused"));
                    }
                    v
                })
                .collect();
            page(items, &q)
        }
        (_, ["zones", zone, rest @ ..]) => {
            let zone = (*zone).to_owned();
            if !i.zones.iter().any(|z| z.id == zone) || !can(&zone, Perm::ZoneRead) {
                return denied();
            }
            let saas = i.zones.iter().any(|z| z.id == zone && z.saas);
            let zone_name = i
                .zones
                .iter()
                .find(|z| z.id == zone)
                .map(|z| z.name.clone())
                .unwrap_or_default();
            match (method.as_str(), rest) {
                ("GET", []) if i.fail_zone_reads => {
                    err(StatusCode::SERVICE_UNAVAILABLE, 0, "zone read failed")
                }
                ("GET", []) => {
                    let (status, paused) = i
                        .zones
                        .iter()
                        .find(|z| z.id == zone)
                        .map(|z| (z.status.clone(), z.paused))
                        .unwrap_or_default();
                    if i.zone_without_paused {
                        return ok(json!({"id": zone, "name": zone_name, "status": status}));
                    }
                    ok(json!({"id": zone, "name": zone_name, "status": status, "paused": paused}))
                }
                // ---- DNS records
                (_, ["dns_records", ..]) if !can(&zone, Perm::Dns) => denied(),
                ("GET", ["dns_records"]) if i.fail_endswith && q.contains_key("name.endswith") => {
                    err(StatusCode::BAD_REQUEST, 9999, "listing failed")
                }
                ("GET", ["dns_records"]) => {
                    let items = i
                        .records
                        .values()
                        .filter(|r| r["zone_id"] == zone.as_str())
                        .filter(|r| q.get("name.exact").is_none_or(|n| r["name"] == n.as_str()))
                        .filter(|r| {
                            q.get("name.endswith").is_none_or(|n| {
                                r["name"].as_str().is_some_and(|x| x.ends_with(n.as_str()))
                            })
                        })
                        .filter(|r| q.get("type").is_none_or(|t| r["type"] == t.as_str()))
                        .filter(|r| {
                            q.get("comment.startswith").is_none_or(|c| {
                                r["comment"]
                                    .as_str()
                                    .is_some_and(|x| x.starts_with(c.as_str()))
                            })
                        })
                        .cloned()
                        .collect();
                    page(items, &q)
                }
                ("POST" | "PUT", ["dns_records", ..]) => {
                    let t = body["type"].as_str().unwrap_or_default();
                    let content = body["content"].as_str().unwrap_or_default();
                    if body["name"].as_str().unwrap_or_default().is_empty()
                        || (t == "A" && !is_ipv4(content))
                    {
                        return err(
                            StatusCode::BAD_REQUEST,
                            9005,
                            "Content for A record is invalid. Must be a valid IPv4 address",
                        );
                    }
                    let own_id = match rest {
                        ["dns_records", id] => Some((*id).to_owned()),
                        _ => None,
                    };
                    // A CNAME cannot share its name with A/AAAA/CNAME
                    // records (Cloudflare: 81053), nor with other types.
                    let name = body["name"].as_str().unwrap_or_default();
                    let clash = i.records.values().any(|r| {
                        r["zone_id"] == zone.as_str()
                            && r["name"] == name
                            && own_id.as_deref() != r["id"].as_str()
                            && (t == "CNAME" || r["type"] == "CNAME")
                    });
                    if clash {
                        return err(
                            StatusCode::BAD_REQUEST,
                            81053,
                            "An A, AAAA, or CNAME record with that host already exists.",
                        );
                    }
                    if own_id
                        .as_ref()
                        .is_some_and(|id| i.refuse_record_updates.contains(id))
                    {
                        return err(StatusCode::BAD_REQUEST, 9000, "DNS record update refused");
                    }
                    let id = match own_id {
                        Some(id) => {
                            if !i.records.contains_key(&id) {
                                return err(StatusCode::NOT_FOUND, 81044, "Record does not exist.");
                            }
                            id
                        }
                        None => next_id(&mut i, "rec"),
                    };
                    let mut r = body.clone();
                    r["id"] = json!(id);
                    r["zone_id"] = json!(zone);
                    if r.get("tags").is_none() {
                        r["tags"] = json!([]);
                    }
                    i.records.insert(id, r.clone());
                    ok(r)
                }
                ("PATCH", ["dns_records", id]) => match i.records.get_mut(*id) {
                    Some(r) => {
                        if let (Some(o), Some(b)) = (r.as_object_mut(), body.as_object()) {
                            for (k, v) in b {
                                o.insert(k.clone(), v.clone());
                            }
                        }
                        ok(r.clone())
                    }
                    None => err(StatusCode::NOT_FOUND, 81044, "Record does not exist."),
                },
                ("DELETE", ["dns_records", id]) if i.refuse_record_deletes.contains(*id) => {
                    denied()
                }
                ("DELETE", ["dns_records", id]) => match i.records.remove(*id) {
                    Some(_) => ok(json!({"id": id})),
                    None => err(StatusCode::NOT_FOUND, 81044, "Record does not exist."),
                },
                // ---- rulesets
                ("GET", ["rulesets", ..])
                    if !can(&zone, Perm::ConfigRules) && !can(&zone, Perm::ConfigRulesRead) =>
                {
                    denied()
                }
                (m, ["rulesets", ..]) if m != "GET" && !can(&zone, Perm::ConfigRules) => denied(),
                ("GET", ["rulesets", "phases", phase, "entrypoint"]) => {
                    match i
                        .rulesets
                        .values()
                        .find(|r| r["zone_id"] == zone.as_str() && r["phase"] == *phase)
                    {
                        Some(r) => ok(r.clone()),
                        None => err(
                            StatusCode::NOT_FOUND,
                            10003,
                            "could not find entrypoint ruleset",
                        ),
                    }
                }
                ("PUT", ["rulesets", "phases", phase, "entrypoint"]) => {
                    let mut rules = body["rules"].as_array().cloned().unwrap_or_default();
                    if rules
                        .iter()
                        .any(|r| !balanced(r["expression"].as_str().unwrap_or_default()))
                    {
                        return err(StatusCode::BAD_REQUEST, 20021, "invalid expression");
                    }
                    for r in &mut rules {
                        if r.get("id").is_none() {
                            r["id"] = json!(format!("rule{}", rules_len_hint()));
                        }
                    }
                    let existing = i
                        .rulesets
                        .iter()
                        .find(|(_, r)| r["zone_id"] == zone.as_str() && r["phase"] == *phase)
                        .map(|(k, _)| k.clone());
                    let id = existing.unwrap_or_else(|| next_id(&mut i, "rs"));
                    let rs = json!({"id": id, "zone_id": zone, "name": "default", "kind": "zone", "phase": phase, "rules": rules});
                    i.rulesets.insert(id, rs.clone());
                    ok(rs)
                }
                ("POST", ["rulesets"]) => {
                    let mut rules = body["rules"].as_array().cloned().unwrap_or_default();
                    // Cloudflare gives every rule an ID.
                    for r in &mut rules {
                        if r.get("id").is_none_or(Value::is_null) {
                            r["id"] = json!(next_id(&mut i, "rule"));
                        }
                    }
                    if rules
                        .iter()
                        .any(|r| !balanced(r["expression"].as_str().unwrap_or_default()))
                    {
                        return err(StatusCode::BAD_REQUEST, 20021, "invalid expression");
                    }
                    let phase = body["phase"].as_str().unwrap_or_default().to_owned();
                    if i.rulesets
                        .values()
                        .any(|r| r["zone_id"] == zone.as_str() && r["phase"] == phase.as_str())
                    {
                        return err(
                            StatusCode::BAD_REQUEST,
                            20217,
                            "A similar configuration with rules already exists",
                        );
                    }
                    let id = next_id(&mut i, "rs");
                    let rs = json!({"id": id, "zone_id": zone, "name": body["name"], "kind": "zone", "phase": phase, "rules": rules});
                    i.rulesets.insert(id, rs.clone());
                    ok(rs)
                }
                ("DELETE", ["rulesets", id]) => match i.rulesets.remove(*id) {
                    Some(_) => ok(Value::Null),
                    None => err(StatusCode::NOT_FOUND, 10003, "not found"),
                },
                ("POST", ["rulesets", rs, "rules"]) => {
                    if !balanced(body["expression"].as_str().unwrap_or_default()) {
                        return err(StatusCode::BAD_REQUEST, 20021, "invalid expression");
                    }
                    let rid = next_id(&mut i, "rule");
                    match i.rulesets.get_mut(*rs) {
                        Some(set) => {
                            let mut r = body.clone();
                            r["id"] = json!(rid);
                            set["rules"].as_array_mut().unwrap().push(r);
                            ok(set.clone())
                        }
                        None => err(StatusCode::NOT_FOUND, 10003, "not found"),
                    }
                }
                ("PATCH" | "DELETE", ["rulesets", rs, "rules", rid]) => {
                    let is_delete = method == "DELETE";
                    match i.rulesets.get_mut(*rs) {
                        Some(set) => {
                            let rules = set["rules"].as_array_mut().unwrap();
                            let Some(pos) = rules.iter().position(|r| r["id"] == *rid) else {
                                return err(StatusCode::NOT_FOUND, 10003, "rule not found");
                            };
                            if is_delete {
                                rules.remove(pos);
                            } else if body.get("position").is_some()
                                && body.get("expression").is_none()
                            {
                                // Only the position changes (`after: ""`: last).
                                let r = rules.remove(pos);
                                if body["position"]["after"] == "" {
                                    rules.push(r);
                                } else if let Some(n) = body["position"]["index"].as_u64() {
                                    let at = usize::try_from(n)
                                        .unwrap()
                                        .saturating_sub(1)
                                        .min(rules.len());
                                    rules.insert(at, r);
                                } else {
                                    rules.insert(pos, r);
                                }
                            } else {
                                let mut r = body.clone();
                                r["id"] = json!(rid);
                                rules[pos] = r;
                            }
                            ok(set.clone())
                        }
                        None => err(StatusCode::NOT_FOUND, 10003, "not found"),
                    }
                }
                // ---- zone settings
                (_, ["settings", ..]) if !can(&zone, Perm::ZoneSettings) => denied(),
                ("GET", ["settings", s]) => {
                    let v = i
                        .settings
                        .get(&(zone.clone(), (*s).to_owned()))
                        .cloned()
                        // A new zone's SSL mode is Full; other settings off.
                        .unwrap_or(if *s == "ssl" {
                            json!("full")
                        } else {
                            json!("off")
                        });
                    ok(json!({"id": s, "value": v, "editable": true}))
                }
                ("PATCH", ["settings", s]) => {
                    let v = body["value"].clone();
                    if *s == "tls_client_auth" && !(v == "on" || v == "off") {
                        return err(
                            StatusCode::BAD_REQUEST,
                            1007,
                            "Invalid value for zone setting tls_client_auth",
                        );
                    }
                    i.settings
                        .insert((zone.clone(), (*s).to_owned()), v.clone());
                    ok(json!({"id": s, "value": v, "editable": true}))
                }
                // ---- per-hostname authenticated origin pulls
                ("GET", ["origin_tls_client_auth", ..])
                    if !can(&zone, Perm::Ssl) && !can(&zone, Perm::SslRead) =>
                {
                    denied()
                }
                (m, ["origin_tls_client_auth", ..]) if m != "GET" && !can(&zone, Perm::Ssl) => {
                    denied()
                }
                ("POST", ["origin_tls_client_auth", "hostnames", "certificates"]) => {
                    if i.aop_refused {
                        return err(
                            StatusCode::FORBIDDEN,
                            1414,
                            "not entitled to per-hostname authenticated origin pulls",
                        );
                    }
                    let pem = body["certificate"].as_str().unwrap_or_default().to_owned();
                    let key = body["private_key"].as_str().unwrap_or_default();
                    if !pem.contains("BEGIN CERTIFICATE") || !key.contains("PRIVATE KEY") {
                        return err(StatusCode::BAD_REQUEST, 1406, "invalid certificate or key");
                    }
                    let id = next_id(&mut i, "aopc");
                    let c =
                        json!({"id": id, "zone_id": zone, "certificate": pem, "status": "active"});
                    i.aop_certs.insert(id, c.clone());
                    ok(c)
                }
                ("GET", ["origin_tls_client_auth", "hostnames", "certificates"]) => {
                    let items: Vec<Value> = i
                        .aop_certs
                        .values()
                        .filter(|c| c["zone_id"] == zone)
                        .cloned()
                        .collect();
                    page(items, &q)
                }
                ("DELETE", ["origin_tls_client_auth", "hostnames", "certificates", id]) => {
                    if i.aop_hosts.values().any(|h| h["cert_id"] == *id) {
                        return err(StatusCode::BAD_REQUEST, 1410, "certificate in use");
                    }
                    match i.aop_certs.remove(*id) {
                        Some(_) => ok(json!({"id": id})),
                        None => err(StatusCode::NOT_FOUND, 1404, "certificate not found"),
                    }
                }
                ("PUT", ["origin_tls_client_auth", "hostnames"]) => {
                    let mut out = Vec::new();
                    for c in body["config"].as_array().cloned().unwrap_or_default() {
                        let host = c["hostname"].as_str().unwrap_or_default().to_owned();
                        let cert = c["cert_id"].as_str().unwrap_or_default().to_owned();
                        if !i.aop_certs.contains_key(&cert) {
                            return err(StatusCode::BAD_REQUEST, 1404, "certificate not found");
                        }
                        if c["enabled"].is_null() {
                            i.aop_hosts.remove(&(zone.clone(), host));
                            continue;
                        }
                        if i.aop_refused_hosts.contains(&host) {
                            return err(
                                StatusCode::BAD_REQUEST,
                                1407,
                                "hostname cannot be associated",
                            );
                        }
                        let h = json!({"hostname": host, "cert_id": cert, "enabled": c["enabled"],
                                       "status": "pending_deployment", "zone_id": zone});
                        i.aop_hosts.insert((zone.clone(), host), h.clone());
                        out.push(h);
                    }
                    ok(json!(out))
                }
                ("GET", ["origin_tls_client_auth", "hostnames", host]) => {
                    match i.aop_hosts.get_mut(&(zone.clone(), (*host).to_owned())) {
                        Some(h) => {
                            // Deployed by the time it is read again.
                            if h["status"] == "pending_deployment" {
                                h["status"] = json!("active");
                            }
                            ok(h.clone())
                        }
                        None => err(StatusCode::NOT_FOUND, 1404, "hostname not found"),
                    }
                }
                // ---- custom hostnames
                (_, ["custom_hostnames", ..]) if !can(&zone, Perm::Ssl) => denied(),
                // A zone without Cloudflare for SaaS, as the real API answers
                // (live test 2026-12-12, second run).
                (_, ["custom_hostnames", "fallback_origin"]) if !saas => err(
                    StatusCode::UNAUTHORIZED,
                    1456,
                    "Access to configure this resource has not been granted for this zone. This feature is available with SSL for SaaS.",
                ),
                (_, ["custom_hostnames", ..]) if !saas => err(
                    StatusCode::FORBIDDEN,
                    1404,
                    "No quota has been allocated for this zone or for this account. If you're already a paid SSL for SaaS customer, please contact your Customer Success Manager for additional provisioning. If you're not yet enrolled, please fill out this form and someone from our sales team will contact you: https://www.cloudflare.com/plans/enterprise/contact/.",
                ),
                ("GET", ["custom_hostnames", "fallback_origin"]) if i.fail_fallback_reads => err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    0,
                    "fallback origin read failed",
                ),
                ("GET", ["custom_hostnames", "fallback_origin"]) => match i.fallback.get(&zone) {
                    Some(o) => {
                        let t = i
                            .fallback_created
                            .get(&zone)
                            .filter(|_| !i.fallback_without_times);
                        ok(json!({"origin": o, "status": "active", "errors": [],
                                  "created_at": t, "updated_at": t}))
                    }
                    None => err(StatusCode::NOT_FOUND, 1551, "No fallback origin"),
                },
                ("PUT", ["custom_hostnames", "fallback_origin"]) => {
                    let o = body["origin"].as_str().unwrap_or_default().to_owned();
                    if !i.fallback.contains_key(&zone) {
                        // A new setting: a new identity (`created_at`, to
                        // the nanosecond like Cloudflare's).
                        let now = time::OffsetDateTime::now_utc()
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap();
                        i.fallback_created.insert(zone.clone(), now);
                    }
                    i.fallback.insert(zone.clone(), o.clone());
                    if i.lose_fallback_answers > 0 {
                        i.lose_fallback_answers -= 1;
                        return err(StatusCode::INTERNAL_SERVER_ERROR, 0, "internal error");
                    }
                    let t = i
                        .fallback_created
                        .get(&zone)
                        .filter(|_| !i.fallback_without_times);
                    ok(
                        json!({"origin": o, "status": "pending_deployment", "errors": [],
                              "created_at": t, "updated_at": t}),
                    )
                }
                ("DELETE", ["custom_hostnames", "fallback_origin"]) => {
                    i.fallback.remove(&zone);
                    i.fallback_created.remove(&zone);
                    ok(json!({"id": zone}))
                }
                ("GET", ["custom_hostnames"]) => {
                    let items = i
                        .custom_hostnames
                        .values()
                        .filter(|h| h["zone_id"] == zone.as_str())
                        .filter(|h| {
                            q.get("hostname")
                                .is_none_or(|n| h["hostname"] == n.as_str())
                        })
                        .cloned()
                        .collect();
                    page(items, &q)
                }
                ("POST", ["custom_hostnames"]) => {
                    let host = body["hostname"].as_str().unwrap_or_default().to_owned();
                    if host.is_empty() || !host.contains('.') {
                        return err(StatusCode::BAD_REQUEST, 1411, "Invalid custom hostname");
                    }
                    if i.race_creates.remove(&host) {
                        let id = next_id(&mut i, "ext-ch");
                        let h = json!({"id": id, "zone_id": zone, "hostname": host, "status": "pending",
                            "ssl": {"id": format!("ssl-{id}"), "status": "pending_validation", "method": body["ssl"]["method"], "type": "dv",
                                    "settings": body["ssl"]["settings"], "validation_records": []},
                            "custom_origin_server": body["custom_origin_server"], "custom_origin_sni": body["custom_origin_sni"],
                            "verification_errors": [], "created_at": now_rfc3339()});
                        i.custom_hostnames.insert(id, h);
                    }
                    if i.custom_hostnames
                        .values()
                        .any(|h| h["hostname"] == host.as_str())
                    {
                        return err(
                            StatusCode::CONFLICT,
                            1406,
                            "Duplicate custom hostname found",
                        );
                    }
                    let id = next_id(&mut i, "ch");
                    let h = json!({"id": id, "zone_id": zone, "hostname": host, "status": "pending",
                        "ssl": {"id": format!("ssl-{id}"), "status": "pending_validation", "method": body["ssl"]["method"], "type": "dv",
                                "settings": body["ssl"]["settings"],
                                "validation_records": [{"txt_name": format!("_acme-challenge.{host}"), "txt_value": "tok"}]},
                        "ownership_verification": {"type": "txt", "name": format!("_cf-custom-hostname.{host}"), "value": "own"},
                        "custom_origin_server": body["custom_origin_server"], "custom_origin_sni": body["custom_origin_sni"],
                        "verification_errors": [], "created_at": now_rfc3339()});
                    i.custom_hostnames.insert(id, h.clone());
                    if i.lose_create_answers > 0 {
                        i.lose_create_answers -= 1;
                        return err(StatusCode::INTERNAL_SERVER_ERROR, 0, "internal error");
                    }
                    ok(h)
                }
                ("GET", ["custom_hostnames", id]) => match i.custom_hostnames.get(*id) {
                    Some(h) => ok(h.clone()),
                    None => err(StatusCode::NOT_FOUND, 1436, "custom hostname not found"),
                },
                ("PATCH", ["custom_hostnames", id]) => match i.custom_hostnames.get_mut(*id) {
                    Some(h) => {
                        if let (Some(o), Some(b)) = (h.as_object_mut(), body.as_object()) {
                            for (k, v) in b {
                                o.insert(k.clone(), v.clone());
                            }
                        }
                        ok(h.clone())
                    }
                    None => err(StatusCode::NOT_FOUND, 1436, "custom hostname not found"),
                },
                ("DELETE", ["custom_hostnames", id]) => match i.custom_hostnames.remove(*id) {
                    Some(_) => ok(json!({"id": id})),
                    None => err(StatusCode::NOT_FOUND, 1436, "custom hostname not found"),
                },
                _ => err(StatusCode::NOT_FOUND, 7003, "No route for the URI"),
            }
        }
        // ---- Origin CA
        ("GET", ["certificates"]) => {
            let zone = q.get("zone_id").cloned().unwrap_or_default();
            // Like Cloudflare (live test 2026-12-12): a token without SSL
            // and Certificates gets an empty list, not a refusal.
            if !can(&zone, Perm::Ssl) {
                return page(Vec::new(), &q);
            }
            let zone_name = i
                .zones
                .iter()
                .find(|z| z.id == zone)
                .map(|z| z.name.clone())
                .unwrap_or_default();
            let items = i
                .origin_certs
                .values()
                .filter(|c| {
                    c["hostnames"].as_array().is_some_and(|h| {
                        h.iter().any(|n| {
                            let n = n.as_str().unwrap_or_default().trim_start_matches("*.");
                            n == zone_name || n.ends_with(&format!(".{zone_name}"))
                        })
                    })
                })
                .cloned()
                .collect();
            page(items, &q)
        }
        ("POST", ["certificates"]) => {
            // Like Cloudflare (live test 2026-12-12): the CSR is checked
            // before the permission, so an invalid one says nothing about
            // the token.
            if !body["csr"]
                .as_str()
                .unwrap_or_default()
                .contains("BEGIN CERTIFICATE REQUEST")
            {
                return err(StatusCode::BAD_REQUEST, 1007, "CSR parsed as empty");
            }
            let names: Vec<String> = body["hostnames"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            for n in &names {
                let bare = n.trim_start_matches("*.");
                let zone = i
                    .zones
                    .iter()
                    .find(|z| bare == z.name || bare.ends_with(&format!(".{}", z.name)));
                if !zone.is_some_and(|z| can(&z.id, Perm::Ssl)) {
                    return err(
                        StatusCode::BAD_REQUEST,
                        1010,
                        &format!(
                            "Failed to validate requested hostname {n}: This zone is either not part of your account, or you do not have access to it. Please contact support if using a multi-user organization."
                        ),
                    );
                }
            }
            if !body["csr"]
                .as_str()
                .unwrap_or_default()
                .contains("BEGIN CERTIFICATE REQUEST")
            {
                return err(StatusCode::BAD_REQUEST, 1012, "Invalid CSR");
            }
            let id = next_id(&mut i, "");
            // A real CSR gets a real certificate from the mock's Origin CA
            // (the probes' deliberately broken ones a placeholder).
            let days = body["requested_validity"].as_i64().unwrap_or(5475);
            let pem = origin_sign(body["csr"].as_str().unwrap_or_default(), &names, days)
                .unwrap_or_else(|| {
                    "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n".to_owned()
                });
            let c = json!({"id": id, "certificate": pem,
                "hostnames": names, "request_type": body["request_type"], "requested_validity": body["requested_validity"],
                "expires_on": "2041-01-01 00:00:00 +0000 UTC"});
            i.origin_certs.insert(id, c.clone());
            ok(c)
        }
        ("GET", ["certificates", id]) => match i.origin_certs.get(*id) {
            Some(c) => ok(c.clone()),
            None => err(StatusCode::NOT_FOUND, 1001, "certificate not found"),
        },
        ("DELETE", ["certificates", _]) if i.revoke_fails => {
            err(StatusCode::INTERNAL_SERVER_ERROR, 0, "internal error")
        }
        ("DELETE", ["certificates", id]) => match i.origin_certs.get_mut(*id) {
            Some(c) => {
                c["revoked_at"] = json!("2026-12-11T00:00:00Z");
                ok(json!({"id": id, "revoked_at": c["revoked_at"]}))
            }
            None => err(StatusCode::NOT_FOUND, 1001, "certificate not found"),
        },
        ("GET", ["huge"]) => {
            let big = "x".repeat(9 * 1024 * 1024);
            ok(json!(big))
        }
        _ => err(StatusCode::NOT_FOUND, 7003, "No route for the URI"),
    }
}

/// Signs `csr` (PEM) for `names` like Cloudflare's Origin CA (a mock CA;
/// `None` when it is not a parseable CSR).
fn origin_sign(csr: &str, names: &[String], days: i64) -> Option<String> {
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType, IsCa, Issuer,
        KeyPair, SanType,
    };
    let mut req = CertificateSigningRequestParams::from_pem(csr).ok()?;
    let key = KeyPair::generate().ok()?;
    let mut ca = CertificateParams::new(Vec::<String>::new()).ok()?;
    ca.distinguished_name.push(
        DnType::CommonName,
        "Mock Cloudflare Origin SSL ECC Certificate Authority",
    );
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca, &key);
    req.params.subject_alt_names = names
        .iter()
        .filter_map(|n| n.clone().try_into().ok().map(SanType::DnsName))
        .collect();
    let now = time::OffsetDateTime::now_utc();
    req.params.not_before = now - time::Duration::days(1);
    req.params.not_after = now + time::Duration::days(days);
    req.signed_by(&issuer).ok().map(|c| c.pem())
}

fn rules_len_hint() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::Relaxed)
}
