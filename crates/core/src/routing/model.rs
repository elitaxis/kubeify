//! Domains and the per-server routing document.
//!
//! A domain routes `hostname` (optionally under a path prefix) to one port
//! of a resource (or of one compose service) on the server the resource is
//! placed on. Everything user-supplied ends up inside Traefik rules or
//! middleware options, so validation is strict: hostnames follow
//! [`crate::validate::domain`], path prefixes and header values have a small
//! character set (no backticks, quotes or control characters can reach a
//! rule), CIDRs are parsed.
//!
//! Traefik's file provider evaluates every dynamic file as a Go template
//! before it parses it, so `{{ … }}` in any string would run template
//! actions (read the proxy's environment, emit arbitrary routers, or break
//! the whole provider for every tenant). No user string that reaches a
//! Traefik file may contain `{`, `}` or a backtick ([`template_safe`]); the
//! agent re-validates the whole document ([`ServerRouting::validate`]) and
//! every file is escaped once more when it is written
//! ([`super::traefik::to_file`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::deploy::spec::Problems;
use crate::error::FieldError;
use crate::validate::domain::{DomainName, DomainPolicy};

/// Most headers per direction.
pub const MAX_HEADERS: usize = 20;
/// Most IP allowlist entries.
pub const MAX_ALLOWLIST: usize = 100;
/// Most basic-auth users per domain.
pub const MAX_BASIC_AUTH_USERS: usize = 20;
/// Longest path prefix.
pub const MAX_PATH_LEN: usize = 256;
/// Rate limit bounds (requests per second, burst).
pub const MAX_RATE: u32 = 100_000;
/// Most customer domains (Cloudflare for SaaS, decision n79) one route
/// carries.
pub const MAX_CUSTOMER_HOSTS: usize = 5_000;

/// Host names Kubeify never routes for users: its own internal names and
/// special-use TLDs that never resolve publicly.
pub const RESERVED_SUFFIXES: &[&str] = &[
    "kubeify.internal",
    "localhost",
    "local",
    "internal",
    "invalid",
    "arpa",
    "test",
    "example",
    "onion",
];

/// www ↔ apex redirect of a domain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum WwwRedirect {
    /// No alias.
    #[default]
    None,
    /// The domain is the apex (`example.com`); `www.example.com` redirects
    /// to it.
    WwwToApex,
    /// The domain is `www.example.com`; the apex redirects to it.
    ApexToWww,
}

impl WwwRedirect {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::WwwToApex => "www_to_apex",
            Self::ApexToWww => "apex_to_www",
        }
    }
    /// Parses the stored form (unknown → none).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "www_to_apex" => Self::WwwToApex,
            "apex_to_www" => Self::ApexToWww,
            _ => Self::None,
        }
    }
}

/// Who can reach a domain (decision n94).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DomainAccess {
    /// Everyone (the default).
    #[default]
    Public,
    /// Only devices on the server's tailnet.
    Tailscale,
}

impl DomainAccess {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Tailscale => "tailscale",
        }
    }
    /// Parses the stored form. Anything that is not `public` is private: a
    /// value this release does not know never makes a domain public.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        if s == "public" {
            Self::Public
        } else {
            Self::Tailscale
        }
    }
}

/// Traefik `rateLimit` (per client IP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RateLimit {
    /// Average requests per second.
    pub average: u32,
    /// Burst size.
    pub burst: u32,
}

/// Protocol the edge speaks to a domain's backend.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum UpstreamScheme {
    /// Plain HTTP (the default).
    #[default]
    Http,
    /// HTTPS (the backend terminates TLS itself, e.g. Warpgate's web UI).
    Https,
}

impl UpstreamScheme {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
    /// Parses the stored form (unknown → http).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        if s == "https" {
            Self::Https
        } else {
            Self::Http
        }
    }
}

/// How the edge connects to a domain's backend (decision n62).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Upstream {
    /// `http` or `https`.
    #[serde(default)]
    pub scheme: UpstreamScheme,
    /// Accept any certificate from an HTTPS backend (self-signed). Only
    /// with `https`.
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

impl Upstream {
    /// Whether the combination is allowed (skip-verify only with HTTPS).
    #[must_use]
    pub const fn valid(self) -> bool {
        !self.insecure_skip_verify || matches!(self.scheme, UpstreamScheme::Https)
    }
}

/// The user-editable part of a domain (API input; stored as columns).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DomainConfig {
    /// Host name (`app.example.com`, or `*.example.com` for every
    /// subdomain).
    pub hostname: String,
    /// Path prefix (`/` = every path).
    #[serde(default = "root")]
    pub path_prefix: String,
    /// Remove the prefix before the request reaches the app.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Container port receiving the traffic (default: the resource's
    /// first port).
    #[serde(default)]
    pub target_port: Option<u16>,
    /// Compose service (compose resources only).
    #[serde(default)]
    pub component: Option<String>,
    /// Redirect plain HTTP to HTTPS (default on).
    #[serde(default = "yes")]
    pub https_redirect: bool,
    /// www ↔ apex redirect.
    #[serde(default)]
    pub www_redirect: WwwRedirect,
    /// Headers added to (or, with an empty value, removed from) requests.
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    /// Headers added to (or removed from) responses.
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    /// Client addresses allowed (IPs or CIDRs; empty = everyone).
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    /// Per-client rate limit.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    /// Protocol to the backend (`http` default, `https` for backends that
    /// only speak TLS).
    #[serde(default)]
    pub upstream_scheme: UpstreamScheme,
    /// With `https`: accept the backend's certificate without verifying it
    /// (self-signed). The connection is still encrypted.
    #[serde(default)]
    pub upstream_insecure_skip_verify: bool,
}

fn root() -> String {
    "/".to_owned()
}
const fn yes() -> bool {
    true
}

impl Default for DomainConfig {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            path_prefix: root(),
            strip_prefix: false,
            target_port: None,
            component: None,
            https_redirect: true,
            www_redirect: WwwRedirect::None,
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            ip_allowlist: Vec::new(),
            rate_limit: None,
            upstream_scheme: UpstreamScheme::Http,
            upstream_insecure_skip_verify: false,
        }
    }
}

/// Whether `host` (normalized) is a name Kubeify never routes for users.
#[must_use]
pub fn is_reserved_hostname(host: &str) -> bool {
    let h = host.strip_prefix("*.").unwrap_or(host);
    RESERVED_SUFFIXES
        .iter()
        .any(|s| h == *s || h.ends_with(&format!(".{s}")))
}

/// Normalizes and validates a host name for routing (wildcards allowed).
pub fn parse_hostname(input: &str) -> Result<DomainName, (String, String)> {
    let d = DomainName::parse(input.trim(), DomainPolicy::WILDCARD).map_err(|e| {
        (
            crate::error::ValidationFailure::code(&e).to_owned(),
            e.to_string(),
        )
    })?;
    if is_reserved_hostname(d.as_str()) {
        return Err((
            "domain_reserved".into(),
            "This name is reserved. Choose another domain for web traffic.".into(),
        ));
    }
    Ok(d)
}

/// The www alias of a domain (`(alias, target)`), if it has one.
#[must_use]
pub fn www_alias(hostname: &str, redirect: WwwRedirect) -> Option<String> {
    match redirect {
        WwwRedirect::None => None,
        WwwRedirect::WwwToApex => Some(format!("www.{hostname}")),
        WwwRedirect::ApexToWww => hostname.strip_prefix("www.").map(str::to_owned),
    }
}

/// Whether a path prefix is acceptable (`/`, or `/seg/seg` of
/// `[A-Za-z0-9._~-]`, no `..`, no trailing slash).
#[must_use]
pub fn valid_path_prefix(p: &str) -> bool {
    if p == "/" {
        return true;
    }
    p.len() <= MAX_PATH_LEN
        && p.starts_with('/')
        && !p.ends_with('/')
        && p[1..].split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
        })
}

/// Whether `s` is free of the characters Go templates use (`{`, `}`, and
/// the backtick of raw strings). Every user string written into a Traefik
/// file must pass this.
#[must_use]
pub fn template_safe(s: &str) -> bool {
    !s.bytes().any(|b| matches!(b, b'{' | b'}' | b'`'))
}

/// Whether a header name is acceptable (letters, digits, `-`).
#[must_use]
pub fn valid_header_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether a header value is acceptable: printable ASCII without `{`, `}`
/// or backticks (see [`template_safe`]), at most 1024 bytes.
#[must_use]
pub fn valid_header_value(v: &str) -> bool {
    v.len() <= 1024 && v.bytes().all(|b| (0x20..0x7f).contains(&b)) && template_safe(v)
}

/// Whether `h` is a lowercase host name as Kubeify stores it (optionally
/// `*.`-prefixed): labels of `[a-z0-9-]`, 1–63 bytes, at most 253 overall.
/// A charset check for re-validating documents (the API applies
/// [`parse_hostname`]).
#[must_use]
pub fn valid_stored_hostname(h: &str) -> bool {
    let bare = h.strip_prefix("*.").unwrap_or(h);
    !bare.is_empty()
        && h.len() <= 253
        && bare.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether `s` is a simple object name (IDs, route keys, network names):
/// letters, digits, `-`, `_`, `.`, 1–128 bytes, not starting with `.`.
#[must_use]
pub fn valid_object_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Whether `line` is a `user:hash` basic-auth line (bcrypt-style hash of
/// `[A-Za-z0-9./$]`).
#[must_use]
pub fn valid_basic_auth_line(line: &str) -> bool {
    line.split_once(':').is_some_and(|(u, h)| {
        valid_basic_auth_user(u)
            && !h.is_empty()
            && h.len() <= 128
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'$'))
    })
}

/// Headers Kubeify sets itself or that would break proxying.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-connection",
];

/// Whether `name` is a header Kubeify never lets users set (managed by the
/// proxy or breaking HTTP framing).
#[must_use]
pub fn forbidden_header(name: &str) -> bool {
    FORBIDDEN_HEADERS.contains(&name.to_ascii_lowercase().as_str())
}

/// Parses an IP or CIDR into normalized CIDR form.
#[must_use]
pub fn parse_cidr(s: &str) -> Option<String> {
    let s = s.trim();
    if let Ok(net) = s.parse::<ipnet::IpNet>() {
        return Some(net.trunc().to_string());
    }
    s.parse::<IpAddr>().ok().map(|ip| match ip {
        IpAddr::V4(_) => format!("{ip}/32"),
        IpAddr::V6(_) => format!("{ip}/128"),
    })
}

/// A basic-auth user name: letters, digits and `._@-`, at most 64.
#[must_use]
pub fn valid_basic_auth_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

impl DomainConfig {
    /// Validates and normalizes in place (hostname lowercase, CIDRs in
    /// network form, headers sorted). `ports` are the container ports the
    /// target exposes (empty: unknown, any port accepted); `is_compose`
    /// requires a component.
    pub fn normalize(&mut self, ports: &[u16], is_compose: bool) -> Vec<FieldError> {
        let mut p = Problems::new("");
        match parse_hostname(&self.hostname) {
            Ok(d) => self.hostname = d.as_str().to_owned(),
            Err((code, msg)) => p.push("hostname", &code, msg),
        }
        if !valid_path_prefix(&self.path_prefix) {
            p.push(
                "path_prefix",
                "path_prefix_invalid",
                "Start with / and leave off the final slash. Use letters, numbers, dots, underscores, tildes or hyphens.",
            );
        }
        if self.strip_prefix && self.path_prefix == "/" {
            self.strip_prefix = false;
        }
        match self.target_port {
            Some(0) => p.push(
                "target_port",
                "port_invalid",
                "Enter a port from 1 to 65535.",
            ),
            Some(port) if !ports.is_empty() && !ports.contains(&port) => p.push(
                "target_port",
                "port_not_exposed",
                format!(
                    "Replace port {port} with one the app uses ({}).",
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ),
            None if ports.is_empty() => {
                p.push("target_port", "required", "Set the app’s port first.")
            }
            _ => {}
        }
        if self.target_port.is_none() {
            self.target_port = ports.first().copied();
        }
        match (&self.component, is_compose) {
            (None, true) => p.push(
                "component",
                "required",
                "Choose which Compose service should receive traffic.",
            ),
            (Some(_), false) => p.push(
                "component",
                "not_allowed",
                "Only Compose resources have services to choose from.",
            ),
            (Some(c), true)
                if c.is_empty()
                    || c.len() > 63
                    || !c
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) =>
            {
                p.push(
                    "component",
                    "invalid",
                    "Enter a service name from the Compose file.",
                );
            }
            _ => {}
        }
        let wildcard = self.hostname.starts_with("*.");
        match self.www_redirect {
            WwwRedirect::WwwToApex if wildcard || self.hostname.starts_with("www.") => p.push(
                "www_redirect",
                "www_redirect_invalid",
                "To redirect www to the main domain, enter the main domain here (example.com).",
            ),
            WwwRedirect::ApexToWww if !self.hostname.starts_with("www.") => p.push(
                "www_redirect",
                "www_redirect_invalid",
                "To redirect to www, enter the address with www here (www.example.com).",
            ),
            _ => {}
        }
        for (field, headers) in [
            ("request_headers", &mut self.request_headers),
            ("response_headers", &mut self.response_headers),
        ] {
            if headers.len() > MAX_HEADERS {
                p.push(
                    field,
                    "too_many",
                    format!("Add up to {MAX_HEADERS} headers."),
                );
            }
            let mut normalized = BTreeMap::new();
            for (k, v) in headers.iter() {
                if !valid_header_name(k) {
                    p.push(
                        &format!("{field}/{k}"),
                        "header_name_invalid",
                        "Use only letters, numbers and hyphens.",
                    );
                } else if forbidden_header(k) {
                    p.push(
                        &format!("{field}/{k}"),
                        "header_forbidden",
                        "Kubeify’s web router manages this header. Choose another one.",
                    );
                }
                if !valid_header_value(v) {
                    p.push(
                        &format!("{field}/{k}"),
                        "header_value_invalid",
                        "Use up to 1024 printable ASCII characters without braces or backticks.",
                    );
                }
                normalized.insert(k.clone(), v.clone());
            }
            *headers = normalized;
        }
        if self.ip_allowlist.len() > MAX_ALLOWLIST {
            p.push(
                "ip_allowlist",
                "too_many",
                format!("Add up to {MAX_ALLOWLIST} entries."),
            );
        }
        let mut cidrs = Vec::new();
        for (i, c) in self.ip_allowlist.iter().enumerate() {
            match parse_cidr(c) {
                Some(n) => {
                    if !cidrs.contains(&n) {
                        cidrs.push(n);
                    }
                }
                None => p.push(
                    &format!("ip_allowlist/{i}"),
                    "cidr_invalid",
                    "Enter an IP address or range like 203.0.113.0/24.",
                ),
            }
        }
        self.ip_allowlist = cidrs;
        if let Some(r) = self.rate_limit
            && (!(1..=MAX_RATE).contains(&r.average) || !(1..=MAX_RATE).contains(&r.burst))
        {
            p.push(
                "rate_limit",
                "rate_limit_invalid",
                format!("Set the average request limit and the limit for short bursts to values from 1 to {MAX_RATE}."),
            );
        }
        if self.upstream_insecure_skip_verify && self.upstream_scheme != UpstreamScheme::Https {
            p.push(
                "upstream_insecure_skip_verify",
                "requires_https",
                "Choose HTTPS for the connection to the app before skipping certificate checks.",
            );
        }
        p.into_errors()
    }

    /// The backend connection options.
    #[must_use]
    pub const fn upstream(&self) -> Upstream {
        Upstream {
            scheme: self.upstream_scheme,
            insecure_skip_verify: self.upstream_insecure_skip_verify,
        }
    }
}

/// One routed domain as the agent renders it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRoute {
    /// Domain ID (stable router names).
    pub id: String,
    /// Edge route key of the target (`naming::route_key`).
    pub key: String,
    /// Docker network the target's replicas (and the edge) share.
    #[serde(default)]
    pub network: String,
    /// Host name (may be `*.base`).
    pub hostname: String,
    /// Path prefix (`/` = all).
    pub path_prefix: String,
    /// Strip the prefix.
    pub strip_prefix: bool,
    /// Container port.
    pub target_port: u16,
    /// Plain HTTP redirects to HTTPS.
    pub https_redirect: bool,
    /// www ↔ apex alias.
    pub www_redirect: WwwRedirect,
    /// Request headers.
    pub request_headers: BTreeMap<String, String>,
    /// Response headers.
    pub response_headers: BTreeMap<String, String>,
    /// `user:hash` lines (bcrypt).
    pub basic_auth: Vec<String>,
    /// Allowed client CIDRs.
    pub ip_allowlist: Vec<String>,
    /// Rate limit.
    pub rate_limit: Option<RateLimit>,
    /// Named middlewares, in order (keys of [`ServerRouting::middlewares`]).
    #[serde(default)]
    pub middlewares: Vec<String>,
    /// How the edge connects to the backend.
    #[serde(default)]
    pub upstream: Upstream,
    /// Customer domains (Cloudflare for SaaS, decision n79): more host
    /// names the route's HTTP routers match. Cloudflare connects for them
    /// with `hostname` as the TLS name (the custom origin) and the
    /// customer's name as `Host`, so they get no TLS name, certificate or
    /// passthrough of their own. Left out of the JSON when empty (no
    /// existing document's hash changes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub customer_hosts: Vec<String>,
}

/// Validates a route's customer domains (exact names, not the route's own
/// name, under the cap; only on an exact host name).
fn valid_customer_hosts(hostname: &str, hosts: &[String]) -> bool {
    hosts.is_empty()
        || (!hostname.starts_with("*.")
            && hosts.len() <= MAX_CUSTOMER_HOSTS
            && hosts
                .iter()
                .all(|h| valid_stored_hostname(h) && !h.starts_with("*.") && h != hostname))
}

impl HttpRoute {
    /// Re-validates every field that reaches a Traefik file (the control
    /// plane skips routes failing this; the agent refuses the document).
    pub fn validate(&self) -> Result<(), String> {
        let bad = |what: &str| Err(format!("route {:?}: invalid {what}", self.id));
        if !valid_object_name(&self.id) || self.id.len() > 64 {
            return bad("id");
        }
        if !valid_object_name(&self.key) {
            return bad("route key");
        }
        if !self.network.is_empty() && !valid_object_name(&self.network) {
            return bad("network");
        }
        if !valid_stored_hostname(&self.hostname) {
            return bad("hostname");
        }
        if !valid_path_prefix(&self.path_prefix) {
            return bad("path prefix");
        }
        if self.target_port == 0 {
            return bad("target port");
        }
        if self.www_redirect == WwwRedirect::ApexToWww && !self.hostname.starts_with("www.") {
            return bad("www redirect");
        }
        for headers in [&self.request_headers, &self.response_headers] {
            if headers.len() > MAX_HEADERS
                || headers
                    .iter()
                    .any(|(k, v)| !valid_header_name(k) || !valid_header_value(v))
            {
                return bad("header");
            }
        }
        if self.basic_auth.len() > MAX_BASIC_AUTH_USERS
            || !self.basic_auth.iter().all(|l| valid_basic_auth_line(l))
        {
            return bad("password entry");
        }
        if self.ip_allowlist.len() > MAX_ALLOWLIST
            || !self
                .ip_allowlist
                .iter()
                .all(|c| parse_cidr(c).as_deref() == Some(c.as_str()))
        {
            return bad("allowed IP addresses");
        }
        if let Some(r) = self.rate_limit
            && (!(1..=MAX_RATE).contains(&r.average) || !(1..=MAX_RATE).contains(&r.burst))
        {
            return bad("request limit");
        }
        if self.middlewares.len() > super::middleware::MAX_PER_DOMAIN
            || !self
                .middlewares
                .iter()
                .all(|m| valid_object_name(m) && m.len() <= 64)
        {
            return bad("access rules");
        }
        if !self.upstream.valid() {
            return bad("upstream");
        }
        if !valid_customer_hosts(&self.hostname, &self.customer_hosts) {
            return bad("customer domains");
        }
        Ok(())
    }

    /// The names this route answers TLS for (host name and www alias).
    #[must_use]
    pub fn tls_names(&self) -> Vec<String> {
        std::iter::once(self.hostname.clone())
            .chain(www_alias(&self.hostname, self.www_redirect))
            .collect()
    }
}

/// Whether `u` is an `http://<ip>:<port>` URL (mesh challenge upstreams).
fn valid_mesh_url(u: &str) -> bool {
    u.strip_prefix("http://")
        .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
        .is_some()
}

/// Routing of the installer's Traefik on a control-plane host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneRouting {
    /// The panel domain (dashboard + API on 443).
    pub panel_domain: Option<String>,
    /// A new panel domain being prepared while the bootstrap port is
    /// closed: served (and certified) next to the current one until it
    /// passes the readiness check, then it replaces it.
    #[serde(default)]
    pub panel_pending: Option<String>,
    /// The bootstrap port no longer serves the dashboard.
    pub bootstrap_disabled: bool,
    /// More SNI names the installer's Traefik keeps for itself (the
    /// public base URL's host, so webhooks sent there keep working).
    pub keep_sni: Vec<String>,
}

/// Where `/.well-known/acme-challenge/` goes from an edge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AcmeTarget {
    /// Not routed.
    #[default]
    None,
    /// This host runs the control plane: `kubeify-server` on the stack's
    /// edge network.
    Local,
    /// Control-plane hosts over the mesh (`http://<overlay>:8445`).
    Mesh {
        /// Upstream URLs.
        urls: Vec<String>,
    },
}

/// What an agent able to apply a routing document's Cloudflare section
/// announces (decision n77): Cloudflare-sourced router variants and the
/// Cloudflare-only host firewall. Earlier agents ignore the section (their
/// edges keep treating Cloudflare's addresses as the clients).
pub const CLOUDFLARE_ORIGIN_CAPABILITY: &str = "routing_cloudflare_origin";

/// What an agent able to apply this release's routing documents announces
/// in its `Hello` capabilities: mesh entrypoints and forwarding (n60),
/// named middlewares and backend options (n61, n62). Earlier agents ignore
/// those fields (a forward-auth would silently not apply), so the control
/// plane leaves out routes that need them and sends no forwarding.
pub const MESH_INGRESS_CAPABILITY: &str = "routing_mesh_ingress";

/// Port of the edge's plain-HTTP mesh entrypoint (`meshweb`), published
/// only on the server's mesh address (decision n60).
pub const MESH_WEB_PORT: u16 = 8450;
/// Port of the edge's TLS mesh entrypoint (`meshsecure`, TLS passthrough
/// from other edges with PROXY protocol v2), mesh address only.
pub const MESH_WEBSECURE_PORT: u16 = 8451;

/// What an agent able to apply a routing document's Tailscale section
/// announces (decision n94). Earlier agents ignore the section, so its
/// routes are served nowhere; the control plane leaves it out for them.
pub const TAILSCALE_INGRESS_CAPABILITY: &str = "routing_tailscale_ingress";

/// Port of the edge's plain-HTTP Tailscale entrypoint (`tailweb`),
/// published on the host's `127.0.0.1` only: `tailscale serve` forwards the
/// tailnet address's port 80 there (decision n94).
pub const TAIL_WEB_PORT: u16 = 8452;
/// Port of the edge's TLS Tailscale entrypoint (`tailsecure`), `127.0.0.1`
/// only: `tailscale serve` forwards the tailnet address's port 443 there,
/// still encrypted, with PROXY protocol v2.
pub const TAIL_WEBSECURE_PORT: u16 = 8453;

/// The address ranges Tailscale gives its devices (IPv4 out of the CGNAT
/// range, IPv6 out of its own ULA prefix).
pub const TAILNET_RANGES: &[&str] = &["100.64.0.0/10", "fd7a:115c:a1e0::/48"];

/// Domains only devices on the server's tailnet reach (decision n94). They
/// travel apart from [`ServerRouting::routes`], so an agent that does not
/// know the section never serves them (and never publicly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleIngress {
    /// The private routes. They exist on the Tailscale entrypoints only.
    pub routes: Vec<HttpRoute>,
    /// Client addresses the private routes answer: the tailnet's ranges.
    /// Anyone else on those entrypoints (a container next to the edge, a
    /// Funnel visitor) gets the page of unknown names.
    pub clients: Vec<String>,
}

impl TailscaleIngress {
    fn validate(&self, public: &[HttpRoute]) -> Result<(), String> {
        for r in &self.routes {
            r.validate()?;
            if !r.customer_hosts.is_empty() {
                return Err(format!(
                    "route {:?}: a Tailscale-only domain cannot carry customer domains",
                    r.id
                ));
            }
            if public.iter().any(|p| p.id == r.id) {
                return Err(format!("route {:?}: both public and Tailscale-only", r.id));
            }
        }
        if self.clients.is_empty()
            || !self
                .clients
                .iter()
                .all(|c| parse_cidr(c).as_deref() == Some(c.as_str()))
        {
            return Err("Check the Tailscale address ranges.".into());
        }
        Ok(())
    }
}

/// This server's mesh entrypoints: other edges forward the domains this
/// server owns to `address` (decision n60).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshIngress {
    /// This server's mesh (overlay or tailnet) address.
    pub address: IpAddr,
    /// Sources trusted for PROXY protocol (`meshsecure`) and
    /// `X-Forwarded-*` headers (`meshweb`): the mesh's address ranges.
    pub trusted: Vec<String>,
}

/// Another server's edge, reachable over the mesh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    /// Server ID.
    pub key: String,
    /// Its mesh address.
    pub address: IpAddr,
}

/// A TLS name another edge terminates: passed through (by SNI, still
/// encrypted) to that edge's `meshsecure` entrypoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsForward {
    /// Host name (`*.base` for a wildcard).
    pub hostname: String,
    /// The peer (key in [`Forwarding::peers`]).
    pub peer: String,
    /// A route of the name has an IP allowlist: this server's own
    /// containers are not forwarded (as on the owning edge).
    #[serde(default)]
    pub restricted: bool,
}

/// A host name and path prefix another edge routes, forwarded as HTTP to
/// that edge's `meshweb` entrypoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpForward {
    /// Host name.
    pub hostname: String,
    /// Path prefix.
    pub path_prefix: String,
    /// On port 80: answer with a redirect to HTTPS here instead of
    /// forwarding.
    #[serde(default)]
    pub https_redirect: bool,
    /// The peer.
    pub peer: String,
    /// See [`TlsForward::restricted`].
    #[serde(default)]
    pub restricted: bool,
    /// The route's customer domains ([`HttpRoute::customer_hosts`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub customer_hosts: Vec<String>,
}

/// The control plane's TLS names, forwarded from an edge that is not on a
/// control-plane host to the control-plane hosts' edges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelForward {
    /// Panel domain, pending panel domain, the public base URL's host.
    pub names: Vec<String>,
    /// Control-plane peers.
    pub peers: Vec<String>,
}

/// What this edge forwards to other servers' edges (route from any
/// server, decision n60). Empty when the feature is off, there is no mesh,
/// or the agent is too old.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forwarding {
    /// Peers referenced below.
    #[serde(default)]
    pub peers: Vec<Peer>,
    /// TLS passthrough by SNI (port 443).
    #[serde(default)]
    pub tls: Vec<TlsForward>,
    /// Port 80 routes of other servers.
    #[serde(default)]
    pub http: Vec<HttpForward>,
    /// HTTPS routes of other servers under a host name this server
    /// terminates (one host name split across servers by path): TLS ends
    /// here and the request goes on as HTTP to the owner's `meshweb`.
    #[serde(default)]
    pub relay: Vec<HttpForward>,
    /// The control plane's names (servers that are not control-plane
    /// hosts).
    #[serde(default)]
    pub panel: Option<PanelForward>,
}

impl Forwarding {
    /// Whether nothing is forwarded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tls.is_empty() && self.http.is_empty() && self.relay.is_empty() && self.panel.is_none()
    }

    fn validate(&self) -> Result<(), String> {
        let peer = |k: &str| self.peers.iter().any(|p| p.key == k);
        for p in &self.peers {
            if !valid_object_name(&p.key) {
                return Err("invalid peer".into());
            }
        }
        for t in &self.tls {
            if !valid_stored_hostname(&t.hostname) || !peer(&t.peer) {
                return Err(format!("invalid TLS forward {:?}", t.hostname));
            }
        }
        for h in self.http.iter().chain(&self.relay) {
            if !valid_stored_hostname(&h.hostname)
                || !valid_path_prefix(&h.path_prefix)
                || !peer(&h.peer)
                || !valid_customer_hosts(&h.hostname, &h.customer_hosts)
            {
                return Err(format!("invalid HTTP forward {:?}", h.hostname));
            }
        }
        if let Some(p) = &self.panel
            && (p
                .names
                .iter()
                .any(|n| !valid_stored_hostname(n) || n.starts_with("*."))
                || !p.peers.iter().all(|k| peer(k)))
        {
            return Err("Check where traffic goes on the main Kubeify server.".into());
        }
        Ok(())
    }
}

/// The full routing document of one server (`EdgeApplyRouting`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRouting {
    /// Grows with every change; older revisions are ignored.
    pub revision: u64,
    /// HTTP routes.
    pub routes: Vec<HttpRoute>,
    /// HTTP-01 challenge target.
    #[serde(default)]
    pub acme: AcmeTarget,
    /// Set on control-plane servers.
    #[serde(default)]
    pub control_plane: Option<ControlPlaneRouting>,
    /// Named middlewares the routes use, by key (decision n61; basic auth
    /// carries `user:hash` lines).
    #[serde(default)]
    pub middlewares: BTreeMap<String, super::middleware::MiddlewareConfig>,
    /// This server's mesh entrypoints (decision n60).
    #[serde(default)]
    pub mesh: Option<MeshIngress>,
    /// What this edge forwards to other edges.
    #[serde(default)]
    pub forwarding: Forwarding,
    /// The instance is behind Cloudflare (decision n77): whom the edge
    /// trusts for `X-Forwarded-For`, and whether the host firewall admits
    /// only Cloudflare on 80/443. Left out of the JSON when unset, so
    /// documents (and their hashes) of instances not behind Cloudflare stay
    /// as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare: Option<super::origin::CloudflareOrigin>,
    /// Domains only the server's tailnet reaches (decision n94). Left out
    /// of the JSON when unset, so documents (and their hashes) without one
    /// stay as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale: Option<TailscaleIngress>,
}

impl ServerRouting {
    /// Re-validates the whole document (the agent runs this before it
    /// writes anything): every route, the challenge upstreams and the
    /// control-plane names.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(t) = &self.tailscale {
            t.validate(&self.routes)?;
        }
        for r in self.all_routes() {
            r.validate()?;
            if let Some(m) = r
                .middlewares
                .iter()
                .find(|m| !self.middlewares.contains_key(*m))
            {
                return Err(format!("route {:?}: unknown middleware {m:?}", r.id));
            }
        }
        for (k, m) in &self.middlewares {
            if !valid_object_name(k) || k.len() > 64 {
                return Err("invalid middleware key".into());
            }
            m.validate()?;
        }
        if let Some(mesh) = &self.mesh
            && !mesh
                .trusted
                .iter()
                .all(|c| parse_cidr(c).as_deref() == Some(c.as_str()))
        {
            return Err("Check the trusted address range for the private network.".into());
        }
        if self.mesh.is_none() && !self.forwarding.is_empty() {
            return Err("This server needs a private network address to forward traffic.".into());
        }
        self.forwarding.validate()?;
        if let Some(cf) = &self.cloudflare {
            cf.validate()?;
        }
        if let AcmeTarget::Mesh { urls } = &self.acme
            && !urls.iter().all(|u| valid_mesh_url(u))
        {
            return Err("invalid challenge upstream".into());
        }
        if let Some(cp) = &self.control_plane {
            let names = cp
                .panel_domain
                .iter()
                .chain(cp.panel_pending.iter())
                .chain(cp.keep_sni.iter());
            for n in names {
                if !valid_stored_hostname(n) || n.starts_with("*.") {
                    return Err(format!("Check the main Kubeify server’s address ({n:?})."));
                }
            }
        }
        Ok(())
    }

    /// The public routes, then the Tailscale-only ones: for what does not
    /// depend on who may reach them (services, networks, certificates).
    /// Routers are never rendered from this.
    pub fn all_routes(&self) -> impl Iterator<Item = &HttpRoute> {
        self.routes
            .iter()
            .chain(self.tailscale.iter().flat_map(|t| &t.routes))
    }

    /// Every name this document has the server answer on its public
    /// entrypoints: its public routes (www aliases and customer domains
    /// included) and what it forwards to other servers.
    #[must_use]
    pub fn public_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .routes
            .iter()
            .flat_map(|r| r.tls_names().into_iter().chain(r.customer_hosts.clone()))
            .chain(self.forwarding.tls.iter().map(|t| t.hostname.clone()))
            .chain(
                self.forwarding
                    .http
                    .iter()
                    .chain(&self.forwarding.relay)
                    .flat_map(|h| {
                        std::iter::once(h.hostname.clone()).chain(h.customer_hosts.clone())
                    }),
            )
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Takes out of this document everything public that is Tailscale only
    /// in `next` (decision n94), by route and by host name: the edge returns
    /// to an earlier document when `next` cannot be applied, and must not
    /// put a name back on the internet that was just taken off it. A route
    /// or forward with any of the names goes as a whole.
    pub fn withdraw_private(&mut self, next: &Self) {
        let Some(private) = &next.tailscale else {
            return;
        };
        let ids: BTreeSet<&str> = private.routes.iter().map(|r| r.id.as_str()).collect();
        let names: BTreeSet<String> = private
            .routes
            .iter()
            .flat_map(HttpRoute::tls_names)
            .collect();
        self.routes.retain(|r| {
            !ids.contains(r.id.as_str()) && !r.tls_names().iter().any(|n| names.contains(n))
        });
        let f = &mut self.forwarding;
        f.tls.retain(|t| !names.contains(&t.hostname));
        f.http.retain(|h| !names.contains(&h.hostname));
        f.relay.retain(|h| !names.contains(&h.hostname));
    }

    /// Whether the edge must serve `web`/`websecure` (80/443).
    #[must_use]
    pub fn http_enabled(&self) -> bool {
        self.all_routes().next().is_some()
            || !self.forwarding.is_empty()
            || self
                .control_plane
                .as_ref()
                .is_some_and(|c| c.panel_domain.is_some() || c.panel_pending.is_some())
    }

    /// Container ports (and backend connection options) each route key
    /// needs a service for.
    #[must_use]
    pub fn ports_by_key(&self) -> BTreeMap<String, Vec<(u16, Upstream)>> {
        let mut out: BTreeMap<String, Vec<(u16, Upstream)>> = BTreeMap::new();
        for r in self.all_routes() {
            let v = out.entry(r.key.clone()).or_default();
            let want = (r.target_port, r.upstream);
            if !v.contains(&want) {
                v.push(want);
            }
        }
        for v in out.values_mut() {
            v.sort_unstable();
        }
        out
    }

    /// Every TLS name this server's edge serves (domains and www aliases).
    #[must_use]
    pub fn tls_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .all_routes()
            .flat_map(|r| {
                std::iter::once(r.hostname.clone()).chain(www_alias(&r.hostname, r.www_redirect))
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(host: &str) -> DomainConfig {
        DomainConfig {
            hostname: host.into(),
            ..DomainConfig::default()
        }
    }

    #[test]
    fn hostnames_are_normalized_and_reserved_names_refused() {
        let mut c = cfg("App.Example.COM.");
        assert!(c.normalize(&[80], false).is_empty());
        assert_eq!(c.hostname, "app.example.com");
        assert_eq!(c.target_port, Some(80));
        for bad in [
            "join.kubeify.internal",
            "x.localhost",
            "printer.local",
            "a.test",
            "*.svc.internal",
            "10.0.0.1",
            "a b.com",
            "*.com",
        ] {
            let errs = cfg(bad).normalize(&[80], false);
            assert!(
                errs.iter().any(|e| e.field == "hostname"),
                "{bad}: {errs:?}"
            );
        }
        let mut w = cfg("*.apps.example.com");
        assert!(w.normalize(&[80], false).is_empty());
    }

    #[test]
    fn path_prefixes_cannot_inject_rules() {
        for ok in ["/", "/api", "/api/v1", "/a.b_c~d-e"] {
            assert!(valid_path_prefix(ok), "{ok}");
        }
        for bad in [
            "", "api", "/api/", "//", "/a//b", "/..", "/a/../b", "/`)", "/a b", "/a'", "/a\"",
            "/a%20",
        ] {
            assert!(!valid_path_prefix(bad), "{bad}");
        }
    }

    #[test]
    fn ports_components_and_redirects() {
        let errs = DomainConfig {
            target_port: Some(81),
            ..cfg("a.example.com")
        }
        .normalize(&[80, 443], false);
        assert_eq!(errs[0].code, "port_not_exposed");
        assert_eq!(
            cfg("a.example.com").normalize(&[], false)[0].field,
            "target_port"
        );
        let mut c = DomainConfig {
            target_port: Some(3000),
            ..cfg("a.example.com")
        };
        assert!(c.normalize(&[], false).is_empty());
        assert_eq!(
            cfg("a.example.com").normalize(&[80], true)[0].field,
            "component"
        );
        let errs = DomainConfig {
            www_redirect: WwwRedirect::ApexToWww,
            ..cfg("example.com")
        }
        .normalize(&[80], false);
        assert_eq!(errs[0].code, "www_redirect_invalid");
        assert!(
            DomainConfig {
                www_redirect: WwwRedirect::WwwToApex,
                ..cfg("example.com")
            }
            .normalize(&[80], false)
            .is_empty()
        );
        assert_eq!(
            www_alias("www.example.com", WwwRedirect::ApexToWww).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            www_alias("example.com", WwwRedirect::WwwToApex).as_deref(),
            Some("www.example.com")
        );
    }

    #[test]
    fn headers_cidrs_and_rate_limits() {
        let mut c = DomainConfig {
            request_headers: BTreeMap::from([("X-Env".into(), "prod".into())]),
            response_headers: BTreeMap::from([("Host".into(), "x".into())]),
            ip_allowlist: vec!["203.0.113.7".into(), "10.1.2.3/8".into(), "nope".into()],
            rate_limit: Some(RateLimit {
                average: 0,
                burst: 10,
            }),
            ..cfg("a.example.com")
        };
        let errs = c.normalize(&[80], false);
        let codes: Vec<&str> = errs.iter().map(|e| e.code.as_str()).collect();
        assert_eq!(
            codes,
            ["header_forbidden", "cidr_invalid", "rate_limit_invalid"]
        );
        assert_eq!(c.ip_allowlist, ["203.0.113.7/32", "10.0.0.0/8"]);
        let errs = DomainConfig {
            request_headers: BTreeMap::from([("X-A".into(), "a\r\nb".into())]),
            ..cfg("a.example.com")
        }
        .normalize(&[80], false);
        assert_eq!(errs[0].code, "header_value_invalid");
        assert!(valid_basic_auth_user("ops@example.com"));
        assert!(!valid_basic_auth_user("a:b"));
    }

    #[test]
    fn server_routing_helpers() {
        let r = HttpRoute {
            id: "d1".into(),
            key: "res".into(),
            network: "kubeify-env-x".into(),
            hostname: "example.com".into(),
            path_prefix: "/".into(),
            strip_prefix: false,
            target_port: 80,
            https_redirect: true,
            www_redirect: WwwRedirect::WwwToApex,
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            basic_auth: Vec::new(),
            ip_allowlist: Vec::new(),
            rate_limit: None,
            middlewares: Vec::new(),
            upstream: Upstream::default(),
            customer_hosts: Vec::new(),
        };
        let s = ServerRouting {
            routes: vec![
                r.clone(),
                HttpRoute {
                    id: "d2".into(),
                    target_port: 8080,
                    hostname: "api.example.com".into(),
                    www_redirect: WwwRedirect::None,
                    ..r
                },
            ],
            ..ServerRouting::default()
        };
        assert!(s.http_enabled());
        assert_eq!(
            s.ports_by_key()["res"],
            [(80, Upstream::default()), (8080, Upstream::default())]
        );
        assert_eq!(
            s.tls_names(),
            ["api.example.com", "example.com", "www.example.com"]
        );
        assert!(!ServerRouting::default().http_enabled());
    }

    /// The payload of the Phase 5 review: printable ASCII that breaks out
    /// of the header string through Go template actions.
    pub(crate) const INJECTION: &str = "{{printf `%c%c` 34 125}},{{env `PATH`}}";

    fn http_route() -> HttpRoute {
        HttpRoute {
            id: "0190aaaa-bbbb-7ccc-8ddd-eeeeffff0000".into(),
            key: "0190aaaa-bbbb-7ccc-8ddd-eeeeffff0001_web".into(),
            network: "kubeify-env-0190aaaa".into(),
            hostname: "app.example.com".into(),
            path_prefix: "/api".into(),
            strip_prefix: true,
            target_port: 80,
            https_redirect: true,
            www_redirect: WwwRedirect::None,
            request_headers: BTreeMap::from([("X-Env".into(), "prod; a=\"b\"".into())]),
            response_headers: BTreeMap::new(),
            basic_auth: vec![
                "ops:$2y$10$abcdefghijklmnopqrstuuJ8m0yXcAnF6mN0vCq1rTzQx4k3kq6e".into(),
            ],
            ip_allowlist: vec!["10.0.0.0/8".into()],
            rate_limit: Some(RateLimit {
                average: 5,
                burst: 10,
            }),
            middlewares: Vec::new(),
            upstream: Upstream::default(),
            customer_hosts: Vec::new(),
        }
    }

    #[test]
    fn template_characters_are_refused_in_user_strings() {
        for bad in [INJECTION, "{{ .Env }}", "a}b", "`x`", "{"] {
            assert!(!template_safe(bad), "{bad}");
            assert!(!valid_header_value(bad), "{bad}");
            let errs = DomainConfig {
                response_headers: BTreeMap::from([("X-A".into(), bad.into())]),
                ..cfg("a.example.com")
            }
            .normalize(&[80], false);
            assert_eq!(errs[0].code, "header_value_invalid", "{bad}");
        }
        assert!(valid_header_value("max-age=31536000; includeSubDomains"));
        // Every other user string has a charset without braces.
        assert!(!valid_basic_auth_user("{{x}}"));
        assert!(!valid_path_prefix("/{{x}}"));
        assert!(parse_hostname("{{x}}.example.com").is_err());
        let errs = DomainConfig {
            component: Some("{{x}}".into()),
            ..cfg("a.example.com")
        }
        .normalize(&[80], true);
        assert_eq!(errs[0].field, "component");
    }

    #[test]
    fn documents_are_revalidated_field_by_field() {
        assert_eq!(http_route().validate(), Ok(()));
        type Breaker = Box<dyn Fn(&mut HttpRoute)>;
        let breakers: Vec<Breaker> = vec![
            Box::new(|r| r.id = "a`b".into()),
            Box::new(|r| r.key = "../x".into()),
            Box::new(|r| r.network = "net{{x}}".into()),
            Box::new(|r| r.hostname = "App.example.com".into()),
            Box::new(|r| r.hostname = "a`.example.com".into()),
            Box::new(|r| r.path_prefix = "/`)".into()),
            Box::new(|r| r.target_port = 0),
            Box::new(|r| {
                r.response_headers.insert("X-A".into(), INJECTION.into());
            }),
            Box::new(|r| {
                r.request_headers.insert("X A".into(), "1".into());
            }),
            Box::new(|r| r.basic_auth = vec!["ops:{{x}}".into()]),
            Box::new(|r| r.basic_auth = vec!["nohash".into()]),
            Box::new(|r| r.ip_allowlist = vec!["10.1.2.3/8".into()]),
            Box::new(|r| {
                r.rate_limit = Some(RateLimit {
                    average: 0,
                    burst: 1,
                });
            }),
            Box::new(|r| r.www_redirect = WwwRedirect::ApexToWww),
        ];
        for (i, f) in breakers.iter().enumerate() {
            let mut r = http_route();
            f(&mut r);
            assert!(r.validate().is_err(), "case {i}: {r:?}");
            let doc = ServerRouting {
                routes: vec![http_route(), r],
                ..ServerRouting::default()
            };
            assert!(doc.validate().is_err(), "case {i}");
        }
        let mut ok = ServerRouting {
            routes: vec![http_route()],
            acme: AcmeTarget::Mesh {
                urls: vec![
                    "http://10.213.128.1:8445".into(),
                    "http://[fd00::1]:8445".into(),
                ],
            },
            control_plane: Some(ControlPlaneRouting {
                panel_domain: Some("panel.example.com".into()),
                panel_pending: Some("next.example.com".into()),
                bootstrap_disabled: true,
                keep_sni: vec!["localhost".into()],
            }),
            ..ServerRouting::default()
        };
        assert_eq!(ok.validate(), Ok(()));
        ok.acme = AcmeTarget::Mesh {
            urls: vec!["http://x`{{y}}:1".into()],
        };
        assert!(ok.validate().is_err());
        ok.acme = AcmeTarget::Local;
        if let Some(cp) = ok.control_plane.as_mut() {
            cp.keep_sni = vec!["a.example.com`) || HostSNI(`b".into()];
        }
        assert!(ok.validate().is_err());
    }

    /// Decision n94: documents without the section serialize exactly as
    /// earlier releases wrote them (their hash, and so their revision, does
    /// not change), and an earlier agent reads a document with the section
    /// without its private routes.
    #[test]
    fn the_tailscale_section_is_optional_and_apart() {
        let plain = ServerRouting::default();
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"revision":0,"routes":[],"acme":{"kind":"none"},"control_plane":null,"middlewares":{},"mesh":null,"forwarding":{"peers":[],"tls":[],"http":[],"relay":[],"panel":null}}"#
        );
        let clients: Vec<String> = TAILNET_RANGES.iter().map(|r| (*r).to_owned()).collect();
        let mut doc = ServerRouting {
            tailscale: Some(TailscaleIngress {
                routes: vec![http_route()],
                clients,
            }),
            ..ServerRouting::default()
        };
        assert_eq!(doc.validate(), Ok(()));
        assert!(doc.http_enabled());
        assert_eq!(doc.tls_names(), ["app.example.com"]);
        assert_eq!(doc.ports_by_key().len(), 1);
        let v = serde_json::to_value(&doc).unwrap();
        // What an agent without the field sees: no route at all.
        assert_eq!(v["routes"], serde_json::json!([]));
        // The same route in both lists, or a route with customer domains,
        // is refused.
        doc.routes = vec![http_route()];
        assert!(doc.validate().is_err());
        doc.routes = Vec::new();
        if let Some(t) = doc.tailscale.as_mut() {
            t.routes[0].customer_hosts = vec!["shop.customer.net".into()];
        }
        assert!(doc.validate().is_err());
        assert_eq!(DomainAccess::parse("public"), DomainAccess::Public);
        assert_eq!(DomainAccess::parse("tailscale"), DomainAccess::Tailscale);
        // An unknown value is private.
        assert_eq!(DomainAccess::parse("members"), DomainAccess::Tailscale);
    }

    fn route(id: &str, host: &str, www: WwwRedirect) -> HttpRoute {
        let mut r: HttpRoute = serde_json::from_value(serde_json::json!({
            "id": id, "key": "app", "network": "n", "hostname": host, "path_prefix": "/",
            "strip_prefix": false, "target_port": 80, "https_redirect": true,
            "www_redirect": "none", "request_headers": {}, "response_headers": {},
            "basic_auth": [], "ip_allowlist": [], "rate_limit": null,
        }))
        .unwrap();
        r.www_redirect = www;
        r
    }

    /// What was public in the document the edge returns to and is Tailscale
    /// only in the one that failed is in no public part of it any more.
    #[test]
    fn a_restored_document_has_no_name_that_became_private() {
        let http = |host: &str| HttpForward {
            hostname: host.into(),
            path_prefix: "/".into(),
            https_redirect: true,
            peer: "p".into(),
            restricted: false,
            customer_hosts: Vec::new(),
        };
        let tls = |host: &str| TlsForward {
            hostname: host.into(),
            peer: "p".into(),
            restricted: false,
        };
        let mut old = ServerRouting {
            routes: vec![
                route("1", "wiki.example.com", WwwRedirect::WwwToApex),
                // The same route under its earlier name.
                route("2", "before.example.com", WwwRedirect::None),
                // Its www alias is the private name.
                route("3", "example.com", WwwRedirect::WwwToApex),
                route("4", "shop.example.com", WwwRedirect::None),
            ],
            forwarding: Forwarding {
                tls: vec![tls("wiki.example.com"), tls("other.example.com")],
                http: vec![http("www.wiki.example.com"), http("other.example.com")],
                relay: vec![http("wiki.example.com")],
                ..Forwarding::default()
            },
            ..ServerRouting::default()
        };
        let next = ServerRouting {
            routes: vec![route("4", "shop.example.com", WwwRedirect::None)],
            tailscale: Some(TailscaleIngress {
                routes: vec![
                    route("1", "wiki.example.com", WwwRedirect::WwwToApex),
                    route("2", "after.example.com", WwwRedirect::None),
                    route("5", "www.example.com", WwwRedirect::None),
                ],
                clients: vec!["100.64.0.0/10".into()],
            }),
            ..ServerRouting::default()
        };
        let mut same = old.clone();
        same.withdraw_private(&ServerRouting::default());
        assert_eq!(same, old, "nothing is private: nothing is taken out");
        old.withdraw_private(&next);
        assert_eq!(
            old.public_names(),
            ["other.example.com", "shop.example.com"]
        );
    }
}
