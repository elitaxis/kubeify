//! Named, reusable middlewares (decision n61): an org defines them once
//! (a TinyAuth forward-auth, a shared IP allowlist, …) and attaches an
//! ordered list of them to any domain.
//!
//! Only typed configuration exists: every field is validated here (the API)
//! and again when a routing document is checked ([`MiddlewareConfig::validate`],
//! the agent), and the Traefik options are built by
//! [`super::traefik`] from these fields alone. No user string is ever
//! copied into Traefik's configuration as a key or as raw YAML, and every
//! string value passes [`super::model::template_safe`].
//!
//! Basic-auth passwords are hashed (bcrypt) by the API and sealed with the
//! org's key; the stored configuration only names the users, and the
//! routing document carries the `user:hash` lines (the document is sealed
//! in transit).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::model::{
    MAX_ALLOWLIST, MAX_BASIC_AUTH_USERS, MAX_HEADERS, MAX_RATE, parse_cidr, template_safe,
    valid_basic_auth_line, valid_basic_auth_user, valid_header_name, valid_header_value,
};
use crate::deploy::spec::Problems;
use crate::error::FieldError;

/// Most middlewares on one domain.
pub const MAX_PER_DOMAIN: usize = 10;
/// Most middlewares an org may define.
pub const MAX_PER_ORG: usize = 200;
/// Longest forward-auth address.
pub const MAX_ADDRESS_LEN: usize = 512;
/// Most forwarded header names (forward auth).
pub const MAX_AUTH_HEADERS: usize = 30;
/// Longest regex or replacement of a redirect.
pub const MAX_REGEX_LEN: usize = 512;

/// Kind of a named middleware (its stable stored name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum MiddlewareKind {
    /// Delegates authentication to an external service.
    ForwardAuth,
    /// HTTP basic authentication.
    BasicAuth,
    /// Client address allowlist.
    IpAllowList,
    /// Custom request/response headers.
    Headers,
    /// Per-client rate limit.
    RateLimit,
    /// Regex-based redirect.
    RedirectRegex,
}

impl MiddlewareKind {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForwardAuth => "forward_auth",
            Self::BasicAuth => "basic_auth",
            Self::IpAllowList => "ip_allow_list",
            Self::Headers => "headers",
            Self::RateLimit => "rate_limit",
            Self::RedirectRegex => "redirect_regex",
        }
    }

    /// Parses the stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "forward_auth" => Self::ForwardAuth,
            "basic_auth" => Self::BasicAuth,
            "ip_allow_list" => Self::IpAllowList,
            "headers" => Self::Headers,
            "rate_limit" => Self::RateLimit,
            "redirect_regex" => Self::RedirectRegex,
            _ => return None,
        })
    }
}

/// The typed configuration of a named middleware.
///
/// In the API and the database, `basic_auth.users` holds user names only;
/// in a routing document it holds `user:bcrypt-hash` lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MiddlewareConfig {
    /// Every request is first sent to `address`; a 2xx answer lets it
    /// through (with `auth_response_headers` copied from the answer), any
    /// other answer is returned to the client.
    ForwardAuth {
        /// The authentication endpoint: an `https://` URL with a public
        /// host name (see [`valid_forward_auth_address`]).
        address: String,
        /// Ignored; kept so existing clients and stored configurations
        /// still parse. The edge always passes on the `X-Forwarded-*`
        /// headers it set itself (the public entrypoints drop a client's
        /// own, the mesh entrypoints accept them from peer servers only),
        /// so the service sees the client's address, scheme and URL however
        /// the request reached the owning edge (decision n61). Stored as
        /// `true`.
        #[serde(default)]
        trust_forward_header: bool,
        /// Headers copied from the authentication answer into the request
        /// that reaches the app (e.g. `Remote-User`).
        #[serde(default)]
        auth_response_headers: Vec<String>,
        /// Request headers sent to the authentication service (empty:
        /// all of them).
        #[serde(default)]
        auth_request_headers: Vec<String>,
    },
    /// HTTP basic authentication.
    BasicAuth {
        /// User names (API, database) or `user:hash` lines (documents).
        #[serde(default)]
        users: Vec<String>,
    },
    /// Only these client addresses get through (403 for the others).
    IpAllowList {
        /// IPs or CIDRs.
        source_range: Vec<String>,
    },
    /// Headers added to (or, with an empty value, removed from) requests
    /// and responses.
    Headers {
        /// Request headers.
        #[serde(default)]
        request: BTreeMap<String, String>,
        /// Response headers.
        #[serde(default)]
        response: BTreeMap<String, String>,
    },
    /// Requests per second per client address.
    RateLimit {
        /// Average requests per second.
        average: u32,
        /// Burst size.
        burst: u32,
    },
    /// Redirects requests whose URL matches `regex` to `replacement`
    /// (`${1}` etc. refer to capture groups).
    RedirectRegex {
        /// Regular expression matched against the full request URL.
        regex: String,
        /// Target URL.
        replacement: String,
        /// 301/308 instead of 302/307.
        #[serde(default)]
        permanent: bool,
    },
}

/// Whether `name` is a valid middleware name: lowercase letters, digits
/// and `-`, 1–63 characters, starting with a letter.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.as_bytes()[0].is_ascii_lowercase()
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn ldh_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Whether `ip` is an address a forward-auth service may have: not
/// loopback, private, link-local, shared (CGNAT, which Tailscale uses),
/// unspecified, multicast or documentation space. The edge sits on every
/// environment network and next to the control plane, so these would let
/// one tenant's middleware query another tenant's containers.
#[must_use]
pub fn public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || s[0] == 0x2001 && s[1] == 0x0db8
                || a.to_ipv4_mapped().is_some())
        }
    }
}

/// Whether `address` is an acceptable forward-auth endpoint:
/// `https://host[:port][/path]` where `host` is a public host name (two or
/// more labels, an alphabetic top-level label, not a reserved name) or a
/// public IP address, and the path uses `[A-Za-z0-9._~/%-]` only (no query,
/// fragment, credentials or whitespace).
///
/// Plain `http://` and internal names are refused on purpose: the edge
/// that runs the middleware is attached to every environment network on
/// its server and to the control plane's network, so an internal address
/// would let one organization's middleware reach another's containers. With
/// `https://` and certificate verification a public name pointed at an
/// internal address fails the TLS handshake.
#[must_use]
pub fn valid_forward_auth_address(address: &str) -> bool {
    if address.len() > MAX_ADDRESS_LEN || !template_safe(address) {
        return false;
    }
    let Some(rest) = address.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'%' | b'-'))
    {
        return false;
    }
    // `[v6]:port`, `[v6]`, `host:port`, `host`.
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let Some((h, tail)) = r.split_once(']') else {
            return false;
        };
        let port = match tail {
            "" => None,
            t => match t.strip_prefix(':') {
                Some(p) => Some(p),
                None => return false,
            },
        };
        let Ok(ip) = h.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        return public_ip(ip.into()) && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p != 0));
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if port.is_some_and(|p| !p.parse::<u16>().is_ok_and(|p| p != 0)) {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return public_ip(ip.into());
    }
    let host = host.to_ascii_lowercase();
    if !ldh_host(&host) || super::model::is_reserved_hostname(&host) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// Whether `s` is acceptable inside a redirect regex or replacement:
/// printable ASCII without template characters or backticks, at most
/// [`MAX_REGEX_LEN`].
#[must_use]
pub fn valid_regex_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_REGEX_LEN
        && s.bytes().all(|b| (0x20..0x7f).contains(&b))
        && !s.contains("{{")
        && !s.contains("}}")
        && !s.contains('`')
}

/// A replacement of a redirect: `http(s)://` and the rest of
/// [`valid_regex_text`]; `${n}` group references are allowed.
#[must_use]
pub fn valid_replacement(s: &str) -> bool {
    valid_regex_text(s) && (s.starts_with("https://") || s.starts_with("http://"))
}

/// Header names of forward auth (same charset as custom headers).
fn header_names(p: &mut Problems, field: &str, names: &mut Vec<String>) {
    if names.len() > MAX_AUTH_HEADERS {
        p.push(
            field,
            "too_many",
            format!("Add up to {MAX_AUTH_HEADERS} headers."),
        );
    }
    for (i, n) in names.iter().enumerate() {
        if !valid_header_name(n) {
            p.push(
                &format!("{field}/{i}"),
                "header_name_invalid",
                "Use only letters, numbers and hyphens.",
            );
        }
    }
    names.sort();
    names.dedup();
}

impl MiddlewareConfig {
    /// The kind of this configuration.
    #[must_use]
    pub const fn kind(&self) -> MiddlewareKind {
        match self {
            Self::ForwardAuth { .. } => MiddlewareKind::ForwardAuth,
            Self::BasicAuth { .. } => MiddlewareKind::BasicAuth,
            Self::IpAllowList { .. } => MiddlewareKind::IpAllowList,
            Self::Headers { .. } => MiddlewareKind::Headers,
            Self::RateLimit { .. } => MiddlewareKind::RateLimit,
            Self::RedirectRegex { .. } => MiddlewareKind::RedirectRegex,
        }
    }

    /// Whether this middleware decides by the client's address (an
    /// allowlist or a rate limit): on the mesh entrypoint it reads the
    /// address from `X-Forwarded-For` (see [`super::traefik`]).
    #[must_use]
    pub const fn uses_client_ip(&self) -> bool {
        matches!(self, Self::IpAllowList { .. } | Self::RateLimit { .. })
    }

    /// Validates and normalizes API input (CIDRs in network form, header
    /// lists sorted). Basic-auth users are checked by the caller, which
    /// hashes their passwords; here only their names.
    pub fn normalize(&mut self) -> Vec<FieldError> {
        let mut p = Problems::new("config");
        match self {
            Self::ForwardAuth {
                address,
                trust_forward_header,
                auth_response_headers,
                auth_request_headers,
            } => {
                *address = address.trim().to_owned();
                *trust_forward_header = true;
                if !valid_forward_auth_address(address) {
                    p.push(
                        "address",
                        "forward_auth_address_invalid",
                        "Enter a public HTTPS address without sign-in details, a query or internal names, such as https://auth.example.com/api/auth/traefik.",
                    );
                }
                header_names(&mut p, "auth_response_headers", auth_response_headers);
                header_names(&mut p, "auth_request_headers", auth_request_headers);
            }
            Self::BasicAuth { users } => {
                if users.len() > MAX_BASIC_AUTH_USERS {
                    p.push(
                        "users",
                        "too_many",
                        format!("Add up to {MAX_BASIC_AUTH_USERS} users."),
                    );
                }
                for (i, u) in users.iter().enumerate() {
                    if !valid_basic_auth_user(u) {
                        p.push(
                            &format!("users/{i}"),
                            "username_invalid",
                            "Use up to 64 letters, numbers, dots, underscores, @ signs or hyphens.",
                        );
                    }
                }
            }
            Self::IpAllowList { source_range } => {
                if source_range.is_empty() {
                    p.push(
                        "source_range",
                        "required",
                        "Enter at least one IP address or address range.",
                    );
                }
                if source_range.len() > MAX_ALLOWLIST {
                    p.push(
                        "source_range",
                        "too_many",
                        format!("Add up to {MAX_ALLOWLIST} entries."),
                    );
                }
                let mut out = Vec::new();
                for (i, c) in source_range.iter().enumerate() {
                    match parse_cidr(c) {
                        Some(n) => {
                            if !out.contains(&n) {
                                out.push(n);
                            }
                        }
                        None => p.push(
                            &format!("source_range/{i}"),
                            "cidr_invalid",
                            "Enter an IP address or range like 203.0.113.0/24.",
                        ),
                    }
                }
                *source_range = out;
            }
            Self::Headers { request, response } => {
                if request.is_empty() && response.is_empty() {
                    p.push(
                        "",
                        "required",
                        "Set at least one request or response header.",
                    );
                }
                for (field, headers) in [("request", &*request), ("response", &*response)] {
                    if headers.len() > MAX_HEADERS {
                        p.push(
                            field,
                            "too_many",
                            format!("Add up to {MAX_HEADERS} headers."),
                        );
                    }
                    for (k, v) in headers {
                        if !valid_header_name(k) {
                            p.push(
                                &format!("{field}/{k}"),
                                "header_name_invalid",
                                "Use only letters, numbers and hyphens.",
                            );
                        } else if super::model::forbidden_header(k) {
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
                    }
                }
            }
            Self::RateLimit { average, burst } => {
                if !(1..=MAX_RATE).contains(average) || !(1..=MAX_RATE).contains(burst) {
                    p.push(
                        "",
                        "rate_limit_invalid",
                        format!("Set the average request limit and the limit for short bursts to values from 1 to {MAX_RATE}."),
                    );
                }
            }
            Self::RedirectRegex {
                regex, replacement, ..
            } => {
                if !valid_regex_text(regex) {
                    p.push(
                        "regex",
                        "regex_invalid",
                        format!(
                            "Use up to {MAX_REGEX_LEN} printable ASCII characters without {{{{, }}}} or backticks."
                        ),
                    );
                }
                if !valid_replacement(replacement) {
                    p.push(
                        "replacement",
                        "replacement_invalid",
                        "Use an http:// or https:// address with printable ASCII characters and no backticks. Refer to matching groups as ${1}.",
                    );
                }
            }
        }
        p.into_errors()
    }

    /// Re-validates a configuration as it appears in a routing document
    /// (basic auth: `user:hash` lines). The control plane skips middlewares
    /// failing this (and the routes using them); the agent refuses the
    /// document.
    pub fn validate(&self) -> Result<(), String> {
        let ok = match self {
            Self::ForwardAuth {
                address,
                auth_response_headers,
                auth_request_headers,
                ..
            } => {
                valid_forward_auth_address(address)
                    && auth_response_headers.len() <= MAX_AUTH_HEADERS
                    && auth_request_headers.len() <= MAX_AUTH_HEADERS
                    && auth_response_headers
                        .iter()
                        .chain(auth_request_headers)
                        .all(|h| valid_header_name(h))
            }
            Self::BasicAuth { users } => {
                !users.is_empty()
                    && users.len() <= MAX_BASIC_AUTH_USERS
                    && users.iter().all(|l| valid_basic_auth_line(l))
            }
            Self::IpAllowList { source_range } => {
                !source_range.is_empty()
                    && source_range.len() <= MAX_ALLOWLIST
                    && source_range
                        .iter()
                        .all(|c| parse_cidr(c).as_deref() == Some(c.as_str()))
            }
            Self::Headers { request, response } => [request, response].iter().all(|h| {
                h.len() <= MAX_HEADERS
                    && h.iter()
                        .all(|(k, v)| valid_header_name(k) && valid_header_value(v))
            }),
            Self::RateLimit { average, burst } => {
                (1..=MAX_RATE).contains(average) && (1..=MAX_RATE).contains(burst)
            }
            Self::RedirectRegex {
                regex, replacement, ..
            } => valid_regex_text(regex) && valid_replacement(replacement),
        };
        if ok {
            Ok(())
        } else {
            Err(format!(
                "Check the settings for this access rule ({}).",
                self.kind().as_str()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["tinyauth", "auth-1", "a"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "1a", "A", "a_b", "a-", "a b", "{{x}}", &"a".repeat(64)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn forward_auth_addresses_are_public_https() {
        for ok in [
            "https://auth.example.com/api/auth/traefik",
            "https://auth.example.com",
            "https://auth.example.com:8443/x",
            "https://9.9.9.9/x",
            "https://8.8.8.8:443/a%20b",
            "https://[2606:4700::1]:443/auth",
        ] {
            assert!(valid_forward_auth_address(ok), "{ok}");
        }
        for bad in [
            "http://auth.example.com/",
            "https://tinyauth:3000/api",
            "https://kubeify-server:8080/api",
            "https://10.0.0.5/auth",
            "https://172.18.0.5/auth",
            "https://192.168.1.1/",
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://203.0.113.9/",
            "https://auth.kubeify.internal/",
            "https://x.localhost/",
            "https://auth.example.com/?a=b",
            "https://user:pw@auth.example.com/",
            "https://auth.example.com/a b",
            "https://auth.example.com:0/",
            "https://auth.example.com:99999/",
            "https://kubeify-env-0190.1234/",
            "https://auth.example.com/{{env `X`}}",
            "https://auth.example.com/`",
            "ftp://auth.example.com/",
            "",
        ] {
            assert!(!valid_forward_auth_address(bad), "{bad}");
        }
    }

    #[test]
    fn normalize_reports_every_field() {
        let mut fa = MiddlewareConfig::ForwardAuth {
            address: " https://auth.example.com/api/auth/traefik ".into(),
            trust_forward_header: true,
            auth_response_headers: vec!["Remote-User".into(), "Remote-Email".into()],
            auth_request_headers: Vec::new(),
        };
        assert!(fa.normalize().is_empty());
        let MiddlewareConfig::ForwardAuth {
            address,
            auth_response_headers,
            ..
        } = &fa
        else {
            unreachable!()
        };
        assert_eq!(address, "https://auth.example.com/api/auth/traefik");
        assert_eq!(auth_response_headers, &["Remote-Email", "Remote-User"]);
        // The forwarded-headers switch is ignored: always on.
        let mut off = MiddlewareConfig::ForwardAuth {
            address: "https://auth.example.com/".into(),
            trust_forward_header: false,
            auth_response_headers: Vec::new(),
            auth_request_headers: Vec::new(),
        };
        assert!(off.normalize().is_empty());
        assert!(matches!(
            off,
            MiddlewareConfig::ForwardAuth {
                trust_forward_header: true,
                ..
            }
        ));
        let mut bad = MiddlewareConfig::ForwardAuth {
            address: "http://tinyauth:3000".into(),
            trust_forward_header: false,
            auth_response_headers: vec!["Bad Header".into()],
            auth_request_headers: Vec::new(),
        };
        let codes: Vec<String> = bad.normalize().into_iter().map(|e| e.code).collect();
        assert_eq!(
            codes,
            ["forward_auth_address_invalid", "header_name_invalid"]
        );

        let mut allow = MiddlewareConfig::IpAllowList {
            source_range: vec!["10.1.2.3/8".into(), "203.0.113.7".into(), "nope".into()],
        };
        let errs = allow.normalize();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].field, "config/source_range/2");
        let mut empty = MiddlewareConfig::IpAllowList {
            source_range: Vec::new(),
        };
        assert_eq!(empty.normalize()[0].code, "required");

        let mut h = MiddlewareConfig::Headers {
            request: BTreeMap::from([("Host".into(), "x".into())]),
            response: BTreeMap::from([("X-A".into(), "{{env `HOME`}}".into())]),
        };
        let codes: Vec<String> = h.normalize().into_iter().map(|e| e.code).collect();
        assert_eq!(codes, ["header_forbidden", "header_value_invalid"]);

        let mut rl = MiddlewareConfig::RateLimit {
            average: 0,
            burst: 5,
        };
        assert_eq!(rl.normalize()[0].code, "rate_limit_invalid");

        let mut rr = MiddlewareConfig::RedirectRegex {
            regex: "^https?://old\\.example\\.com/(.*)".into(),
            replacement: "https://new.example.com/${1}".into(),
            permanent: true,
        };
        assert!(rr.normalize().is_empty());
        let mut rr_bad = MiddlewareConfig::RedirectRegex {
            regex: "{{x}}".into(),
            replacement: "javascript:alert(1)".into(),
            permanent: false,
        };
        let codes: Vec<String> = rr_bad.normalize().into_iter().map(|e| e.code).collect();
        assert_eq!(codes, ["regex_invalid", "replacement_invalid"]);

        let mut ba = MiddlewareConfig::BasicAuth {
            users: vec!["ops".into(), "a:b".into()],
        };
        assert_eq!(ba.normalize()[0].field, "config/users/1");
    }

    #[test]
    fn documents_are_revalidated() {
        let ok = MiddlewareConfig::BasicAuth {
            users: vec!["ops:$2y$10$abcdefghijklmnopqrstuuJ8m0yXcAnF6mN0vCq1rTzQx4k3kq6e".into()],
        };
        assert_eq!(ok.validate(), Ok(()));
        // Names without hashes never reach a document.
        assert!(
            MiddlewareConfig::BasicAuth {
                users: vec!["ops".into()]
            }
            .validate()
            .is_err()
        );
        assert!(
            MiddlewareConfig::IpAllowList {
                source_range: vec!["10.1.2.3/8".into()]
            }
            .validate()
            .is_err()
        );
        assert!(
            MiddlewareConfig::ForwardAuth {
                address: "https://10.0.0.1/".into(),
                trust_forward_header: false,
                auth_response_headers: Vec::new(),
                auth_request_headers: Vec::new(),
            }
            .validate()
            .is_err()
        );
        assert!(
            MiddlewareConfig::Headers {
                request: BTreeMap::from([("X-A".into(), "{{x}}".into())]),
                response: BTreeMap::new(),
            }
            .validate()
            .is_err()
        );
        assert_eq!(
            MiddlewareConfig::RateLimit {
                average: 5,
                burst: 10
            }
            .validate(),
            Ok(())
        );
    }

    #[test]
    fn kinds_round_trip() {
        for k in [
            MiddlewareKind::ForwardAuth,
            MiddlewareKind::BasicAuth,
            MiddlewareKind::IpAllowList,
            MiddlewareKind::Headers,
            MiddlewareKind::RateLimit,
            MiddlewareKind::RedirectRegex,
        ] {
            assert_eq!(MiddlewareKind::parse(k.as_str()), Some(k));
        }
        let v = serde_json::json!({"type": "rate_limit", "average": 5, "burst": 10});
        let c: MiddlewareConfig = serde_json::from_value(v).unwrap();
        assert_eq!(c.kind(), MiddlewareKind::RateLimit);
        assert!(c.uses_client_ip());
    }
}
