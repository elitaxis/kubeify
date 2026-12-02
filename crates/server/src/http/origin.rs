//! `Origin` checks for browser-reachable endpoints that are not protected by
//! CORS preflights (WebSocket upgrades).
//!
//! Browsers attach `Origin` to every WebSocket handshake but never apply
//! CORS to it, so without a check any web page could open a socket to the
//! API with the user's cookies (cross-site WebSocket hijacking). Allowed:
//!
//! - no `Origin` header (non-browser clients such as the CLI);
//! - the origin of `server.public_base_url` (the panel domain, or the
//!   bootstrap `https://<host>:<port>` URL the installer configures);
//! - same-origin requests: the origin's host and port equal the request's
//!   `Host` header (Traefik passes the client's `Host` through), which also
//!   covers the bootstrap address when it differs from `public_base_url`.
//!   The `Host` header carries no scheme, so this fallback only accepts
//!   `https` origins (the panel and the bootstrap address are HTTPS-only);
//!   `http` origins are accepted there only when `allow_http` is set
//!   (`auth.insecure_cookies`, plain-HTTP development setups). Otherwise
//!   `http://panel:443` would pass as the HTTPS panel.
//!
//! Everything else, including `Origin: null`, is rejected.

use http::{HeaderMap, Uri, header};

/// Whether a request with these headers may proceed (see module docs).
#[must_use]
pub fn allowed(headers: &HeaderMap, public_base_url: Option<&str>, allow_http: bool) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Some(origin) = origin.to_str().ok().and_then(parse_origin) else {
        return false;
    };
    if public_base_url
        .and_then(parse_origin)
        .is_some_and(|public| public == origin)
    {
        return true;
    }
    if origin.scheme != "https" && !allow_http {
        return false;
    }
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.parse::<http::uri::Authority>().ok())
        .is_some_and(|host| {
            let port = host.port_u16().unwrap_or(default_port(&origin.scheme));
            host.host().eq_ignore_ascii_case(&origin.host) && port == origin.port
        })
}

/// Like [`allowed`], but `Origin` must be present: for requests that carry
/// ambient credentials (the session cookie) and cannot carry a CSRF token,
/// i.e. WebSocket handshakes.
#[must_use]
pub fn allowed_strict(
    headers: &HeaderMap,
    public_base_url: Option<&str>,
    allow_http: bool,
) -> bool {
    headers.contains_key(header::ORIGIN) && allowed(headers, public_base_url, allow_http)
}

/// A normalized `scheme://host:port` origin.
#[derive(Debug, PartialEq, Eq)]
struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

fn default_port(scheme: &str) -> u16 {
    if scheme == "https" { 443 } else { 80 }
}

fn parse_origin(s: &str) -> Option<Origin> {
    let uri: Uri = s.trim().parse().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    Some(Origin {
        port: authority.port_u16().unwrap_or(default_port(&scheme)),
        host: authority.host().to_ascii_lowercase(),
        scheme,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(origin: Option<&str>, host: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(o) = origin {
            h.insert(header::ORIGIN, o.parse().unwrap());
        }
        if let Some(v) = host {
            h.insert(header::HOST, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn origin_policy() {
        let public = Some("https://panel.example.com");
        // Non-browser clients.
        assert!(allowed(&headers(None, Some("x")), public, false));
        // The configured public origin (default port normalized).
        assert!(allowed(
            &headers(Some("https://panel.example.com"), Some("10.0.0.1:8080")),
            public,
            false
        ));
        assert!(allowed(
            &headers(Some("https://PANEL.example.com:443"), None),
            public,
            false
        ));
        // Same origin as the Host the browser connected to (bootstrap port).
        assert!(allowed(
            &headers(Some("https://203.0.113.7:8443"), Some("203.0.113.7:8443")),
            public,
            false
        ));
        assert!(allowed(
            &headers(
                Some("https://[2001:db8::1]:8443"),
                Some("[2001:db8::1]:8443")
            ),
            None,
            false
        ));
        // Plain HTTP same-origin only in insecure (development) setups.
        assert!(allowed(
            &headers(Some("http://localhost:3000"), Some("localhost:3000")),
            None,
            true
        ));
        assert!(!allowed(
            &headers(Some("http://localhost:3000"), Some("localhost:3000")),
            None,
            false
        ));
        // Cross-site.
        assert!(!allowed(
            &headers(Some("https://evil.example"), Some("panel.example.com")),
            public,
            false
        ));
        assert!(!allowed(
            &headers(Some("https://panel.example.com:8443"), None),
            public,
            false
        ));
        assert!(!allowed(
            &headers(Some("https://203.0.113.7:9999"), Some("203.0.113.7:8443")),
            None,
            false
        ));
        assert!(!allowed(
            &headers(Some("null"), Some("panel.example.com")),
            public,
            false
        ));
        assert!(!allowed(&headers(Some("file://x"), Some("x")), None, true));
        assert!(!allowed(
            &headers(Some("https://evil.example"), None),
            None,
            false
        ));
        // The Host header has no scheme: an http origin on the HTTPS port
        // must not pass as the HTTPS panel (or bootstrap address).
        assert!(!allowed(
            &headers(
                Some("http://panel.example.com:443"),
                Some("panel.example.com")
            ),
            public,
            false
        ));
        assert!(!allowed(
            &headers(Some("http://203.0.113.7:8443"), Some("203.0.113.7:8443")),
            public,
            false
        ));
        // ... and an http public URL still matches itself exactly.
        assert!(allowed(
            &headers(Some("http://localhost:3000"), Some("127.0.0.1:8080")),
            Some("http://localhost:3000"),
            false
        ));
        // Session-authenticated handshakes must name their origin.
        assert!(!allowed_strict(&headers(None, Some("x")), public, false));
        assert!(allowed_strict(
            &headers(Some("https://panel.example.com"), None),
            public,
            false
        ));
    }
}
