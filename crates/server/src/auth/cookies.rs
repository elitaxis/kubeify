//! Session, CSRF and OAuth-binding cookies.
//!
//! | Cookie | Flags | Purpose |
//! |---|---|---|
//! | `__Host-kubeify_session` | `HttpOnly; Secure; SameSite=Lax; Path=/` | opaque session token |
//! | `__Host-kubeify_csrf` | `Secure; SameSite=Lax; Path=/` (readable by JS) | CSRF token to echo in `X-CSRF-Token` |
//! | `__Host-kubeify_oauth` | `HttpOnly; Secure; SameSite=Lax; Path=/`, 10 min | binds an OAuth redirect to the browser that started it |
//!
//! The `__Host-` prefix makes browsers refuse the cookie unless it is
//! `Secure`, host-only (no `Domain`) and `Path=/`, so a sibling subdomain
//! cannot plant or overwrite it. Cookies are not port-scoped: the
//! bootstrap port (`https://host:8443`) and the panel domain are different
//! hosts and get separate cookies. With `auth.insecure_cookies` (plain-HTTP
//! development only) the names drop the prefix and the `Secure` flag.
//!
//! The CSRF token is derived from the session token
//! (`base64url(SHA-256("kubeify/csrf/v1\0" ‖ token))`): it changes whenever
//! the session token rotates, needs no storage, and reveals nothing about
//! the session token.

use std::time::Duration;

use http::{HeaderMap, HeaderValue, header};
use sha2::{Digest, Sha256};

use super::tokens::b64;

/// Header the frontend echoes the CSRF token in.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Cookie names for one configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieNames {
    /// Session token.
    pub session: &'static str,
    /// CSRF token.
    pub csrf: &'static str,
    /// OAuth browser binding.
    pub oauth: &'static str,
}

/// The cookie names (`__Host-` unless `insecure`).
#[must_use]
pub const fn names(insecure: bool) -> CookieNames {
    if insecure {
        CookieNames {
            session: "kubeify_session",
            csrf: "kubeify_csrf",
            oauth: "kubeify_oauth",
        }
    } else {
        CookieNames {
            session: "__Host-kubeify_session",
            csrf: "__Host-kubeify_csrf",
            oauth: "__Host-kubeify_oauth",
        }
    }
}

/// A `Set-Cookie` value. `max_age` `None` deletes the cookie.
#[must_use]
pub fn set_cookie(
    name: &str,
    value: &str,
    http_only: bool,
    max_age: Option<Duration>,
    insecure: bool,
) -> HeaderValue {
    let mut s = format!("{name}={value}; Path=/; SameSite=Lax");
    match max_age {
        Some(age) => s.push_str(&format!("; Max-Age={}", age.as_secs())),
        None => s.push_str("; Max-Age=0"),
    }
    if http_only {
        s.push_str("; HttpOnly");
    }
    if !insecure {
        s.push_str("; Secure");
    }
    // Names and values are ASCII by construction (base64url tokens).
    HeaderValue::from_str(&s).unwrap_or_else(|_| HeaderValue::from_static("invalid=; Max-Age=0"))
}

/// Reads a cookie from the request headers.
#[must_use]
pub fn read(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// The CSRF token belonging to a session token.
#[must_use]
pub fn csrf_token(session_token: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"kubeify/csrf/v1\0");
    h.update(session_token.trim().as_bytes());
    b64(&h.finalize())
}

/// Whether the request's `X-CSRF-Token` matches the session (constant
/// time).
#[must_use]
pub fn csrf_matches(headers: &HeaderMap, session_token: &str) -> bool {
    let expected = csrf_token(session_token);
    headers
        .get(CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|got| {
            kubeify_core::secret::constant_time_eq(got.trim().as_bytes(), expected.as_bytes())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_flags() {
        let n = names(false);
        let c = set_cookie(
            n.session,
            "kbs_x",
            true,
            Some(Duration::from_secs(60)),
            false,
        );
        let s = c.to_str().unwrap();
        assert!(s.starts_with("__Host-kubeify_session=kbs_x; Path=/; SameSite=Lax"));
        assert!(s.contains("; Max-Age=60") && s.contains("; HttpOnly") && s.contains("; Secure"));
        assert!(!s.contains("Domain"));
        let csrf = set_cookie(n.csrf, "t", false, Some(Duration::from_secs(60)), false);
        assert!(!csrf.to_str().unwrap().contains("HttpOnly"));
        let dev = names(true);
        assert_eq!(dev.session, "kubeify_session");
        let d = set_cookie(dev.session, "v", true, None, true);
        let d = d.to_str().unwrap();
        assert!(d.contains("Max-Age=0") && !d.contains("Secure"));
    }

    #[test]
    fn reads_cookies() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            "a=1; __Host-kubeify_session=kbs_abc".parse().unwrap(),
        );
        h.append(header::COOKIE, "b=2".parse().unwrap());
        assert_eq!(
            read(&h, "__Host-kubeify_session").as_deref(),
            Some("kbs_abc")
        );
        assert_eq!(read(&h, "b").as_deref(), Some("2"));
        assert_eq!(read(&h, "kubeify_session"), None);
    }

    #[test]
    fn csrf_is_bound_to_the_session() {
        let a = csrf_token("kbs_one");
        assert_eq!(a, csrf_token("kbs_one"));
        assert_ne!(a, csrf_token("kbs_two"));
        assert!(!a.contains("kbs_one"));
        let mut h = HeaderMap::new();
        assert!(!csrf_matches(&h, "kbs_one"));
        h.insert(CSRF_HEADER, a.parse().unwrap());
        assert!(csrf_matches(&h, "kbs_one"));
        assert!(!csrf_matches(&h, "kbs_two"));
    }
}
