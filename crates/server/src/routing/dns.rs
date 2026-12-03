//! DNS hint: does a host name resolve to the server it is routed on? A
//! warning in the dashboard, never a blocker (DNS may be set up later, sit
//! behind a CDN, or use a load balancer).

use std::net::IpAddr;
use std::time::Duration;

use serde::Serialize;
use utoipa::ToSchema;

/// Result of a DNS check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DnsCheck {
    /// The name looked up (for `*.base`: a probe name under the base).
    pub hostname: String,
    /// Addresses it resolves to.
    pub resolved: Vec<String>,
    /// Addresses of the server it is routed on (empty: unknown).
    pub expected: Vec<String>,
    /// `ok` (points at the server), `mismatch` (resolves elsewhere: behind
    /// a proxy or wrong record), `unresolved` (no record yet) or `unknown`
    /// (the server's address is not known).
    pub status: String,
    /// What to do, in plain words.
    pub message: String,
}

/// The name to look up for `hostname` (a wildcard is probed with one
/// concrete label).
#[must_use]
pub fn probe_name(hostname: &str) -> String {
    match hostname.strip_prefix("*.") {
        Some(base) => format!("kubeify-dns-check.{base}"),
        None => hostname.to_owned(),
    }
}

/// Classifies a lookup.
#[must_use]
pub fn classify(hostname: &str, resolved: &[IpAddr], expected: &[IpAddr]) -> DnsCheck {
    let (status, message) = if resolved.is_empty() {
        (
            "unresolved",
            format!(
                "{hostname} does not resolve yet. Create an A/AAAA record{}.",
                expected
                    .first()
                    .map(|ip| format!(" pointing at {ip}"))
                    .unwrap_or_default()
            ),
        )
    } else if expected.is_empty() {
        (
            "unknown",
            "The server's public address is not known; set it on the server's routing settings to check DNS.".to_owned(),
        )
    } else if resolved.iter().any(|ip| expected.contains(ip)) {
        ("ok", format!("{hostname} points at this server."))
    } else {
        (
            "mismatch",
            format!(
                "{hostname} resolves to {}, not to this server ({}). Fine behind a proxy or load balancer; otherwise update the record.",
                join(resolved),
                join(expected)
            ),
        )
    };
    DnsCheck {
        hostname: hostname.to_owned(),
        resolved: resolved.iter().map(ToString::to_string).collect(),
        expected: expected.iter().map(ToString::to_string).collect(),
        status: status.to_owned(),
        message,
    }
}

fn join(ips: &[IpAddr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolves `hostname` (5 s at most) and compares with `expected`.
pub async fn check(hostname: &str, expected: &[IpAddr]) -> DnsCheck {
    let name = probe_name(hostname);
    let lookup = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((name.clone(), 443)),
    )
    .await;
    let mut resolved: Vec<IpAddr> = match lookup {
        Ok(Ok(addrs)) => addrs.map(|a| a.ip()).collect(),
        _ => Vec::new(),
    };
    resolved.sort();
    resolved.dedup();
    classify(&name, &resolved, expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_lookups() {
        assert_eq!(
            classify("a.example.com", &[], &[ip("198.51.99.1")]).status,
            "unresolved"
        );
        assert_eq!(
            classify("a.example.com", &[ip("198.51.99.1")], &[ip("198.51.99.1")]).status,
            "ok"
        );
        let m = classify("a.example.com", &[ip("198.51.99.2")], &[ip("198.51.99.1")]);
        assert_eq!(m.status, "mismatch");
        assert!(m.message.contains("198.51.99.2"));
        assert_eq!(
            classify("a.example.com", &[ip("198.51.99.2")], &[]).status,
            "unknown"
        );
        assert_eq!(
            probe_name("*.apps.example.com"),
            "kubeify-dns-check.apps.example.com"
        );
    }
}
