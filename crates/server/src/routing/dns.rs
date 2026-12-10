//! DNS hint: does a host name resolve to the server it is routed on? A
//! warning in the dashboard, never a blocker (DNS may be set up later, sit
//! behind a CDN, or use a load balancer).

use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;

use ipnet::IpNet;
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
    /// `ok` (points at the server), `proxied` (resolves to a known proxy
    /// such as Cloudflare, which hides the origin; for the panel domain: a
    /// proxy confirmed to reach this installation), `mismatch` (resolves
    /// elsewhere: another proxy or load balancer, or a wrong record),
    /// `unresolved` (no record yet) or `unknown` (the server's address is
    /// not known).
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
    } else if resolved.iter().all(is_cloudflare) {
        (
            "proxied",
            format!(
                "{hostname} is proxied by Cloudflare ({}), so DNS does not show where it points. Make sure the proxied record targets this server ({}).",
                join(resolved),
                join(expected)
            ),
        )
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

/// Cloudflare's published edge ranges (<https://www.cloudflare.com/ips/>).
const CLOUDFLARE: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

static CLOUDFLARE_NETS: LazyLock<Vec<IpNet>> =
    LazyLock::new(|| CLOUDFLARE.iter().filter_map(|n| n.parse().ok()).collect());

fn is_cloudflare(ip: &IpAddr) -> bool {
    CLOUDFLARE_NETS.iter().any(|n| n.contains(ip))
}

/// The panel check reached this installation over HTTPS through the name:
/// a mismatching or proxied lookup is a proxy in front of it, not a wrong
/// record.
pub fn confirm_proxied(check: &mut DnsCheck) {
    if matches!(check.status.as_str(), "mismatch" | "proxied") {
        check.status = "proxied".to_owned();
        check.message = format!(
            "{} resolves to a proxy ({}) that reaches this installation over HTTPS.",
            check.hostname,
            check.resolved.join(", ")
        );
    }
}

fn join(ips: &[IpAddr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolves `name` (5 s at most), sorted and deduplicated.
async fn resolve(name: &str) -> Vec<IpAddr> {
    let lookup = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((name.to_owned(), 443)),
    )
    .await;
    let mut resolved: Vec<IpAddr> = match lookup {
        Ok(Ok(addrs)) => addrs.map(|a| a.ip()).collect(),
        _ => Vec::new(),
    };
    resolved.sort();
    resolved.dedup();
    resolved
}

/// Resolves `hostname` (5 s at most) and compares with `expected`.
pub async fn check(hostname: &str, expected: &[IpAddr]) -> DnsCheck {
    let name = probe_name(hostname);
    let resolved = resolve(&name).await;
    classify(&name, &resolved, expected)
}

/// Route from any server (decision n60): `hostname` is fine when it
/// resolves to any Kubeify server that forwards (`any`), or to what the
/// ingress host name resolves to (a CNAME to it resolves to the same
/// addresses). `own`: the address of the server the name is routed on
/// (for the hint when nothing resolves). A Cloudflare-proxied name stays
/// `proxied` (it hides the origin), with the ingress host name as the
/// target to set.
pub async fn check_any(
    hostname: &str,
    own: &[IpAddr],
    any: &[IpAddr],
    ingress: Option<&str>,
) -> DnsCheck {
    let name = probe_name(hostname);
    let resolved = resolve(&name).await;
    let ingress_resolved = match ingress {
        Some(i) if i != name => resolve(i).await,
        _ => Vec::new(),
    };
    classify_any(&name, &resolved, own, any, ingress, &ingress_resolved)
}

/// The classification behind [`check_any`].
#[must_use]
pub fn classify_any(
    hostname: &str,
    resolved: &[IpAddr],
    own: &[IpAddr],
    any: &[IpAddr],
    ingress: Option<&str>,
    ingress_resolved: &[IpAddr],
) -> DnsCheck {
    let target = ingress.map_or_else(
        || "any Kubeify server's public address".to_owned(),
        |i| format!("the ingress host name {i} (CNAME)"),
    );
    let mut expected: Vec<IpAddr> = any.to_vec();
    expected.extend(own.iter().copied());
    expected.sort();
    expected.dedup();
    let done = |status: &str, message: String| DnsCheck {
        hostname: hostname.to_owned(),
        resolved: resolved.iter().map(ToString::to_string).collect(),
        expected: expected.iter().map(ToString::to_string).collect(),
        status: status.to_owned(),
        message,
    };
    if resolved.is_empty() {
        return done(
            "unresolved",
            format!("{hostname} does not resolve yet. Point it at {target}."),
        );
    }
    let via_ingress =
        !ingress_resolved.is_empty() && resolved.iter().all(|ip| ingress_resolved.contains(ip));
    if resolved.iter().all(is_cloudflare) && !via_ingress {
        return done(
            "proxied",
            format!(
                "{hostname} is proxied by Cloudflare ({}), so DNS does not show where it points. Make sure the proxied record targets {target}.",
                join(resolved)
            ),
        );
    }
    if via_ingress {
        return done(
            "ok",
            format!(
                "{hostname} points at the ingress host name {}; every Kubeify server routes it.",
                ingress.unwrap_or_default()
            ),
        );
    }
    if resolved.iter().any(|ip| expected.contains(ip)) {
        return done(
            "ok",
            format!("{hostname} points at a Kubeify server; every server routes it to the app."),
        );
    }
    if expected.is_empty() {
        return done(
            "unknown",
            "No Kubeify server's public address is known; set it on the servers' routing settings to check DNS.".to_owned(),
        );
    }
    done(
        "mismatch",
        format!(
            "{hostname} resolves to {}, which is not a Kubeify server ({}). Fine behind a proxy or load balancer; otherwise point it at {target}.",
            join(resolved),
            join(&expected)
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudflare_ranges_parse() {
        assert_eq!(CLOUDFLARE_NETS.len(), CLOUDFLARE.len());
    }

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
        // Cloudflare's edge (v4 and v6) hides the origin.
        let cf = [
            ip("104.21.14.239"),
            ip("172.67.160.200"),
            ip("2606:4700:3030::ac43:a0c8"),
        ];
        let p = classify("a.example.com", &cf, &[ip("198.51.99.1")]);
        assert_eq!(p.status, "proxied");
        assert!(p.message.contains("Cloudflare"));
        // One non-Cloudflare address: not just a Cloudflare proxy.
        assert_eq!(
            classify(
                "a.example.com",
                &[ip("104.21.14.239"), ip("198.51.99.2")],
                &[ip("198.51.99.1")]
            )
            .status,
            "mismatch"
        );
        let mut m = classify("a.example.com", &[ip("198.51.99.2")], &[ip("198.51.99.1")]);
        confirm_proxied(&mut m);
        assert_eq!(m.status, "proxied");
        let mut u = classify("a.example.com", &[], &[ip("198.51.99.1")]);
        confirm_proxied(&mut u);
        assert_eq!(u.status, "unresolved");
        assert_eq!(
            probe_name("*.apps.example.com"),
            "kubeify-dns-check.apps.example.com"
        );
    }

    /// Route from any server (n60): any Kubeify server, or the ingress host
    /// name (a CNAME resolves to its addresses), is fine; Cloudflare stays
    /// `proxied`.
    #[test]
    fn any_server_or_the_ingress_name_is_fine() {
        let own = [ip("198.51.99.1")];
        let any = [ip("198.51.99.1"), ip("198.51.99.2")];
        let ing = Some("prod.example.com");
        let ok = classify_any("a.example.com", &[ip("198.51.99.2")], &own, &any, ing, &[]);
        assert_eq!(ok.status, "ok", "{ok:?}");
        let cname = classify_any(
            "a.example.com",
            &[ip("198.51.99.9")],
            &own,
            &any,
            ing,
            &[ip("198.51.99.9")],
        );
        assert_eq!(cname.status, "ok");
        assert!(cname.message.contains("prod.example.com"));
        let cf = [ip("104.21.14.239")];
        let p = classify_any("a.example.com", &cf, &own, &any, ing, &[]);
        assert_eq!(p.status, "proxied");
        assert!(p.message.contains("prod.example.com"), "{p:?}");
        // Both proxied by Cloudflare the same way: the CNAME is visible.
        assert_eq!(
            classify_any("a.example.com", &cf, &own, &any, ing, &cf).status,
            "ok"
        );
        let m = classify_any("a.example.com", &[ip("198.51.99.7")], &own, &any, ing, &[]);
        assert_eq!(m.status, "mismatch");
        assert!(m.message.contains("prod.example.com"));
        let u = classify_any("a.example.com", &[], &own, &any, None, &[]);
        assert_eq!(u.status, "unresolved");
        assert!(u.message.contains("any Kubeify server"));
        assert_eq!(
            classify_any("a.example.com", &[ip("198.51.99.7")], &[], &[], None, &[]).status,
            "unknown"
        );
    }
}
