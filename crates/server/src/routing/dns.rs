//! DNS hint: does a host name resolve to the server it is routed on? A
//! warning in the dashboard, never a blocker (DNS may be set up later, sit
//! behind a CDN, or use a load balancer).

use std::net::IpAddr;
use std::time::Duration;

use serde::Serialize;
use utoipa::ToSchema;

use crate::cloudflare::ranges::Ranges;

/// Result of a DNS check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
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

/// Classifies a lookup (`cf`: Cloudflare's edge ranges).
#[must_use]
pub fn classify(cf: &Ranges, hostname: &str, resolved: &[IpAddr], expected: &[IpAddr]) -> DnsCheck {
    let (status, message) = if resolved.is_empty() {
        (
            "unresolved",
            format!(
                "Kubeify can’t find {hostname}. Add an A or AAAA record{} at your domain provider.",
                expected
                    .first()
                    .map(|ip| format!(" pointing at {ip}"))
                    .unwrap_or_default()
            ),
        )
    } else if expected.is_empty() {
        (
            "unknown",
            "Set the server’s public address in its traffic settings so Kubeify can check DNS."
                .to_owned(),
        )
    } else if resolved.iter().any(|ip| expected.contains(ip)) {
        ("ok", format!("{hostname} points at this server."))
    } else if resolved.iter().all(|ip| cf.contains(ip)) {
        (
            "proxied",
            format!(
                "{hostname} goes through Cloudflare ({}), which hides the destination. Check that the record at Cloudflare points to this server ({}).",
                join(resolved),
                join(expected)
            ),
        )
    } else {
        (
            "mismatch",
            format!(
                "{hostname} points to {} instead of this server ({}). Unless you use a proxy or load balancer, update the record at your domain provider.",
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

/// The hint for a name whose record Kubeify manages at Cloudflare
/// (decision n78): the API's view of the record replaces the lookup when
/// it is in place (`ok`, or `proxied` when Cloudflare proxies it); a
/// managed name in another state is checked by lookup as usual.
#[must_use]
pub fn managed(n: &kubeify_db::cloudflare_dns::DnsName) -> Option<DnsCheck> {
    if n.state != "ok" {
        return None;
    }
    let targets: Vec<String> = n
        .records
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r["content"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let how = if n.proxied_live {
        "through Cloudflare"
    } else {
        "direct (DNS only)"
    };
    Some(DnsCheck {
        hostname: n.hostname.clone(),
        resolved: Vec::new(),
        expected: targets.clone(),
        status: if n.proxied_live { "proxied" } else { "ok" }.to_owned(),
        message: format!(
            "Kubeify manages this record at Cloudflare for {} ({how}, pointing to {}).",
            n.zone_name,
            targets.join(", ")
        ),
    })
}

/// The panel check reached this installation over HTTPS through the name:
/// a mismatching or proxied lookup is a proxy in front of it, not a wrong
/// record.
pub fn confirm_proxied(check: &mut DnsCheck) {
    if matches!(check.status.as_str(), "mismatch" | "proxied") {
        check.status = "proxied".to_owned();
        check.message = format!(
            "{} points to a proxy ({}) that reaches this Kubeify over HTTPS.",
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

/// Resolves `name` (5 s at most), sorted and deduplicated: `Some(list)`
/// when the resolver answered (an empty list: the name has no address),
/// `None` when the lookup failed or timed out (unknown, never "no
/// address": Sol R2-11).
pub async fn resolve_checked(name: &str) -> Option<Vec<IpAddr>> {
    let lookup = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((name.to_owned(), 443)),
    )
    .await;
    let mut resolved: Vec<IpAddr> = match lookup {
        Ok(Ok(addrs)) => addrs.map(|a| a.ip()).collect(),
        Ok(Err(e)) if lookup_says_no_name(&e.to_string()) => Vec::new(),
        _ => return None,
    };
    resolved.sort();
    resolved.dedup();
    Some(resolved)
}

/// Whether a failed lookup is the resolver's definitive answer that the
/// name has no address (`getaddrinfo`'s `EAI_NONAME`/`EAI_NODATA`), not a
/// failure to ask (`EAI_AGAIN`, `EAI_FAIL`, ...).
#[must_use]
pub fn lookup_says_no_name(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    (e.contains("not known")
        || e.contains("no address associated")
        || e.contains("nodename nor servname"))
        && !e.contains("temporary")
}

/// Resolves `name` (5 s at most), sorted and deduplicated.
pub async fn resolve(name: &str) -> Vec<IpAddr> {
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
pub async fn check(cf: &Ranges, hostname: &str, expected: &[IpAddr]) -> DnsCheck {
    let name = probe_name(hostname);
    let resolved = resolve(&name).await;
    classify(cf, &name, &resolved, expected)
}

/// Route from any server (decision n60): `hostname` is fine when it
/// resolves to any Kubeify server that forwards (`any`), or to what the
/// ingress host name resolves to (a CNAME to it resolves to the same
/// addresses). `own`: the address of the server the name is routed on
/// (for the hint when nothing resolves). A Cloudflare-proxied name stays
/// `proxied` (it hides the origin), with the ingress host name as the
/// target to set.
pub async fn check_any(
    cf: &Ranges,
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
    classify_any(cf, &name, &resolved, own, any, ingress, &ingress_resolved)
}

/// The classification behind [`check_any`].
#[must_use]
pub fn classify_any(
    cf: &Ranges,
    hostname: &str,
    resolved: &[IpAddr],
    own: &[IpAddr],
    any: &[IpAddr],
    ingress: Option<&str>,
    ingress_resolved: &[IpAddr],
) -> DnsCheck {
    let target = ingress.map_or_else(
        || "any Kubeify server’s public address".to_owned(),
        |i| format!("the shared address {i} using a CNAME record"),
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
            format!(
                "Kubeify can’t find {hostname}. At your domain provider, point it to {target}."
            ),
        );
    }
    let via_ingress =
        !ingress_resolved.is_empty() && resolved.iter().all(|ip| ingress_resolved.contains(ip));
    if resolved.iter().all(|ip| cf.contains(ip)) && !via_ingress {
        return done(
            "proxied",
            format!(
                "{hostname} goes through Cloudflare ({}), which hides the destination. At your domain provider, check that the record points to {target}.",
                join(resolved)
            ),
        );
    }
    if via_ingress {
        return done(
            "ok",
            format!(
                "{hostname} points to the shared address {}. Every Kubeify server can handle its traffic.",
                ingress.unwrap_or_default()
            ),
        );
    }
    if resolved.iter().any(|ip| expected.contains(ip)) {
        return done(
            "ok",
            format!(
                "{hostname} points to a Kubeify server. Every server can forward its traffic to the app."
            ),
        );
    }
    if expected.is_empty() {
        return done(
            "unknown",
            "Set a public address in a server’s traffic settings so Kubeify can check DNS."
                .to_owned(),
        );
    }
    done(
        "mismatch",
        format!(
            "{hostname} points to {} instead of a Kubeify server ({}). Unless you use a proxy or load balancer, update the record at your domain provider to point to {target}.",
            join(resolved),
            join(&expected)
        ),
    )
}

/// Resolves the name of a Tailscale-only domain (decision n94) and compares
/// it with its server's tailnet addresses (`expected`).
pub async fn check_tailscale(cf: &Ranges, hostname: &str, expected: &[IpAddr]) -> DnsCheck {
    let name = probe_name(hostname);
    let resolved = resolve(&name).await;
    classify_tailscale(cf, &name, &resolved, expected)
}

/// The classification behind [`check_tailscale`].
#[must_use]
pub fn classify_tailscale(
    cf: &Ranges,
    hostname: &str,
    resolved: &[IpAddr],
    expected: &[IpAddr],
) -> DnsCheck {
    let (status, message) = if expected.is_empty() {
        (
            "unknown",
            "Kubeify doesn’t know this server’s Tailscale address yet. Connect the server to your tailnet first.".to_owned(),
        )
    } else if resolved.is_empty() {
        (
            "unresolved",
            format!(
                "Kubeify can’t find {hostname}. At your domain provider, add records pointing at this server’s Tailscale addresses ({}). If only your tailnet’s own DNS knows the name, that’s fine.",
                join(expected)
            ),
        )
    } else if resolved.iter().all(|ip| expected.contains(ip)) {
        (
            "ok",
            format!("{hostname} points at this server’s Tailscale address."),
        )
    } else if resolved.iter().all(|ip| cf.contains(ip)) {
        (
            "proxied",
            format!(
                "{hostname} goes through Cloudflare, which can’t reach your tailnet. Set the record to DNS only and point it at {}.",
                join(expected)
            ),
        )
    } else {
        // One address elsewhere is enough: devices would try it too.
        (
            "mismatch",
            format!(
                "{hostname} points to {}. Your devices need it to point only at this server’s Tailscale addresses ({}). Update the record at your domain provider.",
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Decision n94: a Tailscale-only name is right only at the tailnet
    /// addresses, never at the public one or behind Cloudflare.
    #[test]
    fn tailscale_names_point_at_the_tailnet() {
        let want = [ip("100.64.0.7"), ip("fd7a:115c:a1e0::7")];
        let status = |resolved: &[IpAddr], expected: &[IpAddr]| {
            classify_tailscale(&ranges(), "wiki.example.com", resolved, expected).status
        };
        assert_eq!(status(&want, &want), "ok");
        assert_eq!(status(&want[..1], &want), "ok");
        assert_eq!(status(&[ip("198.51.99.1")], &want), "mismatch");
        assert_eq!(status(&[want[0], ip("198.51.99.1")], &want), "mismatch");
        assert_eq!(status(&[ip("104.21.14.239")], &want), "proxied");
        assert_eq!(status(&[], &want), "unresolved");
        assert_eq!(status(&want, &[]), "unknown");
    }

    fn ranges() -> Ranges {
        Ranges::builtin()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_lookups() {
        assert_eq!(
            classify(&ranges(), "a.example.com", &[], &[ip("198.51.99.1")]).status,
            "unresolved"
        );
        assert_eq!(
            classify(
                &ranges(),
                "a.example.com",
                &[ip("198.51.99.1")],
                &[ip("198.51.99.1")]
            )
            .status,
            "ok"
        );
        let m = classify(
            &ranges(),
            "a.example.com",
            &[ip("198.51.99.2")],
            &[ip("198.51.99.1")],
        );
        assert_eq!(m.status, "mismatch");
        assert!(m.message.contains("198.51.99.2"));
        assert_eq!(
            classify(&ranges(), "a.example.com", &[ip("198.51.99.2")], &[]).status,
            "unknown"
        );
        // Cloudflare's edge (v4 and v6) hides the origin.
        let cf = [
            ip("104.21.14.239"),
            ip("172.67.160.200"),
            ip("2606:4700:3030::ac43:a0c8"),
        ];
        let p = classify(&ranges(), "a.example.com", &cf, &[ip("198.51.99.1")]);
        assert_eq!(p.status, "proxied");
        assert!(p.message.contains("Cloudflare"));
        // One non-Cloudflare address: not just a Cloudflare proxy.
        assert_eq!(
            classify(
                &ranges(),
                "a.example.com",
                &[ip("104.21.14.239"), ip("198.51.99.2")],
                &[ip("198.51.99.1")]
            )
            .status,
            "mismatch"
        );
        let mut m = classify(
            &ranges(),
            "a.example.com",
            &[ip("198.51.99.2")],
            &[ip("198.51.99.1")],
        );
        confirm_proxied(&mut m);
        assert_eq!(m.status, "proxied");
        let mut u = classify(&ranges(), "a.example.com", &[], &[ip("198.51.99.1")]);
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
        let ok = classify_any(
            &ranges(),
            "a.example.com",
            &[ip("198.51.99.2")],
            &own,
            &any,
            ing,
            &[],
        );
        assert_eq!(ok.status, "ok", "{ok:?}");
        let cname = classify_any(
            &ranges(),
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
        let p = classify_any(&ranges(), "a.example.com", &cf, &own, &any, ing, &[]);
        assert_eq!(p.status, "proxied");
        assert!(p.message.contains("prod.example.com"), "{p:?}");
        // Both proxied by Cloudflare the same way: the CNAME is visible.
        assert_eq!(
            classify_any(&ranges(), "a.example.com", &cf, &own, &any, ing, &cf).status,
            "ok"
        );
        let m = classify_any(
            &ranges(),
            "a.example.com",
            &[ip("198.51.99.7")],
            &own,
            &any,
            ing,
            &[],
        );
        assert_eq!(m.status, "mismatch");
        assert!(m.message.contains("prod.example.com"));
        let u = classify_any(&ranges(), "a.example.com", &[], &own, &any, None, &[]);
        assert_eq!(u.status, "unresolved");
        assert!(u.message.contains("any Kubeify server"));
        assert_eq!(
            classify_any(
                &ranges(),
                "a.example.com",
                &[ip("198.51.99.7")],
                &[],
                &[],
                None,
                &[]
            )
            .status,
            "unknown"
        );
    }
}
