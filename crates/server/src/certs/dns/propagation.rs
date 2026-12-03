//! DNS-01 propagation: wait until **every authoritative name server** of
//! the zone answers the challenge TXT value, so the CA (which resolves
//! from anywhere) sees it too.
//!
//! The zone's name servers are found through the configured recursive
//! resolvers (`certs.dns_resolvers`, else `/etc/resolv.conf`): NS of the
//! longest name that has them, then their addresses. If none can be found
//! (split-horizon setups, test servers), the resolvers themselves are
//! asked. Each check is bounded; the whole wait is bounded by
//! `certs.propagation_timeout`.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::rr::{RData, RecordType};

use super::DnsError;
use super::wire::{exchange, query_message, txt};

/// How often authoritative servers are asked again.
pub const POLL_INTERVAL: Duration = Duration::from_secs(3);

/// The system's resolvers (`/etc/resolv.conf`), else public ones.
#[must_use]
pub fn system_resolvers() -> Vec<SocketAddr> {
    let parsed = std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf(&s))
        .unwrap_or_default();
    if parsed.is_empty() {
        vec![
            SocketAddr::from(([1, 1, 1, 1], 53)),
            SocketAddr::from(([8, 8, 8, 8], 53)),
        ]
    } else {
        parsed
    }
}

/// `nameserver` lines of a resolv.conf.
#[must_use]
pub fn parse_resolv_conf(s: &str) -> Vec<SocketAddr> {
    s.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            (it.next() == Some("nameserver"))
                .then(|| it.next())
                .flatten()
        })
        .filter_map(|a| a.split('%').next()?.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

async fn ask_any<T, F, Fut>(resolvers: &[SocketAddr], mut f: F) -> Option<T>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T, DnsError>>,
{
    for r in resolvers {
        if let Ok(v) = f(*r).await {
            return Some(v);
        }
    }
    None
}

async fn ns_names(resolver: SocketAddr, zone: &str) -> Result<Vec<String>, DnsError> {
    let resp = exchange(resolver, &query_message(zone, RecordType::NS, true)?, false).await?;
    Ok(resp
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::NS(ns) => Some(ns.0.to_ascii()),
            _ => None,
        })
        .collect())
}

async fn addresses(resolver: SocketAddr, host: &str) -> Result<Vec<IpAddr>, DnsError> {
    let mut out = Vec::new();
    for t in [RecordType::A, RecordType::AAAA] {
        let resp = exchange(resolver, &query_message(host, t, true)?, false).await?;
        for r in &resp.answers {
            match &r.data {
                RData::A(a) => out.push(IpAddr::V4(a.0)),
                RData::AAAA(a) => out.push(IpAddr::V6(a.0)),
                _ => {}
            }
        }
    }
    Ok(out)
}

/// The authoritative servers of the zone holding `fqdn` (empty if none
/// could be found).
pub async fn authoritative_servers(fqdn: &str, resolvers: &[SocketAddr]) -> Vec<SocketAddr> {
    for zone in super::candidate_zones(fqdn) {
        let Some(names) = ask_any(resolvers, |r| {
            let zone = zone.clone();
            async move { ns_names(r, &zone).await }
        })
        .await
        else {
            continue;
        };
        if names.is_empty() {
            continue;
        }
        let mut out = Vec::new();
        for n in names {
            if let Some(ips) = ask_any(resolvers, |r| {
                let n = n.clone();
                async move { addresses(r, &n).await }
            })
            .await
            {
                out.extend(ips.into_iter().map(|ip| SocketAddr::new(ip, 53)));
            }
        }
        out.sort();
        out.dedup();
        return out;
    }
    Vec::new()
}

/// Waits until every authoritative server (or every resolver, when none
/// were found) answers `value` at `fqdn`.
pub async fn wait_for_txt(
    fqdn: &str,
    value: &str,
    resolvers: &[SocketAddr],
    timeout: Duration,
) -> Result<(), DnsError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut servers = authoritative_servers(fqdn, resolvers).await;
    let recursive = servers.is_empty();
    if recursive {
        servers = resolvers.to_vec();
    }
    let name = format!("{}.", fqdn.trim_end_matches('.'));
    loop {
        let mut missing = Vec::new();
        for s in &servers {
            match txt(*s, &name, recursive).await {
                Ok(values) if values.iter().any(|v| v == value) => {}
                _ => missing.push(s.to_string()),
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        if tokio::time::Instant::now() + POLL_INTERVAL > deadline {
            return Err(DnsError::Propagation(format!(
                "the TXT record {fqdn} did not appear on {} within {}s",
                missing.join(", "),
                timeout.as_secs()
            )));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf() {
        let got = parse_resolv_conf(
            "# comment\nnameserver 10.0.0.2\nsearch x\nnameserver fe80::1%eth0\nnameserver bogus\n",
        );
        assert_eq!(
            got,
            vec![
                "10.0.0.2:53"
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
                SocketAddr::new("fe80::1".parse().unwrap_or(IpAddr::from([0_u8; 4])), 53)
            ]
        );
    }
}
