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
//!
//! Only name servers this server can route to are required: many hosts
//! (and the `kubeify-edge` network) have no IPv6 route, and an address of
//! a family that cannot be reached says nothing about propagation. Every
//! reachable authoritative server must still answer; when none of them is
//! reachable, the recursive resolvers are asked instead.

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

/// Whether this host has a route to `addr` (a UDP `connect` only looks
/// the route up; nothing is sent). "Network unreachable", "address not
/// available" and "family not supported" mean the address family is not
/// routed here (typically IPv6 on IPv4-only hosts and containers).
#[must_use]
pub fn routable(addr: SocketAddr) -> bool {
    let bind: SocketAddr = if addr.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0_u16; 8], 0))
    };
    std::net::UdpSocket::bind(bind).is_ok_and(|s| s.connect(addr).is_ok())
}

/// Splits `servers` into the ones this host can reach and the ones it
/// cannot (`reachable` decides; [`routable`] in production).
fn split_reachable(
    servers: Vec<SocketAddr>,
    reachable: impl Fn(SocketAddr) -> bool,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    servers.into_iter().partition(|s| reachable(*s))
}

/// Waits until every reachable authoritative server (or every resolver,
/// when none were found or none can be reached) answers `value` at `fqdn`.
pub async fn wait_for_txt(
    fqdn: &str,
    value: &str,
    resolvers: &[SocketAddr],
    timeout: Duration,
) -> Result<(), DnsError> {
    let servers = authoritative_servers(fqdn, resolvers).await;
    wait_on(fqdn, value, servers, resolvers, timeout, routable).await
}

async fn wait_on(
    fqdn: &str,
    value: &str,
    authoritative: Vec<SocketAddr>,
    resolvers: &[SocketAddr],
    timeout: Duration,
    reachable: impl Fn(SocketAddr) -> bool,
) -> Result<(), DnsError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let (mut servers, skipped) = split_reachable(authoritative, reachable);
    if !skipped.is_empty() {
        tracing::debug!(
            fqdn,
            skipped = ?skipped,
            "DNS-01: not waiting on name server addresses this host cannot route to"
        );
    }
    let recursive = servers.is_empty();
    if recursive {
        if !skipped.is_empty() {
            tracing::warn!(
                fqdn,
                "DNS-01: no authoritative name server is reachable from this host; asking the resolvers"
            );
        }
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
                "The TXT record for {fqdn} didn’t appear on {} within {} seconds. Check the record at your domain provider.",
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
    use hickory_proto::op::{Message, MessageType};
    use hickory_proto::rr::rdata::TXT;
    use hickory_proto::rr::{Name, Record};

    /// A one-record TXT server on 127.0.0.1 (random port).
    async fn txt_server(value: &'static str) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = sock.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buf = vec![0_u8; 4096];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(q) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let mut r = Message::new(q.metadata.id, MessageType::Response, q.metadata.op_code);
                if let Some(query) = q.queries.first().cloned() {
                    let name: Name = query.name().clone();
                    r.add_query(query);
                    let Ok(data) = TXT::try_new([value.as_bytes().to_vec()].into_iter()) else {
                        continue;
                    };
                    r.add_answer(Record::from_rdata(name, 60, RData::TXT(data)));
                }
                if let Ok(bytes) = r.to_vec() {
                    let _ = sock.send_to(&bytes, peer).await;
                }
            }
        });
        addr
    }

    /// Regression (live test): the zone's name servers have A and AAAA
    /// addresses; on a host without an IPv6 route the AAAA ones can never
    /// answer, which is no evidence that the record has not propagated.
    #[tokio::test]
    async fn unreachable_family_is_not_required() {
        let v4 = txt_server("token").await;
        let v6: SocketAddr = "[2606:4700:58::a29f:2c0a]:53".parse().expect("addr");
        let r = wait_on(
            "_acme-challenge.example.com",
            "token",
            vec![v4, v6],
            &[],
            Duration::from_secs(4),
            |s| s.is_ipv4(),
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
    }

    /// Every reachable name server must still answer.
    #[tokio::test]
    async fn every_reachable_server_is_still_required() {
        let good = txt_server("token").await;
        let stale = txt_server("other").await;
        let r = wait_on(
            "_acme-challenge.example.com",
            "token",
            vec![good, stale],
            &[],
            Duration::from_secs(4),
            |_| true,
        )
        .await;
        let err = r.expect_err("a reachable server without the value fails");
        assert!(err.to_string().contains(&stale.to_string()), "{err}");
    }

    /// No reachable authoritative server: the resolvers are asked.
    #[tokio::test]
    async fn no_reachable_server_falls_back_to_resolvers() {
        let resolver = txt_server("token").await;
        let v6: SocketAddr = "[2606:4700:58::a29f:2c0a]:53".parse().expect("addr");
        let r = wait_on(
            "_acme-challenge.example.com",
            "token",
            vec![v6],
            &[resolver],
            Duration::from_secs(4),
            |s| s.is_ipv4(),
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn loopback_is_routable() {
        assert!(routable(SocketAddr::from(([127, 0, 0, 1], 53))));
    }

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
