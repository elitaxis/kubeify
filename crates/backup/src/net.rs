//! The SSRF guard for backup endpoints (S3 endpoints, SFTP hosts).
//!
//! Destinations are user input, and the pipeline runs on Kubeify's own
//! machines (agents, the control plane), so an endpoint must never point
//! Kubeify at itself or its cloud's metadata service:
//!
//! - **always refused**: cloud metadata and platform addresses, link-local,
//!   unspecified, broadcast and multicast addresses;
//! - **refused unless the instance allows private endpoints**
//!   (`backup.allow_private_endpoints`): loopback, RFC 1918, carrier-grade
//!   NAT (`100.64.0.0/10`, also Tailscale) and IPv6 unique-local addresses
//!   (the mesh, the control plane's Docker networks, a MinIO next to the
//!   server).
//!
//! Names are resolved once and the connection goes to the checked
//! addresses (no second lookup that DNS rebinding could change).

use std::net::{IpAddr, SocketAddr};

use crate::destination::{DestinationError, OpenContext};

/// Why `ip` is refused, `None` when it may be used.
#[must_use]
pub fn refused(ip: IpAddr, allow_private: bool) -> Option<&'static str> {
    let fixed = kubeify_core::validate::net::fixed_reason(ip);
    if fixed.is_some() && !is_loopback(ip) {
        return fixed;
    }
    if is_private(ip) {
        return if allow_private {
            None
        } else {
            Some(
                "a loopback or private address (allow private backup endpoints in the instance settings to use it)",
            )
        };
    }
    kubeify_core::validate::net::fixed_reason(ip)
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback(),
        IpAddr::V6(a) => {
            a.is_loopback()
                || kubeify_core::validate::net::embedded_ipv4(a).is_some_and(|v| v.is_loopback())
        }
    }
}

/// Loopback, RFC 1918, CGNAT or IPv6 unique-local.
#[must_use]
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_loopback() || a.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            if let Some(v4) = kubeify_core::validate::net::embedded_ipv4(a) {
                return is_private(IpAddr::V4(v4));
            }
            a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Resolves `host:port` and checks every address. Returns the addresses
/// to connect to (all of them allowed).
pub async fn resolve_checked(
    host: &str,
    port: u16,
    ctx: &OpenContext,
) -> Result<Vec<SocketAddr>, DestinationError> {
    let allow_private = ctx.allow_private_endpoints;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(DestinationError::Config("the host is empty".into()));
    }
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| DestinationError::Unreachable(format!("cannot resolve {host}: {e}")))?
            .collect()
    };
    if addrs.is_empty() {
        return Err(DestinationError::Unreachable(format!(
            "{host} has no addresses"
        )));
    }
    let own = if allow_private {
        Vec::new()
    } else {
        kubeify_core::validate::net::local_addresses()
    };
    for a in &addrs {
        if let Some(reason) = refused_here(a.ip(), allow_private, &own, &ctx.refused_networks) {
            return Err(DestinationError::Refused(format!(
                "{host} resolves to {}, {reason}",
                a.ip()
            )));
        }
    }
    Ok(addrs)
}

/// [`refused`], plus, unless private endpoints are allowed, this
/// machine's own addresses (`own`: its public and LAN addresses, Docker
/// bridge gateways) and the `networks` the caller adds (in the control
/// plane: the control-plane hosts' addresses, the mesh, the stack's
/// Docker networks): connecting there reaches the host's own services,
/// which its firewall hides from the internet.
fn refused_here(
    ip: IpAddr,
    allow_private: bool,
    own: &[IpAddr],
    networks: &[String],
) -> Option<&'static str> {
    refused(ip, allow_private).or_else(|| {
        if allow_private {
            return None;
        }
        let v4 = match ip {
            IpAddr::V6(a) => kubeify_core::validate::net::embedded_ipv4(a).map(IpAddr::V4),
            IpAddr::V4(_) => None,
        };
        let own_hit = own.contains(&ip) || v4.is_some_and(|v| own.contains(&v));
        // `in_cidr` also matches IPv4-mapped/NAT64 forms of IPv4 networks.
        let net_hit = networks
            .iter()
            .any(|c| kubeify_core::validate::net::in_cidr(ip, c));
        (own_hit || net_hit).then_some(
            "this server's own address or one of Kubeify's private networks (allow private backup endpoints in the instance settings to use it)",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn own_addresses_need_private_endpoints() {
        let own = [ip("203.0.113.7"), ip("2001:db8::5")];
        for a in [
            "203.0.113.7",
            "2001:db8::5",
            "::ffff:203.0.113.7",
            "64:ff9b::203.0.113.7",
        ] {
            assert!(refused_here(ip(a), false, &own, &[]).is_some(), "{a}");
            assert!(refused_here(ip(a), true, &own, &[]).is_none(), "{a}");
        }
        assert!(refused_here(ip("203.0.113.8"), false, &own, &[]).is_none());
        // NAT64 forms of private addresses are private.
        assert!(refused(ip("64:ff9b::10.0.0.1"), false).is_some());
    }

    #[test]
    fn control_plane_host_addresses_and_networks_need_private_endpoints() {
        // The control plane runs in a container: the host's public address
        // comes from the caller, not from `own`.
        let nets = vec![
            "198.51.100.20/32".to_owned(),
            "2001:db8:1::9/128".to_owned(),
            "10.213.37.0/24".to_owned(),
        ];
        for a in [
            "198.51.100.20",
            "::ffff:198.51.100.20",
            "64:ff9b::198.51.100.20",
            "2001:db8:1::9",
        ] {
            assert!(refused_here(ip(a), false, &[], &nets).is_some(), "{a}");
            assert!(refused_here(ip(a), true, &[], &nets).is_none(), "{a}");
        }
        assert!(refused_here(ip("198.51.100.21"), false, &[], &nets).is_none());
    }

    #[tokio::test]
    async fn context_networks_are_refused() {
        let ctx = OpenContext {
            refused_networks: vec!["198.51.100.20/32".to_owned()],
            ..OpenContext::default()
        };
        assert!(matches!(
            resolve_checked("198.51.100.20", 443, &ctx).await,
            Err(DestinationError::Refused(_))
        ));
        assert!(resolve_checked("198.51.100.21", 443, &ctx).await.is_ok());
        let allow = OpenContext {
            allow_private_endpoints: true,
            ..ctx
        };
        assert!(resolve_checked("198.51.100.20", 443, &allow).await.is_ok());
    }

    #[test]
    fn metadata_is_always_refused() {
        for a in [
            "169.254.169.254",
            "fd00:ec2::254",
            "168.63.129.16",
            "100.100.100.200",
            "::ffff:169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(refused(ip(a), true).is_some(), "{a}");
            assert!(refused(ip(a), false).is_some(), "{a}");
        }
    }

    #[test]
    fn private_needs_the_setting() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.1",
            "::1",
            "fd7a:115c:a1e0::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(refused(ip(a), false).is_some(), "{a}");
            assert!(refused(ip(a), true).is_none(), "{a}");
        }
        for a in ["8.8.8.8", "2606:4700::1111", "100.128.0.1"] {
            assert!(refused(ip(a), false).is_none(), "{a}");
        }
    }

    #[tokio::test]
    async fn literal_hosts_are_checked_without_dns() {
        let allow = OpenContext {
            allow_private_endpoints: true,
            ..OpenContext::default()
        };
        let deny = OpenContext::default();
        assert!(matches!(
            resolve_checked("169.254.169.254", 80, &allow).await,
            Err(DestinationError::Refused(_))
        ));
        assert!(matches!(
            resolve_checked("[::1]", 22, &deny).await,
            Err(DestinationError::Refused(_))
        ));
        assert_eq!(
            resolve_checked("127.0.0.1", 9000, &allow).await.unwrap(),
            vec!["127.0.0.1:9000".parse().unwrap()]
        );
        assert!(matches!(
            resolve_checked("localhost", 22, &deny).await,
            Err(DestinationError::Refused(_))
        ));
    }
}
