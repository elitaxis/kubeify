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

use crate::destination::DestinationError;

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
    allow_private: bool,
) -> Result<Vec<SocketAddr>, DestinationError> {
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
    for a in &addrs {
        if let Some(reason) = refused(a.ip(), allow_private) {
            return Err(DestinationError::Refused(format!(
                "{host} resolves to {}, {reason}",
                a.ip()
            )));
        }
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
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
        assert!(matches!(
            resolve_checked("169.254.169.254", 80, true).await,
            Err(DestinationError::Refused(_))
        ));
        assert!(matches!(
            resolve_checked("[::1]", 22, false).await,
            Err(DestinationError::Refused(_))
        ));
        assert_eq!(
            resolve_checked("127.0.0.1", 9000, true).await.unwrap(),
            vec!["127.0.0.1:9000".parse().unwrap()]
        );
        assert!(matches!(
            resolve_checked("localhost", 22, false).await,
            Err(DestinationError::Refused(_))
        ));
    }
}
