//! Addresses Kubeify never lets user-supplied hosts (Git servers,
//! registries) point at: the host itself, link-local and cloud metadata
//! addresses, the private mesh and the control plane's internal Docker
//! network. Ordinary LAN addresses stay allowed; a host on the mesh or the
//! internal network only through an explicit allowlist
//! (`deploy.allowed_internal_hosts`).

use std::net::{IpAddr, Ipv4Addr};

/// Fixed cloud platform addresses outside the link-local range that serve
/// instance metadata or credentials:
/// - `168.63.129.16`: Azure's WireServer (host agent, metadata, DNS);
/// - `100.100.100.200`: Alibaba Cloud's instance metadata service.
pub const PLATFORM_ADDRESSES: [Ipv4Addr; 2] = [
    Ipv4Addr::new(168, 63, 129, 16),
    Ipv4Addr::new(100, 100, 100, 200),
];

/// Why an address is refused (`None`: allowed).
#[must_use]
pub fn fixed_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(a) => {
            if PLATFORM_ADDRESSES.contains(&a) {
                Some("a cloud platform (metadata) address")
            } else if a.is_loopback() {
                Some("a loopback address")
            } else if a.is_unspecified() || a.is_broadcast() || a.is_multicast() {
                Some("a non-unicast address")
            } else if a.is_link_local() {
                Some("a link-local (cloud metadata) address")
            } else {
                None
            }
        }
        IpAddr::V6(a) => {
            if let Some(v4) = embedded_ipv4(a) {
                return fixed_reason(IpAddr::V4(v4));
            }
            let seg = a.segments();
            if a.is_loopback() {
                Some("a loopback address")
            } else if a.is_unspecified() || a.is_multicast() {
                Some("a non-unicast address")
            } else if seg[0] & 0xffc0 == 0xfe80 {
                Some("a link-local address")
            } else if (seg[0] == 0xfd00 && seg[1] == 0x0ec2)
                || (seg[0] == 0xfd20 && seg[1] == 0x00ce && seg[2] == 0)
            {
                // AWS (fd00:ec2::254) and Google Cloud (fd20:ce::254)
                // instance metadata.
                Some("a cloud metadata address")
            } else {
                None
            }
        }
    }
}

/// The IPv4 address an IPv6 address carries: IPv4-mapped
/// (`::ffff:a.b.c.d`) or IPv4-compatible (`::a.b.c.d`, deprecated but still
/// routed to the IPv4 address by some stacks). `::` and `::1` are not.
#[must_use]
pub fn embedded_ipv4(a: std::net::Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = a.to_ipv4_mapped() {
        return Some(v4);
    }
    if a.is_unspecified() || a.is_loopback() {
        return None;
    }
    a.to_ipv4()
}

/// Splits a registry `host[:port]` (IPv6 literals in brackets) into the
/// host (without brackets) and the port (443 when none is given or it is
/// not a number).
#[must_use]
pub fn split_registry_host(registry: &str) -> (String, u16) {
    let r = registry.trim();
    if let Some(rest) = r.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(443);
        return (host.to_owned(), port);
    }
    if r.parse::<std::net::Ipv6Addr>().is_ok() {
        return (r.to_owned(), 443);
    }
    match r.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse().unwrap_or(443)),
        None => (r.to_owned(), 443),
    }
}

/// Whether `ip` is inside `cidr` (`a.b.c.d/n` or IPv6; malformed: no).
#[must_use]
pub fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, len)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(len)) = (net.parse::<IpAddr>(), len.parse::<u32>()) else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) if len <= 32 => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) if len <= 128 => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            u128::from(a) & mask == u128::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V4(_)) => {
            embedded_ipv4(a).is_some_and(|v4| in_cidr(IpAddr::V4(v4), cidr))
        }
        _ => false,
    }
}

/// Why `ip` is refused for a user-supplied host: a fixed reason, or that
/// it lies in one of the `internal` networks (the mesh overlay, the
/// control plane's internal Docker network).
#[must_use]
pub fn refused_reason(ip: IpAddr, internal: &[String]) -> Option<&'static str> {
    fixed_reason(ip).or_else(|| {
        internal.iter().any(|c| in_cidr(ip, c)).then_some(
            "Kubeify's private network (the mesh or the control plane's internal network)",
        )
    })
}

/// Whether `host` (and `port`) is on the allowlist: entries are `host` or
/// `host:port`, compared case-insensitively.
#[must_use]
pub fn host_allowed(host: &str, port: u16, allowlist: &[String]) -> bool {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    allowlist.iter().any(|e| {
        let e = e.trim().to_ascii_lowercase();
        if e == host {
            return true;
        }
        match e.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.starts_with('[') => {
                h.trim_matches(['[', ']']) == host && p.parse::<u16>().ok() == Some(port)
            }
            _ => false,
        }
    })
}

/// A short, single-line summary of remote output for users: the last
/// non-empty line that is not the remote's own chatter (`remote: ...`),
/// without control characters, at most `max` characters.
#[must_use]
pub fn short_summary(text: &str, max: usize) -> String {
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.to_ascii_lowercase().starts_with("remote:"))
        .unwrap_or("");
    let clean: String = line.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() > max {
        let mut s: String = clean.chars().take(max).collect();
        s.push('…');
        s
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn fixed_ranges() {
        for bad in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "224.0.0.1",
            "168.63.129.16",
            "::ffff:168.63.129.16",
            "100.100.100.200",
            // Google Cloud's IPv6 metadata address and its /48.
            "fd20:ce::254",
            "fd20:ce::1",
            // IPv4-compatible addresses carry the IPv4 address too.
            "::169.254.169.254",
            "::127.0.0.1",
            "::a9fe:a9fe",
            "::ffff:169.254.169.254",
        ] {
            assert!(fixed_reason(ip(bad)).is_some(), "{bad}");
        }
        assert_eq!(
            fixed_reason(ip("fd20:ce::254")),
            Some("a cloud metadata address")
        );
        assert_eq!(
            fixed_reason(ip("::169.254.169.254")),
            Some("a link-local (cloud metadata) address")
        );
        assert_eq!(
            fixed_reason(ip("168.63.129.16")),
            Some("a cloud platform (metadata) address")
        );
        for ok in [
            "10.0.0.5",
            "192.168.1.10",
            "8.8.8.8",
            "2a01:4f8::1",
            "168.63.129.17",
            "100.100.100.100",
            "fd20:cf::254",
            "fd20:ce:1::254",
            "::8.8.8.8",
        ] {
            assert!(fixed_reason(ip(ok)).is_none(), "{ok}");
        }
    }

    #[test]
    fn internal_networks() {
        let internal = vec!["10.213.128.0/17".to_owned(), "172.31.250.0/24".to_owned()];
        assert!(refused_reason(ip("10.213.128.9"), &internal).is_some());
        assert!(refused_reason(ip("172.31.250.3"), &internal).is_some());
        assert!(refused_reason(ip("::ffff:10.213.130.1"), &internal).is_some());
        assert!(refused_reason(ip("::10.213.130.1"), &internal).is_some());
        assert!(refused_reason(ip("10.213.0.9"), &internal).is_none(), "LAN");
        assert!(!in_cidr(ip("10.0.0.1"), "garbage"));
        assert!(in_cidr(ip("fd7a:115c:a1e0::5"), "fd7a:115c:a1e0::/48"));
    }

    #[test]
    fn registry_hosts_split_bracket_aware() {
        let cases = [
            ("[::1]:5000", ("::1", 5000)),
            ("[fd00::1]:5000", ("fd00::1", 5000)),
            (
                "[::ffff:169.254.169.254]:80",
                ("::ffff:169.254.169.254", 80),
            ),
            ("[::1]", ("::1", 443)),
            ("registry.lan:5000", ("registry.lan", 5000)),
            ("10.0.0.5", ("10.0.0.5", 443)),
            ("ghcr.io", ("ghcr.io", 443)),
            ("::1", ("::1", 443)),
        ];
        for (input, (h, p)) in cases {
            assert_eq!(split_registry_host(input), (h.to_owned(), p), "{input}");
        }
        for bad in [
            "[::1]:5000",
            "[fd00:ec2::254]",
            "[::ffff:169.254.169.254]:80",
        ] {
            let (h, _) = split_registry_host(bad);
            assert!(
                fixed_reason(h.parse().unwrap()).is_some()
                    || refused_reason(h.parse().unwrap(), &["fd00::/8".to_owned()]).is_some(),
                "{bad}"
            );
        }
    }

    #[test]
    fn allowlist_and_summary() {
        let list = vec!["git.lan".to_owned(), "Registry.Lan:5000".to_owned()];
        assert!(host_allowed("GIT.lan", 22, &list));
        assert!(host_allowed("registry.lan", 5000, &list));
        assert!(!host_allowed("registry.lan", 443, &list));
        assert!(!host_allowed("other", 22, &list));
        assert_eq!(
            short_summary(
                "remote: <html>secret banner\nfatal: unable to access\nremote: x\n",
                200
            ),
            "fatal: unable to access"
        );
        assert_eq!(short_summary(&"x".repeat(10), 4), "xxxx…");
        assert_eq!(short_summary("a\u{1b}[31mb", 10), "a[31mb");
    }
}
