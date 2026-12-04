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
/// (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`, deprecated but still
/// routed to the IPv4 address by some stacks) or NAT64 with the well-known
/// prefix (`64:ff9b::a.b.c.d`, RFC 6052: a NAT64 gateway on the path
/// connects to the IPv4 address). `::` and `::1` are not.
#[must_use]
pub fn embedded_ipv4(a: std::net::Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = a.to_ipv4_mapped() {
        return Some(v4);
    }
    let seg = a.segments();
    if seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let [.., a1, a2, a3, a4] = a.octets();
        return Some(Ipv4Addr::new(a1, a2, a3, a4));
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

/// Why `ip` (reached as `host:port`) is refused for a user-supplied
/// destination (`None`: allowed): the fixed ranges always; Kubeify's
/// `internal` networks unless `host:port` (or `ip:port`) is on the
/// allowlist (`deploy.allowed_internal_hosts`, entries `host` or
/// `host:port`; a `host:port` entry allows that port only).
#[must_use]
pub fn guarded_reason(
    host: &str,
    port: u16,
    ip: IpAddr,
    internal: &[String],
    allowlist: &[String],
) -> Option<&'static str> {
    if let Some(r) = fixed_reason(ip) {
        return Some(r);
    }
    if host_allowed(host, port, allowlist) || host_allowed(&ip.to_string(), port, allowlist) {
        return None;
    }
    refused_reason(ip, internal)
}

/// The CIDR (`/32` or `/128`) of one address, for an internal-network list.
#[must_use]
pub fn host_cidr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => format!("{a}/32"),
        IpAddr::V6(a) => format!("{a}/128"),
    }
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

/// Local IPv4 addresses in `/proc/net/fib_trie` (entries marked
/// `/32 host LOCAL`), loopback excluded, sorted and deduplicated.
#[must_use]
pub fn parse_fib_trie_local(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut last: Option<Ipv4Addr> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("|-- ") {
            last = rest.trim().parse().ok();
        } else if t.starts_with("/32 host LOCAL")
            && let Some(ip) = last
            && !ip.is_loopback()
        {
            out.push(ip);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// IPv6 addresses in `/proc/net/if_inet6`, loopback and link-local
/// excluded.
#[must_use]
pub fn parse_if_inet6(text: &str) -> Vec<std::net::Ipv6Addr> {
    let mut out: Vec<std::net::Ipv6Addr> = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|h| h.len() == 32)
        .filter_map(|h| u128::from_str_radix(h, 16).ok())
        .map(std::net::Ipv6Addr::from)
        .filter(|a| !a.is_loopback() && (a.segments()[0] & 0xffc0) != 0xfe80)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// This machine's own interface addresses (IPv4 and IPv6, loopback and
/// IPv6 link-local excluded): every public and LAN address and every
/// Docker bridge gateway. Empty where `/proc` cannot be read.
#[must_use]
pub fn local_addresses() -> Vec<IpAddr> {
    let v4 = std::fs::read_to_string("/proc/net/fib_trie").unwrap_or_default();
    let v6 = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    parse_fib_trie_local(&v4)
        .into_iter()
        .map(IpAddr::V4)
        .chain(parse_if_inet6(&v6).into_iter().map(IpAddr::V6))
        .collect()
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
            // NAT64 (well-known prefix) forms of refused IPv4 addresses.
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::168.63.129.16",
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
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::a9fe:a9fe",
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
        assert!(
            refused_reason(ip("64:ff9b::10.213.128.9"), &internal).is_some(),
            "NAT64 form of an internal address"
        );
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
    fn guarded_reason_honours_allowlisted_ports_only() {
        let internal = vec!["10.213.37.0/24".to_owned()];
        let allow = vec![
            "registry.internal:9000".to_owned(),
            "10.213.37.7".to_owned(),
        ];
        let a = ip("10.213.37.5");
        assert!(guarded_reason("registry.internal", 9000, a, &internal, &allow).is_none());
        for port in [2375, 6379, 80, 443] {
            assert!(
                guarded_reason("registry.internal", port, a, &internal, &allow).is_some(),
                "{port}"
            );
        }
        // A bare host entry allows every port; never the fixed ranges.
        assert!(guarded_reason("x", 1, ip("10.213.37.7"), &internal, &allow).is_none());
        assert!(
            guarded_reason(
                "registry.internal",
                9000,
                ip("169.254.169.254"),
                &internal,
                &allow
            )
            .is_some()
        );
        assert_eq!(host_cidr(ip("10.0.0.1")), "10.0.0.1/32");
        assert_eq!(host_cidr(ip("fd00::1")), "fd00::1/128");
        assert!(in_cidr(ip("10.0.0.1"), &host_cidr(ip("10.0.0.1"))));
    }

    #[test]
    fn local_address_parsing() {
        let trie = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.1
              /32 host LOCAL
     +-- 172.17.0.0/16 2 0 2
        |-- 172.17.0.1
           /32 host LOCAL
        |-- 172.17.255.255
           /32 link BROADCAST
     |-- 203.0.113.7
        /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 203.0.113.7
        /32 host LOCAL
";
        assert_eq!(
            parse_fib_trie_local(trie),
            vec![Ipv4Addr::new(172, 17, 0, 1), Ipv4Addr::new(203, 0, 113, 7)]
        );
        let inet6 = "00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000000000000000001 02 40 20 80     eth0
20010db8000000000000000000000005 02 40 00 80     eth0
";
        assert_eq!(
            parse_if_inet6(inet6),
            vec!["2001:db8::5".parse::<std::net::Ipv6Addr>().unwrap()]
        );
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
