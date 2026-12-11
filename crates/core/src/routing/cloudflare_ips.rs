//! Cloudflare's published edge address ranges (<https://www.cloudflare.com/ips/>),
//! built in as a fallback. The control plane refreshes the list from
//! Cloudflare's `/ips` API daily and prefers the fetched copy; this list is
//! used until the first fetch succeeds and whenever no fetched copy exists.

use ipnet::IpNet;

/// Cloudflare's IPv4 edge ranges (as published at
/// <https://www.cloudflare.com/ips-v4/>).
pub const CLOUDFLARE_IPV4: &[&str] = &[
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
];

/// Cloudflare's IPv6 edge ranges (as published at
/// <https://www.cloudflare.com/ips-v6/>).
pub const CLOUDFLARE_IPV6: &[&str] = &[
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Parses CIDR strings, skipping any that do not parse (and normalizing
/// host bits away: `192.0.2.1/24` becomes `192.0.2.0/24`).
#[must_use]
pub fn parse_ranges<S: AsRef<str>>(items: &[S]) -> Vec<IpNet> {
    items
        .iter()
        .filter_map(|s| s.as_ref().trim().parse::<IpNet>().ok())
        .map(|n| n.trunc())
        .collect()
}

/// The built-in ranges, IPv4 first.
#[must_use]
pub fn builtin_ranges() -> Vec<IpNet> {
    let mut out = parse_ranges(CLOUDFLARE_IPV4);
    out.extend(parse_ranges(CLOUDFLARE_IPV6));
    out
}

/// Ranges Cloudflare can never announce as its own: private, loopback,
/// link-local, shared (CGNAT, Tailscale's range), documentation,
/// benchmarking, multicast and reserved space. A list containing one of
/// these would let containers next to the edge, or mesh devices, claim any
/// visitor address.
const SPECIAL_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
];
const SPECIAL_V6: &[&str] = &[
    "::/8",
    "100::/64",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// What makes `net` unfit to be trusted as a Cloudflare range, if anything:
/// wider than a `/8` (IPv4) or `/16` (IPv6), or overlapping special-use
/// space. Every list (built-in, fetched from `/ips`, in a routing document)
/// passes this check: it decides whom the edges trust for the visitor's
/// address and who may reach a Cloudflare-only firewall.
#[must_use]
pub fn range_problem(net: &IpNet) -> Option<&'static str> {
    let (min, special) = match net {
        IpNet::V4(_) => (8, SPECIAL_V4),
        IpNet::V6(_) => (16, SPECIAL_V6),
    };
    if net.prefix_len() < min {
        return Some("is implausibly wide");
    }
    special
        .iter()
        .filter_map(|s| s.parse::<IpNet>().ok())
        .any(|s| overlaps(&s, net))
        .then_some("overlaps private or special-use address space")
}

/// Whether `net` may be trusted as a Cloudflare range ([`range_problem`]
/// finds nothing).
#[must_use]
pub fn valid_range(net: &IpNet) -> bool {
    range_problem(net).is_none()
}

/// Whether `s` is a normalized CIDR (`173.245.48.0/20`) that
/// [`valid_range`] accepts.
#[must_use]
pub fn valid_range_str(s: &str) -> bool {
    s.parse::<IpNet>()
        .is_ok_and(|n| n.trunc().to_string() == s && valid_range(&n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_ranges_parse() {
        let all = builtin_ranges();
        assert_eq!(all.len(), CLOUDFLARE_IPV4.len() + CLOUDFLARE_IPV6.len());
        assert!(
            all.iter()
                .take(CLOUDFLARE_IPV4.len())
                .all(|n| matches!(n, IpNet::V4(_)))
        );
        assert!(
            all.iter()
                .skip(CLOUDFLARE_IPV4.len())
                .all(|n| matches!(n, IpNet::V6(_)))
        );
        assert!(all.iter().all(|n| range_problem(n).is_none()));
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        assert_eq!(
            range_problem(&net("0.0.0.0/0")),
            Some("is implausibly wide")
        );
        assert_eq!(range_problem(&net("2000::/8")), Some("is implausibly wide"));
        assert!(range_problem(&net("10.1.0.0/16")).is_some_and(|p| p.contains("special-use")));
        assert!(range_problem(&net("fd7a:115c:a1e0::/48")).is_some());
        let ip: std::net::IpAddr = "104.21.14.239".parse().unwrap();
        assert!(all.iter().any(|n| n.contains(&ip)));
        assert_eq!(
            parse_ranges(&["192.0.2.1/24", "nope", " 2001:db8::1/32 "]),
            vec![
                "192.0.2.0/24".parse::<IpNet>().unwrap(),
                "2001:db8::/32".parse::<IpNet>().unwrap()
            ]
        );
    }
}
