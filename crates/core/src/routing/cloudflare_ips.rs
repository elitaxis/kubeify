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
