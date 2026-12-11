//! Cloudflare's published edge address ranges, built in (decision n77).
//!
//! The list Cloudflare publishes at <https://www.cloudflare.com/ips/> (and
//! `GET https://api.cloudflare.com/client/v4/ips`), as of 2026-12-11. The
//! control plane uses it when it has nothing fresher: whom the edges trust
//! for `X-Forwarded-For` behind Cloudflare, whom a Cloudflare-only firewall
//! lets reach 80/443, and the DNS hint's "proxied" classification.

/// Cloudflare's IPv4 ranges.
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

/// Cloudflare's IPv6 ranges.
pub const CLOUDFLARE_IPV6: &[&str] = &[
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// The built-in ranges, parsed (IPv4 first).
#[must_use]
pub fn builtin_ranges() -> Vec<ipnet::IpNet> {
    CLOUDFLARE_IPV4
        .iter()
        .chain(CLOUDFLARE_IPV6)
        .filter_map(|n| n.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_builtin_range_parses() {
        assert_eq!(
            builtin_ranges().len(),
            CLOUDFLARE_IPV4.len() + CLOUDFLARE_IPV6.len()
        );
        assert!(builtin_ranges().iter().any(|n| n.addr().is_ipv6()));
    }
}
