//! Generated host names: auto domains of resources and pull request
//! previews, under a wildcard base (`<label>.apps.example.com`) or, as a
//! fallback, an sslip.io-style name that resolves to the server's address
//! without any DNS setup (`<label>.203-0-113-7.sslip.io`).
//!
//! sslip.io-style names put the server's public IP into a hostname served
//! by a third-party DNS service: the service learns which names are looked
//! up, and anyone can guess them from the IP. They are a convenience for
//! trying things out, off unless an instance admin enables them.

use std::net::IpAddr;

use sha2::{Digest, Sha256};

/// Default sslip.io-style DNS suffix.
pub const SSLIP_SUFFIX: &str = "sslip.io";

/// Where generated names live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base {
    /// Under a wildcard base domain (`apps.example.com`).
    Wildcard(String),
    /// `<label>.<ip-dashed>.<suffix>`.
    Sslip {
        /// The server's public address.
        ip: IpAddr,
        /// DNS suffix (`sslip.io`).
        suffix: String,
    },
}

/// `203.0.113.7` → `203-0-113-7`; IPv6 uses sslip's `--` notation for `::`.
#[must_use]
pub fn dashed_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string().replace('.', "-"),
        IpAddr::V6(v6) => v6.to_string().replace(':', "-"),
    }
}

/// Lowercase letters/digits/hyphens of `s`, runs of other characters as one
/// hyphen, trimmed.
#[must_use]
pub fn slugify(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}

/// A DNS label from parts (`web`, `staging`, `shop` → `web-staging-shop`),
/// at most 63 characters: longer ones are cut and get a short hash so they
/// stay unique.
#[must_use]
pub fn label(parts: &[&str]) -> String {
    let joined = parts
        .iter()
        .map(|p| slugify(p))
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let joined = if joined.is_empty() {
        "app".to_owned()
    } else {
        joined
    };
    if joined.len() <= 63 {
        return joined;
    }
    let hash = Sha256::digest(joined.as_bytes());
    let suffix: String = hash.iter().take(3).map(|b| format!("{b:02x}")).collect();
    let cut = joined[..56].trim_end_matches('-');
    format!("{cut}-{suffix}")
}

/// The generated host name of `label` under `base`.
#[must_use]
pub fn hostname(label: &str, base: &Base) -> String {
    match base {
        Base::Wildcard(b) => format!("{label}.{b}"),
        Base::Sslip { ip, suffix } => format!("{label}.{}.{suffix}", dashed_ip(*ip)),
    }
}

/// Whether `ip` can serve an sslip.io-style name (a public unicast address).
#[must_use]
pub fn sslip_usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_hostnames() {
        assert_eq!(
            label(&["Web", "staging", "My Shop!"]),
            "web-staging-my-shop"
        );
        assert_eq!(label(&["", "--"]), "app");
        let long = label(&[&"a".repeat(40), &"b".repeat(40)]);
        assert!(long.len() <= 63, "{long}");
        assert_ne!(long, label(&[&"a".repeat(40), &"c".repeat(40)]));
        assert_eq!(
            hostname("web", &Base::Wildcard("apps.example.com".into())),
            "web.apps.example.com"
        );
        assert_eq!(
            hostname(
                "web",
                &Base::Sslip {
                    ip: "198.51.100.20".parse().unwrap(),
                    suffix: SSLIP_SUFFIX.into()
                }
            ),
            "web.198-51-100-20.sslip.io"
        );
        assert_eq!(dashed_ip("2a01:4f8::1".parse().unwrap()), "2a01-4f8--1");
    }

    #[test]
    fn only_public_addresses_get_sslip_names() {
        for bad in [
            "10.0.0.1",
            "127.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fd00::1",
            "::1",
        ] {
            assert!(!sslip_usable(bad.parse().unwrap()), "{bad}");
        }
        assert!(sslip_usable("198.51.99.4".parse().unwrap()));
        assert!(sslip_usable("2a01:4f8::1".parse().unwrap()));
    }
}
