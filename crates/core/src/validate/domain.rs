//! DNS domain names (hostnames used for routing and certificates).
//!
//! # Policy
//!
//! - **ASCII only.** Internationalized names must be submitted in their
//!   punycode A-label form (`xn--...`). Non-ASCII input is rejected with a
//!   message that says so; we do not perform IDNA conversion ourselves because
//!   silent conversion hides homograph attacks and makes the stored value
//!   differ from what the user typed. A-labels are accepted syntactically
//!   (LDH rules) without decoding.
//! - Case-insensitive; normalized to lowercase. A single trailing dot (FQDN
//!   form) is accepted and stripped.
//! - Total length ≤ 253 octets, each label 1–63 octets, letters/digits/hyphen
//!   only, no leading or trailing hyphen. Underscores are rejected (they are
//!   not valid in hostnames).
//! - Labels with `--` in positions 3–4 are reserved (RFC 5891 §4.2.3.1) and
//!   only allowed as `xn--`.
//! - At least two labels (`localhost`-style single labels are not routable
//!   public names), and the top-level label must not be all-numeric (this
//!   rejects IPv4 literals like `10.0.0.1`).
//! - Wildcards: only when [`DomainPolicy::allow_wildcard`] is set, only as the
//!   entire left-most label (`*.example.com`), at most once, and with at least
//!   two labels below it (`*.com` is rejected).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::ValidationFailure;

/// Maximum length of a domain name, excluding the optional trailing dot.
pub const MAX_DOMAIN_LEN: usize = 253;
/// Maximum length of a single label.
pub const MAX_LABEL_LEN: usize = 63;

/// Why a domain name was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DomainError {
    /// Empty input.
    #[error("domain name is empty")]
    Empty,
    /// Longer than [`MAX_DOMAIN_LEN`].
    #[error("domain name is {0} characters long; the maximum is 253")]
    TooLong(usize),
    /// Contains non-ASCII characters.
    #[error(
        "domain name contains non-ASCII characters; submit internationalized names in punycode form (xn--...)"
    )]
    NonAscii,
    /// Contains an empty label (`a..b`, leading dot).
    #[error("domain name contains an empty label (consecutive or leading dots)")]
    EmptyLabel,
    /// A label is longer than [`MAX_LABEL_LEN`].
    #[error("label '{0}' is longer than 63 characters")]
    LabelTooLong(String),
    /// A label contains a character other than letters, digits or hyphen.
    #[error(
        "label '{label}' contains invalid character '{ch}'; only letters, digits and '-' are allowed"
    )]
    InvalidChar {
        /// Offending label.
        label: String,
        /// Offending character.
        ch: char,
    },
    /// A label starts or ends with a hyphen.
    #[error("label '{0}' must not start or end with '-'")]
    HyphenEdge(String),
    /// A label uses the reserved `??--` form without being an `xn--` A-label.
    #[error(
        "label '{0}' has '--' in the third and fourth positions, which is reserved for punycode (xn--)"
    )]
    ReservedHyphens(String),
    /// Only one label.
    #[error("domain name must have at least two labels (e.g. example.com)")]
    SingleLabel,
    /// The TLD is all digits (looks like an IP address).
    #[error("top-level label '{0}' is numeric; IP addresses are not domain names")]
    NumericTld(String),
    /// Wildcards are not allowed in this context.
    #[error("wildcard domains are not allowed here")]
    WildcardNotAllowed,
    /// Wildcard is in a position other than the full left-most label.
    #[error("'*' is only allowed as the entire left-most label (e.g. *.example.com)")]
    WildcardPosition,
    /// Wildcard directly above a TLD.
    #[error("wildcard must be followed by at least two labels (e.g. *.example.com)")]
    WildcardTooBroad,
}

impl ValidationFailure for DomainError {
    fn code(&self) -> &'static str {
        match self {
            Self::Empty => "domain_empty",
            Self::TooLong(_) => "domain_too_long",
            Self::NonAscii => "domain_non_ascii",
            Self::EmptyLabel => "domain_empty_label",
            Self::LabelTooLong(_) => "domain_label_too_long",
            Self::InvalidChar { .. } => "domain_invalid_char",
            Self::HyphenEdge(_) => "domain_hyphen_edge",
            Self::ReservedHyphens(_) => "domain_reserved_hyphens",
            Self::SingleLabel => "domain_single_label",
            Self::NumericTld(_) => "domain_numeric_tld",
            Self::WildcardNotAllowed => "domain_wildcard_not_allowed",
            Self::WildcardPosition => "domain_wildcard_position",
            Self::WildcardTooBroad => "domain_wildcard_too_broad",
        }
    }
}

/// Where a domain is being used, which decides whether wildcards are OK.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DomainPolicy {
    /// Accept `*.example.com` (e.g. wildcard preview domains, DNS-01 certs).
    pub allow_wildcard: bool,
}

impl DomainPolicy {
    /// Plain hostnames only.
    pub const HOSTNAME: Self = Self {
        allow_wildcard: false,
    };
    /// Hostnames or a single left-most wildcard.
    pub const WILDCARD: Self = Self {
        allow_wildcard: true,
    };
}

/// A validated, lowercase domain name without trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DomainName(String);

impl DomainName {
    /// Parses and normalizes `input` according to `policy`.
    pub fn parse(input: &str, policy: DomainPolicy) -> Result<Self, DomainError> {
        if input.is_empty() {
            return Err(DomainError::Empty);
        }
        if !input.is_ascii() {
            return Err(DomainError::NonAscii);
        }
        let trimmed = input.strip_suffix('.').unwrap_or(input);
        if trimmed.is_empty() {
            return Err(DomainError::EmptyLabel);
        }
        if trimmed.len() > MAX_DOMAIN_LEN {
            return Err(DomainError::TooLong(trimmed.len()));
        }
        let lower = trimmed.to_ascii_lowercase();
        let labels: Vec<&str> = lower.split('.').collect();

        for (i, label) in labels.iter().enumerate() {
            if label.is_empty() {
                return Err(DomainError::EmptyLabel);
            }
            if label.contains('*') {
                if *label != "*" || i != 0 {
                    return Err(DomainError::WildcardPosition);
                }
                if !policy.allow_wildcard {
                    return Err(DomainError::WildcardNotAllowed);
                }
                continue;
            }
            check_label(label)?;
        }

        let host_labels = if labels.first() == Some(&"*") {
            if labels.len() < 3 {
                return Err(DomainError::WildcardTooBroad);
            }
            &labels[1..]
        } else {
            &labels[..]
        };
        if host_labels.len() < 2 {
            return Err(DomainError::SingleLabel);
        }
        if let Some(tld) = host_labels.last()
            && tld.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(DomainError::NumericTld((*tld).to_owned()));
        }
        Ok(Self(lower))
    }

    /// The normalized name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `true` for `*.example.com`.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }

    /// For `*.example.com` returns `example.com`; otherwise the name itself.
    #[must_use]
    pub fn base(&self) -> &str {
        self.0.strip_prefix("*.").unwrap_or(&self.0)
    }

    /// Whether this name covers `host` (exact match, or a wildcard matching
    /// exactly one extra label, as in TLS certificate matching).
    #[must_use]
    pub fn matches(&self, host: &DomainName) -> bool {
        if self == host {
            return true;
        }
        if !self.is_wildcard() || host.is_wildcard() {
            return false;
        }
        match host.0.split_once('.') {
            Some((_, rest)) => rest == self.base(),
            None => false,
        }
    }
}

fn check_label(label: &str) -> Result<(), DomainError> {
    if label.len() > MAX_LABEL_LEN {
        return Err(DomainError::LabelTooLong(label.to_owned()));
    }
    if let Some(ch) = label
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '-'))
    {
        return Err(DomainError::InvalidChar {
            label: label.to_owned(),
            ch,
        });
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(DomainError::HyphenEdge(label.to_owned()));
    }
    if label.len() >= 4 && &label[2..4] == "--" && !label.starts_with("xn--") {
        return Err(DomainError::ReservedHyphens(label.to_owned()));
    }
    Ok(())
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for DomainName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Parses with [`DomainPolicy::WILDCARD`]; callers that must forbid wildcards
/// should use [`DomainName::parse`] with [`DomainPolicy::HOSTNAME`].
impl FromStr for DomainName {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s, DomainPolicy::WILDCARD)
    }
}

impl<'de> Deserialize<'de> for DomainName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: DomainPolicy = DomainPolicy::HOSTNAME;
    const W: DomainPolicy = DomainPolicy::WILDCARD;

    #[test]
    fn valid_cases() {
        let label63 = "a".repeat(63);
        let long_ok = format!("{label63}.{label63}.{label63}.{}.com", "b".repeat(57));
        assert_eq!(long_ok.len(), 253);
        let cases: &[(&str, DomainPolicy, &str)] = &[
            ("example.com", H, "example.com"),
            ("Example.COM", H, "example.com"),
            ("example.com.", H, "example.com"),
            ("a.b.c.d.example.co.uk", H, "a.b.c.d.example.co.uk"),
            ("my-app.example.com", H, "my-app.example.com"),
            ("1password.com", H, "1password.com"),
            ("xn--bcher-kva.example", H, "xn--bcher-kva.example"),
            ("app.xn--p1ai", H, "app.xn--p1ai"),
            ("*.apps.example.com", W, "*.apps.example.com"),
            ("*.example.com", W, "*.example.com"),
            ("10.0.0.example", H, "10.0.0.example"),
            (&long_ok, H, &long_ok),
        ];
        for (input, policy, want) in cases {
            let got = DomainName::parse(input, *policy)
                .unwrap_or_else(|e| panic!("{input:?} should be valid: {e}"));
            assert_eq!(got.as_str(), *want, "input {input:?}");
        }
    }

    #[test]
    fn invalid_cases() {
        let too_long = format!("{}.com", "a.".repeat(126));
        let cases: &[(&str, DomainPolicy, &str)] = &[
            ("", H, "domain_empty"),
            (".", H, "domain_empty_label"),
            ("bücher.example", H, "domain_non_ascii"),
            ("example..com", H, "domain_empty_label"),
            (".example.com", H, "domain_empty_label"),
            ("example.com..", H, "domain_empty_label"),
            (
                &format!("{}.com", "a".repeat(64)),
                H,
                "domain_label_too_long",
            ),
            (&too_long, H, "domain_too_long"),
            ("ex_ample.com", H, "domain_invalid_char"),
            ("exa mple.com", H, "domain_invalid_char"),
            ("http://example.com", H, "domain_invalid_char"),
            ("example.com:8080", H, "domain_invalid_char"),
            ("-example.com", H, "domain_hyphen_edge"),
            ("example-.com", H, "domain_hyphen_edge"),
            ("ab--cd.example.com", H, "domain_reserved_hyphens"),
            ("localhost", H, "domain_single_label"),
            ("10.0.0.1", H, "domain_numeric_tld"),
            ("example.123", H, "domain_numeric_tld"),
            ("*.example.com", H, "domain_wildcard_not_allowed"),
            ("*.com", W, "domain_wildcard_too_broad"),
            ("*", W, "domain_wildcard_too_broad"),
            ("a.*.example.com", W, "domain_wildcard_position"),
            ("*.*.example.com", W, "domain_wildcard_position"),
            ("*foo.example.com", W, "domain_wildcard_position"),
            ("foo*.example.com", W, "domain_wildcard_position"),
        ];
        for (input, policy, code) in cases {
            let err = DomainName::parse(input, *policy)
                .expect_err(&format!("{input:?} should be rejected"));
            assert_eq!(err.code(), *code, "input {input:?}: {err}");
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn wildcard_matching() {
        let w = DomainName::parse("*.apps.example.com", W).unwrap();
        let m = |h: &str| w.matches(&DomainName::parse(h, W).unwrap());
        assert!(m("foo.apps.example.com"));
        assert!(m("*.apps.example.com"));
        assert!(!m("apps.example.com"));
        assert!(!m("a.b.apps.example.com"));
        assert!(!m("foo.other.example.com"));
        assert_eq!(w.base(), "apps.example.com");
    }

    #[test]
    fn serde_validates() {
        let ok: DomainName = serde_json::from_str("\"Example.com\"").unwrap();
        assert_eq!(ok.as_str(), "example.com");
        assert!(serde_json::from_str::<DomainName>("\"bad_domain.com\"").is_err());
    }
}
