//! Resource names: slugs (machine identifiers) and display names.
//!
//! # Slugs
//!
//! A [`Slug`] is the identifier that ends up in container names, Docker
//! networks, Kubernetes namespaces and service names, and URLs, so it follows
//! the strictest of those: an RFC 1035 label (Kubernetes `DNS-1035`):
//!
//! - lowercase ASCII letters, digits and `-`;
//! - starts with a letter, ends with a letter or digit;
//! - no consecutive hyphens (`--` is used as a separator when composing
//!   names such as `{project}--{env}`);
//! - 1–[`MAX_SLUG_LEN`] characters (40, leaving room to compose
//!   `project--environment` under the 63-character label limit with a short
//!   suffix);
//! - not a reserved word and not prefixed with `kube-` / `kubeify`.
//!
//! # Display names
//!
//! Free text shown in the UI: trimmed, 1–100 characters, no control
//! characters.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::ValidationFailure;

/// Maximum slug length.
pub const MAX_SLUG_LEN: usize = 40;
/// Maximum display-name length in characters.
pub const MAX_DISPLAY_NAME_LEN: usize = 100;

/// Slugs that collide with routes, Kubernetes built-ins or platform objects.
pub const RESERVED_SLUGS: &[&str] = &[
    "default", "new", "edit", "settings", "api", "admin", "system", "internal", "traefik",
    "registry", "kubeify", "kube",
];

/// Why a name was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NameError {
    /// Empty input.
    #[error("Enter a name.")]
    Empty,
    /// Too long.
    #[error("This name has {len} characters. Shorten it to {max} or fewer.")]
    TooLong {
        /// Actual length.
        len: usize,
        /// Maximum.
        max: usize,
    },
    /// Invalid slug character.
    #[error("Remove “{0}”. Use only lowercase letters, numbers and hyphens.")]
    InvalidChar(char),
    /// Slug starts with something other than a letter.
    #[error("Start the name with a lowercase letter.")]
    BadStart,
    /// Slug ends with a hyphen.
    #[error("End the name with a letter or number.")]
    BadEnd,
    /// Slug contains `--`.
    #[error("Use only one hyphen at a time.")]
    DoubleHyphen,
    /// Reserved slug.
    #[error("Kubeify reserves “{0}”. Choose another name.")]
    Reserved(String),
    /// Display name contains a control character.
    #[error("Remove control characters from the name.")]
    ControlChar,
}

impl ValidationFailure for NameError {
    fn code(&self) -> &'static str {
        match self {
            Self::Empty => "name_empty",
            Self::TooLong { .. } => "name_too_long",
            Self::InvalidChar(_) => "name_invalid_char",
            Self::BadStart => "name_bad_start",
            Self::BadEnd => "name_bad_end",
            Self::DoubleHyphen => "name_double_hyphen",
            Self::Reserved(_) => "name_reserved",
            Self::ControlChar => "name_control_char",
        }
    }
}

/// A validated slug.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Slug(String);

impl Slug {
    /// Validates `s` as a slug (no normalization: input must already be
    /// lowercase, so what users type is exactly what is stored).
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let first = s.chars().next().ok_or(NameError::Empty)?;
        let len = s.chars().count();
        if len > MAX_SLUG_LEN {
            return Err(NameError::TooLong {
                len,
                max: MAX_SLUG_LEN,
            });
        }
        if let Some(c) = s
            .chars()
            .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-'))
        {
            return Err(NameError::InvalidChar(c));
        }
        if !first.is_ascii_lowercase() {
            return Err(NameError::BadStart);
        }
        if s.ends_with('-') {
            return Err(NameError::BadEnd);
        }
        if s.contains("--") {
            return Err(NameError::DoubleHyphen);
        }
        if RESERVED_SLUGS.contains(&s) || s.starts_with("kube-") || s.starts_with("kubeify") {
            return Err(NameError::Reserved(s.to_owned()));
        }
        Ok(Self(s.to_owned()))
    }

    /// Derives a slug suggestion from a display name (`"My API v2"` →
    /// `"my-api-v2"`). Returns `None` if nothing usable remains or the result
    /// is reserved; callers then ask the user for a slug.
    #[must_use]
    pub fn suggest(display: &str) -> Option<Self> {
        let mut out = String::new();
        for c in display.chars() {
            if c.is_ascii_alphanumeric() {
                out.push(c.to_ascii_lowercase());
            } else if !out.is_empty() && !out.ends_with('-') {
                out.push('-');
            }
        }
        let trimmed: &str = out.trim_start_matches(|c: char| c.is_ascii_digit() || c == '-');
        let mut s: String = trimmed.chars().take(MAX_SLUG_LEN).collect();
        while s.ends_with('-') {
            s.pop();
        }
        Self::parse(&s).ok()
    }

    /// The slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Slug {
    type Err = NameError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for Slug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Slug {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A validated, trimmed human-readable name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DisplayName(String);

impl DisplayName {
    /// Trims and validates.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let t = s.trim();
        if t.is_empty() {
            return Err(NameError::Empty);
        }
        let len = t.chars().count();
        if len > MAX_DISPLAY_NAME_LEN {
            return Err(NameError::TooLong {
                len,
                max: MAX_DISPLAY_NAME_LEN,
            });
        }
        if t.chars().any(char::is_control) {
            return Err(NameError::ControlChar);
        }
        Ok(Self(t.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for DisplayName {
    type Err = NameError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for DisplayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for DisplayName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_table() {
        let max = format!("a{}", "b".repeat(MAX_SLUG_LEN - 1));
        for s in [
            "a",
            "web",
            "my-app",
            "api-v2",
            "a1",
            "x-1-y",
            "kubernetes",
            max.as_str(),
        ] {
            assert_eq!(Slug::parse(s).unwrap().as_str(), s);
        }
        let too_long = "a".repeat(MAX_SLUG_LEN + 1);
        let bad: &[(&str, &str)] = &[
            ("", "name_empty"),
            (&too_long, "name_too_long"),
            ("My-App", "name_invalid_char"),
            ("my_app", "name_invalid_char"),
            ("my.app", "name_invalid_char"),
            ("my app", "name_invalid_char"),
            ("app/1", "name_invalid_char"),
            ("é", "name_invalid_char"),
            ("1app", "name_bad_start"),
            ("-app", "name_bad_start"),
            ("app-", "name_bad_end"),
            ("my--app", "name_double_hyphen"),
            ("default", "name_reserved"),
            ("kube-system", "name_reserved"),
            ("kubeify-web", "name_reserved"),
            ("api", "name_reserved"),
        ];
        for (s, code) in bad {
            assert_eq!(Slug::parse(s).unwrap_err().code(), *code, "{s:?}");
        }
    }

    #[test]
    fn slug_suggestions() {
        let cases: &[(&str, Option<&str>)] = &[
            ("My API v2", Some("my-api-v2")),
            ("  Hello,   World!  ", Some("hello-world")),
            ("2048 Game", Some("game")),
            ("Ünïcode Shop", Some("n-code-shop")),
            ("!!!", None),
            ("Default", None),
        ];
        for (input, want) in cases {
            assert_eq!(
                Slug::suggest(input).as_ref().map(Slug::as_str),
                *want,
                "{input:?}"
            );
        }
        let long = Slug::suggest(&"word ".repeat(30)).unwrap();
        assert!(long.as_str().len() <= MAX_SLUG_LEN);
        assert!(!long.as_str().ends_with('-'));
    }

    #[test]
    fn display_name_table() {
        assert_eq!(DisplayName::parse("  My App  ").unwrap().as_str(), "My App");
        assert_eq!(DisplayName::parse("Café ☕").unwrap().as_str(), "Café ☕");
        assert!(DisplayName::parse(&"é".repeat(100)).is_ok());
        let bad: &[(&str, &str)] = &[
            ("", "name_empty"),
            ("   ", "name_empty"),
            ("a\nb", "name_control_char"),
            ("a\u{7}b", "name_control_char"),
        ];
        for (s, code) in bad {
            assert_eq!(DisplayName::parse(s).unwrap_err().code(), *code, "{s:?}");
        }
        assert_eq!(
            DisplayName::parse(&"x".repeat(101)).unwrap_err().code(),
            "name_too_long"
        );
    }
}
