//! Environment variable names.
//!
//! # Policy
//!
//! Names must match `[A-Za-z_][A-Za-z0-9_]*` (the POSIX shell identifier
//! rule), be at most [`MAX_ENV_NAME_LEN`] bytes, and are case-sensitive. This
//! is stricter than Docker (anything without `=`) and Kubernetes (which also
//! allows `-` and `.`), so every accepted name works in both runtimes and in
//! `sh` scripts such as pre/post-deploy commands.
//!
//! The `KUBEIFY_` prefix is reserved for platform-injected variables; use
//! [`EnvVarName::parse_user`] for user-supplied names to reject it.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::ValidationFailure;

/// Maximum accepted name length.
pub const MAX_ENV_NAME_LEN: usize = 255;
/// Prefix reserved for variables Kubeify injects itself.
pub const RESERVED_PREFIX: &str = "KUBEIFY_";

/// Why an environment variable name was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EnvVarNameError {
    /// Empty input.
    #[error("Enter a variable name.")]
    Empty,
    /// Too long.
    #[error("This variable name has {0} characters. Shorten it to 255 or fewer.")]
    TooLong(usize),
    /// Starts with a digit.
    #[error("Start the variable name with a letter or underscore.")]
    LeadingDigit,
    /// Invalid character.
    #[error("Remove “{0}” from the variable name. Use only letters, numbers and underscores.")]
    InvalidChar(char),
    /// Uses the reserved prefix.
    #[error("Kubeify reserves names starting with KUBEIFY_. Choose another variable name.")]
    Reserved,
}

impl ValidationFailure for EnvVarNameError {
    fn code(&self) -> &'static str {
        match self {
            Self::Empty => "env_name_empty",
            Self::TooLong(_) => "env_name_too_long",
            Self::LeadingDigit => "env_name_leading_digit",
            Self::InvalidChar(_) => "env_name_invalid_char",
            Self::Reserved => "env_name_reserved",
        }
    }
}

/// A validated environment variable name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct EnvVarName(String);

impl EnvVarName {
    /// Validates any syntactically correct name (including reserved ones).
    pub fn parse(s: &str) -> Result<Self, EnvVarNameError> {
        let first = s.chars().next().ok_or(EnvVarNameError::Empty)?;
        if s.len() > MAX_ENV_NAME_LEN {
            return Err(EnvVarNameError::TooLong(s.len()));
        }
        if first.is_ascii_digit() {
            return Err(EnvVarNameError::LeadingDigit);
        }
        if let Some(c) = s
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '_'))
        {
            return Err(EnvVarNameError::InvalidChar(c));
        }
        Ok(Self(s.to_owned()))
    }

    /// Validates a user-supplied name, additionally rejecting `KUBEIFY_*`
    /// (case-insensitively).
    pub fn parse_user(s: &str) -> Result<Self, EnvVarNameError> {
        let name = Self::parse(s)?;
        if name.is_reserved() {
            return Err(EnvVarNameError::Reserved);
        }
        Ok(name)
    }

    /// Whether the name uses the platform-reserved prefix.
    #[must_use]
    pub fn is_reserved(&self) -> bool {
        self.0.len() >= RESERVED_PREFIX.len()
            && self.0[..RESERVED_PREFIX.len()].eq_ignore_ascii_case(RESERVED_PREFIX)
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for EnvVarName {
    type Err = EnvVarNameError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_user(s)
    }
}

impl fmt::Display for EnvVarName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Deserialization uses the user-facing rules (reserved prefix rejected).
impl<'de> Deserialize<'de> for EnvVarName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        let ok = [
            "A",
            "_",
            "PATH",
            "database_url",
            "X1",
            "_PRIVATE_2",
            "KUBEIFYX",
            &"A".repeat(255),
        ];
        for s in ok {
            assert_eq!(EnvVarName::parse_user(s).unwrap().as_str(), s);
        }
        let bad: &[(&str, &str)] = &[
            ("", "env_name_empty"),
            ("1ABC", "env_name_leading_digit"),
            ("MY-VAR", "env_name_invalid_char"),
            ("MY.VAR", "env_name_invalid_char"),
            ("MY VAR", "env_name_invalid_char"),
            ("A=B", "env_name_invalid_char"),
            ("ÄPFEL", "env_name_invalid_char"),
            ("KUBEIFY_TOKEN", "env_name_reserved"),
            ("kubeify_token", "env_name_reserved"),
            ("KUBEIFY_", "env_name_reserved"),
        ];
        for (s, code) in bad {
            assert_eq!(
                EnvVarName::parse_user(s).unwrap_err().code(),
                *code,
                "{s:?}"
            );
        }
        assert_eq!(
            EnvVarName::parse(&"A".repeat(256)).unwrap_err().code(),
            "env_name_too_long"
        );
        // Platform code may create reserved names.
        assert!(EnvVarName::parse("KUBEIFY_APP_ID").unwrap().is_reserved());
    }
}
