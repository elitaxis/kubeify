//! Top-level error taxonomy.
//!
//! Every failure that can cross the API boundary is an [`Error`]. Each variant
//! has a stable machine-readable [`ErrorCode`] that the server maps to an
//! RFC 9457 `application/problem+json` body:
//!
//! | problem+json member | source                                        |
//! |---------------------|-----------------------------------------------|
//! | `type`              | `https://kubeify.dev/problems/{code}`         |
//! | `title`             | [`ErrorCode::title`]                          |
//! | `status`            | [`ErrorCode::http_status`]                    |
//! | `detail`            | [`Error::public_message`] (never internals)   |
//! | `code` (extension)  | [`ErrorCode::as_str`]                         |
//! | `errors` (ext.)     | [`Error::field_errors`] for `invalid_input`   |
//!
//! Codes are part of the public API contract: never rename or reuse one.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Convenience alias for results using the Kubeify [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Stable machine-readable error codes. Serialized as `snake_case`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ErrorCode {
    /// One or more input fields failed validation.
    InvalidInput,
    /// The target entity does not exist (or the caller may not know it exists).
    NotFound,
    /// An entity with the same unique key already exists.
    AlreadyExists,
    /// The request conflicts with the current state (e.g. concurrent edit).
    Conflict,
    /// No valid credentials were presented.
    Unauthenticated,
    /// Credentials are valid but lack the required permission.
    PermissionDenied,
    /// A runtime/deploy policy rejected the request (names the violated rule).
    PolicyViolation,
    /// A precondition (e.g. freeze window, required approval) is not met.
    PreconditionFailed,
    /// Too many requests; retry later.
    RateLimited,
    /// The operation was cancelled.
    Cancelled,
    /// The operation did not finish in time.
    Timeout,
    /// A dependency (database, agent, registry) is temporarily unavailable.
    Unavailable,
    /// An unexpected internal error. Details are logged, never returned.
    Internal,
}

impl ErrorCode {
    /// Every code, for exhaustive tests and documentation generation.
    pub const ALL: &'static [Self] = &[
        Self::InvalidInput,
        Self::NotFound,
        Self::AlreadyExists,
        Self::Conflict,
        Self::Unauthenticated,
        Self::PermissionDenied,
        Self::PolicyViolation,
        Self::PreconditionFailed,
        Self::RateLimited,
        Self::Cancelled,
        Self::Timeout,
        Self::Unavailable,
        Self::Internal,
    ];

    /// The stable `snake_case` code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::Conflict => "conflict",
            Self::Unauthenticated => "unauthenticated",
            Self::PermissionDenied => "permission_denied",
            Self::PolicyViolation => "policy_violation",
            Self::PreconditionFailed => "precondition_failed",
            Self::RateLimited => "rate_limited",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
        }
    }

    /// The HTTP status code the API uses for this error.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidInput => 422,
            Self::NotFound => 404,
            Self::AlreadyExists | Self::Conflict => 409,
            Self::Unauthenticated => 401,
            Self::PermissionDenied | Self::PolicyViolation => 403,
            Self::PreconditionFailed => 412,
            Self::RateLimited => 429,
            // 499 is non-standard; cancellation surfaces as a conflict with state.
            Self::Cancelled => 409,
            Self::Timeout => 504,
            Self::Unavailable => 503,
            Self::Internal => 500,
        }
    }

    /// Short, human-readable, non-specific summary (problem+json `title`).
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::InvalidInput => "Check your entries",
            Self::NotFound => "Not found",
            Self::AlreadyExists => "Already exists",
            Self::Conflict => "Conflict",
            Self::Unauthenticated => "Sign in required",
            Self::PermissionDenied => "Permission denied",
            Self::PolicyViolation => "Blocked by safety rules",
            Self::PreconditionFailed => "Action required",
            Self::RateLimited => "Too many requests",
            Self::Cancelled => "Cancelled",
            Self::Timeout => "Timed out",
            Self::Unavailable => "Temporarily unavailable",
            Self::Internal => "Kubeify error",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Implemented by every validator error so it can be reported per field.
pub trait ValidationFailure: std::error::Error {
    /// Stable machine code for this specific failure (e.g. `"domain_label_too_long"`).
    fn code(&self) -> &'static str;
}

/// A single field-level validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    /// JSON-pointer-ish path of the offending field (e.g. `"domains/0"`).
    pub field: String,
    /// Stable machine code of the failure.
    pub code: String,
    /// Human-readable explanation, safe to show to end users.
    pub message: String,
}

impl FieldError {
    /// Builds a field error from any validator error.
    pub fn new(field: impl Into<String>, err: &impl ValidationFailure) -> Self {
        Self {
            field: field.into(),
            code: err.code().to_owned(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

/// The Kubeify top-level error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// One or more fields failed validation.
    #[error("Check these fields: {}", join_fields(.0))]
    InvalidInput(Vec<FieldError>),

    /// Entity not found.
    #[error("Kubeify couldn’t find this {kind}.")]
    NotFound {
        /// Entity kind, e.g. `"project"`.
        kind: &'static str,
        /// The identifier that was looked up.
        id: String,
    },

    /// Unique key collision.
    #[error("A {kind} named “{key}” already exists. Choose another name.")]
    AlreadyExists {
        /// Entity kind.
        kind: &'static str,
        /// The colliding key (name, slug, domain...).
        key: String,
    },

    /// Request conflicts with current state.
    #[error("{0}")]
    Conflict(String),

    /// Missing or invalid credentials.
    #[error("Sign in to continue.")]
    Unauthenticated,

    /// Caller lacks a permission.
    #[error("You need the “{permission}” permission.")]
    PermissionDenied {
        /// The permission string that was required, e.g. `"deploy:create"`.
        permission: String,
    },

    /// A runtime/deploy policy blocked the request.
    #[error("Safety rule “{rule}” blocked this change. {message}")]
    PolicyViolation {
        /// Stable identifier of the violated rule, e.g. `"block_privileged"`.
        rule: String,
        /// What was violated, in plain language.
        message: String,
    },

    /// A precondition is not met.
    #[error("{0}")]
    PreconditionFailed(String),

    /// Rate limited.
    #[error("Too many requests. Try again later.")]
    RateLimited {
        /// Seconds after which the client may retry, if known.
        retry_after_secs: Option<u64>,
    },

    /// Operation cancelled.
    #[error("This action was cancelled.")]
    Cancelled,

    /// Operation timed out.
    #[error("This action took too long. Try again.")]
    Timeout,

    /// A dependency is unavailable.
    #[error("Kubeify can’t do this right now. Details: {0}")]
    Unavailable(String),

    /// Unexpected internal failure. The source is logged, never exposed.
    #[error("internal error")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
}

fn join_fields(errors: &[FieldError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

impl Error {
    /// The stable machine code of this error.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidInput(_) => ErrorCode::InvalidInput,
            Self::NotFound { .. } => ErrorCode::NotFound,
            Self::AlreadyExists { .. } => ErrorCode::AlreadyExists,
            Self::Conflict(_) => ErrorCode::Conflict,
            Self::Unauthenticated => ErrorCode::Unauthenticated,
            Self::PermissionDenied { .. } => ErrorCode::PermissionDenied,
            Self::PolicyViolation { .. } => ErrorCode::PolicyViolation,
            Self::PreconditionFailed(_) => ErrorCode::PreconditionFailed,
            Self::RateLimited { .. } => ErrorCode::RateLimited,
            Self::Cancelled => ErrorCode::Cancelled,
            Self::Timeout => ErrorCode::Timeout,
            Self::Unavailable(_) => ErrorCode::Unavailable,
            Self::Internal(_) => ErrorCode::Internal,
        }
    }

    /// A message safe to return to API clients (problem+json `detail`).
    ///
    /// Internal errors are replaced by a generic message so implementation
    /// details, SQL or secrets never leak.
    #[must_use]
    pub fn public_message(&self) -> String {
        match self {
            Self::Internal(_) => {
                "Kubeify ran into a problem and recorded the error. Try again.".to_owned()
            }
            other => other.to_string(),
        }
    }

    /// Field errors, if this is an [`Error::InvalidInput`].
    #[must_use]
    pub fn field_errors(&self) -> &[FieldError] {
        match self {
            Self::InvalidInput(errors) => errors,
            _ => &[],
        }
    }

    /// Shorthand for a single-field validation error.
    pub fn invalid(field: impl Into<String>, err: &impl ValidationFailure) -> Self {
        Self::InvalidInput(vec![FieldError::new(field, err)])
    }

    /// Wraps any error as [`Error::Internal`].
    pub fn internal(err: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Internal(Box::new(err))
    }
}

/// Accumulates field errors so a request can report every problem at once.
#[derive(Debug, Default)]
pub struct Validator {
    errors: Vec<FieldError>,
}

impl Validator {
    /// Creates an empty accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the error of `result` (if any) under `field` and returns the
    /// success value.
    pub fn check<T, E: ValidationFailure>(
        &mut self,
        field: impl Into<String>,
        result: std::result::Result<T, E>,
    ) -> Option<T> {
        match result {
            Ok(v) => Some(v),
            Err(e) => {
                self.errors.push(FieldError::new(field, &e));
                None
            }
        }
    }

    /// Returns `Ok(())` if nothing failed, otherwise [`Error::InvalidInput`].
    pub fn finish(self) -> Result<()> {
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidInput(self.errors))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::port::{PortError, parse_port};

    #[test]
    fn codes_are_unique_and_snake_case() {
        let mut seen = std::collections::HashSet::new();
        for code in ErrorCode::ALL {
            let s = code.as_str();
            assert!(seen.insert(s), "duplicate code {s}");
            assert!(s.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
            let json = serde_json::to_string(code).unwrap();
            assert_eq!(json, format!("\"{s}\""));
            assert!((400..600).contains(&code.http_status()));
        }
    }

    #[test]
    fn internal_errors_do_not_leak() {
        let err = Error::internal(std::io::Error::other("password=hunter2"));
        assert_eq!(err.code(), ErrorCode::Internal);
        assert!(!err.public_message().contains("hunter2"));
    }

    #[test]
    fn validator_accumulates() {
        let mut v = Validator::new();
        assert_eq!(v.check("a", parse_port("80")).map(|p| p.get()), Some(80));
        assert!(v.check("b", parse_port("0")).is_none());
        assert!(v.check("c", parse_port("x")).is_none());
        let err = v.finish().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidInput);
        let fields: Vec<_> = err
            .field_errors()
            .iter()
            .map(|f| f.field.as_str())
            .collect();
        assert_eq!(fields, ["b", "c"]);
        assert_eq!(err.field_errors()[0].code, PortError::Zero.code());
    }
}
