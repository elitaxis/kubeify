//! Kubeify shared domain foundation.
//!
//! This crate is pure: it performs no I/O, spawns no tasks and reads no
//! configuration. It holds the vocabulary every other crate speaks:
//!
//! - [`id`]: typed UUIDv7 identifiers (`JobId`, `OrgId`, ...).
//! - [`error`]: the top-level error taxonomy with stable machine codes that the
//!   API layer maps to RFC 9457 `application/problem+json` responses.
//! - [`validate`]: input validators for every user-supplied field kind
//!   (domains, ports, cron, env var names, image references, names/slugs).

pub mod error;
pub mod id;
pub mod validate;

pub use error::{Error, ErrorCode, FieldError, Result};
pub use id::{
    DeploymentId, EnvironmentId, InstanceId, JobId, OrgId, ProjectId, ResourceId, ServerId, UserId,
};
