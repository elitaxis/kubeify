//! Kubeify shared domain foundation.
//!
//! This crate is pure: it performs no I/O, spawns no tasks and reads no
//! configuration. It holds the vocabulary every other crate speaks:
//!
//! - [`id`]: typed UUIDv7 identifiers (`JobId`, `OrgId`, ...).
//! - [`error`]: the top-level error taxonomy with stable machine codes that the
//!   API layer maps to RFC 9457 `application/problem+json` responses.
//! - [`authz`]: permissions, built-in and custom roles, scopes, the
//!   [`authz::Actor`] and the central policy function [`authz::authorize`].
//! - [`registration`]: who may create an account.
//! - [`secret`]: secret value types that never print or serialize.
//! - [`validate`]: input validators for every user-supplied field kind
//!   (domains, ports, cron, env var names, image references, names/slugs).

pub mod authz;
pub mod error;
pub mod id;
pub mod registration;
pub mod secret;
pub mod validate;

pub use error::{Error, ErrorCode, FieldError, Result};
pub use id::{
    ApiTokenId, AuditEventId, AuthProviderId, DataKeyId, DeploymentId, EnvironmentId, IdentityId,
    InstanceId, InviteId, JobId, MembershipId, OrgId, PasskeyId, ProjectId, ResourceId, RoleId,
    ServerId, SessionId, UserId,
};
pub use secret::{SecretBytes, SecretString};
