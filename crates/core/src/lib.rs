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
//! - [`cluster`]: Kubernetes clusters (Phase 6): the pinned k3s catalogue,
//!   node configuration, kubeconfig validation, upgrade and drain planning.
//! - [`dbrole`]: the control plane's least-privilege database role.
//! - [`deploy`]: Docker-mode deployments (resource spec and validation,
//!   environment variable references, `.env`, the deployment state machine,
//!   runtime policies, port allocation, placement).
//! - [`pgtls`]: how well a `postgres://` URL protects the connection
//!   (`sslmode` against public/private hosts).
//! - [`registration`]: who may create an account.
//! - [`routing`]: domains, redirects, middlewares and the Traefik dynamic
//!   configuration generated per server (Phase 5).
//! - [`secret`]: secret value types that never print or serialize.
//! - [`join_token`]: the server join token format (CA fingerprint pin,
//!   join address, single-use secret) shared by the control plane, the CLI
//!   and the agent.
//! - [`mesh`]: the private mesh (overlay allocation, WireGuard peer lists,
//!   key rotation staging, Tailscale settings).
//! - [`node`]: node identity naming (certificate URI SANs, TLS server names)
//!   and server labels.
//! - [`validate`]: input validators for every user-supplied field kind
//!   (domains, ports, cron, env var names, image references, names/slugs).

pub mod authz;
pub mod cluster;
pub mod dbrole;
pub mod deploy;
pub mod error;
pub mod hostmaint;
pub mod id;
pub mod join_token;
pub mod mesh;
pub mod node;
pub mod ops;
pub mod pgtls;
pub mod registration;
pub mod routing;
pub mod secret;
pub mod selfbackup;
pub mod validate;
pub mod vulnscan;

pub use error::{Error, ErrorCode, FieldError, Result};
pub use id::{
    AgentCommandId, ApiTokenId, AuditEventId, AuthProviderId, CaCertificateId, DataKeyId,
    DeploymentId, EnvironmentId, IdentityId, InstanceId, InviteId, JobId, JoinTokenId,
    MembershipId, OrgId, PasskeyId, ProjectId, ResourceId, RoleId, ServerId, SessionId, UserId,
    VariableGroupId, VariableId,
};
pub use secret::{SecretBytes, SecretString};
