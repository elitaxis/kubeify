//! Docker-mode deployments: the pure parts (no I/O).
//!
//! - [`spec`]: resource kinds, sources (`image`, `dockerfile`, `git`,
//!   `compose`), the workload spec and its validation.
//! - [`build`]: Git URLs and refs, SSH host keys (trust on first use),
//!   build settings and build server choice, log scrubbing, registry
//!   garbage collection.
//! - [`compose`]: Docker Compose stacks parsed into per-service workloads
//!   with a strict allowlist and the runtime policy check.
//! - [`vars`]: environment variables — reference syntax
//!   (`${{ NAME }}`, `${{ environment.NAME }}`, `${{ shared.GROUP.NAME }}`,
//!   `${{ RESOURCE.NAME }}`), layering, resolution with cycle detection and
//!   secret propagation.
//! - [`dotenv`]: `.env` import/export.
//! - [`exposure`]: who can reach a resource (a domain, a published port,
//!   the host's network, or only its environment).
//! - `context` (feature `context`): uploaded build contexts (`kubeify
//!   build`, n88) and their extraction policy.
//! - [`state`]: the deployment state machine, triggers and stages.
//! - [`policy`]: the runtime policy check run before any workload starts.
//! - [`ports`]: host port allocation rules.
//! - [`placement`]: automatic server selection (D11).
//! - [`kubernetes`]: Kubernetes-mode settings (rollout strategies,
//!   autoscaling, scheduling, storage) and canary step logic.
//! - [`naming`]: Docker object names and labels shared by the control plane
//!   and the agent.

pub mod build;
pub mod build_cache;
pub mod compose;
#[cfg(feature = "context")]
pub mod context;
pub mod dotenv;
pub mod exposure;
pub mod kubernetes;
pub mod multiarch;
pub mod naming;
pub mod origin;
pub mod placement;
pub mod policy;
pub mod ports;
pub mod railpack;
pub mod spec;
pub mod state;
pub mod system_images;
pub mod vars;

pub use origin::{DeployOrigin, OriginKind};
pub use policy::{RuntimePolicy, Violation};
pub use spec::{ResourceKind, ResourceSpec, Source};
pub use state::{BUILD_ONLY_KEY, DeploymentState, Stage, StageState, Trigger};
