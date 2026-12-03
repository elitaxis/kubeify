//! Kubeify Postgres layer.
//!
//! - [`pool`]: [`PgPool`](sqlx::PgPool) construction from explicit config.
//! - [`migrate`]: embedded migrations, run under an advisory lock.
//! - [`queue`]: the durable job queue (enqueue, workers, retries, leases,
//!   cancellation, progress).
//! - [`leader`]: advisory-lock leader election for singleton work.
//! - [`lock`]: advisory lock keys shared by the above.
//! - [`tenancy`]: users, orgs, projects, environments, roles, memberships,
//!   invites and instance settings.
//! - [`auth`]: authentication: sessions, passwords, second factors,
//!   sign-in providers, API tokens, throttling.
//! - [`audit`]: the append-only audit log; [`activity`]: the project
//!   activity feed read from it, release summaries, the control route.
//! - [`keys`]: wrapped data encryption keys; [`mail`]: mail provider row.
//! - [`servers`]: the internal CA's certificates, servers, join tokens,
//!   control-plane instances, agent commands, health history and events.
//! - [`deploy`]: resources, file mounts, variables and shared groups,
//!   deployments and their logs, host port allocations.
//! - [`deploy_controls`]: environment approval settings and allowed sources,
//!   freeze windows, runtime policies, quotas, deployment requests.
//! - [`builds`]: Git credentials, pinned SSH host keys, build results,
//!   compose port allocations, the managed registry, org registry settings.
//! - `testing` (feature `testing`): throwaway databases for integration tests.
//!
//! All queries are compile-time checked (`sqlx::query!`). Offline query data
//! lives in the workspace `.sqlx/` directory; see `docs/migrations.md`.

pub mod activity;
pub mod audit;
pub mod auth;
pub mod builds;
pub mod certs;
pub mod deploy;
pub mod deploy_controls;
pub mod error;
pub mod github;
pub mod keys;
pub mod leader;
pub mod lock;
pub mod mail;
pub mod mesh;
pub mod migrate;
pub mod ops;
pub mod pool;
pub mod queue;
pub mod routing;
pub mod servers;
pub mod tenancy;
#[cfg(feature = "testing")]
pub mod testing;

pub use error::DbError;
pub use leader::{LeaderConfig, LeaderElection, LeaderHandle, Leadership};
pub use lock::LockKey;
pub use migrate::run_migrations;
pub use pool::{DbConfig, connect};
pub use sqlx::PgPool;
