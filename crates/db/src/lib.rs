//! Kubeify Postgres layer.
//!
//! - [`pool`]: [`PgPool`](sqlx::PgPool) construction from explicit config.
//! - [`migrate`]: embedded migrations, run under an advisory lock.
//! - [`queue`]: the durable job queue (enqueue, workers, retries, leases,
//!   cancellation, progress).
//! - [`leader`]: advisory-lock leader election for singleton work (one
//!   session per instance for all roles).
//! - [`listen`]: one shared `LISTEN` connection per process, fanned out to
//!   in-process subscribers.
//! - [`lock`]: advisory lock keys shared by the above.
//! - [`tenancy`]: users, orgs, projects, environments, roles, memberships,
//!   invites and instance settings.
//! - [`auth`]: authentication: sessions, passwords, second factors,
//!   sign-in providers, API tokens, throttling.
//! - [`oauth_server`]: apps connected through OAuth and their tokens.
//! - [`audit`]: the append-only audit log; [`activity`]: the project
//!   activity feed read from it, release summaries, the control route.
//! - [`keys`]: wrapped data encryption keys; [`mail`]: mail provider row.
//! - [`servers`]: the internal CA's certificates, servers, join tokens,
//!   control-plane instances, agent commands, health history and events.
//! - [`deploy`]: resources, file mounts, variables and shared groups,
//!   deployments and their logs, host port allocations.
//! - [`deploy_controls`]: environment approval settings and allowed sources,
//!   freeze windows, runtime policies, quotas, deployment requests.
//! - [`clusters`]: Kubernetes clusters (Phase 6): clusters, nodes,
//!   operations, events, the environment ↔ cluster binding.
//! - [`k8s`]: Kubernetes-mode workloads (Phase 6): applied state, observed
//!   status, override patches.
//! - [`notify`]: notifications (Phase 9): channels, routing rules,
//!   personal settings, the event outbox and the delivery log.
//! - [`builds`]: Git credentials, pinned SSH host keys, build results,
//!   compose port allocations, the managed registry, org registry settings.
//! - [`cloudflare`]: Cloudflare connections (API tokens, zones, capability
//!   checks) and Cloudflare's edge address ranges.
//! - `testing` (feature `testing`): throwaway databases for integration tests.
//!
//! All queries are compile-time checked (`sqlx::query!`). Offline query data
//! lives in the workspace `.sqlx/` directory; see `docs/migrations.md`.

pub mod activity;
pub mod attention;
pub mod audit;
pub mod auth;
pub mod backups;
pub mod build_capacity;
pub mod build_contexts;
pub mod build_insights;
pub mod builds;
pub mod certs;
pub mod chat;
pub mod cloudflare;
pub mod cloudflare_dns;
pub mod cluster_registry;
pub mod clusters;
pub mod custom_hostnames;
pub mod dedication;
pub mod deploy;
pub mod deploy_controls;
pub mod error;
pub mod github;
pub mod github_runner_analytics;
pub mod github_runner_jobs;
pub mod github_runners;
pub mod hostmaint;
pub mod image_updates;
pub mod job_owner;
pub mod k8s;
pub mod keys;
pub mod leader;
pub mod listen;
pub mod lock;
pub mod mail;
pub mod master_key;
pub mod mesh;
pub mod middlewares;
pub mod migrate;
pub mod notify;
pub mod oauth_server;
pub mod ops;
pub mod pool;
pub mod queue;
pub mod routing;
pub mod self_backup;
pub mod self_update;
pub mod servers;
pub mod tailscale;
pub mod tenancy;
#[cfg(feature = "testing")]
pub mod testing;
pub mod vulnscan;

pub use error::DbError;
pub use leader::{LeaderConfig, LeaderElection, LeaderHandle, Leadership};
pub use lock::LockKey;
pub use migrate::{MigrationScope, run_migrations, run_migrations_scoped};
pub use pool::{DbConfig, connect};
pub use sqlx::PgPool;
