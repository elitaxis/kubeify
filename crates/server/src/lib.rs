//! Kubeify control plane (`kubeify-server`).
//!
//! - [`config`]: layered configuration (defaults → TOML → `KUBEIFY_*` env).
//! - [`telemetry`]: JSON/pretty logs and optional OTLP trace export.
//! - [`http`]: axum router and middleware (request IDs, tracing, metrics,
//!   timeouts, body limits, compression, panic catching, rate limiting).
//! - [`api`]: `/api/v1` handlers and the generated OpenAPI document.
//! - [`error`]: RFC 9457 problem+json mapping of `kubeify_core` errors.
//! - [`jobs`], [`events`], [`maintenance`]: job handlers, job event
//!   fan-out, and the leader-elected maintenance singleton.
//! - [`server`]: start-up and graceful shutdown.
//! - [`healthcheck`]: the `kubeify-server healthcheck` readiness probe.
//! - [`actor`]: the [`actor::Caller`] extractor (who is calling; the hand-off
//!   point for authentication) and request metadata.
//! - [`audit`]: the audited-mutation guard and audit helpers.
//! - [`auth`]: authentication: sessions, API tokens, passwords, TOTP,
//!   passkeys, OAuth/OIDC, first-admin setup, lockout, admin reset.
//! - [`secrets`]: envelope encryption (master key → data keys → secrets).
//! - [`mcp`]: the Model Context Protocol endpoint (`POST /api/mcp`): the
//!   authenticated REST API as tools for AI assistants.
//! - [`mail`]: mail providers (SMTP, Resend), templates and the send job.
//! - [`tenancy`]: first-owner bootstrap, invite acceptance, purges.
//! - [`ca`]: the internal Kubeify CA (root, intermediate, node and listener
//!   certificates).
//! - [`agents`]: enrollment, the agent mTLS control channel, command
//!   routing across instances, server health.
//! - [`ops`]: operations: container logs, terminals, volume files,
//!   one-click databases, scheduled jobs.
//! - [`selfbackup`]: Kubeify self-backups (control-plane database, sealed
//!   master key) and the server side of `kubeify restore`.
//! - [`notify`]: notifications (Phase 9): the event outbox, channels
//!   (email, Slack, Discord, Telegram, signed webhooks), routing rules,
//!   personal settings and delivery with retries.
//! - [`cloudflare`]: Cloudflare connections (n76): the API client, token
//!   and permission checks, DNS-01 through a connection, Cloudflare's edge
//!   address ranges.
//! - [`k8s`]: Kubernetes mode: renderer, reconciler (server-side apply),
//!   rollout strategies, override patches, pod operations.

// Panic isolation (CatchPanicLayer for HTTP handlers, per-task isolation in
// the job worker) needs unwinding; with `panic = "abort"` one panicking
// handler would take down the whole control plane.
#[cfg(panic = "abort")]
compile_error!(
    "kubeify-server must be built with panic = \"unwind\" (see [profile.release] in the \
     workspace Cargo.toml)"
);

pub mod actor;
pub mod agents;
pub mod api;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod build_info;
pub mod ca;
pub mod certs;
pub mod cloudflare;
pub mod clusters;
pub mod config;
pub mod deploy;
pub mod error;
pub mod events;
pub mod github;
pub mod healthcheck;
pub mod hostmaint;
pub mod http;
pub mod jobs;
pub mod k8s;
pub mod kms;
pub mod kube_access;
pub mod mail;
pub mod maintenance;
pub mod mcp;
pub mod metrics;
pub mod notify;
pub mod ops;
pub mod outbound;
pub mod public_url;
pub mod routing;
pub mod secrets;
pub mod selfbackup;
pub mod selfupdate;
pub mod server;
pub mod state;
pub mod tailscale;
pub mod telemetry;
pub mod tenancy;
pub mod vulnscan;
pub mod wake;

// The `test-auth` feature lets integration tests authenticate with a plain
// header. It must never end up in a shipped binary: refuse optimized builds.
#[cfg(all(feature = "test-auth", not(debug_assertions)))]
compile_error!(
    "the `test-auth` feature is for integration tests only and cannot be built with \
     optimizations (release); it would let any client pick its identity"
);

pub use server::{RunningServer, Server, ServerError};

#[cfg(test)]
mod tests {
    /// CI builds the release profile only when tagging, so guard the profile
    /// setting itself (the `compile_error!` above guards actual builds).
    #[test]
    fn release_profile_unwinds_on_panic() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
        let manifest: toml::Table = std::fs::read_to_string(path).unwrap().parse().unwrap();
        let profiles = manifest["profile"].as_table().unwrap();
        for (name, profile) in profiles {
            let panic = profile.get("panic").and_then(toml::Value::as_str);
            assert_ne!(
                panic,
                Some("abort"),
                "[profile.{name}] must not use panic = \"abort\" (kubeify-server needs unwinding)"
            );
        }
    }
}
