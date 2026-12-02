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

pub mod api;
pub mod build_info;
pub mod config;
pub mod error;
pub mod events;
pub mod healthcheck;
pub mod http;
pub mod jobs;
pub mod maintenance;
pub mod metrics;
pub mod server;
pub mod state;
pub mod telemetry;

pub use server::{RunningServer, Server, ServerError};
