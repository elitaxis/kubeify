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

// Panic isolation (CatchPanicLayer for HTTP handlers, per-task isolation in
// the job worker) needs unwinding; with `panic = "abort"` one panicking
// handler would take down the whole control plane.
#[cfg(panic = "abort")]
compile_error!(
    "kubeify-server must be built with panic = \"unwind\" (see [profile.release] in the \
     workspace Cargo.toml)"
);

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
