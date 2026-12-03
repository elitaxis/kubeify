//! HTTP routing (Phase 5): domains, redirects, middlewares and the
//! Traefik dynamic configuration Kubeify generates for every server.
//!
//! ```text
//!   control plane                                  agent (per server)
//!   domains + settings ──▶ ServerRouting (JSON) ──▶ kubeify-edge
//!     (model)                (EdgeApplyRouting,       routers/middlewares  (traefik::edge_routing)
//!                             sealed, revision)       services per resource (traefik::http_services,
//!                                                       backends = current replicas)
//!                                                    control-plane Traefik (traefik::control_plane)
//! ```
//!
//! - [`model`]: what a domain is (hostname, path prefix, target port,
//!   redirects, headers, basic auth, IP allowlist, rate limit) and its
//!   validation; the per-server [`model::ServerRouting`] document the agent
//!   receives.
//! - [`traefik`]: pure rendering of Traefik dynamic configuration (JSON,
//!   which Traefik reads as YAML) with the router priority scheme.
//! - [`names`]: generated hostnames (wildcard bases, sslip.io-style names).

pub mod model;
pub mod names;
pub mod traefik;

pub use model::{
    ControlPlaneRouting, DomainConfig, HttpRoute, RateLimit, ServerRouting, WwwRedirect,
};
