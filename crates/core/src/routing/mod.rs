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
//! - [`middleware`]: named, reusable middlewares (forward auth, basic auth,
//!   allowlists, headers, rate limits, redirects) attached to domains.
//! - [`forward`]: route from any server — which other servers' names an
//!   edge forwards over the mesh, and to whom.
//! - [`cloudflare_ips`]: Cloudflare's edge address ranges (built-in
//!   fallback of the list the control plane refreshes daily) and the
//!   checks every list must pass.
//! - [`origin`]: origin protection behind Cloudflare (trusted ranges, the
//!   Cloudflare-only firewall, exposure).

pub mod cloudflare_ips;
pub mod forward;
pub mod middleware;
pub mod model;
pub mod names;
pub mod origin;
pub mod traefik;

pub use middleware::{MiddlewareConfig, MiddlewareKind};
pub use model::{
    ControlPlaneRouting, DomainAccess, DomainConfig, Forwarding, HttpRoute, MeshIngress, RateLimit,
    ServerRouting, TailscaleIngress, Upstream, UpstreamScheme, WwwRedirect,
};
