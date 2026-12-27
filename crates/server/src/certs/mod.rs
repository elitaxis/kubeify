//! Public TLS certificates (Phase 5, D12): the control plane runs ACME,
//! stores certificates encrypted and distributes them to every Traefik
//! that routes their names. Traefik's own ACME is never used.
//!
//! ```text
//!  routing ── set_routed_hosts(server, target, names) ──▶ tls_routed_hosts ─┐ NOTIFY kubeify_certs
//!  k8s reconciler ── set_cluster_routed_hosts(cluster, names) ──▶ tls_cluster_routed_hosts ─┤
//!    (provisioned clusters: HTTP-01 through the cluster's Traefik; delivered
//!     as TLS Secrets by the renderer, not by the distribution below)
//!                                                                            ▼
//!  `certs` leader (reconcile, every certs.reconcile_interval and on NOTIFY)
//!    ├─ names without a usable certificate ─▶ ACME certificate row (auto) ─▶ cert.issue job
//!    │    HTTP-01 waits until the name's servers confirmed the routing revision
//!    │    that serves it (their edge routers load it; routing NOTIFYs on confirm)
//!    ├─ renewals due (renew_before_days, jittered) ───────────────────────▶ cert.issue job
//!    ├─ expiry alerts (21/7/3/1 days) ─▶ audit `certificate.expiring` (Activity, Phase 9)
//!    ├─ public databases (hourly, and on their domain's certificate) ─▶ database.tls job
//!    │    (`ops::database_tls`: renew without a deploy, live reload or redeploy)
//!    └─ desired set per (server, Traefik) changed ─▶ revision + 1 ─▶ cert.distribute job
//!                                                                       │ sealed ApplyCertificates
//!  cert.issue (any instance):                                           ▼
//!    order ─ HTTP-01: token in Postgres, answered by any instance at     agent writes files 0400,
//!    │       /.well-known/acme-challenge/{token} (routed by Traefik)     swaps the TLS dynamic file
//!    ├─ DNS-01: provider TXT, wait for every authoritative server
//!    └─ fresh key + CSR ─▶ finalize ─▶ chain ─▶ key encrypted, material stored
//! ```
//!
//! - **Accounts**: one ACME account per instance and directory URL, key
//!   encrypted with the instance data key (`acme_accounts`).
//! - **Ownership**: org certificates (and DNS providers) serve and are
//!   managed by that org only; instance certificates (panel domain,
//!   instance-wide wildcards) serve every org.
//! - **Unlinked names**: the page a name nothing is linked to gets has a
//!   certificate too, within limits of its own ([`unlinked`], n92).
//! - **Rate limits**: failures back off exponentially from 10 minutes to a
//!   day (an hour at least after `rateLimited`); "renew now" is limited to
//!   once a minute per certificate.

pub mod acme;
pub mod alerts;
pub mod dns;
pub mod hosts;
pub mod http01;
pub mod issue;
pub mod pem;
pub mod reconcile;
pub mod select;
pub mod status;
pub mod unlinked;

use std::sync::Arc;
use std::time::Duration;

use kubeify_db::queue::JobRegistry;
use kubeify_db::{DbError, LeaderConfig, LeaderElection};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use hosts::{EdgeTarget, RoutedHost, set_cluster_routed_hosts, set_routed_hosts};

use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

/// Leader role of the certificate reconciler.
pub const ROLE: &str = "certs";

/// Registers the certificate job handlers.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    registry.register(Instrumented::new(
        issue::IssueHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        unlinked::IssuePageHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        reconcile::DistributeHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        crate::ops::database_tls::RenewHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Starts the leader-elected reconciler.
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    let s = state.clone();
    vec![
        election,
        tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| reconcile::run(s.clone(), leadership),
        )),
    ]
}
