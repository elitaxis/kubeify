//! The GitHub App integration (Phase 4, spec §5 "Sources" 1).
//!
//! ```text
//!  org admin (provider:manage)
//!    └─ manifest flow ─▶ GitHub creates the app ─▶ code ─▶ conversion: app ID, slug,
//!       private key, webhook secret, client secret (encrypted, org data key)
//!  GitHub ─▶ POST /api/v1/github/webhooks/{app}   (public; HMAC-SHA256 verified,
//!            deduplicated by delivery ID, recorded, job queued)
//!  job github.webhook
//!    ├─ installation / installation_repositories ─▶ installations + repository cache
//!    ├─ push to a resource's branch (auto deploy, no [skip deploy]) ─▶ deploy::ops::start
//!    └─ pull_request opened/synchronize/closed ─▶ preview environment ─▶ deploy::ops::start
//!  builds: clone over HTTPS with an installation token scoped to the repository
//!  reporter loop ─▶ commit statuses (pending/success/failure/error), PR comments,
//!                   preview TTL, retention
//!  vulnerability scans leader ─▶ pull requests or issues for the high and critical
//!                   image findings of opted-in repositories
//! ```
//!
//! Every deploy goes through the shared entry point
//! ([`crate::deploy::ops::start`]) with a
//! [`kubeify_core::deploy::DeployOrigin`], so deploy controls (approvals,
//! freeze windows, allowed sources, policies, quotas) apply.

pub mod app;
pub mod client;
pub mod events;
pub mod hook;
pub mod preview;
pub(crate) mod remediation;
pub(crate) mod remediation_delivery;
pub mod report;
pub mod runners;
pub mod source;
pub mod trigger;
pub mod webhook;

use std::sync::Arc;

use kubeify_db::DbError;
use kubeify_db::queue::JobRegistry;

use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

/// Registers the `github.webhook` job handler.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    registry.register(Instrumented::new(
        webhook::WebhookHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        trigger::DeployLaterHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}
