//! Cloudflare (decision n76): connections and the API client later phases
//! build on.
//!
//! ```text
//!   Settings → Cloudflare ──token──▶ connection (sealed token, zones,
//!                                      capabilities per zone, status)
//!                                        │
//!        ┌───────────────────────────────┼─────────────────────────┐
//!        ▼                               ▼                         ▼
//!   DNS-01 (certs::acme)         leader `cloudflare`          later phases:
//!   names in its zones           daily re-check, alerts,      DNS records,
//!                                /ips refresh (ranges)        Origin CA, rules,
//!                                                             custom hostnames
//! ```
//!
//! - [`client`]: the API client (paginated, size-capped, retries on 429,
//!   typed errors).
//! - [`check`]: what a token may do per zone (non-destructive probes).
//! - [`connections`]: sealing, checks, notifications.
//! - [`ranges`]: Cloudflare's edge address ranges (fetched daily, built-in
//!   fallback).
//! - [`dns01`]: the DNS-01 provider backed by a connection.
//! - [`dns`], [`plan`]: managed DNS records, per-host SSL rules and
//!   Authenticated Origin Pulls (decision n78; leader `cloudflare_dns`).
//! - [`proxied`]: which names Cloudflare proxies (routing and
//!   certificates read it).
//! - [`origin_ca`]: Cloudflare Origin CA certificates (n78).
//! - [`aop`]: Authenticated Origin Pulls with Kubeify's own client
//!   certificate per host name (n78).
//! - [`evidence`]: whether names Kubeify does not manage resolve only to
//!   Cloudflare (the Cloudflare-only firewall's `auto`, n77).
//! - [`setup`]: the pre-filled "create token" links.
//! - [`saas`]: customer domains through Cloudflare for SaaS (n79) and
//!   their sync job.

pub mod aop;
pub mod audit;
pub mod check;
pub mod client;
pub mod connections;
pub mod dns;
pub mod dns01;
pub mod evidence;
pub mod origin_ca;
pub mod plan;
pub mod proxied;
pub mod ranges;
pub mod saas;
pub mod setup;

use std::time::Duration;

use kubeify_db::{LeaderConfig, LeaderElection, Leadership};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::state::AppState;

pub use client::{CfError, Client};

/// Leader role of the re-checks and the ranges refresh.
pub const ROLE: &str = "cloudflare";
/// How often the leader looks for due work.
const TICK: Duration = Duration::from_secs(300);

/// Starts the leader-elected loop and this instance's ranges listener.
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let mut tasks = Vec::new();
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    tasks.push(election);
    // Every instance: follow changes of the stored ranges.
    tasks.push(tokio::spawn(ranges::listen(state.clone(), stop.clone())));
    let s = state.clone();
    tasks.push(tokio::spawn(kubeify_db::leader::run_singleton(
        leader,
        stop.clone(),
        move |leadership| run(s.clone(), leadership),
    )));
    tasks.extend(dns::start(state, stop));
    tasks.extend(saas::start(state, stop));
    tasks
}

/// One pass: refresh the ranges when due, re-check due connections.
pub async fn pass(state: &AppState) {
    if ranges::refresh_due(state).await
        && let Err(e) = ranges::refresh(state).await
    {
        tracing::warn!(error = %e, "cannot fetch Cloudflare's address ranges; keeping the last list");
    }
    if let Err(e) = connections::recheck_due(state).await {
        tracing::warn!(error = %e, "Cloudflare connection checks failed");
    }
}

async fn run(state: AppState, leadership: Leadership) {
    tracing::info!(term = leadership.term(), "cloudflare leader: starting");
    loop {
        tokio::select! {
            () = leadership.lost() => break,
            () = pass(&state) => {}
        }
        tokio::select! {
            () = leadership.lost() => break,
            () = tokio::time::sleep(TICK) => {}
        }
    }
    tracing::info!(term = leadership.term(), "cloudflare leader: stopped");
}
