//! The host-maintenance leader: starts waiting runs (maintenance windows,
//! one server at a time per group by default), detects updates
//! periodically, raises `disk.low` and drops old prune plans.

use std::collections::HashMap;
use std::time::Duration;

use kubeify_core::ServerId;
use kubeify_db::Leadership;
use kubeify_db::hostmaint as db;
use kubeify_db::queue::{EnqueueOptions, JobQueue};
use serde_json::json;
use time::OffsetDateTime;

use super::run::GuardedHostUpdateJob;
use super::{effective_windows, events, membership, scan, weekly, window};
use crate::state::AppState;

/// How often waiting runs are looked at (a run requested or finished on
/// any instance wakes the leader at once, [`crate::wake`]).
pub const TICK: Duration = Duration::from_secs(60);
/// How often updates are detected.
const DETECT_EVERY: Duration = Duration::from_secs(60);
/// How often disk alerts and plan cleanup run.
const DISK_EVERY: Duration = Duration::from_secs(300);

fn scheduler_wake() -> &'static tokio::sync::Notify {
    static W: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    W.get_or_init(tokio::sync::Notify::new)
}

/// Wakes this instance's leader (a run was requested or ended).
pub fn wake() {
    scheduler_wake().notify_one();
}

/// Runs until leadership is lost.
pub async fn run(state: AppState, leadership: Leadership) {
    tracing::info!(
        term = leadership.term(),
        "host maintenance leader: starting"
    );
    let mut last_detect: Option<tokio::time::Instant> = None;
    let mut last_disk: Option<tokio::time::Instant> = None;
    let mut last_auto: Option<tokio::time::Instant> = None;
    loop {
        // Automatic security updates whose window is open (n70).
        if last_auto.is_none_or(|t| t.elapsed() >= TICK) {
            last_auto = Some(tokio::time::Instant::now());
            super::auto::tick(&state, OffsetDateTime::now_utc()).await;
        }
        if let Err(e) = dispatch(&state, OffsetDateTime::now_utc()).await {
            tracing::warn!(error = %e, "host maintenance: dispatching runs failed");
        }
        // Every minute: detections; every 5 minutes: disk and cleanup.
        if last_detect.is_none_or(|t| t.elapsed() >= DETECT_EVERY) {
            last_detect = Some(tokio::time::Instant::now());
            detect_due(&state).await;
        }
        if last_disk.is_none_or(|t| t.elapsed() >= DISK_EVERY) {
            last_disk = Some(tokio::time::Instant::now());
            disk_alerts(&state).await;
            let _ = db::prune_old_plans(
                &state.pool,
                OffsetDateTime::now_utc() - time::Duration::days(1),
            )
            .await;
        }
        tokio::select! {
            () = leadership.lost() => break,
            () = scheduler_wake().notified() => {}
            () = tokio::time::sleep(TICK) => {}
        }
    }
    tracing::info!(
        term = leadership.term(),
        "host maintenance leader: stopping"
    );
}

/// Moves waiting runs along: window runs wait for their window; runs
/// whose turn it is start when their group has a free slot.
///
/// # Errors
///
/// Database errors.
pub async fn dispatch(state: &AppState, now: OffsetDateTime) -> Result<(), kubeify_core::Error> {
    let waiting = db::waiting_runs(&state.pool).await?;
    if waiting.is_empty() {
        return Ok(());
    }
    let policy = db::policy(&state.pool).await?;
    let concurrency = i64::from(policy.concurrency.max(1));
    let mut running: HashMap<String, i64> = db::running_per_group(&state.pool)
        .await?
        .into_iter()
        .collect();
    for r in waiting {
        let automatic = super::auto::is_automatic(&r);
        // An automatic run goes ahead only while its policy still selects
        // it and the window it was planned for is open (Sol R1 #1): one
        // that waited past its window or whose policy changed is cancelled
        // with the reason, and a fresh one is planned when it applies.
        if automatic
            && let super::auto::Revalidation::Stop(code, why) =
                super::auto::revalidate(state, &r, now).await?
        {
            let mut steps: Vec<super::run::Step> =
                serde_json::from_value(r.steps.clone()).unwrap_or_default();
            super::auto::invalidate(state, &r, &mut steps, code, &why).await?;
            continue;
        }
        if r.timing == "window" {
            let m = membership(state, ServerId::from_uuid(r.server_id)).await?;
            let (stored, _) = effective_windows(state, r.server_id, m.cluster_id).await?;
            let ws = weekly(&stored);
            // Automatic runs only ever wait as `queued_guarded`, which an
            // older leader does not start (Sol R3 B4).
            let (queued, scheduled) = if automatic {
                (super::auto::QUEUED_GUARDED, super::auto::QUEUED_GUARDED)
            } else {
                ("queued", "scheduled")
            };
            match window::open_at(&ws, now) {
                Some((start, end)) => {
                    if r.state != queued || r.window_start != Some(start) {
                        db::set_waiting(&state.pool, r.id, queued, Some(start), Some(end)).await?;
                    }
                }
                None => {
                    // Closed (or no window configured): wait for the next.
                    let next = window::next_after(&ws, now);
                    let (s, e) = next.map_or((None, None), |(s, e)| (Some(s), Some(e)));
                    if r.state != scheduled || r.window_start != s {
                        db::set_waiting(&state.pool, r.id, scheduled, s, e).await?;
                    }
                    continue;
                }
            }
        }
        let used = running.get(&r.group_key).copied().unwrap_or(0);
        if used >= concurrency {
            continue;
        }
        if start_run(state, r.id, ServerId::from_uuid(r.server_id)).await? {
            *running.entry(r.group_key.clone()).or_default() += 1;
        }
    }
    Ok(())
}

/// Queues the job of a run and marks it running (atomically). The job is
/// `host_update.guarded`, a kind control planes before the guarded updates
/// never claim (they would send the agent commands without the runtime
/// refusal and the write deadline; Sol R2 #1).
async fn start_run(
    state: &AppState,
    run: uuid::Uuid,
    server: ServerId,
) -> Result<bool, kubeify_core::Error> {
    let queue = JobQueue::new(state.pool.clone());
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    // The queued update already prevents new reservations. Serialize
    // with a concurrent reservation, then check in a fresh snapshot so
    // an update or reboot cannot interrupt workers on the server.
    kubeify_db::servers::lock_server(&mut tx, server).await?;
    if kubeify_db::github_runners::get(&mut *tx, server)
        .await?
        .is_some_and(|r| r.active > 0)
    {
        return Ok(false);
    }
    let job = queue
        .enqueue_in(
            &mut tx,
            &GuardedHostUpdateJob { run_id: run },
            EnqueueOptions::new().idempotency_key(format!("host_update:{run}")),
        )
        .await?;
    if !db::start_run(&mut *tx, run, job.id().as_uuid()).await? {
        return Ok(false);
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(true)
}

/// Detects updates on servers whose last detection is too old.
async fn detect_due(state: &AppState) {
    let Ok(policy) = db::policy(&state.pool).await else {
        return;
    };
    let before = OffsetDateTime::now_utc()
        - time::Duration::minutes(i64::from(policy.detect_interval_minutes));
    let due = match db::servers_due_scan(&state.pool, before, 4).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "host maintenance: cannot list servers to detect");
            return;
        }
    };
    for id in due {
        let state = state.clone();
        tokio::spawn(async move {
            let Ok(Some(server)) =
                kubeify_db::servers::get_server(&state.pool, ServerId::from_uuid(id)).await
            else {
                return;
            };
            if let Err(e) = scan::detect(&state, &server, true, "host_maintenance").await {
                tracing::info!(server = %id, error = %e, "update detection failed");
            }
        });
    }
}

/// `disk.low` for servers whose root filesystem is short of space (at
/// most once a day per server while it lasts).
async fn disk_alerts(state: &AppState) {
    let Ok(policy) = db::policy(&state.pool).await else {
        return;
    };
    let Ok(latest) = kubeify_db::servers::latest_metrics(&state.pool).await else {
        return;
    };
    for m in latest {
        if m.disk_total_bytes <= 0 {
            continue;
        }
        #[allow(clippy::cast_precision_loss)]
        let free = m.disk_available_bytes as f64 * 100.0 / m.disk_total_bytes as f64;
        let id = m.server_id.as_uuid();
        if free >= f64::from(policy.disk_low_percent) {
            let _ = db::clear_alert(&state.pool, id, "disk.low").await;
            continue;
        }
        let since = OffsetDateTime::now_utc() - time::Duration::days(1);
        if !db::raise_alert(&state.pool, id, "disk.low", since)
            .await
            .unwrap_or(false)
        {
            continue;
        }
        let name = kubeify_db::servers::get_server(&state.pool, m.server_id)
            .await
            .ok()
            .flatten()
            .map(|s| s.name)
            .unwrap_or_default();
        events::record(
            state,
            "disk.low",
            id,
            &name,
            json!({
                "free_percent": (free * 10.0).round() / 10.0,
                "available_bytes": m.disk_available_bytes,
                "total_bytes": m.disk_total_bytes,
                "docker_reclaimable_bytes": m.docker_reclaimable_bytes,
                "threshold_percent": policy.disk_low_percent,
            }),
        )
        .await;
    }
}
