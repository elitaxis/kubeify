//! Leader-only server health work (role [`super::ROLE`]).
//!
//! Exactly one control-plane instance runs it at a time; every operation is
//! idempotent, so a brief overlap after a partition is harmless:
//!
//! - every 15 s: forget instances whose heartbeat stopped, mark servers
//!   whose stream holder is gone or that stopped heartbeating `offline`
//!   (recording a server event), fail/expire commands nobody can finish
//!   (including ones whose agent stream ended and that the agent did not
//!   re-attach within [`super::COMMAND_DETACH_GRACE`]);
//! - every 10 min: apply retention to health samples, server events,
//!   finished commands and old join tokens;
//! - every hour (and on taking the role): record `cert_expiring` events for
//!   node certificates that should have been renewed already, and renew the
//!   intermediate CA ahead of its expiry.

use std::time::Duration;

use kubeify_db::Leadership;
use kubeify_db::servers as db;
use time::OffsetDateTime;

use super::AgentHub;
use super::commands::NoticeKind;

fn ago(d: Duration) -> OffsetDateTime {
    OffsetDateTime::now_utc() - time::Duration::try_from(d).unwrap_or(time::Duration::ZERO)
}

/// Runs until leadership is lost.
pub async fn leader_loop(hub: AgentHub, leadership: Leadership) {
    tracing::info!(term = leadership.term(), "agents leader: starting");
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u64 = 0;
    loop {
        tokio::select! {
            () = leadership.lost() => break,
            _ = tick.tick() => {}
        }
        sweep(&hub).await;
        super::mesh::rotation::tick(&hub).await;
        if n.is_multiple_of(40) {
            retention(&hub).await;
        }
        if n.is_multiple_of(240) {
            certificates(&hub).await;
        }
        n = n.wrapping_add(1);
    }
    tracing::info!(term = leadership.term(), "agents leader: stopping");
}

/// Stale instances, stale sessions, expired commands.
pub async fn sweep(hub: &AgentHub) {
    let pool = hub.pool();
    let live_since = ago(super::INSTANCE_STALE_AFTER);
    match db::purge_stale_instances(pool, ago(super::INSTANCE_STALE_AFTER * 2)).await {
        Ok(gone) if !gone.is_empty() => {
            tracing::info!(
                count = gone.len(),
                "forgot control-plane instances that stopped heartbeating"
            );
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "cannot purge stale instances"),
    }
    let cutoff = ago(hub.config().heartbeat_interval * 3 + Duration::from_secs(5));
    match db::mark_stale_offline(pool, cutoff, live_since).await {
        Ok(servers) => {
            for (id, name) in servers {
                tracing::info!(server = %id, %name, "server offline (no heartbeat)");
                let _ = db::insert_event(
                    pool,
                    id,
                    "offline",
                    "no heartbeat from the agent (or its control-plane instance stopped)",
                    Some(hub.instance_id()),
                )
                .await;
            }
        }
        Err(e) => tracing::warn!(error = %e, "cannot mark stale servers offline"),
    }
    match db::expire_commands(
        pool,
        time::Duration::seconds(30),
        time::Duration::try_from(super::COMMAND_DETACH_GRACE).unwrap_or(time::Duration::MINUTE),
        live_since,
    )
    .await
    {
        Ok(ids) => {
            for id in ids {
                hub.announce(id, NoticeKind::Finished).await;
            }
        }
        Err(e) => tracing::warn!(error = %e, "cannot expire agent commands"),
    }
}

async fn retention(hub: &AgentHub) {
    let pool = hub.pool();
    let before = ago(hub.config().metrics_retention);
    let r = async {
        let m = db::prune_metrics(pool, before).await?;
        let e = db::prune_events(pool, before).await?;
        let c = db::prune_commands(pool, before).await?;
        let t = db::purge_join_tokens(pool, ago(Duration::from_secs(7 * 86_400))).await?;
        Ok::<_, kubeify_db::DbError>((m, e, c, t))
    }
    .await;
    match r {
        Ok((m, e, c, t)) if m + e + c + t > 0 => tracing::info!(
            metrics = m,
            events = e,
            commands = c,
            join_tokens = t,
            "applied server history retention"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "server history retention failed"),
    }
}

async fn certificates(hub: &AgentHub) {
    let pool = hub.pool();
    let warn_before = OffsetDateTime::now_utc()
        + time::Duration::try_from(hub.config().cert_expiry_warning).unwrap_or(time::Duration::DAY);
    match db::certificates_expiring(pool, warn_before).await {
        Ok(list) => {
            for (id, name, not_after) in list {
                let recent = db::last_event_at(pool, id, "cert_expiring")
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|t| t > ago(Duration::from_secs(86_400)));
                if recent {
                    continue;
                }
                tracing::warn!(server = %id, %name, %not_after, "node certificate expires soon");
                let _ = db::insert_event(
                    pool,
                    id,
                    "cert_expiring",
                    &format!(
                        "the agent's certificate expires at {not_after} and was not renewed; \
                         check that the agent is running and can reach the control plane"
                    ),
                    Some(hub.instance_id()),
                )
                .await;
            }
        }
        Err(e) => tracing::warn!(error = %e, "cannot check certificate expiry"),
    }
    match hub.ca().rotate_if_due().await {
        Ok(true) => tracing::info!("renewed the intermediate CA certificate"),
        Ok(false) => {}
        Err(e) => tracing::error!(error = %e, "cannot renew the intermediate CA certificate"),
    }
}
