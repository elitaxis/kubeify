//! Leader-only server health work (role [`super::ROLE`]).
//!
//! Exactly one control-plane instance runs it at a time; every operation is
//! idempotent, so a brief overlap after a partition is harmless:
//!
//! - every 30 s ([`SWEEP_INTERVAL`]): mark servers
//!   whose stream holder is gone or that stopped heartbeating `offline`
//!   (recording a server event), fail/expire commands nobody can finish
//!   (including ones whose agent stream ended and that the agent did not
//!   re-attach within [`super::COMMAND_DETACH_GRACE`]);
//! - every minute: forget instances whose heartbeat stopped (liveness is
//!   judged by the heartbeat's age, so this is housekeeping only); remove
//!   servers that enrolled but never connected within
//!   `agent.pending_expiry` (address released, certificate revoked,
//!   `pending_expired` event);
//! - every 10 min: apply retention to health samples, server events,
//!   finished commands and old join tokens;
//! - every hour (and on taking the role): record `cert_expiring` events for
//!   node certificates that should have been renewed already, and renew the
//!   intermediate CA ahead of its expiry; report servers and clusters
//!   dedicated to one org that other orgs still use
//!   ([`crate::deploy::dedication::audit_conflicts`]).

use std::time::Duration;

use kubeify_db::Leadership;
use kubeify_db::servers as db;
use time::OffsetDateTime;

use super::AgentHub;
use super::commands::NoticeKind;
use crate::audit::{AuditEntry, AuditTarget};

fn ago(d: Duration) -> OffsetDateTime {
    OffsetDateTime::now_utc() - time::Duration::try_from(d).unwrap_or(time::Duration::ZERO)
}

/// Period of the leader's sweep.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Runs until leadership is lost.
pub async fn leader_loop(hub: AgentHub, leadership: Leadership) {
    tracing::info!(term = leadership.term(), "agents leader: starting");
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u64 = 0;
    loop {
        tokio::select! {
            () = leadership.lost() => break,
            _ = tick.tick() => {}
        }
        sweep_servers(&hub).await;
        super::mesh::rotation::tick(&hub).await;
        // Every minute.
        if n.is_multiple_of(2) {
            purge_instances(&hub).await;
            expire_pending(&hub).await;
        }
        // Every 10 minutes.
        if n.is_multiple_of(20) {
            retention(&hub).await;
        }
        // Every hour.
        if n.is_multiple_of(120) {
            certificates(&hub).await;
            dedication_conflicts(&hub).await;
        }
        n = n.wrapping_add(1);
    }
    tracing::info!(term = leadership.term(), "agents leader: stopping");
}

/// Stale sessions and expired commands (every [`SWEEP_INTERVAL`]).
pub async fn sweep(hub: &AgentHub) {
    sweep_servers(hub).await;
    purge_instances(hub).await;
}

/// Forgets instances whose heartbeat stopped long ago (housekeeping only:
/// liveness is judged by `heartbeat_at`, not by the row existing).
async fn purge_instances(hub: &AgentHub) {
    match db::purge_stale_instances(hub.pool(), ago(super::INSTANCE_STALE_AFTER * 2)).await {
        Ok(gone) if !gone.is_empty() => {
            tracing::info!(
                count = gone.len(),
                "forgot control-plane instances that stopped heartbeating"
            );
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "cannot purge stale instances"),
    }
}

/// Stale sessions, offline announcements, expired commands.
async fn sweep_servers(hub: &AgentHub) {
    let pool = hub.pool();
    let live_since = ago(super::INSTANCE_STALE_AFTER);
    let cutoff = ago(super::stale_after(hub.config().heartbeat_interval));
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
    // Phase 9: `server.offline` once a server has stayed offline as long.
    crate::notify::sources::announce_offline_servers(
        pool,
        hub.config().heartbeat_interval * 3 + Duration::from_secs(5),
    )
    .await;
    match db::expire_commands(
        pool,
        time::Duration::seconds(30),
        time::Duration::try_from(super::COMMAND_DETACH_GRACE).unwrap_or(time::Duration::MINUTE),
        live_since,
        time::Duration::try_from(hub.config().write_hold).unwrap_or(time::Duration::MAX),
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

/// Removes servers that enrolled more than `agent.pending_expiry` ago and
/// never connected: their mesh address is released and their certificate
/// revoked, like a removal by an admin. Returns how many.
pub async fn expire_pending(hub: &AgentHub) -> usize {
    let pool = hub.pool();
    let before = ago(hub.config().pending_expiry);
    let stale = match db::stale_pending_servers(pool, before, 100).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cannot list pending servers");
            return 0;
        }
    };
    let mut n = 0;
    for (id, name) in stale {
        let r = async {
            let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
            // Still pending (it may have connected meanwhile)?
            let Some(s) = db::lock_server(&mut tx, id).await? else {
                return Ok(false);
            };
            if s.status != db::ServerStatus::Pending || s.removed_at.is_some() {
                return Ok(false);
            }
            db::mark_removed(&mut tx, id, None).await?;
            if let Err(e) = hub.mesh().on_remove(&mut tx, id).await {
                return Err(kubeify_db::DbError::Decode(e.to_string()));
            }
            let hours = hub.config().pending_expiry.as_secs() / 3600;
            db::insert_event(
                &mut *tx,
                id,
                "pending_expired",
                &format!(
                    "removed: it enrolled but its agent never connected within {} (its mesh \
                     address is released and its certificate revoked); create a new join \
                     token to add it again",
                    if hours >= 1 {
                        format!("{hours} h")
                    } else {
                        format!("{} min", hub.config().pending_expiry.as_secs() / 60)
                    }
                ),
                Some(hub.instance_id()),
            )
            .await?;
            db::notify(&mut *tx, db::CHANNEL_SERVERS, &id.to_string()).await?;
            crate::audit::record_system(
                &mut tx,
                AuditEntry::new(
                    "server.pending_expired",
                    AuditTarget::instance("server", Some(id.to_string()), name.clone()),
                )
                .metadata(serde_json::json!({
                    "enrolled_at": s.enrolled_at.unix_timestamp(),
                    "certificate_serial": s.cert_serial,
                })),
            )
            .await?;
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            Ok::<bool, kubeify_db::DbError>(true)
        }
        .await;
        match r {
            Ok(true) => {
                tracing::info!(server = %id, %name, "removed a server that never connected");
                hub.revoke(id);
                n += 1;
            }
            Ok(false) => {}
            Err(e) => tracing::warn!(server = %id, error = %e, "cannot expire a pending server"),
        }
    }
    n
}

/// Placements that contradict a dedication (see
/// [`crate::deploy::dedication::audit_conflicts`]).
pub async fn dedication_conflicts(hub: &AgentHub) {
    match crate::deploy::dedication::audit_conflicts(hub.pool(), Some(hub.instance_id())).await {
        Ok(0) => {}
        Ok(n) => tracing::warn!(
            targets = n,
            "dedicated servers or clusters are used by other orgs; their deploys there are refused"
        ),
        Err(e) => tracing::warn!(error = %e, "cannot check dedications against placements"),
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
