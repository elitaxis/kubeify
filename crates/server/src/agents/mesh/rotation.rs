//! WireGuard key rotation, driven by the `agents` leader (one node at a
//! time; see [`kubeify_core::mesh`] for the three stages).
//!
//! Each leader tick (15 s) advances at most one stage:
//!
//! 1. A node is due (`mesh_settings.rotation_interval_secs` since its last
//!    key change, or an administrator asked): send it `PrepareMeshKey`
//!    (routed like any command); the node generates a new key pair and
//!    returns only the public key. Stage `prepared` is recorded and pushed:
//!    peers add the new key without allowed IPs.
//! 2. Once every online node applied that revision (or after
//!    [`STAGE_TIMEOUT`]): stage `committed` — the node switches to the new
//!    key and peers route its address to it.
//! 3. Once every online node applied that (or after the timeout): done —
//!    the old key disappears everywhere and the node deletes it.
//!
//! Offline nodes are not waited for: they receive the full current
//! assignment in `Welcome` when they reconnect.

use std::collections::HashMap;
use std::time::Duration;

use kubeify_core::ServerId;
use kubeify_core::mesh::{self as core_mesh, PublicKey, RotationStage};
use kubeify_db::mesh as db;

use super::super::AgentHub;
use super::super::commands::{AgentCommand, CommandOutput, DispatchOptions};
use super::wireguard::nodes_of;

/// Longest wait for nodes to apply a stage before moving on.
pub const STAGE_TIMEOUT: Duration = Duration::from_secs(90);

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// One leader tick. Errors are logged; the next tick retries.
pub async fn tick(hub: &AgentHub) {
    if let Err(e) = step(hub).await {
        tracing::warn!(error = %e, "mesh key rotation step failed");
    }
}

async fn step(hub: &AgentHub) -> Result<(), super::MeshError> {
    let Some(wg) = hub.mesh().wireguard() else {
        return Ok(());
    };
    let pool = hub.pool();
    let Some(settings) = db::settings(pool).await? else {
        return Ok(());
    };
    let members = db::members(pool, "wireguard").await?;
    let nodes = nodes_of(&members);
    let applied: HashMap<ServerId, i64> = db::applied_revisions(pool).await?.into_iter().collect();
    let now = now_unix();

    // A rotation in progress: advance it.
    if let Some((m, n)) = nodes.iter().find(|(_, n)| n.rotation.is_some()) {
        let target = i64::try_from(n.rotation_revision.unwrap_or(0)).unwrap_or(0);
        let everyone = nodes
            .iter()
            .filter(|(o, _)| o.online)
            .all(|(o, _)| applied.get(&o.server_id).copied().unwrap_or(0) >= target);
        let waited = now.saturating_sub(n.rotation_stage_at.unwrap_or(0))
            >= i64::try_from(STAGE_TIMEOUT.as_secs()).unwrap_or(90);
        if !(everyone || waited) {
            return Ok(());
        }
        if !everyone {
            tracing::warn!(server = %m.server_id, "mesh rotation: not every node confirmed the stage in time; continuing");
        }
        let server = m.server_id;
        let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
        let current = db::settings(&mut *tx).await?.map_or(0, |s| s.revision);
        let next_rev = u64::try_from(current + 1).unwrap_or(0);
        let stage = n.rotation;
        let bumped = wg
            .update_node(&mut tx, server, |s| {
                let node = &mut s.node;
                match stage {
                    Some(RotationStage::Prepared) => {
                        node.rotation = Some(RotationStage::Committed);
                        node.rotation_revision = Some(next_rev);
                        node.rotation_stage_at = Some(now);
                    }
                    Some(RotationStage::Committed) => {
                        if let Some(k) = node.next_public_key.take() {
                            node.public_key = Some(k);
                        }
                        node.rotation = None;
                        node.rotation_revision = None;
                        node.rotation_stage_at = None;
                        node.last_rotated_at = Some(now);
                        node.key_since = Some(now);
                    }
                    None => return false,
                }
                true
            })
            .await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        if bumped.is_some() {
            let what = match stage {
                Some(RotationStage::Prepared) => "committed (the node now uses its new key)",
                _ => "finished (the old key is gone)",
            };
            tracing::info!(server = %server, "mesh key rotation {what}");
            if stage == Some(RotationStage::Committed) {
                let _ = kubeify_db::servers::insert_event(
                    pool,
                    server,
                    "mesh_key_rotated",
                    "WireGuard key rotated",
                    Some(hub.instance_id()),
                )
                .await;
            }
        }
        return Ok(());
    }

    // Nothing in progress: start the next due node (online ones only).
    let interval = settings.rotation_interval_secs;
    let Some((m, _)) = nodes
        .iter()
        .find(|(m, n)| m.online && core_mesh::rotation_due(n, now, interval))
    else {
        return Ok(());
    };
    let server = m.server_id;
    tracing::info!(server = %server, "mesh key rotation: preparing a new key on the node");
    let out = hub
        .run(
            server,
            &AgentCommand::PrepareMeshKey,
            &DispatchOptions {
                deliver_within: Duration::from_secs(30),
                timeout: Some(Duration::from_secs(60)),
                idempotency_key: None,
                requested_by: "system:mesh-rotation".to_owned(),
            },
        )
        .await
        .map_err(|e| super::MeshError::Node(e.to_string()))?;
    let Some(CommandOutput::MeshStatus(status)) = out.output else {
        return Err(super::MeshError::Node(format!(
            "the node did not prepare a key: {}",
            out.error_message.unwrap_or_default()
        )));
    };
    let Some(next) = PublicKey::from_slice(&status.pending_public_key) else {
        return Err(super::MeshError::Node(
            "the node returned no pending key".to_owned(),
        ));
    };
    let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
    // Under the settings lock: the prepared key must not be any other
    // node's current or prepared key (it would take over that node's
    // overlay route once committed).
    let current = db::lock_settings(&mut tx).await?.map_or(0, |s| s.revision);
    if let Err(e) = wg.ensure_unique_key(&mut tx, server, next).await {
        drop(tx);
        if let super::MeshError::DuplicateKey { owner } = &e {
            tracing::error!(server = %server, %owner,
                "mesh key rotation: the node prepared a key another server holds; refused");
            refuse_rotation(hub, server, *owner, now).await;
        }
        return Err(e);
    }
    let next_rev = u64::try_from(current + 1).unwrap_or(0);
    wg.update_node(&mut tx, server, |s| {
        let node = &mut s.node;
        if node.rotation.is_some() || node.public_key == Some(next) {
            return false;
        }
        node.next_public_key = Some(next);
        node.rotation = Some(RotationStage::Prepared);
        node.rotation_revision = Some(next_rev);
        node.rotation_stage_at = Some(now);
        node.rotate_requested = false;
        true
    })
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    hub.record_mesh_status(server, &status).await;
    Ok(())
}

/// Records a refused rotation (duplicate key) and postpones the node's next
/// attempt by a full interval, so a node that keeps offering a taken key
/// cannot make the leader retry every tick.
async fn refuse_rotation(hub: &AgentHub, server: ServerId, owner: ServerId, now: i64) {
    let Some(wg) = hub.mesh().wireguard() else {
        return;
    };
    let r = async {
        let mut tx = hub
            .pool()
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        wg.update_node(&mut tx, server, |s| {
            s.node.rotate_requested = false;
            s.node.key_since = Some(now);
            true
        })
        .await?;
        kubeify_db::servers::insert_event(
            &mut *tx,
            server,
            "mesh_key_rejected",
            &format!(
                "key rotation refused: the new WireGuard key the node prepared is already held by \
                 server {owner}"
            ),
            Some(hub.instance_id()),
        )
        .await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        Ok::<_, super::MeshError>(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(server = %server, error = %e, "cannot record a refused mesh key rotation");
    }
}

/// Asks for a rotation of `server`'s key at the next leader tick (WireGuard),
/// or re-keys a Tailscale node (a new auth-key window and a new tailnet
/// address may be reported). Returns false when the server is not a mesh
/// node.
pub async fn request(
    hub: &AgentHub,
    conn: &mut sqlx::PgConnection,
    server: ServerId,
) -> Result<bool, super::MeshError> {
    if let Some(ts) = hub.mesh().tailscale() {
        return ts.rekey(conn, server).await;
    }
    if hub.mesh().wireguard().is_none() {
        return Ok(false);
    }
    let Some(v) = db::lock_member(&mut *conn, server).await? else {
        return Ok(false);
    };
    if v.get("provider").and_then(|p| p.as_str()) != Some("wireguard") {
        return Ok(false);
    }
    let mut stored = super::wireguard::Stored::parse(&v)?;
    if !stored.node.rotate_requested && stored.node.rotation.is_none() {
        stored.node.rotate_requested = true;
        db::set_member(&mut *conn, server, &stored.to_json()?).await?;
    }
    Ok(true)
}
