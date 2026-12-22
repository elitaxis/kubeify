//! Server-side steps of `kubeify restore` (run inside the new server
//! container through `kubeify-server backup …`, see `main.rs`).
//!
//! 1. [`restore_fixup`] (before anything else uses the restored data):
//!    bookkeeping of the backup itself, the next schedule slot, audit.
//! 2. [`adopt_host`] (after the new host's agent enrolled): the new
//!    control-plane host takes over the lost one — resources placed there
//!    move to it (they need a redeploy), the old host record is removed
//!    (its certificates revoked, its mesh address released) and the new
//!    record takes its name.

use kubeify_core::{Error, ServerId};
use kubeify_db::self_backup as db;
use kubeify_db::servers as sdb;
use kubeify_db::{DbError, PgPool};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use super::Schedule;
use crate::agents::mesh::MeshAllocator;
use crate::audit::{AuditEntry, AuditTarget};

/// Bookkeeping in the restored database (idempotent).
///
/// - the backup it came from is marked succeeded + restored, runs that
///   were in flight in the dump are failed;
/// - the next schedule slot is recomputed (slots missed while the old
///   machine was gone are not replayed);
/// - the restore is audited.
pub async fn restore_fixup(
    pool: &PgPool,
    backup_id: Uuid,
    now: OffsetDateTime,
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(DbError::from)?;
    let s = db::lock_settings(&mut tx).await?;
    let already = db::get(&mut *tx, backup_id)
        .await?
        .is_some_and(|b| b.restored_at.is_some());
    db::mark_restored(&mut tx, backup_id).await?;
    let next = Schedule::parse(&s.schedule, &s.timezone)
        .ok()
        .filter(|_| s.enabled)
        .and_then(|sch| sch.next_after(now));
    db::set_next_run(&mut *tx, next).await?;
    if !already {
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new(
                "self_backup.restored",
                AuditTarget::instance(
                    "self_backup",
                    Some(backup_id.to_string()),
                    backup_id.to_string(),
                ),
            )
            .metadata(serde_json::json!({"via": "kubeify restore"})),
        )
        .await?;
    }
    tx.commit().await.map_err(DbError::from)?;
    Ok(())
}

/// What [`adopt_host`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Adopted {
    /// The old host record was removed now (false: already removed, or
    /// the same host).
    pub retired: bool,
    /// The new host's name (the old one's when it was free).
    pub name: String,
    /// Resources now placed on the new host: redeploy them.
    pub resources: Vec<Uuid>,
    /// Host ports moved.
    pub ports: u64,
}

/// The new control-plane host `new` replaces the lost one `old` (both
/// server IDs). Idempotent: a second run finds nothing left to move.
pub async fn adopt_host(
    pool: &PgPool,
    mesh: Option<&dyn MeshAllocator>,
    old: ServerId,
    new: ServerId,
) -> Result<Adopted, Error> {
    if old == new {
        return Ok(Adopted::default());
    }
    let mut tx = pool.begin().await.map_err(DbError::from)?;
    let new_row = sdb::lock_server(&mut tx, new)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| Error::NotFound {
            kind: "server",
            id: new.to_string(),
        })?;
    if !new_row.is_control_plane {
        return Err(Error::PreconditionFailed(format!(
            "Server {new} isn’t a main Kubeify server."
        )));
    }
    let Some(old_row) = sdb::lock_server(&mut tx, old).await? else {
        return Ok(Adopted {
            name: new_row.name,
            ..Adopted::default()
        });
    };
    let moved = db::move_placements(&mut tx, old.as_uuid(), new.as_uuid()).await?;
    let retired = sdb::mark_removed(&mut tx, old, None).await?;
    if retired {
        if let Some(m) = mesh {
            m.on_remove(&mut tx, old).await.map_err(Error::internal)?;
        }
        sdb::insert_event(
            &mut *tx,
            old,
            "removed",
            &format!(
                "replaced by {} after a disaster recovery (kubeify restore); its certificate is revoked",
                new_row.name
            ),
            None,
        )
        .await?;
    }
    // The new host takes the old name when it is free now.
    let name = if new_row.name != old_row.name && !sdb::name_taken(&mut *tx, &old_row.name).await? {
        sdb::update_server_meta(&mut tx, new, &old_row.name, &old_row.labels).await?;
        old_row.name.clone()
    } else {
        new_row.name.clone()
    };
    sdb::insert_event(
        &mut *tx,
        new,
        "enrolled",
        &format!(
            "took over from {} ({} resource(s) placed here; redeploy them)",
            old_row.name,
            moved.resources.len()
        ),
        None,
    )
    .await?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new(
            "server.replace",
            AuditTarget::instance("server", Some(new.to_string()), name.clone()),
        )
        .metadata(serde_json::json!({
            "via": "kubeify restore",
            "replaced_server_id": old.to_string(),
            "replaced_name": old_row.name,
            "moved_resources": moved.resources.len(),
            "moved_ports": moved.ports,
        })),
    )
    .await?;
    sdb::notify(&mut *tx, sdb::CHANNEL_SERVERS, &old.to_string()).await?;
    if !moved.resources.is_empty() {
        // Their domains move to the new host's edge: running instances
        // re-sync routing (this runs in another process: the CLI).
        sdb::notify(&mut *tx, sdb::CHANNEL_SERVERS, sdb::ROUTING_CHANGED).await?;
    }
    tx.commit().await.map_err(DbError::from)?;
    Ok(Adopted {
        retired,
        name,
        resources: moved.resources,
        ports: moved.ports,
    })
}
