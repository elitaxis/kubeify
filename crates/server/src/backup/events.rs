//! Backup events, recorded as system audit entries so the project's
//! Activity feed shows them and Phase 9 notifications can subscribe:
//!
//! | action | when |
//! |---|---|
//! | `backup.succeeded` | every destination has the backup |
//! | `backup.partial` | some destinations have it, some failed |
//! | `backup.failed` | no destination has it (or the source failed) |
//! | `backup.missed` | a scheduled slot was skipped (control plane down, previous backup still running) |
//! | `backup.pruned` | retention removed backups |
//! | `backup.restore_test_passed` / `backup.restore_test_failed` | automatic restore test |
//! | `restore.succeeded` / `restore.failed` | a restore finished |
//!
//! User actions (`backup.create`, `restore.create`, policy and
//! destination changes) are ordinary audit entries recorded by the API.

use kubeify_core::{EnvironmentId, OrgId, ProjectId};
use kubeify_db::DbError;
use kubeify_db::backups::Backup;
use serde_json::Value;

use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// The audit target of a backup (its resource, by name at backup time).
#[must_use]
pub fn backup_target(b: &Backup) -> AuditTarget {
    AuditTarget::org(
        OrgId::from_uuid(b.org_id),
        "resource",
        b.resource_id.unwrap_or(b.id),
        &b.resource_name,
    )
    .in_project(ProjectId::from_uuid(b.project_id))
    .in_environment(EnvironmentId::from_uuid(b.environment_id))
}

/// Records a system event about `b`.
pub async fn record(
    state: &AppState,
    action: &str,
    b: &Backup,
    metadata: Value,
) -> Result<(), DbError> {
    let mut meta = metadata;
    if let Some(o) = meta.as_object_mut() {
        o.insert("backup_id".into(), Value::String(b.id.to_string()));
        if let Some(p) = b.policy_id {
            o.insert("policy_id".into(), Value::String(p.to_string()));
        }
    }
    // The audit entry and its notification (Phase 9) commit together.
    let target = backup_target(b);
    let event = crate::notify::sources::backup(action, b, &target, &meta);
    let mut tx = state.pool.begin().await?;
    record_system(&mut tx, AuditEntry::new(action, target).metadata(meta)).await?;
    if let Some(ev) = event {
        crate::notify::emit(&mut tx, ev).await?;
    }
    tx.commit().await?;
    Ok(())
}
