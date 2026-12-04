//! `kubeify-server backup …`: the host-side entry points the `kubeify` CLI
//! runs inside the server container (`docker exec`). Each prints one JSON
//! document; secrets never pass through here (the recovery key's private
//! half never leaves the CLI, the master key never leaves the server).

use std::time::Duration;

use kubeify_backup::recovery::{ManifestSigningKey, ManifestVerifyKey, RecoveryPublicKey};
use kubeify_core::selfbackup::{INSTALL_SETTINGS_FORMAT, InstallSettings};
use kubeify_core::{Error, ServerId};
use kubeify_db::self_backup as db;
use kubeify_db::{DbError, PgPool};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::{AuditEntry, AuditTarget};
use crate::config::Config;

/// `backup set-recovery-key`: result.
#[derive(Debug, Clone, Serialize)]
pub struct RecoveryKeySet {
    /// The new key's ID.
    pub key_id: String,
    /// The key it replaced.
    pub previous_key_id: Option<String>,
    /// The manifest verify key generated with it (`kubeify-sv1-…`): the
    /// CLI exports it inside the recovery key text.
    pub verify_key: String,
}

/// Purpose of the encrypted manifest signing key.
pub const SIGNING_KEY_PURPOSE: &str = "self_backup.manifest_signing_key";

/// The encryption context of the manifest signing key of recovery key
/// `key_id` (bound to it, so a stored key cannot be swapped in from
/// another recovery key's row).
#[must_use]
pub fn signing_key_context(key_id: &str) -> crate::secrets::SecretContext {
    crate::secrets::SecretContext::instance(SIGNING_KEY_PURPOSE).for_object(key_id)
}

/// Generates a manifest signing key for recovery key `key_id`: returns
/// it encrypted for storage and its verify half.
pub async fn new_signing_key(
    keyring: &crate::secrets::Keyring,
    key_id: &str,
) -> Result<(Vec<u8>, ManifestVerifyKey), Error> {
    let sk = ManifestSigningKey::generate().map_err(Error::internal)?;
    let enc = keyring
        .encrypt(&signing_key_context(key_id), sk.as_bytes())
        .await
        .map_err(|e| Error::PreconditionFailed(format!("cannot encrypt the signing key: {e}")))?;
    Ok((enc, sk.verify_key()))
}

/// Stores the recovery key's public half (from `kubeify backup
/// recovery-key export`) with a new manifest signing key. With `replace =
/// false` an existing key is kept and `Conflict` names it.
pub async fn set_recovery_key(
    pool: &PgPool,
    config: &Config,
    public: &str,
    replace: bool,
) -> Result<RecoveryKeySet, Error> {
    let key = RecoveryPublicKey::parse(public.trim())
        .map_err(|e| Error::PreconditionFailed(format!("not a recovery public key: {e}")))?;
    let keyring = crate::secrets::Keyring::load(pool.clone(), &config.secrets)
        .await
        .map_err(|e| Error::PreconditionFailed(format!("secrets encryption: {e}")))?;
    let key_id = key.key_id();
    let (enc, verify) = new_signing_key(&keyring, &key_id).await?;
    let mut tx = pool.begin().await.map_err(DbError::from)?;
    let s = db::lock_settings(&mut tx).await?;
    if let Some(prev) = &s.recovery_key_id
        && !replace
    {
        return Err(Error::Conflict(format!(
            "a recovery key is already set ({prev}); pass --rotate to replace it (backups taken \
             before keep needing the old key)"
        )));
    }
    let verify_text = verify.to_string();
    db::set_recovery_key(
        &mut *tx,
        &db::NewRecoveryKey {
            public_key: &key.to_string(),
            key_id: &key_id,
            signing_key_enc: &enc,
            verify_key: &verify_text,
        },
        None,
    )
    .await?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new(
            "self_backup.recovery_key_set",
            AuditTarget::instance("recovery_key", Some(key_id.clone()), key_id.clone()),
        )
        .metadata(serde_json::json!({
            "previous_key_id": s.recovery_key_id,
            "manifest_verify_key_id": verify.key_id(),
            "via": "kubeify backup recovery-key export",
        })),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(RecoveryKeySet {
        key_id,
        previous_key_id: s.recovery_key_id,
        verify_key: verify_text,
    })
}

/// Records what the installer knows about this control-plane host (JSON
/// [`InstallSettings`]); unknown fields are dropped, secrets are never
/// part of it.
pub async fn record_install(pool: &PgPool, json: &str) -> Result<(), Error> {
    let mut s: InstallSettings = serde_json::from_str(json).map_err(|e| {
        Error::PreconditionFailed(format!("install settings are not valid JSON: {e}"))
    })?;
    s.format = INSTALL_SETTINGS_FORMAT;
    let v = serde_json::to_value(&s).map_err(Error::internal)?;
    db::set_install_settings(pool, &v).await?;
    Ok(())
}

/// A row for the CLI.
#[derive(Debug, Clone, Serialize)]
pub struct BackupRow {
    /// ID.
    pub id: Uuid,
    /// Status.
    pub status: String,
    /// Trigger.
    pub trigger: String,
    /// Kubeify version.
    pub kubeify_version: String,
    /// Schema version.
    pub schema_version: i64,
    /// Bytes stored.
    pub stored_size: i64,
    /// Error.
    pub error: String,
    /// Created (unix seconds).
    pub created_at: i64,
    /// Finished (unix seconds).
    pub finished_at: Option<i64>,
    /// Pruned.
    pub pruned: bool,
}

impl From<db::SelfBackup> for BackupRow {
    fn from(b: db::SelfBackup) -> Self {
        Self {
            id: b.id,
            status: b.status,
            trigger: b.trigger,
            kubeify_version: b.kubeify_version,
            schema_version: b.schema_version,
            stored_size: b.stored_size,
            error: b.error,
            created_at: b.created_at.unix_timestamp(),
            finished_at: b.finished_at.map(OffsetDateTime::unix_timestamp),
            pruned: b.pruned_at.is_some(),
        }
    }
}

/// `backup list`.
pub async fn list(pool: &PgPool, limit: i64) -> Result<Vec<BackupRow>, Error> {
    Ok(db::list(pool, limit, None)
        .await?
        .into_iter()
        .map(Into::into)
        .collect())
}

/// `backup create`: queues a backup (the running servers' job workers
/// pick it up) and, with `wait`, polls until it finishes.
///
/// Preflight (recovery key, destinations, agent) runs in the serving
/// instances; here only the queueing happens, so a failure shows up as a
/// failed run with its reason.
pub async fn create(pool: &PgPool, wait: Option<Duration>) -> Result<BackupRow, Error> {
    let mut tx = pool.begin().await.map_err(DbError::from)?;
    let s = db::lock_settings(&mut tx).await?;
    if s.recovery_public_key.is_none() {
        return Err(Error::PreconditionFailed(
            "no recovery key is set: run `kubeify backup recovery-key export` first".into(),
        ));
    }
    if db::destination_ids(&mut *tx).await?.is_empty() {
        return Err(Error::PreconditionFailed(
            "no self-backup destination is configured (Settings → Backups → Kubeify itself, or \
             PATCH /api/v1/instance/self-backup)"
                .into(),
        ));
    }
    if let Some(active) = db::active(&mut *tx).await? {
        return Err(Error::Conflict(format!(
            "self-backup {active} is still running; wait for it to finish"
        )));
    }
    let id = Uuid::now_v7();
    db::insert(
        &mut *tx,
        &db::NewSelfBackup {
            id,
            status: "queued",
            trigger: "cli",
            scheduled_for: None,
            requested_by: None,
            missed_count: 0,
            error: "",
        },
    )
    .await?;
    let queue = kubeify_db::queue::JobQueue::new(pool.clone());
    let job = queue
        .enqueue_in(
            &mut tx,
            &super::SelfBackupJob { backup_id: id },
            kubeify_db::queue::EnqueueOptions::new().idempotency_key(format!("self-backup:{id}")),
        )
        .await?;
    db::set_job(&mut *tx, id, job.id().as_uuid()).await?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new(
            "self_backup.create",
            AuditTarget::instance("self_backup", Some(id.to_string()), id.to_string()),
        )
        .metadata(serde_json::json!({"via": "kubeify backup create"})),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    let Some(limit) = wait else {
        return db::get(pool, id)
            .await?
            .map(Into::into)
            .ok_or_else(|| Error::internal(std::io::Error::other("backup row vanished")));
    };
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let row = db::get(pool, id)
            .await?
            .ok_or_else(|| Error::internal(std::io::Error::other("backup row vanished")))?;
        if !matches!(row.status.as_str(), "queued" | "running") {
            return Ok(row.into());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// `backup restore-fixup`: result.
#[derive(Debug, Clone, Serialize)]
pub struct Fixup {
    /// Host takeover (when the previous host was named).
    pub adopted: Option<super::restore::Adopted>,
}

/// `backup restore-fixup --backup <id> [--previous-host <id> --new-host <id>]`.
pub async fn restore_fixup(
    pool: &PgPool,
    config: &Config,
    backup: Uuid,
    hosts: Option<(ServerId, ServerId)>,
) -> Result<Fixup, Error> {
    super::restore::restore_fixup(pool, backup, OffsetDateTime::now_utc()).await?;
    let adopted = match hosts {
        Some((old, new)) => {
            let mesh = match crate::secrets::Keyring::load(pool.clone(), &config.secrets).await {
                Ok(keyring) if keyring.is_configured() => crate::agents::mesh::from_config(
                    pool,
                    config,
                    &keyring,
                    crate::agents::default_join_address(config),
                )
                .await
                .ok(),
                _ => None,
            };
            Some(super::restore::adopt_host(pool, mesh.as_deref(), old, new).await?)
        }
        None => None,
    };
    Ok(Fixup { adopted })
}
