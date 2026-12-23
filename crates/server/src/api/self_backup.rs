//! Kubeify self-backups (Phase 7, instance admins): settings (schedule,
//! retention, destinations, recovery key), the run history with a
//! last-success indicator, run now, delete. Destinations themselves are
//! the shared, instance-scoped backup destinations
//! (`/api/v1/instance/backup-destinations`). Guide: `docs/api.md`
//! (Backups screens, "Kubeify itself").
//!
//! Permissions: `instance:settings` for everything except the recovery
//! key, which needs `instance:keys`.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_backup::recovery::RecoveryPublicKey;
use kubeify_core::Error as CoreError;
use kubeify_core::authz::InstancePermission;
use kubeify_db::self_backup as db;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::Fields;
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::selfbackup::{self, DestinationOutcome, Schedule};
use crate::state::AppState;

/// The recovery key (public half; the private half is never stored).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RecoveryKeyView {
    /// A recovery key is set (self-backups refuse to run without one).
    pub set: bool,
    /// Its ID (`rk-` + 16 hex), printed by `kubeify backup recovery-key
    /// export` so the holder can match it.
    pub key_id: Option<String>,
    /// The public half (`kubeify-rk1-…`).
    pub public_key: Option<String>,
    /// When it was set.
    #[serde(with = "time::serde::rfc3339::option")]
    pub set_at: Option<OffsetDateTime>,
    /// The manifest verify key (`kubeify-sv1-…`) generated with it:
    /// `kubeify backup recovery-key export` puts it into the exported key
    /// text; for a key generated elsewhere, keep this line with the private
    /// key (the key file may hold both lines). Null for a key set before
    /// self-backups were signed (export a new one).
    pub manifest_verify_key: Option<String>,
}

/// Retention: a backup is kept when any rule keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SelfBackupRetention {
    /// Keep the newest N (1–1000; the newest is never removed).
    pub keep_last: i32,
    /// Also keep the newest of each of the last N days with a backup (0–1000).
    pub keep_daily: i32,
    /// … of each of the last N ISO weeks (0–1000).
    pub keep_weekly: i32,
    /// … of each of the last N months (0–1000).
    pub keep_monthly: i32,
}

/// Self-backup settings and status.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SelfBackupSettingsView {
    /// Installation ID (written into every backup's manifest).
    pub installation_id: Uuid,
    /// Scheduled backups on/off (run-now works either way).
    pub enabled: bool,
    /// 5-field cron expression.
    pub schedule: String,
    /// IANA time zone of the schedule.
    pub timezone: String,
    /// Retention.
    pub retention: SelfBackupRetention,
    /// Instance-scoped backup destinations every self-backup is written to.
    pub destination_ids: Vec<Uuid>,
    /// Recovery key.
    pub recovery_key: RecoveryKeyView,
    /// Next scheduled run (null while disabled).
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_run_at: Option<OffsetDateTime>,
    /// Last successful backup that is still a restorable point: verified,
    /// not pruned, stored on a destination that still exists (the "last
    /// success" indicator and what the update preflight reads).
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success_at: Option<OffsetDateTime>,
    /// Last failed, partial or missed run.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_failure_at: Option<OffsetDateTime>,
    /// The backup running now, if any.
    pub running: Option<Uuid>,
    /// When the installer last recorded the host's install settings (null:
    /// never; a restore then needs the install flags again).
    #[serde(with = "time::serde::rfc3339::option")]
    pub install_settings_recorded_at: Option<OffsetDateTime>,
    /// What still blocks a backup (empty = ready), each with a stable
    /// code: `no_recovery_key`, `invalid_recovery_key`, `no_signing_key`,
    /// `no_destination`, `no_master_key`, `agent_offline`.
    pub problems: Vec<selfbackup::SelfBackupProblem>,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// A self-backup run (or a missed slot).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SelfBackupView {
    /// Backup ID (also its directory `self/<id>/` on every destination and
    /// what `kubeify restore --backup` takes).
    pub id: Uuid,
    /// `queued`, `running`, `succeeded`, `partial` (some destinations
    /// failed), `failed`, `cancelled`, `missed`.
    pub status: String,
    /// `schedule`, `manual` (API) or `cli`.
    pub trigger: String,
    /// The scheduled slot.
    #[serde(with = "time::serde::rfc3339::option")]
    pub scheduled_for: Option<OffsetDateTime>,
    /// Kubeify version that took it.
    pub kubeify_version: String,
    /// Schema version (newest migration) of the dump.
    pub schema_version: i64,
    /// Recovery key it is sealed to.
    pub recovery_key_id: String,
    /// Bytes before compression and encryption.
    pub plaintext_size: i64,
    /// Bytes stored (one copy).
    pub stored_size: i64,
    /// Outcome per destination.
    pub destinations: Vec<DestinationOutcome>,
    /// Why it failed (or, for `missed`, why it did not run).
    pub error: String,
    /// `missed`: how many slots were skipped.
    pub missed_count: i32,
    /// Queue job (progress: `GET /jobs/{id}` stream).
    pub job_id: Option<Uuid>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Removed from its destinations (retention or delete).
    #[serde(with = "time::serde::rfc3339::option")]
    pub pruned_at: Option<OffsetDateTime>,
    /// A `kubeify restore` rebuilt the control plane from it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub restored_at: Option<OffsetDateTime>,
    /// The control plane checked its manifest signature (backups recorded
    /// before that check existed stay unverified).
    pub verified: bool,
    /// Complete copies on destinations that still exist (0 once pruned or
    /// when every destination it was written to was deleted). Exception:
    /// the run a `kubeify restore` rebuilt the control plane from, whose
    /// copy list was recorded before that copy was written, counts the
    /// configured self-backup destinations instead.
    pub stored_copies: i64,
    /// Whether it counts as a restorable point for the update preflight
    /// (`last_success_at`): succeeded, verified, not pruned and stored on
    /// at least one existing destination. A `succeeded` row that does not
    /// count is why an update can still ask for a fresh self-backup.
    pub counts_for_update: bool,
}

impl From<db::SelfBackup> for SelfBackupView {
    fn from(b: db::SelfBackup) -> Self {
        let counts_for_update = b.counts_for_update();
        Self {
            verified: b.verified,
            stored_copies: b.stored_copies,
            counts_for_update,
            destinations: serde_json::from_value(b.destinations).unwrap_or_default(),
            id: b.id,
            status: b.status,
            trigger: b.trigger,
            scheduled_for: b.scheduled_for,
            kubeify_version: b.kubeify_version,
            schema_version: b.schema_version,
            recovery_key_id: b.recovery_key_id,
            plaintext_size: b.plaintext_size,
            stored_size: b.stored_size,
            error: b.error,
            missed_count: b.missed_count,
            job_id: b.job_id,
            created_at: b.created_at,
            started_at: b.started_at,
            finished_at: b.finished_at,
            pruned_at: b.pruned_at,
            restored_at: b.restored_at,
        }
    }
}

async fn view(state: &AppState) -> Result<SelfBackupSettingsView, ApiError> {
    let s = db::settings(&state.pool).await?;
    let destination_ids = db::destination_ids(&state.pool).await?;
    let last = db::last_outcome(&state.pool).await?;
    let running = db::active(&state.pool).await?;
    let problems = selfbackup::problems(state).await?;
    Ok(SelfBackupSettingsView {
        installation_id: s.installation_id,
        enabled: s.enabled,
        schedule: s.schedule,
        timezone: s.timezone,
        retention: SelfBackupRetention {
            keep_last: s.keep_last,
            keep_daily: s.keep_daily,
            keep_weekly: s.keep_weekly,
            keep_monthly: s.keep_monthly,
        },
        destination_ids,
        recovery_key: RecoveryKeyView {
            set: s.recovery_public_key.is_some(),
            key_id: s.recovery_key_id,
            public_key: s.recovery_public_key,
            set_at: s.recovery_key_set_at,
            manifest_verify_key: s.manifest_verify_key,
        },
        next_run_at: s.next_run_at,
        last_success_at: last.last_success_at,
        last_failure_at: last.last_failure_at,
        running,
        install_settings_recorded_at: s.install_settings_at,
        problems,
        updated_at: s.updated_at,
    })
}

/// Self-backup settings and status (`instance:settings`).
#[utoipa::path(
    get, path = "/api/v1/instance/self-backup", tag = "backups", operation_id = "getSelfBackupSettings",
    responses(
        (status = 200, description = "Settings and status.", body = SelfBackupSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<SelfBackupSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    Ok(Json(view(&state).await?))
}

/// Change self-backup settings (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSelfBackupSettings {
    /// Scheduled backups on/off.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// 5-field cron expression (e.g. `0 3 * * *`).
    #[serde(default)]
    pub schedule: Option<String>,
    /// IANA time zone (e.g. `UTC`, `Europe/Berlin`).
    #[serde(default)]
    pub timezone: Option<String>,
    /// Retention.
    #[serde(default)]
    pub retention: Option<SelfBackupRetention>,
    /// Instance-scoped destination IDs (replaces the list; at most 8).
    #[serde(default)]
    pub destination_ids: Option<Vec<Uuid>>,
}

/// Changes the schedule, retention and destinations (`instance:settings`).
#[utoipa::path(
    patch, path = "/api/v1/instance/self-backup", tag = "backups", operation_id = "updateSelfBackupSettings",
    request_body = UpdateSelfBackupSettings,
    responses(
        (status = 200, description = "Updated.", body = SelfBackupSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (cron, time zone, retention, unknown or org-scoped destination).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<UpdateSelfBackupSettings>,
) -> Result<Json<SelfBackupSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let before = view(&state).await?;
    let current = db::settings(&state.pool).await?;
    let mut next = db::ScheduleSettings {
        enabled: req.enabled.unwrap_or(current.enabled),
        schedule: req
            .schedule
            .as_deref()
            .map_or(current.schedule.clone(), |s| s.trim().to_owned()),
        timezone: req
            .timezone
            .as_deref()
            .map_or(current.timezone.clone(), |s| s.trim().to_owned()),
        keep_last: current.keep_last,
        keep_daily: current.keep_daily,
        keep_weekly: current.keep_weekly,
        keep_monthly: current.keep_monthly,
        next_run_at: None,
    };
    let mut fields = Fields::default();
    if let Some(r) = req.retention {
        if !(1..=1000).contains(&r.keep_last) {
            fields.push(
                "retention/keep_last",
                "out_of_range",
                "Enter a number from 1 to 1000.",
            );
        }
        for (name, v) in [
            ("retention/keep_daily", r.keep_daily),
            ("retention/keep_weekly", r.keep_weekly),
            ("retention/keep_monthly", r.keep_monthly),
        ] {
            if !(0..=1000).contains(&v) {
                fields.push(name, "out_of_range", "Enter a number from 0 to 1000.");
            }
        }
        next.keep_last = r.keep_last;
        next.keep_daily = r.keep_daily;
        next.keep_weekly = r.keep_weekly;
        next.keep_monthly = r.keep_monthly;
    }
    let schedule = match Schedule::parse(&next.schedule, &next.timezone) {
        Ok(s) => Some(s),
        Err(CoreError::InvalidInput(errs)) => {
            for e in errs {
                fields.push(&e.field, &e.code, e.message);
            }
            None
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(ids) = &req.destination_ids
        && ids.len() > 8
    {
        fields.push(
            "destination_ids",
            "too_many",
            "Choose up to 8 destinations.",
        );
    }
    fields.finish()?;
    // Recompute the next slot whenever the schedule could have changed.
    next.next_run_at = if next.enabled {
        let unchanged = current.enabled
            && current.schedule == next.schedule
            && current.timezone == next.timezone;
        match (unchanged, current.next_run_at) {
            (true, Some(at)) => Some(at),
            _ => schedule.and_then(|s| s.next_after(OffsetDateTime::now_utc())),
        }
    } else {
        None
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::lock_settings(m.conn()).await?;
    db::set_schedule(&mut *m.conn(), &next, caller.user_id().map(|u| u.as_uuid())).await?;
    if let Some(ids) = &req.destination_ids
        && !db::set_destinations(m.conn(), ids, caller.user_id().map(|u| u.as_uuid())).await?
    {
        let mut f = Fields::default();
        f.push(
            "destination_ids",
            "unknown_destination",
            "Choose only backup destinations set up for Kubeify itself.",
        );
        return Err(f.finish().err().unwrap_or_else(|| {
            ApiError::from(CoreError::Conflict(
                "Choose an existing backup destination.".into(),
            ))
        }));
    }
    m.commit(
        AuditEntry::new(
            "self_backup.settings_update",
            AuditTarget::instance("self_backup_settings", None, "self-backup settings"),
        )
        .metadata(serde_json::json!({
            "enabled": next.enabled,
            "schedule": next.schedule,
            "timezone": next.timezone,
            "retention": {
                "keep_last": next.keep_last, "keep_daily": next.keep_daily,
                "keep_weekly": next.keep_weekly, "keep_monthly": next.keep_monthly,
            },
            "destination_ids": req.destination_ids.as_ref().unwrap_or(&before.destination_ids),
            "before": {
                "enabled": before.enabled, "schedule": before.schedule,
                "timezone": before.timezone, "destination_ids": before.destination_ids,
            },
        })),
    )
    .await?;
    Ok(Json(view(&state).await?))
}

/// Set the recovery key's public half.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetRecoveryKeyRequest {
    /// `kubeify-rk1-…` (from `kubeify backup recovery-key export`, which
    /// sets it itself; this endpoint is for keys generated elsewhere).
    pub public_key: String,
    /// Replace a recovery key that is already set (like `--rotate` of the
    /// CLI). Backups taken before keep needing the old key; without it the
    /// request is refused (`409`).
    #[serde(default)]
    pub rotate: bool,
}

/// Sets the recovery key (`instance:keys`). Replacing one that is set
/// needs `rotate: true` (audited with the previous key ID and how many
/// stored backups stay sealed to it). Backups taken before keep needing
/// the key they were sealed to (their `recovery_key_id`).
#[utoipa::path(
    put, path = "/api/v1/instance/self-backup/recovery-key", tag = "backups", operation_id = "setSelfBackupRecoveryKey",
    request_body = SetRecoveryKeyRequest,
    responses(
        (status = 200, description = "Set.", body = SelfBackupSettingsView),
        (status = 403, description = "Not allowed (`instance:keys`).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A recovery key is already set and `rotate` is not true.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not a recovery public key.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_recovery_key(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<SetRecoveryKeyRequest>,
) -> Result<Json<SelfBackupSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Keys)?;
    let key = match RecoveryPublicKey::parse(req.public_key.trim()) {
        Ok(k) => k,
        Err(_) => {
            let mut f = Fields::default();
            f.push(
                "public_key",
                "invalid_recovery_key",
                "Enter your public recovery key (kubeify-rk1-…). Never paste the private key here.",
            );
            f.finish()?;
            return Err(CoreError::Conflict("Check the recovery key.".into()).into());
        }
    };
    let key_id = key.key_id();
    let (enc, verify) = crate::selfbackup::admin::new_signing_key(&state.keyring, &key_id).await?;
    let verify_text = verify.to_string();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let previous = db::lock_settings(&mut *m.conn()).await?.recovery_key_id;
    if let Some(prev) = &previous
        && *prev != key_id
        && !req.rotate
    {
        return Err(CoreError::Conflict(format!(
            "A recovery key is already set ({prev}). Use `rotate: true` to replace it. Keep the old key to restore earlier backups."
        ))
        .into());
    }
    let sealed_to_previous = match &previous {
        Some(prev) => db::stored(&state.pool)
            .await?
            .iter()
            .filter(|b| b.recovery_key_id == *prev)
            .count(),
        None => 0,
    };
    db::set_recovery_key(
        &mut *m.conn(),
        &db::NewRecoveryKey {
            public_key: &key.to_string(),
            key_id: &key_id,
            signing_key_enc: &enc,
            verify_key: &verify_text,
        },
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "self_backup.recovery_key_set",
            AuditTarget::instance("recovery_key", Some(key_id.clone()), key_id.clone()),
        )
        .metadata(serde_json::json!({
            "previous_key_id": previous,
            "rotated": previous.is_some(),
            "backups_sealed_to_previous_key": sealed_to_previous,
            "manifest_verify_key_id": verify.key_id(),
            "via": "api",
        })),
    )
    .await?;
    Ok(Json(view(&state).await?))
}

/// Paging.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SelfBackupQuery {
    /// Page size (1–200, default 50).
    pub limit: Option<i64>,
    /// Only runs created before this time (RFC 3339): pass the last item's
    /// `created_at` for the next page.
    pub before: Option<String>,
}

/// Self-backup runs, newest first.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SelfBackupList {
    /// Runs.
    pub items: Vec<SelfBackupView>,
}

/// Lists self-backups, newest first (`instance:settings`).
#[utoipa::path(
    get, path = "/api/v1/instance/self-backups", tag = "backups", operation_id = "listSelfBackups",
    params(SelfBackupQuery),
    responses(
        (status = 200, description = "Runs.", body = SelfBackupList),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid paging.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list(
    State(state): State<AppState>,
    caller: Caller,
    ApiQuery(q): ApiQuery<SelfBackupQuery>,
) -> Result<Json<SelfBackupList>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let mut fields = Fields::default();
    let limit = q.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        fields.push("limit", "out_of_range", "Enter a number from 1 to 200.");
    }
    let before = match q.before.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => {
            let t = OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok();
            if t.is_none() {
                fields.push(
                    "before",
                    "invalid_time",
                    "Enter a date and time with a time zone, such as 2026-01-01T12:00:00Z.",
                );
            }
            t
        }
        None => None,
    };
    fields.finish()?;
    let items = db::list(&state.pool, limit, before)
        .await?
        .into_iter()
        .map(Into::into)
        .collect();
    Ok(Json(SelfBackupList { items }))
}

/// One self-backup (`instance:settings`).
#[utoipa::path(
    get, path = "/api/v1/instance/self-backups/{id}", tag = "backups", operation_id = "getSelfBackup",
    params(("id" = Uuid, Path, description = "Backup ID")),
    responses(
        (status = 200, description = "The run.", body = SelfBackupView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such backup.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<SelfBackupView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let b = db::get(&state.pool, id).await?.ok_or(CoreError::NotFound {
        kind: "self_backup",
        id: id.to_string(),
    })?;
    Ok(Json(b.into()))
}

/// Starts a self-backup now (`instance:settings`). `412` names what is
/// missing (recovery key, destination, master key); `409` while one runs;
/// `503` when the control-plane host's agent is offline.
#[utoipa::path(
    post, path = "/api/v1/instance/self-backups", tag = "backups", operation_id = "createSelfBackup",
    responses(
        (status = 202, description = "Queued.", body = SelfBackupView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A self-backup is already running.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Not ready (no recovery key or destination).", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The control-plane agent is offline.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<(StatusCode, Json<SelfBackupView>), ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let id = selfbackup::run_now(&state, "manual", caller.user_id().map(|u| u.as_uuid())).await?;
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(AuditEntry::new(
            "self_backup.create",
            AuditTarget::instance("self_backup", Some(id.to_string()), id.to_string()),
        ))
        .await?;
    let b = db::get(&state.pool, id).await?.ok_or(CoreError::NotFound {
        kind: "self_backup",
        id: id.to_string(),
    })?;
    Ok((StatusCode::ACCEPTED, Json(b.into())))
}

/// Confirms a delete.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteSelfBackupRequest {
    /// The backup's ID, typed again.
    pub confirm: String,
}

/// Deletes a self-backup from every destination it was written to
/// (`instance:settings`; type its ID to confirm). The history row stays,
/// marked pruned. A running backup is cancelled instead.
#[utoipa::path(
    delete, path = "/api/v1/instance/self-backups/{id}", tag = "backups", operation_id = "deleteSelfBackup",
    params(("id" = Uuid, Path, description = "Backup ID")),
    request_body = DeleteSelfBackupRequest,
    responses(
        (status = 200, description = "Deleted (or cancelled).", body = SelfBackupView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such backup.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The control-plane agent is offline.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DeleteSelfBackupRequest>,
) -> Result<Json<SelfBackupView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let b = db::get(&state.pool, id).await?.ok_or(CoreError::NotFound {
        kind: "self_backup",
        id: id.to_string(),
    })?;
    if req.confirm.trim() != id.to_string() {
        let mut f = Fields::default();
        f.push(
            "confirm",
            "confirmation_mismatch",
            "Type the backup ID to confirm.",
        );
        f.finish()?;
    }
    match b.status.as_str() {
        "queued" | "running" => {
            if let Some(job) = b.job_id {
                state
                    .queue
                    .cancel(
                        kubeify_core::JobId::from_uuid(job),
                        Some("A Kubeify admin cancelled this backup."),
                    )
                    .await?;
            }
            let mut m = Mutation::begin(&state.pool, &caller).await?;
            db::cancel(&mut *m.conn(), id, "A Kubeify admin cancelled this backup.").await?;
            m.commit(AuditEntry::new(
                "self_backup.cancel",
                AuditTarget::instance("self_backup", Some(id.to_string()), id.to_string()),
            ))
            .await?;
        }
        _ if b.pruned_at.is_none() => {
            let pipeline = selfbackup::pipeline_for(&state);
            selfbackup::delete_stored(&state, pipeline.as_ref(), &b).await?;
            Mutation::begin(&state.pool, &caller)
                .await?
                .commit(AuditEntry::new(
                    "self_backup.delete",
                    AuditTarget::instance("self_backup", Some(id.to_string()), id.to_string()),
                ))
                .await?;
        }
        _ => {}
    }
    let b = db::get(&state.pool, id).await?.ok_or(CoreError::NotFound {
        kind: "self_backup",
        id: id.to_string(),
    })?;
    Ok(Json(b.into()))
}
