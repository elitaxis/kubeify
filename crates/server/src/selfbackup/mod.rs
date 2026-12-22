//! Kubeify self-backups (Phase 7, control-plane half).
//!
//! A self-backup captures what a new machine needs to rebuild this control
//! plane with `kubeify restore --from <destination>`
//! ([`kubeify_core::selfbackup`] lists the parts):
//!
//! - a consistent `pg_dump -Fc` of the control-plane database — users,
//!   orgs, projects, resources, the keyring's wrapped data keys, the
//!   internal CA (keys encrypted under the instance data key),
//!   certificates (encrypted), encrypted secrets, the job and audit
//!   history. Taken by the control-plane host's agent: `pg_dump` inside the
//!   stack's Postgres container (bundled) or in a throwaway Postgres
//!   container against the external URL. The server image has no
//!   `pg_dump` and no Docker socket;
//! - the secrets master key, sealed **only** to the offline recovery key
//!   (in-process here; it never reaches the agent or a destination in the
//!   clear, and never travels with the instance key wrap);
//! - the install settings the installer recorded, sealed the same way.
//!
//! Everything goes through the shared artifact layer (`kubeify-backup`):
//! zstd, client-side encryption under a per-backup content key (CEK),
//! SHA-256 per artifact, a MAC'd manifest written last. The CEK is wrapped
//! for the instance data key and for the recovery key.
//!
//! **Runs**: on demand (API, `kubeify backup create`) or on the cron
//! schedule in [`self_backup_settings`]; one at a time. The scheduler runs
//! under its own leader role ([`ROLE`]); a slot is recorded once
//! (`self_backups.scheduled_for` is unique) and queued as a durable
//! `self_backup.run` job. A slot found later than [`MISSED_AFTER`] is
//! recorded as `missed` (with the count of skipped slots) and audited.
//! Every outcome is audited (`self_backup.succeeded` / `partial` /
//! `failed` / `missed`) for notifications (Phase 9).
//!
//! **Retention** ([`retention`]) runs after every successful backup and
//! removes the backup directory from each destination through the agent.

pub mod admin;
pub mod pipeline;
pub mod restore;
pub mod retention;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kubeify_backup::artifact::Cek;
use kubeify_backup::recovery::{self, ManifestSigningKey, RecoveryPublicKey};
use kubeify_core::selfbackup::{self as core_sb, InstallSettings, Labels};
use kubeify_core::validate::CronSchedule;
use kubeify_core::{Error, ServerId};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler, JobRegistry};
use kubeify_db::self_backup as db;
use kubeify_db::servers::ServerStatus;
use kubeify_db::{DbError, LeaderConfig, LeaderElection};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::audit::{AuditEntry, AuditTarget};
use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

pub use pipeline::{AgentPipeline, DatabaseSource, DestinationOutcome, Outcome, Pipeline, Plan};

/// Leader role of the self-backup scheduler.
pub const ROLE: &str = "self-backup";
/// How often the scheduler looks at the schedule (a slot runs at most this
/// late; slots are at least hourly apart in practice and count as missed
/// only after [`MISSED_AFTER`]).
pub const TICK: Duration = Duration::from_secs(60);
/// A scheduled slot found later than this is recorded as missed instead
/// of run (the control plane was down).
pub const MISSED_AFTER: Duration = Duration::from_secs(3600);
/// Rows of history kept (rows whose data is gone).
pub const HISTORY_KEEP: i64 = 500;
/// Upper bound of one dump + upload.
pub const RUN_TIMEOUT: Duration = Duration::from_secs(4 * 3600);

/// Runs one self-backup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfBackupJob {
    /// The `self_backups` row.
    pub backup_id: Uuid,
}

impl Job for SelfBackupJob {
    const KIND: &'static str = "self_backup.run";
    // A dump is not resumable; the next slot (or a manual run) retries.
    const MAX_ATTEMPTS: u32 = 1;
}

/// Handler of [`SelfBackupJob`].
#[derive(Debug, Clone)]
pub struct SelfBackupHandler {
    /// Server state.
    pub state: AppState,
}

impl JobHandler for SelfBackupHandler {
    type Job = SelfBackupJob;

    async fn handle(&self, job: SelfBackupJob, ctx: JobContext) -> Result<(), JobError> {
        let _ = ctx.progress(Some(0), "Exporting Kubeify’s database").await;
        let pipeline = pipeline_for(&self.state);
        let status = perform(&self.state, pipeline.as_ref(), job.backup_id, &|| {
            ctx.is_cancelled()
        })
        .await?;
        match status {
            Some(("succeeded" | "partial", _)) | None => Ok(()),
            Some(("cancelled", _)) => Err(JobError::Cancelled),
            Some((_, error)) => Err(JobError::permanent(error)),
        }
    }
}

static TEST_PIPELINE: std::sync::RwLock<Option<Arc<dyn Pipeline>>> = std::sync::RwLock::new(None);

/// The pipeline self-backups use: the control-plane host's agent, or the
/// one a test installed with [`set_test_pipeline`].
#[must_use]
pub fn pipeline_for(state: &AppState) -> Arc<dyn Pipeline> {
    if let Ok(g) = TEST_PIPELINE.read()
        && let Some(p) = g.as_ref()
    {
        return p.clone();
    }
    Arc::new(AgentPipeline {
        state: state.clone(),
    })
}

/// Test hook: replaces the agent pipeline in this process.
#[doc(hidden)]
pub fn set_test_pipeline(p: Option<Arc<dyn Pipeline>>) {
    if let Ok(mut g) = TEST_PIPELINE.write() {
        *g = p;
    }
}

/// Registers the job handler.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    registry.register(Instrumented::new(
        SelfBackupHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Starts the scheduler (leader-elected).
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    let s = state.clone();
    vec![
        election,
        tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| run_scheduler(s.clone(), leadership),
        )),
    ]
}

async fn run_scheduler(state: AppState, leadership: kubeify_db::Leadership) {
    let mut every = tokio::time::interval(TICK);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = leadership.lost() => return,
            _ = every.tick() => {}
        }
        if let Err(e) = tick(&state, OffsetDateTime::now_utc()).await {
            tracing::warn!(error = %e, "self-backup scheduler pass failed");
        }
    }
}

// ------------------------------------------------------------ schedule

/// A validated schedule.
#[derive(Debug, Clone)]
pub struct Schedule {
    cron: CronSchedule,
    tz: jiff::tz::TimeZone,
}

impl Schedule {
    /// Parses a cron expression and an IANA time zone.
    /// Every field error is reported (`schedule` and `timezone`).
    pub fn parse(schedule: &str, timezone: &str) -> Result<Self, Error> {
        let cron = CronSchedule::parse(schedule);
        let tz = crate::ops::cron::time_zone(timezone);
        let mut errors = Vec::new();
        if let Err(e) = &cron {
            errors.push(kubeify_core::FieldError::new("schedule", e));
        }
        if tz.is_none() {
            errors.push(kubeify_core::FieldError {
                field: "timezone".into(),
                code: "timezone_unknown".into(),
                message: "Enter a time zone such as Europe/Berlin or UTC.".into(),
            });
        }
        match (cron, tz) {
            (Ok(cron), Some(tz)) => Ok(Self { cron, tz }),
            _ => Err(Error::InvalidInput(errors)),
        }
    }

    /// The first slot strictly after `after`.
    #[must_use]
    pub fn next_after(&self, after: OffsetDateTime) -> Option<OffsetDateTime> {
        crate::ops::cron::next_run(&self.cron, &self.tz, after)
    }
}

/// One scheduler pass: queues the due slot (or records it as missed) and
/// moves `next_run_at` on. Returns the backup queued, if any.
pub async fn tick(state: &AppState, now: OffsetDateTime) -> Result<Option<Uuid>, Error> {
    reap_stuck(state).await?;
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let s = db::lock_settings(&mut tx).await?;
    if !s.enabled {
        return Ok(None);
    }
    let Ok(schedule) = Schedule::parse(&s.schedule, &s.timezone) else {
        return Ok(None);
    };
    let Some(next_at) = s.next_run_at else {
        db::set_next_run(&mut *tx, schedule.next_after(now)).await?;
        tx.commit().await.map_err(DbError::from)?;
        return Ok(None);
    };
    let deadline = i64::try_from(MISSED_AFTER.as_secs()).unwrap_or(3600);
    let due = kubeify_core::ops::cron::plan_due(
        next_at.unix_timestamp(),
        now.unix_timestamp(),
        deadline,
        |t| {
            OffsetDateTime::from_unix_timestamp(t)
                .ok()
                .and_then(|t| schedule.next_after(t))
                .map(OffsetDateTime::unix_timestamp)
        },
    );
    if due.run.is_none() && due.missed == 0 {
        return Ok(None);
    }
    let next = due
        .next
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok());
    db::set_next_run(&mut *tx, next).await?;
    if due.missed > 0 {
        let id = Uuid::now_v7();
        let missed = i32::try_from(due.missed).unwrap_or(i32::MAX);
        db::insert(
            &mut *tx,
            &db::NewSelfBackup {
                id,
                status: "missed",
                trigger: "schedule",
                scheduled_for: None,
                requested_by: None,
                missed_count: missed,
                error: "The main Kubeify server wasn’t running at the scheduled time.",
            },
        )
        .await?;
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new("self_backup.missed", target(id)).metadata(serde_json::json!({
                "missed": missed,
                "last_slot": next_at.unix_timestamp(),
            })),
        )
        .await?;
    }
    let slot = due
        .run
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok());
    // One at a time (DS F6): a slot while a backup still runs is missed,
    // checked under the settings lock `run_now` takes too.
    let queued = match slot {
        Some(_) if db::active(&mut *tx).await?.is_some() => {
            let id = Uuid::now_v7();
            db::insert(
                &mut *tx,
                &db::NewSelfBackup {
                    id,
                    status: "missed",
                    trigger: "schedule",
                    scheduled_for: None,
                    requested_by: None,
                    missed_count: 1,
                    error: "The previous backup of Kubeify was still running.",
                },
            )
            .await?;
            crate::audit::record_system(
                &mut tx,
                AuditEntry::new("self_backup.missed", target(id)).metadata(serde_json::json!({
                    "missed": 1,
                    "reason": "the previous self-backup was still running",
                })),
            )
            .await?;
            None
        }
        Some(slot) => queue(state, &mut tx, "schedule", Some(slot), None).await?,
        None => None,
    };
    tx.commit().await.map_err(DbError::from)?;
    Ok(queued)
}

/// Fails runs whose job ended without finishing them (DS F6): otherwise
/// a run interrupted by a control-plane restart stays `running` and every
/// later backup is refused as "still running".
pub async fn reap_stuck(state: &AppState) -> Result<usize, Error> {
    let mut n = 0;
    for id in db::stuck(&state.pool).await? {
        let mut tx = state.pool.begin().await.map_err(DbError::from)?;
        let msg = "The backup was interrupted when the main Kubeify server stopped.";
        if db::finish(
            &mut *tx,
            id,
            &db::Finished {
                status: "failed",
                plaintext_size: 0,
                stored_size: 0,
                destinations: &serde_json::json!([]),
                error: msg,
                verified: false,
            },
        )
        .await?
        {
            crate::audit::record_system(
                &mut tx,
                AuditEntry::new("self_backup.failed", target(id))
                    .metadata(serde_json::json!({ "error": msg })),
            )
            .await?;
            n += 1;
        }
        tx.commit().await.map_err(DbError::from)?;
    }
    Ok(n)
}

fn target(id: Uuid) -> AuditTarget {
    AuditTarget::instance("self_backup", Some(id.to_string()), id.to_string())
}

/// Records a run and queues its job (in `conn`'s transaction). `None` when
/// the slot already had one.
pub async fn queue(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    trigger: &str,
    slot: Option<OffsetDateTime>,
    requested_by: Option<Uuid>,
) -> Result<Option<Uuid>, Error> {
    let id = Uuid::now_v7();
    if !db::insert(
        &mut *conn,
        &db::NewSelfBackup {
            id,
            status: "queued",
            trigger,
            scheduled_for: slot,
            requested_by,
            missed_count: 0,
            error: "",
        },
    )
    .await?
    {
        return Ok(None);
    }
    let job = state
        .queue
        .enqueue_in(
            &mut *conn,
            &SelfBackupJob { backup_id: id },
            EnqueueOptions::new().idempotency_key(format!("self-backup:{id}")),
        )
        .await?;
    db::set_job(&mut *conn, id, job.id().as_uuid()).await?;
    Ok(Some(id))
}

/// Starts a backup now (API, CLI). Refuses while one runs and when
/// [`preflight`] fails, so the caller sees the problem at once.
pub async fn run_now(
    state: &AppState,
    trigger: &str,
    requested_by: Option<Uuid>,
) -> Result<Uuid, Error> {
    preflight(state).await?;
    reap_stuck(state).await?;
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    db::lock_settings(&mut tx).await?;
    if let Some(active) = db::active(&mut *tx).await? {
        return Err(Error::Conflict(format!(
            "Wait for the current backup of Kubeify to finish (ID {active})."
        )));
    }
    let id = queue(state, &mut tx, trigger, None, requested_by)
        .await?
        .ok_or_else(|| {
            Error::Conflict("A backup of Kubeify is already waiting to start.".into())
        })?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(id)
}

// ------------------------------------------------------------- the run

/// Everything a run needs, checked up front.
#[derive(Debug)]
pub struct Prepared {
    /// Settings.
    pub settings: db::SelfBackupSettings,
    /// Recovery key.
    pub recovery: RecoveryPublicKey,
    /// Destination IDs.
    pub destinations: Vec<Uuid>,
    /// Agent that dumps.
    pub server_id: ServerId,
    /// Its host name.
    pub source_host: String,
    /// The recorded install settings (defaults when none were recorded).
    pub install: InstallSettings,
    /// Signs the manifest (its verify half is exported with the recovery
    /// key).
    pub signing_key: ManifestSigningKey,
}

/// A reason a self-backup cannot run now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SelfBackupProblem {
    /// Stable code: `no_recovery_key`, `invalid_recovery_key`,
    /// `no_signing_key`, `no_destination`, `no_master_key`, `agent_offline`,
    /// `agent_too_old` (cannot sign self-backups).
    pub code: String,
    /// What to do about it.
    pub message: String,
}

fn problem(code: &str, e: &Error) -> SelfBackupProblem {
    SelfBackupProblem {
        code: code.to_owned(),
        message: e.public_message(),
    }
}

fn no_recovery_key() -> Error {
    Error::PreconditionFailed(
        "You need a recovery key to restore Kubeify. Run `kubeify backup recovery-key export` on the main Kubeify server first."
            .into(),
    )
}

/// The manifest signing key of the current recovery key.
async fn signing_key(
    state: &AppState,
    settings: &db::SelfBackupSettings,
) -> Result<ManifestSigningKey, Error> {
    let missing = || {
        Error::PreconditionFailed(
            "Your recovery key predates signed backups. Run `kubeify backup recovery-key export --rotate` to create a key that lets `kubeify restore` verify future backups."
                .into(),
        )
    };
    let key_id = settings
        .recovery_key_id
        .as_deref()
        .ok_or_else(no_recovery_key)?;
    let enc = db::manifest_signing_key(&state.pool)
        .await?
        .ok_or_else(missing)?;
    let raw = state
        .keyring
        .decrypt(&admin::signing_key_context(key_id), &enc)
        .await
        .map_err(|_| missing())?;
    ManifestSigningKey::from_slice(raw.expose()).map_err(|_| missing())
}

/// Every reason a self-backup cannot run now (empty = ready), each with
/// a stable code (the dashboard shows them as a list).
pub async fn problems(state: &AppState) -> Result<Vec<SelfBackupProblem>, Error> {
    let settings = db::settings(&state.pool).await?;
    let mut out = Vec::new();
    match settings.recovery_public_key.as_deref() {
        None => out.push(problem("no_recovery_key", &no_recovery_key())),
        Some(k) => {
            if let Err(e) = RecoveryPublicKey::parse(k) {
                out.push(SelfBackupProblem {
                    code: "invalid_recovery_key".into(),
                    message: format!("Kubeify can’t read the saved recovery key. Details: {e}"),
                });
            } else if let Err(e) = signing_key(state, &settings).await {
                out.push(problem("no_signing_key", &e));
            }
        }
    }
    if db::destination_ids(&state.pool).await?.is_empty() {
        out.push(SelfBackupProblem {
            code: "no_destination".into(),
            message: "Choose a destination for Kubeify backups first.".into(),
        });
    }
    if let Err(e) = state.keyring.export_master_key() {
        out.push(SelfBackupProblem {
            code: "no_master_key".into(),
            message: match e {
                crate::secrets::CryptoError::NotConfigured => {
                    "Kubeify needs a master key to encrypt secrets. Ask a Kubeify admin to set one up.".into()
                }
                other => other.to_string(),
            },
        });
    }
    let install: InstallSettings = settings
        .install_settings
        .clone()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    if let Err(e) = pick_agent(state, &install).await {
        let code = if matches!(e, Error::PreconditionFailed(_)) {
            "agent_too_old"
        } else {
            "agent_offline"
        };
        out.push(problem(code, &e));
    }
    Ok(out)
}

/// Checks that a self-backup can run: a recovery key, at least one
/// destination, a local master key, and an online control-plane agent.
pub async fn preflight(state: &AppState) -> Result<Prepared, Error> {
    let settings = db::settings(&state.pool).await?;
    let recovery = settings
        .recovery_public_key
        .as_deref()
        .ok_or_else(no_recovery_key)
        .and_then(|k| {
            RecoveryPublicKey::parse(k).map_err(|e| {
                Error::PreconditionFailed(format!(
                    "Kubeify can’t read the saved recovery key. Details: {e}"
                ))
            })
        })?;
    let signing_key = signing_key(state, &settings).await?;
    let destinations = db::destination_ids(&state.pool).await?;
    if destinations.is_empty() {
        return Err(Error::PreconditionFailed(
            "Choose a destination for Kubeify backups first.".into(),
        ));
    }
    // The master key is sealed into the backup for the recovery key: a key
    // file's, or the one Vault/OpenBao Transit unwrapped at start-up (both
    // are held locally). Only a provider that never releases its key (none
    // ships today) or no master key at all stops the backup here.
    state.keyring.export_master_key().map_err(|e| match e {
        crate::secrets::CryptoError::NotConfigured => Error::PreconditionFailed(
            "Kubeify needs a master key to encrypt secrets. Ask a Kubeify admin to set one up."
                .into(),
        ),
        other => Error::PreconditionFailed(other.to_string()),
    })?;
    let install: InstallSettings = settings
        .install_settings
        .clone()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let (server_id, source_host) = pick_agent(state, &install).await?;
    Ok(Prepared {
        settings,
        recovery,
        destinations,
        server_id,
        source_host,
        install,
        signing_key,
    })
}

/// The control-plane host whose agent dumps the database: the host the
/// installer recorded (it runs the bundled Postgres), else any online
/// control-plane host (external databases).
async fn pick_agent(
    state: &AppState,
    install: &InstallSettings,
) -> Result<(ServerId, String), Error> {
    let servers = kubeify_db::servers::list_servers(&state.pool, false).await?;
    let online =
        |s: &&kubeify_db::servers::Server| s.is_control_plane && s.status == ServerStatus::Online;
    let recorded = install
        .local_agent
        .as_deref()
        .and_then(|id| id.parse::<Uuid>().ok());
    let chosen = match recorded {
        Some(id) => servers.iter().filter(online).find(|s| s.id.as_uuid() == id),
        None => servers.iter().find(online),
    };
    let chosen = match chosen {
        Some(s) => s,
        None if install.database == "external" => {
            servers.iter().find(online).ok_or_else(no_agent)?
        }
        None => return Err(no_agent()),
    };
    check_signing_agent(&chosen.name, &chosen.agent_version)?;
    Ok((chosen.id, chosen.hostname.clone()))
}

/// Refuses an agent known to be older than [`MIN_SIGNING_AGENT`] (an
/// unknown version passes: the signature check after the run decides).
fn check_signing_agent(name: &str, version: &str) -> Result<(), Error> {
    let (Ok(v), Ok(min)) = (
        semver::Version::parse(version),
        semver::Version::parse(MIN_SIGNING_AGENT),
    ) else {
        return Ok(());
    };
    if v < min {
        return Err(Error::PreconditionFailed(format!(
            "The Kubeify agent on main server {name} runs {v}. Update it to {min} or later so it can sign backups."
        )));
    }
    Ok(())
}

fn no_agent() -> Error {
    Error::Unavailable(
        "Kubeify can’t export its database because the main server isn’t connected. Check `kubeify status` on the main Kubeify server."
            .into(),
    )
}

/// The database source for the agent.
fn database_source(state: &AppState, install: &InstallSettings) -> DatabaseSource {
    let prefix = if install.prefix.is_empty() {
        "kubeify"
    } else {
        install.prefix.as_str()
    };
    if install.database == "external" {
        let url = state.config.database.url.expose();
        // A private CA (`sslrootcert`) exists only in this container: its
        // contents go to the dump helper.
        let root_cert_pem = kubeify_core::selfbackup::split_db_password(url)
            .ok()
            .and_then(|s| s.root_cert_path)
            .and_then(|p| std::fs::read(p).ok())
            .unwrap_or_default();
        DatabaseSource::External {
            url: kubeify_core::SecretString::new(url),
            image: install.postgres_image.clone().unwrap_or_default(),
            root_cert_pem,
        }
    } else {
        DatabaseSource::Bundled {
            container: format!("{prefix}-postgres"),
            user: "kubeify".into(),
            database: "kubeify".into(),
        }
    }
}

/// Major version of the connected Postgres server.
async fn postgres_major(state: &AppState) -> u32 {
    sqlx::query_scalar::<_, String>("SHOW server_version_num")
        .fetch_one(&state.pool)
        .await
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .map_or(0, |n| n / 10_000)
}

/// Runs backup `id` (the job body) and records the outcome. Returns the
/// final status and error text, or `None` when the backup was not queued
/// or running any more (nothing done). A job error only for bookkeeping
/// failures.
pub async fn perform(
    state: &AppState,
    pipeline: &dyn Pipeline,
    id: Uuid,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<Option<(&'static str, String)>, JobError> {
    let Some(row) = db::get(&state.pool, id)
        .await
        .map_err(JobError::retryable)?
    else {
        return Err(JobError::permanent(format!(
            "Kubeify couldn’t find the backup with ID {id}."
        )));
    };
    if !matches!(row.status.as_str(), "queued" | "running") {
        return Ok(None);
    }
    let result = execute(state, pipeline, id).await;
    let (status, outcome, error) = match result {
        Ok(o) => {
            let ok = o.destinations.iter().filter(|d| d.ok).count();
            let status = if ok == o.destinations.len() && ok > 0 {
                "succeeded"
            } else if ok > 0 {
                "partial"
            } else {
                "failed"
            };
            let err = o
                .destinations
                .iter()
                .filter(|d| !d.ok)
                .map(|d| format!("{}: {}", d.id, d.error))
                .collect::<Vec<_>>()
                .join("; ");
            (status, Some(o), err)
        }
        Err(e) if is_cancelled() || matches!(e, Error::Cancelled) => {
            ("cancelled", None, e.public_message())
        }
        Err(e) => {
            if e.code() == kubeify_core::ErrorCode::Internal {
                tracing::error!(backup = %id, error = %e, "self-backup failed");
            }
            ("failed", None, e.public_message())
        }
    };
    let destinations = serde_json::to_value(
        outcome
            .as_ref()
            .map(|o| o.destinations.clone())
            .unwrap_or_default(),
    )
    .unwrap_or_else(|_| serde_json::json!([]));
    let (plain, stored) = outcome.as_ref().map_or((0, 0), |o| {
        (
            i64::try_from(o.plaintext_size).unwrap_or(i64::MAX),
            i64::try_from(o.stored_size).unwrap_or(i64::MAX),
        )
    });
    let mut tx = state.pool.begin().await.map_err(JobError::retryable)?;
    let recorded = db::finish(
        &mut *tx,
        id,
        &db::Finished {
            status,
            plaintext_size: plain,
            stored_size: stored,
            destinations: &destinations,
            error: &error,
            // `execute` returns an outcome only after `check_signed`
            // accepted the written manifest.
            verified: outcome.is_some() && matches!(status, "succeeded" | "partial"),
        },
    )
    .await
    .map_err(JobError::retryable)?;
    if recorded {
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new(
                match status {
                    "succeeded" => "self_backup.succeeded",
                    "partial" => "self_backup.partial",
                    "cancelled" => "self_backup.cancelled",
                    _ => "self_backup.failed",
                },
                target(id),
            )
            .metadata(serde_json::json!({
                "trigger": row.trigger,
                "plaintext_size": plain,
                "stored_size": stored,
                "error": error,
            })),
        )
        .await
        .map_err(JobError::retryable)?;
    }
    tx.commit().await.map_err(JobError::retryable)?;
    if matches!(status, "succeeded" | "partial")
        && let Err(e) = apply_retention(state, pipeline).await
    {
        tracing::warn!(error = %e, "self-backup retention failed");
    }
    if let Err(e) = db::trim_history(&state.pool, HISTORY_KEEP).await {
        tracing::warn!(error = %e, "self-backup history trim failed");
    }
    Ok(Some((status, error)))
}

async fn execute(state: &AppState, pipeline: &dyn Pipeline, id: Uuid) -> Result<Outcome, Error> {
    let p = preflight(state).await?;
    let schema_version = db::schema_version(&state.pool).await?;
    let master_key_id = state.keyring.master_key_id().unwrap_or_default().to_owned();
    let recovery_key_id = p.recovery.key_id();
    if !db::mark_running(
        &state.pool,
        id,
        &db::Started {
            server_id: p.server_id.as_uuid(),
            kubeify_version: crate::build_info::VERSION,
            schema_version,
            recovery_key_id: &recovery_key_id,
        },
    )
    .await?
    {
        return Err(Error::Cancelled);
    }
    let labels = Labels {
        kubeify_version: crate::build_info::VERSION.to_owned(),
        schema_version,
        instance_id: p.settings.installation_id,
        master_key_id,
        recovery_key_id: recovery_key_id.clone(),
        database: if p.install.database == "external" {
            "external".into()
        } else {
            "bundled".into()
        },
        postgres_major: postgres_major(state).await,
        source_host: p.source_host.clone(),
    };
    let cek = Cek::generate().map_err(Error::internal)?;
    let key_wraps = vec![
        crate::backup::run::wrap_cek_for_instance(state, id, &cek).await?,
        recovery::wrap_cek(&p.recovery, id, &cek).map_err(Error::internal)?,
    ];
    let mut recovery_sealed = BTreeMap::new();
    let master = state
        .keyring
        .export_master_key()
        .map_err(|e| Error::PreconditionFailed(e.to_string()))?;
    recovery_sealed.insert(
        core_sb::SEALED_MASTER_KEY.to_owned(),
        recovery::seal(
            &p.recovery,
            &core_sb::sealed_label(core_sb::SEALED_MASTER_KEY, id),
            master.expose(),
        )
        .map_err(Error::internal)?,
    );
    drop(master);
    let install_json = serde_json::to_vec(&p.install).map_err(Error::internal)?;
    recovery_sealed.insert(
        core_sb::SEALED_INSTALL.to_owned(),
        recovery::seal(
            &p.recovery,
            &core_sb::sealed_label(core_sb::SEALED_INSTALL, id),
            &install_json,
        )
        .map_err(Error::internal)?,
    );
    let verify_key = p.signing_key.verify_key();
    let server_id = p.server_id;
    let outcome = pipeline
        .run(Plan {
            server_id: p.server_id,
            backup_id: id,
            dir: core_sb::backup_dir(id),
            cek,
            key_wraps,
            labels: labels.to_map(),
            recovery_sealed,
            destinations: p.destinations,
            source: database_source(state, &p.install),
            created_at: OffsetDateTime::now_utc(),
            timeout: RUN_TIMEOUT,
            signing_key: p.signing_key,
        })
        .await?;
    // A backup `kubeify restore` would refuse must not count (DS F1: an
    // agent built before self-backups were signed ignores the signing key
    // and writes an unsigned manifest). Its copies are removed.
    if let Err(e) = check_signed(outcome.manifest.as_ref(), &verify_key, id) {
        let written: Vec<Uuid> = outcome
            .destinations
            .iter()
            .filter(|d| d.ok)
            .map(|d| d.id)
            .collect();
        if !written.is_empty()
            && let Err(d) = pipeline
                .delete(server_id, &written, &core_sb::backup_dir(id))
                .await
        {
            tracing::warn!(backup = %id, error = %d, "cannot remove an unsigned self-backup");
        }
        return Err(e);
    }
    Ok(outcome)
}

/// The first agent release that signs self-backup manifests. An older
/// control-plane agent cannot produce a backup `kubeify restore` accepts.
pub const MIN_SIGNING_AGENT: &str = "0.1.0";

/// Checks a written self-backup's manifest: present, for this backup, and
/// signed by the current manifest signing key.
pub fn check_signed(
    manifest: Option<&kubeify_backup::artifact::Manifest>,
    verify_key: &recovery::ManifestVerifyKey,
    id: Uuid,
) -> Result<(), Error> {
    let refuse = |why: &str| {
        Error::PreconditionFailed(format!(
            "You can’t recover Kubeify from this backup ({why}). Update the Kubeify agent on the main server to {MIN_SIGNING_AGENT} or later so it can sign backups, then back up again."
        ))
    };
    let m = manifest.ok_or_else(|| refuse("The server didn’t return a backup file list."))?;
    if m.meta.backup_id != id {
        return Err(refuse("The file list belongs to another backup."));
    }
    if m.signature.is_none() {
        return Err(refuse("The backup file list is unsigned."));
    }
    m.verify_signature(verify_key)
        .map_err(|_| refuse("The signature on the file list doesn’t match the signing key."))
}

/// Removes backups the retention policy no longer keeps (from every
/// destination they were written to), then marks them pruned.
pub async fn apply_retention(state: &AppState, pipeline: &dyn Pipeline) -> Result<usize, Error> {
    let s = db::settings(&state.pool).await?;
    let stored = db::stored(&state.pool).await?;
    let bound = |v: i32, min: u32| {
        u32::try_from(v)
            .unwrap_or(min)
            .clamp(min, kubeify_core::ops::backup::MAX_KEEP)
    };
    let policy = retention::Policy {
        keep_last: bound(s.keep_last, 1),
        keep_daily: bound(s.keep_daily, 0),
        keep_weekly: bound(s.keep_weekly, 0),
        keep_monthly: bound(s.keep_monthly, 0),
    };
    let prune = retention::to_prune_per_destination(
        &stored
            .iter()
            .map(|b| (b.id, b.created_at, written_to(b)))
            .collect::<Vec<_>>(),
        policy,
    );
    let mut done = 0;
    for (id, from) in prune {
        let Some(b) = stored.iter().find(|b| b.id == id) else {
            continue;
        };
        let all = written_to(b);
        let r = if all.iter().all(|d| from.contains(d)) {
            delete_stored(state, pipeline, b).await
        } else {
            delete_copies(state, pipeline, b, &from).await
        };
        match r {
            Ok(()) => done += 1,
            Err(e) => tracing::warn!(backup = %id, error = %e, "could not prune self-backup"),
        }
    }
    Ok(done)
}

/// Removes a self-backup's copies from `from` only (retention per
/// destination) and records them as pruned in its outcome.
async fn delete_copies(
    state: &AppState,
    pipeline: &dyn Pipeline,
    b: &db::SelfBackup,
    from: &[Uuid],
) -> Result<(), Error> {
    let install: InstallSettings = db::settings(&state.pool)
        .await?
        .install_settings
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let server = match b.server_id {
        Some(s) => ServerId::from_uuid(s),
        None => pick_agent(state, &install).await?.0,
    };
    pipeline
        .delete(server, from, &core_sb::backup_dir(b.id))
        .await?;
    let outcome: Vec<DestinationOutcome> =
        serde_json::from_value::<Vec<DestinationOutcome>>(b.destinations.clone())
            .unwrap_or_default()
            .into_iter()
            .map(|mut d| {
                if from.contains(&d.id) {
                    d.ok = false;
                    d.error = "Removed according to the backup schedule.".into();
                }
                d
            })
            .collect();
    let v = serde_json::to_value(&outcome).map_err(Error::internal)?;
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    db::set_outcome_destinations(&mut *tx, b.id, &v).await?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new("self_backup.copies_pruned", target(b.id))
            .metadata(serde_json::json!({ "destinations": from })),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(())
}

/// Destinations a backup was written to (from its recorded outcome).
#[must_use]
pub fn written_to(b: &db::SelfBackup) -> Vec<Uuid> {
    serde_json::from_value::<Vec<DestinationOutcome>>(b.destinations.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.ok)
        .map(|d| d.id)
        .collect()
}

/// Deletes a backup's data from its destinations and marks it pruned.
pub async fn delete_stored(
    state: &AppState,
    pipeline: &dyn Pipeline,
    b: &db::SelfBackup,
) -> Result<(), Error> {
    let dests = written_to(b);
    if !dests.is_empty() {
        let install: InstallSettings = db::settings(&state.pool)
            .await?
            .install_settings
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let server = match b.server_id {
            Some(s) => ServerId::from_uuid(s),
            None => pick_agent(state, &install).await?.0,
        };
        pipeline
            .delete(server, &dests, &core_sb::backup_dir(b.id))
            .await?;
    }
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    db::mark_pruned(&mut *tx, b.id).await?;
    crate::audit::record_system(&mut tx, AuditEntry::new("self_backup.pruned", target(b.id)))
        .await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(())
}
