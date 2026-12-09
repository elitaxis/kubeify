//! Durable, Postgres-backed job queue.
//!
//! # Model
//!
//! A job is a row in `jobs` with a `kind` (which handler runs it) and a JSON
//! `payload` (the handler's typed input). Producers call
//! [`JobQueue::enqueue`]; [`Worker`]s claim due jobs with
//! `SELECT ... FOR UPDATE SKIP LOCKED`, so any number of workers on any number
//! of instances can share one queue without double-processing.
//!
//! - **Idempotency**: an optional key deduplicates enqueues per kind while
//!   the job is active and for [`QueueConfig::idempotency_retention`] after it
//!   finished. A duplicate enqueue returns the existing job's ID.
//! - **Leases**: a claim sets a lease with a fresh random `lease_id`; the
//!   worker heartbeats to extend it. If a worker dies, the lease expires and
//!   any worker's reaper requeues the job (or dead-letters it when out of
//!   attempts). Completion is conditional on the `lease_id`, so a stale worker
//!   can never overwrite a reclaimed job.
//! - **Retries**: retryable errors requeue with exponential backoff + jitter
//!   ([`Backoff`]) until `max_attempts`; then the job ends `failed`
//!   (dead letter, kept for inspection and manual [`JobQueue::requeue`]).
//! - **Cancellation** is cooperative: [`JobQueue::cancel`] cancels queued jobs
//!   immediately; for running jobs it sets a flag and `pg_notify`s the owning
//!   worker, which trips the handler's [`CancellationToken`]
//!   (notifications are transient, so after every (re)connect of its LISTEN
//!   connection a worker re-checks its in-flight jobs, and heartbeats also
//!   observe the flag as a last resort).
//! - **Progress**: handlers call [`JobContext::progress`], which persists it
//!   and publishes a [`JobEvent`] (see [`JobEventListener`]).
//! - **Idle cost**: each worker pass first reads the queue's outlook in one
//!   statement (kinds with claimable jobs, the next `run_at`, the earliest
//!   lease expiry, queued jobs with a cancellation request) and runs the
//!   reaper or a class's claim only when that read says it can find
//!   something. An idle worker sleeps until the next job is due or a lease
//!   expires, at most `poll_interval` × [`IDLE_POLL_FACTOR`] and
//!   `reap_interval` (a lease taken after its read); enqueues and
//!   finished jobs wake it through `NOTIFY`.
//!
//! [`CancellationToken`]: tokio_util::sync::CancellationToken

mod backoff;
mod events;
mod handler;
mod worker;

use std::str::FromStr;
use std::time::Duration;

use kubeify_core::JobId;
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgArgumentBuffer, PgTypeInfo, PgValueRef};
use sqlx::{Connection, PgConnection, PgPool, Postgres};
use time::OffsetDateTime;
use uuid::Uuid;

pub use backoff::Backoff;
pub use events::{CHANNEL_AVAILABLE, CHANNEL_CANCEL, CHANNEL_EVENTS, JobEvent, JobEventListener};
pub use handler::{CancelReason, FnHandler, Job, JobContext, JobError, JobHandler, JobRegistry};
pub use worker::{ClassSpec, GENERAL_CLASS, IDLE_POLL_FACTOR, Worker, WorkerConfig, WorkerHandle};

use crate::DbError;
use crate::lock::LockKey;

/// Maximum length of an error/progress message stored per job.
const MAX_MESSAGE_LEN: usize = 4000;
/// Maximum length of a fairness key (bytes; the column allows 128 chars).
const MAX_FAIRNESS_KEY_LEN: usize = 128;
/// How many due jobs of a class a fair claim looks at (in priority/due
/// order) when it picks the next jobs round-robin across fairness keys.
/// Jobs of keys already at their cap are left out before the window is
/// cut, so one key's backlog cannot hide another key's eligible job.
const FAIR_CLAIM_WINDOW: i64 = 2000;

/// Lifecycle state of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Waiting to be claimed (possibly delayed until `run_at`).
    Queued,
    /// Claimed by a worker holding a lease.
    Running,
    /// Finished successfully.
    Succeeded,
    /// Dead-lettered: permanent error or out of attempts.
    Failed,
    /// Cancelled before or during execution.
    Cancelled,
}

impl JobState {
    /// Database / wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Whether the job will never run again on its own.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

/// Error parsing a [`JobState`].
#[derive(Debug, thiserror::Error)]
#[error("unknown job state '{0}'")]
pub struct UnknownJobState(String);

impl FromStr for JobState {
    type Err = UnknownJobState;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            other => return Err(UnknownJobState(other.to_owned())),
        })
    }
}

impl std::fmt::Display for JobState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl sqlx::Type<Postgres> for JobState {
    fn type_info() -> PgTypeInfo {
        <&str as sqlx::Type<Postgres>>::type_info()
    }
    fn compatible(ty: &PgTypeInfo) -> bool {
        <&str as sqlx::Type<Postgres>>::compatible(ty)
    }
}

impl sqlx::Encode<'_, Postgres> for JobState {
    fn encode_by_ref(
        &self,
        buf: &mut PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        <&str as sqlx::Encode<'_, Postgres>>::encode_by_ref(&self.as_str(), buf)
    }
}

impl sqlx::Decode<'_, Postgres> for JobState {
    fn decode(value: PgValueRef<'_>) -> Result<Self, sqlx::error::BoxDynError> {
        let s = <&str as sqlx::Decode<'_, Postgres>>::decode(value)?;
        Ok(s.parse()?)
    }
}

/// A job row as stored.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JobRecord {
    /// Job ID.
    pub id: JobId,
    /// Handler kind.
    pub kind: String,
    /// JSON payload.
    pub payload: serde_json::Value,
    /// Current state.
    pub state: JobState,
    /// Higher runs first.
    pub priority: i16,
    /// Not claimable before this time.
    #[serde(with = "time::serde::rfc3339")]
    pub run_at: OffsetDateTime,
    /// Times claimed so far.
    pub attempts: i32,
    /// Attempts before dead-lettering.
    pub max_attempts: i32,
    /// Dedupe key (while retained).
    pub idempotency_key: Option<String>,
    /// Worker currently holding the lease.
    pub locked_by: Option<String>,
    /// Lease expiry.
    #[serde(with = "time::serde::rfc3339::option")]
    pub lease_expires_at: Option<OffsetDateTime>,
    /// Last heartbeat.
    #[serde(with = "time::serde::rfc3339::option")]
    pub heartbeat_at: Option<OffsetDateTime>,
    /// When cancellation was requested.
    #[serde(with = "time::serde::rfc3339::option")]
    pub cancel_requested_at: Option<OffsetDateTime>,
    /// Why cancellation was requested.
    pub cancel_reason: Option<String>,
    /// Last reported progress, 0–100.
    pub progress_percent: Option<i16>,
    /// Last reported progress message.
    pub progress_message: Option<String>,
    /// Last error message.
    pub last_error: Option<String>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last modification time.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// First claim time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Terminal-state time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

/// Options for [`JobQueue::enqueue`].
#[derive(Debug, Clone, Default)]
pub struct EnqueueOptions {
    /// Dedupe key (per kind). Same key → same job while retained.
    pub idempotency_key: Option<String>,
    /// Higher runs first. Default 0.
    pub priority: i16,
    /// Earliest run time. Default: now.
    pub run_at: Option<OffsetDateTime>,
    /// Overrides [`Job::MAX_ATTEMPTS`].
    pub max_attempts: Option<u32>,
    /// Fairness key (e.g. `org:<uuid>`): a worker class with a per-key cap
    /// ([`ClassSpec::per_key_limit`]) runs at most that many jobs with the
    /// same key at once, across all instances, and claims round-robin
    /// across keys. `None`: not limited.
    pub fairness_key: Option<String>,
}

impl EnqueueOptions {
    /// Default options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the idempotency key.
    #[must_use]
    pub fn idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    /// Sets the priority.
    #[must_use]
    pub fn priority(mut self, priority: i16) -> Self {
        self.priority = priority;
        self
    }

    /// Delays the first run until `at`.
    #[must_use]
    pub fn run_at(mut self, at: OffsetDateTime) -> Self {
        self.run_at = Some(at);
        self
    }

    /// Delays the first run by `delay`.
    #[must_use]
    pub fn delay(mut self, delay: Duration) -> Self {
        // Saturate absurdly long delays at the latest representable time
        // (rather than silently running the job immediately).
        let delay = time::Duration::try_from(delay).unwrap_or(time::Duration::MAX);
        self.run_at = Some(
            OffsetDateTime::now_utc()
                .checked_add(delay)
                .unwrap_or_else(|| time::PrimitiveDateTime::MAX.assume_utc()),
        );
        self
    }

    /// Sets the maximum number of attempts.
    #[must_use]
    pub fn max_attempts(mut self, n: u32) -> Self {
        self.max_attempts = Some(n);
        self
    }

    /// Sets the fairness key (see [`Self::fairness_key`](field@Self::fairness_key)).
    #[must_use]
    pub fn fairness_key(mut self, key: impl Into<String>) -> Self {
        self.fairness_key = Some(key.into());
        self
    }
}

/// Result of an enqueue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enqueued {
    /// A new job was created.
    Created(JobId),
    /// The idempotency key matched an existing job; nothing was created.
    Duplicate(JobId),
}

impl Enqueued {
    /// The job ID (new or existing).
    #[must_use]
    pub const fn id(self) -> JobId {
        match self {
            Self::Created(id) | Self::Duplicate(id) => id,
        }
    }
}

/// Result of a cancel request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The job was queued and is now `cancelled`.
    Cancelled,
    /// The job is running; its handler has been asked to stop.
    Requested,
    /// The job had already finished in the given state.
    AlreadyFinished(JobState),
    /// No such job.
    NotFound,
}

/// Default [`QueueConfig::idempotency_retention`]: 24 hours.
pub const DEFAULT_IDEMPOTENCY_RETENTION: Duration = Duration::from_secs(24 * 3600);

/// Queue-wide settings.
#[derive(Debug, Clone)]
pub struct QueueConfig {
    /// How long an idempotency key keeps deduplicating after the job finished.
    /// Pruning finished jobs sooner than this (see
    /// [`JobQueue::prune_finished`]) shortens deduplication accordingly.
    pub idempotency_retention: Duration,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            idempotency_retention: DEFAULT_IDEMPOTENCY_RETENTION,
        }
    }
}

/// A job claimed by a worker.
#[derive(Debug, Clone)]
pub(crate) struct ClaimedJob {
    pub(crate) id: JobId,
    pub(crate) kind: String,
    pub(crate) payload: serde_json::Value,
    pub(crate) attempts: i32,
    pub(crate) max_attempts: i32,
    pub(crate) lease_id: Uuid,
}

/// What a worker could do now ([`JobQueue::outlook`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct Outlook {
    /// Kinds (of those asked about) with at least one claimable job.
    pub(crate) due_kinds: Vec<String>,
    /// Until the earliest queued job of those kinds is due (zero: due).
    pub(crate) next_run_in: Option<Duration>,
    /// Until the earliest lease of a running job (any kind) expires
    /// (zero: expired).
    pub(crate) lease_expiry_in: Option<Duration>,
    /// A queued job carries a cancellation request.
    pub(crate) stray: bool,
}

impl Outlook {
    /// Whether [`JobQueue::reap_expired`] has something to do.
    pub(crate) fn reap_due(&self) -> bool {
        self.stray || self.lease_expiry_in.is_some_and(|d| d.is_zero())
    }

    /// Whether any of `kinds` has a claimable job.
    pub(crate) fn any_due(&self, kinds: &[String]) -> bool {
        kinds.iter().any(|k| self.due_kinds.contains(k))
    }
}

/// How a claimed job ends.
#[derive(Debug, Clone)]
pub(crate) enum Finish {
    Succeeded,
    Failed(String),
    Cancelled(Option<String>),
    Retry {
        error: String,
        delay: Duration,
    },
    /// Give the job back without counting the attempt (graceful shutdown).
    Release,
}

/// Handle to the job queue. Cheap to clone.
#[derive(Debug, Clone)]
pub struct JobQueue {
    pool: PgPool,
    config: QueueConfig,
}

fn secs(d: Duration) -> f64 {
    d.as_secs_f64()
}

/// `s` cut to at most `max` bytes at a char boundary (no ellipsis).
fn truncate_bytes(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

impl JobQueue {
    /// Creates a queue handle with default settings.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self::with_config(pool, QueueConfig::default())
    }

    /// Creates a queue handle.
    #[must_use]
    pub fn with_config(pool: PgPool, config: QueueConfig) -> Self {
        Self { pool, config }
    }

    /// The underlying pool.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Enqueues a job.
    pub async fn enqueue<J: Job>(
        &self,
        job: &J,
        opts: EnqueueOptions,
    ) -> Result<Enqueued, DbError> {
        let mut tx = self.pool.begin().await?;
        let out = self.enqueue_in(&mut tx, job, opts).await?;
        tx.commit().await?;
        Ok(out)
    }

    /// Enqueues a job on an existing connection/transaction, so it commits
    /// atomically with the caller's domain writes (transactional outbox).
    pub async fn enqueue_in<J: Job>(
        &self,
        conn: &mut PgConnection,
        job: &J,
        opts: EnqueueOptions,
    ) -> Result<Enqueued, DbError> {
        let payload = serde_json::to_value(job)?;
        self.enqueue_raw(conn, J::KIND, payload, J::MAX_ATTEMPTS, opts)
            .await
    }

    /// Untyped enqueue (for generic tooling); prefer [`Self::enqueue`].
    pub async fn enqueue_raw(
        &self,
        conn: &mut PgConnection,
        kind: &str,
        payload: serde_json::Value,
        default_max_attempts: u32,
        opts: EnqueueOptions,
    ) -> Result<Enqueued, DbError> {
        let max_attempts = i32::try_from(opts.max_attempts.unwrap_or(default_max_attempts).max(1))
            .unwrap_or(i32::MAX);
        if kind.is_empty() {
            return Err(DbError::Config("job kind must not be empty".to_owned()));
        }
        let fairness_key = opts
            .fairness_key
            .as_deref()
            .filter(|k| !k.is_empty())
            .map(|k| truncate_bytes(k, MAX_FAIRNESS_KEY_LEN));
        // Run in a savepoint so a failure doesn't poison the caller's tx.
        let mut tx = conn.begin().await?;

        let result = match opts.idempotency_key.as_deref() {
            None => {
                let id = JobId::generate();
                sqlx::query!(
                    r#"INSERT INTO jobs (id, kind, payload, priority, run_at, max_attempts, fairness_key)
                       VALUES ($1, $2, $3, $4, COALESCE($5, now()), $6, $7)"#,
                    id as JobId,
                    kind,
                    payload,
                    opts.priority,
                    opts.run_at,
                    max_attempts,
                    fairness_key,
                )
                .execute(&mut *tx)
                .await?;
                Enqueued::Created(id)
            }
            Some(key) => {
                // Release the key of a long-finished job so it can be reused.
                sqlx::query!(
                    r#"UPDATE jobs SET idempotency_key = NULL, updated_at = now()
                       WHERE kind = $1 AND idempotency_key = $2
                         AND finished_at IS NOT NULL
                         AND finished_at < now() - make_interval(secs => $3)"#,
                    kind,
                    key,
                    secs(self.config.idempotency_retention),
                )
                .execute(&mut *tx)
                .await?;

                let mut outcome = None;
                // Loop covers the race where the conflicting row's key is
                // released between our INSERT and SELECT.
                for _ in 0..3 {
                    let id = JobId::generate();
                    let inserted = sqlx::query_scalar!(
                        r#"INSERT INTO jobs (id, kind, payload, priority, run_at, max_attempts, idempotency_key,
                                             fairness_key)
                           VALUES ($1, $2, $3, $4, COALESCE($5, now()), $6, $7, $8)
                           ON CONFLICT (kind, idempotency_key) WHERE idempotency_key IS NOT NULL
                           DO NOTHING
                           RETURNING id AS "id: JobId""#,
                        id as JobId,
                        kind,
                        payload,
                        opts.priority,
                        opts.run_at,
                        max_attempts,
                        key,
                        fairness_key,
                    )
                    .fetch_optional(&mut *tx)
                    .await?;
                    if let Some(id) = inserted {
                        outcome = Some(Enqueued::Created(id));
                        break;
                    }
                    let existing = sqlx::query_scalar!(
                        r#"SELECT id AS "id: JobId" FROM jobs WHERE kind = $1 AND idempotency_key = $2"#,
                        kind,
                        key,
                    )
                    .fetch_optional(&mut *tx)
                    .await?;
                    if let Some(id) = existing {
                        outcome = Some(Enqueued::Duplicate(id));
                        break;
                    }
                }
                outcome.ok_or_else(|| {
                    DbError::Sqlx(sqlx::Error::Protocol(
                        "idempotent enqueue kept racing; giving up".to_owned(),
                    ))
                })?
            }
        };

        if let Enqueued::Created(id) = result {
            sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL_AVAILABLE, kind)
                .execute(&mut *tx)
                .await?;
            tracing::debug!(job_id = %id, kind, "enqueued job");
        }
        tx.commit().await?;
        Ok(result)
    }

    /// Fetches a job by ID.
    pub async fn get(&self, id: JobId) -> Result<Option<JobRecord>, DbError> {
        let rec = sqlx::query_as!(
            JobRecord,
            r#"SELECT id AS "id: JobId", kind, payload, state AS "state: JobState", priority,
                      run_at, attempts, max_attempts, idempotency_key, locked_by,
                      lease_expires_at, heartbeat_at, cancel_requested_at, cancel_reason,
                      progress_percent, progress_message, last_error, created_at, updated_at,
                      started_at, finished_at
               FROM jobs WHERE id = $1"#,
            id as JobId,
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(rec)
    }

    /// Requests cancellation. Queued jobs are cancelled immediately; running
    /// jobs are signalled and finish as `cancelled` once their handler stops.
    pub async fn cancel(&self, id: JobId, reason: Option<&str>) -> Result<CancelOutcome, DbError> {
        let reason = reason.map(|r| truncate(r, MAX_MESSAGE_LEN));
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query!(
            r#"SELECT kind, state AS "state: JobState", attempts FROM jobs WHERE id = $1 FOR UPDATE"#,
            id as JobId,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(CancelOutcome::NotFound);
        };
        let outcome = match row.state {
            JobState::Queued => {
                sqlx::query!(
                    r#"UPDATE jobs SET state = 'cancelled', cancel_requested_at = now(),
                              cancel_reason = $2, finished_at = now(), updated_at = now()
                       WHERE id = $1"#,
                    id as JobId,
                    reason,
                )
                .execute(&mut *tx)
                .await?;
                let event = JobEvent::State {
                    job_id: id,
                    kind: row.kind,
                    state: JobState::Cancelled,
                    attempt: row.attempts,
                    error: None,
                };
                events::notify(&mut *tx, &event).await?;
                CancelOutcome::Cancelled
            }
            JobState::Running => {
                sqlx::query!(
                    r#"UPDATE jobs SET cancel_requested_at = COALESCE(cancel_requested_at, now()),
                              cancel_reason = COALESCE(cancel_reason, $2), updated_at = now()
                       WHERE id = $1"#,
                    id as JobId,
                    reason,
                )
                .execute(&mut *tx)
                .await?;
                sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL_CANCEL, id.to_string())
                    .execute(&mut *tx)
                    .await?;
                CancelOutcome::Requested
            }
            terminal => CancelOutcome::AlreadyFinished(terminal),
        };
        tx.commit().await?;
        Ok(outcome)
    }

    /// Puts a `failed` or `cancelled` job back in the queue with a fresh
    /// attempt budget. Returns `false` if the job isn't in such a state.
    pub async fn requeue(&self, id: JobId) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        let kind = sqlx::query_scalar!(
            r#"UPDATE jobs SET state = 'queued', attempts = 0, run_at = now(), finished_at = NULL,
                      cancel_requested_at = NULL, cancel_reason = NULL,
                      progress_percent = NULL, progress_message = NULL, updated_at = now()
               WHERE id = $1 AND state IN ('failed', 'cancelled')
               RETURNING kind"#,
            id as JobId,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(kind) = kind else {
            return Ok(false);
        };
        sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL_AVAILABLE, kind)
            .execute(&mut *tx)
            .await?;
        let event = JobEvent::State {
            job_id: id,
            kind,
            state: JobState::Queued,
            attempt: 0,
            error: None,
        };
        events::notify(&mut *tx, &event).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Deletes finished jobs older than `older_than`. Returns the count.
    /// Intended for a leader-only periodic task.
    pub async fn prune_finished(&self, older_than: Duration) -> Result<u64, DbError> {
        let res = sqlx::query!(
            r#"DELETE FROM jobs
               WHERE finished_at IS NOT NULL AND finished_at < now() - make_interval(secs => $1)"#,
            secs(older_than),
        )
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// What the worker loop could do now, in one cheap read: which of
    /// `kinds` have claimable jobs, when the next queued one of them
    /// becomes claimable, when the earliest lease (of any kind) expires,
    /// and whether a queued job carries a cancellation request (all that
    /// `reap_expired` acts on). Times are relative to the database clock.
    pub(crate) async fn outlook(&self, kinds: &[String]) -> Result<Outlook, DbError> {
        let r = sqlx::query!(
            r#"SELECT
                   COALESCE(array_agg(DISTINCT kind) FILTER (
                       WHERE run_at <= now() AND cancel_requested_at IS NULL
                         AND kind = ANY($1)), '{}') AS "due_kinds!",
                   EXTRACT(EPOCH FROM min(run_at) FILTER (
                       WHERE cancel_requested_at IS NULL AND kind = ANY($1)) - now())::float8
                       AS next_run_in,
                   COALESCE(bool_or(cancel_requested_at IS NOT NULL), FALSE) AS "stray!",
                   (SELECT EXTRACT(EPOCH FROM min(lease_expires_at) - now())::float8
                    FROM jobs WHERE state = 'running') AS lease_expiry_in
               FROM jobs WHERE state = 'queued'"#,
            kinds,
        )
        .fetch_one(&self.pool)
        .await?;
        let dur = |s: Option<f64>| s.map(|s| Duration::try_from_secs_f64(s).unwrap_or_default());
        Ok(Outlook {
            due_kinds: r.due_kinds,
            next_run_in: dur(r.next_run_in),
            lease_expiry_in: dur(r.lease_expiry_in),
            stray: r.stray,
        })
    }

    /// Claims up to `limit` due jobs of the given kinds.
    pub(crate) async fn claim(
        &self,
        kinds: &[String],
        limit: usize,
        worker: &str,
        lease: Duration,
    ) -> Result<Vec<ClaimedJob>, DbError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query!(
            r#"WITH next AS (
                   SELECT id FROM jobs
                   WHERE state = 'queued' AND run_at <= now() AND kind = ANY($1)
                     AND cancel_requested_at IS NULL
                   ORDER BY priority DESC, run_at, id
                   LIMIT $2
                   FOR UPDATE SKIP LOCKED
               )
               UPDATE jobs AS j
               SET state = 'running',
                   attempts = j.attempts + 1,
                   lease_id = gen_random_uuid(),
                   locked_by = $3,
                   lease_expires_at = now() + make_interval(secs => $4),
                   heartbeat_at = now(),
                   started_at = COALESCE(j.started_at, now()),
                   progress_percent = NULL,
                   progress_message = NULL,
                   updated_at = now()
               FROM next
               WHERE j.id = next.id
               RETURNING j.id AS "id: JobId", j.kind, j.payload, j.attempts, j.max_attempts,
                         j.lease_id AS "lease_id!""#,
            kinds,
            limit,
            worker,
            secs(lease),
        )
        .fetch_all(&self.pool)
        .await?;
        let mut jobs = Vec::with_capacity(rows.len());
        for r in rows {
            jobs.push(
                self.claimed(
                    r.id,
                    r.kind,
                    r.payload,
                    r.attempts,
                    r.max_attempts,
                    r.lease_id,
                )
                .await,
            );
        }
        Ok(jobs)
    }

    /// Claims up to `limit` due jobs of the given kinds, fairly across
    /// fairness keys: at most `per_key` jobs with the same key run at once
    /// (counted over `kinds` across every instance; jobs without a key are
    /// not limited), and among jobs of equal priority the key with the
    /// fewest running jobs goes first, so one key cannot take every slot
    /// while others wait.
    ///
    /// Claims of one class are serialized cluster-wide with a transaction
    /// advisory lock (`class_lock`), so concurrent claimers never both see
    /// the same running count and exceed the cap. The lock is held only for
    /// the claim statement itself.
    pub(crate) async fn claim_fair(
        &self,
        kinds: &[String],
        limit: usize,
        worker: &str,
        lease: Duration,
        per_key: Option<u32>,
        class_lock: LockKey,
    ) -> Result<Vec<ClaimedJob>, DbError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let per_key = per_key.map(|n| i64::from(n.max(1)));
        let mut tx = self.pool.begin().await?;
        sqlx::query!(
            "SELECT pg_advisory_xact_lock($1, $2)",
            class_lock.namespace,
            class_lock.id
        )
        .execute(&mut *tx)
        .await?;
        let rows = sqlx::query!(
            r#"WITH busy AS (
                   SELECT fairness_key, count(*) AS n FROM jobs
                   WHERE state = 'running' AND kind = ANY($1) AND fairness_key IS NOT NULL
                   GROUP BY fairness_key
               ),
               due AS (
                   -- Keys already at their cap are excluded before the
                   -- window is cut: thousands of one capped key's jobs must
                   -- not fill it and hide another key's eligible job.
                   SELECT q.id, q.fairness_key, q.priority, q.run_at FROM jobs q
                   WHERE q.state = 'queued' AND q.run_at <= now() AND q.kind = ANY($1)
                     AND q.cancel_requested_at IS NULL
                     AND ($6::int8 IS NULL OR q.fairness_key IS NULL
                          OR q.fairness_key NOT IN (
                              SELECT b.fairness_key FROM busy b WHERE b.n >= $6::int8))
                   ORDER BY q.priority DESC, q.run_at, q.id
                   LIMIT $5
               ),
               ranked AS (
                   SELECT d.id, d.priority, d.run_at, d.fairness_key,
                          COALESCE(b.n, 0)
                            + row_number() OVER (PARTITION BY d.fairness_key
                                                 ORDER BY d.priority DESC, d.run_at, d.id)
                            AS slot
                   FROM due d LEFT JOIN busy b ON b.fairness_key = d.fairness_key
               ),
               picked AS (
                   SELECT id FROM ranked
                   WHERE fairness_key IS NULL OR $6::int8 IS NULL OR slot <= $6::int8
                   ORDER BY priority DESC,
                            CASE WHEN fairness_key IS NULL THEN 1 ELSE slot END,
                            run_at, id
                   LIMIT $2
               ),
               next AS (
                   SELECT j.id FROM jobs j JOIN picked p ON p.id = j.id
                   WHERE j.state = 'queued' AND j.cancel_requested_at IS NULL
                   FOR UPDATE OF j SKIP LOCKED
               )
               UPDATE jobs AS j
               SET state = 'running',
                   attempts = j.attempts + 1,
                   lease_id = gen_random_uuid(),
                   locked_by = $3,
                   lease_expires_at = now() + make_interval(secs => $4),
                   heartbeat_at = now(),
                   started_at = COALESCE(j.started_at, now()),
                   progress_percent = NULL,
                   progress_message = NULL,
                   updated_at = now()
               FROM next
               WHERE j.id = next.id
               RETURNING j.id AS "id: JobId", j.kind, j.payload, j.attempts, j.max_attempts,
                         j.lease_id AS "lease_id!""#,
            kinds,
            limit,
            worker,
            secs(lease),
            FAIR_CLAIM_WINDOW,
            per_key,
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut jobs = Vec::with_capacity(rows.len());
        for r in rows {
            jobs.push(
                self.claimed(
                    r.id,
                    r.kind,
                    r.payload,
                    r.attempts,
                    r.max_attempts,
                    r.lease_id,
                )
                .await,
            );
        }
        Ok(jobs)
    }

    /// Publishes the `running` event of a freshly claimed job.
    async fn claimed(
        &self,
        id: JobId,
        kind: String,
        payload: serde_json::Value,
        attempts: i32,
        max_attempts: i32,
        lease_id: Uuid,
    ) -> ClaimedJob {
        let event = JobEvent::State {
            job_id: id,
            kind: kind.clone(),
            state: JobState::Running,
            attempt: attempts,
            error: None,
        };
        if let Err(e) = events::notify(&self.pool, &event).await {
            tracing::warn!(error = %e, "failed to publish job event");
        }
        ClaimedJob {
            id,
            kind,
            payload,
            attempts,
            max_attempts,
            lease_id,
        }
    }

    /// Extends a lease. Returns `None` if the lease was lost, otherwise
    /// whether cancellation has been requested.
    ///
    /// Runs on `pool` (the worker's reserved heartbeat pool, so heartbeats
    /// are not starved when handlers exhaust the main pool).
    pub(crate) async fn heartbeat(
        pool: &PgPool,
        id: JobId,
        lease_id: Uuid,
        lease: Duration,
    ) -> Result<Option<bool>, DbError> {
        let row = sqlx::query_scalar!(
            r#"UPDATE jobs
               SET heartbeat_at = now(),
                   lease_expires_at = now() + make_interval(secs => $3),
                   updated_at = now()
               WHERE id = $1 AND lease_id = $2 AND state = 'running'
               RETURNING cancel_requested_at IS NOT NULL AS "cancel_requested!""#,
            id as JobId,
            lease_id,
            secs(lease),
        )
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }

    /// Of the given in-flight `(job, lease)` pairs, the jobs that are still
    /// held under that lease and whose cancellation has been requested.
    pub(crate) async fn cancel_requested(
        &self,
        running: &[(JobId, Uuid)],
    ) -> Result<Vec<JobId>, DbError> {
        let ids: Vec<Uuid> = running.iter().map(|(id, _)| id.as_uuid()).collect();
        let leases: Vec<Uuid> = running.iter().map(|(_, lease)| *lease).collect();
        let rows = sqlx::query_scalar!(
            r#"SELECT j.id AS "id: JobId"
               FROM jobs j
               JOIN unnest($1::uuid[], $2::uuid[]) AS r(id, lease_id)
                 ON j.id = r.id AND j.lease_id = r.lease_id
               WHERE j.state = 'running' AND j.cancel_requested_at IS NOT NULL"#,
            &ids,
            &leases,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Records progress for a running job and publishes it.
    pub(crate) async fn progress(
        &self,
        id: JobId,
        lease_id: Uuid,
        kind: &str,
        percent: Option<u8>,
        message: &str,
    ) -> Result<bool, DbError> {
        let percent = percent.map(|p| i16::from(p.min(100)));
        let message = truncate(message, MAX_MESSAGE_LEN);
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query!(
            r#"UPDATE jobs SET progress_percent = $3, progress_message = $4, updated_at = now()
               WHERE id = $1 AND lease_id = $2 AND state = 'running'"#,
            id as JobId,
            lease_id,
            percent,
            message,
        )
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if updated {
            let event = JobEvent::Progress {
                job_id: id,
                kind: kind.to_owned(),
                percent: percent.and_then(|p| u8::try_from(p).ok()),
                message: truncate(&message, 1000),
            };
            events::notify(&mut *tx, &event).await?;
        }
        tx.commit().await?;
        Ok(updated)
    }

    /// Moves a claimed job out of `running`. Returns `false` if the lease was
    /// lost (someone else owns the job now) and nothing was written.
    pub(crate) async fn finish(&self, job: &ClaimedJob, finish: Finish) -> Result<bool, DbError> {
        let (state, error, delay, release) = match &finish {
            Finish::Succeeded => (JobState::Succeeded, None, None, false),
            Finish::Failed(e) => (JobState::Failed, Some(e.as_str()), None, false),
            Finish::Cancelled(e) => (JobState::Cancelled, e.as_deref(), None, false),
            Finish::Retry { error, delay } => {
                (JobState::Queued, Some(error.as_str()), Some(*delay), false)
            }
            Finish::Release => (JobState::Queued, None, Some(Duration::ZERO), true),
        };
        let requested = state;
        let error = error.map(|e| truncate(e, MAX_MESSAGE_LEN));
        let mut tx = self.pool.begin().await?;
        // A job whose cancellation was requested is never put back in the
        // queue: a retry or release that races with `cancel` (the request
        // landed after the handler returned but before this update) ends the
        // job `cancelled` instead. `cancel_requested_at` is read from the
        // locked row itself, so if this UPDATE waited for a concurrent
        // `cancel` it sees the committed flag.
        let row = sqlx::query!(
            r#"UPDATE jobs SET
                   state = CASE WHEN $3 = 'queued' AND cancel_requested_at IS NOT NULL
                                THEN 'cancelled' ELSE $3 END,
                   last_error = COALESCE($4, last_error),
                   run_at = CASE WHEN $3 = 'queued' AND cancel_requested_at IS NULL
                                 THEN now() + make_interval(secs => COALESCE($5::float8, 0))
                                 ELSE run_at END,
                   attempts = CASE WHEN $6 THEN GREATEST(attempts - 1, 0) ELSE attempts END,
                   finished_at = CASE WHEN $3 = 'queued' AND cancel_requested_at IS NULL
                                      THEN NULL ELSE now() END,
                   progress_percent = CASE WHEN $3 = 'succeeded' THEN 100
                                           ELSE progress_percent END,
                   lease_id = NULL,
                   locked_by = NULL,
                   lease_expires_at = NULL,
                   updated_at = now()
               WHERE id = $1 AND lease_id = $2 AND state = 'running'
               RETURNING attempts, state AS "state: JobState", fairness_key"#,
            job.id as JobId,
            job.lease_id,
            state.as_str(),
            error,
            delay.map(secs),
            release,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let (attempts, state) = (row.attempts, row.state);
        if state != requested {
            tracing::info!(job_id = %job.id, "cancellation was requested; not requeueing the job");
        }
        let event = JobEvent::State {
            job_id: job.id,
            kind: job.kind.clone(),
            state,
            attempt: attempts,
            error: error.map(|e| truncate(&e, 1000)),
        };
        events::notify(&mut *tx, &event).await?;
        // A finished job with a fairness key frees a per-key slot: wake the
        // workers (on every instance) so a job held back by the cap is
        // claimed now rather than at the next poll.
        if state == JobState::Queued || row.fairness_key.is_some() {
            sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL_AVAILABLE, job.kind)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Requeues (or dead-letters / cancels) running jobs whose lease expired
    /// because their worker died, and cancels any queued job whose
    /// cancellation was requested. Returns how many jobs were affected.
    pub async fn reap_expired(&self) -> Result<u64, DbError> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query!(
            r#"WITH expired AS (
                   SELECT id FROM jobs
                   WHERE state = 'running' AND lease_expires_at < now()
                   ORDER BY lease_expires_at
                   LIMIT 100
                   FOR UPDATE SKIP LOCKED
               )
               UPDATE jobs AS j SET
                   state = CASE
                       WHEN j.cancel_requested_at IS NOT NULL THEN 'cancelled'
                       WHEN j.attempts >= j.max_attempts THEN 'failed'
                       ELSE 'queued' END,
                   finished_at = CASE
                       WHEN j.cancel_requested_at IS NOT NULL OR j.attempts >= j.max_attempts
                       THEN now() ELSE NULL END,
                   run_at = now(),
                   last_error = 'lease expired: worker ' || COALESCE(j.locked_by, 'unknown')
                                || ' stopped heartbeating',
                   lease_id = NULL,
                   locked_by = NULL,
                   lease_expires_at = NULL,
                   updated_at = now()
               FROM expired
               WHERE j.id = expired.id
               RETURNING j.id AS "id: JobId", j.kind, j.state AS "state: JobState", j.attempts,
                         j.last_error"#,
        )
        .fetch_all(&mut *tx)
        .await?;
        // Defensive: a queued job must never carry a cancellation request
        // (`cancel` and `finish` end such jobs `cancelled` directly, and
        // `claim` skips them). Finish any that exist, e.g. from older code.
        let stray = sqlx::query!(
            r#"UPDATE jobs SET state = 'cancelled', finished_at = now(), updated_at = now()
               WHERE state = 'queued' AND cancel_requested_at IS NOT NULL
               RETURNING id AS "id: JobId", kind, attempts"#,
        )
        .fetch_all(&mut *tx)
        .await?;
        for r in &stray {
            tracing::warn!(job_id = %r.id, kind = %r.kind, "cancelled a queued job whose cancellation was requested");
            let event = JobEvent::State {
                job_id: r.id,
                kind: r.kind.clone(),
                state: JobState::Cancelled,
                attempt: r.attempts,
                error: None,
            };
            events::notify(&mut *tx, &event).await?;
        }
        let mut requeued = false;
        for r in &rows {
            tracing::warn!(job_id = %r.id, kind = %r.kind, state = %r.state, "recovered job with expired lease");
            requeued |= r.state == JobState::Queued;
            let event = JobEvent::State {
                job_id: r.id,
                kind: r.kind.clone(),
                state: r.state,
                attempt: r.attempts,
                error: r.last_error.clone(),
            };
            events::notify(&mut *tx, &event).await?;
        }
        if requeued {
            sqlx::query!("SELECT pg_notify($1, '')", CHANNEL_AVAILABLE)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok((rows.len() + stray.len()) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrip() {
        for s in [
            JobState::Queued,
            JobState::Running,
            JobState::Succeeded,
            JobState::Failed,
            JobState::Cancelled,
        ] {
            assert_eq!(s.as_str().parse::<JobState>().unwrap(), s);
            assert_eq!(serde_json::to_string(&s).unwrap(), format!("\"{s}\""));
        }
        assert!("bogus".parse::<JobState>().is_err());
    }

    #[test]
    fn truncation_respects_char_boundaries() {
        assert_eq!(truncate("hello", 10), "hello");
        assert_eq!(truncate("héllo", 2), "h…");
        assert_eq!(truncate("abcdef", 3), "abc…");
    }
}
