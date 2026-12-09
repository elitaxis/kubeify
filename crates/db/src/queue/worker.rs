//! Job workers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use kubeify_core::JobId;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use super::handler::{CancelReason, ContextInner, JobContext, JobError, JobRegistry};
use super::{Backoff, CHANNEL_AVAILABLE, CHANNEL_CANCEL, ClaimedJob, Finish, JobQueue, Outlook};
use crate::DbError;
use crate::lock::LockKey;

/// A concurrency class: a group of job kinds with its own slots.
///
/// Every class has its own slots, so busy kinds in one class can never take
/// the capacity of another (short "control" jobs keep running while every
/// deploy slot is busy with a slow server). Kinds that no class lists run in
/// the worker's general class ([`WorkerConfig::concurrency`] slots).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSpec {
    /// Class name (metrics, logs, the claim lock).
    pub name: String,
    /// Job kinds in this class. Kinds without a registered handler are
    /// ignored.
    pub kinds: Vec<String>,
    /// Jobs of this class this worker runs at once.
    pub concurrency: usize,
    /// At most this many jobs of the class with the same fairness key
    /// ([`super::EnqueueOptions::fairness_key`]) run at once **across every
    /// worker** of the cluster, and claims go round-robin across keys.
    /// `None`: no cap (plain priority/due order).
    pub per_key_limit: Option<u32>,
}

impl ClassSpec {
    /// A class with `concurrency` slots and no per-key cap.
    #[must_use]
    pub fn new(name: impl Into<String>, kinds: &[&str], concurrency: usize) -> Self {
        Self {
            name: name.into(),
            kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
            concurrency,
            per_key_limit: None,
        }
    }

    /// Sets the per-key cap.
    #[must_use]
    pub fn per_key(mut self, limit: u32) -> Self {
        self.per_key_limit = Some(limit);
        self
    }
}

/// An idle worker with a live LISTEN connection looks for due jobs at least
/// every `poll_interval` × this (a safety net for wake-ups that never came).
pub const IDLE_POLL_FACTOR: u32 = 6;

/// Added to a lease's remaining time before the worker wakes to reap it.
const LEASE_SLACK: Duration = Duration::from_millis(100);

/// Name of the class running kinds that no [`ClassSpec`] lists.
pub const GENERAL_CLASS: &str = "general";

/// Worker settings.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// Name recorded in `jobs.locked_by` (e.g. `"{hostname}/{instance-id}"`).
    pub name: String,
    /// Slots of the general class: jobs of kinds that no entry of
    /// [`Self::classes`] lists. With no classes, the worker's total
    /// concurrency.
    pub concurrency: usize,
    /// Concurrency classes (see [`ClassSpec`]). A kind may appear in at
    /// most one class.
    pub classes: Vec<ClassSpec>,
    /// Polling interval while the LISTEN connection is down, or while due
    /// jobs wait for a free slot. While it is up, an idle worker sleeps
    /// until the earliest queued job's `run_at`, at most
    /// [`IDLE_POLL_FACTOR`] × this and `reap_interval` (enqueues wake it at once).
    pub poll_interval: Duration,
    /// Lease length; a job whose worker stops heartbeating for this long is
    /// recovered by other workers.
    ///
    /// The worker side enforces the same bound: once the last successful
    /// heartbeat is older than `lease_duration - heartbeat_interval` (e.g.
    /// the database is unreachable), the handler is cancelled with
    /// [`CancelReason::LeaseLost`], aborted if it has not returned within
    /// `cancel_grace`, and its result is discarded. Keep
    /// `heartbeat_interval + cancel_grace` below `lease_duration` so a
    /// stranded handler has stopped before another worker can reclaim the
    /// job (the defaults do: 15 s + 10 s < 60 s).
    pub lease_duration: Duration,
    /// Heartbeat period. Must be at most half of `lease_duration`.
    /// Heartbeats use a reserved connection, so handlers that exhaust the
    /// pool cannot starve them.
    pub heartbeat_interval: Duration,
    /// Longest an idle worker waits before looking for expired leases
    /// again. Every pass reads when the earliest lease expires (and reaps
    /// only when one has), and an idle worker wakes at that expiry; this
    /// bounds the wait for leases taken after that read (by any worker,
    /// which sends no notification).
    pub reap_interval: Duration,
    /// Retry backoff policy.
    pub backoff: Backoff,
    /// On shutdown, how long running handlers may keep running before their
    /// tokens are cancelled (with [`CancelReason::Shutdown`]).
    pub shutdown_grace: Duration,
    /// After cancelling, how long to wait for handlers to return before
    /// aborting them and releasing their jobs.
    pub cancel_grace: Duration,
}

impl WorkerConfig {
    /// Defaults with the given worker name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            concurrency: 4,
            classes: Vec::new(),
            poll_interval: Duration::from_secs(5),
            lease_duration: Duration::from_secs(60),
            heartbeat_interval: Duration::from_secs(15),
            reap_interval: Duration::from_secs(15),
            backoff: Backoff::default(),
            shutdown_grace: Duration::from_secs(30),
            cancel_grace: Duration::from_secs(10),
        }
    }

    fn validate(&self) -> Result<(), DbError> {
        let err = |m: &str| Err(DbError::Config(m.to_owned()));
        if self.name.is_empty() {
            return err("worker name must not be empty");
        }
        if self.concurrency == 0 {
            return err("worker concurrency must be at least 1");
        }
        let mut seen_kinds = std::collections::HashSet::new();
        let mut seen_names = std::collections::HashSet::new();
        for c in &self.classes {
            if c.name.is_empty() || c.name == GENERAL_CLASS {
                return Err(DbError::Config(format!(
                    "job class name '{}' is empty or reserved",
                    c.name
                )));
            }
            if !seen_names.insert(c.name.as_str()) {
                return Err(DbError::Config(format!(
                    "job class '{}' is defined twice",
                    c.name
                )));
            }
            if c.concurrency == 0 {
                return Err(DbError::Config(format!(
                    "job class '{}' needs a concurrency of at least 1",
                    c.name
                )));
            }
            if c.per_key_limit == Some(0) {
                return Err(DbError::Config(format!(
                    "job class '{}': the per-key limit must be at least 1",
                    c.name
                )));
            }
            for k in &c.kinds {
                if !seen_kinds.insert(k.as_str()) {
                    return Err(DbError::Config(format!(
                        "job kind '{k}' is listed in more than one class"
                    )));
                }
            }
        }
        if self.poll_interval.is_zero() || self.reap_interval.is_zero() {
            return err("poll and reap intervals must be positive");
        }
        if self.heartbeat_interval.is_zero() || self.heartbeat_interval * 2 > self.lease_duration {
            return err("heartbeat_interval must be positive and at most half of lease_duration");
        }
        Ok(())
    }
}

/// Executes jobs from a [`JobQueue`] using a [`JobRegistry`].
#[derive(Debug)]
pub struct Worker {
    queue: JobQueue,
    registry: Arc<JobRegistry>,
    config: WorkerConfig,
}

/// Running worker. Dropping it does **not** stop the worker; call
/// [`WorkerHandle::shutdown`].
#[derive(Debug)]
pub struct WorkerHandle {
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl WorkerHandle {
    /// Stops claiming, lets running jobs finish within the grace periods,
    /// releases the rest back to the queue, and waits for the worker to exit.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        if let Err(e) = self.task.await {
            tracing::error!(error = %e, "job worker task failed");
        }
    }

    /// The token that triggers shutdown (e.g. to tie it to a server-wide one).
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Aborts the worker immediately without releasing jobs, as if the
    /// process crashed. Leases expire and other workers recover the jobs.
    pub fn abort(self) {
        self.task.abort();
    }
}

type InFlight = Arc<Mutex<HashMap<JobId, Arc<ContextInner>>>>;

/// Aborts the wrapped task when dropped, so helper tasks never outlive the
/// worker task that owns them (e.g. when it is aborted).
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One class as the worker runs it: its registered kinds and its slots.
#[derive(Debug)]
struct Lane {
    name: String,
    kinds: Vec<String>,
    slots: Arc<Semaphore>,
    per_key_limit: Option<u32>,
    claim_lock: LockKey,
}

/// Splits the registered kinds into lanes: one per configured class that
/// has at least one registered kind, plus the general lane for the rest.
fn lanes(registered: &[String], config: &WorkerConfig) -> Vec<Lane> {
    let mut out = Vec::new();
    let mut classified = std::collections::HashSet::new();
    for c in &config.classes {
        let kinds: Vec<String> = c
            .kinds
            .iter()
            .filter(|k| registered.contains(k))
            .cloned()
            .collect();
        classified.extend(kinds.iter().cloned());
        if kinds.is_empty() {
            continue;
        }
        out.push(Lane {
            claim_lock: LockKey::named(&format!("kubeify.jobs.claim.{}", c.name)),
            name: c.name.clone(),
            kinds,
            slots: Arc::new(Semaphore::new(c.concurrency)),
            per_key_limit: c.per_key_limit,
        });
    }
    let rest: Vec<String> = registered
        .iter()
        .filter(|k| !classified.contains(*k))
        .cloned()
        .collect();
    if !rest.is_empty() {
        out.push(Lane {
            claim_lock: LockKey::named("kubeify.jobs.claim.general"),
            name: GENERAL_CLASS.to_owned(),
            kinds: rest,
            slots: Arc::new(Semaphore::new(config.concurrency)),
            per_key_limit: None,
        });
    }
    out
}

impl Worker {
    /// Creates a worker. Fails on invalid config or an empty registry.
    pub fn new(
        queue: JobQueue,
        registry: JobRegistry,
        config: WorkerConfig,
    ) -> Result<Self, DbError> {
        config.validate()?;
        if registry.kinds().is_empty() {
            return Err(DbError::Config("job registry has no handlers".to_owned()));
        }
        Ok(Self {
            queue,
            registry: Arc::new(registry),
            config,
        })
    }

    /// Starts the worker on the current Tokio runtime.
    pub fn spawn(self) -> WorkerHandle {
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(self.run(shutdown.clone()));
        WorkerHandle { shutdown, task }
    }

    async fn run(self, shutdown: CancellationToken) {
        let kinds = self.registry.kinds();
        let lanes = lanes(&kinds, &self.config);
        let inflight: InFlight = Arc::default();
        let wake = Arc::new(Notify::new());
        let listener_stop = CancellationToken::new();
        let listening = CancellationToken::new();
        let connected = Arc::new(AtomicBool::new(false));
        let mut listener = AbortOnDrop(tokio::spawn(listen(
            self.queue.clone(),
            self.registry.clone(),
            inflight.clone(),
            wake.clone(),
            listening.clone(),
            connected.clone(),
            listener_stop.clone(),
        )));
        let all_kinds: Vec<String> = lanes.iter().flat_map(|l| l.kinds.iter().cloned()).collect();
        let heartbeat_pool = heartbeat_pool(self.queue.pool(), &self.config);
        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut db_errors: u32 = 0;
        // The previous pass claimed jobs: work is flowing, so this pass
        // claims in every class with free slots and reaps on the
        // `reap_interval` clock, without the outlook read (which looks at
        // every queued row).
        let mut busy = false;
        let mut last_reap: Option<Instant> = None;
        for lane in &lanes {
            tracing::info!(
                worker = %self.config.name,
                class = %lane.name,
                kinds = ?lane.kinds,
                concurrency = lane.slots.available_permits(),
                per_key_limit = ?lane.per_key_limit,
                "job worker class"
            );
        }
        tracing::info!(worker = %self.config.name, classes = lanes.len(), "job worker started");

        // Don't claim before cancellation notifications can be received, so
        // a cancel issued right after a claim is never missed. If the
        // listener can't connect, fall back to polling + heartbeats.
        tokio::select! {
            () = shutdown.cancelled() => {}
            () = listening.cancelled() => {}
            () = tokio::time::sleep(LISTENER_STARTUP_WAIT) => {
                tracing::warn!("job listener not ready; claiming with polling only");
            }
        }

        while !shutdown.is_cancelled() {
            while tasks.try_join_next().is_some() {}

            // Unless the previous pass claimed jobs, one cheap read says
            // what there is to do; an idle worker runs nothing else (no
            // reap, no per-class claim transactions).
            let outlook = if busy {
                None
            } else {
                match self.queue.outlook(&all_kinds).await {
                    Ok(o) => Some(o),
                    Err(e) => {
                        tracing::warn!(error = %e, "looking for due jobs failed");
                        db_errors = db_errors.saturating_add(1);
                        tokio::select! {
                            () = shutdown.cancelled() => {}
                            () = tokio::time::sleep(self.error_backoff(db_errors)) => {}
                        }
                        continue;
                    }
                }
            };

            let mut claim_failed = false;
            let reap = match &outlook {
                Some(o) => o.reap_due(),
                None => last_reap.is_none_or(|t| t.elapsed() >= self.config.reap_interval),
            };
            if reap {
                last_reap = Some(Instant::now());
                match self.queue.reap_expired().await {
                    // Requeued jobs are due now: look again.
                    Ok(n) if n > 0 => continue,
                    Ok(_) => {}
                    Err(e) => {
                        claim_failed = true;
                        tracing::warn!(error = %e, "reaping expired job leases failed");
                    }
                }
            }

            let mut claimed_any = false;
            for lane in &lanes {
                let free = lane.slots.available_permits();
                let due = outlook.as_ref().is_none_or(|o| o.any_due(&lane.kinds));
                if free == 0 || shutdown.is_cancelled() || !due {
                    continue;
                }
                // Leases are measured from before the claim was sent, so the
                // worker's lease clock never runs behind the database's.
                let claim_started = TokioInstant::now();
                let claimed = match lane.per_key_limit {
                    Some(_) => {
                        self.queue
                            .claim_fair(
                                &lane.kinds,
                                free,
                                &self.config.name,
                                self.config.lease_duration,
                                lane.per_key_limit,
                                lane.claim_lock,
                            )
                            .await
                    }
                    None => {
                        self.queue
                            .claim(
                                &lane.kinds,
                                free,
                                &self.config.name,
                                self.config.lease_duration,
                            )
                            .await
                    }
                };
                let jobs = match claimed {
                    Ok(jobs) => jobs,
                    Err(e) => {
                        claim_failed = true;
                        tracing::warn!(class = %lane.name, error = %e, "claiming jobs failed");
                        continue;
                    }
                };
                claimed_any |= !jobs.is_empty();
                for job in jobs {
                    let Ok(permit) = lane.slots.clone().try_acquire_owned() else {
                        // Cannot happen (we claimed at most `free`), but never drop a
                        // claimed job: give it back.
                        let _ = self.queue.finish(&job, Finish::Release).await;
                        continue;
                    };
                    let ctx = Arc::new(ContextInner {
                        id: job.id,
                        kind: job.kind.clone(),
                        attempt: u32::try_from(job.attempts).unwrap_or(0),
                        max_attempts: u32::try_from(job.max_attempts).unwrap_or(1),
                        lease_id: job.lease_id,
                        token: CancellationToken::new(),
                        reason: OnceLock::new(),
                        queue: self.queue.clone(),
                    });
                    lock(&inflight).insert(job.id, ctx.clone());
                    let exec = Execution {
                        queue: self.queue.clone(),
                        heartbeat_pool: heartbeat_pool.clone(),
                        registry: self.registry.clone(),
                        config: self.config.clone(),
                        inflight: inflight.clone(),
                        leased_at: claim_started,
                    };
                    let span = tracing::info_span!(
                        "job",
                        job_id = %job.id,
                        kind = %job.kind,
                        class = %lane.name,
                        attempt = job.attempts
                    );
                    tasks.spawn(
                        async move {
                            exec.run(job, ctx).await;
                            drop(permit);
                        }
                        .instrument(span),
                    );
                }
            }
            if claim_failed {
                db_errors = db_errors.saturating_add(1);
            } else {
                db_errors = 0;
            }
            busy = claimed_any;
            let Some(outlook) = outlook else {
                // A busy pass that found nothing: look at the outlook now,
                // after the backoff if its claims failed.
                if claim_failed {
                    tokio::select! {
                        () = shutdown.cancelled() => {}
                        () = tokio::time::sleep(self.error_backoff(db_errors)) => {}
                    }
                }
                continue;
            };
            if claimed_any {
                continue;
            }

            let idle = if db_errors > 0 {
                self.error_backoff(db_errors)
            } else if connected.load(Ordering::Acquire) {
                self.idle_wait(&outlook)
            } else {
                self.config.poll_interval
            };
            tokio::select! {
                () = shutdown.cancelled() => {}
                () = wake.notified() => {}
                () = tokio::time::sleep(idle) => {}
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }

        self.drain(&mut tasks, &inflight).await;
        listener_stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut listener.0).await;
        heartbeat_pool.close().await;
        tracing::info!(worker = %self.config.name, "job worker stopped");
    }

    /// How long an idle worker with a live listener sleeps (from the
    /// outlook read at the top of the pass): until the earliest queued job
    /// is due (enqueues and finished jobs wake it earlier), until the
    /// earliest lease expires (to reap it), or `poll_interval` ×
    /// [`IDLE_POLL_FACTOR`] — always at most `reap_interval`: a job
    /// claimed after the read (no notification says so) whose worker then
    /// crashes is reaped within `reap_interval` of its lease expiring. Due
    /// jobs left unclaimed (no free slot, per-key limits) and expired
    /// leases another worker is reaping are looked at again after
    /// `poll_interval`.
    fn idle_wait(&self, o: &Outlook) -> Duration {
        idle_wait(&self.config, o)
    }

    /// Backoff after `errors` consecutive failed database passes.
    fn error_backoff(&self, errors: u32) -> Duration {
        (self.config.poll_interval * errors.min(6)).min(Duration::from_secs(30))
    }

    async fn drain(&self, tasks: &mut JoinSet<()>, inflight: &InFlight) {
        if tasks.is_empty() {
            return;
        }
        tracing::info!(running = tasks.len(), "waiting for running jobs to finish");
        let all = async { while tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(self.config.shutdown_grace, all)
            .await
            .is_ok()
        {
            return;
        }
        let running: Vec<Arc<ContextInner>> = lock(inflight).values().cloned().collect();
        tracing::warn!(
            running = running.len(),
            "shutdown grace elapsed; cancelling running jobs"
        );
        for ctx in &running {
            ctx.cancel(CancelReason::Shutdown);
        }
        let all = async { while tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(self.config.cancel_grace, all)
            .await
            .is_ok()
        {
            return;
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        let leftover: Vec<Arc<ContextInner>> = lock(inflight).drain().map(|(_, c)| c).collect();
        for ctx in leftover {
            let job = ClaimedJob {
                id: ctx.id,
                kind: ctx.kind.clone(),
                payload: serde_json::Value::Null,
                attempts: 0,
                max_attempts: 0,
                lease_id: ctx.lease_id,
            };
            match self.queue.finish(&job, Finish::Release).await {
                Ok(_) => {
                    tracing::warn!(job_id = %ctx.id, "aborted unresponsive job and released it")
                }
                Err(e) => {
                    tracing::error!(job_id = %ctx.id, error = %e, "failed to release job; its lease will expire")
                }
            }
        }
    }
}

/// [`Worker::idle_wait`].
fn idle_wait(config: &WorkerConfig, o: &Outlook) -> Duration {
    let poll = config.poll_interval;
    let mut wait = (poll * IDLE_POLL_FACTOR).min(config.reap_interval);
    if let Some(left) = o.next_run_in {
        wait = wait.min(if left.is_zero() { poll } else { left });
    }
    if let Some(left) = o.lease_expiry_in {
        // `reap_expired` takes leases strictly past their expiry.
        wait = wait.min(if left.is_zero() {
            poll
        } else {
            left + LEASE_SLACK
        });
    }
    wait.max(Duration::from_millis(10))
}

/// Upper bound on how long a starting worker waits for its LISTEN connection
/// before it starts claiming anyway (relying on polling and heartbeats).
const LISTENER_STARTUP_WAIT: Duration = Duration::from_secs(10);

/// Listens for wake-ups and cancellation requests.
///
/// Notifications are transient: anything sent while the LISTEN connection is
/// not established (before the first connect, or while it reconnects after
/// e.g. a reset connection) is lost. So after every (re)connect — once
/// `LISTEN` is active again — this re-checks the database for cancellations
/// of in-flight jobs and wakes the claim loop ([`resync`]). Heartbeats remain
/// the last-resort fallback.
///
/// `listening` is cancelled (as a one-shot "ready" signal) after the first
/// successful connect and resync.
async fn listen(
    queue: JobQueue,
    registry: Arc<JobRegistry>,
    inflight: InFlight,
    wake: Arc<Notify>,
    listening: CancellationToken,
    connected: Arc<AtomicBool>,
    stop: CancellationToken,
) {
    loop {
        connected.store(false, Ordering::Release);
        let Some(mut listener) = connect_listener(queue.pool(), &stop).await else {
            return;
        };
        connected.store(true, Ordering::Release);
        resync(&queue, &inflight, &wake).await;
        listening.cancel();
        loop {
            // `try_recv` (unlike `recv`) reports a transparent reconnect as
            // `Ok(None)`, so we know notifications may have been missed.
            let n = tokio::select! {
                () = stop.cancelled() => return,
                n = listener.try_recv() => n,
            };
            match n {
                Ok(Some(n)) if n.channel() == CHANNEL_AVAILABLE => {
                    if n.payload().is_empty() || registry.contains(n.payload()) {
                        wake.notify_one();
                    }
                }
                Ok(Some(n)) if n.channel() == CHANNEL_CANCEL => {
                    if let Ok(id) = n.payload().parse::<JobId>()
                        && let Some(ctx) = lock(&inflight).get(&id)
                    {
                        tracing::info!(job_id = %id, "cancellation requested");
                        ctx.cancel(CancelReason::Requested);
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    tracing::warn!("job listener connection was lost and re-established");
                    resync(&queue, &inflight, &wake).await;
                }
                Err(e) => {
                    // Start over with a fresh listener (and resync once it is up).
                    tracing::warn!(error = %e, "job listener error; reconnecting");
                    connected.store(false, Ordering::Release);
                    drop(listener);
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    break;
                }
            }
        }
    }
}

/// Connects a listener and subscribes to the queue channels, retrying until
/// it succeeds or `stop` fires (`None`).
async fn connect_listener(
    pool: &sqlx::PgPool,
    stop: &CancellationToken,
) -> Option<crate::listen::Listener> {
    loop {
        let attempt = async {
            let mut l = crate::pool::listener(pool).await?;
            l.listen_all([CHANNEL_AVAILABLE, CHANNEL_CANCEL]).await?;
            Ok::<_, sqlx::Error>(l)
        };
        tokio::select! {
            () = stop.cancelled() => return None,
            res = attempt => match res {
                Ok(l) => return Some(l),
                Err(e) => {
                    tracing::warn!(error = %e, "job listener connect failed; relying on polling");
                    tokio::select! {
                        () = stop.cancelled() => return None,
                        () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
            }
        }
    }
}

/// Catches up on notifications that may have been missed while the listener
/// was not connected: trips the token of every in-flight job whose
/// cancellation was requested, and wakes the claim loop.
async fn resync(queue: &JobQueue, inflight: &InFlight, wake: &Notify) {
    wake.notify_one();
    let running: Vec<(JobId, uuid::Uuid)> = lock(inflight)
        .values()
        .map(|c| (c.id, c.lease_id))
        .collect();
    if running.is_empty() {
        return;
    }
    match queue.cancel_requested(&running).await {
        Ok(ids) => {
            for id in ids {
                let ctx = lock(inflight).get(&id).cloned();
                if let Some(ctx) = ctx
                    && !ctx.token.is_cancelled()
                {
                    tracing::info!(job_id = %id, "cancellation requested (observed on listener resync)");
                    ctx.cancel(CancelReason::Requested);
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "re-checking job cancellations failed; heartbeats will catch up");
        }
    }
}

/// A reserved, single-connection pool for heartbeats, separate from the
/// main pool that handlers (and the claim loop) use. Connections open lazily
/// and are re-established after failures.
fn heartbeat_pool(main: &PgPool, config: &WorkerConfig) -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .min_connections(0)
        .acquire_timeout(config.heartbeat_interval)
        .idle_timeout(None)
        .connect_lazy_with((*main.connect_options()).clone())
}

struct Execution {
    queue: JobQueue,
    heartbeat_pool: PgPool,
    registry: Arc<JobRegistry>,
    config: WorkerConfig,
    inflight: InFlight,
    /// When the lease was (at the latest) granted.
    leased_at: TokioInstant,
}

impl Execution {
    async fn run(self, job: ClaimedJob, ctx: Arc<ContextInner>) {
        let lease_lost = CancellationToken::new();
        let heartbeat = AbortOnDrop(tokio::spawn(heartbeat_loop(
            self.heartbeat_pool.clone(),
            ctx.clone(),
            Heartbeat {
                every: self.config.heartbeat_interval,
                lease: self.config.lease_duration,
                last_ok: self.leased_at,
            },
            lease_lost.clone(),
        )));

        let result = match self.registry.get(&job.kind) {
            Some(handler) => {
                let fut = handler.call(job.payload.clone(), JobContext { inner: ctx.clone() });
                // Run in its own task so a panicking handler fails the attempt
                // instead of taking the worker down.
                let mut handler_task = AbortOnDrop(tokio::spawn(fut));
                let joined = tokio::select! {
                    r = &mut handler_task.0 => Some(r),
                    () = lease_lost.cancelled() => None,
                };
                // Lease lost: the handler's token has fired. Another worker
                // may soon run the job, so a handler that ignores its token
                // is aborted after `cancel_grace`.
                let joined = match joined {
                    Some(r) => Some(r),
                    None => {
                        match tokio::time::timeout(self.config.cancel_grace, &mut handler_task.0)
                            .await
                        {
                            Ok(r) => Some(r),
                            Err(_) => {
                                tracing::error!(job_id = %job.id, "job handler ignored the lost lease; aborting it");
                                handler_task.0.abort();
                                None
                            }
                        }
                    }
                };
                match joined {
                    Some(Ok(r)) => r,
                    Some(Err(e)) if e.is_panic() => {
                        Err(JobError::retryable("job handler panicked"))
                    }
                    Some(Err(_)) | None => Err(JobError::retryable("job handler task was aborted")),
                }
            }
            None => Err(JobError::permanent(format!(
                "no handler for job kind '{}'",
                job.kind
            ))),
        };
        drop(heartbeat);
        lock(&self.inflight).remove(&job.id);

        let reason = ctx.reason.get().copied();
        if lease_lost.is_cancelled() {
            // The lease may already belong to another worker; never write
            // with it (finish would also refuse a reclaimed lease, but the
            // job may not have been reclaimed *yet*).
            tracing::warn!(job_id = %job.id, "lease lost; discarding result");
            return;
        }
        let finish = match (result, reason) {
            (_, Some(CancelReason::LeaseLost)) => {
                tracing::warn!(job_id = %job.id, "lease lost; discarding result");
                return;
            }
            (Ok(()), _) => Finish::Succeeded,
            (Err(_), Some(CancelReason::Shutdown)) => Finish::Release,
            (Err(e), Some(CancelReason::Requested)) => Finish::Cancelled(match e {
                JobError::Cancelled => None,
                other => Some(other.to_string()),
            }),
            (Err(JobError::Cancelled), None) => Finish::Cancelled(None),
            (Err(JobError::Permanent { message }), None) => Finish::Failed(message),
            (
                Err(JobError::Retryable {
                    message,
                    retry_after,
                }),
                None,
            ) => {
                if job.attempts >= job.max_attempts {
                    Finish::Failed(format!(
                        "{message} (gave up after {} attempts)",
                        job.attempts
                    ))
                } else {
                    let attempt = u32::try_from(job.attempts).unwrap_or(1);
                    Finish::Retry {
                        error: message,
                        delay: retry_after.unwrap_or_else(|| self.config.backoff.delay(attempt)),
                    }
                }
            }
        };
        let label = match &finish {
            Finish::Succeeded => "succeeded",
            Finish::Failed(_) => "failed",
            Finish::Cancelled(_) => "cancelled",
            Finish::Retry { .. } => "retry scheduled",
            Finish::Release => "released",
        };
        match self.queue.finish(&job, finish).await {
            Ok(true) => {
                tracing::info!(job_id = %job.id, kind = %job.kind, outcome = label, "job finished")
            }
            Ok(false) => {
                tracing::warn!(job_id = %job.id, "job lease lost before completion was recorded")
            }
            Err(e) => {
                tracing::error!(job_id = %job.id, error = %e, "recording job outcome failed; lease will expire and the job will be retried")
            }
        }
    }
}

/// Heartbeat timing for one job.
struct Heartbeat {
    every: Duration,
    lease: Duration,
    /// When the lease was last known to be extended (sent time of the last
    /// successful heartbeat, or of the claim).
    last_ok: TokioInstant,
}

/// Extends the lease every `every`, and observes cancellation requests.
///
/// If no heartbeat has succeeded for `lease - every` (database unreachable,
/// pool trouble, ...), or the lease turns out to be gone, the job is
/// cancelled with [`CancelReason::LeaseLost`] and `lost` fires: from that
/// point the worker must assume another worker may run the job.
async fn heartbeat_loop(
    pool: PgPool,
    ctx: Arc<ContextInner>,
    mut hb: Heartbeat,
    lost: CancellationToken,
) {
    let budget = hb.lease.saturating_sub(hb.every);
    let give_up = |why: &str| {
        tracing::warn!(job_id = %ctx.id, "{why}; stopping the job (lease lost)");
        ctx.cancel(CancelReason::LeaseLost);
        lost.cancel();
    };
    let mut interval = tokio::time::interval(hb.every);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        let deadline = hb.last_ok + budget;
        tokio::select! {
            _ = interval.tick() => {}
            () = tokio::time::sleep_until(deadline) => {
                give_up("no successful heartbeat within the lease");
                return;
            }
        }
        let sent = TokioInstant::now();
        let beat = JobQueue::heartbeat(&pool, ctx.id, ctx.lease_id, hb.lease);
        match tokio::time::timeout_at(deadline, beat).await {
            Ok(Ok(Some(cancel_requested))) => {
                hb.last_ok = sent;
                if cancel_requested {
                    ctx.cancel(CancelReason::Requested);
                }
            }
            Ok(Ok(None)) => {
                give_up("the job's lease is no longer held by this worker");
                return;
            }
            Ok(Err(e)) => {
                tracing::warn!(job_id = %ctx.id, error = %e, "job heartbeat failed");
                if TokioInstant::now() >= deadline {
                    give_up("no successful heartbeat within the lease");
                    return;
                }
            }
            Err(_) => {
                give_up("no successful heartbeat within the lease");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outlook(next_run_in: Option<u64>, lease_expiry_in: Option<u64>) -> Outlook {
        Outlook {
            due_kinds: Vec::new(),
            next_run_in: next_run_in.map(Duration::from_secs),
            lease_expiry_in: lease_expiry_in.map(Duration::from_secs),
            stray: false,
        }
    }

    #[test]
    fn idle_wait_is_bounded_by_the_reap_interval() {
        let c = WorkerConfig::new("t");
        assert!(c.poll_interval * IDLE_POLL_FACTOR > c.reap_interval);
        // Nothing queued or running: a job claimed elsewhere after this
        // read and then stranded is still looked at within `reap_interval`.
        assert_eq!(idle_wait(&c, &outlook(None, None)), c.reap_interval);
        assert_eq!(idle_wait(&c, &outlook(Some(3600), None)), c.reap_interval);
        assert_eq!(idle_wait(&c, &outlook(None, Some(3600))), c.reap_interval);
        // Earlier due job or lease expiry.
        assert_eq!(
            idle_wait(&c, &outlook(Some(2), None)),
            Duration::from_secs(2)
        );
        assert_eq!(
            idle_wait(&c, &outlook(None, Some(2))),
            Duration::from_secs(2) + LEASE_SLACK
        );
        // Due now / expired now (another class or worker has it): poll.
        assert_eq!(idle_wait(&c, &outlook(Some(0), None)), c.poll_interval);
        assert_eq!(idle_wait(&c, &outlook(None, Some(0))), c.poll_interval);
    }
}
