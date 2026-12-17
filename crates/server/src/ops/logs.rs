//! Container logs: ingest of agent-shipped batches, secret scrubbing,
//! the day-partitioned store with retention and size caps, search, and the
//! live-tail notification fan-out.
//!
//! ```text
//!  agent (docker logs --follow) ── LogBatch ──▶ holding instance: IngestWorker
//!     check: resource placed on that server ── scrub secret values ── level
//!     INSERT log_lines (partition of the day) + log_usage ── NOTIFY kubeify_logs
//!     LogBatchAck ──▶ agent (cursor advances)
//!  every instance: LISTEN kubeify_logs ──▶ broadcast ──▶ live-tail WebSockets
//!  ops leader: create partitions ahead, drop expired ones, per-resource
//!              retention and size caps
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use kubeify_core::ops::logs::{Level, Secrets, level_of, prepare_exact, scrub_all, secret_values};
use kubeify_core::{DeploymentId, ResourceId, ServerId};
use kubeify_db::ops as db;
use kubeify_db::{DbError, PgPool};
use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use time::{Date, OffsetDateTime};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::agents::AgentHub;
use crate::agents::session::SessionHandle;
use crate::deploy::snapshot;
use crate::secrets::Keyring;

/// NOTIFY channel: resource IDs with new log lines (comma-separated).
pub const CHANNEL_LOGS: &str = "kubeify_logs";
/// How long resource placement is cached for scrubbing.
const CACHE_TTL: Duration = Duration::from_secs(30);
/// How long a release's prepared secrets are cached for scrubbing.
const SECRETS_TTL: Duration = Duration::from_secs(300);
/// Most bytes of secret values the cache of prepared sets holds, each set
/// counted as its values' bytes plus [`SECRETS_ENTRY_BYTES`] (the automaton
/// takes some 25 bytes per byte of values on top). Two sets at the per-set
/// bound ([`kubeify_core::ops::logs::MAX_SECRET_BYTES`]) or thousands of
/// ordinary releases (kilobytes each). Past it the oldest sets are dropped:
/// a dropped set is only prepared again when next needed, so masking never
/// depends on the cache.
const MAX_CACHED_SECRET_BYTES: usize = 8 * 1024 * 1024;
/// What one cached set counts for besides its values (an empty set too).
const SECRETS_ENTRY_BYTES: usize = 1024;
/// Batches queued per agent stream before new ones are refused (the agent
/// re-sends unacknowledged batches).
const INGEST_QUEUE: usize = 8;

/// Stores batches of one agent stream in order and acknowledges them.
#[derive(Debug)]
pub struct IngestWorker {
    tx: mpsc::Sender<pb::LogBatch>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for IngestWorker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl IngestWorker {
    /// Starts the worker of one agent stream.
    #[must_use]
    pub fn spawn(hub: AgentHub, handle: SessionHandle) -> Self {
        let (tx, mut rx) = mpsc::channel::<pb::LogBatch>(INGEST_QUEUE);
        let task = tokio::spawn(async move {
            while let Some(batch) = rx.recv().await {
                let id = batch.batch_id;
                match ingest(hub.pool(), hub.keyring(), handle.server_id, batch).await {
                    Ok(()) => {
                        let _ = handle
                            .send_payload(
                                "",
                                Payload::LogBatchAck(pb::LogBatchAck { batch_id: id }),
                            )
                            .await;
                    }
                    Err(e) => {
                        tracing::warn!(server = %handle.server_id, error = %e, "cannot store container logs");
                    }
                }
            }
        });
        Self { tx, task }
    }

    /// Queues a batch (dropped when the queue is full: the agent re-sends).
    pub fn submit(&self, batch: pb::LogBatch) {
        if self.tx.try_send(batch).is_err() {
            tracing::debug!("log ingest queue full; the agent will re-send");
        }
    }
}

#[derive(Debug, Clone)]
struct Placement {
    server: Option<ServerId>,
    current: Option<DeploymentId>,
    deleted: bool,
    retention_days: i32,
    at: Instant,
}

/// A release and the fingerprint of its sealed snapshot.
type SnapshotKey = (Uuid, String);

/// Process-wide caches (keys are globally unique IDs). Expired entries are
/// swept whenever a new one is inserted, so the maps hold only what was
/// used within the TTL; cached secret values are zeroized when dropped.
/// Secrets are cached prepared (with their automaton), so a log batch, a
/// chat call or a Logs page reading the same snapshot again never rebuilds
/// one.
#[derive(Default)]
struct Caches {
    placement: HashMap<Uuid, Placement>,
    /// By release and a fingerprint of its sealed snapshot: a compose build
    /// seals the snapshot again (with interpolated service secrets) under
    /// the same release, which must not keep the earlier set.
    secrets: HashMap<SnapshotKey, (Instant, Arc<Secrets>)>,
    partitions: BTreeSet<(String, Date)>,
}

impl Caches {
    fn insert_placement(&mut self, resource: Uuid, p: Placement) {
        self.placement.retain(|_, v| v.at.elapsed() < CACHE_TTL);
        self.placement.insert(resource, p);
    }

    /// Caches `set` unless another call prepared the same snapshot first;
    /// returns the one cached. Keeps the cache within
    /// [`MAX_CACHED_SECRET_BYTES`] by dropping the oldest sets.
    fn insert_secrets(&mut self, deployment: SnapshotKey, set: Arc<Secrets>) -> Arc<Secrets> {
        self.insert_secrets_within(deployment, set, MAX_CACHED_SECRET_BYTES)
    }

    fn insert_secrets_within(
        &mut self,
        deployment: SnapshotKey,
        set: Arc<Secrets>,
        cap: usize,
    ) -> Arc<Secrets> {
        self.secrets.retain(|_, (at, _)| at.elapsed() < SECRETS_TTL);
        if let Some((_, cached)) = self.secrets.get(&deployment) {
            return Arc::clone(cached);
        }
        let need = cached_weight(&set);
        if need > cap {
            return set;
        }
        let mut held: usize = self.secrets.values().map(|(_, s)| cached_weight(s)).sum();
        while held + need > cap {
            let Some(oldest) = self
                .secrets
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some((_, s)) = self.secrets.remove(&oldest) {
                held = held.saturating_sub(cached_weight(&s));
            }
        }
        self.secrets
            .insert(deployment, (Instant::now(), Arc::clone(&set)));
        set
    }
}

/// What a prepared set counts for in the cache.
fn cached_weight(s: &Secrets) -> usize {
    SECRETS_ENTRY_BYTES + s.values().iter().map(String::len).sum::<usize>()
}

fn caches() -> &'static Mutex<Caches> {
    static C: OnceLock<Mutex<Caches>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Caches::default()))
}

async fn placement(pool: &PgPool, resource: Uuid) -> Result<Option<Placement>, DbError> {
    if let Some(p) = caches()
        .lock()
        .ok()
        .and_then(|c| c.placement.get(&resource).cloned())
        .filter(|p| p.at.elapsed() < CACHE_TTL)
    {
        return Ok(Some(p));
    }
    let Some(r) = kubeify_db::deploy::get_resource(pool, ResourceId::from_uuid(resource)).await?
    else {
        return Ok(None);
    };
    let settings = db::settings(pool).await?;
    let (own, _) = db::resource_log_limits(pool, resource).await?;
    let p = Placement {
        server: r.server_id,
        current: r.current_deployment_id,
        deleted: r.deleted_at.is_some(),
        retention_days: own
            .unwrap_or(settings.log_retention_days)
            .min(settings.log_retention_days),
        at: Instant::now(),
    };
    if let Ok(mut c) = caches().lock() {
        c.insert_placement(resource, p.clone());
    }
    Ok(Some(p))
}

/// Every secret value of a sealed bundle, as [`secret_values`] lists them
/// (already normalized: give it to [`prepare_exact`] to mask lines): runtime
/// and build variables, secret files and compose services' variables
/// (which may interpolate build-only secrets), as deployment logs are
/// scrubbed.
#[must_use]
pub fn bundle_secrets(b: &snapshot::SecretBundle) -> Vec<String> {
    secret_values(b.secret_values().iter().map(|v| v.as_str().to_owned()))
}

/// Secrets of a release (every secret its sealed snapshot holds), prepared
/// for [`scrub_all`]; empty when they cannot be loaded.
pub async fn release_secrets(
    pool: &PgPool,
    keyring: &Keyring,
    deployment: DeploymentId,
) -> Arc<Secrets> {
    release_secrets_checked(pool, keyring, deployment)
        .await
        .unwrap_or_default()
}

/// Secrets of a release, prepared, or `None` when they cannot be loaded (an
/// unknown deployment, a database or key error): callers that must not
/// show unmasked lines fail closed on `None`. A release without a sealed
/// snapshot has no secrets (an empty set). The automaton is built on a
/// blocking thread, and only successes are cached,
/// per sealed snapshot: each call reads only the snapshot's fingerprint, so
/// one a compose build seals again (fresh nonce, interpolated service
/// secrets) is never served from the cache of the one it replaced.
pub async fn release_secrets_checked(
    pool: &PgPool,
    keyring: &Keyring,
    deployment: DeploymentId,
) -> Option<Arc<Secrets>> {
    let fingerprint = kubeify_db::deploy::snapshot_fingerprint(pool, deployment)
        .await
        .ok()??;
    let key = (deployment.as_uuid(), fingerprint);
    if let Some(s) = caches().lock().ok().and_then(|c| {
        c.secrets
            .get(&key)
            .filter(|(at, _)| at.elapsed() < SECRETS_TTL)
            .map(|(_, v)| Arc::clone(v))
    }) {
        return Some(s);
    }
    // Not cached for this snapshot: read and open it.
    let d = kubeify_db::deploy::get_deployment(pool, deployment)
        .await
        .ok()??;
    let values = match d.secrets_ciphertext.as_ref() {
        None => Vec::new(),
        Some(ct) => bundle_secrets(
            &snapshot::open_bundle(keyring, d.org_id, d.resource_id, ct)
                .await
                .ok()?,
        ),
    };
    let set = Arc::new(
        // `bundle_secrets` normalized them already (`prepare_secrets` would
        // split, sort and deduplicate them a second time, to the same set).
        tokio::task::spawn_blocking(move || prepare_exact(values))
            .await
            .ok()?,
    );
    Some(match caches().lock() {
        Ok(mut c) => c.insert_secrets(key, set),
        Err(_) => set,
    })
}

/// Creates the partition of `day` unless this process knows it exists.
pub async fn ensure_partition(pool: &PgPool, day: Date) -> Result<(), DbError> {
    let opts = pool.connect_options();
    let db_key = format!(
        "{}:{}:{}",
        opts.get_host(),
        opts.get_port(),
        opts.get_database().unwrap_or_default()
    );
    if caches()
        .lock()
        .is_ok_and(|c| c.partitions.contains(&(db_key.clone(), day)))
    {
        return Ok(());
    }
    let mut conn = pool.acquire().await?;
    db::ensure_log_partition(&mut conn, day).await?;
    if let Ok(mut c) = caches().lock() {
        c.partitions.insert((db_key, day));
    }
    Ok(())
}

/// Forgets cached partitions of a database (after dropping some).
fn forget_partitions(pool: &PgPool, days: &[Date]) {
    let opts = pool.connect_options();
    let db_key = format!(
        "{}:{}:{}",
        opts.get_host(),
        opts.get_port(),
        opts.get_database().unwrap_or_default()
    );
    if let Ok(mut c) = caches().lock() {
        for d in days {
            c.partitions.remove(&(db_key.clone(), *d));
        }
    }
}

/// Stores one batch of an agent: lines of resources placed on another
/// server (or unknown/deleted ones) are dropped, secret values scrubbed,
/// timestamps outside the retention window dropped or clamped.
pub async fn ingest(
    pool: &PgPool,
    keyring: &Keyring,
    server: ServerId,
    batch: pb::LogBatch,
) -> Result<(), DbError> {
    let now = OffsetDateTime::now_utc();
    let mut rows = db::NewLogLines::default();
    let mut usage: BTreeMap<(Uuid, Date), (i64, i64, i64)> = BTreeMap::new();
    let mut touched: BTreeSet<Uuid> = BTreeSet::new();
    // A line's release and the current one, each prepared once and cached
    // (see `release_secrets`), scrubbed together.
    let mut secrets: HashMap<(Uuid, Uuid), Vec<Arc<Secrets>>> = HashMap::new();
    for e in batch.entries {
        let Ok(resource) = e.resource_id.parse::<Uuid>() else {
            continue;
        };
        let Some(p) = placement(pool, resource).await? else {
            continue;
        };
        if p.deleted || p.server != Some(server) {
            continue;
        }
        let at = e
            .timestamp
            .as_ref()
            .and_then(|t| {
                OffsetDateTime::from_unix_timestamp_nanos(
                    i128::from(t.seconds) * 1_000_000_000 + i128::from(t.nanos),
                )
                .ok()
            })
            .unwrap_or(now);
        // Clock skew: never in the future; older than retention: dropped.
        let at = at.min(now);
        if at < now - time::Duration::days(i64::from(p.retention_days)) {
            continue;
        }
        let deployment = e.deployment_id.parse::<Uuid>().unwrap_or(Uuid::nil());
        let key = (resource, deployment);
        if let std::collections::hash_map::Entry::Vacant(slot) = secrets.entry(key) {
            let mut sets = Vec::new();
            if !deployment.is_nil() {
                sets.push(
                    release_secrets(pool, keyring, DeploymentId::from_uuid(deployment)).await,
                );
            }
            if let Some(cur) = p.current
                && cur.as_uuid() != deployment
            {
                sets.push(release_secrets(pool, keyring, cur).await);
            }
            slot.insert(sets);
        }
        let sets = secrets.get(&key).into_iter().flatten().map(AsRef::as_ref);
        let line = scrub_all(&e.line, sets).into_owned();
        let level = level_of(&line);
        let level = if level == Level::Unknown && e.stream == 2 {
            Level::Unknown
        } else {
            level
        };
        let bytes = i64::try_from(line.len()).unwrap_or(0) + 64;
        let u = usage.entry((resource, at.date())).or_default();
        u.0 += bytes;
        u.1 += 1;
        touched.insert(resource);
        rows.at.push(at);
        rows.resource_id.push(resource);
        rows.container.push(e.container);
        rows.replica.push(i32::try_from(e.replica).unwrap_or(0));
        rows.deployment_id.push(deployment);
        rows.role.push(if e.role.is_empty() {
            "replica".into()
        } else {
            e.role
        });
        rows.stream.push(if e.stream == 2 { 2 } else { 1 });
        rows.level.push(level.as_i16());
        rows.line.push(line);
    }
    for (resource, n) in &batch.dropped {
        let Ok(r) = resource.parse::<Uuid>() else {
            continue;
        };
        if placement(pool, r)
            .await?
            .is_some_and(|p| p.server == Some(server))
        {
            usage.entry((r, now.date())).or_default().2 += i64::try_from(*n).unwrap_or(0);
        }
    }
    if rows.is_empty() && usage.is_empty() {
        return Ok(());
    }
    let days: BTreeSet<Date> = rows.at.iter().map(|t| t.date()).collect();
    for d in days {
        ensure_partition(pool, d).await?;
    }
    let mut tx = pool.begin().await?;
    db::insert_log_lines(&mut tx, server.as_uuid(), &rows).await?;
    for ((r, day), (bytes, lines, dropped)) in usage {
        db::add_log_usage(&mut *tx, r, day, bytes, lines, dropped).await?;
    }
    // Live tails: one notification per batch (IDs fit easily in 8000 bytes
    // for up to ~200 resources; more are split).
    let ids: Vec<String> = touched.iter().map(Uuid::to_string).collect();
    for chunk in ids.chunks(200) {
        kubeify_db::servers::notify(&mut *tx, CHANNEL_LOGS, &chunk.join(",")).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Fans `kubeify_logs` notifications out to this instance's live tails.
///
/// Notifications lost to a reconnect of the shared `LISTEN` connection, or
/// because this listener fell behind, are harmless: each tail also reads
/// the stored log every 2 s (`api::logs`), so a missed wake-up only delays
/// lines by that much.
pub async fn listen(pool: PgPool, tx: broadcast::Sender<Uuid>, stop: CancellationToken) {
    let mut backoff = Duration::from_millis(200);
    loop {
        let listener = async {
            let mut l = kubeify_db::pool::listener(&pool).await?;
            l.listen(CHANNEL_LOGS).await?;
            Ok::<_, sqlx::Error>(l)
        };
        let mut l = tokio::select! {
            () = stop.cancelled() => return,
            r = listener => match r {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, "log notification listener: connect failed");
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(10));
                    continue;
                }
            },
        };
        backoff = Duration::from_millis(200);
        loop {
            let n = tokio::select! {
                () = stop.cancelled() => return,
                n = l.recv() => n,
            };
            match n {
                Ok(n) => {
                    for id in n.payload().split(',') {
                        if let Ok(id) = id.parse::<Uuid>() {
                            let _ = tx.send(id);
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "log notification listener failed; reconnecting");
                    break;
                }
            }
        }
    }
}

/// Leader housekeeping of the log store: partitions for today and the
/// next two days exist; partitions older than the instance retention are
/// dropped; per-resource retention and size caps are enforced (oldest days
/// of a resource first); logs of resources that no longer exist go.
pub async fn maintain(pool: &PgPool) -> Result<(), DbError> {
    let now = OffsetDateTime::now_utc();
    let today = now.date();
    let mut day = today;
    for _ in 0..3 {
        ensure_partition(pool, day).await?;
        day = day.next_day().unwrap_or(day);
    }
    let settings = db::settings(pool).await?;
    let oldest_kept = today - time::Duration::days(i64::from(settings.log_retention_days));
    let mut dropped = Vec::new();
    for d in db::log_partitions(pool).await? {
        if d < oldest_kept {
            let mut conn = pool.acquire().await?;
            db::drop_log_partition(&mut conn, d).await?;
            dropped.push(d);
        }
    }
    if !dropped.is_empty() {
        forget_partitions(pool, &dropped);
        db::delete_log_usage_before(pool, oldest_kept).await?;
        tracing::info!(days = dropped.len(), "dropped expired log partitions");
    }
    for r in db::orphaned_log_resources(pool).await? {
        let mut conn = pool.acquire().await?;
        db::delete_resource_logs(&mut conn, r).await?;
    }
    for (resource, bytes, retention, cap) in db::log_resources(pool).await? {
        let retention = retention
            .unwrap_or(settings.log_retention_days)
            .min(settings.log_retention_days);
        let cutoff_day = today - time::Duration::days(i64::from(retention));
        let mut conn = pool.acquire().await?;
        if retention < settings.log_retention_days {
            let cutoff = cutoff_day.midnight().assume_utc();
            db::delete_resource_logs_before(&mut conn, resource, cutoff, cutoff_day).await?;
        }
        let cap = cap.unwrap_or(settings.log_max_bytes_per_resource);
        if bytes > cap {
            // Drop whole days, oldest first, until under the cap (today is
            // trimmed by its oldest hours instead).
            let usage = db::log_usage(&mut *conn, resource).await?;
            let mut total = bytes;
            for (d, b, _, _) in &usage {
                if total <= cap {
                    break;
                }
                if *d >= today {
                    let cutoff = now - time::Duration::hours(1);
                    db::delete_resource_logs_before(&mut conn, resource, cutoff, *d).await?;
                    break;
                }
                let next = d.next_day().unwrap_or(*d);
                db::delete_resource_logs_before(
                    &mut conn,
                    resource,
                    next.midnight().assume_utc(),
                    next,
                )
                .await?;
                total -= b;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn stored_lines_mask_build_and_compose_secrets() {
        use crate::deploy::snapshot::{SecretBundle, ServiceEnv};
        let mut b = SecretBundle::default();
        b.build_env
            .insert("NPM_TOKEN".into(), "build-secret-npm-1".into());
        b.build_secret.push("NPM_TOKEN".into());
        b.build_env
            .insert("PUBLIC".into(), "public-build-arg".into());
        let mut svc = ServiceEnv::default();
        svc.env
            .insert("DB_PASSWORD".into(), "compose-secret-db-2".into());
        svc.secret_env.push("DB_PASSWORD".into());
        b.services.insert("web".into(), svc);
        b.env.insert(
            "KEY".into(),
            "-----BEGIN KEY-----\n  line-one-xyz  \r\nline-two-xyz\n".into(),
        );
        b.secret_env.push("KEY".into());
        let secrets = super::bundle_secrets(&b);
        // Preparing them as listed gives the set preparing the raw values
        // does (they are normalized once, not twice).
        let raw: Vec<String> = b.secret_values().iter().map(|v| v.to_string()).collect();
        assert_eq!(
            prepare_exact(secrets.clone()).values(),
            prepare_secrets(raw).values()
        );
        assert_eq!(secret_values(secrets.clone()), secrets);
        // What ingest stores for each line (`scrub` with the release's set).
        assert_eq!(
            kubeify_core::ops::logs::scrub(
                "npm build-secret-npm-1, db compose-secret-db-2, public-build-arg, line-one-xyz",
                &prepare_exact(secrets)
            ),
            "npm [redacted], db [redacted], public-build-arg, [redacted]"
        );
    }

    use super::*;
    use kubeify_core::ops::logs::prepare_secrets;

    /// The cache of prepared sets stays within its byte bound by dropping
    /// the oldest sets; a set cached first is the one returned; a set larger
    /// than the bound is used without being cached.
    #[test]
    fn secret_cache_is_bounded() {
        let set = |c: char| Arc::new(prepare_secrets(vec![c.to_string().repeat(3000)]));
        let key = |n: u128| (Uuid::from_u128(n), "fp".to_owned());
        let cap = 2 * (3000 + SECRETS_ENTRY_BYTES) + 10;
        let mut c = Caches::default();
        let a = set('a');
        let got = c.insert_secrets_within(key(1), Arc::clone(&a), cap);
        assert!(Arc::ptr_eq(&got, &a));
        // The same snapshot again: the first set is kept.
        let got = c.insert_secrets_within(key(1), set('z'), cap);
        assert!(Arc::ptr_eq(&got, &a));
        std::thread::sleep(Duration::from_millis(2));
        c.insert_secrets_within(key(2), set('b'), cap);
        std::thread::sleep(Duration::from_millis(2));
        // A third set does not fit: the oldest goes.
        c.insert_secrets_within(key(3), set('c'), cap);
        assert!(!c.secrets.contains_key(&key(1)));
        assert!(c.secrets.contains_key(&key(2)) && c.secrets.contains_key(&key(3)));
        let held: usize = c.secrets.values().map(|(_, s)| cached_weight(s)).sum();
        assert!(held <= cap);
        // Too large to cache at all: returned, nothing dropped for it.
        let big = Arc::new(prepare_secrets(vec!["d".repeat(cap)]));
        let got = c.insert_secrets_within(key(4), Arc::clone(&big), cap);
        assert!(Arc::ptr_eq(&got, &big));
        assert_eq!(c.secrets.len(), 2);
        // The real bound holds many ordinary sets.
        let mut c = Caches::default();
        for n in 0..100 {
            c.insert_secrets(
                key(n),
                Arc::new(prepare_secrets(vec![format!("secret-{n}")])),
            );
        }
        assert_eq!(c.secrets.len(), 100);
    }

    #[test]
    fn partitions_name_days() {
        let d = Date::from_calendar_date(2026, time::Month::December, 2).unwrap();
        assert_eq!(db::log_partition_name(d), "log_lines_p20261202");
        assert_eq!(db::parse_log_partition("log_lines_p20261202"), Some(d));
        assert_eq!(db::parse_log_partition("log_lines_p2026120"), None);
        assert_eq!(db::parse_log_partition("other"), None);
    }
}
