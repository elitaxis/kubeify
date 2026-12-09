//! Log shipping: the agent follows the Docker logs of every Kubeify-managed
//! workload container (replicas, hooks, job runs) and ships the lines to the
//! control plane in batches (`LogBatch` frames on the control stream), which
//! scrubs secret values and stores them (live tail and history).
//!
//! - **Discovery**: the agent lists managed containers with role
//!   `replica`, `hook` or `job` whenever Docker reports one started, died,
//!   was removed or renamed (its event stream, reconnected with backoff),
//!   and every [`RESCAN_EVERY`] regardless; a running one without a
//!   follower gets one (`docker logs --follow --timestamps`), a stopped one
//!   is read once up to its end.
//! - **Cursors**: per container, the timestamp of the last line the control
//!   plane *acknowledged* (`LogBatchAck`), persisted in the state directory
//!   so a restarted agent resumes without gaps and without re-sending
//!   acknowledged lines (lines are delivered at least once; a lost ack can
//!   duplicate one batch).
//! - **Bounds**: per container at most [`RATE_PER_SEC`] lines per second
//!   (burst [`RATE_BURST`]), lines cut at [`MAX_LINE_BYTES`], at most
//!   [`MAX_BUFFERED_BYTES`] buffered while the control plane is unreachable
//!   (oldest dropped first). Dropped lines are counted per resource and
//!   reported with the next batch.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bollard::Docker;
use bollard::container::LogOutput;
use futures::StreamExt;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::Runtime;

/// How often containers are listed without a Docker event asking for it
/// (a backstop for missed events).
pub const RESCAN_EVERY: Duration = Duration::from_secs(60);
/// Longest wait before reconnecting to Docker's event stream (the first
/// is 1 s, doubled per failure, with jitter).
pub const EVENTS_MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Lines per second per container before lines are dropped.
pub const RATE_PER_SEC: f64 = 1000.0;
/// Burst of [`RATE_PER_SEC`].
pub const RATE_BURST: f64 = 5000.0;
/// Longest line shipped (longer lines are cut).
pub const MAX_LINE_BYTES: usize = 16 * 1024;
/// Most bytes of lines held while the control plane is unreachable (each
/// line counts its text plus [`LINE_OVERHEAD`]).
pub const MAX_BUFFERED_BYTES: usize = 8 * 1024 * 1024;
/// What a buffered line costs besides its text (its struct, allocation).
pub const LINE_OVERHEAD: usize = 64;
/// Lines between the followers and the shipper (more are dropped and
/// counted; the shipper drains them as they come).
pub const LINE_QUEUE: usize = 2048;
/// Most lines per batch.
pub const MAX_BATCH_LINES: usize = 1000;
/// Most bytes per batch.
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;
/// Batches in flight (sent, not acknowledged).
pub const MAX_IN_FLIGHT: usize = 4;
/// A batch not acknowledged within this time is sent again.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(30);
/// Lines read from a container's existing log when it has no cursor yet.
pub const BACKFILL_LINES: usize = 1000;

type Sink = mpsc::Sender<pb::Envelope>;

/// Roles whose output is shipped.
const SHIPPED_ROLES: &[&str] = &[naming::ROLE_REPLICA, naming::ROLE_HOOK, naming::ROLE_JOB];

/// What a follower knows about its container.
#[derive(Debug, Clone)]
struct Meta {
    id: String,
    name: String,
    resource: String,
    replica: u32,
    deployment: String,
    role: String,
}

/// A line with its timestamp in nanoseconds (for cursors); its container's
/// metadata is shared by all its lines.
#[derive(Debug, Clone)]
struct Line {
    meta: Arc<Meta>,
    ts_ns: i128,
    stream: u32,
    timestamp: prost_types::Timestamp,
    text: String,
}

impl Line {
    fn cost(&self) -> usize {
        self.text.len() + LINE_OVERHEAD
    }

    fn entry(&self) -> pb::LogEntry {
        pb::LogEntry {
            resource_id: self.meta.resource.clone(),
            container: self.meta.name.clone(),
            container_id: self.meta.id.clone(),
            replica: self.meta.replica,
            deployment_id: self.meta.deployment.clone(),
            role: self.meta.role.clone(),
            stream: self.stream,
            timestamp: Some(self.timestamp),
            line: self.text.clone(),
        }
    }
}

/// Lines waiting to be sent, oldest first, bounded by bytes.
#[derive(Debug, Default)]
struct Buffer {
    lines: VecDeque<Line>,
    bytes: usize,
}

impl Buffer {
    fn push_back(&mut self, line: Line, dropped: &Dropped) {
        self.bytes += line.cost();
        self.lines.push_back(line);
        self.trim(dropped);
    }

    fn push_front(&mut self, line: Line) {
        self.bytes += line.cost();
        self.lines.push_front(line);
    }

    fn pop_front(&mut self) -> Option<Line> {
        let l = self.lines.pop_front()?;
        self.bytes = self.bytes.saturating_sub(l.cost());
        Some(l)
    }

    /// Drops the oldest lines past [`MAX_BUFFERED_BYTES`] (counted).
    fn trim(&mut self, dropped: &Dropped) {
        while self.bytes > MAX_BUFFERED_BYTES {
            let Some(old) = self.pop_front() else { break };
            count_drop(dropped, &old.meta.resource, 1);
        }
    }

    fn len(&self) -> usize {
        self.lines.len()
    }

    fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }
}

/// Splits a `docker logs --timestamps` chunk into `(timestamp, text)`
/// lines. Lines without a parseable timestamp get `None`.
#[must_use]
pub fn split_timestamped(chunk: &[u8]) -> Vec<(Option<time::OffsetDateTime>, String)> {
    let text = String::from_utf8_lossy(chunk);
    let mut out = Vec::new();
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.is_empty() {
            continue;
        }
        let (ts, rest) = match raw.split_once(' ') {
            Some((t, r)) => {
                match time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
                {
                    Ok(ts) => (Some(ts), r),
                    Err(_) => (None, raw),
                }
            }
            None => match time::OffsetDateTime::parse(
                raw,
                &time::format_description::well_known::Rfc3339,
            ) {
                // An empty line (only the timestamp).
                Ok(ts) => (Some(ts), ""),
                Err(_) => (None, raw),
            },
        };
        out.push((ts, cut(rest, MAX_LINE_BYTES)));
    }
    out
}

/// `s` cut to at most `max` bytes on a character boundary.
#[must_use]
pub fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// A token bucket.
#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new() -> Self {
        Self {
            tokens: RATE_BURST,
            at: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * RATE_PER_SEC)
            .min(RATE_BURST);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Lines dropped per resource (rate limits, overflow).
type Dropped = Arc<Mutex<BTreeMap<String, u64>>>;

fn count_drop(dropped: &Dropped, resource: &str, n: u64) {
    if let Ok(mut d) = dropped.lock() {
        *d.entry(resource.to_owned()).or_default() += n;
    }
}

fn nanos(t: time::OffsetDateTime) -> i128 {
    t.unix_timestamp_nanos()
}

fn proto_ts(t: time::OffsetDateTime) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: t.unix_timestamp(),
        nanos: i32::try_from(t.nanosecond()).unwrap_or(0),
    }
}

/// Follows (or, for a stopped container, reads to the end) one container's
/// log, sending lines newer than `after_ns`.
async fn follow(
    docker: Docker,
    meta: Arc<Meta>,
    after_ns: Option<i128>,
    running: bool,
    tx: mpsc::Sender<Line>,
    dropped: Dropped,
    stop: CancellationToken,
) {
    let since = after_ns
        .map(|n| i32::try_from(n / 1_000_000_000).unwrap_or(i32::MAX))
        .unwrap_or(0);
    let opts = bollard::query_parameters::LogsOptions {
        follow: running,
        stdout: true,
        stderr: true,
        since,
        until: 0,
        timestamps: true,
        tail: if after_ns.is_some() {
            "all".to_owned()
        } else {
            BACKFILL_LINES.to_string()
        },
    };
    let mut stream = docker.logs(&meta.name, Some(opts));
    let mut bucket = Bucket::new();
    loop {
        let item = tokio::select! {
            () = stop.cancelled() => return,
            i = stream.next() => i,
        };
        let Some(Ok(chunk)) = item else { return };
        let (stream_no, data) = match chunk {
            LogOutput::StdErr { message } => (2, message),
            LogOutput::StdOut { message } | LogOutput::Console { message } => (1, message),
            LogOutput::StdIn { .. } => continue,
        };
        for (ts, text) in split_timestamped(&data) {
            let ts = ts.unwrap_or_else(time::OffsetDateTime::now_utc);
            let ts_ns = nanos(ts);
            if after_ns.is_some_and(|a| ts_ns <= a) {
                continue;
            }
            if !bucket.take() {
                count_drop(&dropped, &meta.resource, 1);
                continue;
            }
            let line = Line {
                meta: meta.clone(),
                ts_ns,
                stream: stream_no,
                timestamp: proto_ts(ts),
                text,
            };
            if tx.try_send(line).is_err() {
                count_drop(&dropped, &meta.resource, 1);
            }
        }
    }
}

/// Cursors persisted in the state directory.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Cursors {
    /// Container ID → last acknowledged timestamp (ns since the epoch, as
    /// a string: JSON numbers are not i128).
    acked: BTreeMap<String, String>,
}

struct InFlight {
    sent: Instant,
    lines: Vec<Line>,
}

/// The shipper.
pub struct Shipper {
    rt: Runtime,
    sink: watch::Receiver<Option<Sink>>,
    acks: mpsc::UnboundedReceiver<u64>,
    state_file: PathBuf,
}

impl std::fmt::Debug for Shipper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shipper")
            .field("state_file", &self.state_file)
            .finish_non_exhaustive()
    }
}

impl Shipper {
    /// A shipper sending on whatever stream `sink` holds; `acks` carries
    /// the batch IDs the control plane acknowledged.
    #[must_use]
    pub fn new(
        rt: Runtime,
        sink: watch::Receiver<Option<Sink>>,
        acks: mpsc::UnboundedReceiver<u64>,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            rt,
            sink,
            acks,
            state_file: state_dir.join("log-cursors.json"),
        }
    }

    fn load_cursors(&self) -> HashMap<String, i128> {
        std::fs::read(&self.state_file)
            .ok()
            .and_then(|b| serde_json::from_slice::<Cursors>(&b).ok())
            .map(|c| {
                c.acked
                    .into_iter()
                    .filter_map(|(k, v)| v.parse().ok().map(|n| (k, n)))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn save_cursors(&self, cursors: &HashMap<String, i128>) {
        let c = Cursors {
            acked: cursors
                .iter()
                .map(|(k, v)| (k.clone(), v.to_string()))
                .collect(),
        };
        if let Ok(b) = serde_json::to_vec(&c) {
            let tmp = self.state_file.with_extension("json.tmp");
            if std::fs::write(&tmp, b).is_ok() {
                let _ = std::fs::rename(&tmp, &self.state_file);
            }
        }
    }

    /// Runs until `stop`.
    #[allow(clippy::too_many_lines)]
    pub async fn run(mut self, stop: CancellationToken) {
        let mut cursors = self.load_cursors();
        let mut cursors_dirty = false;
        let (tx, mut rx) = mpsc::channel::<Line>(LINE_QUEUE);
        let dropped: Dropped = Arc::new(Mutex::new(BTreeMap::new()));
        let mut followers: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
        let mut drained: HashSet<String> = HashSet::new();
        let mut buffer = Buffer::default();
        let mut in_flight: BTreeMap<u64, InFlight> = BTreeMap::new();
        let mut next_batch: u64 = 1;
        let mut rescan = tokio::time::interval(RESCAN_EVERY);
        rescan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut flush = tokio::time::interval(Duration::from_millis(500));
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut save = tokio::time::interval(Duration::from_secs(15));
        save.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Newest line received per container (lines already buffered are
        // not read again when a follower restarts).
        let mut seen: HashMap<String, i128> = HashMap::new();
        let mut connected = self.sink.borrow().is_some();
        let child_stop = stop.child_token();
        // Docker events ask for a scan (coalesced while one runs).
        let (kick_tx, mut kick) = mpsc::channel::<()>(1);
        let events = tokio::spawn(watch_events(self.rt.clone(), kick_tx, child_stop.clone()));
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                tick = async {
                    tokio::select! {
                        _ = rescan.tick() => true,
                        Some(()) = kick.recv() => false,
                    }
                } => {
                    let full = tick;
                    let after = |id: &str| match (cursors.get(id), seen.get(id)) {
                        (Some(a), Some(b)) => Some((*a).max(*b)),
                        (a, b) => a.or(b).copied(),
                    };
                    let live = self.scan(&mut followers, &mut drained, after, &tx, &dropped, &child_stop).await;
                    // Forget containers that no longer exist.
                    if full && let Some(live) = live {
                        let before = cursors.len();
                        cursors.retain(|k, _| live.contains(k));
                        cursors_dirty |= cursors.len() != before;
                        seen.retain(|k, _| live.contains(k));
                        drained.retain(|k| live.contains(k));
                    }
                }
                Some(line) = rx.recv() => {
                    let s = seen.entry(line.meta.id.clone()).or_insert(i128::MIN);
                    *s = (*s).max(line.ts_ns);
                    buffer.push_back(line, &dropped);
                    if buffer.len() >= MAX_BATCH_LINES {
                        flush.reset_immediately();
                    }
                }
                Some(id) = self.acks.recv() => {
                    if let Some(done) = in_flight.remove(&id) {
                        for l in done.lines {
                            let c = cursors.entry(l.meta.id.clone()).or_insert(i128::MIN);
                            *c = (*c).max(l.ts_ns);
                        }
                        cursors_dirty = true;
                    }
                }
                changed = self.sink.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let now = self.sink.borrow().is_some();
                    if !now || !connected {
                        // A new (or no) stream: whatever was in flight is
                        // sent again (at least once).
                        requeue(&mut in_flight, &mut buffer, &dropped, |_| true);
                    }
                    connected = now;
                }
                _ = save.tick() => {
                    if cursors_dirty {
                        self.save_cursors(&cursors);
                        cursors_dirty = false;
                    }
                }
                _ = flush.tick() => {
                    requeue(&mut in_flight, &mut buffer, &dropped, |f| f.sent.elapsed() > ACK_TIMEOUT);
                    let sink = self.sink.borrow().clone();
                    let Some(sink) = sink else { continue };
                    while in_flight.len() < MAX_IN_FLIGHT && (!buffer.is_empty() || has_drops(&dropped)) {
                        // Never wait on a full stream here: lines keep
                        // coming meanwhile; the next flush tries again.
                        let Ok(permit) = sink.try_reserve() else { break };
                        let mut lines = Vec::new();
                        let mut bytes = 0;
                        while let Some(l) = buffer.lines.front() {
                            if lines.len() >= MAX_BATCH_LINES || bytes + l.text.len() > MAX_BATCH_BYTES {
                                break;
                            }
                            bytes += l.text.len();
                            if let Some(l) = buffer.pop_front() {
                                lines.push(l);
                            }
                        }
                        let dropped_now: std::collections::HashMap<String, u64> = dropped
                            .lock()
                            .map(|mut d| std::mem::take(&mut *d).into_iter().collect())
                            .unwrap_or_default();
                        let id = next_batch;
                        next_batch += 1;
                        let batch = pb::LogBatch {
                            batch_id: id,
                            entries: lines.iter().map(Line::entry).collect(),
                            dropped: dropped_now,
                        };
                        permit.send(crate::commands::envelope("", Payload::LogBatch(batch)));
                        in_flight.insert(id, InFlight { sent: Instant::now(), lines });
                    }
                }
            }
        }
        child_stop.cancel();
        events.abort();
        for (_, f) in followers {
            f.abort();
        }
        self.save_cursors(&cursors);
    }

    /// Starts followers for managed containers that need one. Returns the
    /// IDs of all managed containers (`None` when Docker could not list
    /// them).
    async fn scan(
        &self,
        followers: &mut HashMap<String, tokio::task::JoinHandle<()>>,
        drained: &mut HashSet<String>,
        after: impl Fn(&str) -> Option<i128>,
        tx: &mpsc::Sender<Line>,
        dropped: &Dropped,
        stop: &CancellationToken,
    ) -> Option<HashSet<String>> {
        followers.retain(|_, h| !h.is_finished());
        let docker = self.rt.client().ok()?;
        let list = super::list_managed(&docker, &[]).await.ok()?;
        let mut live = HashSet::with_capacity(list.len());
        for c in list {
            let Some(id) = c.id.clone() else { continue };
            live.insert(id.clone());
            let labels = c.labels.clone().unwrap_or_default();
            let role = labels.get(naming::LABEL_ROLE).cloned().unwrap_or_default();
            if !SHIPPED_ROLES.contains(&role.as_str()) {
                continue;
            }
            let Some(resource) = labels.get(naming::LABEL_RESOURCE).cloned() else {
                continue;
            };
            if followers.contains_key(&id) {
                continue;
            }
            let running = c.state == Some(bollard::models::ContainerSummaryStateEnum::RUNNING);
            if !running {
                if drained.contains(&id) {
                    continue;
                }
                drained.insert(id.clone());
            } else {
                drained.remove(&id);
            }
            let meta = Arc::new(Meta {
                id: id.clone(),
                name: super::summary_name(&c),
                resource,
                replica: labels
                    .get(naming::LABEL_REPLICA)
                    .and_then(|r| r.parse().ok())
                    .unwrap_or(0),
                deployment: labels
                    .get(naming::LABEL_DEPLOYMENT)
                    .cloned()
                    .unwrap_or_default(),
                role,
            });
            let h = tokio::spawn(follow(
                docker.clone(),
                meta,
                after(&id),
                running,
                tx.clone(),
                dropped.clone(),
                stop.clone(),
            ));
            followers.insert(id, h);
        }
        Some(live)
    }
}

/// Docker container events that change what is followed.
const SCAN_EVENTS: &[&str] = &["start", "die", "destroy", "rename"];

/// Follows Docker's event stream for managed containers and asks for a
/// scan on every relevant event and after each (re)connect (events may
/// have been missed meanwhile). Reconnects with backoff and jitter.
async fn watch_events(rt: Runtime, kick: mpsc::Sender<()>, stop: CancellationToken) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        if let Ok(docker) = rt.client() {
            let mut filters = super::label_filter(&[]);
            filters.insert("type".to_owned(), vec!["container".to_owned()]);
            filters.insert(
                "event".to_owned(),
                SCAN_EVENTS.iter().map(|e| (*e).to_owned()).collect(),
            );
            let mut events = docker.events(Some(bollard::query_parameters::EventsOptions {
                filters: Some(filters),
                ..Default::default()
            }));
            let _ = kick.try_send(());
            loop {
                let next = tokio::select! {
                    () = stop.cancelled() => return,
                    e = events.next() => e,
                };
                match next {
                    Some(Ok(_)) => {
                        backoff = Duration::from_secs(1);
                        let _ = kick.try_send(());
                    }
                    Some(Err(e)) => {
                        tracing::debug!(error = %e, "Docker event stream failed");
                        break;
                    }
                    None => break,
                }
            }
        }
        if started.elapsed() > EVENTS_MAX_BACKOFF {
            backoff = Duration::from_secs(1);
        }
        let wait = backoff.mul_f64(crate::control::jitter());
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        backoff = (backoff * 2).min(EVENTS_MAX_BACKOFF);
    }
}

fn has_drops(d: &Dropped) -> bool {
    d.lock().is_ok_and(|d| !d.is_empty())
}

/// Moves in-flight batches matching `pred` back to the front of the buffer
/// (oldest first), then drops the oldest lines past the budget.
fn requeue(
    in_flight: &mut BTreeMap<u64, InFlight>,
    buffer: &mut Buffer,
    dropped: &Dropped,
    pred: impl Fn(&InFlight) -> bool,
) {
    let ids: Vec<u64> = in_flight
        .iter()
        .filter(|(_, f)| pred(f))
        .map(|(id, _)| *id)
        .collect();
    for id in ids.into_iter().rev() {
        if let Some(f) = in_flight.remove(&id) {
            for l in f.lines.into_iter().rev() {
                buffer.push_front(l);
            }
        }
    }
    buffer.trim(dropped);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamped_lines_split() {
        let chunk =
            b"2026-12-02T10:00:00.123456789Z hello world\n2026-12-02T10:00:01Z \nnot-a-time x\n";
        let l = split_timestamped(chunk);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].1, "hello world");
        assert_eq!(l[0].0.unwrap().nanosecond(), 123_456_789);
        assert_eq!(l[1].1, "");
        assert!(l[2].0.is_none());
        assert_eq!(l[2].1, "not-a-time x");
    }

    #[test]
    fn long_lines_are_cut_on_char_boundaries() {
        let s = "é".repeat(10);
        let c = cut(&s, 5);
        assert_eq!(c, "éé");
        assert_eq!(cut("abc", 10), "abc");
    }

    #[test]
    fn buckets_limit_bursts() {
        let mut b = Bucket::new();
        let mut ok = 0;
        for _ in 0..(RATE_BURST as usize + 100) {
            if b.take() {
                ok += 1;
            }
        }
        assert!(ok >= RATE_BURST as usize && ok < RATE_BURST as usize + 100);
    }

    fn line(meta: &Arc<Meta>, n: i128, len: usize) -> Line {
        Line {
            meta: meta.clone(),
            ts_ns: n,
            stream: 1,
            timestamp: prost_types::Timestamp::default(),
            text: "x".repeat(len),
        }
    }

    fn meta() -> Arc<Meta> {
        Arc::new(Meta {
            id: "c".into(),
            name: "n".into(),
            resource: "r".into(),
            replica: 0,
            deployment: "d".into(),
            role: "replica".into(),
        })
    }

    #[test]
    fn requeue_keeps_order() {
        let m = meta();
        let dropped = Dropped::default();
        let mut in_flight = BTreeMap::new();
        in_flight.insert(
            1,
            InFlight {
                sent: Instant::now(),
                lines: vec![line(&m, 1, 1), line(&m, 2, 1)],
            },
        );
        in_flight.insert(
            2,
            InFlight {
                sent: Instant::now(),
                lines: vec![line(&m, 3, 1)],
            },
        );
        let mut buffer = Buffer::default();
        buffer.push_back(line(&m, 4, 1), &dropped);
        requeue(&mut in_flight, &mut buffer, &dropped, |_| true);
        let order: Vec<i128> = buffer.lines.iter().map(|l| l.ts_ns).collect();
        assert_eq!(order, vec![1, 2, 3, 4]);
        assert_eq!(buffer.bytes, 4 * (1 + LINE_OVERHEAD));
        assert!(in_flight.is_empty());
    }

    /// The buffer is bounded by bytes, not lines: long lines take more of
    /// it; the oldest go first and are counted per resource.
    #[test]
    fn buffer_is_bounded_by_bytes() {
        let m = meta();
        let dropped = Dropped::default();
        let mut buffer = Buffer::default();
        let n = 2 * MAX_BUFFERED_BYTES / (MAX_LINE_BYTES + LINE_OVERHEAD);
        for i in 0..n {
            buffer.push_back(
                line(&m, i128::try_from(i).unwrap(), MAX_LINE_BYTES),
                &dropped,
            );
        }
        assert!(buffer.bytes <= MAX_BUFFERED_BYTES);
        let kept = buffer.len();
        assert_eq!(kept, MAX_BUFFERED_BYTES / (MAX_LINE_BYTES + LINE_OVERHEAD));
        assert_eq!(
            dropped.lock().unwrap().get("r").copied(),
            Some(u64::try_from(n - kept).unwrap())
        );
        // The newest are kept.
        assert_eq!(
            buffer.lines.back().unwrap().ts_ns,
            i128::try_from(n - 1).unwrap()
        );
        // Short lines: many more fit.
        let mut small = Buffer::default();
        for i in 0..50_000 {
            small.push_back(line(&m, i, 20), &dropped);
        }
        assert_eq!(small.len(), 50_000);
        // Popping keeps the count.
        while small.pop_front().is_some() {}
        assert_eq!(small.bytes, 0);
    }
}
