//! Log shipping: the agent follows the Docker logs of every Kubeify-managed
//! workload container (replicas, hooks, job runs) and ships the lines to the
//! control plane in batches (`LogBatch` frames on the control stream), which
//! scrubs secret values and stores them (live tail and history).
//!
//! - **Discovery**: every [`SCAN_EVERY`] the agent lists managed containers
//!   with role `replica`, `hook` or `job`; a running one without a follower
//!   gets one (`docker logs --follow --timestamps`), a stopped one is read
//!   once up to its end.
//! - **Cursors**: per container, the timestamp of the last line the control
//!   plane *acknowledged* (`LogBatchAck`), persisted in the state directory
//!   so a restarted agent resumes without gaps and without re-sending
//!   acknowledged lines (lines are delivered at least once; a lost ack can
//!   duplicate one batch).
//! - **Bounds**: per container at most [`RATE_PER_SEC`] lines per second
//!   (burst [`RATE_BURST`]), lines cut at [`MAX_LINE_BYTES`], at most
//!   [`MAX_BUFFERED`] lines buffered while the control plane is unreachable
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

/// How often containers are (re)discovered.
pub const SCAN_EVERY: Duration = Duration::from_secs(2);
/// Lines per second per container before lines are dropped.
pub const RATE_PER_SEC: f64 = 1000.0;
/// Burst of [`RATE_PER_SEC`].
pub const RATE_BURST: f64 = 5000.0;
/// Longest line shipped (longer lines are cut).
pub const MAX_LINE_BYTES: usize = 16 * 1024;
/// Most lines held while the control plane is unreachable.
pub const MAX_BUFFERED: usize = 50_000;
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

/// A line with its timestamp in nanoseconds (for cursors).
#[derive(Debug, Clone)]
struct Line {
    container_id: String,
    ts_ns: i128,
    entry: pb::LogEntry,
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
    meta: Meta,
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
                container_id: meta.id.clone(),
                ts_ns,
                entry: pb::LogEntry {
                    resource_id: meta.resource.clone(),
                    container: meta.name.clone(),
                    container_id: meta.id.clone(),
                    replica: meta.replica,
                    deployment_id: meta.deployment.clone(),
                    role: meta.role.clone(),
                    stream: stream_no,
                    timestamp: Some(proto_ts(ts)),
                    line: text,
                },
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
        let (tx, mut rx) = mpsc::channel::<Line>(20_000);
        let dropped: Dropped = Arc::new(Mutex::new(BTreeMap::new()));
        let mut followers: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
        let mut drained: HashSet<String> = HashSet::new();
        let mut buffer: VecDeque<Line> = VecDeque::new();
        let mut in_flight: BTreeMap<u64, InFlight> = BTreeMap::new();
        let mut next_batch: u64 = 1;
        let mut scan = tokio::time::interval(SCAN_EVERY);
        scan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut flush = tokio::time::interval(Duration::from_millis(500));
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut save = tokio::time::interval(Duration::from_secs(15));
        save.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Newest line received per container (lines already buffered are
        // not read again when a follower restarts).
        let mut seen: HashMap<String, i128> = HashMap::new();
        let mut connected = self.sink.borrow().is_some();
        let child_stop = stop.child_token();
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                _ = scan.tick() => {
                    let mut after = cursors.clone();
                    for (k, v) in &seen {
                        let e = after.entry(k.clone()).or_insert(i128::MIN);
                        *e = (*e).max(*v);
                    }
                    self.scan(&mut followers, &mut drained, &after, &tx, &dropped, &child_stop).await;
                }
                Some(line) = rx.recv() => {
                    let s = seen.entry(line.container_id.clone()).or_insert(i128::MIN);
                    *s = (*s).max(line.ts_ns);
                    buffer.push_back(line);
                    if buffer.len() > MAX_BUFFERED
                        && let Some(old) = buffer.pop_front()
                    {
                        count_drop(&dropped, &old.entry.resource_id, 1);
                    }
                    if buffer.len() >= MAX_BATCH_LINES {
                        flush.reset_immediately();
                    }
                }
                Some(id) = self.acks.recv() => {
                    if let Some(done) = in_flight.remove(&id) {
                        for l in done.lines {
                            let c = cursors.entry(l.container_id).or_insert(i128::MIN);
                            *c = (*c).max(l.ts_ns);
                        }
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
                        requeue(&mut in_flight, &mut buffer, |_| true);
                    }
                    connected = now;
                }
                _ = save.tick() => {
                    // Forget containers that no longer exist.
                    let live: HashSet<String> = self.live_ids().await;
                    if !live.is_empty() {
                        cursors.retain(|k, _| live.contains(k));
                        seen.retain(|k, _| live.contains(k));
                        drained.retain(|k| live.contains(k));
                    }
                    self.save_cursors(&cursors);
                }
                _ = flush.tick() => {
                    requeue(&mut in_flight, &mut buffer, |f| f.sent.elapsed() > ACK_TIMEOUT);
                    let sink = self.sink.borrow().clone();
                    let Some(sink) = sink else { continue };
                    while in_flight.len() < MAX_IN_FLIGHT && (!buffer.is_empty() || has_drops(&dropped)) {
                        let mut lines = Vec::new();
                        let mut bytes = 0;
                        while let Some(l) = buffer.front() {
                            if lines.len() >= MAX_BATCH_LINES || bytes + l.entry.line.len() > MAX_BATCH_BYTES {
                                break;
                            }
                            bytes += l.entry.line.len();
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
                            entries: lines.iter().map(|l| l.entry.clone()).collect(),
                            dropped: dropped_now,
                        };
                        let env = crate::commands::envelope("", Payload::LogBatch(batch));
                        if sink.send(env).await.is_err() {
                            for l in lines.into_iter().rev() {
                                buffer.push_front(l);
                            }
                            break;
                        }
                        in_flight.insert(id, InFlight { sent: Instant::now(), lines });
                    }
                }
            }
        }
        child_stop.cancel();
        for (_, f) in followers {
            f.abort();
        }
        self.save_cursors(&cursors);
    }

    async fn live_ids(&self) -> HashSet<String> {
        let Ok(docker) = self.rt.client() else {
            return HashSet::new();
        };
        super::list_managed(&docker, &[])
            .await
            .map(|l| l.into_iter().filter_map(|c| c.id).collect())
            .unwrap_or_default()
    }

    async fn scan(
        &self,
        followers: &mut HashMap<String, tokio::task::JoinHandle<()>>,
        drained: &mut HashSet<String>,
        cursors: &HashMap<String, i128>,
        tx: &mpsc::Sender<Line>,
        dropped: &Dropped,
        stop: &CancellationToken,
    ) {
        followers.retain(|_, h| !h.is_finished());
        let Ok(docker) = self.rt.client() else { return };
        let Ok(list) = super::list_managed(&docker, &[]).await else {
            return;
        };
        for c in list {
            let labels = c.labels.clone().unwrap_or_default();
            let role = labels.get(naming::LABEL_ROLE).cloned().unwrap_or_default();
            if !SHIPPED_ROLES.contains(&role.as_str()) {
                continue;
            }
            let Some(resource) = labels.get(naming::LABEL_RESOURCE).cloned() else {
                continue;
            };
            let Some(id) = c.id.clone() else { continue };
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
            let meta = Meta {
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
            };
            let h = tokio::spawn(follow(
                docker.clone(),
                meta,
                cursors.get(&id).copied(),
                running,
                tx.clone(),
                dropped.clone(),
                stop.clone(),
            ));
            followers.insert(id, h);
        }
    }
}

fn has_drops(d: &Dropped) -> bool {
    d.lock().is_ok_and(|d| !d.is_empty())
}

/// Moves in-flight batches matching `pred` back to the front of the buffer
/// (oldest first).
fn requeue(
    in_flight: &mut BTreeMap<u64, InFlight>,
    buffer: &mut VecDeque<Line>,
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
    while buffer.len() > MAX_BUFFERED {
        buffer.pop_front();
    }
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

    #[test]
    fn requeue_keeps_order() {
        let line = |n: i128| Line {
            container_id: "c".into(),
            ts_ns: n,
            entry: pb::LogEntry::default(),
        };
        let mut in_flight = BTreeMap::new();
        in_flight.insert(
            1,
            InFlight {
                sent: Instant::now(),
                lines: vec![line(1), line(2)],
            },
        );
        in_flight.insert(
            2,
            InFlight {
                sent: Instant::now(),
                lines: vec![line(3)],
            },
        );
        let mut buffer: VecDeque<Line> = VecDeque::from(vec![line(4)]);
        requeue(&mut in_flight, &mut buffer, |_| true);
        let order: Vec<i128> = buffer.iter().map(|l| l.ts_ns).collect();
        assert_eq!(order, vec![1, 2, 3, 4]);
        assert!(in_flight.is_empty());
    }
}
