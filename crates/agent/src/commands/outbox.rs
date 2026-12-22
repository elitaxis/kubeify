//! The command outbox: frames for the control plane, held while the stream
//! is down or slow, sent in order.
//!
//! Two lanes share one sequence so a command's frames keep their order (a
//! frame is never sent ahead of one the same command queued before it):
//!
//! - the priority lane (results, progress, write reports) is never dropped.
//!   It stays small on its own: a new progress report supersedes the queued
//!   one of the same command (updated in place when nothing of that command
//!   was queued after it, otherwise removed and the new one queued last),
//!   so it holds about one progress frame and one result per command;
//! - the output lane (`LogChunk`: build output, job logs, terminal output)
//!   has a byte budget ([`OUTPUT_BUDGET`]). Over it, the oldest output is
//!   dropped and the command gets a system line saying how much, ahead of
//!   its next frame (or as soon as the queue runs empty, so a command that
//!   sends nothing more still learns of it and no count is kept forever).
//!   Consecutive chunks of one command's stream that queue up are merged
//!   into one frame (up to [`MAX_MERGED_CHUNK`]).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use tokio::sync::{Notify, watch};

use super::{Sink, envelope};

/// Most output bytes held for the control plane (all commands together).
pub(crate) const OUTPUT_BUDGET: usize = 8 * 1024 * 1024;
/// Largest frame queued chunks are merged into.
pub(crate) const MAX_MERGED_CHUNK: usize = 32 * 1024;

/// Output dropped for one command since its last frame went out.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Dropped {
    lines: u64,
    bytes: u64,
}

#[derive(Default)]
struct Queue {
    seq: u64,
    priority: VecDeque<(u64, pb::Envelope)>,
    output: VecDeque<(u64, pb::Envelope)>,
    output_bytes: usize,
    dropped: HashMap<String, Dropped>,
}

fn chunk(env: &pb::Envelope) -> Option<&pb::LogChunk> {
    match &env.payload {
        Some(Payload::LogChunk(c)) => Some(c),
        _ => None,
    }
}

fn chunk_len(env: &pb::Envelope) -> usize {
    chunk(env).map_or(0, |c| c.data.len())
}

/// The system line reporting dropped output.
fn dropped_notice(request_id: &str, d: Dropped) -> pb::Envelope {
    let text = format!(
        "[kubeify-agent: Output lost because the connection to the main Kubeify server was too slow. Lines: {}. Bytes: {}.]\n",
        d.lines, d.bytes
    );
    envelope(
        request_id,
        Payload::LogChunk(pb::LogChunk {
            stream: pb::log_chunk::Stream::System.into(),
            data: text.into_bytes(),
            offset: 0,
        }),
    )
}

impl Queue {
    fn push(&mut self, env: pb::Envelope) {
        if chunk(&env).is_some() {
            self.push_output(env);
        } else {
            self.push_priority(env);
        }
    }

    fn push_priority(&mut self, mut env: pb::Envelope) {
        // A queued progress report of the same command is superseded by the
        // new one: only the latest counts, and `write_started` stays latched.
        // Bare write reports (no progress of their own) only replace each
        // other, so at most two progress frames per command are queued.
        if let Some(Payload::Progress(new)) = &mut env.payload {
            let bare = |p: &pb::Progress| p.percent.is_none() && p.message.is_empty();
            let new_bare = bare(new);
            let queued = self.priority.iter().position(|(_, e)| {
                e.request_id == env.request_id
                    && matches!(&e.payload, Some(Payload::Progress(p)) if bare(p) == new_bare)
            });
            if let Some(i) = queued {
                let old_seq = self.priority[i].0;
                // Anything of this command queued after the old report must
                // not be overtaken by the new one.
                let later = self
                    .priority
                    .iter()
                    .chain(self.output.iter())
                    .any(|(s, e)| *s > old_seq && e.request_id == env.request_id);
                let Some((_, old_env)) = (if later {
                    self.priority.remove(i)
                } else {
                    self.priority
                        .get_mut(i)
                        .map(|(s, e)| (*s, std::mem::take(e)))
                }) else {
                    return;
                };
                if let Some(Payload::Progress(old)) = &old_env.payload {
                    new.write_started |= old.write_started;
                }
                if !later {
                    // Updated in place.
                    self.priority[i].1 = env;
                    return;
                }
            }
        }
        self.seq += 1;
        self.priority.push_back((self.seq, env));
    }

    fn push_output(&mut self, env: pb::Envelope) {
        let len = chunk_len(&env);
        // Merge into the last queued chunk when it is the newest frame of
        // all and the same command and stream.
        let newest_is_output = self
            .output
            .back()
            .is_some_and(|(s, _)| self.priority.back().is_none_or(|(p, _)| p < s));
        if newest_is_output
            && let Some((_, last)) = self.output.back_mut()
            && last.request_id == env.request_id
            && let (Some(Payload::LogChunk(a)), Some(Payload::LogChunk(b))) =
                (&mut last.payload, &env.payload)
            && a.stream == b.stream
            && a.data.len() + b.data.len() <= MAX_MERGED_CHUNK
        {
            a.data.extend_from_slice(&b.data);
        } else {
            self.seq += 1;
            self.output.push_back((self.seq, env));
        }
        self.output_bytes += len;
        while self.output_bytes > OUTPUT_BUDGET {
            let Some((_, old)) = self.output.pop_front() else {
                self.output_bytes = 0;
                break;
            };
            let Some(c) = chunk(&old) else { continue };
            self.output_bytes = self.output_bytes.saturating_sub(c.data.len());
            let d = self.dropped.entry(old.request_id.clone()).or_default();
            let newlines = c.data.iter().filter(|b| **b == b'\n').count();
            d.lines += u64::try_from(newlines.max(1)).unwrap_or(u64::MAX);
            d.bytes += u64::try_from(c.data.len()).unwrap_or(u64::MAX);
        }
    }

    /// The next frame to send, oldest first; a command with dropped output
    /// gets its notice before its next output or result, or once nothing
    /// else is queued.
    fn pop(&mut self) -> Option<pb::Envelope> {
        let from_output = match (self.priority.front(), self.output.front()) {
            (None, None) => {
                // Nothing of these commands is queued any more (their
                // remaining output was dropped, or they went quiet): report
                // now rather than keep the count until a frame that may
                // never come.
                let id = self.dropped.keys().next()?.clone();
                let d = self.dropped.remove(&id)?;
                return Some(dropped_notice(&id, d));
            }
            (Some(_), None) => false,
            (None, Some(_)) => true,
            (Some((p, _)), Some((o, _))) => o < p,
        };
        let next = if from_output {
            &self.output.front()?.1
        } else {
            &self.priority.front()?.1
        };
        // The notice goes ahead of the command's next output or result.
        let progress = matches!(next.payload, Some(Payload::Progress(_)));
        if !progress && let Some(d) = self.dropped.remove(&next.request_id) {
            return Some(dropped_notice(&next.request_id, d));
        }
        if from_output {
            let (_, env) = self.output.pop_front()?;
            self.output_bytes = self.output_bytes.saturating_sub(chunk_len(&env));
            Some(env)
        } else {
            self.priority.pop_front().map(|(_, e)| e)
        }
    }
}

/// The producing side of the outbox (cheap to clone).
#[derive(Clone)]
pub(crate) struct Outbox {
    queue: Arc<Mutex<Queue>>,
    ready: Arc<Notify>,
}

impl Outbox {
    /// A new outbox and the task that forwards its frames to `sink`.
    pub(crate) fn new(sink: watch::Receiver<Option<Sink>>) -> Self {
        let outbox = Self {
            queue: Arc::new(Mutex::new(Queue::default())),
            ready: Arc::new(Notify::new()),
        };
        tokio::spawn(outbox.clone().run(sink));
        outbox
    }

    /// Queues a frame (never waits).
    pub(crate) fn send(&self, env: pb::Envelope) {
        if let Ok(mut q) = self.queue.lock() {
            q.push(env);
        }
        self.ready.notify_one();
    }

    /// The next frame; `None` once the executor is gone (its sink sender
    /// dropped) and nothing is left to send.
    async fn next(&self, sink: &mut watch::Receiver<Option<Sink>>) -> Option<pb::Envelope> {
        loop {
            let notified = self.ready.notified();
            if let Some(env) = self.queue.lock().ok().and_then(|mut q| q.pop()) {
                return Some(env);
            }
            tokio::select! {
                () = notified => {}
                r = sink.changed() => if r.is_err() {
                    return None;
                },
            }
        }
    }

    /// Forwards frames to the current sink in order, holding them while
    /// there is none.
    async fn run(self, mut sink: watch::Receiver<Option<Sink>>) {
        while let Some(mut env) = self.next(&mut sink).await {
            loop {
                let current = sink.borrow_and_update().clone();
                if let Some(s) = current {
                    match s.send(env).await {
                        Ok(()) => break,
                        Err(e) => env = e.0,
                    }
                }
                if sink.changed().await.is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(id: &str, data: &[u8]) -> pb::Envelope {
        envelope(
            id,
            Payload::LogChunk(pb::LogChunk {
                stream: pb::log_chunk::Stream::Stdout.into(),
                data: data.to_vec(),
                offset: 0,
            }),
        )
    }

    fn result(id: &str) -> pb::Envelope {
        envelope(
            id,
            Payload::CommandResult(super::super::result(
                pb::command_result::Status::Succeeded,
                "",
                "",
            )),
        )
    }

    fn progress(id: &str, percent: Option<u32>, message: &str, write: bool) -> pb::Envelope {
        envelope(
            id,
            Payload::Progress(pb::Progress {
                percent,
                message: message.into(),
                write_started: write,
            }),
        )
    }

    fn drain(q: &mut Queue) -> Vec<pb::Envelope> {
        std::iter::from_fn(|| q.pop()).collect()
    }

    /// Over the byte budget the oldest output goes, a notice says how much,
    /// and results (and progress) are never dropped.
    #[test]
    fn output_over_budget_drops_oldest_never_results() {
        let mut q = Queue::default();
        let line = vec![b'x'; 1023];
        let mut line = line;
        line.push(b'\n');
        q.push(progress("a", Some(1), "start", false));
        // Two commands interleaving so nothing merges; 3× the budget.
        let frames = 3 * OUTPUT_BUDGET / line.len();
        for i in 0..frames {
            let id = if i % 2 == 0 { "a" } else { "b" };
            q.push(log(id, &line));
            if i % 1000 == 0 {
                q.push(result(&format!("r{i}")));
            }
        }
        q.push(result("a"));
        q.push(result("b"));
        assert!(q.output_bytes <= OUTPUT_BUDGET);
        let out = drain(&mut q);
        let results: Vec<_> = out
            .iter()
            .filter(|e| matches!(e.payload, Some(Payload::CommandResult(_))))
            .map(|e| e.request_id.clone())
            .collect();
        let expected = frames.div_ceil(1000) + 2;
        assert_eq!(results.len(), expected, "every result is kept");
        assert!(matches!(out[0].payload, Some(Payload::Progress(_))));
        let notices: Vec<_> = out
            .iter()
            .filter_map(|e| match &e.payload {
                Some(Payload::LogChunk(c))
                    if c.stream == i32::from(pb::log_chunk::Stream::System) =>
                {
                    Some((
                        e.request_id.clone(),
                        String::from_utf8_lossy(&c.data).into_owned(),
                    ))
                }
                _ => None,
            })
            .collect();
        assert_eq!(notices.len(), 2, "one notice per command: {notices:?}");
        let kept: usize = out
            .iter()
            .filter(|e| {
                chunk(e).is_some_and(|c| c.stream == i32::from(pb::log_chunk::Stream::Stdout))
            })
            .map(chunk_len)
            .sum();
        assert!(kept <= OUTPUT_BUDGET);
        assert!(kept >= OUTPUT_BUDGET - line.len());
        // The notice counts lines: dropped + kept = sent.
        let dropped_lines: u64 = notices
            .iter()
            .map(|(_, t)| {
                t.split_once("Lines: ")
                    .unwrap()
                    .1
                    .split('.')
                    .next()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            })
            .sum();
        assert_eq!(
            dropped_lines + u64::try_from(kept / line.len()).unwrap(),
            u64::try_from(frames).unwrap()
        );
        // The notice comes before the command's next frame, results last.
        let a_notice = out
            .iter()
            .position(|e| e.request_id == "a" && chunk(e).is_some())
            .unwrap();
        assert_eq!(
            out[a_notice].payload.as_ref().map(|p| matches!(p, Payload::LogChunk(c) if c.stream == i32::from(pb::log_chunk::Stream::System))),
            Some(true)
        );
        let last_a = out.iter().rposition(|e| e.request_id == "a").unwrap();
        assert!(matches!(
            out[last_a].payload,
            Some(Payload::CommandResult(_))
        ));
    }

    /// Frames keep their order across lanes; queued chunks of one stream
    /// merge, up to the merge limit, and not across another frame.
    #[test]
    fn order_kept_and_chunks_merged() {
        let mut q = Queue::default();
        q.push(log("a", b"one\n"));
        q.push(log("a", b"two\n"));
        q.push(progress("a", Some(5), "x", false));
        q.push(log("a", b"three\n"));
        q.push(log("b", b"other\n"));
        q.push(result("a"));
        let out = drain(&mut q);
        let summary: Vec<String> = out
            .iter()
            .map(|e| match &e.payload {
                Some(Payload::LogChunk(c)) => {
                    format!("{}:{}", e.request_id, String::from_utf8_lossy(&c.data))
                }
                Some(Payload::Progress(_)) => format!("{}:progress", e.request_id),
                Some(Payload::CommandResult(_)) => format!("{}:result", e.request_id),
                _ => "?".into(),
            })
            .collect();
        assert_eq!(
            summary,
            [
                "a:one\ntwo\n",
                "a:progress",
                "a:three\n",
                "b:other\n",
                "a:result"
            ]
        );
        // The merge limit.
        let mut q = Queue::default();
        let big = vec![b'y'; MAX_MERGED_CHUNK / 2 + 1];
        q.push(log("a", &big));
        q.push(log("a", &big));
        assert_eq!(drain(&mut q).len(), 2);
    }

    /// A queued progress report is replaced by the next one of the same
    /// command and `write_started` stays latched; bare write reports only
    /// replace each other.
    #[test]
    fn progress_coalesces_and_keeps_write_started() {
        let mut q = Queue::default();
        q.push(progress("a", Some(1), "one", false));
        q.push(progress("b", Some(1), "b", false));
        q.push(progress("a", None, "", true));
        q.push(progress("a", Some(50), "half", true));
        q.push(progress("a", Some(60), "more", false));
        q.push(progress("a", None, "", true));
        let out = drain(&mut q);
        assert_eq!(out.len(), 3);
        // `a`'s reports moved behind its write report (queued after the
        // first of them), which in turn moved behind the latest progress.
        assert_eq!(out[0].request_id, "b");
        let Some(Payload::Progress(p)) = &out[1].payload else {
            panic!("progress")
        };
        assert_eq!(out[1].request_id, "a");
        assert_eq!((p.percent, p.message.as_str()), (Some(60), "more"));
        assert!(p.write_started);
        let Some(Payload::Progress(p)) = &out[2].payload else {
            panic!("the write report")
        };
        assert_eq!(out[2].request_id, "a");
        assert!(p.write_started && p.percent.is_none() && p.message.is_empty());

        // Nothing else of the command queued after it: updated in place,
        // keeping its place among other commands' frames.
        let mut q = Queue::default();
        q.push(progress("a", Some(1), "one", true));
        q.push(log("b", b"b\n"));
        q.push(progress("a", Some(2), "two", false));
        let out = drain(&mut q);
        assert_eq!(out.len(), 2);
        let Some(Payload::Progress(p)) = &out[0].payload else {
            panic!("progress first")
        };
        assert_eq!((p.percent, p.message.as_str()), (Some(2), "two"));
        assert!(p.write_started);
    }

    /// A new progress report never overtakes output its command queued
    /// after the report it supersedes.
    #[test]
    fn progress_never_overtakes_earlier_output() {
        let mut q = Queue::default();
        q.push(progress("a", Some(10), "building", false));
        q.push(log("a", b"step 1\n"));
        q.push(progress("a", Some(90), "pushing", false));
        let out = drain(&mut q);
        assert_eq!(out.len(), 2);
        assert_eq!(chunk(&out[0]).unwrap().data, b"step 1\n");
        let Some(Payload::Progress(p)) = &out[1].payload else {
            panic!("progress last")
        };
        assert_eq!((p.percent, p.message.as_str()), (Some(90), "pushing"));
    }

    /// A command whose queued output was all dropped and that sends nothing
    /// more still gets its notice once the queue runs empty, and no count
    /// is left behind.
    #[test]
    fn dropped_counts_of_quiet_commands_are_reported_and_cleared() {
        let mut q = Queue::default();
        q.push(log("quiet", b"lost\n"));
        let line = vec![b'y'; 64 * 1024];
        for i in 0..(OUTPUT_BUDGET / line.len() + 1) {
            // Alternate streams so nothing merges past the budget check.
            let id = if i % 2 == 0 { "busy" } else { "busy2" };
            q.push(log(id, &line));
        }
        assert!(q.dropped.contains_key("quiet"));
        let out = drain(&mut q);
        assert!(q.dropped.is_empty());
        let last = out.last().unwrap();
        assert_eq!(last.request_id, "quiet");
        let c = chunk(last).unwrap();
        assert_eq!(c.stream, i32::from(pb::log_chunk::Stream::System));
        assert!(String::from_utf8_lossy(&c.data).contains("Lines: 1. Bytes: 5."));
    }

    /// The task holds frames while there is no stream and sends them, in
    /// order, to the next one.
    #[tokio::test]
    async fn held_while_detached() {
        let (sink_tx, sink_rx) = watch::channel(None);
        let outbox = Outbox::new(sink_rx);
        outbox.send(log("a", b"held\n"));
        outbox.send(result("a"));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        sink_tx.send(Some(tx)).unwrap();
        let first = rx.recv().await.unwrap();
        assert_eq!(chunk(&first).unwrap().data, b"held\n");
        assert!(matches!(
            rx.recv().await.unwrap().payload,
            Some(Payload::CommandResult(_))
        ));
    }
}
