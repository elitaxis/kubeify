//! Operations commands on the agent: interactive channels (terminals),
//! container actions, volume files, job runs, and the log shipper.

use std::sync::Mutex;

use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{ExecReport, Executor, envelope, result};

/// The input side of an interactive channel: the sender for
/// `ChannelInput` frames, and the receiver until the channel's task takes
/// it.
#[derive(Debug)]
pub(crate) struct ChannelSlot {
    tx: mpsc::Sender<pb::ChannelInput>,
    rx: Option<mpsc::Receiver<pb::ChannelInput>>,
}

/// Terminal output as `LogChunk` frames (stdout).
struct ChannelFrames {
    exec: Executor,
    request_id: String,
    offset: Mutex<u64>,
}

impl crate::docker::channel::ChannelOut for ChannelFrames {
    fn output(&self, data: &[u8]) {
        let len = u64::try_from(data.len()).unwrap_or(0);
        let offset = match self.offset.lock() {
            Ok(mut o) => {
                let cur = *o;
                *o += len;
                cur
            }
            Err(_) => 0,
        };
        self.exec.emit(envelope(
            &self.request_id,
            Payload::LogChunk(pb::LogChunk {
                stream: pb::log_chunk::Stream::Stdout.into(),
                data: data.to_vec(),
                offset,
            }),
        ));
    }
}

impl Executor {
    /// Creates the input side of a channel (before its task runs).
    pub(super) fn prepare_channel(&self, request_id: &str) {
        let (tx, rx) = mpsc::channel(256);
        if let Ok(mut c) = self.channels.lock() {
            c.entry(request_id.to_owned())
                .or_insert(ChannelSlot { tx, rx: Some(rx) });
        }
    }

    /// Routes terminal input to its channel (ignored when unknown).
    pub fn channel_input(&self, request_id: &str, input: pb::ChannelInput) {
        let tx = self
            .channels
            .lock()
            .ok()
            .and_then(|c| c.get(request_id).map(|s| s.tx.clone()));
        if let Some(tx) = tx
            && tx.try_send(input).is_err()
        {
            tracing::debug!(
                request_id,
                "terminal input dropped (channel full or closed)"
            );
        }
    }

    /// Ends every interactive channel (the control stream ended).
    pub(super) fn close_channels(&self) {
        let ids: Vec<String> = self
            .channels
            .lock()
            .map(|mut c| c.drain().map(|(k, _)| k).collect())
            .unwrap_or_default();
        for id in ids {
            self.cancel(&id);
        }
    }

    /// The control plane stored a log batch.
    pub fn log_ack(&self, batch_id: u64) {
        if let Ok(a) = self.log_acks.lock()
            && let Some(tx) = a.as_ref()
        {
            let _ = tx.send(batch_id);
        }
    }

    /// Starts shipping container logs (needs Docker).
    pub fn start_log_shipper(&self, state_dir: std::path::PathBuf, stop: CancellationToken) {
        let Some(rt) = self.docker.clone() else {
            return;
        };
        let (tx, rx) = mpsc::unbounded_channel();
        if let Ok(mut a) = self.log_acks.lock() {
            *a = Some(tx);
        }
        let shipper = crate::docker::logs::Shipper::new(rt, self.sink.subscribe(), rx, state_dir);
        tokio::spawn(shipper.run(stop));
    }

    pub(super) async fn execute_ops(
        &self,
        request_id: &str,
        kind: pb::command::Kind,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        use pb::command::Kind;
        use pb::command_result::{Output, Status};
        let ok = |output| pb::CommandResult {
            status: Status::Succeeded.into(),
            error_message: String::new(),
            error_code: String::new(),
            output: Some(output),
        };
        let failed = |e: crate::docker::RuntimeError| pb::CommandResult {
            status: if e.code == "cancelled" {
                Status::Cancelled
            } else {
                Status::Failed
            }
            .into(),
            error_message: e.message,
            error_code: e.code.to_owned(),
            output: None,
        };
        let docker = self.docker.as_ref().and_then(|rt| rt.client().ok());
        match kind {
            Kind::OpenChannel(open) => {
                self.prepare_channel(request_id);
                let rx = self
                    .channels
                    .lock()
                    .ok()
                    .and_then(|mut c| c.get_mut(request_id).and_then(|s| s.rx.take()));
                let Some(rx) = rx else {
                    return result(
                        Status::Failed,
                        "the terminal is already open",
                        "invalid_command",
                    );
                };
                let out = ChannelFrames {
                    exec: self.clone(),
                    request_id: request_id.to_owned(),
                    offset: Mutex::new(0),
                };
                let r = crate::docker::channel::run(docker, open, rx, &out, &cancel).await;
                if let Ok(mut c) = self.channels.lock() {
                    c.remove(request_id);
                }
                match r {
                    Ok(closed) => ok(Output::ChannelClosed(closed)),
                    Err(e) => failed(e),
                }
            }
            Kind::DockerContainerAction(a) => {
                let (Some(rt), Some(docker)) = (self.docker.as_ref(), docker) else {
                    return result(
                        Status::Failed,
                        "Docker is not available on this agent",
                        "docker_unavailable",
                    );
                };
                match crate::docker::jobs::container_action(rt, &docker, &a).await {
                    Ok(out) => ok(Output::DockerRemoved(out)),
                    Err(e) => failed(e),
                }
            }
            Kind::DockerVolumeFiles(f) => {
                let Some(docker) = docker else {
                    return result(
                        Status::Failed,
                        "Docker is not available on this agent",
                        "docker_unavailable",
                    );
                };
                match crate::docker::files::run(&docker, &f).await {
                    Ok(out) => ok(Output::VolumeFiles(out)),
                    Err(e) => failed(e),
                }
            }
            Kind::DockerReloadFiles(r) => {
                let (Some(rt), Some(docker)) = (self.docker.as_ref(), docker) else {
                    return result(
                        Status::Failed,
                        "Docker is not available on this agent",
                        "docker_unavailable",
                    );
                };
                match crate::docker::reload::run(rt, &docker, &r).await {
                    Ok(out) => ok(Output::DockerFilesReloaded(out)),
                    Err(e) => failed(e),
                }
            }
            Kind::DockerRunJob(j) => {
                let Some(rt) = self.docker.as_ref() else {
                    return result(
                        Status::Failed,
                        "Docker is not available on this agent",
                        "docker_unavailable",
                    );
                };
                let report = ExecReport {
                    exec: self.clone(),
                    request_id: request_id.to_owned(),
                    offset: Mutex::new(0),
                };
                match crate::docker::jobs::run_job(rt, &j, &report, &cancel).await {
                    Ok(out) => ok(Output::DockerJob(out)),
                    Err(e) => failed(e),
                }
            }
            _ => result(
                Status::Unsupported,
                "not an operations command",
                "unsupported_command",
            ),
        }
    }
}
