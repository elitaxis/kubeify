//! A per-lease workspace, seeded from the last complete snapshot. The
//! agent only moves opaque compressed bytes. Archive tools run as the
//! runner user in a networkless container with one disposable mount.
use super::*;
use bollard::container::LogOutput;
use kubeify_proto::{RUNNER_CACHE_CHUNK, RUNNER_CACHE_LIMIT};

pub(crate) type CacheClient =
    pb::agent_control_client::AgentControlClient<tonic::transport::Channel>;

#[derive(Debug, PartialEq, Eq)]
enum ArchiveError {
    TooLarge,
    Failed,
}

fn report_transfer(report: &dyn Report, saving: bool, outcome: &str, bytes: usize) {
    let stage = if saving {
        "snapshot_save"
    } else {
        "snapshot_restore"
    };
    let detail = match outcome {
        "restored" => format!("Restored {bytes} compressed bytes"),
        "saved" => format!("Saved {bytes} compressed bytes"),
        "miss" => "No shared snapshot yet".to_owned(),
        "busy" => "Shared cache busy, transfer skipped".to_owned(),
        "too_large" => "Cache exceeds 64 MiB compressed or 512 MiB unpacked".to_owned(),
        "restore_failed" => "Shared restore failed, starting with an empty workspace".to_owned(),
        _ => "Could not save shared snapshot".to_owned(),
    };
    report.progress(
        Some(if saving { 95 } else { 25 }),
        serde_json::json!({"stage":stage,"detail":detail,"outcome":outcome}).to_string(),
    );
    report.log(
        pb::log_chunk::Stream::System,
        &format!("[{stage}] {detail}"),
    );
}

pub(super) struct Transfer<'a> {
    pub(super) docker: &'a Docker,
    pub(super) image: &'a str,
    pub(super) labels: &'a HashMap<String, String>,
    pub(super) request: &'a str,
    pub(super) clients: &'a tokio::sync::watch::Sender<Option<CacheClient>>,
    pub(super) cancel: &'a CancellationToken,
}

impl Transfer<'_> {
    async fn download(&self) -> Result<Vec<u8>, tonic::Status> {
        let mut client = self
            .clients
            .borrow()
            .clone()
            .ok_or_else(|| tonic::Status::unavailable("not connected"))?;
        let mut stream = client
            .restore_runner_cache(pb::RunnerCacheRequest {
                command_id: self.request.to_owned(),
            })
            .await?
            .into_inner();
        let mut data = Vec::new();
        while let Some(chunk) = stream.message().await? {
            if chunk.complete {
                return Ok(data);
            }
            if data.len() + chunk.data.len() > RUNNER_CACHE_LIMIT {
                break;
            }
            data.extend(chunk.data);
        }
        Err(tonic::Status::data_loss("incomplete snapshot"))
    }

    pub(super) async fn restore(&self, mount: &Mount, report: &dyn Report) -> bool {
        let result = tokio::select! {
            ()=self.cancel.cancelled()=>return false,
            result=tokio::time::timeout(Duration::from_secs(50),self.download())=>result,
        };
        let data = match result {
            Ok(Ok(data)) => data,
            Ok(Err(e)) if e.code() == tonic::Code::ResourceExhausted => {
                report_transfer(report, false, "busy", 0);
                // No bytes were unpacked. The fresh volume can still be saved.
                return true;
            }
            _ => {
                report_transfer(report, false, "restore_failed", 0);
                return false;
            }
        };
        if data.is_empty() {
            report_transfer(report, false, "miss", 0);
            return true;
        }
        if self.archive(mount, Some(&data)).await.is_err() {
            report_transfer(report, false, "restore_failed", 0);
            return false;
        }
        report_transfer(report, false, "restored", data.len());
        true
    }

    pub(super) async fn save(&self, mount: &Mount, report: &dyn Report) {
        let data = match self.archive(mount, None).await {
            Ok(data) => data,
            Err(ArchiveError::TooLarge) => return report_transfer(report, true, "too_large", 0),
            Err(ArchiveError::Failed) => return report_transfer(report, true, "save_failed", 0),
        };
        let size = data.len();
        let Some(mut client) = self.clients.borrow().clone() else {
            return report_transfer(report, true, "save_failed", 0);
        };
        let id = self.request.to_owned();
        let chunks = std::iter::once(pb::RunnerCacheChunk {
            command_id: id,
            ..Default::default()
        })
        .chain(
            (0..data.len())
                .step_by(RUNNER_CACHE_CHUNK)
                .map(move |offset| pb::RunnerCacheChunk {
                    data: data[offset..data.len().min(offset + RUNNER_CACHE_CHUNK)].to_vec(),
                    ..Default::default()
                }),
        )
        .chain(std::iter::once(pb::RunnerCacheChunk {
            complete: true,
            ..Default::default()
        }));
        tokio::select! {
            ()=self.cancel.cancelled()=>{},
            result=tokio::time::timeout(Duration::from_secs(50),client.save_runner_cache(tokio_stream::iter(chunks)))=>{
                let outcome=match result {
                    Ok(Ok(_))=>"saved",
                    Ok(Err(e)) if e.code()==tonic::Code::ResourceExhausted=>"busy",
                    _=>"save_failed",
                };
                report_transfer(report,true,outcome,size);
            }
        }
    }

    async fn archive(&self, mount: &Mount, input: Option<&[u8]>) -> Result<Vec<u8>, ArchiveError> {
        if self.cancel.is_cancelled() {
            return Err(ArchiveError::Failed);
        }
        let mut helper = body(self.image, self.labels.clone(), "none", Some(mount.clone()));
        let host = helper.host_config.as_mut().ok_or(ArchiveError::Failed)?;
        host.readonly_rootfs = Some(true);
        host.memory = Some(256 << 20);
        host.memory_swap = host.memory;
        host.nano_cpus = Some(1_000_000_000);
        // Leave the image working directory alone. Docker can initialize an
        // empty volume as root if it has to create the workdir at the mount.
        // Have tar enter the mounted directory after Docker starts it.
        helper.attach_stdout = Some(true);
        // Wait for attach before emitting any data. Cap decompression even
        // for hostile gzip streams, and reject oversized tar streams at save.
        let script = if input.is_some() {
            r#"read -r size; head -c "$size" | gzip -dc | head -c 536870912 | tar -C "$KUBEIFY_CACHE_DIR" --ignore-zeros --no-same-owner --no-same-permissions -xf -"#
        } else {
            r#"read -r size; tar -C "$KUBEIFY_CACHE_DIR" -cf - . | { head -c 536870912; if test "$(head -c 1 | wc -c)" -gt 0; then exit 76; fi; } | gzip -1"#
        };
        helper.cmd = Some(
            [
                "-s",
                "KILL",
                "45",
                "/bin/bash",
                "-euo",
                "pipefail",
                "-c",
                script,
            ]
            .map(String::from)
            .into(),
        );
        let id = self
            .docker
            .create_container(None::<q::CreateContainerOptions>, helper)
            .await
            .map_err(|_| ArchiveError::Failed)?
            .id;
        let work = async {
            self.docker
                .start_container(&id, None::<q::StartContainerOptions>)
                .await
                .map_err(|_| ArchiveError::Failed)?;
            let mut stream = self
                .docker
                .attach_container(
                    &id,
                    Some(q::AttachContainerOptions {
                        stdin: true,
                        stdout: true,
                        stream: true,
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|_| ArchiveError::Failed)?;
            let bytes = input.unwrap_or_default();
            stream
                .input
                .write_all(format!("{}\n", bytes.len()).as_bytes())
                .await
                .map_err(|_| ArchiveError::Failed)?;
            stream
                .input
                .write_all(bytes)
                .await
                .map_err(|_| ArchiveError::Failed)?;
            // The helper reads exactly the announced byte count. Keep both
            // halves open until Docker has sent the final stdout frame.
            stream
                .input
                .flush()
                .await
                .map_err(|_| ArchiveError::Failed)?;
            let mut output = Vec::new();
            while let Some(frame) = stream.output.next().await {
                if let LogOutput::StdOut { message } = frame.map_err(|_| ArchiveError::Failed)? {
                    if output.len() + message.len() > RUNNER_CACHE_LIMIT {
                        return Err(ArchiveError::TooLarge);
                    }
                    output.extend(message);
                }
            }
            let mut wait = self
                .docker
                .wait_container(&id, None::<q::WaitContainerOptions>);
            match wait.next().await {
                Some(Ok(status))
                    if status.status_code == 0 && (input.is_some() || !output.is_empty()) =>
                {
                    Ok(output)
                }
                Some(Err(bollard::errors::Error::DockerContainerWaitError {
                    code: 76, ..
                })) => Err(ArchiveError::TooLarge),
                _ => Err(ArchiveError::Failed),
            }
        };
        let result = tokio::select! {
            ()=self.cancel.cancelled()=>Err(ArchiveError::Failed),
            result=tokio::time::timeout(Duration::from_secs(50),work)=>result.unwrap_or(Err(ArchiveError::Failed)),
        };
        let _ = super::super::stop_and_remove(self.docker, &id, 1).await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires Docker and ghcr.io/actions/actions-runner:latest"]
    async fn archive_moves_between_disposable_volumes_without_host_extraction() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Runtime::new("/var/run/docker.sock", tmp.path());
        let docker = rt.client().unwrap();
        let id = Uuid::now_v7().to_string();
        let cmd = pb::GithubRunner {
            org_id: id.clone(),
            cache_key: Uuid::now_v7().to_string(),
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        let source = cache_mount(&rt, &docker, IMAGE, &cmd, "test", &cancel)
            .await
            .unwrap()
            .unwrap();
        let peer = pb::GithubRunner {
            cache_key: Uuid::now_v7().to_string(),
            ..cmd
        };
        let destination = cache_mount(&rt, &docker, IMAGE, &peer, "test", &cancel)
            .await
            .unwrap()
            .unwrap();
        let labels = labels(&id, "test");
        let clients = tokio::sync::watch::channel(None).0;
        let transfer = Transfer {
            docker: &docker,
            image: IMAGE,
            labels: &labels,
            request: "test",
            clients: &clients,
            cancel: &cancel,
        };
        let check = async {
            let mut producer = body(IMAGE, labels.clone(), "none", Some(source.clone()));
            *producer.cmd.as_mut()?.last_mut()? =
                r#"cd "$KUBEIFY_CACHE_DIR"; head -c 1048576 /dev/urandom > file; sha256sum file > checksum"#.into();
            container(&docker, producer, None, &cancel).await.ok()?;
            let archive = transfer.archive(&source, None).await.ok()?;
            transfer.archive(&destination, Some(&archive)).await.ok()?;
            let mut consumer = body(IMAGE, labels.clone(), "none", Some(destination.clone()));
            *consumer.cmd.as_mut()?.last_mut()? =
                r#"cd "$KUBEIFY_CACHE_DIR"; sha256sum -c checksum"#.into();
            container(&docker, consumer, None, &cancel).await.ok()?;
            transfer
                .archive(&destination, Some(b"incomplete gzip"))
                .await
                .is_err()
                .then_some(())?;
            // Exercise both limits. Sparse zeroes compress below the wire
            // limit but still overflow the uncompressed tar budget.
            for command in [
                r#"truncate -s 513M "$KUBEIFY_CACHE_DIR/file""#,
                r#"head -c 68157440 /dev/urandom > "$KUBEIFY_CACHE_DIR/file""#,
            ] {
                let mut large = body(IMAGE, labels.clone(), "none", Some(source.clone()));
                *large.cmd.as_mut()?.last_mut()? = command.into();
                container(&docker, large, None, &cancel).await.ok()?;
                (transfer.archive(&source, None).await == Err(ArchiveError::TooLarge))
                    .then_some(())?;
            }
            Some(())
        }
        .await;
        for volume in [source, destination] {
            docker
                .remove_volume(&volume.source.unwrap(), None::<q::RemoveVolumeOptions>)
                .await
                .unwrap();
        }
        assert!(check.is_some());
    }
}
