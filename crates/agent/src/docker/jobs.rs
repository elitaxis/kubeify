//! One-off job containers (scheduled jobs) and per-container actions.

use std::time::{Duration, Instant};

use bollard::Docker;
use futures::StreamExt;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use tokio_util::sync::CancellationToken;

use super::rollout::{base_labels, container_body, remove_files, write_files};
use super::{Report, Runtime, RuntimeError};

/// Most output lines reported per job.
pub const MAX_OUTPUT_LINES: usize = 10_000;

/// Runs a job container from a workload and waits for it.
#[allow(clippy::too_many_lines)]
pub async fn run_job(
    rt: &Runtime,
    cmd: &pb::DockerRunJob,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::DockerJobResult, RuntimeError> {
    let Some(w) = cmd.workload.as_ref() else {
        return Err(RuntimeError::new(
            "invalid_command",
            "The job has no app to run.",
        ));
    };
    if cmd.command.is_empty() {
        return Err(RuntimeError::new(
            "invalid_command",
            "job without a command",
        ));
    }
    let valid_name = !cmd.name.is_empty()
        && cmd.name.len() <= 128
        && cmd
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid_name {
        return Err(RuntimeError::new(
            "invalid_command",
            "invalid job container name",
        ));
    }
    let scrub = super::workload_scrubber(w, None);
    let docker = rt.client()?;
    if !w.host_network {
        let mut labels = base_labels(w);
        labels.remove(naming::LABEL_RESOURCE);
        labels.remove(naming::LABEL_RESOURCE_SLUG);
        super::ensure_network(&docker, &w.network, labels).await?;
    }
    for v in &w.volumes {
        let mut labels: std::collections::HashMap<String, String> =
            v.labels.clone().into_iter().collect();
        labels.insert(naming::LABEL_MANAGED.to_owned(), "true".to_owned());
        docker
            .create_volume(bollard::models::VolumeCreateRequest {
                name: Some(v.name.clone()),
                labels: Some(labels),
                ..Default::default()
            })
            .await
            .map_err(|e| {
                RuntimeError::docker("volume_failed", &format!("volume {}", v.name), &e)
            })?;
    }
    super::pull(
        &docker,
        &w.image,
        cmd.registry_auth.as_ref(),
        &super::ops::Quiet,
    )
    .await?;
    // A leftover of an interrupted attempt with the same name.
    let _ = super::stop_and_remove(&docker, &cmd.name, 1).await;
    remove_files(&rt.files_dir(), &cmd.name);
    super::rollout::check_host_mounts(w)?;
    let mounts = write_files(&rt.files_dir(), &cmd.name, w)?;
    let hook = pb::HookSpec {
        command: cmd.command.clone(),
        timeout_seconds: cmd.timeout_seconds,
    };
    let mut body = container_body(w, &cmd.name, 0, "job", mounts, Some(&hook));
    if let Some(labels) = body.labels.as_mut() {
        labels.insert(naming::LABEL_ROLE.to_owned(), naming::ROLE_JOB.to_owned());
        for (k, v) in &cmd.labels {
            if k.starts_with("kubeify.") {
                labels.insert(k.clone(), v.clone());
            }
        }
    }
    docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(cmd.name.clone()),
                platform: String::new(),
            }),
            body,
        )
        .await
        .map_err(|e| {
            RuntimeError::docker("container_create_failed", "creating the job container", &e)
        })?;
    let started = Instant::now();
    if let Err(e) = docker
        .start_container(
            &cmd.name,
            None::<bollard::query_parameters::StartContainerOptions>,
        )
        .await
    {
        let _ = super::stop_and_remove(&docker, &cmd.name, 1).await;
        remove_files(&rt.files_dir(), &cmd.name);
        return Err(RuntimeError::docker(
            "container_start_failed",
            "starting the job container",
            &e,
        ));
    }
    report.log(
        pb::log_chunk::Stream::System,
        &format!("[job] started {} ({})", cmd.name, w.image),
    );
    // Output while it runs (masked).
    let follower = {
        let docker = docker.clone();
        let name = cmd.name.clone();
        let scrub = scrub.clone();
        async move {
            let mut s = docker.logs(
                &name,
                Some(bollard::query_parameters::LogsOptions {
                    follow: true,
                    stdout: true,
                    stderr: true,
                    ..Default::default()
                }),
            );
            let mut lines = Vec::new();
            while let Some(Ok(chunk)) = s.next().await {
                let stream = match chunk {
                    bollard::container::LogOutput::StdErr { .. } => pb::log_chunk::Stream::Stderr,
                    _ => pb::log_chunk::Stream::Stdout,
                };
                for l in String::from_utf8_lossy(&chunk.into_bytes()).lines() {
                    lines.push((stream, scrub.scrub(l)));
                }
                if lines.len() >= MAX_OUTPUT_LINES {
                    break;
                }
            }
            lines
        }
    };
    let follower = tokio::spawn(follower);
    let timeout = Duration::from_secs(u64::from(cmd.timeout_seconds.clamp(1, 86_400)));
    let mut waiter = docker.wait_container(
        &cmd.name,
        None::<bollard::query_parameters::WaitContainerOptions>,
    );
    enum End {
        Exited(i64),
        TimedOut,
        Cancelled,
        Failed(RuntimeError),
    }
    let end = tokio::select! {
        r = waiter.next() => match r {
            Some(Ok(resp)) => End::Exited(resp.status_code),
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => End::Exited(code),
            Some(Err(e)) => End::Failed(RuntimeError::docker("job_failed", "waiting for the job", &e)),
            None => End::Failed(RuntimeError::new("job_failed", "no exit status")),
        },
        () = tokio::time::sleep(timeout) => End::TimedOut,
        () = cancel.cancelled() => End::Cancelled,
    };
    if matches!(end, End::TimedOut | End::Cancelled) {
        let _ = docker
            .stop_container(
                &cmd.name,
                Some(bollard::query_parameters::StopContainerOptions {
                    t: Some(10),
                    signal: None,
                }),
            )
            .await;
    }
    let lines = tokio::time::timeout(Duration::from_secs(10), follower)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    for (stream, l) in &lines {
        report.log(*stream, l);
    }
    let exit = docker
        .inspect_container(
            &cmd.name,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .ok()
        .and_then(|c| c.state.and_then(|s| s.exit_code))
        .unwrap_or(-1);
    let _ = super::stop_and_remove(&docker, &cmd.name, 1).await;
    remove_files(&rt.files_dir(), &cmd.name);
    let duration = crate::docker::jobs::proto_duration(started.elapsed());
    match end {
        End::Exited(code) => {
            report.log(
                pb::log_chunk::Stream::System,
                &format!("[job] exited with status {code}"),
            );
            Ok(pb::DockerJobResult {
                exit_code: code,
                duration: Some(duration),
                timed_out: false,
            })
        }
        End::TimedOut => {
            report.log(
                pb::log_chunk::Stream::System,
                &format!("[job] stopped after {} s (timeout)", timeout.as_secs()),
            );
            Ok(pb::DockerJobResult {
                exit_code: exit,
                duration: Some(duration),
                timed_out: true,
            })
        }
        End::Cancelled => Err(RuntimeError::new("cancelled", "cancelled")),
        End::Failed(e) => Err(e),
    }
}

/// `std` duration → protobuf duration.
#[must_use]
pub fn proto_duration(d: Duration) -> prost_types::Duration {
    prost_types::Duration {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        nanos: i32::try_from(d.subsec_nanos()).unwrap_or(0),
    }
}

/// Takes `container` out of the edge routes of `resource` (its own and its
/// compose services').
async fn drop_backend(
    rt: &Runtime,
    docker: &Docker,
    settings: &pb::EdgeSettings,
    resource: &str,
    container: &str,
) -> Result<(), RuntimeError> {
    for key in super::ops::route_keys(rt, resource) {
        if let Some(mut r) = super::edge::load(&rt.edge_dir(), &key)
            && r.backends.iter().any(|b| b == container)
        {
            r.backends.retain(|b| b != container);
            super::edge::apply(docker, &rt.edge_dir(), settings, r, &super::ops::Quiet).await?;
        }
    }
    Ok(())
}

/// Starts, stops, restarts or removes one managed container of a resource.
pub async fn container_action(
    rt: &Runtime,
    docker: &Docker,
    cmd: &pb::DockerContainerAction,
) -> Result<pb::DockerRemoved, RuntimeError> {
    let c = docker
        .inspect_container(
            &cmd.container,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .map_err(|_| {
            RuntimeError::new(
                "container_not_found",
                format!("no container {}", cmd.container),
            )
        })?;
    let labels = c.config.and_then(|c| c.labels).unwrap_or_default();
    if labels.get(naming::LABEL_MANAGED).map(String::as_str) != Some("true")
        || labels.get(naming::LABEL_RESOURCE).map(String::as_str) != Some(cmd.resource_id.as_str())
    {
        return Err(RuntimeError::new(
            "container_not_managed",
            format!("{} is not a container of this resource", cmd.container),
        ));
    }
    let grace = i32::try_from(cmd.stop_grace_seconds.clamp(1, 300)).unwrap_or(10);
    let r = match cmd.action.as_str() {
        "start" => {
            docker
                .start_container(
                    &cmd.container,
                    None::<bollard::query_parameters::StartContainerOptions>,
                )
                .await
        }
        "stop" => {
            docker
                .stop_container(
                    &cmd.container,
                    Some(bollard::query_parameters::StopContainerOptions {
                        t: Some(grace),
                        signal: None,
                    }),
                )
                .await
        }
        "restart" => {
            docker
                .restart_container(
                    &cmd.container,
                    Some(bollard::query_parameters::RestartContainerOptions {
                        t: Some(grace),
                        signal: None,
                    }),
                )
                .await
        }
        "remove" => {
            // Out of the edge first: removing the last serving replica
            // leaves no route to a container that is gone.
            if let Some(settings) = &cmd.edge {
                drop_backend(rt, docker, settings, &cmd.resource_id, &cmd.container).await?;
            }
            super::stop_and_remove(docker, &cmd.container, cmd.stop_grace_seconds.clamp(1, 300))
                .await?;
            remove_files(&rt.files_dir(), &cmd.container);
            return Ok(pb::DockerRemoved {
                containers: 1,
                volumes: 0,
                images: 0,
                ..Default::default()
            });
        }
        _ => {
            return Err(RuntimeError::new(
                "invalid_command",
                "unknown container action",
            ));
        }
    };
    match r {
        Ok(()) => {}
        // Already in the requested state.
        Err(e) if super::docker_status(&e) == Some(304) => {}
        Err(e) => {
            return Err(RuntimeError::docker(
                "container_action_failed",
                &format!("{} {}", cmd.action, cmd.container),
                &e,
            ));
        }
    }
    Ok(pb::DockerRemoved {
        containers: 1,
        volumes: 0,
        images: 0,
        ..Default::default()
    })
}
