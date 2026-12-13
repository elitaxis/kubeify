//! One GitHub JIT registration per disposable, non-root Docker container.
//! Only explicitly enabled cache volumes survive. Neither the Docker
//! metadata nor Kubeify's logs contain JIT credentials or workflow output.

mod buildkit;
mod image;
mod services;
mod shared;
mod sidecar;
mod storage;
pub(crate) use shared::CacheClient;

pub(crate) use buildkit::probe as probe_buildkit;
pub(crate) use services::probe as probe_services;
pub(crate) use storage::reconcile_caches;

use std::collections::HashMap;
use std::time::Duration;

use bollard::Docker;
use bollard::models::{
    ContainerCreateBody, HostConfig, HostConfigLogConfig, Mount, MountTypeEnum,
    NetworkCreateRequest, VolumeCreateRequest,
};
use bollard::query_parameters as q;
use futures::StreamExt;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{Report, Runtime, RuntimeError};
use crate::commands::{Executor, FIREWALL_RETRY, refresh_for_networks};

pub(crate) const ROLE: &str = "github_runner";
const COMMAND: &str = "kubeify.runner-command";
// GitHub requires up-to-date runners. Resolve the official multi-arch
// image at launch and use the digest returned by Docker for both containers.
const IMAGE: &str = "ghcr.io/actions/actions-runner:latest";
const CACHE: &str = "/home/runner/.cache";
const MAX_RUN: Duration = Duration::from_secs(5 * 3600);
const DOCKER_CALL_TIMEOUT: Duration = Duration::from_secs(20);
const MIN_FREE: u64 = 4 << 30;

// Docker Desktop and remote test Engines may have no data directory
// visible to the agent. disk() returns (0, 0) on a failed statvfs.
fn check_space((total, free): (u64, u64)) -> Result<(), RuntimeError> {
    if total != 0 && free < MIN_FREE {
        return Err(RuntimeError::new(
            "low_disk_space",
            format!(
                "GitHub Actions needs 4 GiB free on the Docker filesystem ({} MiB available)",
                free >> 20
            ),
        ));
    }
    Ok(())
}

// Runner.Listener consumes and removes ACTIONS_RUNNER_INPUT_* before
// launching the job. Supply it over stdin, never as an argument or Docker
// environment variable. The job-start hook releases the idle watchdog.
// The outer timeout also bounds the lifetime if the agent itself dies.
const START: &str = r#"set -eu
mkdir -p "$KUBEIFY_CACHE_DIR"
export ACTIONS_RUNNER_HOOK_JOB_STARTED=/home/runner/kubeify-started.sh
printf '#!/bin/sh\ntouch /tmp/kubeify-job-started\n' > "$ACTIONS_RUNNER_HOOK_JOB_STARTED"
chmod 700 "$ACTIONS_RUNNER_HOOK_JOB_STARTED"
trap 'exit 75' USR1
(sleep 600; test -f /tmp/kubeify-job-started || kill -USR1 "$$") &
IFS= read -r -t 60 ACTIONS_RUNNER_INPUT_JITCONFIG
if [[ -n "${BUILDKIT_HOST:-}" ]]; then
  # Wait for our private socket. Keep the registration out of the CLI environment.
  timeout 30 bash -ec 'until test -S "${BUILDKIT_HOST#unix://}"; do sleep 0.2; done' </dev/null
  docker buildx create --name kubeify --driver remote --use "$BUILDKIT_HOST" </dev/null
  export BUILDX_BUILDER=kubeify
  timeout 30 docker buildx inspect --bootstrap </dev/null
fi
if [[ -n "${KUBEIFY_SERVICES:-}" ]]; then
  timeout 30 bash -ec 'until docker info >/dev/null 2>&1; do sleep 0.2; done' </dev/null
fi
export ACTIONS_RUNNER_INPUT_JITCONFIG
(
exec ./bin/Runner.Listener run --once </dev/null
) &
listener=$!
unset ACTIONS_RUNNER_INPUT_JITCONFIG
wait "$listener"
"#;

fn validate(cmd: &pb::GithubRunner) -> Result<(), RuntimeError> {
    if cmd
        .runner_name
        .strip_prefix("kubeify-")
        .and_then(|s| Uuid::parse_str(s).ok())
        .is_none()
        || !(1..=8).contains(&cmd.slot)
        || Uuid::parse_str(&cmd.org_id).is_err()
        || (!cmd.cache_key.is_empty() && Uuid::parse_str(&cmd.cache_key).is_err())
        || (!cmd.docker_cache_key.is_empty() && Uuid::parse_str(&cmd.docker_cache_key).is_err())
        || (cmd.services && !cmd.docker_cache_key.is_empty())
        || (cmd.shared_cache
            && cmd.runner_name.strip_prefix("kubeify-") != Some(cmd.cache_key.as_str()))
        || cmd.jit_config.is_empty()
        || cmd.jit_config.len() > 64 * 1024
        || !cmd
            .jit_config
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
    {
        return Err(RuntimeError::new(
            "invalid_command",
            "invalid GitHub runner registration",
        ));
    }
    Ok(())
}

fn labels(org: &str, request: &str) -> HashMap<String, String> {
    HashMap::from([
        (naming::LABEL_MANAGED.into(), "true".into()),
        (naming::LABEL_ROLE.into(), ROLE.into()),
        (naming::LABEL_ORG.into(), org.into()),
        (COMMAND.into(), request.into()),
    ])
}

fn body(
    image: &str,
    labels: HashMap<String, String>,
    network: &str,
    cache: Option<Mount>,
) -> ContainerCreateBody {
    ContainerCreateBody {
        image: Some(image.into()),
        user: Some("1001:1001".into()),
        working_dir: Some("/home/runner".into()),
        entrypoint: Some(vec!["/usr/bin/timeout".into()]),
        cmd: Some(vec![
            "-s".into(),
            "KILL".into(),
            MAX_RUN.as_secs().to_string(),
            "/bin/bash".into(),
            "-c".into(),
            START.into(),
        ]),
        open_stdin: Some(true),
        attach_stdin: Some(true),
        env: Some(vec![
            format!("KUBEIFY_CACHE_DIR={CACHE}"),
            format!("RUNNER_TOOL_CACHE={CACHE}/tools"),
            format!("XDG_CACHE_HOME={CACHE}"),
            format!("npm_config_cache={CACHE}/npm"),
            format!("PIP_CACHE_DIR={CACHE}/pip"),
            format!("GOCACHE={CACHE}/go-build"),
        ]),
        labels: Some(labels),
        host_config: Some(HostConfig {
            network_mode: Some(network.into()),
            mounts: Some(cache.into_iter().collect()),
            privileged: Some(false),
            cap_drop: Some(vec!["ALL".into()]),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            pids_limit: Some(1024),
            memory: Some(4 << 30),
            memory_swap: Some(4 << 30),
            nano_cpus: Some(2_000_000_000),
            cpu_shares: Some(256),
            log_config: Some(HostConfigLogConfig {
                typ: Some("none".into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

// A new Docker volume is owned by root. Give only its top directory to
// the runner, in a separate networkless helper with no job or credentials.
async fn cache_mount(
    rt: &Runtime,
    docker: &Docker,
    image: &str,
    cmd: &pb::GithubRunner,
    request: &str,
    cancel: &CancellationToken,
) -> Result<Option<Mount>, RuntimeError> {
    if cmd.cache_key.is_empty() {
        return Ok(None);
    }
    let name = format!("kubeify-actions-cache-{}", cmd.cache_key);
    let owner = HashMap::from([
        (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
        (
            naming::LABEL_ROLE.to_owned(),
            "github_runner_cache".to_owned(),
        ),
        (naming::LABEL_ORG.to_owned(), cmd.org_id.clone()),
    ]);
    let mount = volume_mount(docker, name, owner, CACHE).await?;
    let init = ContainerCreateBody {
        image: Some(image.into()),
        user: Some("0:0".into()),
        entrypoint: Some(vec!["/usr/bin/chown".into()]),
        cmd: Some(vec!["-h".into(), "1001:1001".into(), CACHE.into()]),
        labels: Some(labels(&cmd.org_id, request)),
        host_config: Some(HostConfig {
            network_mode: Some("none".into()),
            readonly_rootfs: Some(true),
            mounts: Some(vec![mount.clone()]),
            cap_drop: Some(vec!["ALL".into()]),
            cap_add: Some(vec!["CHOWN".into()]),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    if let Err(error) = container(docker, init, None, cancel).await {
        // Only shared caches have a disposable workspace. We still hold
        // the pin here, and the caller hasn't received the mount yet.
        if cmd.shared_cache
            && let Some(name) = mount.source.as_deref()
        {
            storage::discard_workspace(rt, docker, name, &cmd.org_id).await;
        }
        return Err(error);
    }
    Ok(Some(mount))
}

// Docker returns an existing named volume on collision. Never mount a
// different owner's volume, a bind mount or a third-party volume driver.
async fn volume_mount(
    docker: &Docker,
    name: String,
    owner: HashMap<String, String>,
    target: &str,
) -> Result<Mount, RuntimeError> {
    let volume = docker
        .create_volume(VolumeCreateRequest {
            name: Some(name.clone()),
            labels: Some(owner.clone()),
            ..Default::default()
        })
        .await
        .map_err(|e| RuntimeError::docker("volume_failed", "creating runner cache", &e))?;
    if volume.driver != "local" || !volume.options.is_empty() || volume.labels != owner {
        return Err(RuntimeError::new(
            "volume_failed",
            "runner cache volume does not match its owner",
        ));
    }
    Ok(Mount {
        target: Some(target.into()),
        source: Some(name),
        typ: Some(MountTypeEnum::VOLUME),
        ..Default::default()
    })
}

async fn send_registration(docker: &Docker, id: &str, jit: &str) -> Result<(), RuntimeError> {
    let failed = || RuntimeError::new("runner_failed", "could not send runner registration");
    let mut stream = docker
        .attach_container(
            id,
            Some(q::AttachContainerOptions {
                stream: true,
                stdin: true,
                ..Default::default()
            }),
        )
        .await
        .map_err(|_| failed())?;
    stream
        .input
        .write_all(jit.as_bytes())
        .await
        .map_err(|_| failed())?;
    stream.input.write_all(b"\n").await.map_err(|_| failed())?;
    stream.input.shutdown().await.map_err(|_| failed())
}

fn launch_error(code: &'static str, what: &str, error: &bollard::errors::Error) -> RuntimeError {
    // A worker left by a previous agent may still be draining. Let the
    // sweeper clean it and try another slot without penalizing this host.
    let code = if super::docker_status(error) == Some(409) {
        "slot_busy"
    } else {
        code
    };
    RuntimeError::docker(code, what, error)
}

// Both job containers run "timeout -s KILL <seconds> ...". The server
// already discounted time in the delivery queue. Subtract startup time
// and reserve the two bounded Docker calls to create and start the
// container, so its own watchdog still works if the agent dies.
fn bound_lifetime(body: &mut ContainerCreateBody, deadline: Instant) -> Result<(), RuntimeError> {
    let seconds = deadline
        .saturating_duration_since(Instant::now())
        .saturating_sub(DOCKER_CALL_TIMEOUT * 2)
        .as_secs();
    if seconds == 0 {
        return Err(RuntimeError::new(
            "timed_out",
            "No time left to launch the runner",
        ));
    }
    let limit = body
        .cmd
        .as_mut()
        .and_then(|args| args.get_mut(2))
        .ok_or_else(|| RuntimeError::new("invalid_command", "Missing container watchdog"))?;
    *limit = seconds.min(MAX_RUN.as_secs()).to_string();
    Ok(())
}

async fn container(
    docker: &Docker,
    body: ContainerCreateBody,
    registration: Option<&pb::GithubRunner>,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let id = docker
        .create_container(
            Some(q::CreateContainerOptions {
                // Docker reserves this name atomically. A previous command
                // that kept running through a disconnect owns the slot
                // (and its cache) until its container actually goes away.
                name: registration.map(|c| format!("kubeify-actions-slot-{}", c.slot)),
                platform: String::new(),
            }),
            body,
        )
        .await
        .map_err(|e| launch_error("runner_failed", "creating runner container", &e))?
        .id;
    let work = async {
        docker
            .start_container(&id, None::<q::StartContainerOptions>)
            .await
            .map_err(|e| RuntimeError::docker("runner_failed", "starting runner container", &e))?;
        if let Some(cmd) = registration {
            send_registration(docker, &id, &cmd.jit_config).await?;
        }
        let client = docker.clone().with_timeout(MAX_RUN);
        let mut waiter = client.wait_container(&id, None::<q::WaitContainerOptions>);
        match waiter.next().await {
            Some(Ok(r)) if r.status_code == 0 => Ok(()),
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code: 75, .. }))
                if registration.is_some() =>
            {
                Err(RuntimeError::new(
                    "runner_idle",
                    "The runner expired without receiving a job",
                ))
            }
            _ => Err(RuntimeError::new(
                "runner_failed",
                "GitHub runner exited unsuccessfully or timed out",
            )),
        }
    };
    let result = tokio::select! {
        r = work => r,
        () = cancel.cancelled() => Err(RuntimeError::new("cancelled", "cancelled")),
    };
    let removed = super::stop_and_remove(docker, &id, 3).await;
    result.and(removed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    rt: &Runtime,
    clients: &tokio::sync::watch::Sender<Option<CacheClient>>,
    cmd: &pb::GithubRunner,
    request: &str,
    timeout: Option<Duration>,
    firewall: Option<&crate::firewall::Manager>,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let deadline = Instant::now() + timeout.unwrap_or(MAX_RUN).min(MAX_RUN);
    validate(cmd)?;
    let docker = rt.client()?;
    let root = docker
        .clone()
        .with_timeout(Duration::from_secs(10))
        .info()
        .await
        .map_err(|e| RuntimeError::docker("docker_unavailable", "checking runner disk space", &e))?
        .docker_root_dir;
    let preflight = || {
        if let Some(path) = root.as_deref() {
            check_space(crate::facts::disk(std::path::Path::new(path)))?;
        }
        Ok::<(), RuntimeError>(())
    };
    preflight()?;
    super::stage(report, 5, "pull", "Pulling the GitHub Actions runner");
    let image = tokio::select! {
        r = image::resolve(rt, &docker, report) => r?,
        () = cancel.cancelled() => return Err(RuntimeError::new("cancelled", "cancelled")),
    };
    if cmd.services || !cmd.docker_cache_key.is_empty() {
        let (sidecar, message) = if cmd.services {
            (
                services::IMAGE,
                "Preparing rootless Docker for service containers",
            )
        } else {
            (buildkit::IMAGE, "Preparing rootless BuildKit")
        };
        super::stage(report, 10, "pull", message);
        tokio::select! {
            r = super::pull(&docker, sidecar, None, report) => { r?; },
            () = cancel.cancelled() => return Err(RuntimeError::new("cancelled", "cancelled")),
        }
    }
    preflight()?;
    let docker = docker.with_timeout(DOCKER_CALL_TIMEOUT);
    let _caches = storage::pin(rt, cmd).await?;
    let labels = labels(&cmd.org_id, request);
    let network = docker
        .create_network(NetworkCreateRequest {
            name: format!("{}-net", cmd.runner_name),
            driver: Some("bridge".into()),
            labels: Some(labels.clone()),
            ..Default::default()
        })
        .await
        .map_err(|e| RuntimeError::docker("network_failed", "creating runner bridge", &e))?
        .id;
    let mut workspace = None;
    let result = async {
        if let Some(fw) = firewall {
            refresh_for_networks(fw, FIREWALL_RETRY)
                .await
                .map_err(|e| RuntimeError::new("firewall_refresh_failed", e))?;
            if !fw.runner_bridge_ready(&network).await {
                return Err(RuntimeError::new(
                    "firewall_refresh_failed",
                    "the managed firewall could not verify isolation for this runner bridge",
                ));
            }
        }
        if cancel.is_cancelled() {
            return Err(RuntimeError::new("cancelled", "cancelled"));
        }
        super::stage(
            report,
            20,
            "runner",
            "Starting the isolated GitHub Actions runner",
        );
        let mut cache = cache_mount(rt, &docker, &image, cmd, request, cancel).await?;
        let exchange = shared::Transfer {
            docker: &docker,
            image: &image,
            labels: &labels,
            request,
            clients,
            cancel,
        };
        if cmd.shared_cache
            && let Some(mount) = &cache
        {
            workspace = Some(mount.clone());
            if !exchange.restore(mount, report).await {
                // Never expose or save a partially extracted snapshot.
                cache = None;
            }
        }
        let mut runner = body(&image, labels.clone(), &network, cache.clone());
        let token = cancel.child_token();
        storage::monitor(&token, preflight, async {
            if cmd.services {
                services::run(&docker, runner, cmd, request, &network, deadline, &token).await
            } else if cmd.docker_cache_key.is_empty() {
                bound_lifetime(&mut runner, deadline)?;
                container(&docker, runner, Some(cmd), &token).await
            } else {
                buildkit::run(&docker, runner, cmd, request, &network, deadline, &token).await
            }
        })
        .await?;
        if cmd.shared_cache
            && let Some(mount) = &cache
        {
            exchange.save(mount, report).await;
        }
        Ok(())
    }
    .await;
    if let Some(name) = workspace.as_ref().and_then(|m| m.source.as_deref()) {
        storage::discard_workspace(rt, &docker, name, &cmd.org_id).await;
    }
    let removed = docker
        .remove_network(&network)
        .await
        .map_err(|e| RuntimeError::docker("network_failed", "removing runner bridge", &e));
    result.and(removed)
}

// On startup and after failed cleanup, remove only our own abandoned
// objects. Reconnects retain the Executor, and therefore its in-flight IDs.
pub(crate) async fn sweeper(rt: Runtime, executor: Executor, stop: CancellationToken) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        let Ok(docker) = rt.client() else { continue };
        let orphan = |labels: Option<&HashMap<String, String>>| {
            labels
                .and_then(|l| l.get(COMMAND))
                .is_some_and(|id| !executor.in_flight().contains(id))
        };
        let filter = [(naming::LABEL_ROLE, ROLE)];
        if let Ok(containers) = super::list_managed(&docker, &filter).await {
            for c in containers {
                if orphan(c.labels.as_ref())
                    && let Some(id) = c.id
                {
                    let _ = super::stop_and_remove(&docker, &id, 3).await;
                }
            }
        }
        for role in [buildkit::SOCKET_ROLE, services::SOCKET_ROLE] {
            if let Ok(volumes) = docker
                .list_volumes(Some(q::ListVolumesOptions {
                    filters: Some(super::label_filter(&[(naming::LABEL_ROLE, role)])),
                }))
                .await
            {
                for v in volumes.volumes.unwrap_or_default() {
                    if orphan(Some(&v.labels)) {
                        let _ = docker
                            .remove_volume(&v.name, None::<q::RemoveVolumeOptions>)
                            .await;
                    }
                }
            }
        }
        if let Ok(networks) = docker
            .list_networks(Some(q::ListNetworksOptions {
                filters: Some(super::label_filter(&filter)),
            }))
            .await
        {
            for n in networks {
                if orphan(n.labels.as_ref())
                    && let Some(id) = n.id
                {
                    let _ = docker.remove_network(&id).await;
                }
            }
        }
        if let Err(error) = storage::sweep(&rt, &docker).await {
            tracing::warn!(%error, "could not collect idle GitHub runner caches");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command() -> pb::GithubRunner {
        pb::GithubRunner {
            runner_name: format!("kubeify-{}", Uuid::now_v7()),
            org_id: Uuid::now_v7().to_string(),
            cache_key: Uuid::now_v7().to_string(),
            docker_cache_key: String::new(),
            jit_config: "U0VDUkVU".into(),
            slot: 1,
            ..Default::default()
        }
    }

    #[test]
    fn runner_disk_check_distinguishes_unknown_from_full() {
        assert!(check_space((0, 0)).is_ok());
        assert!(check_space((MIN_FREE * 2, MIN_FREE)).is_ok());
        for free in [0, MIN_FREE - 1] {
            assert_eq!(
                check_space((MIN_FREE * 2, free)).unwrap_err().code,
                "low_disk_space"
            );
        }
    }

    #[test]
    fn rejects_invalid_ids_and_multiline_input() {
        assert!(validate(&command()).is_ok());
        for cmd in [
            pb::GithubRunner {
                services: true,
                docker_cache_key: Uuid::now_v7().to_string(),
                ..command()
            },
            pb::GithubRunner {
                slot: 0,
                ..command()
            },
            pb::GithubRunner {
                runner_name: "kubeify-edge".into(),
                ..command()
            },
            pb::GithubRunner {
                cache_key: "/var/run/docker.sock".into(),
                ..command()
            },
            pb::GithubRunner {
                docker_cache_key: "../another-job".into(),
                ..command()
            },
            pb::GithubRunner {
                jit_config: "YQ==\nYg==".into(),
                ..command()
            },
        ] {
            assert_eq!(validate(&cmd).unwrap_err().code, "invalid_command");
        }
    }

    #[test]
    fn runner_has_no_host_access_or_secret_in_metadata() {
        let cmd = command();
        let b = body(IMAGE, labels(&cmd.org_id, "request"), "private", None);
        assert!(!serde_json::to_string(&b).unwrap().contains(&cmd.jit_config));
        assert!(
            b.env
                .unwrap()
                .contains(&format!("RUNNER_TOOL_CACHE={CACHE}/tools"))
        );
        assert_eq!(b.user.as_deref(), Some("1001:1001"));
        let h = b.host_config.unwrap();
        assert_eq!(h.network_mode.as_deref(), Some("private"));
        assert_eq!(h.privileged, Some(false));
        assert_eq!(h.cap_drop.unwrap(), ["ALL"]);
        assert!(h.cap_add.is_none());
        assert_eq!(h.security_opt.unwrap(), ["no-new-privileges:true"]);
        assert!(h.binds.is_none() && h.mounts.unwrap().is_empty());
        assert!(h.pid_mode.is_none() && h.ipc_mode.is_none() && h.devices.is_none());
        assert!(h.memory.is_some() && h.nano_cpus.is_some() && h.pids_limit.is_some());
        assert_eq!(h.log_config.unwrap().typ.as_deref(), Some("none"));
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn failed_cache_init_discards_only_the_shared_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Runtime::new("/var/run/docker.sock", tmp.path());
        let docker = rt.client().unwrap();
        for shared_cache in [false, true] {
            let mut cmd = command();
            cmd.shared_cache = shared_cache;
            cmd.runner_name = format!("kubeify-{}", cmd.cache_key);
            let _pin = storage::pin(&rt, &cmd).await.unwrap();
            let name = format!("kubeify-actions-cache-{}", cmd.cache_key);
            // Docker creates the volume first. A missing image then
            // deterministically fails creation of the chown helper.
            let image = format!("kubeify-missing-image:{}", Uuid::now_v7());
            let error = cache_mount(
                &rt,
                &docker,
                &image,
                &cmd,
                "test",
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
            let inspection = docker.inspect_volume(&name).await;
            if inspection.is_ok() {
                docker
                    .remove_volume(&name, None::<q::RemoveVolumeOptions>)
                    .await
                    .unwrap();
            }
            assert_eq!(error.code, "runner_failed");
            if shared_cache {
                assert_eq!(
                    super::super::docker_status(&inspection.unwrap_err()),
                    Some(404)
                );
            } else {
                assert!(inspection.is_ok());
            }
        }
    }

    /// Exercise real Docker stdin, permissions, lifecycle and cache behavior
    /// without a GitHub account. Keep this opt-in for offline unit tests.
    #[tokio::test]
    #[ignore = "requires Docker and ghcr.io/actions/actions-runner:latest"]
    async fn docker_cache_survives_only_in_the_enabled_slot() {
        let docker = super::super::shared_client("/var/run/docker.sock").unwrap();
        // A registration containing only a marker, no real GitHub credentials.
        // The listener should write it and fail for lack of a runner config.
        let cmd = pb::GithubRunner {
            jit_config: "eyJyZWNlaXB0IjoiVlZCRVFWUkZSQT09In0=".into(),
            ..command()
        };
        let cancel = CancellationToken::new();
        let tmp = tempfile::tempdir().unwrap();
        let rt = Runtime::new("/var/run/docker.sock", tmp.path());
        let cache = cache_mount(&rt, &docker, IMAGE, &cmd, "test", &cancel)
            .await
            .unwrap()
            .unwrap();
        let volume = cache.source.clone().unwrap();
        let check = async {
            for (mount, step) in [
                (
                    Some(cache.clone()),
                    "touch _work-file \"$KUBEIFY_CACHE_DIR/kept\"",
                ),
                (Some(cache), "test -f \"$KUBEIFY_CACHE_DIR/kept\""),
                (None, "test ! -e \"$KUBEIFY_CACHE_DIR/kept\""),
            ] {
                let mut b = body(IMAGE, labels(&cmd.org_id, "test"), "none", mount);
                let stub = format!(
                    r#"
                    test "$(id -u)" = 1001
                    test "$RUNNER_TOOL_CACHE" = "$KUBEIFY_CACHE_DIR/tools"
                    ./bin/Runner.Listener run --once </dev/null && exit 1
                    test "$(cat receipt)" = UPDATED
                    test ! -e /var/run/docker.sock
                    test ! -e _work-file
                    "$ACTIONS_RUNNER_HOOK_JOB_STARTED"
                    test -f /tmp/kubeify-job-started
                    {step}
                "#
                );
                *b.cmd.as_mut().unwrap().last_mut().unwrap() =
                    START.replace("exec ./bin/Runner.Listener run --once </dev/null", &stub);
                container(&docker, b, Some(&cmd), &cancel).await?;
            }
            Ok::<(), RuntimeError>(())
        }
        .await;
        docker
            .remove_volume(&volume, None::<q::RemoveVolumeOptions>)
            .await
            .unwrap();
        check.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires Docker and ghcr.io/actions/actions-runner:latest"]
    async fn idle_watchdog_reports_an_unused_runner() {
        let docker = super::super::shared_client("/var/run/docker.sock").unwrap();
        let cmd = pb::GithubRunner {
            slot: u32::MAX - 8,
            ..command()
        };
        let mut b = body(IMAGE, labels(&cmd.org_id, "test"), "none", None);
        *b.cmd.as_mut().unwrap().last_mut().unwrap() =
            START.replace("sleep 600", "sleep 2").replace(
                "exec ./bin/Runner.Listener run --once </dev/null",
                "exec sleep 20",
            );
        let error = container(&docker, b, Some(&cmd), &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(error.code, "runner_idle");
    }

    #[tokio::test]
    #[ignore = "requires Docker and ghcr.io/actions/actions-runner:latest"]
    async fn docker_slot_is_exclusive_until_cancelled() {
        let docker = super::super::shared_client("/var/run/docker.sock").unwrap();
        // Outside the production range so we cannot race a real runner.
        let cmd = pb::GithubRunner {
            slot: u32::MAX,
            ..command()
        };
        let name = format!("kubeify-actions-slot-{}", cmd.slot);
        let cancel = CancellationToken::new();
        let mut b = body(IMAGE, labels(&cmd.org_id, "test"), "none", None);
        *b.cmd.as_mut().unwrap().last_mut().unwrap() =
            "read -r registration && exec sleep 30".to_owned();
        let run = container(&docker, b.clone(), Some(&cmd), &cancel);
        let race = async {
            for _ in 0..100 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if docker
                    .inspect_container(&name, None::<q::InspectContainerOptions>)
                    .await
                    .is_ok_and(|c| c.state.and_then(|s| s.running) == Some(true))
                {
                    let duplicate = container(&docker, b, Some(&cmd), &cancel).await;
                    cancel.cancel();
                    return duplicate;
                }
            }
            cancel.cancel();
            Ok(())
        };
        let (r, duplicate) = tokio::join!(run, race);
        assert_eq!(r.unwrap_err().code, "cancelled");
        assert_eq!(duplicate.unwrap_err().code, "slot_busy");
        assert_eq!(
            super::super::docker_status(
                &docker
                    .inspect_container(&name, None::<q::InspectContainerOptions>)
                    .await
                    .unwrap_err()
            ),
            Some(404)
        );
    }
}
