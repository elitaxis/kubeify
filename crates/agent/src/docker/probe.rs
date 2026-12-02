//! Health probes.
//!
//! - **HTTP / TCP**: run from `kubeify-probe`, a tiny busybox helper
//!   container on the replica's environment network (`wget` / `nc -z`
//!   against `<container>:<port>`). Probing from inside Docker works the
//!   same on every host (including ones where the host cannot route to
//!   container addresses) and needs no tools in the user's image.
//! - **command**: `docker exec` in the replica itself.
//! - **host-network replicas** are probed by the agent directly on
//!   `127.0.0.1`.
//! - **no health check**: a replica counts as healthy after running for two
//!   seconds without restarting.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bollard::Docker;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::{RuntimeError, connect, exec};

/// Ensures the probe helper runs and is attached to `network`. Serialized:
/// concurrent rollouts on one server (e.g. several databases created at
/// once) would otherwise race to create the same container.
pub async fn ensure_probe(docker: &Docker, image: &str, network: &str) -> Result<(), RuntimeError> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _serial = LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    let name = naming::PROBE_CONTAINER;
    let current = docker
        .inspect_container(
            name,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .ok();
    let running_same = current.as_ref().is_some_and(|c| {
        c.state.as_ref().and_then(|s| s.running) == Some(true)
            && c.config.as_ref().and_then(|cfg| cfg.image.as_deref()) == Some(image)
    });
    if !running_same {
        if current.is_some() {
            super::stop_and_remove(docker, name, 1).await?;
        }
        super::pull(docker, image, None, &super::ops::Quiet).await?;
        let labels = HashMap::from([
            (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
            (naming::LABEL_ROLE.to_owned(), naming::ROLE_PROBE.to_owned()),
        ]);
        docker
            .create_container(
                Some(bollard::query_parameters::CreateContainerOptions {
                    name: Some(name.to_owned()),
                    platform: String::new(),
                }),
                bollard::models::ContainerCreateBody {
                    image: Some(image.to_owned()),
                    cmd: Some(vec![
                        "sh".into(),
                        "-c".into(),
                        "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done".into(),
                    ]),
                    labels: Some(labels),
                    user: Some("65534:65534".into()),
                    host_config: Some(bollard::models::HostConfig {
                        memory: Some(32 * 1024 * 1024),
                        nano_cpus: Some(250_000_000),
                        readonly_rootfs: Some(true),
                        cap_drop: Some(vec!["ALL".into()]),
                        security_opt: Some(vec!["no-new-privileges:true".into()]),
                        restart_policy: Some(bollard::models::RestartPolicy {
                            name: Some(bollard::models::RestartPolicyNameEnum::UNLESS_STOPPED),
                            maximum_retry_count: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| RuntimeError::docker("probe_failed", "creating the probe helper", &e))?;
        docker
            .start_container(
                name,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
            .map_err(|e| RuntimeError::docker("probe_failed", "starting the probe helper", &e))?;
    }
    connect(docker, network, name, None).await
}

/// Runs one probe against a replica. `Ok(())` = healthy.
pub async fn probe_once(
    docker: &Docker,
    container: &str,
    hc: &pb::HealthCheckSpec,
    host_network: bool,
) -> Result<(), String> {
    let timeout = Duration::from_secs(u64::from(hc.timeout_seconds.clamp(1, 60)));
    let port = u16::try_from(hc.port).unwrap_or(0);
    match (hc.kind.as_str(), host_network) {
        ("command", _) => {
            let out = exec(docker, container, hc.command.clone(), timeout)
                .await
                .map_err(|e| e.message)?;
            if out.exit_code == 0 {
                Ok(())
            } else {
                Err(format!(
                    "health command exited with {}: {}",
                    out.exit_code,
                    out.output.trim().chars().take(200).collect::<String>()
                ))
            }
        }
        ("http", true) => http_local(port, &hc.path, timeout).await,
        ("tcp", true) => {
            tokio::time::timeout(timeout, tokio::net::TcpStream::connect(("127.0.0.1", port)))
                .await
                .map_err(|_| "timed out".to_owned())?
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        ("http", false) => {
            let url = format!("http://{container}:{port}{}", hc.path);
            let t = hc.timeout_seconds.clamp(1, 60).to_string();
            let out = exec(
                docker,
                naming::PROBE_CONTAINER,
                vec![
                    "wget".into(),
                    "-q".into(),
                    "-T".into(),
                    t,
                    "-O".into(),
                    "/dev/null".into(),
                    url.clone(),
                ],
                timeout + Duration::from_secs(2),
            )
            .await
            .map_err(|e| e.message)?;
            if out.exit_code == 0 {
                Ok(())
            } else {
                Err(format!(
                    "GET {url}: {}",
                    out.output.trim().chars().take(200).collect::<String>()
                ))
            }
        }
        ("tcp", false) => {
            let t = hc.timeout_seconds.clamp(1, 60).to_string();
            let out = exec(
                docker,
                naming::PROBE_CONTAINER,
                vec![
                    "nc".into(),
                    "-z".into(),
                    "-w".into(),
                    t,
                    container.to_owned(),
                    port.to_string(),
                ],
                timeout + Duration::from_secs(2),
            )
            .await
            .map_err(|e| e.message)?;
            if out.exit_code == 0 {
                Ok(())
            } else {
                Err(format!("TCP {container}:{port} refused or timed out"))
            }
        }
        (other, _) => Err(format!("unknown probe type '{other}'")),
    }
}

async fn http_local(port: u16, path: &str, timeout: Duration) -> Result<(), String> {
    let work = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| e.to_string())?;
        s.write_all(format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = vec![0_u8; 64];
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        let code: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if (200..400).contains(&code) {
            Ok(())
        } else {
            Err(format!("GET {path}: HTTP {code}"))
        }
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| "timed out".to_owned())?
}

/// Container state relevant to health gating.
async fn container_running(docker: &Docker, name: &str) -> Result<(bool, i64, String), String> {
    let c = docker
        .inspect_container(
            name,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .map_err(|e| super::docker_message(&e))?;
    let st = c.state.unwrap_or_default();
    let running = st.running == Some(true) && st.restarting != Some(true);
    let restarts = c.restart_count.unwrap_or(0);
    let desc = format!(
        "{} (exit code {})",
        st.status
            .map_or_else(|| "unknown".to_owned(), |s| s.to_string()),
        st.exit_code.unwrap_or(0)
    );
    Ok((running, restarts, desc))
}

/// Waits until a new replica is healthy: running, and (with a health
/// check) one successful probe; failures count only after the start period,
/// and `retries` consecutive ones fail the replica. Gives up when the
/// container stops or restarts, or on cancellation.
pub async fn wait_healthy(
    docker: &Docker,
    container: &str,
    hc: Option<&pb::HealthCheckSpec>,
    host_network: bool,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let started = Instant::now();
    let Some(hc) = hc.filter(|h| !h.kind.is_empty()) else {
        tokio::select! {
            () = cancel.cancelled() => return Err("cancelled".into()),
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
        let (running, restarts, desc) = container_running(docker, container).await?;
        return if running && restarts == 0 {
            Ok(())
        } else {
            Err(format!("the container is not running: {desc}"))
        };
    };
    let start_period = Duration::from_secs(u64::from(hc.start_period_seconds));
    let interval = Duration::from_secs(u64::from(hc.interval_seconds.max(1)));
    let retries = hc.retries.max(1);
    let mut failures = 0;
    // Failures are counted at most once per interval (Docker's semantics),
    // even while early probes run faster.
    let mut last_counted: Option<Instant> = None;
    let mut last: String;
    // Probe quickly at first so fast-starting apps switch quickly.
    let mut wait = Duration::from_millis(500);
    loop {
        let (running, restarts, desc) = container_running(docker, container).await?;
        if !running || restarts > 0 {
            return Err(format!("the container stopped: {desc}"));
        }
        match probe_once(docker, container, hc, host_network).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                last = e;
                if started.elapsed() >= start_period
                    && last_counted.is_none_or(|t| t.elapsed() >= interval)
                {
                    last_counted = Some(Instant::now());
                    failures += 1;
                    if failures >= retries {
                        return Err(format!(
                            "unhealthy after {retries} consecutive failed probes: {last}"
                        ));
                    }
                }
            }
        }
        tokio::select! {
            () = cancel.cancelled() => return Err(format!("cancelled ({last})")),
            () = tokio::time::sleep(wait) => {}
        }
        wait = (wait * 2).min(interval);
    }
}
