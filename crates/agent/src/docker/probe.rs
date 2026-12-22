//! Health probes.
//!
//! - **HTTP / TCP**: run from `kubeify-probe`, a tiny busybox helper
//!   container on the replica's environment network (`nc` against
//!   `<container>:<port>`). Probing from inside Docker works the same on
//!   every host (including ones where the host cannot route to container
//!   addresses) and needs no tools in the user's image.
//!
//!   The helper is attached to every environment network on the server,
//!   so an HTTP probe sends **one fixed request** ([`http_request`]) and
//!   reads only the status line ([`parse_status`]). The request goes to
//!   `nc` on the exec's stdin, which stays open until the answer arrives:
//!   at end of input `nc` half-closes the connection, and servers that do
//!   not support half-closed connections (hyper's default, so most Rust
//!   servers, e.g. the Convex backend) drop such a request unanswered.
//!   The probe never follows a
//!   redirect (busybox `wget` would, and has no flag against it — a
//!   tenant's app could send it to another org's container), counts 2xx
//!   and 3xx as healthy, and its failure text carries only the status code
//!   (never a body, a `Location` or another host's answer).
//! - **command**: `docker exec` in the replica itself.
//! - **host-network replicas** are probed by the agent directly on
//!   `127.0.0.1`.
//! - **no health check**: a replica counts as healthy after running for two
//!   seconds without restarting and, when it declares a TCP port, once that
//!   port accepts connections ([`implicit_check`], at most
//!   [`READINESS_WAIT`]; past that the rollout switches with a warning).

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
            .map_err(|e| RuntimeError::docker("probe_failed", "setting up health checks", &e))?;
        docker
            .start_container(
                name,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
            .map_err(|e| RuntimeError::docker("probe_failed", "starting health checks", &e))?;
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
                    "The health check command failed (code {}). Details: {}",
                    out.exit_code,
                    out.output.trim().chars().take(200).collect::<String>()
                ))
            }
        }
        ("http", true) => http_local(port, &hc.path, timeout).await,
        ("tcp", true) => {
            tokio::time::timeout(timeout, tokio::net::TcpStream::connect(("127.0.0.1", port)))
                .await
                .map_err(|_| "The health check timed out.".to_owned())?
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        ("http", false) => {
            http_via(
                docker,
                naming::PROBE_CONTAINER,
                container,
                port,
                &hc.path,
                hc.timeout_seconds.clamp(1, 60),
            )
            .await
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
                Err(format!(
                    "The connection to {container}:{port} was refused or timed out."
                ))
            }
        }
        (other, _) => Err(format!(
            "Kubeify doesn’t recognize the health check type “{other}”."
        )),
    }
}

/// Most bytes of an answer read for its status line.
const STATUS_LINE_LIMIT: usize = 1024;

/// The bytes of an HTTP probe of `path` on `host:port`: a fixed
/// `GET … HTTP/1.1` with `Host`, `User-Agent` and `Connection: close`
/// (HTTP/1.1: some proxies, e.g. Envoy, refuse HTTP/1.0 with `426`).
/// Refuses a host that is not a plain name or address and a path that is
/// not an absolute path without spaces or control characters (CR/LF would
/// inject request lines).
///
/// # Errors
///
/// What is wrong with the host or path.
pub fn http_request(host: &str, port: u16, path: &str) -> Result<String, String> {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(format!(
            "The health check can’t use {host:?} as the app’s name."
        ));
    }
    if !path.starts_with('/')
        || path.len() > 2048
        || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(
            "Start the health check path with / and remove spaces and control characters."
                .to_owned(),
        );
    }
    let authority = if port == 80 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    Ok(format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: kubeify-probe\r\n\
         Accept: */*\r\nConnection: close\r\n\r\n"
    ))
}

/// The status code of an HTTP answer's first line (`HTTP/1.1 200 OK`);
/// `None` when the output does not start with an HTTP status line.
#[must_use]
pub fn parse_status(output: &str) -> Option<u16> {
    let line = output.lines().next()?.trim();
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok().filter(|c| (100..600).contains(c))
}

/// Whether a probe's answer is healthy: 2xx and 3xx (a redirect is an
/// answer; it is never followed). The failure names only the path, the
/// port and the status code.
///
/// # Errors
///
/// The failure for the deployment log.
pub fn judge(path: &str, port: u16, code: Option<u16>) -> Result<(), String> {
    match code {
        Some(c) if (200..400).contains(&c) => Ok(()),
        Some(c) => Err(format!(
            "The app failed its health check. GET {path} on port {port}: HTTP {c}"
        )),
        None => Err(format!(
            "The app didn’t answer the health check. GET {path} on port {port}: no HTTP answer (connection refused, timed out or not HTTP)"
        )),
    }
}

/// An HTTP probe of `host:port` from the helper container `helper` (see
/// the module docs). `Ok(())` = healthy.
///
/// # Errors
///
/// Why the probe failed.
pub async fn http_via(
    docker: &Docker,
    helper: &str,
    host: &str,
    port: u16,
    path: &str,
    timeout_seconds: u32,
) -> Result<(), String> {
    let request = http_request(host, port, path)?;
    let t = timeout_seconds.clamp(1, 60);
    let answer = nc_exchange(docker, helper, host, port, &request, t).await?;
    judge(path, port, parse_status(&answer))
}

/// Sends `request` to `host:port` with `nc` in `helper` and returns the
/// answer's first line (at most [`STATUS_LINE_LIMIT`] bytes; empty when
/// there was none within `t` seconds).
///
/// The request is written to the exec's stdin, which is **not** closed
/// before the answer arrives: `nc` half-closes the connection at end of
/// input, and a server that does not support half-closed connections
/// (hyper's default) drops the request without an answer. Dropping the
/// attachment afterwards ends `nc`; `timeout` bounds it in any case.
async fn nc_exchange(
    docker: &Docker,
    helper: &str,
    host: &str,
    port: u16,
    request: &str,
    t: u32,
) -> Result<String, String> {
    use bollard::container::LogOutput;
    use bollard::exec::StartExecResults;
    use futures::StreamExt;

    let created = docker
        .create_exec(
            helper,
            bollard::models::ExecConfig {
                cmd: Some(vec![
                    "timeout".into(),
                    t.to_string(),
                    "nc".into(),
                    "-w".into(),
                    t.to_string(),
                    host.to_owned(),
                    port.to_string(),
                ]),
                attach_stdin: Some(true),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| format!("Kubeify couldn’t run the health check. Details: {e}"))?;
    let started = docker
        .start_exec(&created.id, None)
        .await
        .map_err(|e| format!("Kubeify couldn’t run the health check. Details: {e}"))?;
    let StartExecResults::Attached {
        mut output,
        mut input,
    } = started
    else {
        return Err("Kubeify couldn’t connect to the health check command.".to_owned());
    };
    let mut answer = Vec::new();
    let exchange = async {
        input
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("Kubeify couldn’t run the health check. Details: {e}"))?;
        input
            .flush()
            .await
            .map_err(|e| format!("Kubeify couldn’t run the health check. Details: {e}"))?;
        while let Some(chunk) = output.next().await {
            // Only `nc`'s stdout is the answer.
            let Ok(LogOutput::StdOut { message } | LogOutput::Console { message }) = chunk else {
                if chunk.is_err() {
                    break;
                }
                continue;
            };
            let room = STATUS_LINE_LIMIT.saturating_sub(answer.len());
            answer.extend_from_slice(&message[..message.len().min(room)]);
            if answer.contains(&b'\n') || answer.len() >= STATUS_LINE_LIMIT {
                break;
            }
        }
        Ok::<(), String>(())
    };
    // No answer in time is a failed probe (an empty answer), not an error
    // of the probe itself.
    if let Ok(r) = tokio::time::timeout(Duration::from_secs(u64::from(t) + 2), exchange).await {
        r?;
    }
    drop(input);
    drop(output);
    Ok(first_line(&answer))
}

/// The first line of `bytes` (lossy UTF-8).
fn first_line(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

async fn http_local(port: u16, path: &str, timeout: Duration) -> Result<(), String> {
    let request = http_request("localhost", port, path)?;
    let work = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| e.to_string())?;
        s.write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        // Until the status line is complete (a read may return less);
        // the write side stays open (see [`nc_exchange`]).
        let mut answer = Vec::new();
        let mut buf = [0_u8; 256];
        while !answer.contains(&b'\n') && answer.len() < STATUS_LINE_LIMIT {
            let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            answer.extend_from_slice(&buf[..n]);
        }
        judge(path, port, parse_status(&first_line(&answer)))
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| "The health check timed out.".to_owned())?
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
        "{} (code {})",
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
            Err(format!(
                "The app stopped or restarted during startup. Details: {desc}"
            ))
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
            return Err(format!(
                "The app stopped or restarted during its health check. Details: {desc}"
            ));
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
                            "The app failed consecutive health checks. Number of failures: {retries}. Last check: {last}"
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

/// How long a replica without a health check may take to start listening
/// on its port before traffic switches to it anyway (with a warning).
pub const READINESS_WAIT: Duration = Duration::from_secs(60);

/// The implicit readiness check of a replica without a health check: a TCP
/// connect to the port traffic reaches it on (the first published port,
/// else the first declared one). `None` without ports or for host-network
/// replicas (their host ports are only free once the old replica stopped).
#[must_use]
pub fn implicit_check(w: &pb::Workload) -> Option<pb::HealthCheckSpec> {
    if w.host_network || w.health_check.as_ref().is_some_and(|h| !h.kind.is_empty()) {
        return None;
    }
    let tcp = || {
        w.ports
            .iter()
            .filter(|p| (p.protocol.is_empty() || p.protocol == "tcp") && p.container_port > 0)
    };
    let port = tcp()
        .find(|p| p.host_port > 0)
        .or_else(|| tcp().next())
        .map(|p| p.container_port)?;
    Some(pb::HealthCheckSpec {
        kind: "tcp".to_owned(),
        port,
        interval_seconds: 1,
        timeout_seconds: 2,
        retries: 1,
        ..Default::default()
    })
}

/// Waits (at most `limit`) until a replica without a health check accepts
/// connections on its port. `Ok(true)` once it does, `Ok(false)` when it
/// still runs but never answered (the caller switches anyway: the port may
/// not be the one it listens on); `Err` when it stopped or on cancellation.
pub async fn wait_listening(
    docker: &Docker,
    container: &str,
    check: &pb::HealthCheckSpec,
    limit: Duration,
    cancel: &CancellationToken,
) -> Result<bool, String> {
    let started = Instant::now();
    let mut wait = Duration::from_millis(250);
    loop {
        let (running, restarts, desc) = container_running(docker, container).await?;
        if !running || restarts > 0 {
            return Err(format!(
                "The app stopped or restarted during its health check. Details: {desc}"
            ));
        }
        if probe_once(docker, container, check, false).await.is_ok() {
            return Ok(true);
        }
        if started.elapsed() >= limit {
            return Ok(false);
        }
        tokio::select! {
            () = cancel.cancelled() => return Err("cancelled".into()),
            () = tokio::time::sleep(wait) => {}
        }
        wait = (wait * 2).min(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implicit_readiness_uses_the_routed_port() {
        let mut w = pb::Workload {
            ports: vec![
                pb::PortMapping {
                    container_port: 9090,
                    protocol: "tcp".into(),
                    host_port: 0,
                },
                pb::PortMapping {
                    container_port: 8080,
                    protocol: "tcp".into(),
                    host_port: 20001,
                },
            ],
            ..Default::default()
        };
        assert_eq!(implicit_check(&w).unwrap().port, 8080);
        w.ports[1].host_port = 0;
        assert_eq!(implicit_check(&w).unwrap().port, 9090);
        w.ports[0].protocol = "udp".into();
        assert_eq!(implicit_check(&w).unwrap().port, 8080);
        w.health_check = Some(pb::HealthCheckSpec {
            kind: "command".into(),
            ..Default::default()
        });
        assert!(implicit_check(&w).is_none(), "an explicit check wins");
        w.health_check = None;
        w.host_network = true;
        assert!(implicit_check(&w).is_none());
        w.host_network = false;
        w.ports.clear();
        assert!(implicit_check(&w).is_none());
    }

    #[test]
    fn request_is_fixed() {
        assert_eq!(
            http_request("kubeify-web-abc", 8080, "/healthz?x=1").unwrap(),
            "GET /healthz?x=1 HTTP/1.1\r\nHost: kubeify-web-abc:8080\r\nUser-Agent: kubeify-probe\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        assert!(
            http_request("web", 80, "/")
                .unwrap()
                .starts_with("GET / HTTP/1.1\r\nHost: web\r\n")
        );
    }

    #[test]
    fn request_refuses_injection() {
        for path in [
            "/a\r\nHost: other",
            "/a\nX: y",
            "/a b",
            "/a\tb",
            "/a\u{7f}",
            "/a\0",
            "relative",
            "",
            "http://other/",
        ] {
            assert!(http_request("web", 80, path).is_err(), "{path:?}");
        }
        assert!(http_request("web", 80, &"/".repeat(2049)).is_err());
        for host in ["", "web\r\nX: y", "web:81", "web/x", "a b", "user@web"] {
            assert!(http_request(host, 80, "/").is_err(), "{host:?}");
        }
    }

    #[test]
    fn status_line() {
        assert_eq!(parse_status("HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(
            parse_status("HTTP/1.0 302 Found\nLocation: http://x/"),
            Some(302)
        );
        assert_eq!(parse_status("HTTP/2 404"), Some(404));
        assert_eq!(parse_status(""), None);
        assert_eq!(parse_status("nc: bad address 'web'"), None);
        assert_eq!(parse_status("SSH-2.0-OpenSSH_9.6"), None);
        assert_eq!(parse_status("HTTP/1.1 20 OK"), None);
        assert_eq!(parse_status("HTTP/1.1 2000 OK"), None);
        assert_eq!(parse_status("HTTP/1.1 999 Nope"), None);
        assert_eq!(parse_status("xHTTP/1.1 200 OK"), None);
    }

    #[test]
    fn redirects_are_healthy_and_failures_say_little() {
        assert!(judge("/", 80, Some(200)).is_ok());
        assert!(judge("/", 80, Some(204)).is_ok());
        assert!(judge("/", 80, Some(302)).is_ok());
        assert!(judge("/", 80, Some(399)).is_ok());
        assert_eq!(
            judge("/h", 8080, Some(503)).unwrap_err(),
            "The app failed its health check. GET /h on port 8080: HTTP 503"
        );
        assert!(judge("/", 80, Some(101)).is_err());
        let none = judge("/h", 8080, None).unwrap_err();
        assert!(
            none.starts_with(
                "The app didn’t answer the health check. GET /h on port 8080: no HTTP answer"
            ),
            "{none}"
        );
    }

    /// A hyper HTTP/1 server with its defaults (no half-closed
    /// connections, like axum and the Convex backend) whose handler awaits
    /// before answering.
    async fn hyper_server() -> u16 {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|_req| async {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from_static(b"1.0.0")),
                        ))
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                        .await;
                });
            }
        });
        port
    }

    async fn exchange(port: u16, half_close: bool) -> String {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        s.write_all(http_request("app", port, "/version").unwrap().as_bytes())
            .await
            .unwrap();
        if half_close {
            s.shutdown().await.unwrap();
        }
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Why the request must not be followed by end of input (what busybox
    /// `nc` does when its stdin ends): hyper drops such a request.
    #[tokio::test]
    async fn hyper_drops_a_half_closed_request() {
        let port = hyper_server().await;
        assert_eq!(exchange(port, true).await, "", "dropped unanswered");
        assert_eq!(parse_status(&exchange(port, false).await), Some(200));
    }

    /// Host-network replicas: probed directly, the write side open.
    #[tokio::test]
    async fn local_http_probe_answers_from_hyper() {
        let port = hyper_server().await;
        assert_eq!(
            http_local(port, "/version", Duration::from_secs(5)).await,
            Ok(())
        );
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        assert!(
            http_local(closed, "/", Duration::from_secs(5))
                .await
                .is_err()
        );
    }

    #[test]
    fn first_line_of_an_answer() {
        assert_eq!(
            first_line(b"HTTP/1.1 200 OK\r\nx: y\r\n"),
            "HTTP/1.1 200 OK\r"
        );
        assert_eq!(parse_status(&first_line(b"HTTP/1.1 204 No")), Some(204));
        assert_eq!(first_line(b""), "");
    }
}
