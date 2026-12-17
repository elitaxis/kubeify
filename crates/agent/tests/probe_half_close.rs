//! The HTTP probe works against servers that do not support half-closed
//! connections (hyper's default: axum, the Convex backend, most Rust
//! servers): busybox `nc` half-closes the connection when its input ends,
//! and such a server then drops the request unanswered, so the probe
//! failed ("no HTTP answer") while a command probe of the same check
//! passed. The probe now keeps `nc`'s input open until the answer arrives.
//!
//! The app is a small stub with hyper's behaviour (an end of input while
//! the request is being handled drops it); the probe helper is the real
//! busybox image. Needs Docker; skipped (with a message) when it is
//! unavailable, unless `KUBEIFY_REQUIRE_DOCKER=1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::process::Command;
use std::time::{Duration, Instant};

use kubeify_agent::docker::probe::http_via;

const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
const PYTHON: &str = "mirror.gcr.io/library/python:3.13-alpine";

/// Answers `GET /version` after 200 ms of "work", like an async handler;
/// an end of input during that time drops the connection unanswered
/// (hyper's `half_close(false)`).
const STUB: &str = r#"
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 3210)); s.listen(16)
def handle(c):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = c.recv(4096)
        if not d:
            c.close(); return
        buf += d
    c.settimeout(0.2)
    try:
        if c.recv(1) == b"":
            print("dropped a half-closed request", flush=True); c.close(); return
    except socket.timeout:
        pass
    c.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n5\r\n1.0.0\r\n0\r\n\r\n")
    print("answered " + buf.split(b"\r\n")[0].decode(), flush=True); c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,)).start()
"#;

fn docker(args: &[&str]) -> (bool, String) {
    match Command::new("docker").args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout).trim(),
                String::from_utf8_lossy(&o.stderr).trim()
            ),
        ),
        Err(e) => (false, e.to_string()),
    }
}

/// Removes the test's containers and network when dropped, also on panic.
struct Cleanup {
    containers: Vec<String>,
    network: String,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.containers {
            let _ = docker(&["rm", "-f", c]);
        }
        let _ = docker(&["network", "rm", &self.network]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_probe_answers_from_servers_without_half_close() {
    if !docker(&["version"]).0 {
        assert!(
            std::env::var("KUBEIFY_REQUIRE_DOCKER").as_deref() != Ok("1"),
            "Docker is required"
        );
        eprintln!("docker unavailable; skipping");
        return;
    }
    let id = uuid::Uuid::now_v7().simple().to_string();
    let id = &id[id.len() - 10..];
    let net = format!("kubeify-probetest-hc-{id}");
    let helper = format!("kubeify-probetest-hc-helper-{id}");
    let app = format!("kubeify-probetest-hc-app-{id}");
    let _cleanup = Cleanup {
        containers: vec![helper.clone(), app.clone()],
        network: net.clone(),
    };
    let (ok, out) = docker(&["network", "create", &net]);
    assert!(ok, "network create: {out}");
    let label = "kubeify.test=probe-half-close";
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &app,
        "--network",
        &net,
        "--label",
        label,
        PYTHON,
        "python3",
        "-u",
        "-c",
        STUB,
    ]);
    assert!(ok, "docker run app: {out}");
    // The helper as `ensure_probe` runs it (read-only, unprivileged).
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &helper,
        "--network",
        &net,
        "--label",
        label,
        "--user",
        "65534:65534",
        "--read-only",
        "--cap-drop",
        "ALL",
        BUSYBOX,
        "sh",
        "-c",
        "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done",
    ]);
    assert!(ok, "docker run helper: {out}");

    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    // The stub may need a moment to listen.
    let deadline = Instant::now() + Duration::from_secs(60);
    let result = loop {
        let r = http_via(&client, &helper, &app, 3210, "/version", 3).await;
        if r.is_ok() || Instant::now() > deadline {
            break r;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_eq!(result, Ok(()), "logs: {}", docker(&["logs", &app]).1);
    // Every probe is answered, none dropped, and each one ends promptly
    // (`nc` does not linger for its timeout).
    for _ in 0..5 {
        let started = Instant::now();
        assert_eq!(
            http_via(&client, &helper, &app, 3210, "/version", 3).await,
            Ok(())
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }
    let (_, logs) = docker(&["logs", &app]);
    assert!(!logs.contains("dropped"), "{logs}");
    assert!(logs.contains("answered GET /version HTTP/1.1"), "{logs}");
    // A probe of a closed port still fails, within its timeout.
    let started = Instant::now();
    let refused = http_via(&client, &helper, &app, 3999, "/version", 2).await;
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("no HTTP answer")),
        "{refused:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "{:?}",
        started.elapsed()
    );
}
