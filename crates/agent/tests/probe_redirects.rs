//! The shared HTTP probe helper never follows a redirect (security review:
//! `kubeify-probe` sits on every environment network, and busybox `wget`
//! followed a tenant's `302` to another org's container).
//!
//! A helper attached to two networks (as the real one is) probes a
//! "tenant" app on the first that redirects to a "victim" on the second:
//! the probe counts the redirect as healthy, the victim sees no request,
//! and a failing answer reports only its status code.
//!
//! Needs Docker; skipped (with a message) when it is unavailable, unless
//! `KUBEIFY_REQUIRE_DOCKER=1`.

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

/// Removes the test's containers and networks when dropped, also on panic.
struct Cleanup {
    containers: Vec<String>,
    networks: Vec<String>,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.containers {
            let _ = docker(&["rm", "-f", c]);
        }
        for n in &self.networks {
            let _ = docker(&["network", "rm", n]);
        }
    }
}

fn run(name: &str, network: &str, script: &str) {
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        name,
        "--network",
        network,
        "--label",
        "kubeify.test=probe-redirects",
        BUSYBOX,
        "sh",
        "-c",
        script,
    ]);
    assert!(ok, "docker run {name}: {out}");
}

/// A server answering every request with `status` (and `extra` headers).
fn answering(status: &str, extra: &str) -> String {
    format!(
        "while :; do printf 'HTTP/1.1 {status}\\r\\n{extra}Content-Length: 6\\r\\n\\r\\nsecret' \
         | nc -l -p 8080; done"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_probe_never_follows_redirects() {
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
    let tenant_net = format!("kubeify-probetest-a-{id}");
    let victim_net = format!("kubeify-probetest-b-{id}");
    let helper = format!("kubeify-probetest-helper-{id}");
    let redirect = format!("kubeify-probetest-redirect-{id}");
    let failing = format!("kubeify-probetest-failing-{id}");
    let victim = format!("kubeify-probetest-victim-{id}");
    let _cleanup = Cleanup {
        containers: vec![
            helper.clone(),
            redirect.clone(),
            failing.clone(),
            victim.clone(),
        ],
        networks: vec![tenant_net.clone(), victim_net.clone()],
    };
    for n in [&tenant_net, &victim_net] {
        let (ok, out) = docker(&["network", "create", n]);
        assert!(ok, "network create {n}: {out}");
    }
    // The other org's container logs every request it gets.
    run(
        &victim,
        &victim_net,
        "mkdir -p /www && echo private > /www/secret && httpd -f -vv -p 80 -h /www",
    );
    run(
        &redirect,
        &tenant_net,
        &answering(
            "302 Found",
            &format!("Location: http://{victim}/secret\\r\\n"),
        ),
    );
    run(
        &failing,
        &tenant_net,
        &answering("500 Oops", "X-Leak: yes\\r\\n"),
    );
    // The helper, attached to both networks like `kubeify-probe`.
    run(
        &helper,
        &tenant_net,
        "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done",
    );
    let (ok, out) = docker(&["network", "connect", &victim_net, &helper]);
    assert!(ok, "network connect: {out}");

    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    // The servers may need a moment to listen.
    let deadline = Instant::now() + Duration::from_secs(30);
    let result = loop {
        let r = http_via(&client, &helper, &redirect, 8080, "/healthz", 3).await;
        if r.is_ok() || Instant::now() > deadline {
            break r;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_eq!(result, Ok(()), "a redirect is a healthy answer");

    // Without the redirect being followed, the victim never saw a request
    // (it does answer a direct one, so its log would show it).
    let (_, logs) = docker(&["logs", &victim]);
    assert!(!logs.contains("GET"), "the victim was reached: {logs}");

    let failed = loop {
        let r = http_via(&client, &helper, &failing, 8080, "/healthz", 3).await;
        if r.as_ref().is_err_and(|e| e.contains("HTTP 500")) || Instant::now() > deadline {
            break r;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_eq!(
        failed,
        Err("The app failed its health check. GET /healthz on port 8080: HTTP 500".to_owned()),
        "only the status code is reported"
    );

    // A path that would inject request lines never leaves the agent.
    let injected = http_via(
        &client,
        &helper,
        &redirect,
        8080,
        "/x HTTP/1.0\r\nHost: other\r\n\r\nGET /",
        3,
    )
    .await
    .unwrap_err();
    assert!(injected.contains("health check path"), "{injected}");
}
