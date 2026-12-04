//! Container status with usage samples many containers at once (Phase 10:
//! one-by-one `docker stats` made the resource page wait ~20 s).
//!
//! Needs Docker; skipped (with a message) when it is unavailable, unless
//! `KUBEIFY_REQUIRE_DOCKER=1`.

// Integration tests are test code: panicking on failure is the point.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::process::Command;
use std::time::{Duration, Instant};

use kubeify_agent::docker::ops::container_statuses;

const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
const N: usize = 10;

fn docker(args: &[&str]) -> (bool, String) {
    match Command::new("docker").args(args).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        ),
        Err(e) => (false, e.to_string()),
    }
}

/// Removes the test's containers (by label) when dropped, also on panic.
struct Cleanup(String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let (_, ids) = docker(&[
            "ps",
            "-aq",
            "--filter",
            &format!("label=kubeify.resource={}", self.0),
        ]);
        for id in ids.split_whitespace() {
            let _ = docker(&["rm", "-f", id]);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn usage_of_many_containers_is_sampled_concurrently() {
    if !docker(&["version"]).0 {
        assert!(
            std::env::var("KUBEIFY_REQUIRE_DOCKER").as_deref() != Ok("1"),
            "Docker is required"
        );
        eprintln!("docker unavailable; skipping");
        return;
    }
    let resource = uuid::Uuid::now_v7().to_string();
    let _cleanup = Cleanup(resource.clone());
    for i in 0..N {
        let (ok, out) = docker(&[
            "run",
            "-d",
            "--name",
            &format!("kubeify-p10usage-{}-{i}", &resource[24..]),
            "--label",
            "kubeify.managed=true",
            "--label",
            "kubeify.role=replica",
            "--label",
            &format!("kubeify.resource={resource}"),
            "--label",
            &format!("kubeify.replica={i}"),
            BUSYBOX,
            "sleep",
            "300",
        ]);
        assert!(ok, "docker run: {out}");
    }
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let start = Instant::now();
    let st = container_statuses(&client, std::slice::from_ref(&resource), true)
        .await
        .unwrap();
    let took = start.elapsed();
    assert_eq!(st.len(), N, "{st:?}");
    assert!(st.iter().all(|c| c.state == "running"), "{st:?}");
    assert!(
        st.iter().all(|c| c.memory_bytes > 0),
        "every running container has a memory sample: {st:?}"
    );
    // Each non-streaming `docker stats` waits for a second CPU sample
    // (about a second): one after another this takes well over N seconds.
    assert!(
        took < Duration::from_secs(8),
        "sampling {N} containers took {took:?}"
    );
}
