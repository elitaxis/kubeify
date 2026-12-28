//! Container status with usage does not wait for `docker stats` (Phase 10:
//! one-by-one samples made the resource page wait ~20 s; at once they still
//! took one to two seconds, because Docker waits for a second CPU reading).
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
async fn usage_of_many_containers_is_read_without_waiting() {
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
        // The first one uses 30 % of a core, the others nothing.
        let command: &[&str] = if i == 0 {
            &["sh", "-c", "while :; do :; done"]
        } else {
            &["sleep", "300"]
        };
        let name = format!("kubeify-p10usage-{}-{i}", &resource[24..]);
        let replica = format!("kubeify.replica={i}");
        let resource = format!("kubeify.resource={resource}");
        let mut args = vec![
            "run",
            "-d",
            "--name",
            &name,
            "--cpus",
            "0.3",
            "--label",
            "kubeify.managed=true",
            "--label",
            "kubeify.role=replica",
            "--label",
            &resource,
            "--label",
            &replica,
            BUSYBOX,
        ];
        args.extend(command);
        let (ok, out) = docker(&args);
        assert!(ok, "docker run: {out}");
    }
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let check = |st: &[kubeify_proto::agent::v1::ContainerStatus]| {
        assert_eq!(st.len(), N, "{st:?}");
        assert!(st.iter().all(|c| c.state == "running"), "{st:?}");
        assert!(
            st.iter().all(|c| c.memory_bytes > 0),
            "every running container has a memory figure: {st:?}"
        );
        assert!(
            (5.0..=60.0).contains(&st[0].cpu_percent),
            "the busy container's CPU use: {st:?}"
        );
        assert!(st[1..].iter().all(|c| c.cpu_percent < 5.0), "{st:?}");
    };
    // Never seen before: both CPU readings are taken now.
    let st = container_statuses(&client, std::slice::from_ref(&resource), true)
        .await
        .unwrap();
    check(&st);
    // From then on one reading is enough. Asking Docker for both takes at
    // least a second however many are asked for at once.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let start = Instant::now();
    let st = container_statuses(&client, std::slice::from_ref(&resource), true)
        .await
        .unwrap();
    let took = start.elapsed();
    check(&st);
    assert!(
        took < Duration::from_millis(900),
        "reading the usage of {N} containers took {took:?}"
    );
}
