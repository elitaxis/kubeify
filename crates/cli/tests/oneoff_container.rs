//! The new release's part of `kubeify update` that runs before it replaces
//! the old one: `kubeify-server <args>` in a one-off container with the
//! server container's configuration, also when that one is down (then only
//! this reserves the control-plane lease, decision n94).
//!
//! Skips when Docker is unreachable unless `KUBEIFY_REQUIRE_DOCKER=1` (CI).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr)]

use std::process::Command;

use kubeify_cli::docker::Engine;
use kubeify_cli::selfupdate::{reserve_args, run_server_container};

const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37";

fn docker(args: &[&str]) -> bool {
    Command::new("docker")
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

struct Cleanup(String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        docker(&["rm", "-f", &self.0]);
    }
}

#[tokio::test]
async fn a_stopped_servers_configuration_is_used() {
    if !docker(&["version"]) || !docker(&["pull", "-q", BUSYBOX]) {
        assert!(
            std::env::var_os("KUBEIFY_REQUIRE_DOCKER").is_none(),
            "Docker is required"
        );
        eprintln!("skipped: Docker unavailable");
        return;
    }
    let prefix = format!("kubeify-it-{}", std::process::id());
    let server = format!("{prefix}-server");
    let _cleanup = Cleanup(server.clone());
    // Created, never started: the control plane is down.
    assert!(docker(&[
        "create",
        "--name",
        &server,
        "-e",
        "KUBEIFY_DATABASE_URL=postgres://x",
        BUSYBOX,
        "true",
    ]));
    let engine = Engine::connect().unwrap();
    let out = run_server_container(
        &engine,
        &prefix,
        BUSYBOX,
        &["sh", "-c", "echo url=$KUBEIFY_DATABASE_URL"],
    )
    .await
    .unwrap();
    assert!(out.contains("url=postgres://x"), "{out}");
    let e = run_server_container(&engine, &prefix, BUSYBOX, &["sh", "-c", "echo no; exit 3"])
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("exit 3") && e.contains("no"), "{e}");
    assert!(
        !docker(&["inspect", &format!("{prefix}-migrate")]),
        "the one-off container is gone"
    );
    assert_eq!(
        reserve_args("cli:main"),
        [
            "update", "lease", "reserve", "--holder", "cli:main", "--json"
        ]
    );
}
