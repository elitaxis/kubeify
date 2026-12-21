//! Council round 3 (T2): what an upload build (`kubeify build`, n88) left
//! behind when its agent stopped mid-build — a stopped workspace, its
//! volume, the per-build BuildKit daemon and its volumes, and a per-upload
//! network of an earlier revision — is removed by the sweep, because no
//! command of this agent process owns it (a container existing is no
//! evidence of a live build). Needs Docker (`KUBEIFY_REQUIRE_DOCKER=1`
//! makes its absence a failure). The sweep is scoped to this test's own
//! random org (round 4, U2): it never touches another upload build on the
//! same Docker Engine.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::process::Command;

use kubeify_core::deploy::naming;

const IMAGE: &str = "mirror.gcr.io/library/registry:2";

fn docker(args: &[&str]) -> (bool, String) {
    match Command::new("docker").args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, e.to_string()),
    }
}

fn exists(kind: &str, name: &str) -> bool {
    docker(&[kind, "inspect", name]).0
}

#[tokio::test]
async fn leftovers_of_an_upload_build_are_swept() {
    if !docker(&["info"]).0 {
        assert!(
            std::env::var("KUBEIFY_REQUIRE_DOCKER").as_deref() != Ok("1"),
            "required: Docker"
        );
        eprintln!("no Docker; skipping");
        return;
    }
    let (ok, out) = docker(&["pull", "-q", IMAGE]);
    assert!(ok, "{out}");
    let org = uuid::Uuid::now_v7();
    let build = uuid::Uuid::now_v7().simple().to_string();
    let key = naming::upload_build_key(&build);
    let labels = |role: &str| -> Vec<String> {
        [
            (naming::LABEL_MANAGED, "true"),
            (naming::LABEL_ROLE, role),
            (naming::LABEL_BUILD_ORG, &org.to_string()),
            (naming::LABEL_BUILD, &build),
            (naming::LABEL_BUILD_TRUST, naming::BUILD_TRUST_UPLOAD),
        ]
        .iter()
        .flat_map(|(k, v)| ["--label".to_owned(), format!("{k}={v}")])
        .collect()
    };
    let workspace = format!("kubeify-build-{build}");
    let ws_volume = format!("{workspace}-ws");
    let daemon = naming::upload_buildkit_container(org, &key);
    let state = naming::upload_buildkit_state_volume(org, &key);
    let socket = naming::upload_buildkit_socket_volume(org, &key);
    let network = format!("kubeify-build-{}-u{key}", org.simple());
    let run = |args: Vec<String>| {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (ok, out) = docker(&refs);
        assert!(ok, "{args:?}: {out}");
    };
    for (v, role) in [
        (&ws_volume, naming::ROLE_BUILD),
        (&state, naming::ROLE_BUILDKIT),
        (&socket, naming::ROLE_BUILDKIT),
    ] {
        let mut a = vec!["volume".to_owned(), "create".to_owned()];
        a.extend(labels(role));
        a.push(v.clone());
        run(a);
    }
    for (c, role) in [
        (&workspace, naming::ROLE_BUILD),
        (&daemon, naming::ROLE_BUILDKIT),
    ] {
        // Stopped containers: they still exist, and still prove nothing.
        let mut a = vec!["create".to_owned(), "--name".to_owned(), c.clone()];
        a.extend(labels(role));
        a.push(IMAGE.to_owned());
        run(a);
    }
    let mut a = vec!["network".to_owned(), "create".to_owned()];
    a.extend(labels(naming::ROLE_BUILDKIT));
    a.push(network.clone());
    run(a);

    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let removed = kubeify_agent::docker::build::sweep_upload_builds(&client, Some(org)).await;
    assert!(removed.contains(&workspace), "{removed:?}");
    assert!(removed.contains(&network), "{removed:?}");
    for c in [&workspace, &daemon] {
        assert!(!exists("container", c), "{c} survived");
    }
    for v in [&ws_volume, &state, &socket] {
        assert!(!exists("volume", v), "{v} survived");
    }
    assert!(!exists("network", &network), "{network} survived");
    // A second pass finds nothing left.
    let again = kubeify_agent::docker::build::sweep_upload_builds(&client, Some(org)).await;
    assert!(!again.contains(&workspace), "{again:?}");
}
