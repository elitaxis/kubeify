//! `kubeify uninstall --purge` against the real Docker Engine: the
//! workload inventory lists exactly the Kubeify-managed objects, the purge
//! removes them (volumes only when asked), and an unrelated container
//! survives. Everything is scoped to a unique label so other tests and the
//! host's own containers are never touched.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr)]

use std::process::Command;

use kubeify_cli::workloads;

const IMAGE: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).trim().to_owned(),
    )
}

struct Cleanup(Vec<String>, Vec<String>, Vec<String>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.0 {
            docker(&["rm", "-f", c]);
        }
        for n in &self.1 {
            docker(&["network", "rm", n]);
        }
        for v in &self.2 {
            docker(&["volume", "rm", "-f", v]);
        }
    }
}

#[tokio::test]
async fn purge_lists_and_removes_only_managed_objects() {
    if !docker(&["version"]).0 {
        eprintln!("docker unavailable; skipping");
        return;
    }
    let tag = format!("purge{}", std::process::id());
    // Kubeify's objects carry a real environment (or resource) ID.
    let id = format!("01900000-0000-7000-8000-{:012x}", std::process::id());
    let scope = format!("kubeify.environment={id}");
    let (net, vol) = (format!("kubeify-env-{tag}"), format!("kubeify-r{tag}-data"));
    let (managed_a, managed_b, unrelated) = (
        format!("{tag}-web-0"),
        format!("{tag}-job"),
        format!("{tag}-unrelated"),
    );
    let _guard = Cleanup(
        vec![managed_a.clone(), managed_b.clone(), unrelated.clone()],
        vec![net.clone()],
        vec![vol.clone()],
    );
    assert!(
        docker(&[
            "network",
            "create",
            "--label",
            "kubeify.managed=true",
            "--label",
            &scope,
            &net
        ])
        .0
    );
    assert!(
        docker(&[
            "volume",
            "create",
            "--label",
            "kubeify.managed=true",
            "--label",
            &scope,
            &vol
        ])
        .0
    );
    for (name, role) in [(&managed_a, "replica"), (&managed_b, "job")] {
        let ok = docker(&[
            "run",
            "-d",
            "--name",
            name,
            "--network",
            &net,
            "-v",
            &format!("{vol}:/data"),
            "--label",
            "kubeify.managed=true",
            "--label",
            &scope,
            "--label",
            &format!("kubeify.role={role}"),
            "--label",
            "kubeify.resource.slug=web",
            IMAGE,
            "sleep",
            "300",
        ])
        .0;
        assert!(ok, "cannot start {name}");
    }
    // Same scope label but not managed: never touched.
    assert!(
        docker(&[
            "run", "-d", "--name", &unrelated, "--label", &scope, IMAGE, "sleep", "300"
        ])
        .0
    );

    let engine = bollard::Docker::connect_with_local_defaults().unwrap();
    let scope_label = [("kubeify.environment", id.as_str())];
    let inv = workloads::inventory(&engine, &scope_label).await.unwrap();
    let names: Vec<&str> = inv.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        vec![managed_b.as_str(), managed_a.as_str()],
        "sorted by role"
    );
    assert_eq!(inv.networks, vec![net.clone()]);
    assert_eq!(inv.volumes, vec![vol.clone()]);
    let text = inv.describe();
    assert!(
        text.contains(&format!("container {managed_a} (replica of web, running)")),
        "{text}"
    );
    assert!(!text.contains(&unrelated));

    // Containers and networks go; the data volume stays.
    let removed = workloads::purge(&engine, &inv, false).await.unwrap();
    assert_eq!(removed.containers.len(), 2);
    assert_eq!(removed.networks, vec![net.clone()]);
    assert!(removed.volumes.is_empty());
    assert!(!docker(&["inspect", &managed_a]).0);
    assert!(!docker(&["network", "inspect", &net]).0);
    assert!(docker(&["volume", "inspect", &vol]).0, "data kept");
    assert!(
        docker(&["inspect", &unrelated]).0,
        "unrelated container untouched"
    );

    // Explicitly confirmed: the volume goes too.
    let inv = workloads::inventory(&engine, &scope_label).await.unwrap();
    assert!(inv.containers.is_empty() && inv.networks.is_empty());
    let removed = workloads::purge(&engine, &inv, true).await.unwrap();
    assert_eq!(removed.volumes, vec![vol.clone()]);
    assert!(!docker(&["volume", "inspect", &vol]).0);
    assert!(
        docker(&["inspect", &unrelated]).0,
        "unrelated container untouched"
    );
}
