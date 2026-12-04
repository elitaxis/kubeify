//! Host maintenance on a real, disposable Debian server (vps3), driven by
//! `deploy/test/remote-hostmaint.sh`. Ignored by default: it runs the real
//! package manager as root. Never run it on a workstation.
//!
//! - detection (`apt-get update`, `apt list --upgradable`, security flags,
//!   reboot state) on the real host;
//! - a pinned older package (`P8_PKG` at `P8_OLD`, installed by the script)
//!   updated to `P8_NEW` through the agent, then rolled back from the saved
//!   package file and forward again;
//! - the Docker prune: inventory, plan and execution against images,
//!   containers and a volume this test creates (`P8_LABEL`), with one image
//!   protected as a retained release;
//! - nothing reboots (the boot ID is unchanged at the end).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::Mutex;

use kubeify_agent::hostmaint::{HostMaint, docker as hdocker};
use kubeify_core::hostmaint::prune::{self, Inventory, Keep};
use kubeify_proto::agent::v1 as pb;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Log(Mutex<Vec<String>>);

impl kubeify_agent::docker::Report for Log {
    fn progress(&self, _: Option<u32>, m: String) {
        eprintln!("progress: {m}");
    }
    fn log(&self, _: pb::log_chunk::Stream, line: &str) {
        eprintln!("  {line}");
        self.0.lock().unwrap().push(line.to_owned());
    }
}

fn enabled() -> bool {
    std::env::var("KUBEIFY_REMOTE_HOSTMAINT").is_ok_and(|v| v == "1")
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap()
        .trim()
        .to_owned()
}

fn installed(pkg: &str) -> String {
    let out = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", pkg])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[tokio::test]
#[ignore = "runs the real package manager as root on a disposable server"]
async fn remote_package_update_and_rollback() {
    if !enabled() {
        return;
    }
    let pkg = std::env::var("P8_PKG").unwrap();
    let old = std::env::var("P8_OLD").unwrap();
    let new = std::env::var("P8_NEW").unwrap();
    let boot = boot_id();
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::new(dir.path());
    let docker = bollard::Docker::connect_with_unix_defaults().ok();

    // Detection.
    let r = hm.scan(docker.as_ref(), true, String::new()).await;
    eprintln!(
        "detected: {} upgradable ({} security), reboot required: {} {:?}, warnings {:?}",
        r.packages.len(),
        r.packages.iter().filter(|p| p.security).count(),
        r.reboot_required,
        r.reboot_reasons,
        r.warnings
    );
    assert_eq!(r.package_manager, "apt");
    assert_eq!(r.os_id, "debian");
    assert!(r.installed.contains_key("docker-ce"), "{:?}", r.installed);
    let p = r
        .packages
        .iter()
        .find(|p| p.name == pkg)
        .unwrap_or_else(|| panic!("{pkg} not detected as upgradable"));
    assert_eq!(p.current, old);
    assert_eq!(p.candidate, new);
    for p in r.packages.iter().filter(|p| p.security) {
        assert!(p.origin.contains("-security"), "{p:?}");
    }

    // Update one package (only it changes).
    let before_all: BTreeSet<String> = r
        .packages
        .iter()
        .filter(|p| p.name != pkg)
        .map(|p| format!("{}={}", p.name, installed(&p.name)))
        .collect();
    let log = Log::default();
    let out = hm
        .apply(
            docker.as_ref(),
            &pb::HostUpdateApply {
                packages: vec![pb::host_update_apply::Target {
                    name: pkg.clone(),
                    version: new.clone(),
                }],
                rollback_on_failure: true,
                run_id: "remote-p8".into(),
                ..Default::default()
            },
            &log,
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(installed(&pkg), new);
    assert_eq!(out.result.changes.len(), 1);
    assert!(
        out.result.changes[0].rollback_available,
        "the old version was saved"
    );
    let after_all: BTreeSet<String> = r
        .packages
        .iter()
        .filter(|p| p.name != pkg)
        .map(|p| format!("{}={}", p.name, installed(&p.name)))
        .collect();
    assert_eq!(before_all, after_all, "nothing else was upgraded");

    // Roll back from the saved package file, then forward again.
    let back = hm
        .apply(
            docker.as_ref(),
            &pb::HostUpdateApply {
                packages: vec![pb::host_update_apply::Target {
                    name: pkg.clone(),
                    version: old.clone(),
                }],
                allow_downgrade: true,
                run_id: "remote-p8".into(),
                ..Default::default()
            },
            &log,
            &CancellationToken::new(),
        )
        .await;
    assert!(back.error.is_none(), "{:?}", back.error);
    assert_eq!(installed(&pkg), old);
    assert!(
        log.0
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("--allow-downgrades /")),
        "the rollback used the saved file"
    );
    let fwd = hm
        .apply(
            docker.as_ref(),
            &pb::HostUpdateApply {
                packages: vec![pb::host_update_apply::Target {
                    name: pkg.clone(),
                    version: new.clone(),
                }],
                run_id: "remote-p8b".into(),
                ..Default::default()
            },
            &log,
            &CancellationToken::new(),
        )
        .await;
    assert!(fwd.error.is_none(), "{:?}", fwd.error);
    assert_eq!(installed(&pkg), new);

    // Health, and no reboot.
    let h = hm
        .health(docker.as_ref(), &[], std::time::Duration::ZERO)
        .await;
    assert!(h.docker_running, "{h:?}");
    assert_eq!(h.boot_id, boot);
    assert_eq!(boot_id(), boot, "nothing rebooted");
}

fn docker_cli(args: &[&str]) -> (bool, String) {
    let o = Command::new("docker").args(args).output().unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).trim().to_owned(),
    )
}

fn import(dir: &std::path::Path, tag: &str, labels: &[&str]) -> String {
    let file = dir.join(tag.replace([':', '/'], "-"));
    std::fs::create_dir_all(&file).unwrap();
    std::fs::write(file.join("x"), tag).unwrap();
    let tar = dir.join(format!("{}.tar", tag.replace([':', '/'], "-")));
    assert!(
        Command::new("tar")
            .args([
                "-C",
                &file.to_string_lossy(),
                "-cf",
                &tar.to_string_lossy(),
                "x"
            ])
            .status()
            .unwrap()
            .success()
    );
    let mut args: Vec<String> = vec!["import".into()];
    for l in labels {
        args.push("-c".into());
        args.push(format!("LABEL {l}"));
    }
    args.push(tar.to_string_lossy().into_owned());
    args.push(tag.into());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, id) = docker_cli(&refs);
    assert!(ok);
    id
}

#[tokio::test]
#[ignore = "removes Docker objects on a disposable server (only its own)"]
async fn remote_docker_prune() {
    if !enabled() {
        return;
    }
    let label = std::env::var("P8_LABEL").unwrap();
    let lbl = format!("p8test={label}");
    let dir = tempfile::tempdir().unwrap();
    let d = bollard::Docker::connect_with_unix_defaults().unwrap();

    let foreign = import(dir.path(), &format!("p8test-foreign:{label}"), &[&lbl]);
    let ours = import(
        dir.path(),
        &format!("p8test-kubeify:{label}"),
        &[&lbl, "kubeify.managed=true"],
    );
    let retained = import(
        dir.path(),
        &format!("p8test-retained:{label}"),
        &[&lbl, "kubeify.managed=true"],
    );
    let used = import(dir.path(), &format!("p8test-used:{label}"), &[&lbl]);
    let hook = format!("p8test-hook-{label}");
    assert!(
        docker_cli(&[
            "create",
            "--name",
            &hook,
            "--label",
            &lbl,
            "--label",
            "kubeify.managed=true",
            "--label",
            "kubeify.role=hook",
            &used,
            "/x"
        ])
        .0
    );
    let vol = format!("p8test-vol-{label}");
    assert!(docker_cli(&["volume", "create", "--label", &lbl, &vol]).0);
    let (_, hook_id) = docker_cli(&["inspect", "-f", "{{.Id}}", &hook]);

    let inv = hdocker::inventory(&d).await.unwrap();
    let core_inv = Inventory {
        images: inv
            .images
            .iter()
            .map(|i| prune::ImageInfo {
                id: i.id.clone(),
                repo_tags: i.repo_tags.clone(),
                repo_digests: i.repo_digests.clone(),
                size: i.size,
                created: i.created,
                labels: i.labels.clone().into_iter().collect(),
                containers: i.containers,
            })
            .collect(),
        containers: inv
            .containers
            .iter()
            .map(|c| prune::ContainerInfo {
                id: c.id.clone(),
                name: c.name.clone(),
                image: c.image.clone(),
                image_id: c.image_id.clone(),
                state: c.state.clone(),
                labels: c.labels.clone().into_iter().collect(),
                size: c.size,
                created: c.created,
            })
            .collect(),
        volumes: inv
            .volumes
            .iter()
            .map(|v| prune::VolumeInfo {
                name: v.name.clone(),
                labels: v.labels.clone().into_iter().collect(),
                containers: v.containers,
                size: v.size,
            })
            .collect(),
        build_cache_unused_entries: inv.build_cache_unused_entries,
        build_cache_unused_bytes: inv.build_cache_unused_bytes,
    };
    let keep = Keep {
        retained_images: [format!("p8test-retained:{label}")].into(),
        ..Keep::default()
    };
    let plan = prune::plan(&core_inv, &keep);
    let find = |id: &str| plan.candidates.iter().find(|c| c.id == id);
    assert!(find(&foreign).is_some_and(|c| !c.default_selected));
    assert!(find(&ours).is_some_and(|c| c.default_selected));
    assert!(find(&retained).is_none(), "retained release never offered");
    assert!(find(&used).is_none(), "image in use never offered");
    assert!(find(&hook_id).is_some_and(|c| c.default_selected));
    assert!(find(&vol).is_some_and(|c| !c.default_selected));
    // The pre-existing unrelated container and its volume are never pre-selected.
    for c in &plan.candidates {
        if c.name.contains("coolify") {
            assert!(!c.default_selected, "{c:?}");
        }
    }
    eprintln!(
        "plan: {} candidates ({} pre-selected), {} protected",
        plan.candidates.len(),
        plan.candidates
            .iter()
            .filter(|c| c.default_selected)
            .count(),
        plan.protected.len()
    );

    // Execute only this test's objects, including the retained image (the
    // agent's own check must refuse it).
    let res = hdocker::prune(
        &d,
        &pb::DockerPruneExecute {
            image_ids: vec![foreign.clone(), ours.clone(), retained.clone()],
            container_ids: vec![hook_id.clone()],
            volume_names: vec![vol.clone()],
            build_cache: false,
            protected_images: vec![format!("p8test-retained:{label}")],
            live_resources: Vec::new(),
        },
        &|l: String| eprintln!("  {l}"),
    )
    .await
    .unwrap();
    let removed: Vec<&str> = res.removed.iter().map(|r| r.id.as_str()).collect();
    for want in [&foreign, &ours, &hook_id, &vol] {
        assert!(removed.contains(&want.as_str()), "{want}: {res:?}");
    }
    assert!(
        res.skipped.iter().any(|s| s.id == retained),
        "the retained image is skipped: {res:?}"
    );
    assert!(docker_cli(&["image", "inspect", &retained]).0);
    assert!(!docker_cli(&["volume", "inspect", &vol]).0);
}
