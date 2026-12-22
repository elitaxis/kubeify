//! Host maintenance against fake package managers: every command the agent
//! runs is recorded; installs change a simulated package database.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use kubeify_proto::agent::v1 as pb;
use tokio_util::sync::CancellationToken;

use super::sim::SimHost as FakeHost;
use super::*;

#[derive(Debug, Default)]
struct Sink(Mutex<Vec<String>>);

impl crate::docker::Report for Sink {
    fn progress(&self, _: Option<u32>, _: String) {}
    fn log(&self, _: pb::log_chunk::Stream, line: &str) {
        self.0.lock().unwrap().push(line.to_owned());
    }
}

fn target(name: &str, version: &str) -> pb::host_update_apply::Target {
    pb::host_update_apply::Target {
        name: name.into(),
        version: version.into(),
    }
}

#[tokio::test]
async fn scan_flags_security_and_reports_tracked_versions() {
    let host = FakeHost::apt()
        .with(
            "libssl3t64",
            "3.5.1-1",
            Some(("3.5.1-1+deb13u1", "trixie-security")),
        )
        .with("base-files", "13.8", Some(("13.8+deb13u2", "stable")))
        .with("docker-ce", "5:29.0.0-1~debian.13~trixie", None)
        .with("curl", "8.14.1-2", None);
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let r = hm.scan(None, true, "v1.33.4+k3s1".into()).await;
    assert_eq!(r.package_manager, "apt");
    assert_eq!(r.packages.len(), 2);
    let ssl = r.packages.iter().find(|p| p.name == "libssl3t64").unwrap();
    assert!(ssl.security);
    assert!(
        !r.packages
            .iter()
            .find(|p| p.name == "base-files")
            .unwrap()
            .security
    );
    assert_eq!(
        r.installed.get("docker-ce").unwrap(),
        "5:29.0.0-1~debian.13~trixie"
    );
    assert_eq!(r.k3s_version, "v1.33.4+k3s1");
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    // Detection changes nothing.
    assert!(host.calls().iter().all(|c| !c.contains(" install ")));
}

#[test]
fn successful_apt_command_requires_the_selected_version_to_be_configured() {
    let targets = [Target {
        name: "apt".into(),
        version: Some("3.0.4".into()),
    }];
    for package in ["apt\tamd64\t3.0.3\tii \n", "apt\tamd64\t3.0.4\tiF \n"] {
        assert!(missing_apt_target(&targets, &pkg::parse_snapshot(package)).is_some());
    }
    assert!(
        missing_apt_target(&targets, &pkg::parse_snapshot("apt\tamd64\t3.0.4\tii \n")).is_none()
    );
}

#[tokio::test]
async fn apt_security_upgrade_respects_holds_and_refreshes_the_remaining_candidates() {
    let host = FakeHost::apt()
        .with("apt", "3.0.3", Some(("3.0.4", "stable-security")))
        .with("held", "1", Some(("2", "stable-security")))
        .with("other", "1", Some(("2", "stable")));
    host.edit(|s| {
        s.status.insert("held".into(), "hi ".into());
    });
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let before = hm.scan(None, true, String::new()).await;
    assert_eq!(before.packages.len(), 2);
    let warnings = before.warnings.join(" ");
    assert!(warnings.contains("held (security)"), "{warnings}");
    assert!(!warnings.contains("other"), "{warnings}");
    let security: Vec<_> = before
        .packages
        .iter()
        .filter(|p| p.security)
        .map(|p| target(&p.name, &p.candidate))
        .collect();
    assert_eq!(security, vec![target("apt", "3.0.4")]);
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: security,
                run_id: "apt-security".into(),
                rollback_on_failure: true,
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(host.version("apt"), "3.0.4");
    assert_eq!(host.version("held"), "1");
    assert_eq!(host.version("other"), "1");
    let after = hm.scan(None, false, String::new()).await;
    assert_eq!(after.packages.len(), 1);
    assert_eq!(after.packages[0].name, "other");
}

#[tokio::test]
async fn dnf_scan_uses_advisories() {
    let host = FakeHost::dnf()
        .with(
            "openssl-libs",
            "1:3.0.7-25.el9",
            Some(("1:3.0.7-27.el9", "security")),
        )
        .with("tzdata", "2024a-1.el9", Some(("2024b-1.el9", "baseos")));
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host), dir.path());
    let r = hm.scan(None, false, String::new()).await;
    assert_eq!(r.package_manager, "dnf");
    let ssl = r
        .packages
        .iter()
        .find(|p| p.name == "openssl-libs")
        .unwrap();
    assert!(ssl.security);
    assert_eq!(ssl.advisories, ["RLSA-2026:1"]);
    assert_eq!(ssl.current, "1:3.0.7-25.el9");
    assert!(
        !r.packages
            .iter()
            .find(|p| p.name == "tzdata")
            .unwrap()
            .security
    );
}

#[tokio::test]
async fn apply_upgrades_only_named_packages_and_saves_rollback_files() {
    let host = FakeHost::apt()
        .with(
            "curl",
            "8.14.1-2",
            Some(("8.14.1-2+deb13u1", "trixie-security")),
        )
        .with("vim", "2:9.1-1", Some(("2:9.1-2", "stable")));
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let sink = Sink::default();
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("curl", "")],
                rollback_on_failure: true,
                run_id: "run-1".into(),
                ..Default::default()
            },
            &sink,
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(host.version("curl"), "8.14.1-2+deb13u1");
    assert_eq!(host.version("vim"), "2:9.1-1", "vim was not named");
    assert_eq!(out.result.changes.len(), 1);
    let c = &out.result.changes[0];
    assert_eq!(
        (c.from_version.as_str(), c.to_version.as_str()),
        ("8.14.1-2", "8.14.1-2+deb13u1")
    );
    assert!(c.rollback_available);
    let calls = host.calls();
    // Resolved first, then exactly that transaction, pinned.
    assert!(
        calls
            .iter()
            .any(|c| c.contains(" -s ") && c.contains(" install "))
    );
    let install = calls.iter().find(|c| is_write(c)).unwrap();
    assert!(
        install.contains("--no-install-recommends")
            && install.contains("--no-remove")
            && install.contains("--no-download")
            && install.ends_with(" curl=8.14.1-2+deb13u1"),
        "{install}"
    );
    assert!(install.contains("--force-confold"));
    assert!(!install.contains("--allow-change-held-packages"));

    // A later rollback (server-side verification failed) uses the saved file.
    let back = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("curl", "8.14.1-2")],
                allow_downgrade: true,
                run_id: "run-1".into(),
                ..Default::default()
            },
            &sink,
            &CancellationToken::new(),
        )
        .await;
    assert!(back.error.is_none(), "{:?}", back.error);
    assert_eq!(host.version("curl"), "8.14.1-2");
    assert!(
        host.calls().iter().any(|c| c.contains(" install ")
            && c.contains("--allow-downgrades")
            && c.ends_with("curl_8.14.1-2_amd64.deb")),
        "{:?}",
        host.calls()
    );
}

/// Council R1 (DS F4): an apply resumed after a control-plane restart
/// (the packages are already at the new version) keeps the original saved
/// version and file, reports the change against the original, and a
/// rollback still restores the original.
#[tokio::test]
async fn a_resumed_apply_keeps_the_rollback_originals() {
    let host = FakeHost::apt().with("docker-ce", "5:29.0.0-1", Some(("5:29.1.0-1", "trixie")));
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let cmd = pb::HostUpdateApply {
        packages: vec![target("docker-ce", "5:29.1.0-1")],
        rollback_on_failure: true,
        run_id: "run-resume".into(),
        ..Default::default()
    };
    let first = hm
        .apply(None, &cmd, &Sink::default(), &CancellationToken::new())
        .await;
    assert!(first.error.is_none(), "{:?}", first.error);
    assert_eq!(host.version("docker-ce"), "5:29.1.0-1");
    // The same step again (resumed): nothing to install, but the change
    // against the original is still reported, with its rollback file.
    let again = hm
        .apply(None, &cmd, &Sink::default(), &CancellationToken::new())
        .await;
    assert!(again.error.is_none(), "{:?}", again.error);
    assert_eq!(again.result.changes.len(), 1, "{:?}", again.result.changes);
    let c = &again.result.changes[0];
    assert_eq!(
        (c.from_version.as_str(), c.to_version.as_str()),
        ("5:29.0.0-1", "5:29.1.0-1")
    );
    assert!(c.rollback_available);
    let saved = hm.load_saved("run-resume");
    assert!(
        saved
            .file(&PkgKey::new("docker-ce", "amd64"), "5:29.0.0-1")
            .is_some()
    );
    assert_eq!(
        saved.scopes["docker-ce"].installed["docker-ce:amd64"],
        BTreeSet::from(["5:29.0.0-1".to_owned()])
    );
    // The control plane's rollback restores the original.
    let back = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("docker-ce", &c.from_version)],
                allow_downgrade: true,
                run_id: "run-resume".into(),
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(back.error.is_none(), "{:?}", back.error);
    assert_eq!(host.version("docker-ce"), "5:29.0.0-1");
}

#[tokio::test]
async fn failed_install_rolls_back_to_the_saved_version() {
    let host = FakeHost::apt().with("docker-ce", "5:29.0.0-1", Some(("5:29.1.0-1", "trixie")));
    host.edit(|s| s.fail_install = Some("docker-ce".into()));
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("docker-ce", "")],
                rollback_on_failure: true,
                run_id: "run-2".into(),
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    let err = out.error.unwrap();
    assert_eq!(err.code, "package_install_failed");
    assert!(out.result.rolled_back, "{}", out.result.rollback_error);
    assert_eq!(host.version("docker-ce"), "5:29.0.0-1");
}

#[tokio::test]
async fn rollback_without_a_saved_file_uses_the_repository() {
    let host = FakeHost::dnf().with(
        "containerd.io",
        "1.7.28-1.el9",
        Some(("1.7.29-1.el9", "docker-ce-stable")),
    );
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("containerd.io", "")],
                run_id: "run-3".into(),
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(host.version("containerd.io"), "1.7.29-1.el9");
    let calls = host.calls();
    let dl = calls
        .iter()
        .position(|c| {
            c == "dnf -y --setopt=install_weak_deps=False install --downloadonly containerd.io-1.7.29-1.el9.x86_64"
        })
        .expect("downloaded first");
    let inst = calls
        .iter()
        .position(|c| {
            c == "dnf -y -C --setopt=install_weak_deps=False install containerd.io-1.7.29-1.el9.x86_64"
        })
        .expect("installed from the cache");
    assert!(dl < inst, "{calls:?}");
    // Rollback through a fresh run (no saved files there): dnf downgrade.
    let back = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("containerd.io", "1.7.28-1.el9")],
                allow_downgrade: true,
                run_id: "other".into(),
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(back.error.is_none(), "{:?}", back.error);
    assert_eq!(host.version("containerd.io"), "1.7.28-1.el9");
    // One transaction (Sol R4 L5): dnf 4 `dnf shell` with a script.
    let calls = host.calls();
    let shell = calls
        .iter()
        .find(|c| c.starts_with("dnf -y ") && c.contains(" shell "))
        .expect("restored through dnf shell");
    assert!(shell.contains("--setopt=installonly_limit=0"), "{shell}");
    let script = shell.rsplit(' ').next().unwrap();
    assert_eq!(
        host.read(std::path::Path::new(script)).unwrap(),
        "install containerd.io-1.7.28-1.el9\nrun\n"
    );
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("dnf --assumeno ") && c.contains(" shell ")),
        "simulated first: {calls:?}"
    );
}

#[tokio::test]
async fn refuses_unknown_or_unsafe_packages() {
    let host = FakeHost::apt().with("curl", "1", Some(("2", "stable")));
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    for (name, code) in [
        ("-oAPT::x=1", "invalid_command"),
        ("nginx", "package_not_installed"),
    ] {
        let out = hm
            .apply(
                None,
                &pb::HostUpdateApply {
                    packages: vec![target(name, "")],
                    ..Default::default()
                },
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        assert_eq!(out.error.unwrap().code, code);
    }
    assert!(host.calls().iter().all(|c| !c.contains(" install ")));
}

#[tokio::test]
async fn nothing_reboots_without_a_reboot_command() {
    let host = FakeHost::apt().with(
        "linux-image-amd64",
        "6.12.38-1",
        Some(("6.12.48-1", "trixie-security")),
    );
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let _ = hm.scan(None, true, String::new()).await;
    let _ = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("linux-image-amd64", "")],
                run_id: "k".into(),
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    let _ = hm.health(None, &[], std::time::Duration::ZERO).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(host.snapshot().reboots, 0);
    assert!(host.calls().iter().all(|c| !c.contains("reboot")));
    let boot_before = host.snapshot().boot_id;
    // The explicit command does reboot (after its delay).
    tokio::time::pause();
    let r = hm.reboot(
        &pb::HostReboot {
            run_id: "r".into(),
            delay: Some(prost_types::Duration {
                seconds: 5,
                nanos: 0,
            }),
        },
        &Sink::default(),
    );
    assert!(r.at.is_some());
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert_eq!(host.snapshot().reboots, 1);
    assert_ne!(host.snapshot().boot_id, boot_before);
}

#[tokio::test]
async fn reboot_required_from_the_marker_file() {
    let host = FakeHost::apt();
    host.edit(|f| {
        f.files.insert("/run/reboot-required".into(), String::new());
        f.files.insert(
            "/run/reboot-required.pkgs".into(),
            "libc6\nlibc6\nsystemd\n".into(),
        );
    });
    let (req, reasons, _) = Manager::Apt.reboot_state(&host, "x").await;
    assert!(req);
    assert!(
        reasons.iter().any(|r| r.contains("libc6, systemd")),
        "{reasons:?}"
    );
}

/// Records when the apply reported that it started changing the host.
struct Latch {
    host: FakeHost,
    calls_at_latch: Mutex<Option<usize>>,
}

impl crate::docker::Report for Latch {
    fn progress(&self, _: Option<u32>, _: String) {}
    fn log(&self, _: pb::log_chunk::Stream, _: &str) {}
    fn write_started(&self) {
        *self.calls_at_latch.lock().unwrap() = Some(self.host.calls().len());
    }
}

/// Council R4 (DS 7–8 N14): the apply reports `write_started` before its
/// first change (drain, package operation), so the agent never drops it
/// and the control plane waits for its answer; a cancellation that came
/// before still stops it without a change.
#[tokio::test]
async fn apply_reports_the_write_before_changing_the_host() {
    let host = FakeHost::apt().with(
        "curl",
        "8.14.1-2",
        Some(("8.14.1-2+deb13u1", "trixie-security")),
    );
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let cmd = pb::HostUpdateApply {
        packages: vec![target("curl", "")],
        rollback_on_failure: true,
        run_id: "run-latch".into(),
        ..Default::default()
    };
    let latch = Latch {
        host: host.clone(),
        calls_at_latch: Mutex::new(None),
    };
    let out = hm
        .apply(None, &cmd, &latch, &CancellationToken::new())
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    let at = latch.calls_at_latch.lock().unwrap().expect("reported");
    let calls = host.calls();
    let install = calls.iter().position(|c| is_write(c)).expect("installed");
    assert!(at <= install, "reported after the install: {calls:?}");

    // Cancelled before any change: nothing is reported or installed.
    let host = FakeHost::apt().with(
        "curl",
        "8.14.1-2",
        Some(("8.14.1-2+deb13u1", "trixie-security")),
    );
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let latch = Latch {
        host: host.clone(),
        calls_at_latch: Mutex::new(None),
    };
    let cancel = CancellationToken::new();
    cancel.cancel();
    let out = hm.apply(None, &cmd, &latch, &cancel).await;
    assert_eq!(out.error.map(|e| e.code), Some("cancelled"));
    assert!(latch.calls_at_latch.lock().unwrap().is_none());
    assert_eq!(host.version("curl"), "8.14.1-2");
}

/// A host where upgrading `libssl3t64` (a security update) also upgrades
/// `runc` as a dependency.
fn runtime_dependency_host(manager: &str) -> FakeHost {
    let host = if manager == "dnf" {
        FakeHost::dnf()
    } else {
        FakeHost::apt()
    };
    let host = host
        .with(
            "libssl3t64",
            "3.5.1-1",
            Some(("3.5.1-2", "trixie-security")),
        )
        .with("runc", "1.1.15-1", Some(("1.1.15-2", "trixie")));
    host.edit(|s| {
        s.depends.insert("libssl3t64".into(), vec!["runc".into()]);
    });
    host
}

/// Sol R1 #2: an automatic run without the Docker opt-in refuses a
/// transaction that pulls in the container runtime, before any change.
#[tokio::test]
async fn automatic_runs_refuse_a_runtime_pulled_in_as_a_dependency() {
    for manager in ["apt", "dnf"] {
        let host = runtime_dependency_host(manager);
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &pb::HostUpdateApply {
                    packages: vec![target("libssl3t64", "")],
                    rollback_on_failure: true,
                    run_id: "run-auto".into(),
                    refuse_runtime_changes: true,
                    ..Default::default()
                },
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        let err = out.error.expect("refused");
        assert_eq!(err.code, "runtime_change_refused", "{manager}");
        assert!(err.message.contains("runc"), "{}", err.message);
        assert_eq!(
            host.version("libssl3t64"),
            "3.5.1-1",
            "{manager}: unchanged"
        );
        assert_eq!(host.version("runc"), "1.1.15-1", "{manager}: unchanged");
        let calls = host.calls();
        assert!(
            calls
                .iter()
                .any(|c| c.contains(" -s ") || c.contains("--assumeno")),
            "{manager}: the transaction was resolved: {calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|c| (c.contains(" install ") || c.contains(" upgrade "))
                    && !c.contains(" -s ")
                    && !c.contains("--assumeno")),
            "{manager}: nothing installed: {calls:?}"
        );
    }
}

/// Sol R1 #2: a person's OS update that pulls in the runtime drains the
/// server's workloads first (here: Docker is unreachable, so the drain and
/// with it the update stop before any change).
#[tokio::test]
async fn manual_runs_drain_when_the_runtime_is_pulled_in() {
    let host = runtime_dependency_host("apt");
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let sink = Sink::default();
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("libssl3t64", "")],
                rollback_on_failure: true,
                run_id: "run-manual".into(),
                runtime_drain_resource_ids: vec!["res-1".into()],
                ..Default::default()
            },
            &sink,
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(
        out.error.expect("needs the drain").code,
        "docker_unavailable"
    );
    assert_eq!(host.version("libssl3t64"), "3.5.1-1");
    assert!(
        sink.0
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("also changes runc")),
        "the log says why workloads stop"
    );

    // Without a runtime in the transaction nothing drains (no Docker needed).
    let quiet = FakeHost::apt().with("curl", "1", Some(("2", "trixie-security")));
    let hm = HostMaint::with_host(Arc::new(quiet.clone()), dir.path());
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("curl", "")],
                rollback_on_failure: true,
                run_id: "run-quiet".into(),
                refuse_runtime_changes: true,
                runtime_drain_resource_ids: vec!["res-1".into()],
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(quiet.version("curl"), "2");
}

/// Sol R2 #2: past its write deadline (the window's end) the agent does not
/// begin: `window_closed`, nothing resolved, drained or installed.
#[tokio::test]
async fn no_first_write_after_the_deadline() {
    let host = FakeHost::apt().with("curl", "1", Some(("2", "trixie-security")));
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let latch = Latch {
        host: host.clone(),
        calls_at_latch: Mutex::new(None),
    };
    let past = time::OffsetDateTime::now_utc().unix_timestamp() - 1;
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("curl", "2")],
                rollback_on_failure: true,
                run_id: "run-late".into(),
                write_deadline: Some(prost_types::Timestamp {
                    seconds: past,
                    nanos: 0,
                }),
                ..Default::default()
            },
            &latch,
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(out.error.map(|e| e.code), Some("window_closed"));
    assert!(latch.calls_at_latch.lock().unwrap().is_none(), "no write");
    assert_eq!(host.version("curl"), "1");
    assert!(host.calls().iter().all(|c| !c.contains(" install ")));
    assert!(past_deadline(Some(past)).is_some());
    let later = time::OffsetDateTime::now_utc().unix_timestamp() + 3600;
    assert!(past_deadline(Some(later)).is_none());
    assert!(past_deadline(None).is_none());

    // Before the deadline it goes ahead.
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("curl", "2")],
                rollback_on_failure: true,
                run_id: "run-late".into(),
                write_deadline: Some(prost_types::Timestamp {
                    seconds: later,
                    nanos: 0,
                }),
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(host.version("curl"), "2");
}

/// Sol R2 #3: the install commits exactly the resolved transaction: every
/// package pinned (new dependencies too, marked automatic again after),
/// weak dependencies / recommends off.
#[tokio::test]
async fn installs_exactly_the_resolved_transaction() {
    for manager in ["apt", "dnf"] {
        let host = if manager == "dnf" {
            FakeHost::dnf()
        } else {
            FakeHost::apt()
        };
        let host = host
            .with(
                "libssl3t64",
                "3.5.1-1",
                Some(("3.5.1-2", "trixie-security")),
            )
            .with("zlib1g", "1.3-1", Some(("1.3-2", "trixie")));
        host.edit(|s| {
            s.depends
                .insert("libssl3t64".into(), vec!["zlib1g".into(), "libnew".into()]);
            s.candidates
                .insert("libnew".into(), ("1.0-1".into(), "trixie".into()));
            s.repo
                .entry("libnew".into())
                .or_default()
                .insert("1.0-1".into());
        });
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &pb::HostUpdateApply {
                    packages: vec![target("libssl3t64", "3.5.1-2")],
                    rollback_on_failure: true,
                    run_id: "run-exact".into(),
                    refuse_runtime_changes: true,
                    ..Default::default()
                },
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        assert!(out.error.is_none(), "{manager}: {:?}", out.error);
        assert_eq!(host.version("libssl3t64"), "3.5.1-2");
        assert_eq!(host.version("zlib1g"), "1.3-2");
        assert_eq!(host.version("libnew"), "1.0-1");
        let calls = host.calls();
        let install = calls.iter().find(|c| is_write(c)).unwrap();
        if manager == "apt" {
            assert!(
                install.ends_with(
                    "install -y --no-download --no-install-recommends --no-remove libssl3t64=3.5.1-2 zlib1g=1.3-2 libnew=1.0-1"
                ),
                "{install}"
            );
            assert!(
                calls
                    .iter()
                    .any(|c| c == "apt-mark -o Debug::NoLocking=true auto libnew"),
                "{calls:?}"
            );
        } else {
            assert_eq!(
                install,
                "dnf -y -C --setopt=install_weak_deps=False install libssl3t64-3.5.1-2.x86_64 zlib1g-1.3-2.x86_64 libnew-1.0-1.x86_64"
            );
            assert!(
                calls.iter().any(|c| c == "dnf -q mark remove libnew"),
                "{calls:?}"
            );
        }
    }
}

/// Sol R2 #3: when the committed transaction changes a runtime package the
/// resolution did not show (the repository changed in between), the update
/// fails and everything, the runtime package included, is restored.
#[tokio::test]
async fn an_unexpected_runtime_change_fails_and_is_rolled_back() {
    for (manager, refuse) in [("apt", true), ("apt", false), ("dnf", true)] {
        let host = if manager == "dnf" {
            FakeHost::dnf()
        } else {
            FakeHost::apt()
        };
        let host = host
            .with(
                "libssl3t64",
                "3.5.1-1",
                Some(("3.5.1-2", "trixie-security")),
            )
            .with("runc", "1.1.15-1", Some(("1.1.15-2", "trixie")));
        host.edit(|s| {
            s.hidden_depends
                .insert("libssl3t64".into(), vec!["runc".into()]);
        });
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &pb::HostUpdateApply {
                    packages: vec![target("libssl3t64", "3.5.1-2")],
                    rollback_on_failure: true,
                    run_id: "run-hidden".into(),
                    refuse_runtime_changes: refuse,
                    ..Default::default()
                },
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        let err = out.error.expect("failed");
        assert_eq!(err.code, "runtime_changed", "{manager}: {}", err.message);
        assert!(err.message.contains("runc"), "{}", err.message);
        assert!(
            out.result.rolled_back,
            "{manager}: {}",
            out.result.rollback_error
        );
        assert_eq!(host.version("libssl3t64"), "3.5.1-1", "{manager}");
        assert_eq!(host.version("runc"), "1.1.15-1", "{manager}: runc restored");
        assert!(
            out.result.changes.iter().any(|c| c.name == "runc"),
            "{:?}",
            out.result.changes
        );
    }
}

/// Sol R2 #3: dnf 4 shows an obsoleted runtime as `replacing runc.x86_64`;
/// the guard sees `runc` and refuses.
#[tokio::test]
async fn dnf4_replacement_rows_reach_the_runtime_guard() {
    #[derive(Debug)]
    struct Dnf4(FakeHost);
    #[async_trait::async_trait]
    impl Host for Dnf4 {
        async fn run(&self, cmd: &host::Cmd) -> Result<host::Output, String> {
            if cmd.argv.iter().any(|a| a == "--assumeno") {
                return Ok(host::Output {
                    code: Some(1),
                    stdout: "Dependencies resolved.
================================================================================
 Package             Arch     Version                Repository           Size
================================================================================
Upgrading:
 libssl3t64          x86_64   3.5.1-2.el9            baseos              2.1 M
Installing dependencies:
 crun-shim           x86_64   1.0-1.el9              appstream            10 k
     replacing  runc.x86_64 4:1.1.12-1.el9

Transaction Summary
================================================================================
Install  1 Package
Upgrade  1 Package
"
                    .into(),
                    stderr: "Operation aborted.\n".into(),
                });
            }
            self.0.run(cmd).await
        }
        fn read(&self, p: &std::path::Path) -> Option<String> {
            self.0.read(p)
        }
        fn exists(&self, p: &std::path::Path) -> bool {
            self.0.exists(p)
        }
        fn list(&self, d: &std::path::Path) -> Vec<String> {
            self.0.list(d)
        }
        fn write(&self, p: &std::path::Path, c: &str) -> Result<(), String> {
            self.0.write(p, c)
        }
        async fn reboot(&self) -> Result<(), String> {
            self.0.reboot().await
        }
        async fn lock_packages(
            &self,
            apt: bool,
            wait: std::time::Duration,
        ) -> Result<Option<host::PkgLock>, String> {
            self.0.lock_packages(apt, wait).await
        }
    }
    let inner = FakeHost::dnf()
        .with(
            "libssl3t64",
            "3.5.1-1.el9",
            Some(("3.5.1-2.el9", "security")),
        )
        .with("runc", "4:1.1.12-1.el9", None);
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(Dnf4(inner.clone())), dir.path());
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("libssl3t64", "3.5.1-2.el9")],
                rollback_on_failure: true,
                run_id: "run-dnf4".into(),
                refuse_runtime_changes: true,
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    let err = out.error.expect("refused");
    assert_eq!(err.code, "runtime_change_refused", "{}", err.message);
    assert!(err.message.contains("runc"), "{}", err.message);
    assert_eq!(inner.version("libssl3t64"), "3.5.1-1.el9");
}

/// A host where upgrading `libfoo` (a security update) pulls in the new
/// `libnew` and removes `oldtool`.
fn removal_host(manager: &str) -> FakeHost {
    let host = if manager == "dnf" {
        FakeHost::dnf()
    } else {
        FakeHost::apt()
    };
    let host = host
        .with("libfoo", "1.0-1", Some(("1.0-2", "trixie-security")))
        .with("oldtool", "2.0-1", None);
    host.edit(|s| {
        s.depends.insert("libfoo".into(), vec!["libnew".into()]);
        s.removes.insert("libfoo".into(), vec!["oldtool".into()]);
        s.candidates
            .insert("libnew".into(), ("1.0-1".into(), "trixie".into()));
        s.repo
            .entry("libnew".into())
            .or_default()
            .insert("1.0-1".into());
    });
    host
}

fn forward(run: &str) -> pb::HostUpdateApply {
    pb::HostUpdateApply {
        packages: vec![target("libfoo", "1.0-2")],
        rollback_on_failure: true,
        run_id: run.into(),
        ..Default::default()
    }
}

/// Whether a recorded command changes installed packages (not a
/// simulation or a download into the cache).
fn is_write(c: &str) -> bool {
    (c.contains(" install ")
        || c.contains(" remove ")
        || c.contains(" downgrade ")
        || c.contains(" shell ")
        || c.contains(" do "))
        && !c.contains(" -s ")
        && !c.contains("--assumeno")
        && !c.contains("--download-only")
        && !c.contains("--downloadonly")
}

fn writes(host: &FakeHost) -> Vec<String> {
    host.calls().into_iter().filter(|c| is_write(c)).collect()
}

/// Sol R3 B2/P2: an automatic run refuses any transaction that removes a
/// package, before any change.
#[tokio::test]
async fn automatic_runs_refuse_removals() {
    for manager in ["apt", "dnf"] {
        let host = removal_host(manager);
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let latch = Latch {
            host: host.clone(),
            calls_at_latch: Mutex::new(None),
        };
        let out = hm
            .apply(
                None,
                &pb::HostUpdateApply {
                    refuse_removals: true,
                    ..forward("run-auto-rm")
                },
                &latch,
                &CancellationToken::new(),
            )
            .await;
        let err = out.error.expect("refused");
        assert_eq!(err.code, "removal_refused", "{manager}: {}", err.message);
        assert!(err.message.contains("oldtool"), "{}", err.message);
        assert!(latch.calls_at_latch.lock().unwrap().is_none(), "{manager}");
        assert_eq!(host.version("libfoo"), "1.0-1");
        assert_eq!(host.version("oldtool"), "2.0-1");
        assert!(writes(&host).is_empty(), "{manager}: {:?}", host.calls());
    }
}

/// Sol R3 B2/P2: a person's run removes a package only when its installed
/// version was saved as a package file (so a rollback can put it back).
#[tokio::test]
async fn manual_removals_need_a_saved_package_file() {
    for manager in ["apt", "dnf"] {
        // The repository no longer serves oldtool 2.0-1: it cannot be saved.
        let host = removal_host(manager);
        host.edit(|s| {
            s.repo.remove("oldtool");
        });
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &forward("run-rm-1"),
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        let err = out.error.expect("refused");
        assert_eq!(
            err.code, "removal_unrestorable",
            "{manager}: {}",
            err.message
        );
        assert!(err.message.contains("oldtool"), "{}", err.message);
        assert_eq!(host.version("oldtool"), "2.0-1");
        assert!(writes(&host).is_empty(), "{manager}: {:?}", host.calls());

        // Saved: the update goes ahead and reports the removal and the new
        // package.
        let host = removal_host(manager);
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let sink = Sink::default();
        let out = hm
            .apply(None, &forward("run-rm-2"), &sink, &CancellationToken::new())
            .await;
        assert!(out.error.is_none(), "{manager}: {:?}", out.error);
        assert_eq!(host.version("libfoo"), "1.0-2");
        assert_eq!(host.version("libnew"), "1.0-1");
        assert_eq!(host.version("oldtool"), "", "{manager}: removed");
        let c = |n: &str| {
            out.result
                .changes
                .iter()
                .find(|c| c.name == n)
                .unwrap()
                .clone()
        };
        assert_eq!(
            (
                c("oldtool").from_version.as_str(),
                c("oldtool").to_version.as_str()
            ),
            ("2.0-1", "")
        );
        assert!(c("oldtool").rollback_available);
        assert!(!c("oldtool").arch.is_empty());
        assert_eq!(
            (
                c("libnew").from_version.as_str(),
                c("libnew").to_version.as_str()
            ),
            ("", "1.0-1")
        );
        assert!(
            sink.0
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("removes oldtool")),
            "the log lists the removal"
        );
    }
}

/// Sol R3 B2: a failed update puts every changed package back: the
/// upgraded one downgraded, the removed one reinstalled from its saved
/// file, the new one removed; verified before `rolled_back` is reported.
#[tokio::test]
async fn a_rollback_restores_removed_and_new_packages() {
    for manager in ["apt", "dnf"] {
        let host = removal_host(manager);
        // The new dependency's maintainer script fails, after libfoo was
        // upgraded and oldtool removed.
        host.edit(|s| s.fail_install = Some("libnew".into()));
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &forward("run-rb"),
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        let err = out.error.expect("failed");
        assert_eq!(
            err.code, "package_install_failed",
            "{manager}: {}",
            err.message
        );
        assert!(
            out.result.rolled_back,
            "{manager}: {} {:?}",
            out.result.rollback_error,
            host.calls()
        );
        assert!(out.result.rollback_incomplete.is_empty());
        assert_eq!(host.version("libfoo"), "1.0-1", "{manager}");
        assert_eq!(host.version("oldtool"), "2.0-1", "{manager}: reinstalled");
        assert_eq!(host.version("libnew"), "", "{manager}: removed again");
        // The restore is never an upgrade-only install.
        assert!(
            host.calls()
                .iter()
                .all(|c| !c.contains("--only-upgrade") || c.contains(" -s "))
        );
    }
}

/// Sol R3 B2: the control plane's rollback restores by package and
/// architecture, also packages that are missing now, and reports what it
/// could not put back.
#[tokio::test]
async fn control_plane_rollbacks_restore_missing_packages_and_verify() {
    for manager in ["apt", "dnf"] {
        let host = removal_host(manager);
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &forward("run-cp"),
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        assert!(out.error.is_none(), "{manager}: {:?}", out.error);
        assert_eq!(host.version("oldtool"), "");
        let restore: Vec<pb::PackageState> = out
            .result
            .changes
            .iter()
            .map(|c| pb::PackageState {
                name: c.name.clone(),
                arch: c.arch.clone(),
                version: c.from_version.clone(),
                updated_version: c.to_version.clone(),
            })
            .collect();
        let back = |restore: Vec<pb::PackageState>| pb::HostUpdateApply {
            // What an older agent would get: the versions by name.
            packages: vec![target("libfoo", "1.0-1")],
            allow_downgrade: true,
            run_id: "run-cp".into(),
            restore,
            ..Default::default()
        };
        let r = hm
            .apply(
                None,
                &back(restore.clone()),
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        assert!(r.error.is_none(), "{manager}: {:?}", r.error);
        assert!(r.result.rolled_back);
        assert_eq!(host.version("libfoo"), "1.0-1", "{manager}");
        assert_eq!(
            host.version("oldtool"),
            "2.0-1",
            "{manager}: missing, reinstalled"
        );
        assert_eq!(host.version("libnew"), "", "{manager}: new, removed");

        // Again forward, then the saved file of oldtool is lost and the
        // repository no longer has it: the rollback says what is missing.
        let host = removal_host(manager);
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &forward("run-cp2"),
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        assert!(out.error.is_none(), "{manager}: {:?}", out.error);
        host.edit(|s| {
            s.repo.remove("oldtool");
            s.files
                .retain(|p, _| !p.to_string_lossy().contains("oldtool"));
        });
        let restore: Vec<pb::PackageState> = out
            .result
            .changes
            .iter()
            .map(|c| pb::PackageState {
                name: c.name.clone(),
                arch: c.arch.clone(),
                version: c.from_version.clone(),
                updated_version: c.to_version.clone(),
            })
            .collect();
        let r = hm
            .apply(
                None,
                &back(restore),
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        let err = r.error.expect("incomplete");
        assert_eq!(
            err.code, "rollback_incomplete",
            "{manager}: {}",
            err.message
        );
        assert!(!r.result.rolled_back);
        assert!(
            r.result
                .rollback_incomplete
                .iter()
                .any(|m| m.contains("oldtool") && m.contains("expected 2.0-1, found not installed")),
            "{manager}: {:?}",
            r.result.rollback_incomplete
        );
    }
}

/// Sol R5: a package the rollback must remove that dpkg lists as only
/// partly installed (`1.0-1 [unpacked]`) is still that version: it is
/// removed, never counted as already gone.
#[tokio::test]
async fn a_partly_installed_new_package_is_removed_by_the_rollback() {
    let host = removal_host("apt");
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let out = hm
        .apply(
            None,
            &forward("run-unpacked"),
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(host.version("libnew"), "1.0-1");
    // Later, something leaves the new dependency unpacked.
    host.edit(|s| {
        s.status.insert("libnew".into(), "iU ".into());
    });
    let restore: Vec<pb::PackageState> = out
        .result
        .changes
        .iter()
        .map(|c| pb::PackageState {
            name: c.name.clone(),
            arch: c.arch.clone(),
            version: c.from_version.clone(),
            updated_version: c.to_version.clone(),
        })
        .collect();
    assert!(
        restore
            .iter()
            .any(|p| p.name == "libnew" && p.version.is_empty() && p.updated_version == "1.0-1"),
        "{restore:?}"
    );
    let r = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("libfoo", "1.0-1")],
                allow_downgrade: true,
                run_id: "run-unpacked".into(),
                restore,
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(r.error.is_none(), "{:?}", r.error);
    assert!(r.result.rolled_back, "{:?}", r.result.rollback_incomplete);
    assert_eq!(host.version("libnew"), "", "removed, not left unpacked");
    assert!(
        host.calls()
            .iter()
            .any(|c| c.contains("libnew-") && !c.contains(" -s ")),
        "{:?}",
        host.calls()
    );
    assert_eq!(host.version("libfoo"), "1.0-1");
    assert_eq!(host.version("oldtool"), "2.0-1");
}

/// A host whose restore commands exit 0 without doing anything.
#[derive(Debug)]
struct SilentRestore(FakeHost);

#[async_trait::async_trait]
impl Host for SilentRestore {
    async fn run(&self, cmd: &host::Cmd) -> Result<host::Output, String> {
        let restore = cmd.argv.iter().any(|a| a == "--allow-downgrades")
            && !cmd.argv.iter().any(|a| a == "-s");
        if restore {
            return Ok(host::Output {
                code: Some(0),
                stdout: "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n".into(),
                stderr: String::new(),
            });
        }
        self.0.run(cmd).await
    }
    fn read(&self, p: &std::path::Path) -> Option<String> {
        self.0.read(p)
    }
    fn exists(&self, p: &std::path::Path) -> bool {
        self.0.exists(p)
    }
    fn list(&self, d: &std::path::Path) -> Vec<String> {
        self.0.list(d)
    }
    fn write(&self, p: &std::path::Path, c: &str) -> Result<(), String> {
        self.0.write(p, c)
    }
    async fn reboot(&self) -> Result<(), String> {
        self.0.reboot().await
    }
    async fn lock_packages(
        &self,
        apt: bool,
        wait: std::time::Duration,
    ) -> Result<Option<host::PkgLock>, String> {
        self.0.lock_packages(apt, wait).await
    }
}

/// Sol R3 B2: a rollback whose package manager exits 0 but leaves a
/// package missing is not reported as rolled back.
#[tokio::test]
async fn a_successful_exit_is_not_a_rollback() {
    let inner = removal_host("apt");
    inner.edit(|s| s.fail_install = Some("libnew".into()));
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(SilentRestore(inner.clone())), dir.path());
    let out = hm
        .apply(
            None,
            &forward("run-silent"),
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(out.error.map(|e| e.code), Some("package_install_failed"));
    assert!(!out.result.rolled_back);
    let missing = out.result.rollback_incomplete.join("; ");
    for n in [
        "libfoo:amd64 expected 1.0-1",
        "oldtool:amd64 expected 2.0-1, found not installed",
    ] {
        assert!(missing.contains(n), "{missing}");
    }
    assert!(
        out.result
            .rollback_error
            .contains("couldn’t finish rolling back"),
        "{}",
        out.result.rollback_error
    );
}

/// Wraps a host: the package lock is taken only after `hold`, during
/// which `during` runs (a cancellation, the window's end).
#[derive(Debug)]
struct SlowLock {
    inner: FakeHost,
    hold: std::time::Duration,
    cancel: Option<CancellationToken>,
}

#[async_trait::async_trait]
impl Host for SlowLock {
    async fn run(&self, cmd: &host::Cmd) -> Result<host::Output, String> {
        self.inner.run(cmd).await
    }
    fn read(&self, p: &std::path::Path) -> Option<String> {
        self.inner.read(p)
    }
    fn exists(&self, p: &std::path::Path) -> bool {
        self.inner.exists(p)
    }
    fn list(&self, d: &std::path::Path) -> Vec<String> {
        self.inner.list(d)
    }
    fn write(&self, p: &std::path::Path, c: &str) -> Result<(), String> {
        self.inner.write(p, c)
    }
    async fn reboot(&self) -> Result<(), String> {
        self.inner.reboot().await
    }
    async fn lock_packages(
        &self,
        apt: bool,
        wait: std::time::Duration,
    ) -> Result<Option<host::PkgLock>, String> {
        if let Some(c) = &self.cancel {
            c.cancel();
        }
        tokio::time::sleep(self.hold).await;
        self.inner.lock_packages(apt, wait).await
    }
}

/// Sol R3 P1: the deadline bounds the start of the actual change: the
/// lock is taken first, the deadline checked after it; a lock held by
/// another program until the deadline, a deadline passed while waiting
/// for the lock, or a cancellation before the write leave the host
/// untouched and never report a write.
#[tokio::test]
async fn the_deadline_and_cancellation_are_checked_after_the_lock() {
    let fresh = || FakeHost::apt().with("curl", "1", Some(("2", "trixie-security")));
    let soon = |s: i64| prost_types::Timestamp {
        seconds: time::OffsetDateTime::now_utc().unix_timestamp() + s,
        nanos: 0,
    };
    let cmd = |deadline: Option<prost_types::Timestamp>| pb::HostUpdateApply {
        packages: vec![target("curl", "2")],
        rollback_on_failure: true,
        run_id: "run-lock".into(),
        write_deadline: deadline,
        ..Default::default()
    };
    let dir = tempfile::tempdir().unwrap();

    // Busy until the window closed / for the whole wait.
    for (deadline, code) in [
        (Some(soon(3600)), "window_closed"),
        (None, "package_manager_busy"),
    ] {
        let host = fresh();
        host.edit(|s| s.lock_busy = true);
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let latch = Latch {
            host: host.clone(),
            calls_at_latch: Mutex::new(None),
        };
        let out = hm
            .apply(None, &cmd(deadline), &latch, &CancellationToken::new())
            .await;
        assert_eq!(out.error.map(|e| e.code), Some(code));
        assert!(latch.calls_at_latch.lock().unwrap().is_none());
        assert_eq!(host.version("curl"), "1");
        assert!(writes(&host).is_empty());
    }

    // The window closes while the agent waits for the lock.
    let host = fresh();
    let hm = HostMaint::with_host(
        Arc::new(SlowLock {
            inner: host.clone(),
            hold: std::time::Duration::from_millis(2100),
            cancel: None,
        }),
        dir.path(),
    );
    let latch = Latch {
        host: host.clone(),
        calls_at_latch: Mutex::new(None),
    };
    let out = hm
        .apply(None, &cmd(Some(soon(1))), &latch, &CancellationToken::new())
        .await;
    assert_eq!(out.error.map(|e| e.code), Some("window_closed"));
    assert!(
        latch.calls_at_latch.lock().unwrap().is_none(),
        "no write reported"
    );
    assert_eq!(host.version("curl"), "1");
    assert!(writes(&host).is_empty());
    let calls = host.calls();
    assert!(
        calls.iter().any(|c| c == "unlock packages"),
        "released: {calls:?}"
    );

    // Cancelled while it waits for the lock.
    let host = fresh();
    let cancel = CancellationToken::new();
    let hm = HostMaint::with_host(
        Arc::new(SlowLock {
            inner: host.clone(),
            hold: std::time::Duration::ZERO,
            cancel: Some(cancel.clone()),
        }),
        dir.path(),
    );
    let latch = Latch {
        host: host.clone(),
        calls_at_latch: Mutex::new(None),
    };
    let out = hm.apply(None, &cmd(None), &latch, &cancel).await;
    assert_eq!(out.error.map(|e| e.code), Some("cancelled"));
    assert!(
        latch.calls_at_latch.lock().unwrap().is_none(),
        "no write reported"
    );
    assert_eq!(host.version("curl"), "1");

    // Otherwise: lock, then the write report, then the install, then the
    // release.
    let host = fresh();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let latch = Latch {
        host: host.clone(),
        calls_at_latch: Mutex::new(None),
    };
    let out = hm
        .apply(
            None,
            &cmd(Some(soon(3600))),
            &latch,
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    let calls = host.calls();
    let pos = |f: &dyn Fn(&String) -> bool| calls.iter().position(f).unwrap();
    let lock = pos(&|c| c == "lock packages");
    let install = pos(&|c| is_write(c));
    let unlock = pos(&|c| c == "unlock packages");
    let at = latch.calls_at_latch.lock().unwrap().unwrap();
    assert!(lock < at && at <= install && install < unlock, "{calls:?}");
    assert!(
        calls[install].contains("Debug::NoLocking=true"),
        "{}",
        calls[install]
    );
}

/// Sol R3 B2: dnf lists an upgraded package's old version as `replacing`;
/// only a package the transaction does not also install is removed.
#[test]
fn replacing_an_upgraded_package_is_not_a_removal() {
    let rows = pkg::parse_dnf_transaction(
        "Upgrading:
 moby-engine                x86_64 27.5.1-1.fc41               updates     90.0 MiB
   replacing moby-engine    x86_64 27.3.1-1.fc41               updates     89.0 MiB
Installing:
 containerd                 x86_64 1.7.29-1.fc41               updates     70.0 MiB
   replacing runc           x86_64 2:1.1.15-1.fc41             updates     11.0 MiB
",
    )
    .unwrap();
    assert_eq!(
        removed_packages(&rows),
        vec![(PkgKey::new("runc", "x86_64"), "2:1.1.15-1.fc41".to_owned())]
    );
}

/// Sol R4 K2: another program (unattended-upgrades) changes a package
/// after the agent resolved its transaction and before it got the lock.
/// The agent sees it under the lock, resolves again, and its rollback
/// leaves that package alone: the baseline is the state under the lock of
/// the attempt that wrote.
#[tokio::test]
async fn a_change_before_the_lock_is_resolved_again_and_never_rolled_back() {
    let host = FakeHost::apt()
        .with("curl", "1", Some(("2", "trixie-security")))
        .with("libssl3t64", "3.5.1-1", None);
    host.edit(|s| {
        s.fail_install = Some("curl".into());
        s.on_lock
            .push(BTreeMap::from([("libssl3t64".into(), "3.5.1-2".into())]));
    });
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let sink = Sink::default();
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("curl", "2")],
                rollback_on_failure: true,
                run_id: "run-race".into(),
                ..Default::default()
            },
            &sink,
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(
        out.error.as_ref().map(|e| e.code),
        Some("package_install_failed")
    );
    assert!(out.result.rolled_back, "{}", out.result.rollback_error);
    assert_eq!(host.version("curl"), "1");
    assert_eq!(
        host.version("libssl3t64"),
        "3.5.1-2",
        "the other program's update stays"
    );
    assert!(
        out.result.changes.iter().all(|c| c.name == "curl"),
        "{:?}",
        out.result.changes
    );
    let calls = host.calls();
    assert_eq!(
        calls.iter().filter(|c| *c == "lock packages").count(),
        2,
        "{calls:?}"
    );
    assert!(
        sink.0.lock().unwrap().iter().any(|l| l
            .contains("Installed packages changed during the check")
            && l.contains("libssl3t64")),
        "the log says why it resolved again"
    );
    // The baseline saved for a resumed apply is the second attempt's.
    let saved = hm.load_saved("run-race");
    assert_eq!(
        saved.scopes["curl"].installed["libssl3t64:amd64"],
        BTreeSet::from(["3.5.1-2".to_owned()])
    );

    // Keeps changing: after a bounded number of attempts it stops,
    // `state_changed`, with nothing written.
    let host = FakeHost::apt().with("curl", "1", Some(("2", "trixie-security")));
    host.edit(|s| {
        for v in ["a", "b", "c", "d"] {
            s.on_lock
                .push(BTreeMap::from([("tzdata".into(), format!("2026{v}"))]));
        }
    });
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let latch = Latch {
        host: host.clone(),
        calls_at_latch: Mutex::new(None),
    };
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("curl", "2")],
                rollback_on_failure: true,
                run_id: "run-race-2".into(),
                ..Default::default()
            },
            &latch,
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(out.error.map(|e| e.code), Some("state_changed"));
    assert!(latch.calls_at_latch.lock().unwrap().is_none(), "no write");
    assert!(writes(&host).is_empty(), "{:?}", host.calls());
    assert_eq!(host.version("curl"), "1");
    assert!(
        hm.load_saved("run-race-2").scopes.is_empty(),
        "no baseline without a write"
    );
}

/// A dnf host at its install-only limit: `kernel-core` 1, 2, 3 installed,
/// `installonly_limit=3`, 4 available.
fn kernel_host(dnf5: bool) -> FakeHost {
    let host = FakeHost::dnf().with_installonly(
        "kernel-core",
        3,
        &["1.el9", "2.el9", "3.el9"],
        Some("4.el9"),
    );
    if dnf5 {
        host.edit(|s| {
            s.files.insert("/usr/bin/dnf5".into(), String::new());
        });
    }
    host
}

/// Sol R4 K3: installing a kernel on a host at its retention limit prunes
/// the oldest one in the same transaction. That is a removal: saved first,
/// and a rollback puts the pruned kernel back and removes the new one, in
/// one transaction (dnf 4 `dnf shell`, dnf 5 `dnf do`, Sol R4 L5),
/// verified as a set of versions.
#[tokio::test]
async fn a_kernel_at_the_install_only_limit_is_rolled_back_as_a_set() {
    for dnf5 in [false, true] {
        let host = kernel_host(dnf5);
        host.edit(|s| s.fail_install = Some("kernel-core".into()));
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let sink = Sink::default();
        let out = hm
            .apply(
                None,
                &pb::HostUpdateApply {
                    packages: vec![target("kernel-core", "4.el9")],
                    rollback_on_failure: true,
                    run_id: "run-kernel".into(),
                    // An automatic run: pruning an install-only version is
                    // the one removal it makes (saved first).
                    refuse_removals: true,
                    refuse_runtime_changes: true,
                    ..Default::default()
                },
                &sink,
                &CancellationToken::new(),
            )
            .await;
        let err = out.error.expect("failed");
        assert_eq!(
            err.code, "package_install_failed",
            "dnf5={dnf5}: {}",
            err.message
        );
        // The transaction ran: 1 pruned, 4 added.
        let mut rows: Vec<(String, String)> = out
            .result
            .changes
            .iter()
            .map(|c| (c.from_version.clone(), c.to_version.clone()))
            .collect();
        rows.sort();
        assert_eq!(
            rows,
            vec![
                (String::new(), "4.el9".into()),
                ("1.el9".into(), String::new())
            ],
            "dnf5={dnf5}"
        );
        assert!(
            out.result
                .changes
                .iter()
                .find(|c| c.from_version == "1.el9")
                .unwrap()
                .rollback_available
        );
        assert!(
            out.result.rolled_back,
            "dnf5={dnf5}: {} {:?}",
            out.result.rollback_error,
            host.calls()
        );
        assert_eq!(
            host.versions("kernel-core"),
            ["1.el9", "2.el9", "3.el9"],
            "dnf5={dnf5}: the pruned kernel is back, the new one gone"
        );
        let calls = host.calls();
        // Only the version it prunes is saved (not every kernel).
        let saves: Vec<&String> = calls.iter().filter(|c| c.contains(" download ")).collect();
        assert_eq!(saves.len(), 1, "{saves:?}");
        assert!(saves[0].ends_with("kernel-core-1.el9.x86_64"), "{saves:?}");
        let restore: Vec<&String> = calls
            .iter()
            .filter(|c| c.starts_with("dnf -y ") && (c.contains(" do ") || c.contains(" shell ")))
            .collect();
        assert_eq!(restore.len(), 1, "one restore transaction: {calls:?}");
        assert!(
            restore[0].contains("--setopt=installonly_limit=0"),
            "{}",
            restore[0]
        );
        if dnf5 {
            assert!(
                restore[0].contains("do --action=install /")
                    && restore[0].ends_with("--action=remove kernel-core-4.el9.x86_64"),
                "{}",
                restore[0]
            );
        } else {
            let script = restore[0].rsplit(' ').next().unwrap();
            let text = host.read(std::path::Path::new(script)).unwrap();
            assert!(
                text.starts_with("install /")
                    && text.ends_with("\nremove kernel-core-4.el9.x86_64\nrun\n"),
                "{text}"
            );
        }
    }

    // Without a saved file of the kernel it would prune, nothing starts.
    let host = kernel_host(false);
    host.edit(|s| {
        s.repo.get_mut("kernel-core").unwrap().remove("1.el9");
    });
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("kernel-core", "4.el9")],
                rollback_on_failure: true,
                run_id: "run-kernel-2".into(),
                refuse_removals: true,
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    let err = out.error.expect("refused");
    assert_eq!(err.code, "removal_unrestorable", "{}", err.message);
    assert!(
        err.message.contains("kernel-core:x86_64 1.el9"),
        "{}",
        err.message
    );
    assert!(writes(&host).is_empty());
    assert_eq!(host.versions("kernel-core"), ["1.el9", "2.el9", "3.el9"]);

    // Succeeds: 4 installed, 1 pruned, reported as two rows.
    let host = kernel_host(true);
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("kernel-core", "4.el9")],
                rollback_on_failure: true,
                run_id: "run-kernel-3".into(),
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(host.versions("kernel-core"), ["2.el9", "3.el9", "4.el9"]);
    assert_eq!(out.result.changes.len(), 2, "{:?}", out.result.changes);

    // The control plane's rollback of that (its verification failed):
    // every row back, as a set.
    let restore: Vec<pb::PackageState> = out
        .result
        .changes
        .iter()
        .map(|c| pb::PackageState {
            name: c.name.clone(),
            arch: c.arch.clone(),
            version: c.from_version.clone(),
            updated_version: c.to_version.clone(),
        })
        .collect();
    let back = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                allow_downgrade: true,
                run_id: "run-kernel-3".into(),
                restore,
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(back.error.is_none(), "{:?}", back.error);
    assert!(back.result.rolled_back);
    assert_eq!(host.versions("kernel-core"), ["1.el9", "2.el9", "3.el9"]);
}

/// Sol R4 K4: dpkg's state is checked under the lock: a journal of an
/// interrupted run, or a package dpkg lists as not fully installed,
/// refuses the update with the host untouched; a package left unpacked or
/// half-configured shows up as an extra `Conf` row and is refused too.
#[tokio::test]
async fn an_interrupted_dpkg_refuses_the_update() {
    let fresh = || FakeHost::apt().with("curl", "1", Some(("2", "trixie-security")));
    let cmd = pb::HostUpdateApply {
        packages: vec![target("curl", "2")],
        rollback_on_failure: true,
        run_id: "run-dpkg".into(),
        ..Default::default()
    };
    let dir = tempfile::tempdir().unwrap();
    for (case, code) in [
        ("journal", "dpkg_interrupted"),
        ("triggers", "dpkg_interrupted"),
        ("unpacked", "transaction_unexpected"),
    ] {
        let host = fresh().with("sl", "5.05-1", None);
        host.edit(|s| match case {
            "journal" => {
                s.files
                    .insert("/var/lib/dpkg/updates/0003".into(), String::new());
            }
            "triggers" => {
                s.status.insert("sl".into(), "it ".into());
            }
            _ => {
                s.status.insert("sl".into(), "iU ".into());
            }
        });
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let latch = Latch {
            host: host.clone(),
            calls_at_latch: Mutex::new(None),
        };
        let out = hm
            .apply(None, &cmd, &latch, &CancellationToken::new())
            .await;
        let err = out.error.expect("refused");
        assert_eq!(err.code, code, "{case}: {}", err.message);
        assert!(
            err.message.contains("dpkg --configure -a"),
            "{case}: {}",
            err.message
        );
        assert!(latch.calls_at_latch.lock().unwrap().is_none(), "{case}");
        assert!(writes(&host).is_empty(), "{case}: {:?}", host.calls());
        assert_eq!(host.version("curl"), "1");
    }
}

/// Sol R4 K4: a restore that unpacks the old version but whose
/// configuration fails leaves it half-configured: never `rolled_back`.
#[tokio::test]
async fn a_half_configured_restore_is_not_a_rollback() {
    let host = FakeHost::apt().with("docker-ce", "5:29.0.0-1", Some(("5:29.1.0-1", "trixie")));
    host.edit(|s| {
        s.fail_install = Some("docker-ce".into());
        s.fail_restore = Some("docker-ce".into());
    });
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let out = hm
        .apply(
            None,
            &pb::HostUpdateApply {
                packages: vec![target("docker-ce", "")],
                rollback_on_failure: true,
                run_id: "run-half".into(),
                ..Default::default()
            },
            &Sink::default(),
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(out.error.map(|e| e.code), Some("package_install_failed"));
    assert_eq!(
        host.version("docker-ce"),
        "5:29.0.0-1",
        "the version is back"
    );
    assert!(!out.result.rolled_back, "but not configured");
    assert_eq!(
        out.result.rollback_incomplete,
        ["docker-ce:amd64 expected 5:29.0.0-1, found 5:29.0.0-1 [half-configured]"]
    );
    // The forward change was reported with its state too.
    assert_eq!(
        out.result.changes[0].to_version,
        "5:29.1.0-1 [half-configured]"
    );
}

/// Sol R4 P1: the packages are downloaded before the lock and the write
/// deadline; the install after the deadline check reads the cache only.
#[tokio::test]
async fn packages_are_downloaded_before_the_lock() {
    for manager in ["apt", "dnf"] {
        let host = if manager == "dnf" {
            FakeHost::dnf()
        } else {
            FakeHost::apt()
        };
        let host = host.with("curl", "1", Some(("2", "trixie-security")));
        let dir = tempfile::tempdir().unwrap();
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &pb::HostUpdateApply {
                    packages: vec![target("curl", "2")],
                    rollback_on_failure: true,
                    run_id: "run-dl".into(),
                    write_deadline: Some(prost_types::Timestamp {
                        seconds: time::OffsetDateTime::now_utc().unix_timestamp() + 3600,
                        nanos: 0,
                    }),
                    ..Default::default()
                },
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        assert!(out.error.is_none(), "{manager}: {:?}", out.error);
        let calls = host.calls();
        let pos = |f: &dyn Fn(&String) -> bool| calls.iter().position(f).unwrap();
        let dl = pos(&|c| c.contains("--download-only") || c.contains("--downloadonly"));
        let lock = pos(&|c| c == "lock packages");
        let install = pos(&|c| is_write(c));
        assert!(dl < lock && lock < install, "{manager}: {calls:?}");
        assert!(
            calls[install].contains("--no-download") || calls[install].contains(" -C "),
            "{manager}: {}",
            calls[install]
        );

        // The download fails: nothing changes, no lock is taken.
        let host = if manager == "dnf" {
            FakeHost::dnf()
        } else {
            FakeHost::apt()
        };
        let host = host.with("curl", "1", Some(("2", "trixie-security")));
        host.edit(|s| {
            s.repo.get_mut("curl").unwrap().remove("2");
        });
        let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
        let out = hm
            .apply(
                None,
                &pb::HostUpdateApply {
                    packages: vec![target("curl", "2")],
                    rollback_on_failure: true,
                    run_id: "run-dl-2".into(),
                    ..Default::default()
                },
                &Sink::default(),
                &CancellationToken::new(),
            )
            .await;
        let code = out.error.map(|e| e.code);
        assert!(
            matches!(code, Some("download_failed" | "transaction_unresolved")),
            "{manager}: {code:?}"
        );
        assert!(!host.calls().iter().any(|c| c == "lock packages"));
        assert_eq!(host.version("curl"), "1");
    }
}

/// PR #26 follow-up: rpm's transaction lock can only be seen free before
/// dnf starts, and rpm does not wait for it without a terminal. Another
/// dnf, PackageKit or rpm taking it in between failed the update. The
/// agent waits for the lock and runs the transaction again (bounded), and
/// says why when it gives up; nothing changes meanwhile.
#[tokio::test]
async fn dnf_waits_out_a_race_for_the_rpm_lock() {
    let cmd = pb::HostUpdateApply {
        packages: vec![target("curl", "2")],
        rollback_on_failure: true,
        run_id: "run-rpm-lock".into(),
        ..Default::default()
    };
    let lock_failures = |host: &FakeHost| {
        writes(host)
            .iter()
            .filter(|c| c.starts_with("dnf -y -C"))
            .count()
    };

    // Lost twice, then the transaction runs.
    let host = FakeHost::dnf().with("curl", "1", Some(("2", "updates")));
    host.edit(|s| s.rpm_lock_races = 2);
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let sink = Sink::default();
    let out = hm.apply(None, &cmd, &sink, &CancellationToken::new()).await;
    assert!(out.error.is_none(), "{:?}", out.error);
    assert_eq!(host.version("curl"), "2");
    assert_eq!(lock_failures(&host), 3, "{:?}", host.calls());
    let logs = sink.0.lock().unwrap().join("\n");
    assert!(logs.contains("took rpm's transaction lock"), "{logs}");
    assert!(logs.contains("retry 2 of 5"), "{logs}");

    // Lost every time: the update fails and says so; nothing changed.
    let host = FakeHost::dnf().with("curl", "1", Some(("2", "updates")));
    host.edit(|s| s.rpm_lock_races = 100);
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let out = hm
        .apply(None, &cmd, &Sink::default(), &CancellationToken::new())
        .await;
    let err = out.error.expect("fails");
    assert_eq!(err.code, "package_install_failed");
    assert!(
        err.message.contains("kept taking rpm's transaction lock"),
        "{}",
        err.message
    );
    assert_eq!(host.version("curl"), "1");
    assert_eq!(lock_failures(&host), 6, "{:?}", host.calls());

    // Any other failure is not retried.
    let host = FakeHost::dnf().with("curl", "1", Some(("2", "updates")));
    host.edit(|s| s.fail_install = Some("curl".into()));
    let dir = tempfile::tempdir().unwrap();
    let hm = HostMaint::with_host(Arc::new(host.clone()), dir.path());
    let out = hm
        .apply(None, &cmd, &Sink::default(), &CancellationToken::new())
        .await;
    assert!(out.error.is_some());
    assert_eq!(lock_failures(&host), 1, "{:?}", host.calls());
}
