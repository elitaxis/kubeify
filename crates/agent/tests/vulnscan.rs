//! Image vulnerability scans with the real pinned scanner (Trivy) against
//! the local Docker Engine: an old Debian-based image has fixable
//! vulnerabilities; an image that is not on the server fails on its own;
//! an air-gapped scan (no database refresh) still works with the database
//! already on the server.
//!
//! Needs Docker and, the first time, the internet (the scanner image and a
//! ~2 GB vulnerability database in the `kubeify-vulndb` volume). Skipped
//! (with a message) when either is missing, unless
//! `KUBEIFY_REQUIRE_DOCKER=1`.
//!
//! A database volume this test creates is removed when it ends (CI's
//! leftover check counts it), unless `KUBEIFY_TEST_KEEP_VULNDB=1`: set it
//! once on a workstation to keep the database for later runs. A volume
//! that was there before is left alone.

// Integration tests are test code: panicking on failure is the point.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::process::Command;

use kubeify_agent::docker::vulnscan::DB_VOLUME;
use kubeify_agent::docker::{Report, Runtime};
use kubeify_core::vulnscan::{self, Severity, Summary};
use kubeify_proto::agent::v1 as pb;
use tokio_util::sync::CancellationToken;

/// Debian 12.1 with Python 3.11.4 (2023): plenty of fixed vulnerabilities.
const OLD_IMAGE: &str = "mirror.gcr.io/library/python@sha256:17d62d681d9ecef20aae6c6605e9cf83b0ba3dc247013e2f43e1b5a045ad4901";
const MISSING: &str = "mirror.gcr.io/library/busybox@sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn docker(args: &[&str]) -> bool {
    Command::new("docker")
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn skip(why: &str) {
    assert!(
        std::env::var("KUBEIFY_REQUIRE_DOCKER").as_deref() != Ok("1"),
        "required: {why}"
    );
    eprintln!("{why}; skipping");
}

/// Removes the database volume when the test ends if this run created it
/// (see the header).
struct DbVolume {
    remove: bool,
}

impl DbVolume {
    fn guard() -> Self {
        let existed = docker(&["volume", "inspect", DB_VOLUME]);
        let keep = std::env::var("KUBEIFY_TEST_KEEP_VULNDB").as_deref() == Ok("1");
        Self {
            remove: !existed && !keep,
        }
    }
}

impl Drop for DbVolume {
    fn drop(&mut self) {
        // A scanner container left behind (a bug the test reports) keeps
        // the volume in use: the leftover check then shows both.
        if self.remove && !docker(&["volume", "rm", "-f", DB_VOLUME]) {
            eprintln!("could not remove the {DB_VOLUME} volume");
        }
    }
}

struct Quiet;
impl Report for Quiet {
    fn progress(&self, _: Option<u32>, _: String) {}
    fn log(&self, _: pb::log_chunk::Stream, _: &str) {}
}

fn command(images: &[&str], db_max_age_seconds: u32) -> pb::ImageScan {
    pb::ImageScan {
        images: images.iter().map(|s| (*s).to_owned()).collect(),
        scanner_image: vulnscan::TRIVY_IMAGE.to_owned(),
        db_max_age_seconds,
        top_findings: 20,
        cpu_millis: 2000,
        memory_mib: 2048,
        platform: String::new(),
        export_max_bytes: 0,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scans_an_old_image_offline_with_the_cached_database() {
    if !docker(&["version"]) {
        return skip("docker unavailable");
    }
    if !docker(&["pull", "-q", OLD_IMAGE]) {
        return skip("cannot pull the test image (offline?)");
    }
    let _db = DbVolume::guard();
    let state = tempfile::tempdir().unwrap();
    let socket = std::env::var("DOCKER_HOST")
        .ok()
        .filter(|h| h.starts_with("unix://") || h.starts_with("tcp://"))
        .unwrap_or_else(|| "/var/run/docker.sock".into());
    let rt = Runtime::new(socket, state.path());
    let cancel = CancellationToken::new();

    let r = kubeify_agent::docker::vulnscan::scan(
        &rt,
        &command(&[OLD_IMAGE, MISSING], 24 * 3600),
        &Quiet,
        &cancel,
    )
    .await
    .unwrap();
    assert_eq!(r.reports.len(), 2);
    let first = &r.reports[0];
    if first.status == "unavailable" {
        // No scanner image or no database (offline): a soft state, never
        // an error.
        assert!(!first.error.is_empty());
        return skip(&format!("scanning unavailable here: {}", first.error));
    }
    assert_eq!(first.status, "ok", "{}", first.error);
    // What was scanned: the local (platform-specific) image.
    assert!(first.image_id.starts_with("sha256:"), "{}", first.image_id);
    assert!(
        first
            .platform
            .starts_with(vulnscan::docker_platform(std::env::consts::ARCH).unwrap()),
        "{}",
        first.platform
    );
    // The results' key: the platform manifest of the (multi-platform)
    // index on the containerd image store, the image ID on the classic one.
    assert_eq!(first.platform_digest.len(), 71, "{}", first.platform_digest);
    match first.platform_digest_kind.as_str() {
        "manifest" => assert!(
            !OLD_IMAGE.ends_with(&first.platform_digest),
            "an index digest is not a platform image"
        ),
        "image_id" => assert_eq!(first.platform_digest, first.image_id),
        other => panic!("platform_digest_kind {other}"),
    }
    assert!(r.scanner_version.starts_with("0."), "{}", r.scanner_version);
    assert!(!r.db_updated_at.is_empty());
    let s: Summary = serde_json::from_str(&first.summary_json).unwrap();
    assert_eq!(s.os.as_deref(), Some("debian 12.1"));
    assert!(s.counts.total() > 100, "{:?}", s.counts);
    assert!(s.fixable.critical_high() > 0, "{:?}", s.fixable);
    assert_eq!(s.findings.len(), 20);
    assert!(s.more_findings > 0);
    assert!(s.findings[0].severity >= Severity::High);
    assert!(s.findings.iter().any(|f| f.source == "os"));

    let missing = &r.reports[1];
    assert_eq!(missing.status, "failed");
    assert!(
        missing.error.contains("not on this server"),
        "{}",
        missing.error
    );

    // Air-gapped: no refresh at all, the database on the server is used.
    let offline =
        kubeify_agent::docker::vulnscan::scan(&rt, &command(&[OLD_IMAGE], 0), &Quiet, &cancel)
            .await
            .unwrap();
    assert_eq!(
        offline.reports[0].status, "ok",
        "{}",
        offline.reports[0].error
    );
    assert!(offline.db_error.is_empty());

    // The local image is checked against the platform the server keys the
    // results by before anything is scanned.
    let mut other = command(&[OLD_IMAGE], 0);
    other.platform = "linux/s390x".into();
    let r = kubeify_agent::docker::vulnscan::scan(&rt, &other, &Quiet, &cancel)
        .await
        .unwrap();
    assert_eq!(r.reports[0].status, "failed");
    assert!(
        r.reports[0].error.contains("not linux/s390x"),
        "{}",
        r.reports[0].error
    );
    assert!(r.reports[0].image_id.is_empty());
    assert!(r.reports[0].platform_digest.is_empty());

    // Nothing is left behind: no scanner containers, no saved images.
    assert!(
        std::fs::read_dir(state.path().join("vulnscan"))
            .map(|d| d.count() == 0)
            .unwrap_or(true)
    );
    let out = Command::new("docker")
        .args(["ps", "-aq", "--filter", "label=kubeify.role=vulnscan"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).trim().is_empty());
}

#[tokio::test]
async fn refuses_unpinned_scanners_and_empty_commands() {
    let rt = Runtime::new("/nonexistent.sock", "/nonexistent");
    let cancel = CancellationToken::new();
    let mut c = command(&[OLD_IMAGE], 0);
    c.scanner_image = "ghcr.io/aquasecurity/trivy:latest".into();
    let e = kubeify_agent::docker::vulnscan::scan(&rt, &c, &Quiet, &cancel)
        .await
        .unwrap_err();
    assert_eq!(e.code, "invalid_command");
    let e = kubeify_agent::docker::vulnscan::scan(&rt, &command(&[], 0), &Quiet, &cancel)
        .await
        .unwrap_err();
    assert_eq!(e.code, "invalid_command");
}
