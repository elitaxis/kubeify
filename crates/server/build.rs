//! Embeds build information (git commit, build date) into the binary.
//!
//! Reproducible by construction: the build date is the commit date (or
//! `SOURCE_DATE_EPOCH`), never the wall clock. Builds without a `.git`
//! directory (e.g. Docker contexts) pass `KUBEIFY_GIT_COMMIT` and
//! `KUBEIFY_BUILD_DATE` explicitly; missing values become `"unknown"`.

#![allow(clippy::print_stdout)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    for var in [
        "KUBEIFY_GIT_COMMIT",
        "KUBEIFY_BUILD_DATE",
        "SOURCE_DATE_EPOCH",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    println!("cargo:rerun-if-changed=build.rs");
    let root = workspace_root();
    // Only builds that read git depend on it: with both values given, a new
    // commit alone does not rebuild the server.
    if env_nonempty("KUBEIFY_GIT_COMMIT").is_none()
        || (env_nonempty("KUBEIFY_BUILD_DATE").is_none()
            && env_nonempty("SOURCE_DATE_EPOCH").is_none())
    {
        watch_git(&root);
    }

    let commit = env_nonempty("KUBEIFY_GIT_COMMIT")
        .or_else(|| git(&root, &["rev-parse", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_owned());
    let date = env_nonempty("KUBEIFY_BUILD_DATE")
        .or_else(|| env_nonempty("SOURCE_DATE_EPOCH").and_then(|s| epoch_to_rfc3339(&s)))
        .or_else(|| git(&root, &["log", "-1", "--format=%cI"]))
        .unwrap_or_else(|| "unknown".to_owned());

    println!("cargo:rustc-env=KUBEIFY_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=KUBEIFY_BUILD_DATE={date}");
}

fn workspace_root() -> PathBuf {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR").map_or_else(PathBuf::new, PathBuf::from);
    manifest
        .parent()
        .and_then(Path::parent)
        .map_or(manifest.clone(), Path::to_path_buf)
}

fn watch_git(root: &Path) {
    let git_dir = root.join(".git");
    let head = git_dir.join("HEAD");
    if !head.is_file() {
        return;
    }
    println!("cargo:rerun-if-changed={}", head.display());
    if let Ok(contents) = std::fs::read_to_string(&head)
        && let Some(reference) = contents.trim().strip_prefix("ref: ")
    {
        let ref_path = git_dir.join(reference);
        if ref_path.is_file() {
            println!("cargo:rerun-if-changed={}", ref_path.display());
        }
        let packed = git_dir.join("packed-refs");
        if packed.is_file() {
            println!("cargo:rerun-if-changed={}", packed.display());
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

/// Formats a Unix timestamp as `YYYY-MM-DDTHH:MM:SSZ` (no chrono in build deps).
fn epoch_to_rfc3339(s: &str) -> Option<String> {
    let secs: i64 = s.parse().ok()?;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    ))
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}
