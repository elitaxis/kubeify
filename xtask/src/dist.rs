//! `cargo xtask dist`: reproducible static release binaries.
//!
//! Reproducibility inputs: pinned toolchain (`rust-toolchain.toml`),
//! `--locked`, the release profile (fat LTO, one codegen unit, stripped),
//! `--remap-path-prefix` for the checkout and cargo home, `SOURCE_DATE_EPOCH`
//! from the commit time, and (CI) a pinned zig/cargo-zigbuild for the musl C
//! parts (`ring`, `aws-lc-sys`).
//!
//! `--profile` picks another Cargo profile for development builds only (CI's
//! image smoke test uses `ci-release`, release settings without fat LTO);
//! release builds always use `release`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::release::TARGETS;
use crate::{Context, XError, XResult, workspace_root};

const PACKAGES: [(&str, &str); 3] = [
    ("kubeify-cli", "kubeify"),
    ("kubeify-server", "kubeify-server"),
    ("kubeify-agent", "kubeify-agent"),
];

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn target_dir(root: &Path, cargo: &str) -> XResult<PathBuf> {
    let out = Command::new(cargo)
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .ctx("cargo metadata")?;
    if !out.status.success() {
        return Err(XError("cargo metadata failed".into()));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ctx("cargo metadata output")?;
    v["target_directory"]
        .as_str()
        .map(PathBuf::from)
        .ok_or_else(|| XError("cargo metadata: no target_directory".into()))
}

/// The profile release binaries are built with.
pub(crate) const RELEASE_PROFILE: &str = "release";

/// Cargo arguments selecting `profile`: exactly `--release` for releases.
fn profile_args(profile: &str) -> Vec<String> {
    if profile == RELEASE_PROFILE {
        vec!["--release".into()]
    } else {
        vec!["--profile".into(), profile.into()]
    }
}

/// The directory under `target/<triple>/` a profile builds into.
fn profile_dir(profile: &str) -> &str {
    match profile {
        "dev" | "test" => "debug",
        "bench" => "release",
        other => other,
    }
}

/// Builds all release binaries for `target` and copies them to `out` as
/// `<binary>-<target>`.
pub(crate) fn run(target: &str, out: &Path, zig: bool, dev: bool, profile: &str) -> XResult<()> {
    if !TARGETS.contains(&target) {
        return Err(XError(format!(
            "unsupported target {target}; expected one of {TARGETS:?}"
        )));
    }
    if profile != RELEASE_PROFILE && !dev {
        return Err(XError(format!(
            "--profile {profile} is for development builds only; release binaries use the \
             {RELEASE_PROFILE} profile (pass --dev, or drop --profile)"
        )));
    }
    let key_set = std::env::var("KUBEIFY_RELEASE_PUBKEY").is_ok_and(|k| !k.trim().is_empty());
    if !dev && !key_set {
        return Err(XError(
            "KUBEIFY_RELEASE_PUBKEY is not set; release binaries must embed the minisign public \
             key (export KUBEIFY_RELEASE_PUBKEY=\"$(cat deploy/release/minisign.pub)\"), or pass \
             --dev for a development build"
                .into(),
        ));
    }
    let root = workspace_root();
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let cargo_home = std::env::var("CARGO_HOME").unwrap_or_else(|_| {
        format!(
            "{}/.cargo",
            std::env::var("HOME").unwrap_or_else(|_| "/root".into())
        )
    });
    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .or_else(|| git(&root, &["log", "-1", "--format=%ct"]))
        .unwrap_or_else(|| "0".into());
    let commit = std::env::var("KUBEIFY_GIT_COMMIT")
        .ok()
        .or_else(|| git(&root, &["rev-parse", "HEAD"]))
        .unwrap_or_else(|| "unknown".into());
    let rustflags = format!(
        "--remap-path-prefix={}=/kubeify --remap-path-prefix={cargo_home}=/cargo",
        root.display()
    );

    let mut cmd = Command::new(&cargo);
    cmd.current_dir(&root)
        .arg(if zig { "zigbuild" } else { "build" })
        .args(profile_args(profile))
        .args(["--locked", "--target", target])
        .env("RUSTFLAGS", rustflags)
        .env("SQLX_OFFLINE", "true")
        .env("SOURCE_DATE_EPOCH", &epoch)
        .env("KUBEIFY_GIT_COMMIT", &commit);
    for (pkg, _) in PACKAGES {
        cmd.args(["-p", pkg]);
    }
    if !dev {
        cmd.env("KUBEIFY_REQUIRE_RELEASE_KEY", "1");
    }
    eprintln!(
        "building release binaries for {target} (commit {commit}, SOURCE_DATE_EPOCH={epoch})"
    );
    let status = cmd.status().ctx("running cargo")?;
    if !status.success() {
        return Err(XError(format!(
            "cargo {} failed for {target}",
            if zig { "zigbuild" } else { "build" }
        )));
    }

    let built = target_dir(&root, &cargo)?
        .join(target)
        .join(profile_dir(profile));
    fs::create_dir_all(out).ctx(out.display())?;
    for (_, bin) in PACKAGES {
        let from = built.join(bin);
        let to = out.join(format!("{bin}-{target}"));
        fs::copy(&from, &to).ctx(format!("copy {}", from.display()))?;
        let digest = hex::encode(Sha256::digest(fs::read(&to).ctx(to.display())?));
        println!("{digest}  {}", to.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_profile_builds_exactly_as_before() {
        assert_eq!(profile_args(RELEASE_PROFILE), ["--release"]);
        assert_eq!(profile_dir(RELEASE_PROFILE), "release");
    }

    #[test]
    fn other_profiles_build_into_their_own_directory() {
        assert_eq!(profile_args("ci-release"), ["--profile", "ci-release"]);
        assert_eq!(profile_dir("ci-release"), "ci-release");
        assert_eq!(profile_dir("dev"), "debug");
    }

    #[test]
    fn other_profiles_need_dev() {
        let out = std::env::temp_dir().join("kubeify-xtask-profile-test");
        let err = run(
            "x86_64-unknown-linux-musl",
            &out,
            false,
            false,
            "ci-release",
        )
        .unwrap_err();
        assert!(err.0.contains("development builds only"), "{err}");
    }
}
