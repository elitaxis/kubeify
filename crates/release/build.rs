//! Embeds the release-manifest verification key (decision D6) into every
//! binary that links `kubeify-release`: the CLI, `kubeify-server` (release
//! discovery, plans) and `kubeify-agent` (agent self-update).
//!
//! Inputs (environment, read at build time), the same as `crates/cli`:
//! - `KUBEIFY_RELEASE_PUBKEY`: the minisign public key, either the full
//!   two-line `minisign.pub` file contents or just its base64 line.
//! - `KUBEIFY_REQUIRE_RELEASE_KEY=1`: fail the build when the key is missing.
//!
//! Without a key the build is a *development build* (see `src/trust.rs`).

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

fn main() -> ExitCode {
    for var in ["KUBEIFY_RELEASE_PUBKEY", "KUBEIFY_REQUIRE_RELEASE_KEY"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    let raw = std::env::var("KUBEIFY_RELEASE_PUBKEY").unwrap_or_default();
    let required = std::env::var("KUBEIFY_REQUIRE_RELEASE_KEY").is_ok_and(|v| v == "1");
    let key = match parse_key(&raw) {
        Ok(k) => k,
        Err(msg) => {
            eprintln!("error: KUBEIFY_RELEASE_PUBKEY is invalid: {msg}");
            return ExitCode::FAILURE;
        }
    };
    match key {
        Some(key) => {
            println!("cargo:rustc-env=KUBEIFY_RELEASE_TRUST_KIND=release");
            println!("cargo:rustc-env=KUBEIFY_RELEASE_TRUST_PUBKEY={key}");
        }
        None if required => {
            eprintln!(
                "error: KUBEIFY_REQUIRE_RELEASE_KEY=1 but KUBEIFY_RELEASE_PUBKEY is not set.\n\
                 Release builds must embed the minisign public key (see docs/release.md)."
            );
            return ExitCode::FAILURE;
        }
        None => {
            println!("cargo:rustc-env=KUBEIFY_RELEASE_TRUST_KIND=development");
            println!("cargo:rustc-env=KUBEIFY_RELEASE_TRUST_PUBKEY=");
        }
    }
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".into());
    println!("cargo:rustc-env=KUBEIFY_RELEASE_BUILD_TARGET={target}");
    ExitCode::SUCCESS
}

/// Accepts either the whole `minisign.pub` file or the bare base64 key line.
fn parse_key(raw: &str) -> Result<Option<String>, String> {
    let lines = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .collect::<Vec<_>>();
    match lines.as_slice() {
        [] => Ok(None),
        [key] => minisign_verify::PublicKey::from_base64(key)
            .map(|_| Some((*key).to_owned()))
            .map_err(|e| e.to_string()),
        _ => Err("expected a single base64 key line".into()),
    }
}
