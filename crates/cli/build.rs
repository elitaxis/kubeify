//! Embeds the release-manifest verification key (decision D6).
//!
//! Inputs (environment, read at build time):
//! - `KUBEIFY_RELEASE_PUBKEY`: the minisign public key, either the full
//!   two-line `minisign.pub` file contents or just its base64 line.
//! - `KUBEIFY_REQUIRE_RELEASE_KEY=1`: fail the build when the key is missing.
//!   The release workflow and `cargo xtask dist` always set it.
//! - `KUBEIFY_GIT_COMMIT`: recorded for `kubeify version` (optional).
//!
//! Without a key the binary is a *development build*: it embeds no trusted key
//! and refuses to install from the official release location (see
//! `src/trust.rs`).

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

fn main() -> ExitCode {
    for var in [
        "KUBEIFY_RELEASE_PUBKEY",
        "KUBEIFY_REQUIRE_RELEASE_KEY",
        "KUBEIFY_GIT_COMMIT",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    let raw = std::env::var("KUBEIFY_RELEASE_PUBKEY").unwrap_or_default();
    let required = std::env::var("KUBEIFY_REQUIRE_RELEASE_KEY").is_ok_and(|v| v == "1");

    let key_b64 = match parse_key(&raw) {
        Ok(key) => key,
        Err(msg) => {
            eprintln!("error: KUBEIFY_RELEASE_PUBKEY is invalid: {msg}");
            return ExitCode::FAILURE;
        }
    };

    match key_b64 {
        Some(key) => {
            println!("cargo:rustc-env=KUBEIFY_TRUST_KIND=release");
            println!("cargo:rustc-env=KUBEIFY_TRUST_PUBKEY={key}");
        }
        None if required => {
            eprintln!(
                "error: KUBEIFY_REQUIRE_RELEASE_KEY=1 but KUBEIFY_RELEASE_PUBKEY is not set.\n\
                 Release builds must embed the minisign public key (see docs/release.md)."
            );
            return ExitCode::FAILURE;
        }
        None => {
            println!("cargo:rustc-env=KUBEIFY_TRUST_KIND=development");
            println!("cargo:rustc-env=KUBEIFY_TRUST_PUBKEY=");
        }
    }

    let commit = std::env::var("KUBEIFY_GIT_COMMIT").unwrap_or_else(|_| "unknown".into());
    println!("cargo:rustc-env=KUBEIFY_BUILD_COMMIT={commit}");
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".into());
    println!("cargo:rustc-env=KUBEIFY_BUILD_TARGET={target}");
    // Newest database migration of this release (`kubeify restore` refuses
    // backups whose schema is newer). 0 when the sources are not there.
    let migrations = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../db/migrations");
    println!("cargo:rerun-if-changed={}", migrations.display());
    let schema = std::fs::read_dir(&migrations)
        .map(|dir| {
            dir.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let (version, rest) = name.split_once('_')?;
                    rest.ends_with(".sql")
                        .then(|| version.parse::<i64>().ok())?
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    println!("cargo:rustc-env=KUBEIFY_SCHEMA_VERSION={schema}");
    ExitCode::SUCCESS
}

/// Accepts either the whole `minisign.pub` file or the bare base64 key line.
fn parse_key(raw: &str) -> Result<Option<String>, String> {
    let line = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .collect::<Vec<_>>();
    match line.as_slice() {
        [] => Ok(None),
        [key] => minisign_verify::PublicKey::from_base64(key)
            .map(|_| Some((*key).to_owned()))
            .map_err(|e| e.to_string()),
        _ => Err("expected a single base64 key line".into()),
    }
}
