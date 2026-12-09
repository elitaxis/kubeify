//! Kubeify developer task runner: `cargo xtask <command>`.
//!
//! Release tasks (used by `.github/workflows/release.yml`, runnable locally):
//!
//! | Command            | What it does |
//! |--------------------|--------------|
//! | `release-check`    | Validates a `v*` tag against the workspace version; prints `version`, `channel`, `prerelease` for `$GITHUB_OUTPUT`. |
//! | `channel-head`     | Prints `newest=true|false`: whether a version is newer than every existing release on its channel (moves `latest` / the channel tag only then). |
//! | `channel-pointer`  | Writes `<out>/<stable|beta>.json`, the channel pointer self-updating installs read. |
//! | `dist`             | Reproducible static musl release binaries (`kubeify`, `kubeify-server`, `kubeify-agent`) into `dist/`. |
//! | `release-manifest` | Writes `manifest.json` (binaries + SHA-256, images by digest, compatibility). |
//! | `sign-manifest`    | Signs it with minisign (`MINISIGN_SECRET_KEY`, optional `MINISIGN_PASSWORD`) and verifies the result against the committed public key. |
//! | `sign-sums`        | Signs `SHA256SUMS` the same way (trusted comment `kubeify-release-sums version=<v>`; `install.sh` checks it). |
//! | `check-signing-key`| Fails fast when the signing secret is missing or does not match the committed public key. |
//! | `verify-manifest`  | Verifies a manifest and signature with a public key (for users and CI). |
//! | `keygen`           | Generates a minisign key pair outside the repository (dev mirrors or the real release key). |
//!
//! See `docs/release.md`.

#![allow(clippy::print_stdout, clippy::print_stderr)]

mod dist;
mod keys;
mod release;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// Errors are plain messages; xtask prints them and exits 1.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct XError(pub String);

/// Result alias.
pub(crate) type XResult<T> = Result<T, XError>;

/// `?`-friendly conversion of any displayable error with context.
pub(crate) trait Context<T> {
    /// Adds `what` in front of the error.
    fn ctx(self, what: impl std::fmt::Display) -> XResult<T>;
}

impl<T, E: std::fmt::Display> Context<T> for Result<T, E> {
    fn ctx(self, what: impl std::fmt::Display) -> XResult<T> {
        self.map_err(|e| XError(format!("{what}: {e}")))
    }
}

#[derive(Debug, Parser)]
#[command(name = "cargo xtask", about = "Kubeify developer tasks")]
struct Args {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Validate a release tag; print version/channel/prerelease as key=value.
    ReleaseCheck {
        /// Tag, e.g. `v1.2.3` or `v1.3.0-rc.1`.
        #[arg(long, env = "GITHUB_REF_NAME")]
        tag: String,
    },
    /// Whether `version` is newer than every existing release on its channel;
    /// prints `newest=true|false` for `$GITHUB_OUTPUT`.
    ChannelHead {
        /// The version being released (e.g. `1.2.3` or `v1.3.0-rc.1`).
        #[arg(long)]
        version: String,
        /// File with the existing release tags, one per line.
        #[arg(long)]
        existing: PathBuf,
    },
    /// Write the channel pointer (`<out>/<channel>.json`) for a version.
    ChannelPointer {
        /// The version (e.g. `1.2.3` or `v1.3.0-rc.1`).
        #[arg(long)]
        version: String,
        /// Output directory.
        #[arg(long, default_value = "dist/channel")]
        out: PathBuf,
    },
    /// Build static release binaries for one target into the dist directory.
    Dist {
        /// Rust target triple.
        #[arg(long, default_value = "x86_64-unknown-linux-musl")]
        target: String,
        /// Output directory.
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        /// Use plain `cargo build` instead of `cargo zigbuild`.
        #[arg(long)]
        no_zig: bool,
        /// Allow building without `KUBEIFY_RELEASE_PUBKEY` (development build).
        #[arg(long)]
        dev: bool,
        /// Cargo profile; anything but `release` needs `--dev` (CI uses
        /// `ci-release`, release settings without fat LTO).
        #[arg(long, default_value = dist::RELEASE_PROFILE)]
        profile: String,
    },
    /// Write the release manifest.
    ReleaseManifest(release::ManifestArgs),
    /// Sign a manifest with minisign (secret from `MINISIGN_SECRET_KEY`).
    SignManifest {
        /// Manifest to sign; the signature goes to `<manifest>.minisig`.
        #[arg(long, default_value = "dist/manifest.json")]
        manifest: PathBuf,
        /// Public key the signature must verify with.
        #[arg(long, default_value = release::PUBKEY_PATH)]
        pubkey: PathBuf,
    },
    /// Sign `SHA256SUMS` with minisign (secret from `MINISIGN_SECRET_KEY`);
    /// `install.sh` checks the signature before trusting the checksums.
    SignSums {
        /// The checksum file; the signature goes to `<file>.minisig`.
        #[arg(long, default_value = "dist/SHA256SUMS")]
        file: PathBuf,
        /// Release version (in the trusted comment).
        #[arg(long)]
        version: String,
        /// Public key the signature must verify with.
        #[arg(long, default_value = release::PUBKEY_PATH)]
        pubkey: PathBuf,
    },
    /// Check that `MINISIGN_SECRET_KEY` matches the committed public key.
    CheckSigningKey {
        /// Public key file.
        #[arg(long, default_value = release::PUBKEY_PATH)]
        pubkey: PathBuf,
    },
    /// Verify a manifest signature.
    VerifyManifest {
        /// Manifest file.
        #[arg(long, default_value = "dist/manifest.json")]
        manifest: PathBuf,
        /// Public key file.
        #[arg(long, default_value = release::PUBKEY_PATH)]
        pubkey: PathBuf,
    },
    /// Generate a minisign key pair (never inside the repository).
    Keygen {
        /// Output directory for `minisign.key` and `minisign.pub`.
        #[arg(long)]
        out: PathBuf,
        /// Leave the secret key unencrypted (dev mirrors / CI tests only).
        #[arg(long)]
        unencrypted: bool,
    },
}

fn main() -> ExitCode {
    let args = Args::parse();
    let result = match args.command {
        Cmd::ReleaseCheck { tag } => release::check(&tag),
        Cmd::ChannelHead { version, existing } => release::channel_head(&version, &existing),
        Cmd::ChannelPointer { version, out } => release::write_channel_pointer(&version, &out),
        Cmd::Dist {
            target,
            out,
            no_zig,
            dev,
            profile,
        } => dist::run(&target, &out, !no_zig, dev, &profile),
        Cmd::ReleaseManifest(a) => release::write_manifest(&a),
        Cmd::SignManifest { manifest, pubkey } => release::sign(&manifest, &pubkey),
        Cmd::SignSums {
            file,
            version,
            pubkey,
        } => release::sign_sums(&file, &version, &pubkey),
        Cmd::CheckSigningKey { pubkey } => release::check_signing_key(&pubkey),
        Cmd::VerifyManifest { manifest, pubkey } => release::verify(&manifest, &pubkey),
        Cmd::Keygen { out, unencrypted } => keys::keygen(&out, unencrypted),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Workspace root (parent of `xtask/`).
///
/// Found by walking up from the current directory (so a copied xtask binary
/// works in another checkout), falling back to the build-time location.
pub(crate) fn workspace_root() -> PathBuf {
    let is_root = |d: &std::path::Path| d.join("xtask/Cargo.toml").is_file();
    if let Ok(cwd) = std::env::current_dir()
        && let Some(found) = cwd.ancestors().find(|d| is_root(d))
    {
        return found.to_path_buf();
    }
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    here.parent()
        .map_or(here.clone(), std::path::Path::to_path_buf)
}
