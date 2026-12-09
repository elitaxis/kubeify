//! Release tag checks, manifest generation and minisign signing.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use kubeify_cli::manifest::{
    self, Artifact, Channel, ChannelPointer, DEP_POSTGRES, DEP_TRAEFIK, IMAGE_SERVER, IMAGE_WEB,
    ImageRef, Manifest, MigrationInfo, SCHEMA_VERSION,
};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::{Context, XError, XResult, workspace_root};

/// Committed minisign public key (embedded into release binaries).
pub(crate) const PUBKEY_PATH: &str = "deploy/release/minisign.pub";
/// Committed release settings (third-party image pins, compatibility floor).
pub(crate) const RELEASE_CONFIG: &str = "deploy/release/release.json";
/// The server's embedded migrations (listed in the manifest with their
/// expand/contract phase).
pub(crate) const MIGRATIONS_DIR: &str = "crates/db/migrations";
/// Binaries in every release.
pub(crate) const BINARIES: [&str; 3] = ["kubeify", "kubeify-server", "kubeify-agent"];
/// Targets in every release.
pub(crate) const TARGETS: [&str; 2] = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"];

/// `deploy/release/release.json`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseConfig {
    #[serde(rename = "$comment", default)]
    _comment: Option<String>,
    min_compatible_version: Version,
    dependencies: BTreeMap<String, ImageRef>,
}

/// Validates a tag and prints `version=`, `channel=`, `prerelease=`.
pub(crate) fn check(tag: &str) -> XResult<()> {
    let (version, channel) = parse_tag(tag, env!("CARGO_PKG_VERSION"))?;
    println!("version={version}");
    println!("channel={channel}");
    println!("prerelease={}", channel == Channel::Beta);
    Ok(())
}

/// `cargo xtask channel-head`: prints `newest=true` when `version` is newer
/// than every release on its channel listed in `existing` (one tag per
/// line), so a backport (e.g. 1.2.5 after 1.3.0) never moves `latest` or the
/// channel image tag backwards.
pub(crate) fn channel_head(version: &str, existing: &Path) -> XResult<()> {
    let version = Version::parse(version.trim().trim_start_matches('v'))
        .ctx(format!("'{version}' is not a semver version"))?;
    let tags = fs::read_to_string(existing).ctx(existing.display())?;
    println!("newest={}", is_channel_head(&version, tags.lines()));
    Ok(())
}

fn is_channel_head<'a>(version: &Version, existing: impl IntoIterator<Item = &'a str>) -> bool {
    let channel = Channel::for_version(version);
    existing
        .into_iter()
        .filter_map(|t| Version::parse(t.trim().trim_start_matches('v')).ok())
        .filter(|v| Channel::for_version(v) == channel && v != version)
        .all(|v| v < *version)
}

fn parse_tag(tag: &str, workspace_version: &str) -> XResult<(Version, Channel)> {
    let raw = tag.strip_prefix('v').ok_or_else(|| {
        XError(format!(
            "release tags look like v1.2.3 or v1.2.3-rc.1, got '{tag}'"
        ))
    })?;
    let version = Version::parse(raw).ctx(format!("tag '{tag}' is not semver"))?;
    if !version.build.is_empty() {
        return Err(XError(
            "build metadata (+...) is not allowed in release tags".into(),
        ));
    }
    let pre = version.pre.as_str();
    if !pre.is_empty() && !["alpha", "beta", "rc"].iter().any(|p| pre.starts_with(p)) {
        return Err(XError(format!(
            "pre-release '{pre}' must start with alpha, beta or rc (e.g. v1.2.0-rc.1)"
        )));
    }
    if raw != workspace_version {
        return Err(XError(format!(
            "tag {tag} does not match the workspace version {workspace_version} in Cargo.toml; \
             bump [workspace.package].version, commit, and tag that commit"
        )));
    }
    let channel = Channel::for_version(&version);
    Ok((version, channel))
}

/// `cargo xtask release-manifest` arguments.
#[derive(Debug, Args)]
pub(crate) struct ManifestArgs {
    /// Release version [default: workspace version].
    #[arg(long)]
    pub(crate) version: Option<Version>,
    /// Directory with `<binary>-<target>` files.
    #[arg(long, default_value = "dist")]
    pub(crate) dist: PathBuf,
    /// Server image `repository@sha256:...` (multi-arch index digest).
    #[arg(long)]
    pub(crate) server_image: String,
    /// The manifest's `web` image [default: the server image]. Since the
    /// server serves the dashboard there is no web image; releases still
    /// list one because 1.1 and older require it when they read a manifest
    /// (their update check, `kubeify update`). Newer installers ignore it.
    #[arg(long)]
    pub(crate) web_image: Option<String>,
    /// Base URL of the release downloads.
    #[arg(long, default_value = kubeify_cli::trust::OFFICIAL_DOWNLOAD_URL)]
    pub(crate) download_base: String,
    /// Source commit.
    #[arg(long, env = "GITHUB_SHA", default_value = "unknown")]
    pub(crate) commit: String,
    /// Accept missing binaries (local testing only).
    #[arg(long)]
    pub(crate) allow_missing: bool,
    /// Output path.
    #[arg(long, default_value = "dist/manifest.json")]
    pub(crate) out: PathBuf,
    /// Release notes page (default: the GitHub release of the version).
    #[arg(long)]
    pub(crate) release_notes_url: Option<String>,
}

/// Lists the migrations in `dir` with their phases (`docs/migrations.md`).
pub(crate) fn read_migrations(dir: &Path) -> XResult<Vec<MigrationInfo>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).ctx(dir.display())? {
        let path = entry.ctx(dir.display())?.path();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Some(stem) = name.strip_suffix(".sql") else {
            continue;
        };
        let Some((version, description)) = stem.split_once('_') else {
            continue;
        };
        let Ok(version) = version.parse::<i64>() else {
            continue;
        };
        let sql = fs::read_to_string(&path).ctx(path.display())?;
        let phase = manifest::migration_phase(&sql).map_err(|e| XError(format!("{name}: {e}")))?;
        out.push(MigrationInfo {
            version,
            description: description.replace('_', " "),
            phase,
        });
    }
    out.sort_by_key(|m| m.version);
    Ok(out)
}

/// `cargo xtask channel-pointer`: writes `<out>/<channel>.json` naming
/// `version` (uploaded to the `channel` release only when the version is
/// the channel head, see `channel-head`).
pub(crate) fn write_channel_pointer(version: &str, out: &Path) -> XResult<()> {
    let version = Version::parse(version.trim().trim_start_matches('v'))
        .ctx(format!("'{version}' is not a semver version"))?;
    let channel = Channel::for_version(&version);
    let p = ChannelPointer {
        schema: 1,
        channel,
        version,
    };
    fs::create_dir_all(out).ctx(out.display())?;
    let path = out.join(manifest::channel_pointer_file(channel));
    let mut json = serde_json::to_vec_pretty(&p).ctx("serialize pointer")?;
    json.push(b'\n');
    fs::write(&path, json).ctx(path.display())?;
    eprintln!("wrote {} ({} -> {})", path.display(), p.channel, p.version);
    Ok(())
}

fn image(arg: &str, tag: &str) -> XResult<ImageRef> {
    let (repository, digest) = arg
        .split_once('@')
        .ok_or_else(|| XError(format!("image must be repository@sha256:..., got '{arg}'")))?;
    Ok(ImageRef {
        repository: repository.to_owned(),
        tag: tag.to_owned(),
        digest: digest.to_owned(),
    })
}

fn release_time() -> XResult<OffsetDateTime> {
    match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(s) if !s.is_empty() => {
            let secs: i64 = s.trim().parse().ctx("SOURCE_DATE_EPOCH")?;
            OffsetDateTime::from_unix_timestamp(secs)
                .map_err(|_| XError("SOURCE_DATE_EPOCH out of range".into()))
        }
        _ => Ok(OffsetDateTime::now_utc()),
    }
}

/// Builds the manifest from the dist directory and arguments.
pub(crate) fn build_manifest(a: &ManifestArgs, config_path: &Path) -> XResult<Manifest> {
    let version = match &a.version {
        Some(v) => v.clone(),
        None => Version::parse(env!("CARGO_PKG_VERSION")).ctx("workspace version")?,
    };
    let config: ReleaseConfig =
        serde_json::from_slice(&fs::read(config_path).ctx(config_path.display())?)
            .ctx(config_path.display())?;
    let base = a.download_base.trim_end_matches('/');
    let mut binaries: BTreeMap<String, BTreeMap<String, Artifact>> = BTreeMap::new();
    for bin in BINARIES {
        for target in TARGETS {
            let file = format!("{bin}-{target}");
            let path = a.dist.join(&file);
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(_) if a.allow_missing => continue,
                Err(e) => return Err(XError(format!("{}: {e}", path.display()))),
            };
            binaries.entry(bin.to_owned()).or_default().insert(
                target.to_owned(),
                Artifact {
                    url: format!("{base}/download/v{version}/{file}"),
                    sha256: hex::encode(Sha256::digest(&bytes)),
                    size: bytes.len() as u64,
                },
            );
        }
    }
    let tag = version.to_string();
    let m = Manifest {
        schema: SCHEMA_VERSION,
        channel: Channel::for_version(&version),
        released_at: release_time()?,
        min_compatible_version: config.min_compatible_version,
        git_commit: a.commit.clone(),
        binaries,
        images: BTreeMap::from([
            (IMAGE_SERVER.to_owned(), image(&a.server_image, &tag)?),
            (
                IMAGE_WEB.to_owned(),
                image(a.web_image.as_deref().unwrap_or(&a.server_image), &tag)?,
            ),
        ]),
        dependencies: config.dependencies,
        migrations: read_migrations(&workspace_root().join(MIGRATIONS_DIR))?,
        release_notes_url: a.release_notes_url.clone(),
        version,
    };
    for dep in [DEP_POSTGRES, DEP_TRAEFIK] {
        m.dependency(dep).ctx(config_path.display())?;
    }
    m.validate().ctx("generated manifest")?;
    Ok(m)
}

/// `cargo xtask release-manifest`.
pub(crate) fn write_manifest(a: &ManifestArgs) -> XResult<()> {
    let m = build_manifest(a, &workspace_root().join(RELEASE_CONFIG))?;
    let mut json = serde_json::to_vec_pretty(&m).ctx("serialize manifest")?;
    json.push(b'\n');
    fs::write(&a.out, json).ctx(a.out.display())?;
    eprintln!(
        "wrote {} (Kubeify {}, {} channel)",
        a.out.display(),
        m.version,
        m.channel
    );
    Ok(())
}

fn read_pubkey(path: &Path) -> XResult<minisign_verify::PublicKey> {
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        workspace_root().join(path)
    };
    let text = fs::read_to_string(&full).map_err(|e| {
        XError(format!(
            "cannot read the release public key {} ({e}). Generate the release key pair and \
             commit the public key there (docs/release.md)",
            full.display()
        ))
    })?;
    minisign_verify::PublicKey::decode(&text)
        .or_else(|_| minisign_verify::PublicKey::from_base64(text.trim()))
        .ctx(format!("{} is not a minisign public key", full.display()))
}

fn secret_key() -> XResult<minisign::SecretKey> {
    let raw = std::env::var("MINISIGN_SECRET_KEY").unwrap_or_default();
    if raw.trim().is_empty() {
        return Err(XError(
            "MINISIGN_SECRET_KEY is not set. Add the release signing key as a GitHub Actions \
             secret named MINISIGN_SECRET_KEY (the full contents of minisign.key) and, if the \
             key is encrypted, its password as MINISIGN_PASSWORD. See docs/release.md"
                .into(),
        ));
    }
    let password = std::env::var("MINISIGN_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty());
    let sk_box =
        minisign::SecretKeyBox::from_string(raw.trim()).ctx("MINISIGN_SECRET_KEY is malformed")?;
    let sk = match password {
        Some(pw) => sk_box.into_secret_key(Some(pw)),
        None => sk_box.into_unencrypted_secret_key(),
    };
    sk.map_err(|e| {
        XError(format!(
            "cannot open MINISIGN_SECRET_KEY ({e}); if the key is password-protected, set \
             MINISIGN_PASSWORD; if it is set, check that it is correct"
        ))
    })
}

fn sign_bytes(sk: &minisign::SecretKey, bytes: &[u8], comment: &str) -> XResult<String> {
    minisign::sign(
        None,
        sk,
        bytes,
        Some(comment),
        Some("signature from the Kubeify release key"),
    )
    .map(minisign::SignatureBox::into_string)
    .ctx("signing failed")
}

/// `cargo xtask check-signing-key`.
pub(crate) fn check_signing_key(pubkey: &Path) -> XResult<()> {
    let pk = read_pubkey(pubkey)?;
    let sk = secret_key()?;
    let probe = b"kubeify release signing key check";
    let sig = sign_bytes(&sk, probe, "probe")?;
    let sig = minisign_verify::Signature::decode(&sig).ctx("decode probe signature")?;
    pk.verify(probe, &sig, false).map_err(|_| {
        XError(format!(
            "MINISIGN_SECRET_KEY does not match the committed public key {}; the release would \
             be unverifiable by installed binaries",
            pubkey.display()
        ))
    })?;
    eprintln!("signing key OK (matches {})", pubkey.display());
    Ok(())
}

/// `cargo xtask sign-manifest`.
pub(crate) fn sign(manifest_path: &Path, pubkey: &Path) -> XResult<()> {
    let bytes = fs::read(manifest_path).ctx(manifest_path.display())?;
    let m = Manifest::parse(&bytes).ctx(manifest_path.display())?;
    let sk = secret_key()?;
    let sig = sign_bytes(
        &sk,
        &bytes,
        &Manifest::trusted_comment(&m.version, m.channel),
    )?;
    let sig_path = PathBuf::from(format!("{}.minisig", manifest_path.display()));
    fs::write(&sig_path, &sig).ctx(sig_path.display())?;
    let pk = read_pubkey(pubkey)?;
    manifest::verify(&bytes, &sig, &pk, Some(&m.version))
        .ctx("signature does not verify with the committed public key")?;
    eprintln!(
        "wrote {} (verified with {})",
        sig_path.display(),
        pubkey.display()
    );
    Ok(())
}

/// The trusted comment of a `SHA256SUMS` signature (`install.sh` checks it:
/// the signature is for the checksums of this release, not another signed
/// file).
pub(crate) fn sums_trusted_comment(version: &Version) -> String {
    format!("kubeify-release-sums version={version}")
}

/// `cargo xtask sign-sums`.
pub(crate) fn sign_sums(file: &Path, version: &str, pubkey: &Path) -> XResult<()> {
    let version = Version::parse(version.trim_start_matches('v')).ctx("--version")?;
    let bytes = fs::read(file).ctx(file.display())?;
    let sk = secret_key()?;
    let sig = sign_bytes(&sk, &bytes, &sums_trusted_comment(&version))?;
    let pk = read_pubkey(pubkey)?;
    let decoded = minisign_verify::Signature::decode(&sig).ctx("decode the signature")?;
    pk.verify(&bytes, &decoded, false)
        .ctx("the signature does not verify with the committed public key")?;
    let sig_path = PathBuf::from(format!("{}.minisig", file.display()));
    fs::write(&sig_path, &sig).ctx(sig_path.display())?;
    eprintln!(
        "wrote {} (verified with {})",
        sig_path.display(),
        pubkey.display()
    );
    Ok(())
}

/// `cargo xtask verify-manifest`.
pub(crate) fn verify(manifest_path: &Path, pubkey: &Path) -> XResult<()> {
    let bytes = fs::read(manifest_path).ctx(manifest_path.display())?;
    let sig_path = PathBuf::from(format!("{}.minisig", manifest_path.display()));
    let sig = fs::read_to_string(&sig_path).ctx(sig_path.display())?;
    let m =
        manifest::verify(&bytes, &sig, &read_pubkey(pubkey)?, None).ctx("verification failed")?;
    println!(
        "OK: Kubeify {} ({} channel), signed by {}",
        m.version,
        m.channel,
        pubkey.display()
    );
    for (name, img) in &m.images {
        println!("  image {name}: {}", img.pinned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Runs `script` in `sh` with `install.sh`'s functions loaded.
    fn install_sh(script: &str, args: &[&str]) -> std::process::Output {
        let install = workspace_root().join("deploy/install/install.sh");
        std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(". '{}'\n{script}", install.display()))
            .arg("sh")
            .args(args)
            .env("KUBEIFY_INSTALL_SH_FUNCTIONS_ONLY", "1")
            .output()
            .unwrap()
    }

    /// The key `install.sh` checks `SHA256SUMS` with is the release key.
    #[test]
    fn install_sh_embeds_the_release_key() {
        let committed = fs::read_to_string(workspace_root().join(PUBKEY_PATH)).unwrap();
        let key = committed.lines().nth(1).unwrap().trim();
        let script =
            fs::read_to_string(workspace_root().join("deploy/install/install.sh")).unwrap();
        assert!(
            script.contains(&format!("RELEASE_PUBKEY='{key}'")),
            "install.sh must embed {key} (deploy/release/minisign.pub)"
        );
    }

    /// `install.sh` checks minisign signatures with OpenSSL alone (no
    /// minisign on the host): the signatures `sign-sums` writes verify,
    /// anything else does not.
    #[test]
    fn install_sh_verifies_minisign_signatures_with_openssl() {
        let probe = install_sh("openssl_can_verify", &[]);
        if !probe.status.success() {
            eprintln!("skipped: this host's OpenSSL cannot verify Ed25519 (needs OpenSSL 3)");
            return;
        }
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let key = |k: &minisign::KeyPair| {
            k.pk.to_box()
                .unwrap()
                .into_string()
                .lines()
                .nth(1)
                .unwrap()
                .to_owned()
        };
        let dir = tempfile::tempdir().unwrap();
        let sums = dir.path().join("SHA256SUMS");
        let body = "0123  kubeify-x86_64-unknown-linux-musl\n";
        fs::write(&sums, body).unwrap();
        let comment = sums_trusted_comment(&Version::parse("1.2.0").unwrap());
        let sig = sign_bytes(&kp.sk, body.as_bytes(), &comment).unwrap();
        let sig_path = dir.path().join("SHA256SUMS.minisig");
        fs::write(&sig_path, &sig).unwrap();
        let (f, s) = (sums.to_str().unwrap(), sig_path.to_str().unwrap());
        let run = |k: &str| install_sh("minisig_verify \"$1\" \"$2\" \"$3\"", &[f, s, k]);

        let ok = run(&key(&kp));
        assert!(ok.status.success(), "{ok:?}");
        assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), comment);
        // Another key.
        assert!(!run(&key(&other)).status.success());
        // A changed file.
        fs::write(&sums, "9999  kubeify-x86_64-unknown-linux-musl\n").unwrap();
        assert!(!run(&key(&kp)).status.success());
        fs::write(&sums, body).unwrap();
        // A changed trusted comment (the global signature covers it).
        let forged = sig.replace(&comment, "kubeify-release-sums version=9.9.9");
        fs::write(&sig_path, forged).unwrap();
        assert!(!run(&key(&kp)).status.success());
        // Garbage.
        fs::write(&sig_path, "untrusted comment: x\nAAAA\n").unwrap();
        assert!(!run(&key(&kp)).status.success());
    }

    /// The wget fallback follows redirects itself and refuses a hop to
    /// plain http (a stand-in `wget` answers with the redirects).
    #[test]
    fn install_sh_wget_refuses_insecure_redirects() {
        let fake = r#"
wget() {
  for a; do u=$a; done
  case $u in
    https://a.example/x) echo '  Location: https://b.example/y' >&2; return 8 ;;
    https://b.example/y) echo '  location: /z' >&2; return 8 ;;
    https://b.example/z) echo ok >"$5"; return 0 ;;
    https://c.example/x) echo '  Location: http://evil.example/x' >&2; return 8 ;;
    *) return 4 ;;
  esac
}
"#;
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let o = out.to_str().unwrap();
        let ok = install_sh(
            &format!("{fake}wget_fetch https://a.example/x \"$1\""),
            &[o],
        );
        assert!(ok.status.success(), "{ok:?}");
        assert_eq!(fs::read_to_string(&out).unwrap().trim(), "ok");
        let bad = install_sh(
            &format!("{fake}wget_fetch https://c.example/x \"$1\""),
            &[o],
        );
        assert!(!bad.status.success());
        let plain = install_sh(&format!("{fake}wget_fetch http://a.example/x \"$1\""), &[o]);
        assert!(!plain.status.success());
    }

    #[test]
    fn tags() {
        assert_eq!(parse_tag("v1.2.3", "1.2.3").unwrap().1, Channel::Stable);
        assert_eq!(
            parse_tag("v1.2.3-rc.1", "1.2.3-rc.1").unwrap().1,
            Channel::Beta
        );
        assert_eq!(
            parse_tag("v0.1.0-alpha.2", "0.1.0-alpha.2").unwrap().1,
            Channel::Beta
        );
        assert!(parse_tag("1.2.3", "1.2.3").is_err());
        assert!(parse_tag("v1.2.3", "1.2.4").is_err());
        assert!(parse_tag("v1.2.3-dev", "1.2.3-dev").is_err());
        assert!(parse_tag("v1.2.3+meta", "1.2.3+meta").is_err());
    }

    #[test]
    fn only_the_newest_release_of_a_channel_moves_its_pointers() {
        let v = |s: &str| Version::parse(s).unwrap();
        let existing = ["v1.2.4", "v1.3.0", "v1.4.0-rc.1", "garbage", "", "v1.2.5"];
        // A 1.2.x backport after 1.3.0 is not the stable head.
        assert!(!is_channel_head(&v("1.2.5"), existing));
        assert!(!is_channel_head(&v("1.2.6"), existing));
        assert!(is_channel_head(&v("1.3.1"), existing));
        // Pre-releases compare only with pre-releases.
        assert!(is_channel_head(&v("1.4.0-rc.2"), existing));
        assert!(!is_channel_head(&v("1.3.1-rc.1"), existing));
        assert!(!is_channel_head(&v("1.4.0-beta.1"), existing), "beta < rc");
        // A re-run of the same release, or the very first one.
        assert!(is_channel_head(&v("1.3.0"), existing));
        assert!(is_channel_head(&v("0.1.0"), []));
    }

    #[test]
    fn manifest_from_dist_and_committed_config() {
        let dir = tempfile::tempdir().unwrap();
        for bin in BINARIES {
            for t in TARGETS {
                fs::write(dir.path().join(format!("{bin}-{t}")), format!("{bin}{t}")).unwrap();
            }
        }
        let a = ManifestArgs {
            version: Some("1.0.0-beta.1".parse().unwrap()),
            dist: dir.path().to_path_buf(),
            server_image: format!("ghcr.io/elitaxis/kubeify-server@sha256:{}", "a".repeat(64)),
            web_image: None,
            download_base: "https://github.com/elitaxis/kubeify/releases/".into(),
            commit: "deadbeef".into(),
            allow_missing: false,
            out: dir.path().join("m.json"),
            release_notes_url: None,
        };
        let m = build_manifest(&a, &workspace_root().join(RELEASE_CONFIG)).unwrap();
        assert_eq!(m.channel, Channel::Beta);
        let k = &m.binaries["kubeify"]["aarch64-unknown-linux-musl"];
        assert_eq!(
            k.url,
            "https://github.com/elitaxis/kubeify/releases/download/v1.0.0-beta.1/kubeify-aarch64-unknown-linux-musl"
        );
        assert_eq!(
            k.sha256,
            hex::encode(Sha256::digest(b"kubeifyaarch64-unknown-linux-musl"))
        );
        assert!(m.dependency(DEP_POSTGRES).unwrap().tag.starts_with("16"));
        // No web image any more: `web` repeats the server image, for 1.1's
        // manifest checks.
        assert_eq!(m.image(IMAGE_WEB).unwrap(), m.image(IMAGE_SERVER).unwrap());

        assert!(!m.migrations.is_empty());
        assert!(m.migrations.windows(2).all(|w| w[0].version < w[1].version));

        fs::remove_file(dir.path().join("kubeify-agent-x86_64-unknown-linux-musl")).unwrap();
        assert!(build_manifest(&a, &workspace_root().join(RELEASE_CONFIG)).is_err());
    }

    #[test]
    fn channel_pointers_and_migration_phases() {
        let dir = tempfile::tempdir().unwrap();
        write_channel_pointer("v1.3.0-rc.1", dir.path()).unwrap();
        let p = ChannelPointer::parse(
            &fs::read(dir.path().join("beta.json")).unwrap(),
            Channel::Beta,
        )
        .unwrap();
        assert_eq!(p.version.to_string(), "1.3.0-rc.1");
        let mig = dir.path().join("migrations");
        fs::create_dir_all(&mig).unwrap();
        fs::write(
            mig.join("20270101000000_add_x.sql"),
            "ALTER TABLE t ADD COLUMN x int;",
        )
        .unwrap();
        fs::write(
            mig.join("20270102000000_drop_y.sql"),
            "-- kubeify:phase=contract\nALTER TABLE t DROP COLUMN y;",
        )
        .unwrap();
        fs::write(mig.join("README"), "not a migration").unwrap();
        let list = read_migrations(&mig).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].phase, manifest::MigrationPhase::Contract);
        assert_eq!(list[0].description, "add x");
        fs::write(
            mig.join("20270103000000_bad.sql"),
            "-- kubeify:phase=later\nSELECT 1;",
        )
        .unwrap();
        assert!(read_migrations(&mig).is_err());
    }

    #[test]
    fn sign_and_verify_with_env_key() {
        // Exercised through the library helpers rather than process env to
        // keep tests parallel-safe.
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let sig = sign_bytes(&kp.sk, b"x", "c").unwrap();
        let pk = minisign_verify::PublicKey::from_base64(&kp.pk.to_base64()).unwrap();
        let sig = minisign_verify::Signature::decode(&sig).unwrap();
        assert!(pk.verify(b"x", &sig, false).is_ok());
    }
}
