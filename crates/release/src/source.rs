//! Fetching release files from GitHub Releases or a mirror (blocking; async
//! callers use `spawn_blocking`).
//!
//! Layout (GitHub's, and the one `install.sh` uses):
//! - `<base>/download/v<version>/<file>`: the files of one release;
//! - `<base>/download/channel/<stable|beta>.json`: the channel pointers
//!   ([`ChannelPointer`]), published by the release workflow on a fixed
//!   `channel` release whose assets it replaces.
//!
//! `base` defaults to [`crate::trust::OFFICIAL_DOWNLOAD_URL`]; mirrors
//! replicate the layout and may be `https://`, `http://` (everything is
//! signature- or digest-checked, so transport security is defence in depth,
//! not the trust anchor) or `file:///path`.

use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use semver::Version;
use sha2::{Digest, Sha256};

use crate::manifest::{
    self, Channel, ChannelPointer, MANIFEST_FILE, MAX_MANIFEST_BYTES, Manifest, ManifestError,
    SIGNATURE_FILE,
};

/// Largest accepted release binary.
pub const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;
/// Largest accepted signature or channel pointer.
pub const MAX_SMALL_FILE_BYTES: u64 = 8 * 1024;

/// Fetch and verification failures.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// Downloading failed.
    #[error("could not download {url}: {reason}")]
    Download {
        /// What was requested.
        url: String,
        /// Why it failed.
        reason: String,
    },
    /// The manifest or pointer is invalid or its signature does not verify.
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// A downloaded binary does not match the signed manifest.
    #[error("{0}")]
    Checksum(String),
}

impl SourceError {
    /// True for "the file does not exist" (HTTP 404, missing file).
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Download { reason, .. } if reason.starts_with("not found"))
    }
}

/// Where release files come from.
#[derive(Debug, Clone)]
pub struct ReleaseSource {
    base: String,
    user_agent: String,
}

impl ReleaseSource {
    /// A source rooted at `base` (trailing slashes ignored).
    #[must_use]
    pub fn new(base: &str) -> Self {
        Self {
            base: base.trim().trim_end_matches('/').to_owned(),
            user_agent: format!("kubeify/{}", env!("CARGO_PKG_VERSION")),
        }
    }

    /// Overrides the HTTP user agent (`kubeify-cli/1.2.3`, ...).
    #[must_use]
    pub fn with_user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = ua.into();
        self
    }

    /// The configured base URL.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Whether the base is a local directory (`file://`).
    #[must_use]
    pub fn is_local(&self) -> bool {
        self.base.starts_with("file://")
    }

    /// URL of `file` in release `version`.
    #[must_use]
    pub fn file_url(&self, version: &Version, file: &str) -> String {
        format!("{}/download/v{version}/{file}", self.base)
    }

    /// URL of a channel pointer.
    #[must_use]
    pub fn channel_url(&self, channel: Channel) -> String {
        format!(
            "{}/download/channel/{}",
            self.base,
            manifest::channel_pointer_file(channel)
        )
    }

    /// Downloads a file (at most `limit` bytes).
    pub fn fetch(&self, url: &str, limit: u64) -> Result<Vec<u8>, SourceError> {
        let fail = |reason: String| SourceError::Download {
            url: url.to_owned(),
            reason,
        };
        if let Some(path) = url.strip_prefix("file://") {
            let path = PathBuf::from(path);
            let file = std::fs::File::open(&path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    fail("not found (no such file on the mirror)".into())
                } else {
                    fail(e.to_string())
                }
            })?;
            let mut buf = Vec::new();
            file.take(limit + 1)
                .read_to_end(&mut buf)
                .map_err(|e| fail(e.to_string()))?;
            if buf.len() as u64 > limit {
                return Err(fail(format!("larger than {limit} bytes")));
            }
            return Ok(buf);
        }
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(fail(
                "only https://, http:// and file:// URLs are supported".into(),
            ));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(if limit > MAX_MANIFEST_BYTES {
                900
            } else {
                60
            })))
            .user_agent(self.user_agent.clone())
            .build()
            .into();
        let mut resp = agent.get(url).call().map_err(|e| match e {
            ureq::Error::StatusCode(404) => {
                fail("not found (HTTP 404) — does this release exist on the mirror?".into())
            }
            other => fail(other.to_string()),
        })?;
        resp.body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|e| fail(e.to_string()))
    }

    /// Downloads the manifest and signature of `version` (unverified).
    pub fn fetch_manifest_files(
        &self,
        version: &Version,
    ) -> Result<(Vec<u8>, String), SourceError> {
        let bytes = self.fetch(&self.file_url(version, MANIFEST_FILE), MAX_MANIFEST_BYTES)?;
        let sig = self.fetch(
            &self.file_url(version, SIGNATURE_FILE),
            MAX_SMALL_FILE_BYTES,
        )?;
        let sig =
            String::from_utf8(sig).map_err(|_| ManifestError::BadSignature("not UTF-8".into()))?;
        Ok((bytes, sig))
    }

    /// Downloads and verifies the manifest for `version` with `key`.
    ///
    /// Returns the manifest plus the exact bytes and signature.
    pub fn fetch_manifest(
        &self,
        version: &Version,
        key: &minisign_verify::PublicKey,
    ) -> Result<(Manifest, Vec<u8>, String), SourceError> {
        let (bytes, sig) = self.fetch_manifest_files(version)?;
        let manifest = manifest::verify(&bytes, &sig, key, Some(version))?;
        Ok((manifest, bytes, sig))
    }

    /// The newest version a channel pointer names (`None` when the source
    /// has no pointer for that channel).
    pub fn channel_head(&self, channel: Channel) -> Result<Option<Version>, SourceError> {
        match self.fetch(&self.channel_url(channel), MAX_SMALL_FILE_BYTES) {
            Ok(bytes) => Ok(Some(ChannelPointer::parse(&bytes, channel)?.version)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The newest release an install following `channel` is offered: the
    /// stable head, and for beta also the beta head (whichever is newer).
    pub fn newest_for(&self, channel: Channel) -> Result<Option<Version>, SourceError> {
        let stable = self.channel_head(Channel::Stable)?;
        if channel == Channel::Stable {
            return Ok(stable);
        }
        let beta = self.channel_head(Channel::Beta)?;
        Ok(stable.into_iter().chain(beta).max())
    }

    /// Downloads release binary `name` for `target` and checks its size
    /// and SHA-256 against the (already signature-verified) manifest.
    pub fn fetch_binary(
        &self,
        manifest: &Manifest,
        name: &str,
        target: &str,
    ) -> Result<Vec<u8>, SourceError> {
        let artifact = manifest.binary(name, target).ok_or_else(|| {
            SourceError::Checksum(format!(
                "release {} has no {name} binary for {target}",
                manifest.version
            ))
        })?;
        let url = self.file_url(&manifest.version, &format!("{name}-{target}"));
        let bytes = self.fetch(&url, MAX_BINARY_BYTES)?;
        verify_artifact(&bytes, &artifact.sha256, artifact.size, &url)?;
        Ok(bytes)
    }
}

/// Lowercase hex SHA-256.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Checks a downloaded file against its signed manifest entry.
pub fn verify_artifact(
    bytes: &[u8],
    sha256: &str,
    size: u64,
    what: &str,
) -> Result<(), SourceError> {
    let digest = sha256_hex(bytes);
    if digest != sha256 {
        return Err(SourceError::Checksum(format!(
            "{what}: SHA-256 mismatch: the signed manifest says {sha256}, the download is {digest}"
        )));
    }
    // Older manifests may record size 0 (unknown); the digest is what counts.
    if size != 0 && bytes.len() as u64 != size {
        return Err(SourceError::Checksum(format!(
            "{what}: size mismatch: the signed manifest says {size} bytes, the download has {}",
            bytes.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Artifact;
    use crate::manifest::tests::{TestKey, sample};

    fn mirror() -> (tempfile::TempDir, ReleaseSource) {
        let dir = tempfile::tempdir().unwrap();
        let src = ReleaseSource::new(&format!("file://{}/", dir.path().display()));
        (dir, src)
    }

    #[test]
    fn file_mirror_roundtrip() {
        let (dir, src) = mirror();
        let key = TestKey::new();
        let m = sample("2.0.0");
        let (bytes, sig) = key.sign_manifest(&m);
        let rel = dir.path().join("download/v2.0.0");
        std::fs::create_dir_all(&rel).unwrap();
        std::fs::write(rel.join(MANIFEST_FILE), &bytes).unwrap();
        std::fs::write(rel.join(SIGNATURE_FILE), &sig).unwrap();

        let (got, raw, _) = src.fetch_manifest(&m.version, &key.verifier()).unwrap();
        assert_eq!(got, m);
        assert_eq!(raw, bytes);

        let missing = src.fetch_manifest(&"2.0.1".parse().unwrap(), &key.verifier());
        assert!(
            matches!(missing, Err(ref e) if e.is_not_found()),
            "{missing:?}"
        );

        let other = TestKey::new();
        assert!(matches!(
            src.fetch_manifest(&m.version, &other.verifier()),
            Err(SourceError::Manifest(ManifestError::SignatureMismatch(_)))
        ));
    }

    #[test]
    fn channel_heads() {
        let (dir, src) = mirror();
        assert_eq!(src.newest_for(Channel::Beta).unwrap(), None);
        let ch = dir.path().join("download/channel");
        std::fs::create_dir_all(&ch).unwrap();
        std::fs::write(
            ch.join("stable.json"),
            br#"{"schema":1,"channel":"stable","version":"1.2.0"}"#,
        )
        .unwrap();
        assert_eq!(
            src.newest_for(Channel::Beta).unwrap().unwrap().to_string(),
            "1.2.0"
        );
        std::fs::write(
            ch.join("beta.json"),
            br#"{"schema":1,"channel":"beta","version":"1.3.0-rc.1"}"#,
        )
        .unwrap();
        assert_eq!(
            src.newest_for(Channel::Stable)
                .unwrap()
                .unwrap()
                .to_string(),
            "1.2.0"
        );
        assert_eq!(
            src.newest_for(Channel::Beta).unwrap().unwrap().to_string(),
            "1.3.0-rc.1"
        );
        std::fs::write(ch.join("beta.json"), b"garbage").unwrap();
        assert!(src.newest_for(Channel::Beta).is_err());
    }

    #[test]
    fn binaries_are_checked_against_the_manifest() {
        let (dir, src) = mirror();
        let mut m = sample("2.0.0");
        let body = b"#!agent v2".to_vec();
        m.binaries.insert(
            "kubeify-agent".into(),
            [(
                "x86_64-unknown-linux-musl".to_owned(),
                Artifact {
                    url: "https://example.com/a".into(),
                    sha256: sha256_hex(&body),
                    size: body.len() as u64,
                },
            )]
            .into(),
        );
        let rel = dir.path().join("download/v2.0.0");
        std::fs::create_dir_all(&rel).unwrap();
        let file = rel.join("kubeify-agent-x86_64-unknown-linux-musl");
        std::fs::write(&file, &body).unwrap();
        assert_eq!(
            src.fetch_binary(&m, "kubeify-agent", "x86_64-unknown-linux-musl")
                .unwrap(),
            body
        );
        assert!(
            src.fetch_binary(&m, "kubeify-agent", "aarch64-unknown-linux-musl")
                .is_err()
        );
        std::fs::write(&file, b"#!tampered").unwrap();
        assert!(matches!(
            src.fetch_binary(&m, "kubeify-agent", "x86_64-unknown-linux-musl"),
            Err(SourceError::Checksum(_))
        ));
    }

    #[test]
    fn urls_follow_github_layout() {
        let src = ReleaseSource::new("https://github.com/elitaxis/kubeify/releases/");
        assert_eq!(
            src.file_url(&"1.2.3-rc.1".parse().unwrap(), "manifest.json"),
            "https://github.com/elitaxis/kubeify/releases/download/v1.2.3-rc.1/manifest.json"
        );
        assert_eq!(
            src.channel_url(Channel::Beta),
            "https://github.com/elitaxis/kubeify/releases/download/channel/beta.json"
        );
        assert!(src.fetch("ftp://x", 10).is_err());
        assert!(!src.is_local());
    }
}
