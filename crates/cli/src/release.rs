//! Fetching release files from GitHub Releases or a mirror.
//!
//! Layout (same as GitHub and the one `install.sh` uses):
//! `<base>/download/v<version>/<file>`, plus the channel pointers
//! `<base>/download/channel/<channel>.json`. `base` defaults to
//! [`crate::trust::OFFICIAL_DOWNLOAD_URL`]; mirrors replicate the layout and
//! may be `https://`, `http://` (files are signature-checked, so transport
//! security is defence in depth, not the trust anchor) or `file:///path`.
//! The implementation is `kubeify_release::source` (shared with the server
//! and the agent); this wrapper maps its errors to the CLI's.

use semver::Version;

use crate::error::{Error, Result};
use crate::manifest::{Channel, Manifest};
use kubeify_release::source::{self as src, SourceError};

/// Where release files come from.
#[derive(Debug, Clone)]
pub struct ReleaseSource {
    inner: src::ReleaseSource,
}

impl From<SourceError> for Error {
    fn from(e: SourceError) -> Self {
        match e {
            SourceError::Download { url, reason } => Self::Download { url, reason },
            SourceError::Manifest(m) => Self::Manifest(m),
            SourceError::Checksum(msg) => Self::Conflict(msg),
        }
    }
}

impl ReleaseSource {
    /// A source rooted at `base` (trailing slashes ignored).
    #[must_use]
    pub fn new(base: &str) -> Self {
        Self {
            inner: src::ReleaseSource::new(base)
                .with_user_agent(format!("kubeify-cli/{}", crate::VERSION)),
        }
    }

    /// The configured base URL.
    #[must_use]
    pub fn base(&self) -> &str {
        self.inner.base()
    }

    /// URL of `file` in release `version`.
    #[must_use]
    pub fn file_url(&self, version: &Version, file: &str) -> String {
        self.inner.file_url(version, file)
    }

    /// Downloads a file (at most `limit` bytes).
    pub fn fetch(&self, url: &str, limit: u64) -> Result<Vec<u8>> {
        Ok(self.inner.fetch(url, limit)?)
    }

    /// Downloads and verifies the manifest for `version` with `key`.
    ///
    /// Returns the manifest plus the exact bytes and signature (kept on disk
    /// so `status` and repairs work offline).
    pub fn fetch_manifest(
        &self,
        version: &Version,
        key: &minisign_verify::PublicKey,
    ) -> Result<(Manifest, Vec<u8>, String)> {
        Ok(self.inner.fetch_manifest(version, key)?)
    }

    /// The newest release offered to an install following `channel`.
    pub fn newest_for(&self, channel: Channel) -> Result<Option<Version>> {
        Ok(self.inner.newest_for(channel)?)
    }

    /// Downloads a release binary and checks it against the manifest.
    pub fn fetch_binary(&self, manifest: &Manifest, name: &str, target: &str) -> Result<Vec<u8>> {
        Ok(self.inner.fetch_binary(manifest, name, target)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::{TestKey, sample};
    use crate::manifest::{MANIFEST_FILE, SIGNATURE_FILE};

    #[test]
    fn file_mirror_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let key = TestKey::new();
        let m = sample("2.0.0");
        let (bytes, sig) = key.sign_manifest(&m);
        let rel = dir.path().join("download/v2.0.0");
        std::fs::create_dir_all(&rel).unwrap();
        std::fs::write(rel.join(MANIFEST_FILE), &bytes).unwrap();
        std::fs::write(rel.join(SIGNATURE_FILE), &sig).unwrap();

        let src = ReleaseSource::new(&format!("file://{}/", dir.path().display()));
        let (got, raw, _) = src.fetch_manifest(&m.version, &key.verifier()).unwrap();
        assert_eq!(got, m);
        assert_eq!(raw, bytes);

        let missing = src.fetch_manifest(&"2.0.1".parse().unwrap(), &key.verifier());
        assert!(matches!(missing, Err(Error::Download { .. })));
    }

    #[test]
    fn urls_follow_github_layout() {
        let src = ReleaseSource::new("https://github.com/elitaxis/kubeify/releases/");
        assert_eq!(
            src.file_url(&"1.2.3-rc.1".parse().unwrap(), "manifest.json"),
            "https://github.com/elitaxis/kubeify/releases/download/v1.2.3-rc.1/manifest.json"
        );
        assert!(src.fetch("ftp://x", 10).is_err());
    }

    #[test]
    fn size_limit_applies_to_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big");
        std::fs::write(&p, vec![b'x'; 100]).unwrap();
        let src = ReleaseSource::new("file:///");
        assert!(src.fetch(&format!("file://{}", p.display()), 10).is_err());
        assert_eq!(
            src.fetch(&format!("file://{}", p.display()), 100)
                .unwrap()
                .len(),
            100
        );
    }
}
