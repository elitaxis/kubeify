//! Fetching release files from GitHub Releases or a mirror.
//!
//! Layout (same as GitHub and the one `install.sh` uses):
//! `<base>/download/v<version>/<file>`. `base` defaults to
//! [`crate::trust::OFFICIAL_DOWNLOAD_URL`]; mirrors replicate the layout and
//! may be `https://`, `http://` (files are signature-checked, so transport
//! security is defence in depth, not the trust anchor) or `file:///path`.

use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use semver::Version;

use crate::error::{Error, Result};
use crate::manifest::{self, MANIFEST_FILE, MAX_MANIFEST_BYTES, Manifest, SIGNATURE_FILE};

/// Where release files come from.
#[derive(Debug, Clone)]
pub struct ReleaseSource {
    base: String,
}

impl ReleaseSource {
    /// A source rooted at `base` (trailing slashes ignored).
    #[must_use]
    pub fn new(base: &str) -> Self {
        Self {
            base: base.trim().trim_end_matches('/').to_owned(),
        }
    }

    /// The configured base URL.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// URL of `file` in release `version`.
    #[must_use]
    pub fn file_url(&self, version: &Version, file: &str) -> String {
        format!("{}/download/v{version}/{file}", self.base)
    }

    /// Downloads a file (at most `limit` bytes).
    pub fn fetch(&self, url: &str, limit: u64) -> Result<Vec<u8>> {
        let fail = |reason: String| Error::Download {
            url: url.to_owned(),
            reason,
        };
        if let Some(path) = url.strip_prefix("file://") {
            let path = PathBuf::from(path);
            let file = std::fs::File::open(&path).map_err(|e| fail(e.to_string()))?;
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
            .timeout_global(Some(Duration::from_secs(60)))
            .user_agent(format!("kubeify-cli/{}", crate::VERSION))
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

    /// Downloads and verifies the manifest for `version` with `key`.
    ///
    /// Returns the manifest plus the exact bytes and signature (kept on disk
    /// so `status` and repairs work offline).
    pub fn fetch_manifest(
        &self,
        version: &Version,
        key: &minisign_verify::PublicKey,
    ) -> Result<(Manifest, Vec<u8>, String)> {
        let bytes = self.fetch(&self.file_url(version, MANIFEST_FILE), MAX_MANIFEST_BYTES)?;
        let sig = self.fetch(&self.file_url(version, SIGNATURE_FILE), 4096)?;
        let sig = String::from_utf8(sig).map_err(|_| {
            Error::Manifest(manifest::ManifestError::BadSignature("not UTF-8".into()))
        })?;
        let manifest = manifest::verify(&bytes, &sig, key, Some(version))?;
        Ok((manifest, bytes, sig))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::{TestKey, sample};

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
