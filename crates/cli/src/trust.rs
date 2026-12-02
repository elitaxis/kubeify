//! Which key the CLI trusts for release manifests.
//!
//! Release binaries embed the project's minisign public key at build time
//! (`KUBEIFY_RELEASE_PUBKEY`, see `build.rs`) and trust **only** that key.
//!
//! Development builds embed no key. They refuse to verify anything unless the
//! operator passes an explicit development key (`--dev-trust-key`), and even
//! then they refuse the official release location: a development binary can
//! never be tricked into "verifying" a real release with a key someone else
//! controls, and it can never install real releases at all. This keeps local
//! end-to-end testing possible (a mirror directory signed with a throwaway key
//! from `cargo xtask keygen`) without weakening release verification.

use std::path::Path;

use crate::error::{Error, Result};

/// Official download base (GitHub Releases), as used by `install.sh`.
pub const OFFICIAL_DOWNLOAD_URL: &str = "https://github.com/elitaxis/kubeify/releases";

/// What kind of build this binary is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildKind {
    /// Built by the release pipeline with the embedded release key.
    Release,
    /// Local/dev build without a release key.
    Development,
}

/// The key material compiled into this binary.
#[derive(Debug, Clone, Copy)]
pub struct Embedded {
    /// Build kind.
    pub kind: BuildKind,
    /// Base64 minisign public key (release builds only).
    pub key_b64: Option<&'static str>,
}

/// The key embedded in this binary.
#[must_use]
pub fn embedded() -> Embedded {
    let key = env!("KUBEIFY_TRUST_PUBKEY");
    if env!("KUBEIFY_TRUST_KIND") == "release" && !key.is_empty() {
        Embedded {
            kind: BuildKind::Release,
            key_b64: Some(key),
        }
    } else {
        Embedded {
            kind: BuildKind::Development,
            key_b64: None,
        }
    }
}

/// True when `url` points at the official release location.
#[must_use]
pub fn is_official(url: &str) -> bool {
    let u = url.trim().trim_end_matches('/').to_ascii_lowercase();
    u.starts_with("https://github.com/elitaxis/kubeify")
        || u.starts_with("http://github.com/elitaxis/kubeify")
        || u.contains("get.kubeify.dev")
}

/// Picks the verification key for a download from `download_url`.
///
/// `dev_key` is the contents of a `minisign.pub` passed with
/// `--dev-trust-key`. Returns the key and whether a loud development warning
/// must be shown.
pub fn resolve(
    embedded: Embedded,
    download_url: &str,
    dev_key: Option<(&Path, &str)>,
) -> Result<(minisign_verify::PublicKey, bool)> {
    match (embedded.kind, embedded.key_b64, dev_key) {
        (BuildKind::Release, Some(_), Some(_)) => Err(Error::Trust(
            "--dev-trust-key is only accepted by development builds; this is a release build \
             and trusts only the embedded Kubeify release key"
                .into(),
        )),
        (BuildKind::Release, Some(key), None) => minisign_verify::PublicKey::from_base64(key)
            .map(|k| (k, false))
            .map_err(|e| Error::Trust(format!("embedded release key is unreadable: {e}"))),
        (_, _, None) => Err(Error::Trust(
            "this is a development build of kubeify: it has no release signing key built in, \
             so it cannot verify Kubeify releases. Install with the official installer \
             (curl -fsSL https://github.com/elitaxis/kubeify/releases/latest/download/install.sh | sh), \
             or, for local testing only, pass --dev-trust-key <minisign.pub> together with a \
             --download-url that points at your own test mirror"
                .into(),
        )),
        (_, _, Some((path, text))) => {
            if is_official(download_url) {
                return Err(Error::Trust(
                    "development builds refuse to install from the official Kubeify release \
                     location; use an official release binary instead"
                        .into(),
                ));
            }
            let key = minisign_verify::PublicKey::decode(text)
                .or_else(|_| minisign_verify::PublicKey::from_base64(text.trim()))
                .map_err(|e| {
                    Error::Trust(format!("{} is not a minisign public key: {e}", path.display()))
                })?;
            Ok((key, true))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE: Embedded = Embedded {
        kind: BuildKind::Release,
        key_b64: Some("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"),
    };
    const DEV: Embedded = Embedded {
        kind: BuildKind::Development,
        key_b64: None,
    };
    const DEV_KEY: &str =
        "untrusted comment: test\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";

    #[test]
    fn release_build_uses_embedded_key_only() {
        let (_, warn) = resolve(RELEASE, OFFICIAL_DOWNLOAD_URL, None).unwrap();
        assert!(!warn);
        let p = Path::new("k.pub");
        assert!(resolve(RELEASE, "https://mirror", Some((p, DEV_KEY))).is_err());
    }

    #[test]
    fn dev_build_needs_explicit_key_and_never_official_url() {
        assert!(resolve(DEV, "https://mirror.example/releases", None).is_err());
        let p = Path::new("k.pub");
        assert!(resolve(DEV, OFFICIAL_DOWNLOAD_URL, Some((p, DEV_KEY))).is_err());
        assert!(
            resolve(
                DEV,
                "https://GitHub.com/elitaxis/kubeify/releases/",
                Some((p, DEV_KEY))
            )
            .is_err()
        );
        let (_, warn) = resolve(DEV, "file:///tmp/mirror", Some((p, DEV_KEY))).unwrap();
        assert!(warn);
        assert!(resolve(DEV, "file:///tmp/mirror", Some((p, "garbage"))).is_err());
    }

    #[test]
    fn official_url_detection() {
        assert!(is_official("https://github.com/elitaxis/kubeify/releases"));
        assert!(is_official("https://get.kubeify.dev"));
        assert!(!is_official("https://mirror.example.com/kubeify"));
    }
}
