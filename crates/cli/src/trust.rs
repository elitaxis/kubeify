//! Which key the CLI trusts for release manifests.
//!
//! Release binaries embed the project's minisign public key at build time
//! (`KUBEIFY_RELEASE_PUBKEY`) and trust **only** that key. Development
//! builds embed no key: they refuse to verify anything unless the operator
//! passes an explicit development key (`--dev-trust-key`), and even then
//! they refuse the official release location. The rules live in
//! `kubeify_release::trust` (shared with the server and the agent); this
//! module adapts them to the CLI's errors.

use std::path::Path;

pub use kubeify_release::trust::{
    BuildKind, Embedded, OFFICIAL_DOWNLOAD_URL, embedded, is_official,
};

use crate::error::{Error, Result};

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
    let label = dev_key.map(|(p, _)| p.display().to_string());
    match (embedded.kind, dev_key) {
        (BuildKind::Development, None) => Err(Error::Trust(
            "this is a development build of kubeify: it has no release signing key built in, \
             so it cannot verify Kubeify releases. Install with the official installer \
             (curl -fsSL https://github.com/elitaxis/kubeify/releases/latest/download/install.sh | sh), \
             or, for local testing only, pass --dev-trust-key <minisign.pub> together with a \
             --download-url that points at your own test mirror"
                .into(),
        )),
        (BuildKind::Release, Some(_)) => Err(Error::Trust(
            "--dev-trust-key is only accepted by development builds; this is a release build \
             and trusts only the embedded Kubeify release key"
                .into(),
        )),
        _ => kubeify_release::trust::resolve(
            embedded,
            Some(download_url),
            dev_key.map(|(_, text)| (label.as_deref().unwrap_or("the key"), text)),
        )
        .map_err(|e| Error::Trust(e.0)),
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
}
