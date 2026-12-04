//! Which key verifies release manifests.
//!
//! Release binaries embed the project's minisign public key at build time
//! (`KUBEIFY_RELEASE_PUBKEY`, see `build.rs`) and trust **only** that key.
//!
//! Development builds embed no key. They refuse to verify anything unless
//! the operator configures an explicit development key, and even then they
//! refuse the official release location: a development binary can never be
//! tricked into "verifying" a real release with a key someone else
//! controls. The CLI takes the development key from `--dev-trust-key`; the
//! installer keeps a copy at `/etc/kubeify/release/dev-trust.pub` for
//! `kubeify update`, mounts it into `kubeify-server`
//! (`updates.dev_trust_key_file`) and gives agents one in their state
//! directory — always only for development builds.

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

impl BuildKind {
    /// `release` / `development`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Development => "development",
        }
    }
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
    let key = env!("KUBEIFY_RELEASE_TRUST_PUBKEY");
    if env!("KUBEIFY_RELEASE_TRUST_KIND") == "release" && !key.is_empty() {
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

/// Rust target triple this binary was built for (agent and CLI binaries
/// pick their release artifact by it).
pub const BUILD_TARGET: &str = env!("KUBEIFY_RELEASE_BUILD_TARGET");

/// True when `url` points at the official release location: the
/// `elitaxis/kubeify` repository on GitHub, or any `kubeify.dev` host.
///
/// The URL is parsed and normalized the way the downloader sees it (scheme,
/// host case, a trailing dot, `www.`, explicit ports, userinfo, empty `//`
/// and `.`/`..` path segments, percent-encoding and path case — GitHub
/// owner/repo names are case-insensitive), so spelling variants cannot
/// slip past the development-build guard.
#[must_use]
pub fn is_official(url: &str) -> bool {
    let Ok(uri) = url.trim().parse::<ureq::http::Uri>() else {
        return false;
    };
    if !matches!(
        uri.scheme_str().map(str::to_ascii_lowercase).as_deref(),
        Some("http" | "https")
    ) {
        return false;
    }
    let Some(authority) = uri.authority() else {
        return false;
    };
    let host = authority.host().trim_end_matches('.').to_ascii_lowercase();
    if host == "kubeify.dev" || host.ends_with(".kubeify.dev") {
        return true;
    }
    if host != "github.com" && host != "www.github.com" {
        return false;
    }
    let segments = normalized_segments(uri.path());
    segments.len() >= 2 && segments[0] == "elitaxis" && segments[1] == "kubeify"
}

/// Lower-cased, percent-decoded path segments with empty, `.` and `..`
/// segments resolved.
fn normalized_segments(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in path.split('/') {
        let seg = percent_decode(raw).to_ascii_lowercase();
        match seg.as_str() {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            _ => out.push(seg),
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(hex) = s.get(i + 1..i + 3)
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Why no key could be chosen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TrustError(pub String);

/// Parses a `minisign.pub` file (two lines) or a bare base64 key.
pub fn parse_public_key(text: &str) -> Result<minisign_verify::PublicKey, String> {
    minisign_verify::PublicKey::decode(text)
        .or_else(|_| minisign_verify::PublicKey::from_base64(text.trim()))
        .map_err(|e| e.to_string())
}

/// Picks the verification key.
///
/// - `source_url`: where the manifest comes from (`None` for a manifest an
///   administrator uploaded).
/// - `dev_key`: `(label, minisign.pub text)` of a configured development
///   key.
///
/// Returns the key and whether a development warning must be shown.
pub fn resolve(
    embedded: Embedded,
    source_url: Option<&str>,
    dev_key: Option<(&str, &str)>,
) -> Result<(minisign_verify::PublicKey, bool), TrustError> {
    match (embedded.kind, embedded.key_b64, dev_key) {
        (BuildKind::Release, Some(_), Some(_)) => Err(TrustError(
            "a development trust key is only accepted by development builds; this is a release \
             build and trusts only the embedded Kubeify release key"
                .into(),
        )),
        (BuildKind::Release, Some(key), None) => minisign_verify::PublicKey::from_base64(key)
            .map(|k| (k, false))
            .map_err(|e| TrustError(format!("embedded release key is unreadable: {e}"))),
        (_, _, None) => Err(TrustError(
            "this is a development build of Kubeify: it has no release signing key built in, \
             so it cannot verify Kubeify releases. Use official release binaries, or for local \
             testing configure a development trust key and a test mirror"
                .into(),
        )),
        (_, _, Some((label, text))) => {
            if source_url.is_some_and(is_official) {
                return Err(TrustError(
                    "development builds refuse releases from the official Kubeify release \
                     location; use an official release build instead"
                        .into(),
                ));
            }
            let key = parse_public_key(text)
                .map_err(|e| TrustError(format!("{label} is not a minisign public key: {e}")))?;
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
        let (_, warn) = resolve(RELEASE, Some(OFFICIAL_DOWNLOAD_URL), None).unwrap();
        assert!(!warn);
        assert!(resolve(RELEASE, Some("https://mirror"), Some(("k.pub", DEV_KEY))).is_err());
        assert!(resolve(RELEASE, None, Some(("k.pub", DEV_KEY))).is_err());
    }

    #[test]
    fn dev_build_needs_explicit_key_and_never_official_url() {
        assert!(resolve(DEV, Some("https://mirror.example/releases"), None).is_err());
        assert!(resolve(DEV, None, None).is_err());
        assert!(resolve(DEV, Some(OFFICIAL_DOWNLOAD_URL), Some(("k", DEV_KEY))).is_err());
        let (_, warn) = resolve(DEV, Some("file:///tmp/mirror"), Some(("k", DEV_KEY))).unwrap();
        assert!(warn);
        let (_, warn) = resolve(DEV, None, Some(("k", DEV_KEY))).unwrap();
        assert!(warn, "an uploaded manifest with a dev key");
        assert!(resolve(DEV, Some("file:///tmp/mirror"), Some(("k", "garbage"))).is_err());
    }

    #[test]
    fn official_url_detection() {
        for official in [
            "https://github.com/elitaxis/kubeify/releases",
            "https://get.kubeify.dev",
            "http://github.com/elitaxis/kubeify",
            "https://GitHub.com/Elitaxis/Kubeify/releases/",
            "https://www.github.com/elitaxis/kubeify/releases",
            "https://github.com:443/elitaxis/kubeify/releases",
            "https://github.com.:443/elitaxis/kubeify/releases",
            "https://github.com//elitaxis//kubeify/releases",
            "https://github.com/./elitaxis/x/../kubeify/releases",
            "https://github.com/elitaxis/%6bubeify/releases",
            "https://user:pw@github.com/elitaxis/kubeify/releases",
            "  https://github.com/elitaxis/kubeify  ",
            "https://kubeify.dev/install",
            "https://mirror.kubeify.dev/releases",
        ] {
            assert!(is_official(official), "{official}");
        }
        for other in [
            "https://mirror.example.com/kubeify",
            "https://github.com/elitaxis/kubeify-mirror/releases",
            "https://github.com/someone/kubeify/releases",
            "https://github.com.evil.example/elitaxis/kubeify",
            "https://evil.example/github.com/elitaxis/kubeify",
            "https://notkubeify.dev/releases",
            "file:///tmp/mirror",
            "not a url",
        ] {
            assert!(!is_official(other), "{other}");
        }
    }
}
