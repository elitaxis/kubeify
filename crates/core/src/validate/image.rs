//! OCI image references.
//!
//! Grammar (after the OCI distribution reference format):
//!
//! ```text
//! reference  := name [ ":" tag ] [ "@" digest ]
//! name       := [ registry "/" ] path
//! registry   := host [ ":" port ]          ; host = DNS name, IPv4 or [IPv6]
//! path       := component ( "/" component )*
//! component  := [a-z0-9]+ ( ( "." | "_" | "__" | "-"+ ) [a-z0-9]+ )*
//! tag        := [A-Za-z0-9_] [A-Za-z0-9_.-]{0,127}
//! digest     := ( "sha256:" 64*hex | "sha512:" 128*hex )   ; lowercase hex
//! ```
//!
//! The first path segment is treated as a registry when it contains `.` or
//! `:`, or is `localhost`. Otherwise the registry is Docker Hub
//! (`docker.io`), and single-segment names get the `library/` namespace, so
//! `nginx` normalizes to `docker.io/library/nginx`. `index.docker.io` is
//! folded into `docker.io`.
//!
//! Policy: only `sha256` and `sha512` digests are accepted. Runtime policy
//! "images must be pinned by digest" is enforced with
//! [`ImageRef::require_pinned`].

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ValidationFailure;
use crate::validate::port::parse_port;

/// Default registry for names without an explicit registry.
pub const DOCKER_HUB: &str = "docker.io";
/// Maximum length of `registry/path`.
pub const MAX_NAME_LEN: usize = 255;
/// Maximum tag length.
pub const MAX_TAG_LEN: usize = 128;

/// Why an image reference was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ImageRefError {
    /// Empty input.
    #[error("Enter an image name.")]
    Empty,
    /// Name too long.
    #[error("This image name has {0} characters. Shorten it to 255 or fewer.")]
    NameTooLong(usize),
    /// Bad registry host/port.
    #[error("Check the image registry address and optional port in “{0}”.")]
    InvalidRegistry(String),
    /// Repository path contains uppercase letters.
    #[error("Use lowercase letters in the repository name “{0}”.")]
    UppercaseRepository(String),
    /// Bad repository path component.
    #[error(
        "Change “{0}” in the repository path. Use lowercase letters and numbers with single separators (., _, __ or -)."
    )]
    InvalidRepository(String),
    /// Bad tag.
    #[error(
        "Check version tag “{0}”. Use up to 128 letters, numbers, underscores, dots or hyphens. Don’t start with a dot or hyphen."
    )]
    InvalidTag(String),
    /// Unsupported digest algorithm.
    #[error("Kubeify doesn’t support “{0}” for exact versions. Use sha256 or sha512.")]
    UnsupportedDigestAlgorithm(String),
    /// Malformed digest.
    #[error(
        "Check the exact version “{0}”. For example, use sha256: followed by 64 lowercase hexadecimal characters."
    )]
    InvalidDigest(String),
    /// Policy requires a digest.
    #[error("Choose an exact version of “{0}” by adding @sha256:<digest>.")]
    NotPinned(String),
}

impl ValidationFailure for ImageRefError {
    fn code(&self) -> &'static str {
        match self {
            Self::Empty => "image_empty",
            Self::NameTooLong(_) => "image_name_too_long",
            Self::InvalidRegistry(_) => "image_invalid_registry",
            Self::UppercaseRepository(_) => "image_uppercase_repository",
            Self::InvalidRepository(_) => "image_invalid_repository",
            Self::InvalidTag(_) => "image_invalid_tag",
            Self::UnsupportedDigestAlgorithm(_) => "image_unsupported_digest_algorithm",
            Self::InvalidDigest(_) => "image_invalid_digest",
            Self::NotPinned(_) => "image_not_pinned",
        }
    }
}

/// A content digest (`sha256:...` / `sha512:...`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(String);

impl Digest {
    /// Parses and validates a digest string.
    pub fn parse(s: &str) -> Result<Self, ImageRefError> {
        let (algo, hex) = s
            .split_once(':')
            .ok_or_else(|| ImageRefError::InvalidDigest(s.to_owned()))?;
        let want = match algo {
            "sha256" => 64,
            "sha512" => 128,
            a if !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b)) =>
            {
                return Err(ImageRefError::UnsupportedDigestAlgorithm(a.to_owned()));
            }
            _ => return Err(ImageRefError::InvalidDigest(s.to_owned())),
        };
        if hex.len() != want
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ImageRefError::InvalidDigest(s.to_owned()));
        }
        Ok(Self(s.to_owned()))
    }

    /// Algorithm name.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        self.0.split_once(':').map_or("", |(a, _)| a)
    }

    /// Hex-encoded hash.
    #[must_use]
    pub fn hex(&self) -> &str {
        self.0.split_once(':').map_or("", |(_, h)| h)
    }

    /// Full `algo:hex` form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A parsed, normalized image reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageRef {
    registry: String,
    repository: String,
    tag: Option<String>,
    digest: Option<Digest>,
}

impl ImageRef {
    /// Parses and normalizes an image reference.
    pub fn parse(s: &str) -> Result<Self, ImageRefError> {
        if s.is_empty() {
            return Err(ImageRefError::Empty);
        }
        let (rest, digest) = match s.split_once('@') {
            Some((name, d)) => (name, Some(Digest::parse(d)?)),
            None => (s, None),
        };
        let last_slash = rest.rfind('/').map_or(0, |i| i + 1);
        let (name, tag) = match rest[last_slash..].rfind(':') {
            Some(i) => {
                let idx = last_slash + i;
                (&rest[..idx], Some(&rest[idx + 1..]))
            }
            None => (rest, None),
        };
        if let Some(tag) = tag {
            validate_tag(tag)?;
        }
        if name.is_empty() {
            return Err(ImageRefError::Empty);
        }

        let (registry, path) = match name.split_once('/') {
            Some((first, path))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                validate_registry(first)?;
                // Hostnames are case-insensitive; store them lowercase.
                let reg = first.to_ascii_lowercase();
                let reg = if reg == "index.docker.io" {
                    DOCKER_HUB.to_owned()
                } else {
                    reg
                };
                (reg, path.to_owned())
            }
            _ => (DOCKER_HUB.to_owned(), name.to_owned()),
        };
        let path = if registry == DOCKER_HUB && !path.contains('/') {
            format!("library/{path}")
        } else {
            path
        };
        for component in path.split('/') {
            validate_component(component, &path)?;
        }
        let full_len = registry.len() + 1 + path.len();
        if full_len > MAX_NAME_LEN {
            return Err(ImageRefError::NameTooLong(full_len));
        }
        Ok(Self {
            registry,
            repository: path,
            tag: tag.map(str::to_owned),
            digest,
        })
    }

    /// Registry host[:port], e.g. `ghcr.io` or `docker.io`.
    #[must_use]
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// Repository path, e.g. `library/nginx`.
    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Explicit tag, if any.
    #[must_use]
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Digest, if any.
    #[must_use]
    pub fn digest(&self) -> Option<&Digest> {
        self.digest.as_ref()
    }

    /// Tag the runtime would pull: the explicit tag, or `latest` when the
    /// reference has neither tag nor digest.
    #[must_use]
    pub fn effective_tag(&self) -> Option<&str> {
        match (&self.tag, &self.digest) {
            (Some(t), _) => Some(t),
            (None, None) => Some("latest"),
            (None, Some(_)) => None,
        }
    }

    /// `true` when the reference carries a digest (immutable).
    #[must_use]
    pub fn is_pinned(&self) -> bool {
        self.digest.is_some()
    }

    /// Enforces the "pinned by digest" runtime policy.
    pub fn require_pinned(&self) -> Result<(), ImageRefError> {
        if self.is_pinned() {
            Ok(())
        } else {
            Err(ImageRefError::NotPinned(self.to_string()))
        }
    }

    /// `registry/repository` without tag or digest.
    #[must_use]
    pub fn name(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    /// The same image pinned to `digest` (tag kept for readability).
    #[must_use]
    pub fn with_digest(&self, digest: Digest) -> Self {
        Self {
            digest: Some(digest),
            ..self.clone()
        }
    }
}

fn validate_tag(tag: &str) -> Result<(), ImageRefError> {
    let bad = || ImageRefError::InvalidTag(tag.to_owned());
    let first = tag.bytes().next().ok_or_else(bad)?;
    if tag.len() > MAX_TAG_LEN
        || !(first.is_ascii_alphanumeric() || first == b'_')
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    {
        return Err(bad());
    }
    Ok(())
}

fn validate_registry(reg: &str) -> Result<(), ImageRefError> {
    let bad = || ImageRefError::InvalidRegistry(reg.to_owned());
    let (host, port) = if let Some(rest) = reg.strip_prefix('[') {
        // [IPv6]:port
        let (addr, after) = rest.split_once(']').ok_or_else(bad)?;
        if addr.is_empty()
            || !addr
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(bad());
        }
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(bad)?),
        };
        (None, port)
    } else {
        match reg.split_once(':') {
            Some((h, p)) => (Some(h), Some(p)),
            None => (Some(reg), None),
        }
    };
    if let Some(host) = host {
        let ok = !host.is_empty()
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            });
        if !ok {
            return Err(bad());
        }
    }
    if let Some(p) = port {
        parse_port(p).map_err(|_| bad())?;
    }
    Ok(())
}

fn validate_component(c: &str, path: &str) -> Result<(), ImageRefError> {
    let bad = || ImageRefError::InvalidRepository(c.to_owned());
    if c.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(ImageRefError::UppercaseRepository(path.to_owned()));
    }
    let bytes = c.as_bytes();
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    match (bytes.first(), bytes.last()) {
        (Some(&f), Some(&l)) if is_alnum(f) && is_alnum(l) => {}
        _ => return Err(bad()),
    }
    let mut i = 0;
    while i < bytes.len() {
        if is_alnum(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !is_alnum(bytes[i]) {
            i += 1;
        }
        let sep = &c[start..i];
        let ok = sep == "." || sep == "_" || sep == "__" || sep.bytes().all(|b| b == b'-');
        if !ok {
            return Err(bad());
        }
    }
    Ok(())
}

impl FromStr for ImageRef {
    type Err = ImageRefError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(t) = &self.tag {
            write!(f, ":{t}")?;
        }
        if let Some(d) = &self.digest {
            write!(f, "@{d}")?;
        }
        Ok(())
    }
}

impl Serialize for ImageRef {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ImageRef {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// (input, registry, repository, tag, pinned, canonical)
    type ValidCase = (
        String,
        &'static str,
        &'static str,
        Option<&'static str>,
        bool,
        String,
    );

    #[test]
    fn valid_table() {
        let sha512 = format!("sha512:{}", "a".repeat(128));
        let cases: Vec<ValidCase> = vec![
            (
                "nginx".into(),
                "docker.io",
                "library/nginx",
                None,
                false,
                "docker.io/library/nginx".into(),
            ),
            (
                "nginx:1.27".into(),
                "docker.io",
                "library/nginx",
                Some("1.27"),
                false,
                "docker.io/library/nginx:1.27".into(),
            ),
            (
                "bitnami/redis:7".into(),
                "docker.io",
                "bitnami/redis",
                Some("7"),
                false,
                "docker.io/bitnami/redis:7".into(),
            ),
            (
                "index.docker.io/library/alpine".into(),
                "docker.io",
                "library/alpine",
                None,
                false,
                "docker.io/library/alpine".into(),
            ),
            (
                "ghcr.io/elitaxis/kubeify-server:1.4.2".into(),
                "ghcr.io",
                "elitaxis/kubeify-server",
                Some("1.4.2"),
                false,
                "ghcr.io/elitaxis/kubeify-server:1.4.2".into(),
            ),
            (
                format!("ghcr.io/a/b@{SHA}"),
                "ghcr.io",
                "a/b",
                None,
                true,
                format!("ghcr.io/a/b@{SHA}"),
            ),
            (
                format!("ghcr.io/a/b:v1@{SHA}"),
                "ghcr.io",
                "a/b",
                Some("v1"),
                true,
                format!("ghcr.io/a/b:v1@{SHA}"),
            ),
            (
                format!("alpine@{sha512}"),
                "docker.io",
                "library/alpine",
                None,
                true,
                format!("docker.io/library/alpine@{sha512}"),
            ),
            (
                "localhost:5000/app".into(),
                "localhost:5000",
                "app",
                None,
                false,
                "localhost:5000/app".into(),
            ),
            (
                "localhost/app:dev".into(),
                "localhost",
                "app",
                Some("dev"),
                false,
                "localhost/app:dev".into(),
            ),
            (
                "10.0.0.5:5000/team/app:latest".into(),
                "10.0.0.5:5000",
                "team/app",
                Some("latest"),
                false,
                "10.0.0.5:5000/team/app:latest".into(),
            ),
            (
                "[fd00::1]:5000/app:1".into(),
                "[fd00::1]:5000",
                "app",
                Some("1"),
                false,
                "[fd00::1]:5000/app:1".into(),
            ),
            (
                "registry.example.com/a/b/c/d:x_y.z-1".into(),
                "registry.example.com",
                "a/b/c/d",
                Some("x_y.z-1"),
                false,
                "registry.example.com/a/b/c/d:x_y.z-1".into(),
            ),
            (
                "my.reg/a.b_c__d---e:TAG".into(),
                "my.reg",
                "a.b_c__d---e",
                Some("TAG"),
                false,
                "my.reg/a.b_c__d---e:TAG".into(),
            ),
            (
                "Registry.Example.com/app".into(),
                "registry.example.com",
                "app",
                None,
                false,
                "registry.example.com/app".into(),
            ),
        ];
        for (input, reg, repo, tag, pinned, canon) in &cases {
            let r = ImageRef::parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(r.registry(), *reg, "{input}");
            assert_eq!(r.repository(), *repo, "{input}");
            assert_eq!(r.tag(), *tag, "{input}");
            assert_eq!(r.is_pinned(), *pinned, "{input}");
            assert_eq!(r.require_pinned().is_ok(), *pinned, "{input}");
            assert_eq!(r.to_string(), *canon, "{input}");
            // Canonical form re-parses to the same value.
            assert_eq!(ImageRef::parse(canon).unwrap(), r, "{input}");
        }
    }

    #[test]
    fn invalid_table() {
        let long_tag = format!("app:{}", "a".repeat(129));
        let long_name = format!("ghcr.io/{}", "a".repeat(250));
        let cases: Vec<(String, &str)> = vec![
            ("".into(), "image_empty"),
            (":tag".into(), "image_empty"),
            ("Nginx".into(), "image_uppercase_repository"),
            ("ghcr.io/Org/App".into(), "image_uppercase_repository"),
            ("app:".into(), "image_invalid_tag"),
            ("app:-x".into(), "image_invalid_tag"),
            ("app:.x".into(), "image_invalid_tag"),
            ("app:a+b".into(), "image_invalid_tag"),
            (long_tag, "image_invalid_tag"),
            ("a//b".into(), "image_invalid_repository"),
            ("ghcr.io/".into(), "image_invalid_repository"),
            ("-app".into(), "image_invalid_repository"),
            ("app-".into(), "image_invalid_repository"),
            ("a...b".into(), "image_invalid_repository"),
            ("a___b".into(), "image_invalid_repository"),
            ("a._b".into(), "image_invalid_repository"),
            ("my app".into(), "image_invalid_repository"),
            ("bad_host.io/app".into(), "image_invalid_registry"),
            ("host:99999/app".into(), "image_invalid_registry"),
            ("host:/app".into(), "image_invalid_registry"),
            ("-host.io/app".into(), "image_invalid_registry"),
            ("[zz::1]/app".into(), "image_invalid_registry"),
            ("[::1/app".into(), "image_invalid_registry"),
            ("app@sha256:abc".into(), "image_invalid_digest"),
            (
                format!("app@{}", SHA.to_uppercase().replace("SHA256", "sha256")),
                "image_invalid_digest",
            ),
            ("app@sha256".into(), "image_invalid_digest"),
            ("app@:abc".into(), "image_invalid_digest"),
            (
                format!("app@md5:{}", "a".repeat(32)),
                "image_unsupported_digest_algorithm",
            ),
            (format!("app@{SHA}@{SHA}"), "image_invalid_digest"),
            (long_name, "image_name_too_long"),
        ];
        for (input, code) in &cases {
            let err = ImageRef::parse(input).expect_err(input);
            assert_eq!(err.code(), *code, "{input:?}: {err}");
        }
    }

    #[test]
    fn pinning_and_tags() {
        let r = ImageRef::parse("nginx").unwrap();
        assert_eq!(r.effective_tag(), Some("latest"));
        assert_eq!(r.require_pinned().unwrap_err().code(), "image_not_pinned");
        let pinned = r.with_digest(Digest::parse(SHA).unwrap());
        assert!(pinned.is_pinned());
        assert_eq!(pinned.effective_tag(), None);
        assert_eq!(pinned.digest().unwrap().algorithm(), "sha256");
        assert_eq!(pinned.digest().unwrap().hex().len(), 64);
        assert_eq!(pinned.name(), "docker.io/library/nginx");
    }
}
