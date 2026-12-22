//! The signed release manifest (`manifest.json` + `manifest.json.minisig`).
//!
//! Produced by `cargo xtask release-manifest`, signed with minisign in the
//! release workflow (decision D6) and verified by the CLI, the agent and the
//! self-updater in `kubeify-server` with a public key embedded at build time.
//!
//! The manifest pins every container image **by digest**; Kubeify never runs
//! a moving tag.
//!
//! Fields added after schema 1 shipped (`migrations`, `release_notes_url`)
//! are optional with `serde(default)`, so older binaries still parse newer
//! manifests (they ignore unknown fields) and newer binaries parse older
//! ones.

use std::collections::BTreeMap;
use std::fmt;

use semver::Version;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Current manifest schema version.
pub const SCHEMA_VERSION: u32 = 1;
/// File name of the manifest in a release.
pub const MANIFEST_FILE: &str = "manifest.json";
/// File name of the manifest's minisign signature.
pub const SIGNATURE_FILE: &str = "manifest.json.minisig";
/// Upper bound for manifest/signature downloads.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Control-plane images built by Kubeify.
pub const IMAGE_SERVER: &str = "server";
/// Dashboard image of releases up to 1.1. Later releases serve the
/// dashboard from the server image and repeat that image here, because 1.1
/// and older refuse a manifest without it.
pub const IMAGE_WEB: &str = "web";
/// Bundled Postgres image (third party, pinned).
pub const DEP_POSTGRES: &str = "postgres";
/// Traefik image (third party, pinned).
pub const DEP_TRAEFIK: &str = "traefik";

/// Release channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    /// Plain `X.Y.Z` releases.
    Stable,
    /// `-alpha`, `-beta` and `-rc` pre-releases.
    Beta,
}

impl Channel {
    /// Channel implied by a version: any pre-release is `beta`.
    #[must_use]
    pub fn for_version(version: &Version) -> Self {
        if version.pre.is_empty() {
            Self::Stable
        } else {
            Self::Beta
        }
    }
}

impl Channel {
    /// `stable` / `beta`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }

    /// Parses `stable` / `beta`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "stable" => Some(Self::Stable),
            "beta" => Some(Self::Beta),
            _ => None,
        }
    }

    /// Whether a release on `release` is offered to an install that follows
    /// `self`: the beta channel also gets stable releases.
    #[must_use]
    pub fn offers(self, release: Self) -> bool {
        self == Self::Beta || release == Self::Stable
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        })
    }
}

/// One downloadable release file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// Download URL (GitHub Releases).
    pub url: String,
    /// Lowercase hex SHA-256 of the file.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
}

/// A container image pinned by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRef {
    /// Fully qualified repository, including the registry host
    /// (`ghcr.io/elitaxis/kubeify-server`, `docker.io/library/postgres`).
    pub repository: String,
    /// The human tag this digest was published under (informational only).
    pub tag: String,
    /// `sha256:<64 hex>` manifest-list (index) digest.
    pub digest: String,
}

impl ImageRef {
    /// `repository@digest`, the only form Kubeify ever runs.
    #[must_use]
    pub fn pinned(&self) -> String {
        format!("{}@{}", self.repository, self.digest)
    }

    /// Registry host of [`Self::repository`] (`docker.io` when implicit).
    #[must_use]
    pub fn registry(&self) -> &str {
        split_registry(&self.repository).0
    }

    /// Rewrites the registry host for a mirror, keeping the path and digest.
    ///
    /// `mirror` may include a path prefix (`registry.local:5000/kubeify`).
    /// The digest is unchanged, so a mirror cannot substitute content.
    #[must_use]
    pub fn with_registry(&self, mirror: &str) -> Self {
        let (_, path) = split_registry(&self.repository);
        Self {
            repository: format!("{}/{}", mirror.trim_end_matches('/'), path),
            tag: self.tag.clone(),
            digest: self.digest.clone(),
        }
    }

    fn validate(&self, what: &str) -> Result<(), ManifestError> {
        let repo_ok = !self.repository.is_empty()
            && self
                .repository
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-/:".contains(c))
            && !self.repository.starts_with('/')
            && !self.repository.ends_with('/');
        if !repo_ok {
            return Err(ManifestError::Invalid(format!(
                "image {what}: invalid repository '{}'",
                self.repository
            )));
        }
        if !is_sha256_digest(&self.digest) {
            return Err(ManifestError::Invalid(format!(
                "Check the exact version for {what}. Replace “{}” with sha256: followed by 64 hexadecimal characters.",
                self.digest
            )));
        }
        Ok(())
    }
}

/// Splits `host[:port]/path` into registry and path, defaulting to Docker Hub.
fn split_registry(repository: &str) -> (&str, String) {
    match repository.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first, rest.to_owned())
        }
        Some(_) => ("docker.io", repository.to_owned()),
        None => ("docker.io", format!("library/{repository}")),
    }
}

/// `sha256:` followed by 64 lowercase hex characters.
#[must_use]
pub fn is_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// When a migration may run during a rolling update (`docs/migrations.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MigrationPhase {
    /// Backward compatible: runs before any instance is replaced, while
    /// instances of the previous release keep serving (the default).
    Expand,
    /// Removes what the previous release still uses: runs only after every
    /// control-plane instance runs the new release (the point of no return
    /// for a rollback).
    Contract,
}

impl MigrationPhase {
    /// `expand` / `contract`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expand => "expand",
            Self::Contract => "contract",
        }
    }
}

/// The marker that makes a migration a contract migration. It goes in the
/// leading comment block of the SQL file (after `-- no-transaction` when the
/// file has one), on a line of its own.
pub const CONTRACT_MARKER: &str = "-- kubeify:phase=contract";
/// Explicit marker for an expand migration (optional; expand is the default).
pub const EXPAND_MARKER: &str = "-- kubeify:phase=expand";

/// The phase of a migration from its SQL: the `-- kubeify:phase=…` line in
/// the leading comment block. No marker means expand. An unknown phase or
/// a marker after the first statement is an error, so a typo can never turn
/// a contract migration into an expand one silently.
pub fn migration_phase(sql: &str) -> Result<MigrationPhase, String> {
    let mut found = None;
    let mut in_header = true;
    for line in sql.lines() {
        let t = line.trim();
        let is_comment = t.starts_with("--");
        if !t.is_empty() && !is_comment {
            in_header = false;
        }
        let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        let Some(value) = compact.strip_prefix("--kubeify:phase=") else {
            // A per-statement review note (`docs/migrations.md`); allowed
            // anywhere, it does not change the phase.
            if compact.starts_with("--kubeify:expand-safe:") {
                continue;
            }
            if compact.starts_with("--kubeify:") {
                return Err(format!("unknown Kubeify migration directive '{t}'"));
            }
            continue;
        };
        if !in_header {
            return Err(format!(
                "'{t}' must be in the leading comment block, before the first statement"
            ));
        }
        let phase = match value {
            "expand" => MigrationPhase::Expand,
            "contract" => MigrationPhase::Contract,
            other => {
                return Err(format!(
                    "unknown migration phase '{other}' (expand or contract)"
                ));
            }
        };
        if found.is_some_and(|f| f != phase) {
            return Err("conflicting migration phase markers".into());
        }
        found = Some(phase);
    }
    Ok(found.unwrap_or(MigrationPhase::Expand))
}

/// One database migration shipped by a release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationInfo {
    /// Version (the file's timestamp prefix).
    pub version: i64,
    /// Description (the file name after the version, without `.sql`).
    pub description: String,
    /// When it runs.
    pub phase: MigrationPhase,
}

/// The release manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Schema version ([`SCHEMA_VERSION`]).
    pub schema: u32,
    /// Release version.
    pub version: Version,
    /// Release channel.
    pub channel: Channel,
    /// Release timestamp (UTC, RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub released_at: OffsetDateTime,
    /// Oldest installed version that may upgrade directly to this one.
    pub min_compatible_version: Version,
    /// Source commit.
    pub git_commit: String,
    /// Binaries: name (`kubeify`, `kubeify-server`, `kubeify-agent`) → target
    /// triple → artifact.
    pub binaries: BTreeMap<String, BTreeMap<String, Artifact>>,
    /// Kubeify images: `server`, `web`.
    pub images: BTreeMap<String, ImageRef>,
    /// Third-party images the control plane runs: `postgres`, `traefik`.
    pub dependencies: BTreeMap<String, ImageRef>,
    /// Every database migration the release's `kubeify-server` embeds, with
    /// its phase (self-update plans show what will run). Empty in manifests
    /// written before Phase 8.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub migrations: Vec<MigrationInfo>,
    /// Release notes. Default: the GitHub release page of the version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<String>,
}

impl Manifest {
    /// Parses and validates manifest JSON (without signature checks).
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|e| ManifestError::Invalid(format!("not a valid manifest: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Structural checks every consumer relies on.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema != SCHEMA_VERSION {
            return Err(ManifestError::Invalid(format!(
                "unsupported manifest schema {} (this kubeify understands {SCHEMA_VERSION}); \
                 use a newer kubeify binary",
                self.schema
            )));
        }
        if self.channel != Channel::for_version(&self.version) {
            return Err(ManifestError::Invalid(format!(
                "channel '{}' does not match version {}",
                self.channel, self.version
            )));
        }
        if self.min_compatible_version > self.version {
            return Err(ManifestError::Invalid(
                "min_compatible_version is newer than the release itself".into(),
            ));
        }
        for name in [IMAGE_SERVER, IMAGE_WEB] {
            self.image(name)?.validate(name)?;
        }
        for name in [DEP_POSTGRES, DEP_TRAEFIK] {
            self.dependency(name)?.validate(name)?;
        }
        if let Some(url) = &self.release_notes_url
            && !url.starts_with("https://")
        {
            return Err(ManifestError::Invalid(
                "release_notes_url must be an https:// URL".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for m in &self.migrations {
            if m.version <= 0 || !seen.insert(m.version) {
                return Err(ManifestError::Invalid(format!(
                    "migration {} is listed twice or has an invalid version",
                    m.version
                )));
            }
        }
        for (name, targets) in &self.binaries {
            for (target, a) in targets {
                let hex_ok = a.sha256.len() == 64
                    && a.sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                if !hex_ok || !a.url.starts_with("https://") {
                    return Err(ManifestError::Invalid(format!(
                        "binary {name} for {target}: bad url or sha256"
                    )));
                }
            }
        }
        Ok(())
    }

    /// The binary `name` for `target`, if the release ships it.
    #[must_use]
    pub fn binary(&self, name: &str, target: &str) -> Option<&Artifact> {
        self.binaries.get(name).and_then(|t| t.get(target))
    }

    /// Where to read about this release.
    #[must_use]
    pub fn notes_url(&self) -> String {
        self.release_notes_url.clone().unwrap_or_else(|| {
            format!(
                "https://github.com/elitaxis/kubeify/releases/tag/v{}",
                self.version
            )
        })
    }

    /// Migrations of `phase` not in `applied`, in version order.
    #[must_use]
    pub fn pending_migrations(
        &self,
        applied: &std::collections::BTreeSet<i64>,
        phase: MigrationPhase,
    ) -> Vec<&MigrationInfo> {
        let mut out: Vec<_> = self
            .migrations
            .iter()
            .filter(|m| m.phase == phase && !applied.contains(&m.version))
            .collect();
        out.sort_by_key(|m| m.version);
        out
    }

    /// A Kubeify image by component name.
    pub fn image(&self, name: &str) -> Result<&ImageRef, ManifestError> {
        self.images
            .get(name)
            .ok_or_else(|| ManifestError::Invalid(format!("missing image '{name}'")))
    }

    /// A third-party image by name.
    pub fn dependency(&self, name: &str) -> Result<&ImageRef, ManifestError> {
        self.dependencies
            .get(name)
            .ok_or_else(|| ManifestError::Invalid(format!("missing dependency image '{name}'")))
    }

    /// The trusted comment the release workflow puts in the signature. Binding
    /// version and channel into the signed comment lets a verifier reject a
    /// signature that was moved between releases.
    #[must_use]
    pub fn trusted_comment(version: &Version, channel: Channel) -> String {
        format!("kubeify-release-manifest version={version} channel={channel}")
    }
}

/// Manifest verification failures.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// The signature file could not be parsed.
    #[error("the manifest signature is malformed: {0}")]
    BadSignature(String),
    /// The signature does not verify with the trusted key.
    #[error(
        "the release manifest signature is INVALID for the trusted Kubeify release key ({0}). \
         The download may have been tampered with, or the mirror serves files from a \
         different release. Nothing was installed."
    )]
    SignatureMismatch(String),
    /// The manifest is structurally invalid.
    #[error("the release manifest is invalid: {0}")]
    Invalid(String),
    /// The signed manifest is for a different version than requested.
    #[error("the signed manifest is for version {found}, expected {expected}")]
    WrongVersion {
        /// Version the caller asked for.
        expected: Version,
        /// Version in the manifest.
        found: Version,
    },
}

/// Verifies `bytes` against `signature` with `key`, then parses and validates
/// the manifest and checks the signed trusted comment and (optionally) version.
pub fn verify(
    bytes: &[u8],
    signature: &str,
    key: &minisign_verify::PublicKey,
    expected_version: Option<&Version>,
) -> Result<Manifest, ManifestError> {
    let sig = minisign_verify::Signature::decode(signature)
        .map_err(|e| ManifestError::BadSignature(e.to_string()))?;
    // Only prehashed (non-legacy) signatures are accepted.
    key.verify(bytes, &sig, false)
        .map_err(|e| ManifestError::SignatureMismatch(e.to_string()))?;
    let manifest = Manifest::parse(bytes)?;
    let expected_comment = Manifest::trusted_comment(&manifest.version, manifest.channel);
    if sig.trusted_comment() != expected_comment {
        return Err(ManifestError::Invalid(format!(
            "signed comment '{}' does not match the manifest ('{expected_comment}')",
            sig.trusted_comment()
        )));
    }
    if let Some(expected) = expected_version
        && *expected != manifest.version
    {
        return Err(ManifestError::WrongVersion {
            expected: expected.clone(),
            found: manifest.version.clone(),
        });
    }
    Ok(manifest)
}

/// File name of a channel pointer in a release source:
/// `<base>/download/channel/<channel>.json`.
#[must_use]
pub fn channel_pointer_file(channel: Channel) -> String {
    format!("{}.json", channel.as_str())
}

/// The newest release on a channel. **Not signed**: it only says which
/// signed manifest to fetch next. A source that lies can at worst hide a
/// release (freeze); it cannot make Kubeify install anything the release
/// key did not sign, nor an older version (updates only move forward).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPointer {
    /// Pointer schema (1).
    pub schema: u32,
    /// Channel.
    pub channel: Channel,
    /// Newest version on it.
    pub version: Version,
}

impl ChannelPointer {
    /// Parses and checks a pointer for `channel`.
    pub fn parse(bytes: &[u8], channel: Channel) -> Result<Self, ManifestError> {
        let p: Self = serde_json::from_slice(bytes)
            .map_err(|e| ManifestError::Invalid(format!("not a valid channel pointer: {e}")))?;
        if p.schema != 1 {
            return Err(ManifestError::Invalid(format!(
                "unsupported channel pointer schema {}",
                p.schema
            )));
        }
        if p.channel != channel || Channel::for_version(&p.version) != channel {
            return Err(ManifestError::Invalid(format!(
                "the {channel} channel pointer names {} ({})",
                p.version, p.channel
            )));
        }
        Ok(p)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const D1: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    pub(crate) const D2: &str =
        "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    pub(crate) fn sample(version: &str) -> Manifest {
        let version: Version = version.parse().unwrap();
        let img = |repo: &str, digest: &str| ImageRef {
            repository: repo.into(),
            tag: version.to_string(),
            digest: digest.into(),
        };
        Manifest {
            schema: SCHEMA_VERSION,
            channel: Channel::for_version(&version),
            min_compatible_version: "0.1.0".parse().unwrap(),
            released_at: OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap(),
            git_commit: "abc".into(),
            binaries: BTreeMap::from([(
                "kubeify".into(),
                BTreeMap::from([(
                    "x86_64-unknown-linux-musl".into(),
                    Artifact {
                        url: "https://example.com/kubeify".into(),
                        sha256: "a".repeat(64),
                        size: 1,
                    },
                )]),
            )]),
            images: BTreeMap::from([
                (
                    IMAGE_SERVER.into(),
                    img("ghcr.io/elitaxis/kubeify-server", D1),
                ),
                (IMAGE_WEB.into(), img("ghcr.io/elitaxis/kubeify-web", D2)),
            ]),
            dependencies: BTreeMap::from([
                (DEP_POSTGRES.into(), img("docker.io/library/postgres", D1)),
                (DEP_TRAEFIK.into(), img("docker.io/library/traefik", D2)),
            ]),
            migrations: Vec::new(),
            release_notes_url: None,
            version,
        }
    }

    pub(crate) struct TestKey {
        pub(crate) pk: minisign::PublicKey,
        sk: minisign::SecretKey,
    }

    impl TestKey {
        pub(crate) fn new() -> Self {
            let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
            Self {
                pk: kp.pk,
                sk: kp.sk,
            }
        }

        pub(crate) fn verifier(&self) -> minisign_verify::PublicKey {
            minisign_verify::PublicKey::from_base64(&self.pk.to_base64()).unwrap()
        }

        pub(crate) fn sign(&self, bytes: &[u8], comment: &str) -> String {
            minisign::sign(Some(&self.pk), &self.sk, bytes, Some(comment), None)
                .unwrap()
                .into_string()
        }

        pub(crate) fn sign_manifest(&self, m: &Manifest) -> (Vec<u8>, String) {
            let bytes = serde_json::to_vec_pretty(m).unwrap();
            let sig = self.sign(&bytes, &Manifest::trusted_comment(&m.version, m.channel));
            (bytes, sig)
        }
    }

    #[test]
    fn verifies_good_manifest() {
        let key = TestKey::new();
        let m = sample("1.2.3");
        let (bytes, sig) = key.sign_manifest(&m);
        let got = verify(
            &bytes,
            &sig,
            &key.verifier(),
            Some(&"1.2.3".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(got, m);
    }

    #[test]
    fn rejects_tampered_manifest() {
        let key = TestKey::new();
        let (mut bytes, sig) = key.sign_manifest(&sample("1.2.3"));
        let pos = bytes.iter().position(|b| *b == b'1').unwrap();
        bytes[pos] = b'9';
        let err = verify(&bytes, &sig, &key.verifier(), None).unwrap_err();
        assert!(matches!(err, ManifestError::SignatureMismatch(_)), "{err}");
    }

    #[test]
    fn rejects_other_key() {
        let key = TestKey::new();
        let other = TestKey::new();
        let (bytes, sig) = key.sign_manifest(&sample("1.2.3"));
        let err = verify(&bytes, &sig, &other.verifier(), None).unwrap_err();
        assert!(matches!(err, ManifestError::SignatureMismatch(_)), "{err}");
    }

    #[test]
    fn rejects_wrong_version_and_comment() {
        let key = TestKey::new();
        let m = sample("1.2.3");
        let (bytes, sig) = key.sign_manifest(&m);
        let err = verify(
            &bytes,
            &sig,
            &key.verifier(),
            Some(&"1.2.4".parse().unwrap()),
        );
        assert!(matches!(err, Err(ManifestError::WrongVersion { .. })));

        let bytes = serde_json::to_vec(&m).unwrap();
        let sig = key.sign(
            &bytes,
            "kubeify-release-manifest version=9.9.9 channel=stable",
        );
        assert!(matches!(
            verify(&bytes, &sig, &key.verifier(), None),
            Err(ManifestError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_garbage_signature() {
        let key = TestKey::new();
        let (bytes, _) = key.sign_manifest(&sample("1.0.0"));
        let err = verify(&bytes, "nope", &key.verifier(), None).unwrap_err();
        assert!(matches!(err, ManifestError::BadSignature(_)));
    }

    #[test]
    fn validation_catches_bad_fields() {
        let mut m = sample("1.0.0");
        m.images.get_mut(IMAGE_SERVER).unwrap().digest = "latest".into();
        assert!(m.validate().is_err());

        let mut m = sample("1.0.0-beta.1");
        assert!(m.validate().is_ok());
        m.channel = Channel::Stable;
        assert!(m.validate().is_err());

        let mut m = sample("1.0.0");
        m.dependencies.remove(DEP_TRAEFIK);
        assert!(m.validate().is_err());

        let mut m = sample("1.0.0");
        m.schema = 2;
        assert!(m.validate().is_err());
    }

    #[test]
    fn registry_rewrite_keeps_digest() {
        let r = ImageRef {
            repository: "ghcr.io/elitaxis/kubeify-server".into(),
            tag: "1.0.0".into(),
            digest: D1.into(),
        };
        assert_eq!(r.registry(), "ghcr.io");
        let m = r.with_registry("mirror.local:5000/cache/");
        assert_eq!(
            m.pinned(),
            format!("mirror.local:5000/cache/elitaxis/kubeify-server@{D1}")
        );

        let hub = ImageRef {
            repository: "postgres".into(),
            ..r.clone()
        };
        assert_eq!(hub.registry(), "docker.io");
        assert_eq!(
            hub.with_registry("m.example").repository,
            "m.example/library/postgres"
        );
        let hub = ImageRef {
            repository: "docker.io/library/traefik".into(),
            ..r
        };
        assert_eq!(
            hub.with_registry("m.example").repository,
            "m.example/library/traefik"
        );
    }

    #[test]
    fn channel_from_version() {
        assert_eq!(
            Channel::for_version(&"1.0.0".parse().unwrap()),
            Channel::Stable
        );
        assert_eq!(
            Channel::for_version(&"1.0.0-rc.1".parse().unwrap()),
            Channel::Beta
        );
    }

    #[test]
    fn migration_phase_markers() {
        assert_eq!(
            migration_phase("CREATE TABLE a (x int);").unwrap(),
            MigrationPhase::Expand
        );
        assert_eq!(
            migration_phase("-- kubeify:phase=contract\nALTER TABLE a DROP COLUMN x;").unwrap(),
            MigrationPhase::Contract
        );
        assert_eq!(
            migration_phase("-- no-transaction\n-- why\n--  kubeify:phase = contract\nDROP INDEX CONCURRENTLY x;")
                .unwrap(),
            MigrationPhase::Contract
        );
        assert_eq!(
            migration_phase("-- kubeify:phase=expand\nSELECT 1;").unwrap(),
            MigrationPhase::Expand
        );
        assert!(migration_phase("-- kubeify:phase=contrakt\nSELECT 1;").is_err());
        assert!(migration_phase("-- kubeify:fase=contract\nSELECT 1;").is_err());
        // The expand-safe review note is not a phase directive.
        assert_eq!(
            migration_phase(
                "CREATE TABLE a (x int);\n-- kubeify:expand-safe: backfills a column the old release ignores\nUPDATE a SET x = 1;"
            )
            .unwrap(),
            MigrationPhase::Expand
        );
        assert!(migration_phase("SELECT 1;\n-- kubeify:phase=contract\n").is_err());
        assert!(
            migration_phase("-- kubeify:phase=expand\n-- kubeify:phase=contract\nSELECT 1;")
                .is_err()
        );
    }

    #[test]
    fn pending_migrations_by_phase() {
        let mut m = sample("1.1.0");
        m.migrations = vec![
            MigrationInfo {
                version: 3,
                description: "c".into(),
                phase: MigrationPhase::Contract,
            },
            MigrationInfo {
                version: 1,
                description: "a".into(),
                phase: MigrationPhase::Expand,
            },
            MigrationInfo {
                version: 2,
                description: "b".into(),
                phase: MigrationPhase::Expand,
            },
        ];
        assert!(m.validate().is_ok());
        let applied = std::collections::BTreeSet::from([1]);
        let e: Vec<i64> = m
            .pending_migrations(&applied, MigrationPhase::Expand)
            .iter()
            .map(|x| x.version)
            .collect();
        assert_eq!(e, [2]);
        let c: Vec<i64> = m
            .pending_migrations(&applied, MigrationPhase::Contract)
            .iter()
            .map(|x| x.version)
            .collect();
        assert_eq!(c, [3]);
        m.migrations.push(MigrationInfo {
            version: 2,
            description: "dup".into(),
            phase: MigrationPhase::Expand,
        });
        assert!(m.validate().is_err());
    }

    #[test]
    fn older_manifests_without_new_fields_parse() {
        let m = sample("1.0.0");
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("migrations") && !json.contains("release_notes_url"));
        let back = Manifest::parse(json.as_bytes()).unwrap();
        assert_eq!(back, m);
        assert_eq!(
            back.notes_url(),
            "https://github.com/elitaxis/kubeify/releases/tag/v1.0.0"
        );
        assert!(
            back.binary("kubeify", "x86_64-unknown-linux-musl")
                .is_some()
        );
        assert!(
            back.binary("kubeify-agent", "x86_64-unknown-linux-musl")
                .is_none()
        );
    }

    #[test]
    fn channel_pointers() {
        let ok = br#"{"schema":1,"channel":"beta","version":"1.3.0-rc.1"}"#;
        assert_eq!(
            ChannelPointer::parse(ok, Channel::Beta)
                .unwrap()
                .version
                .to_string(),
            "1.3.0-rc.1"
        );
        assert!(ChannelPointer::parse(ok, Channel::Stable).is_err());
        let lying = br#"{"schema":1,"channel":"stable","version":"1.3.0-rc.1"}"#;
        assert!(ChannelPointer::parse(lying, Channel::Stable).is_err());
        assert!(ChannelPointer::parse(b"{}", Channel::Stable).is_err());
        assert!(Channel::Beta.offers(Channel::Stable));
        assert!(!Channel::Stable.offers(Channel::Beta));
        assert_eq!(channel_pointer_file(Channel::Stable), "stable.json");
    }
}
