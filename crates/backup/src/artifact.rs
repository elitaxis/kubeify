//! The backup artifact format: what one backup looks like in a
//! destination, how it is written (stream → zstd → encrypted frames →
//! every destination at once) and how it is read back and verified.
//!
//! ```text
//! <dir>/                     self/<backup id>  or  workloads/<resource id>/<backup id>
//!   <artifact>.kbk           "KBK1" ‖ nonce prefix (16) ‖ frames: u32 BE length ‖ ciphertext
//!   manifest.json            written last: a backup without it is incomplete
//! ```
//!
//! - **Content key (CEK)**: 32 random bytes per backup. Never stored in
//!   clear: the manifest carries it wrapped for each holder (`key_wraps`:
//!   the org's or instance's data key, held by the control plane, and the
//!   offline recovery key).
//! - **Frames**: the zstd stream is cut into 1 MiB frames, each sealed with
//!   XChaCha20-Poly1305 under HKDF(CEK, backup id, artifact name), nonce
//!   = prefix ‖ frame index, associated data = backup id ‖ name ‖ index ‖
//!   final flag. Reordering, truncation, splicing between artifacts or
//!   backups and trailing bytes are all detected.
//! - **Checksums**: `stored_sha256` covers the object as stored (checkable
//!   without any key: retention audits, pre-restore checks);
//!   `plaintext_sha256` covers the original stream (checked after
//!   decryption, at end of stream).
//! - **Manifest MAC**: HMAC-SHA256 under HKDF(CEK, "manifest") over the
//!   manifest's JSON with an empty `mac`, so once the CEK is unwrapped every
//!   field (sizes, checksums, labels, recovery payloads) is authenticated.
//!   `meta` and `labels` stay readable without a key for listings.
//! - **Manifest signature** (self-backups): Ed25519 over the MAC'd
//!   manifest with an empty `signature`, by the control plane's
//!   [`ManifestSigningKey`]; the verify key comes with the operator's
//!   recovery key, so a destination writer who knows only the recovery
//!   *public* key cannot forge a backup that restores.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, BufReader};
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{FrameCipher, ct_eq, derive, hmac_sha256, random};
use crate::destination::{Destination, DestinationError, ObjectReader, valid_key};
use crate::recovery::{ManifestSigningKey, ManifestVerifyKey, RecoveryPublicKey};

/// Object magic.
pub const MAGIC: &[u8; 4] = b"KBK1";
/// Plaintext (compressed) bytes per frame.
pub const FRAME_SIZE: usize = 1024 * 1024;
/// Manifest object name.
pub const MANIFEST: &str = "manifest.json";
/// Artifact object suffix.
pub const OBJECT_SUFFIX: &str = ".kbk";
/// Manifest format version.
pub const FORMAT: u32 = 1;
/// Cipher name in manifests.
pub const CIPHER: &str = "xchacha20poly1305-stream-v1";
/// zstd level.
const ZSTD_LEVEL: i32 = 3;
/// Internal marker: no destination accepts data any more.
const ALL_STOPPED: &str = "every destination stopped accepting data";
/// Largest accepted manifest.
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;

/// Directory of a workload backup.
#[must_use]
pub fn workload_dir(resource_id: Uuid, backup_id: Uuid) -> String {
    format!("workloads/{resource_id}/{backup_id}")
}

/// Directory of a Kubeify self-backup.
#[must_use]
pub fn self_dir(backup_id: Uuid) -> String {
    format!("self/{backup_id}")
}

/// Artifact failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ArtifactError {
    /// A destination failed.
    #[error(transparent)]
    Destination(#[from] DestinationError),
    /// Reading the source failed.
    #[error("reading the source failed: {0}")]
    Source(String),
    /// Every destination failed.
    #[error("every destination failed: {0}")]
    AllFailed(String),
    /// The manifest is malformed or its MAC is wrong.
    #[error("the manifest is invalid: {0}")]
    Manifest(String),
    /// The stored object does not match its checksum or size.
    #[error("checksum mismatch: {0}")]
    Checksum(String),
    /// Decryption failed (wrong key or tampered data).
    #[error("decryption failed: {0}")]
    Decrypt(String),
    /// Invalid input.
    #[error("invalid: {0}")]
    Invalid(String),
    /// Random number generation failed.
    #[error("random number generator failed")]
    Rng,
}

/// A backup's content-encryption key (zeroed on drop, never printed).
#[derive(Clone)]
pub struct Cek(Zeroizing<[u8; 32]>);

impl Cek {
    /// A new random key.
    pub fn generate() -> Result<Self, ArtifactError> {
        Ok(Self(random::<32>().map_err(|_| ArtifactError::Rng)?))
    }

    /// From raw bytes (`None` unless exactly 32).
    #[must_use]
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        let a: [u8; 32] = b.try_into().ok()?;
        Some(Self(Zeroizing::new(a)))
    }

    /// Raw bytes (to wrap or send sealed).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Cek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cek(..)")
    }
}

/// The CEK wrapped for one holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyWrap {
    /// `org`, `instance` or `recovery`.
    pub kind: String,
    /// The org/instance data key ID, or the recovery key ID (`rk-...`).
    pub key_id: String,
    /// Base64 of the wrapped key (opaque here).
    pub wrapped: String,
}

impl KeyWrap {
    /// Wrapped by an org's data key (workload backups).
    pub const ORG: &'static str = "org";
    /// Wrapped by the instance data key (self-backups).
    pub const INSTANCE: &'static str = "instance";
    /// Sealed to the recovery public key.
    pub const RECOVERY: &'static str = "recovery";
}

/// Plaintext metadata (readable without a key, covered by the MAC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestMeta {
    /// [`FORMAT`].
    pub format: u32,
    /// Backup ID.
    pub backup_id: Uuid,
    /// `workload` or `self`.
    pub scope: String,
    /// When the backup started.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Free-form labels (workload: org, resource, engine, source; self:
    /// kubeify_version, schema_version, instance_id).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// One artifact of a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    /// Name (`postgres.dump`, `volume.tar`, ...).
    pub name: String,
    /// Object name inside the backup directory.
    pub object: String,
    /// MIME type of the plaintext.
    pub content_type: String,
    /// `zstd`.
    pub compression: String,
    /// [`CIPHER`].
    pub cipher: String,
    /// Bytes of the original stream.
    pub plaintext_size: u64,
    /// SHA-256 of the original stream (hex).
    pub plaintext_sha256: String,
    /// Bytes stored.
    pub stored_size: u64,
    /// SHA-256 of the stored object (hex).
    pub stored_sha256: String,
}

/// A backup's manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Metadata.
    pub meta: ManifestMeta,
    /// The CEK, wrapped for each holder.
    pub key_wraps: Vec<KeyWrap>,
    /// Artifacts in write order.
    pub artifacts: Vec<ArtifactEntry>,
    /// Data sealed to the recovery key only (name → base64).
    #[serde(default)]
    pub recovery_sealed: BTreeMap<String, String>,
    /// HMAC-SHA256 (hex) of the manifest with an empty `mac` (and no
    /// `signature`).
    #[serde(default)]
    pub mac: String,
    /// Ed25519 signature (self-backups).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ManifestSignature>,
}

/// A manifest's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignature {
    /// `ed25519`.
    pub alg: String,
    /// [`ManifestVerifyKey::key_id`] of the signer.
    pub key_id: String,
    /// Base64 signature over the manifest JSON with the MAC set and no
    /// `signature`.
    pub sig: String,
}

impl Manifest {
    fn mac_key(cek: &Cek) -> Zeroizing<[u8; 32]> {
        derive(cek.as_bytes(), b"", b"kubeify/backup/v1/manifest")
    }

    fn mac_body(&self) -> Result<Vec<u8>, ArtifactError> {
        let mut m = self.clone();
        m.mac = String::new();
        m.signature = None;
        serde_json::to_vec(&m).map_err(|e| ArtifactError::Manifest(e.to_string()))
    }

    fn signed_body(&self) -> Result<Vec<u8>, ArtifactError> {
        let mut m = self.clone();
        m.signature = None;
        serde_json::to_vec(&m).map_err(|e| ArtifactError::Manifest(e.to_string()))
    }

    /// Signs the manifest (after [`Self::seal`]: the signature covers the
    /// MAC too).
    pub fn sign(&mut self, key: &ManifestSigningKey) -> Result<(), ArtifactError> {
        let body = self.signed_body()?;
        self.signature = Some(ManifestSignature {
            alg: "ed25519".into(),
            key_id: key.verify_key().key_id(),
            sig: B64.encode(key.sign(&body)),
        });
        Ok(())
    }

    /// Checks the signature with `key` (no CEK needed). A manifest without
    /// a signature, or signed by another key, fails.
    pub fn verify_signature(&self, key: &ManifestVerifyKey) -> Result<(), ArtifactError> {
        let s = self
            .signature
            .as_ref()
            .ok_or_else(|| ArtifactError::Manifest("the manifest is not signed".into()))?;
        if s.alg != "ed25519" {
            return Err(ArtifactError::Manifest(format!(
                "unknown signature algorithm '{}'",
                s.alg
            )));
        }
        if s.key_id != key.key_id() {
            return Err(ArtifactError::Manifest(format!(
                "the manifest is signed by {}, not by this recovery key's signer ({})",
                s.key_id,
                key.key_id()
            )));
        }
        let sig = B64
            .decode(&s.sig)
            .map_err(|_| ArtifactError::Manifest("the signature is malformed".into()))?;
        key.verify(&self.signed_body()?, &sig)
            .map_err(|e| ArtifactError::Manifest(e.to_string()))
    }

    /// Sets the MAC.
    pub fn seal(&mut self, cek: &Cek) -> Result<(), ArtifactError> {
        let body = self.mac_body()?;
        self.mac = hex::encode(hmac_sha256(Self::mac_key(cek).as_ref(), &body));
        Ok(())
    }

    /// Checks the MAC.
    pub fn verify(&self, cek: &Cek) -> Result<(), ArtifactError> {
        let body = self.mac_body()?;
        let want = hmac_sha256(Self::mac_key(cek).as_ref(), &body);
        let got = hex::decode(&self.mac).map_err(|_| ArtifactError::Manifest("bad MAC".into()))?;
        if ct_eq(&want, &got) {
            Ok(())
        } else {
            Err(ArtifactError::Manifest(
                "the MAC does not match (tampered, or the wrong key)".into(),
            ))
        }
    }

    /// The key wrap of `kind` (first match).
    #[must_use]
    pub fn key_wrap(&self, kind: &str) -> Option<&KeyWrap> {
        self.key_wraps.iter().find(|w| w.kind == kind)
    }

    /// Plaintext bytes of all artifacts.
    #[must_use]
    pub fn plaintext_size(&self) -> u64 {
        self.artifacts.iter().map(|a| a.plaintext_size).sum()
    }

    /// Stored bytes of all artifacts.
    #[must_use]
    pub fn stored_size(&self) -> u64 {
        self.artifacts.iter().map(|a| a.stored_size).sum()
    }
}

/// [`verify_manifest`] as a free function.
pub fn verify_manifest(m: &Manifest, cek: &Cek) -> Result<(), ArtifactError> {
    m.verify(cek)
}

/// A destination with the caller's ID for it.
#[derive(Debug, Clone)]
pub struct NamedDestination {
    /// Caller's ID (the destination row ID).
    pub id: String,
    /// The destination.
    pub destination: Arc<dyn Destination>,
}

/// What happened at one destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestOutcome {
    /// [`NamedDestination::id`].
    pub id: String,
    /// The whole backup (all artifacts and the manifest) is there.
    pub ok: bool,
    /// Why not.
    pub error: String,
    /// Bytes written there.
    pub stored_bytes: u64,
}

/// Result of [`BackupWriter::finish`].
#[derive(Debug, Clone)]
pub struct WriteReport {
    /// The manifest written.
    pub manifest: Manifest,
    /// Per destination.
    pub outcomes: Vec<DestOutcome>,
}

impl WriteReport {
    /// At least one destination has the complete backup.
    #[must_use]
    pub fn any_ok(&self) -> bool {
        self.outcomes.iter().any(|o| o.ok)
    }
}

/// Writes one backup to several destinations at once.
#[derive(Debug)]
pub struct BackupWriter {
    dir: String,
    manifest: Manifest,
    cek: Cek,
    destinations: Vec<NamedDestination>,
    /// Per destination: error once it failed.
    failed: Vec<Option<String>>,
    stored: Vec<u64>,
    signer: Option<ManifestSigningKey>,
}

/// Hashes and counts bytes read through it.
struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    n: u64,
}

impl<R: AsyncRead + Unpin> AsyncRead for HashingReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &r {
            let new = &buf.filled()[before..];
            self.hasher.update(new);
            self.n += new.len() as u64;
        }
        r
    }
}

/// Reads until `buf` holds `FRAME_SIZE` bytes or the reader ends.
async fn fill_frame<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(FRAME_SIZE);
    (&mut *r)
        .take(FRAME_SIZE as u64)
        .read_to_end(&mut buf)
        .await?;
    Ok(buf)
}

fn check_name(name: &str) -> Result<(), ArtifactError> {
    if name.contains('/') || !valid_key(name) || name == MANIFEST || name.len() > 100 {
        return Err(ArtifactError::Invalid(format!("artifact name {name:?}")));
    }
    Ok(())
}

impl BackupWriter {
    /// A writer for the backup in `dir` (e.g. [`workload_dir`]).
    pub fn new(
        dir: String,
        meta: ManifestMeta,
        cek: Cek,
        key_wraps: Vec<KeyWrap>,
        destinations: Vec<NamedDestination>,
    ) -> Self {
        let n = destinations.len();
        Self {
            dir,
            manifest: Manifest {
                meta,
                key_wraps,
                artifacts: Vec::new(),
                recovery_sealed: BTreeMap::new(),
                mac: String::new(),
                signature: None,
            },
            cek,
            destinations,
            failed: vec![None; n],
            stored: vec![0; n],
            signer: None,
        }
    }

    /// Signs the manifest with `key` when it is written.
    pub fn set_signer(&mut self, key: ManifestSigningKey) {
        self.signer = Some(key);
    }

    /// The backup directory.
    #[must_use]
    pub fn dir(&self) -> &str {
        &self.dir
    }

    /// Seals `data` to the recovery key and adds it to the manifest.
    pub fn seal_for_recovery(
        &mut self,
        name: &str,
        data: &[u8],
        key: &RecoveryPublicKey,
    ) -> Result<(), ArtifactError> {
        let sealed = crate::recovery::seal(key, &format!("payload/{name}"), data)
            .map_err(|e| ArtifactError::Invalid(e.to_string()))?;
        self.insert_recovery_sealed(name, &sealed);
        Ok(())
    }

    /// Adds data already sealed to the recovery key (e.g. by the control
    /// plane, which never hands the plaintext to the agent).
    pub fn insert_recovery_sealed(&mut self, name: &str, sealed: &[u8]) {
        self.manifest
            .recovery_sealed
            .insert(name.to_owned(), B64.encode(sealed));
    }

    /// Destinations still healthy.
    #[must_use]
    pub fn live(&self) -> usize {
        self.failed.iter().filter(|f| f.is_none()).count()
    }

    /// Streams `source` as artifact `name` to every healthy destination.
    /// A destination that fails is dropped from the backup (partial
    /// success); when none is left, or the source fails, this fails.
    pub async fn write_artifact<R: AsyncRead + Send + Unpin>(
        &mut self,
        name: &str,
        content_type: &str,
        source: R,
    ) -> Result<ArtifactEntry, ArtifactError> {
        check_name(name)?;
        if self.manifest.artifacts.iter().any(|a| a.name == name) {
            return Err(ArtifactError::Invalid(format!("duplicate artifact {name}")));
        }
        let object = format!("{name}{OBJECT_SUFFIX}");
        let key = format!("{}/{object}", self.dir);
        if !valid_key(&key) {
            return Err(ArtifactError::Invalid(format!("object key {key}")));
        }
        // One upload task per healthy destination, fed by a bounded channel.
        let mut sinks: Vec<(usize, Option<mpsc::Sender<std::io::Result<Bytes>>>)> = Vec::new();
        let mut tasks = Vec::new();
        for (i, d) in self.destinations.iter().enumerate() {
            if self.failed[i].is_some() {
                continue;
            }
            let (tx, mut rx) = mpsc::channel::<std::io::Result<Bytes>>(4);
            let stream = futures::stream::poll_fn(move |cx| rx.poll_recv(cx));
            let reader: ObjectReader = Box::pin(tokio_util::io::StreamReader::new(stream));
            let dest = d.destination.clone();
            let k = key.clone();
            tasks.push((i, tokio::spawn(async move { dest.put(&k, reader).await })));
            sinks.push((i, Some(tx)));
        }
        if sinks.is_empty() {
            return Err(ArtifactError::AllFailed(self.failure_summary()));
        }

        let prefix = random::<16>().map_err(|_| ArtifactError::Rng)?;
        let cipher = FrameCipher::new(
            self.cek.as_bytes(),
            self.manifest.meta.backup_id,
            name,
            *prefix,
        );
        let hashing = HashingReader {
            inner: source,
            hasher: Sha256::new(),
            n: 0,
        };
        let mut enc = async_compression::tokio::bufread::ZstdEncoder::with_quality(
            BufReader::with_capacity(256 * 1024, hashing),
            async_compression::Level::Precise(ZSTD_LEVEL),
        );
        let mut stored_hasher = Sha256::new();
        let mut stored_size: u64 = 0;

        async fn emit(
            sinks: &mut [(usize, Option<mpsc::Sender<std::io::Result<Bytes>>>)],
            chunk: Bytes,
        ) -> bool {
            let mut any = false;
            for (_, s) in sinks.iter_mut() {
                if let Some(tx) = s {
                    if tx.send(Ok(chunk.clone())).await.is_err() {
                        *s = None;
                    } else {
                        any = true;
                    }
                }
            }
            any
        }

        let mut header = Vec::with_capacity(20);
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(prefix.as_ref());
        stored_hasher.update(&header);
        stored_size += header.len() as u64;
        let mut alive = emit(&mut sinks, Bytes::from(header)).await;

        let produced: Result<(), String> = async {
            let mut cur = fill_frame(&mut enc).await.map_err(|e| e.to_string())?;
            let mut index: u64 = 0;
            loop {
                let next = if cur.len() == FRAME_SIZE {
                    fill_frame(&mut enc).await.map_err(|e| e.to_string())?
                } else {
                    Vec::new()
                };
                let last = next.is_empty();
                let ct = cipher
                    .seal(index, last, &cur)
                    .ok_or_else(|| "encryption failed".to_owned())?;
                let len = u32::try_from(ct.len()).map_err(|e| e.to_string())?;
                let mut frame = Vec::with_capacity(4 + ct.len());
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(&ct);
                stored_hasher.update(&frame);
                stored_size += frame.len() as u64;
                if alive {
                    alive = emit(&mut sinks, Bytes::from(frame)).await;
                }
                if !alive {
                    return Err(ALL_STOPPED.to_owned());
                }
                if last {
                    return Ok(());
                }
                cur = next;
                index += 1;
            }
        }
        .await;

        if let Err(e) = &produced {
            // Make every upload fail rather than commit a partial object.
            for (_, s) in &mut sinks {
                if let Some(tx) = s.take() {
                    let _ = tx.send(Err(std::io::Error::other(e.clone()))).await;
                }
            }
        }
        drop(sinks);
        for (i, t) in tasks {
            match t.await {
                Ok(Ok(n)) => self.stored[i] += n,
                Ok(Err(e)) => self.failed[i] = Some(e.to_string()),
                Err(e) => self.failed[i] = Some(format!("upload task: {e}")),
            }
        }
        if let Err(e) = produced {
            if e == ALL_STOPPED {
                return Err(ArtifactError::AllFailed(self.failure_summary()));
            }
            return Err(ArtifactError::Source(e));
        }
        if self.live() == 0 {
            return Err(ArtifactError::AllFailed(self.failure_summary()));
        }
        let hashing = enc.into_inner().into_inner();
        let entry = ArtifactEntry {
            name: name.to_owned(),
            object,
            content_type: content_type.to_owned(),
            compression: "zstd".into(),
            cipher: CIPHER.into(),
            plaintext_size: hashing.n,
            plaintext_sha256: hex::encode(hashing.hasher.finalize()),
            stored_size,
            stored_sha256: hex::encode(stored_hasher.finalize()),
        };
        self.manifest.artifacts.push(entry.clone());
        Ok(entry)
    }

    fn failure_summary(&self) -> String {
        self.destinations
            .iter()
            .zip(&self.failed)
            .filter_map(|(d, f)| f.as_ref().map(|e| format!("{}: {e}", d.id)))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Writes the manifest to every healthy destination (the commit
    /// point) and reports per destination.
    pub async fn finish(mut self) -> Result<WriteReport, ArtifactError> {
        self.manifest.seal(&self.cek)?;
        if let Some(k) = self.signer.take() {
            self.manifest.sign(&k)?;
        }
        let body = serde_json::to_vec_pretty(&self.manifest)
            .map_err(|e| ArtifactError::Manifest(e.to_string()))?;
        let key = format!("{}/{MANIFEST}", self.dir);
        let mut puts = Vec::new();
        for (i, d) in self.destinations.iter().enumerate() {
            if self.failed[i].is_some() {
                continue;
            }
            let dest = d.destination.clone();
            let k = key.clone();
            let b = body.clone();
            puts.push((
                i,
                tokio::spawn(async move { dest.put(&k, Box::pin(std::io::Cursor::new(b))).await }),
            ));
        }
        for (i, t) in puts {
            match t.await {
                Ok(Ok(n)) => self.stored[i] += n,
                Ok(Err(e)) => self.failed[i] = Some(format!("manifest: {e}")),
                Err(e) => self.failed[i] = Some(format!("manifest: {e}")),
            }
        }
        let outcomes = self
            .destinations
            .iter()
            .enumerate()
            .map(|(i, d)| DestOutcome {
                id: d.id.clone(),
                ok: self.failed[i].is_none(),
                error: self.failed[i].clone().unwrap_or_default(),
                stored_bytes: self.stored[i],
            })
            .collect();
        Ok(WriteReport {
            manifest: self.manifest,
            outcomes,
        })
    }

    /// Removes what was written so far from every destination (best
    /// effort; used when the source failed).
    pub async fn abort(self) {
        for d in &self.destinations {
            let _ = delete_backup(d.destination.as_ref(), &self.dir).await;
        }
    }
}

/// Reads (does not verify) the manifest in `dir`.
pub async fn read_manifest(dest: &dyn Destination, dir: &str) -> Result<Manifest, ArtifactError> {
    let mut r = dest.get(&format!("{dir}/{MANIFEST}")).await?;
    let mut buf = Vec::new();
    (&mut r)
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut buf)
        .await
        .map_err(DestinationError::from)?;
    if buf.len() as u64 > MAX_MANIFEST {
        return Err(ArtifactError::Manifest("too large".into()));
    }
    let m: Manifest =
        serde_json::from_slice(&buf).map_err(|e| ArtifactError::Manifest(e.to_string()))?;
    if m.meta.format != FORMAT {
        return Err(ArtifactError::Manifest(format!(
            "unsupported format {}",
            m.meta.format
        )));
    }
    for a in &m.artifacts {
        check_name(&a.name).map_err(|e| ArtifactError::Manifest(e.to_string()))?;
        if a.object != format!("{}{OBJECT_SUFFIX}", a.name) || a.cipher != CIPHER {
            return Err(ArtifactError::Manifest(format!("artifact {}", a.name)));
        }
    }
    Ok(m)
}

/// Checks a stored object's size and SHA-256 (no key needed).
pub async fn verify_stored(
    dest: &dyn Destination,
    dir: &str,
    a: &ArtifactEntry,
) -> Result<(), ArtifactError> {
    let mut r = dest.get(&format!("{dir}/{}", a.object)).await?;
    let mut h = Sha256::new();
    let mut n: u64 = 0;
    let mut buf = vec![0_u8; 256 * 1024];
    loop {
        let k = r.read(&mut buf).await.map_err(DestinationError::from)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    let got = hex::encode(h.finalize());
    if n != a.stored_size || got != a.stored_sha256 {
        return Err(ArtifactError::Checksum(format!(
            "{}: stored object is {n} bytes with SHA-256 {got}, the manifest says {} bytes with {}",
            a.name, a.stored_size, a.stored_sha256
        )));
    }
    Ok(())
}

/// Verifies the plaintext SHA-256 and size at end of stream.
struct VerifyingReader<R> {
    inner: R,
    hasher: Option<Sha256>,
    n: u64,
    want_sha: String,
    want_len: u64,
}

impl<R: AsyncRead + Unpin> AsyncRead for VerifyingReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let new_len = buf.filled().len() - before;
                if new_len > 0 {
                    let this = &mut *self;
                    if let Some(h) = this.hasher.as_mut() {
                        h.update(&buf.filled()[before..]);
                    }
                    this.n += new_len as u64;
                    return Poll::Ready(Ok(()));
                }
                // End of stream: check once.
                if let Some(h) = self.hasher.take() {
                    let got = hex::encode(h.finalize());
                    if got != self.want_sha || self.n != self.want_len {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "plaintext checksum mismatch ({} bytes, SHA-256 {got})",
                                self.n
                            ),
                        )));
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                // Never hand out data together with an error.
                buf.set_filled(before);
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Opens artifact `a` of backup `backup_id` in `dir` for reading:
/// decrypts, decompresses and verifies. Tampering fails the read where it
/// is found; a plaintext checksum mismatch fails it at end of stream —
/// callers must read to the end before trusting the data.
pub async fn open_artifact(
    dest: &dyn Destination,
    dir: &str,
    a: &ArtifactEntry,
    backup_id: Uuid,
    cek: &Cek,
) -> Result<ObjectReader, ArtifactError> {
    let mut raw = dest.get(&format!("{dir}/{}", a.object)).await?;
    let mut header = [0_u8; 20];
    raw.read_exact(&mut header)
        .await
        .map_err(|e| ArtifactError::Decrypt(format!("{}: header: {e}", a.name)))?;
    if &header[..4] != MAGIC {
        return Err(ArtifactError::Decrypt(format!(
            "{}: not a Kubeify artifact",
            a.name
        )));
    }
    let mut prefix = [0_u8; 16];
    prefix.copy_from_slice(&header[4..]);
    let cipher = FrameCipher::new(cek.as_bytes(), backup_id, &a.name, prefix);
    let (tx, mut rx) = mpsc::channel::<std::io::Result<Bytes>>(4);
    let name = a.name.clone();
    tokio::spawn(async move {
        let res: Result<(), String> = async {
            let mut index: u64 = 0;
            loop {
                let mut lb = [0_u8; 4];
                raw.read_exact(&mut lb)
                    .await
                    .map_err(|_| format!("{name}: truncated (no final frame)"))?;
                let len = u32::from_be_bytes(lb) as usize;
                if !(16..=FRAME_SIZE + 64).contains(&len) {
                    return Err(format!("{name}: frame {index} has an invalid length"));
                }
                let mut ct = vec![0_u8; len];
                raw.read_exact(&mut ct)
                    .await
                    .map_err(|_| format!("{name}: truncated inside frame {index}"))?;
                let (pt, last) = cipher.open(index, &ct).ok_or_else(|| {
                    format!("{name}: frame {index} failed authentication (tampered or wrong key)")
                })?;
                if last {
                    // Check for trailing data before releasing the last
                    // plaintext: the decompressor stops at the end of the
                    // zstd stream and would never see a later error.
                    let mut extra = [0_u8; 1];
                    let n = raw.read(&mut extra).await.map_err(|e| e.to_string())?;
                    if n != 0 {
                        return Err(format!("{name}: data after the final frame"));
                    }
                    let _ = tx.send(Ok(Bytes::copy_from_slice(&pt))).await;
                    return Ok(());
                }
                if tx.send(Ok(Bytes::copy_from_slice(&pt))).await.is_err() {
                    return Ok(());
                }
                index += 1;
            }
        }
        .await;
        if let Err(e) = res {
            let _ = tx
                .send(Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
                .await;
        }
    });
    let stream = futures::stream::poll_fn(move |cx| rx.poll_recv(cx));
    let compressed = tokio_util::io::StreamReader::new(stream);
    let mut dec = async_compression::tokio::bufread::ZstdDecoder::new(BufReader::new(compressed));
    dec.multiple_members(false);
    Ok(Box::pin(VerifyingReader {
        inner: dec,
        hasher: Some(Sha256::new()),
        n: 0,
        want_sha: a.plaintext_sha256.clone(),
        want_len: a.plaintext_size,
    }))
}

/// Reads an artifact to the end, discarding the data: proves the object
/// decrypts and matches both checksums (pre-restore verification).
pub async fn verify_artifact(
    dest: &dyn Destination,
    dir: &str,
    a: &ArtifactEntry,
    backup_id: Uuid,
    cek: &Cek,
) -> Result<(), ArtifactError> {
    verify_stored(dest, dir, a).await?;
    let mut r = open_artifact(dest, dir, a, backup_id, cek).await?;
    tokio::io::copy(&mut r, &mut tokio::io::sink())
        .await
        .map_err(|e| ArtifactError::Decrypt(e.to_string()))?;
    Ok(())
}

/// Backups below `scope_path` (e.g. `self/`), newest first. Directories
/// without a readable manifest (incomplete or foreign) are skipped.
pub async fn list_backups(
    dest: &dyn Destination,
    scope_path: &str,
) -> Result<Vec<(String, Manifest)>, ArtifactError> {
    let objs = dest.list(scope_path).await?;
    let suffix = format!("/{MANIFEST}");
    let mut out = Vec::new();
    for o in objs {
        let Some(dir) = o.key.strip_suffix(&suffix) else {
            continue;
        };
        if let Ok(m) = read_manifest(dest, dir).await {
            out.push((dir.to_owned(), m));
        }
    }
    out.sort_by_key(|b| std::cmp::Reverse(b.1.meta.created_at));
    Ok(out)
}

/// Object a disaster recovery (`kubeify restore --from`) writes into the
/// backup directory it reads, best effort: retention leaves the backup
/// alone while it is fresh ([`RESTORING_FRESH`]).
pub const RESTORING_MARKER: &str = "restoring";
/// How long a [`RESTORING_MARKER`] holds a backup (a restore that died
/// leaves one behind; after this it no longer counts).
pub const RESTORING_FRESH: time::Duration = time::Duration::hours(6);

/// Marks a backup as being read by a restore (best effort: a read-only
/// destination cannot be marked).
pub async fn mark_restoring(dest: &dyn Destination, dir: &str) -> Result<(), ArtifactError> {
    if !valid_key(dir) {
        return Err(ArtifactError::Invalid(format!("backup directory {dir}")));
    }
    let body = OffsetDateTime::now_utc().unix_timestamp().to_string();
    dest.put(
        &format!("{dir}/{RESTORING_MARKER}"),
        Box::pin(std::io::Cursor::new(body.into_bytes())),
    )
    .await?;
    Ok(())
}

/// Removes the [`RESTORING_MARKER`] again.
pub async fn unmark_restoring(dest: &dyn Destination, dir: &str) -> Result<(), ArtifactError> {
    if !valid_key(dir) {
        return Err(ArtifactError::Invalid(format!("backup directory {dir}")));
    }
    dest.delete(&format!("{dir}/{RESTORING_MARKER}")).await?;
    Ok(())
}

/// Deletes a backup: the manifest first (so a half-deleted backup never
/// looks complete), then everything else in its directory. Refused while a
/// fresh [`RESTORING_MARKER`] says a restore reads it (a marker without a
/// modification time does not count).
pub async fn delete_backup(dest: &dyn Destination, dir: &str) -> Result<(), ArtifactError> {
    if !valid_key(dir) {
        return Err(ArtifactError::Invalid(format!("backup directory {dir}")));
    }
    let marker = format!("{dir}/{RESTORING_MARKER}");
    let now = OffsetDateTime::now_utc();
    if dest
        .list(&format!("{dir}/"))
        .await?
        .iter()
        .any(|o| o.key == marker && o.modified.is_some_and(|m| now - m < RESTORING_FRESH))
    {
        return Err(ArtifactError::Invalid(format!(
            "a restore is reading backup {dir} (marked {RESTORING_MARKER}); it is kept for now"
        )));
    }
    dest.delete(&format!("{dir}/{MANIFEST}")).await?;
    for o in dest.list(&format!("{dir}/")).await? {
        dest.delete(&o.key).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::MemoryDestination;

    /// Council R1 (GLM low 5): retention keeps a backup a disaster
    /// recovery is reading.
    #[tokio::test]
    async fn delete_keeps_a_backup_a_restore_reads() {
        use crate::destination::local::{Local, LocalConfig};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("dest");
        std::fs::create_dir_all(&root).unwrap();
        let d = Local::new(&LocalConfig {
            path: root.to_string_lossy().into_owned(),
        })
        .unwrap();
        let put = |k: &'static str| {
            let d = d.clone();
            async move {
                d.put(k, Box::pin(std::io::Cursor::new(b"x".to_vec())))
                    .await
                    .unwrap();
            }
        };
        put("self/b1/manifest.json").await;
        put("self/b1/postgres.kbk").await;
        mark_restoring(&d, "self/b1").await.unwrap();
        let e = delete_backup(&d, "self/b1").await.unwrap_err();
        assert!(e.to_string().contains("restore"), "{e}");
        assert!(root.join("self/b1/manifest.json").exists());
        unmark_restoring(&d, "self/b1").await.unwrap();
        delete_backup(&d, "self/b1").await.unwrap();
        assert!(!root.join("self/b1/manifest.json").exists());
        assert!(!root.join("self/b1/postgres.kbk").exists());
    }

    fn meta(id: Uuid) -> ManifestMeta {
        ManifestMeta {
            format: FORMAT,
            backup_id: id,
            scope: "workload".into(),
            created_at: OffsetDateTime::now_utc(),
            labels: BTreeMap::from([("engine".to_owned(), "postgres".to_owned())]),
        }
    }

    fn data(n: usize) -> Vec<u8> {
        // Barely compressible.
        let mut x: u32 = 12345;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x & 0xff) as u8
            })
            .collect()
    }

    async fn write(
        dests: &[MemoryDestination],
        payload: &[u8],
    ) -> (Uuid, Cek, String, WriteReport) {
        let id = Uuid::now_v7();
        let cek = Cek::generate().unwrap();
        let dir = workload_dir(Uuid::now_v7(), id);
        let mut w = BackupWriter::new(
            dir.clone(),
            meta(id),
            cek.clone(),
            vec![],
            dests
                .iter()
                .enumerate()
                .map(|(i, d)| NamedDestination {
                    id: format!("d{i}"),
                    destination: Arc::new(d.clone()),
                })
                .collect(),
        );
        w.write_artifact(
            "db.dump",
            "application/octet-stream",
            std::io::Cursor::new(payload.to_vec()),
        )
        .await
        .unwrap();
        w.insert_recovery_sealed("x", b"sealed");
        (id, cek, dir, w.finish().await.unwrap())
    }

    #[tokio::test]
    async fn round_trip_multi_frame_two_destinations() {
        let a = MemoryDestination::default();
        let b = MemoryDestination::default();
        let payload = data(3 * FRAME_SIZE + 12345);
        let (id, cek, dir, report) = write(&[a.clone(), b.clone()], &payload).await;
        assert!(
            report.outcomes.iter().all(|o| o.ok),
            "{:?}",
            report.outcomes
        );
        for d in [&a, &b] {
            let m = read_manifest(d, &dir).await.unwrap();
            m.verify(&cek).unwrap();
            assert_eq!(m, report.manifest);
            let e = &m.artifacts[0];
            assert_eq!(e.plaintext_size, payload.len() as u64);
            verify_stored(d, &dir, e).await.unwrap();
            let mut out = Vec::new();
            open_artifact(d, &dir, e, id, &cek)
                .await
                .unwrap()
                .read_to_end(&mut out)
                .await
                .unwrap();
            assert_eq!(out, payload);
        }
        let listed = list_backups(&a, "workloads/").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, dir);
        delete_backup(&a, &dir).await.unwrap();
        assert!(a.list("workloads/").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn signed_manifests_verify_only_with_the_signer() {
        let d = MemoryDestination::default();
        let id = Uuid::now_v7();
        let cek = Cek::generate().unwrap();
        let sk = ManifestSigningKey::generate().unwrap();
        let mut w = BackupWriter::new(
            self_dir(id),
            meta(id),
            cek.clone(),
            vec![],
            vec![NamedDestination {
                id: "d".into(),
                destination: Arc::new(d.clone()),
            }],
        );
        w.set_signer(sk.clone());
        w.write_artifact("db", "x", std::io::Cursor::new(data(100)))
            .await
            .unwrap();
        w.finish().await.unwrap();
        let m = read_manifest(&d, &self_dir(id)).await.unwrap();
        m.verify(&cek).unwrap();
        m.verify_signature(&sk.verify_key()).unwrap();
        let other = ManifestSigningKey::generate().unwrap();
        assert!(m.verify_signature(&other.verify_key()).is_err());
        // Any change breaks it (even one the MAC holder could re-MAC).
        let mut t = m.clone();
        t.meta
            .labels
            .insert("kubeify_version".into(), "9.9.9".into());
        t.seal(&cek).unwrap();
        assert!(t.verify(&cek).is_ok());
        assert!(t.verify_signature(&sk.verify_key()).is_err());
        // An unsigned manifest fails, the MAC is unchanged by signing.
        let mut u = m.clone();
        u.signature = None;
        assert!(u.verify(&cek).is_ok());
        assert!(u.verify_signature(&sk.verify_key()).is_err());
    }

    #[tokio::test]
    async fn empty_and_tiny_streams() {
        for n in [0, 1, FRAME_SIZE] {
            let d = MemoryDestination::default();
            let payload = data(n);
            let (id, cek, dir, _) = write(std::slice::from_ref(&d), &payload).await;
            let m = read_manifest(&d, &dir).await.unwrap();
            let mut out = Vec::new();
            open_artifact(&d, &dir, &m.artifacts[0], id, &cek)
                .await
                .unwrap()
                .read_to_end(&mut out)
                .await
                .unwrap();
            assert_eq!(out, payload, "{n}");
        }
    }

    #[tokio::test]
    async fn tampering_is_detected() {
        let d = MemoryDestination::default();
        let payload = data(2 * FRAME_SIZE + 10);
        let (id, cek, dir, _) = write(std::slice::from_ref(&d), &payload).await;
        let m = read_manifest(&d, &dir).await.unwrap();
        let e = m.artifacts[0].clone();
        let key = format!("{dir}/{}", e.object);
        let orig = d.raw(&key).unwrap();

        let read_all = |d: MemoryDestination, cek: Cek| {
            let e = e.clone();
            let dir = dir.clone();
            async move {
                let mut out = Vec::new();
                let mut r = open_artifact(&d, &dir, &e, id, &cek).await?;
                r.read_to_end(&mut out)
                    .await
                    .map_err(|x| ArtifactError::Decrypt(x.to_string()))?;
                Ok::<_, ArtifactError>(out)
            }
        };

        // Bit flip inside a frame.
        let mut bad = orig.clone();
        bad[100] ^= 0x01;
        d.set_raw(&key, bad);
        assert!(verify_stored(&d, &dir, &e).await.is_err());
        assert!(read_all(d.clone(), cek.clone()).await.is_err());
        // Truncated after the first frame (drops the final frame).
        let first_len = u32::from_be_bytes(orig[20..24].try_into().unwrap()) as usize;
        d.set_raw(&key, orig[..24 + first_len].to_vec());
        assert!(read_all(d.clone(), cek.clone()).await.is_err());
        // Trailing data.
        let mut long = orig.clone();
        long.extend_from_slice(b"junk");
        d.set_raw(&key, long);
        assert!(read_all(d.clone(), cek.clone()).await.is_err());
        // Wrong key.
        d.set_raw(&key, orig.clone());
        assert!(read_all(d.clone(), Cek::generate().unwrap()).await.is_err());
        assert_eq!(read_all(d.clone(), cek.clone()).await.unwrap(), payload);

        // Manifest tampering: the MAC catches it.
        let mut m2 = m.clone();
        m2.artifacts[0].plaintext_size += 1;
        assert!(m2.verify(&cek).is_err());
        let mut m3 = m.clone();
        m3.meta.labels.insert("engine".into(), "mysql".into());
        assert!(m3.verify(&cek).is_err());
        let mut m4 = m.clone();
        m4.recovery_sealed.insert("x".into(), "other".into());
        assert!(m4.verify(&cek).is_err());
        assert!(m.verify(&Cek::generate().unwrap()).is_err());
    }

    /// A destination that fails every write.
    #[derive(Debug)]
    struct Broken;

    #[async_trait::async_trait]
    impl Destination for Broken {
        fn describe(&self) -> String {
            "broken".into()
        }
        async fn put(&self, _: &str, _: ObjectReader) -> Result<u64, DestinationError> {
            Err(DestinationError::Unreachable("down".into()))
        }
        async fn get(&self, k: &str) -> Result<ObjectReader, DestinationError> {
            Err(DestinationError::NotFound(k.into()))
        }
        async fn list(&self, _: &str) -> Result<Vec<crate::ObjectInfo>, DestinationError> {
            Ok(Vec::new())
        }
        async fn delete(&self, _: &str) -> Result<(), DestinationError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn partial_success_and_total_failure() {
        let ok = MemoryDestination::default();
        let id = Uuid::now_v7();
        let cek = Cek::generate().unwrap();
        let mut w = BackupWriter::new(
            self_dir(id),
            meta(id),
            cek.clone(),
            vec![],
            vec![
                NamedDestination {
                    id: "good".into(),
                    destination: Arc::new(ok.clone()),
                },
                NamedDestination {
                    id: "bad".into(),
                    destination: Arc::new(Broken),
                },
            ],
        );
        w.write_artifact("a", "x", std::io::Cursor::new(data(3 * FRAME_SIZE)))
            .await
            .unwrap();
        let r = w.finish().await.unwrap();
        assert!(r.any_ok());
        let good = r.outcomes.iter().find(|o| o.id == "good").unwrap();
        let bad = r.outcomes.iter().find(|o| o.id == "bad").unwrap();
        assert!(good.ok && !bad.ok);
        assert!(bad.error.contains("down"), "{}", bad.error);

        let mut w = BackupWriter::new(
            self_dir(id),
            meta(id),
            cek,
            vec![],
            vec![NamedDestination {
                id: "bad".into(),
                destination: Arc::new(Broken),
            }],
        );
        assert!(matches!(
            w.write_artifact("a", "x", std::io::Cursor::new(data(10)))
                .await,
            Err(ArtifactError::AllFailed(_))
        ));
    }

    /// A source that fails half-way leaves no object behind.
    #[tokio::test]
    async fn failing_source_commits_nothing() {
        struct Failing(usize);
        impl AsyncRead for Failing {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.0 == 0 {
                    return std::task::Poll::Ready(Err(std::io::Error::other("dump crashed")));
                }
                let n = self.0.min(buf.remaining()).min(4096);
                buf.put_slice(&vec![1_u8; n]);
                self.0 -= n;
                std::task::Poll::Ready(Ok(()))
            }
        }
        let d = MemoryDestination::default();
        let id = Uuid::now_v7();
        let mut w = BackupWriter::new(
            self_dir(id),
            meta(id),
            Cek::generate().unwrap(),
            vec![],
            vec![NamedDestination {
                id: "m".into(),
                destination: Arc::new(d.clone()),
            }],
        );
        let e = w
            .write_artifact("a", "x", Failing(3 * FRAME_SIZE))
            .await
            .unwrap_err();
        assert!(matches!(e, ArtifactError::Source(_)), "{e}");
        w.abort().await;
        assert!(d.list("").await.unwrap().is_empty());
    }
}
