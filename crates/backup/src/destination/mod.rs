//! Backup destinations: one object-store-like trait, four implementations.
//!
//! | kind | where | notes |
//! |---|---|---|
//! | `s3` | any S3-compatible service (AWS, R2, B2, MinIO) | SigV4, path- or virtual-host style, multipart above 16 MiB |
//! | `sftp` | an SFTP server | the host key is pinned; nothing runs before it is |
//! | `local` | a directory on the machine running the pipeline | 0700 directories, 0600 files, atomic renames |
//! | `mesh` | another Kubeify server's agent | mTLS over the private mesh + per-destination token |
//!
//! Keys are relative `/`-separated paths ([`valid_key`]); every backend maps
//! them below its own prefix or directory. Secrets in a
//! [`DestinationConfig`] (S3 secret key, SFTP password/private key, mesh
//! token) are never printed ([`DestinationConfig::redacted`] for display).

pub mod local;
pub mod mesh;
pub mod s3;
pub mod sftp;

use std::fmt;
use std::pin::Pin;
use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt};

/// A readable object body.
pub type ObjectReader = Pin<Box<dyn AsyncRead + Send>>;

/// An object in a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo {
    /// Key relative to the destination's root.
    pub key: String,
    /// Size in bytes.
    pub size: u64,
    /// Last modification, when the backend reports it.
    pub modified: Option<OffsetDateTime>,
}

/// Destination failures. Messages never contain secrets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DestinationError {
    /// The object does not exist.
    #[error("object not found: {0}")]
    NotFound(String),
    /// The configuration is invalid.
    #[error("invalid destination: {0}")]
    Config(String),
    /// The endpoint is refused by the SSRF guard.
    #[error("endpoint refused: {0}")]
    Refused(String),
    /// The endpoint could not be reached.
    #[error("unreachable: {0}")]
    Unreachable(String),
    /// Credentials were rejected.
    #[error("authentication failed: {0}")]
    Auth(String),
    /// The SFTP host key is not pinned or does not match the pinned one.
    #[error("host key: {0}")]
    HostKey(String),
    /// The remote end reported an error.
    #[error("{0}")]
    Remote(String),
    /// Local I/O failed.
    #[error("I/O: {0}")]
    Io(String),
}

impl From<std::io::Error> for DestinationError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::NotFound {
            Self::NotFound(e.to_string())
        } else {
            Self::Io(e.to_string())
        }
    }
}

/// Where backup objects are stored.
#[async_trait]
pub trait Destination: Send + Sync + fmt::Debug {
    /// Human description without secrets (`s3 https://host bucket/prefix`).
    fn describe(&self) -> String;
    /// Streams `body` to `key`, replacing an existing object. Returns the
    /// number of bytes written.
    async fn put(&self, key: &str, body: ObjectReader) -> Result<u64, DestinationError>;
    /// Reads `key` ([`DestinationError::NotFound`] when missing).
    async fn get(&self, key: &str) -> Result<ObjectReader, DestinationError>;
    /// Objects whose key starts with `prefix` (recursive, any order).
    async fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>, DestinationError>;
    /// Removes `key`; a missing object is not an error.
    async fn delete(&self, key: &str) -> Result<(), DestinationError>;
}

/// The stored configuration of a destination (secrets included; the
/// control plane keeps it encrypted).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DestinationConfig {
    /// S3-compatible object storage.
    S3(s3::S3Config),
    /// SFTP server.
    Sftp(sftp::SftpConfig),
    /// Directory on the machine running the pipeline.
    Local(local::LocalConfig),
    /// Another Kubeify server's agent.
    Mesh(mesh::MeshConfig),
}

impl fmt::Debug for DestinationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DestinationConfig({})", self.redacted())
    }
}

impl DestinationConfig {
    /// `s3`, `sftp`, `local`, `mesh`.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::S3(_) => "s3",
            Self::Sftp(_) => "sftp",
            Self::Local(_) => "local",
            Self::Mesh(_) => "mesh",
        }
    }

    /// Field errors (`(field, message)`), empty when valid.
    #[must_use]
    pub fn validate(&self) -> Vec<(String, String)> {
        match self {
            Self::S3(c) => c.validate(),
            Self::Sftp(c) => c.validate(),
            Self::Local(c) => c.validate(),
            Self::Mesh(c) => c.validate(),
        }
    }

    /// [`Self::validate`] for reading a copy (disaster recovery).
    #[must_use]
    pub fn validate_read(&self) -> Vec<(String, String)> {
        match self {
            Self::Local(c) => c.validate_read(),
            other => other.validate(),
        }
    }

    /// The configuration without secrets (what the API returns): secret
    /// fields are replaced by `true`/`false` "is set" flags.
    #[must_use]
    pub fn redacted(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(o) = v.as_object_mut() {
            for k in SECRET_FIELDS {
                if let Some(x) = o.remove(*k) {
                    let set = match &x {
                        serde_json::Value::String(s) => !s.is_empty(),
                        serde_json::Value::Null => false,
                        _ => true,
                    };
                    o.insert(format!("{k}_set"), serde_json::Value::Bool(set));
                }
            }
        }
        v
    }

    /// Keeps secrets of `previous` for secret fields left empty in `self`
    /// (an update that does not resend the password keeps it).
    pub fn keep_secrets_from(&mut self, previous: &Self) {
        match (self, previous) {
            (Self::S3(n), Self::S3(o)) if n.secret_access_key.is_empty() => {
                n.secret_access_key.clone_from(&o.secret_access_key);
            }
            (Self::Sftp(n), Self::Sftp(o))
                if n.password.as_deref().is_none_or(str::is_empty)
                    && n.private_key.as_deref().is_none_or(str::is_empty) =>
            {
                n.password.clone_from(&o.password);
                n.private_key.clone_from(&o.private_key);
            }
            (Self::Mesh(n), Self::Mesh(o)) if n.token.is_empty() => {
                n.token.clone_from(&o.token);
            }
            _ => {}
        }
    }
}

/// Fields holding secrets (removed by [`DestinationConfig::redacted`]).
pub const SECRET_FIELDS: &[&str] = &["secret_access_key", "password", "private_key", "token"];

/// How destinations may be reached.
#[derive(Debug, Clone, Default)]
pub struct OpenContext {
    /// Allow loopback/private/ULA endpoints (instance setting
    /// `backup.allow_private_endpoints`). Metadata and link-local
    /// addresses are refused regardless.
    pub allow_private_endpoints: bool,
    /// Client identity for mesh destinations (agents only).
    pub mesh_tls: Option<mesh::MeshTls>,
    /// Only reading a copy (disaster recovery): local roots get the basic
    /// path rules, not those of destinations Kubeify writes to.
    pub read_only: bool,
    /// More networks (CIDRs) S3 and SFTP endpoints must not resolve to
    /// unless private endpoints are allowed, beyond this machine's own
    /// addresses: in the control plane, the control-plane hosts'
    /// interface addresses (the server runs in a container and cannot see
    /// them), the mesh overlay and the stack's Docker networks.
    pub refused_networks: Vec<String>,
}

/// Opens a destination.
pub async fn open(
    cfg: &DestinationConfig,
    ctx: &OpenContext,
) -> Result<Box<dyn Destination>, DestinationError> {
    let errs = if ctx.read_only {
        cfg.validate_read()
    } else {
        cfg.validate()
    };
    if let Some((field, msg)) = errs.first() {
        return Err(DestinationError::Config(format!("{field}: {msg}")));
    }
    Ok(match cfg {
        DestinationConfig::S3(c) => Box::new(s3::S3::connect(c, ctx).await?),
        DestinationConfig::Sftp(c) => Box::new(sftp::Sftp::connect(c, ctx).await?),
        DestinationConfig::Local(c) if ctx.read_only => Box::new(local::Local::new_read_only(c)?),
        DestinationConfig::Local(c) => Box::new(local::Local::new(c)?),
        DestinationConfig::Mesh(c) => Box::new(mesh::MeshClient::new(c, ctx)?),
    })
}

/// Result of [`test_connection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReport {
    /// Write, read back and delete all worked.
    pub ok: bool,
    /// Plain-language outcome.
    pub message: String,
    /// SFTP: the server's host key (OpenSSH format) to pin, when the
    /// configuration has none yet or it differs.
    pub observed_host_key: Option<String>,
    /// SFTP: SHA-256 fingerprint of `observed_host_key`.
    pub observed_host_key_fingerprint: Option<String>,
    /// Round trip in milliseconds.
    pub latency_ms: u64,
}

/// Checks a destination: writes a small probe object, reads it back and
/// removes it. SFTP without a pinned host key only reports the key.
pub async fn test_connection(
    cfg: &DestinationConfig,
    ctx: &OpenContext,
) -> Result<TestReport, DestinationError> {
    let started = Instant::now();
    if let DestinationConfig::Sftp(c) = cfg {
        let observed = sftp::scan_host_key(c, ctx).await?;
        let fp = sftp::fingerprint(&observed).ok();
        match c.host_key.as_deref().filter(|k| !k.trim().is_empty()) {
            None => {
                return Ok(TestReport {
                    ok: false,
                    message: "the server's host key is not pinned yet: compare its fingerprint and pin it".into(),
                    observed_host_key: Some(observed),
                    observed_host_key_fingerprint: fp,
                    latency_ms: elapsed_ms(started),
                });
            }
            Some(pinned) if !sftp::same_key(pinned, &observed) => {
                return Ok(TestReport {
                    ok: false,
                    message: "the server's host key does not match the pinned key".into(),
                    observed_host_key: Some(observed),
                    observed_host_key_fingerprint: fp,
                    latency_ms: elapsed_ms(started),
                });
            }
            Some(_) => {}
        }
    }
    let dest = open(cfg, ctx).await?;
    let key = format!("kubeify-test/{}.probe", uuid::Uuid::now_v7().simple());
    let payload = format!("kubeify destination test {}", uuid::Uuid::now_v7());
    dest.put(
        &key,
        Box::pin(std::io::Cursor::new(payload.clone().into_bytes())),
    )
    .await?;
    let mut back = Vec::new();
    let read = async {
        let mut r = dest.get(&key).await?;
        r.read_to_end(&mut back).await?;
        Ok::<_, DestinationError>(())
    }
    .await;
    let deleted = dest.delete(&key).await;
    read?;
    deleted?;
    let ok = back == payload.as_bytes();
    Ok(TestReport {
        ok,
        message: if ok {
            "write, read and delete succeeded".into()
        } else {
            "the object read back differs from what was written".into()
        },
        observed_host_key: None,
        observed_host_key_fingerprint: None,
        latency_ms: elapsed_ms(started),
    })
}

fn elapsed_ms(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Whether `key` is a valid object key: relative, `/`-separated segments
/// of `[A-Za-z0-9._-]`, no empty, `.` or `..` segment, at most 512 bytes.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 512
        && key.split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// Whether `prefix` is a valid list prefix (empty, or a key optionally
/// ending in `/`).
#[must_use]
pub fn valid_prefix(prefix: &str) -> bool {
    prefix.is_empty() || valid_key(prefix.strip_suffix('/').unwrap_or(prefix))
}

pub(crate) fn check_key(key: &str) -> Result<(), DestinationError> {
    if valid_key(key) {
        Ok(())
    } else {
        Err(DestinationError::Config(format!(
            "invalid object key {key:?}"
        )))
    }
}

pub(crate) fn check_prefix(prefix: &str) -> Result<(), DestinationError> {
    if valid_prefix(prefix) {
        Ok(())
    } else {
        Err(DestinationError::Config(format!(
            "invalid object prefix {prefix:?}"
        )))
    }
}

/// Normalizes a configured prefix/path segment list: trims slashes,
/// refuses `.`/`..` and odd characters. Empty stays empty.
pub(crate) fn normalize_prefix(p: &str) -> Result<String, String> {
    let t = p.trim().trim_matches('/');
    if t.is_empty() {
        return Ok(String::new());
    }
    if valid_key(t) {
        Ok(t.to_owned())
    } else {
        Err("use letters, digits, '.', '_', '-' and '/' (no '..')".into())
    }
}

/// An in-memory destination (tests, dry runs).
#[derive(Debug, Default, Clone)]
pub struct MemoryDestination {
    objects: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>,
}

impl MemoryDestination {
    /// Raw bytes of an object (tests: tampering).
    #[must_use]
    pub fn raw(&self, key: &str) -> Option<Vec<u8>> {
        self.objects.lock().ok()?.get(key).cloned()
    }

    /// Replaces an object's raw bytes (tests: tampering).
    pub fn set_raw(&self, key: &str, data: Vec<u8>) {
        if let Ok(mut m) = self.objects.lock() {
            m.insert(key.to_owned(), data);
        }
    }
}

#[async_trait]
impl Destination for MemoryDestination {
    fn describe(&self) -> String {
        "memory".into()
    }

    async fn put(&self, key: &str, mut body: ObjectReader) -> Result<u64, DestinationError> {
        check_key(key)?;
        let mut buf = Vec::new();
        body.read_to_end(&mut buf).await?;
        let n = buf.len() as u64;
        self.set_raw(key, buf);
        Ok(n)
    }

    async fn get(&self, key: &str) -> Result<ObjectReader, DestinationError> {
        check_key(key)?;
        self.raw(key)
            .map(|b| Box::pin(std::io::Cursor::new(b)) as ObjectReader)
            .ok_or_else(|| DestinationError::NotFound(key.to_owned()))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>, DestinationError> {
        check_prefix(prefix)?;
        let m = self
            .objects
            .lock()
            .map_err(|_| DestinationError::Io("poisoned".into()))?;
        Ok(m.iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| ObjectInfo {
                key: k.clone(),
                size: v.len() as u64,
                modified: None,
            })
            .collect())
    }

    async fn delete(&self, key: &str) -> Result<(), DestinationError> {
        check_key(key)?;
        if let Ok(mut m) = self.objects.lock() {
            m.remove(key);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        for k in [
            "a",
            "self/0190/manifest.json",
            "workloads/x-y/z_1/db.dump.kbk",
        ] {
            assert!(valid_key(k), "{k}");
        }
        for k in [
            "",
            "/a",
            "a/",
            "a//b",
            "../a",
            "a/../b",
            "a/./b",
            "a b",
            "a\\b",
            "ä",
            &"a".repeat(513),
        ] {
            assert!(!valid_key(k), "{k}");
        }
        assert!(valid_prefix(""));
        assert!(valid_prefix("self/"));
        assert!(!valid_prefix("/self"));
        assert_eq!(normalize_prefix("/backups/prod/").unwrap(), "backups/prod");
        assert!(normalize_prefix("a/../b").is_err());
    }

    #[test]
    fn redaction_hides_every_secret() {
        let cfgs = [
            DestinationConfig::S3(s3::S3Config {
                endpoint: "https://s3.example.com".into(),
                region: "us-east-1".into(),
                bucket: "b".into(),
                prefix: String::new(),
                path_style: true,
                access_key_id: "AKID".into(),
                secret_access_key: "s3cr3t-value".into(),
                ca_pem: None,
            }),
            DestinationConfig::Sftp(sftp::SftpConfig {
                host: "sftp.example.com".into(),
                port: 22,
                username: "u".into(),
                password: Some("s3cr3t-value".into()),
                private_key: Some("s3cr3t-value".into()),
                path: "/backups".into(),
                host_key: None,
            }),
            DestinationConfig::Mesh(mesh::MeshConfig {
                endpoint: "10.0.0.2:8447".into(),
                server_uri: "spiffe://x/server/1".into(),
                namespace: "d".into(),
                token: "s3cr3t-value".into(),
            }),
        ];
        for c in cfgs {
            let r = c.redacted().to_string();
            assert!(!r.contains("s3cr3t"), "{r}");
            assert!(!format!("{c:?}").contains("s3cr3t"));
            assert!(r.contains("_set\":true"), "{r}");
        }
    }

    #[test]
    fn updates_keep_unsent_secrets() {
        let old = DestinationConfig::Mesh(mesh::MeshConfig {
            endpoint: "a:1".into(),
            server_uri: "u".into(),
            namespace: "d".into(),
            token: "t".into(),
        });
        let mut new = DestinationConfig::Mesh(mesh::MeshConfig {
            endpoint: "b:1".into(),
            server_uri: "u".into(),
            namespace: "d".into(),
            token: String::new(),
        });
        new.keep_secrets_from(&old);
        let DestinationConfig::Mesh(m) = new else {
            unreachable!()
        };
        assert_eq!(m.token, "t");
        assert_eq!(m.endpoint, "b:1");
    }

    #[tokio::test]
    async fn memory_round_trip() {
        let m = MemoryDestination::default();
        m.put("a/b", Box::pin(std::io::Cursor::new(b"hi".to_vec())))
            .await
            .unwrap();
        let mut s = String::new();
        m.get("a/b")
            .await
            .unwrap()
            .read_to_string(&mut s)
            .await
            .unwrap();
        assert_eq!(s, "hi");
        assert_eq!(m.list("a/").await.unwrap().len(), 1);
        m.delete("a/b").await.unwrap();
        assert!(matches!(
            m.get("a/b").await,
            Err(DestinationError::NotFound(_))
        ));
    }
}
