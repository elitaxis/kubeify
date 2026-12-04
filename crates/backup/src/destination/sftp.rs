//! SFTP destinations (`russh` + `russh-sftp`, pure Rust).
//!
//! **Host key pinning**: a destination stores the server's host key
//! (OpenSSH public key line). Every connection compares the key the server
//! presents with the pinned one and aborts the handshake on a mismatch,
//! before authenticating. A destination without a pinned key can only be
//! *scanned* ([`scan_host_key`]): the API's test-connection step shows the
//! key and its SHA-256 fingerprint and pinning it is an explicit update
//! (trust on first use, decided by a person).
//!
//! Authentication by password or OpenSSH private key (unencrypted).
//! Objects are written to a temporary name and renamed into place.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex as AsyncMutex;

use super::{
    Destination, DestinationError, ObjectInfo, ObjectReader, OpenContext, check_key, check_prefix,
};

/// Configuration of an SFTP destination.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpConfig {
    /// Host name or address.
    pub host: String,
    /// Port (22).
    #[serde(default = "default_port")]
    pub port: u16,
    /// User name.
    pub username: String,
    /// Password (write-only in the API).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// OpenSSH private key, unencrypted (write-only in the API).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    /// Remote directory (absolute, or relative to the login directory).
    pub path: String,
    /// The pinned host key (`ssh-ed25519 AAAA...`); `None` until pinned.
    #[serde(default)]
    pub host_key: Option<String>,
}

const fn default_port() -> u16 {
    22
}

impl std::fmt::Debug for SftpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("path", &self.path)
            .field("host_key", &self.host_key)
            .finish_non_exhaustive()
    }
}

impl SftpConfig {
    /// Field errors.
    #[must_use]
    pub fn validate(&self) -> Vec<(String, String)> {
        let mut e = Vec::new();
        let h = self.host.trim_matches(['[', ']']);
        if h.is_empty()
            || h.len() > 253
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        {
            e.push(("host".into(), "a host name or IP address".into()));
        }
        if self.port == 0 {
            e.push(("port".into(), "1-65535".into()));
        }
        if self.username.is_empty()
            || self.username.len() > 64
            || self.username.chars().any(char::is_control)
        {
            e.push(("username".into(), "required".into()));
        }
        let pw = self.password.as_deref().is_some_and(|p| !p.is_empty());
        let key = self.private_key.as_deref().is_some_and(|p| !p.is_empty());
        if !pw && !key {
            e.push((
                "password".into(),
                "a password or a private key is required".into(),
            ));
        }
        if let Some(k) = self.private_key.as_deref().filter(|k| !k.is_empty())
            && russh::keys::decode_secret_key(k, None).is_err()
        {
            e.push((
                "private_key".into(),
                "an unencrypted OpenSSH private key".into(),
            ));
        }
        if let Some(k) = self.host_key.as_deref().filter(|k| !k.trim().is_empty())
            && PublicKey::from_openssh(k.trim()).is_err()
        {
            e.push((
                "host_key".into(),
                "an OpenSSH public key line (ssh-ed25519 AAAA...)".into(),
            ));
        }
        if self.path.is_empty()
            || self.path.len() > 512
            || self.path.split('/').any(|s| s == "..")
            || self.path.chars().any(char::is_control)
        {
            e.push(("path".into(), "a directory without '..'".into()));
        }
        e
    }
}

/// SHA-256 fingerprint (`SHA256:...`) of an OpenSSH public key line.
pub fn fingerprint(openssh: &str) -> Result<String, DestinationError> {
    let k = PublicKey::from_openssh(openssh.trim())
        .map_err(|_| DestinationError::Config("host_key: not an OpenSSH public key".into()))?;
    Ok(k.fingerprint(HashAlg::Sha256).to_string())
}

/// Whether two OpenSSH public key lines name the same key (comments
/// ignored).
#[must_use]
pub fn same_key(a: &str, b: &str) -> bool {
    match (
        PublicKey::from_openssh(a.trim()),
        PublicKey::from_openssh(b.trim()),
    ) {
        (Ok(x), Ok(y)) => x.key_data() == y.key_data(),
        _ => false,
    }
}

/// What the handshake checks.
#[derive(Debug, Clone)]
enum Expect {
    /// Accept any key and record it (scan only; nothing is sent).
    Scan(Arc<Mutex<Option<String>>>),
    /// Accept exactly this key.
    Pinned(PublicKey),
}

#[derive(Debug)]
struct Handler {
    expect: Expect,
    mismatch: Arc<Mutex<Option<String>>>,
}

impl russh::client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        let line = key.to_openssh().unwrap_or_default();
        match &self.expect {
            Expect::Scan(seen) => {
                if let Ok(mut s) = seen.lock() {
                    *s = Some(line);
                }
                // Abort: a scan never authenticates.
                Ok(false)
            }
            Expect::Pinned(pinned) => {
                let ok = pinned.key_data() == key.key_data();
                if !ok && let Ok(mut m) = self.mismatch.lock() {
                    *m = Some(line);
                }
                Ok(ok)
            }
        }
    }
}

fn ssh_config() -> Arc<russh::client::Config> {
    Arc::new(russh::client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 4,
        nodelay: true,
        ..russh::client::Config::default()
    })
}

async fn tcp(
    cfg: &SftpConfig,
    ctx: &OpenContext,
) -> Result<tokio::net::TcpStream, DestinationError> {
    let addrs =
        crate::net::resolve_checked(&cfg.host, cfg.port, ctx.allow_private_endpoints).await?;
    let mut last = None;
    for a in addrs {
        match tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect(a)).await
        {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = Some(e.to_string()),
            Err(_) => last = Some("timed out".into()),
        }
    }
    Err(DestinationError::Unreachable(format!(
        "{}:{}: {}",
        cfg.host,
        cfg.port,
        last.unwrap_or_default()
    )))
}

/// Connects without authenticating and returns the server's host key
/// (OpenSSH format).
pub async fn scan_host_key(
    cfg: &SftpConfig,
    ctx: &OpenContext,
) -> Result<String, DestinationError> {
    let seen = Arc::new(Mutex::new(None));
    let stream = tcp(cfg, ctx).await?;
    let h = Handler {
        expect: Expect::Scan(seen.clone()),
        mismatch: Arc::new(Mutex::new(None)),
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(20),
        russh::client::connect_stream(ssh_config(), stream, h),
    )
    .await;
    let key = seen.lock().ok().and_then(|s| s.clone());
    key.ok_or_else(|| {
        DestinationError::Unreachable(format!(
            "{}:{} did not present an SSH host key",
            cfg.host, cfg.port
        ))
    })
}

/// A connected SFTP destination.
pub struct Sftp {
    describe: String,
    root: String,
    // Kept alive for the session's lifetime.
    _ssh: russh::client::Handle<Handler>,
    sftp: AsyncMutex<SftpSession>,
}

impl std::fmt::Debug for Sftp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe)
    }
}

impl Sftp {
    /// Connects, checks the pinned host key, authenticates and opens the
    /// SFTP subsystem.
    pub async fn connect(cfg: &SftpConfig, ctx: &OpenContext) -> Result<Self, DestinationError> {
        let pinned = cfg
            .host_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| {
                DestinationError::HostKey(
                    "the server's host key is not pinned (run the connection test and pin it)"
                        .into(),
                )
            })?;
        let pinned = PublicKey::from_openssh(pinned.trim())
            .map_err(|_| DestinationError::Config("host_key: not an OpenSSH public key".into()))?;
        let mismatch = Arc::new(Mutex::new(None));
        let stream = tcp(cfg, ctx).await?;
        let h = Handler {
            expect: Expect::Pinned(pinned),
            mismatch: mismatch.clone(),
        };
        let connected = tokio::time::timeout(
            Duration::from_secs(30),
            russh::client::connect_stream(ssh_config(), stream, h),
        )
        .await
        .map_err(|_| DestinationError::Unreachable("SSH handshake timed out".into()))?;
        let mut ssh = match connected {
            Ok(s) => s,
            Err(e) => {
                if let Some(seen) = mismatch.lock().ok().and_then(|m| m.clone()) {
                    let fp = fingerprint(&seen).unwrap_or_default();
                    return Err(DestinationError::HostKey(format!(
                        "the server presented a different host key ({fp}) than the pinned one; refusing to connect"
                    )));
                }
                return Err(DestinationError::Unreachable(format!("SSH: {e}")));
            }
        };
        let mut authed = false;
        if let Some(k) = cfg.private_key.as_deref().filter(|k| !k.is_empty()) {
            let key = russh::keys::decode_secret_key(k, None)
                .map_err(|_| DestinationError::Config("private_key: not usable".into()))?;
            let hash = ssh.best_supported_rsa_hash().await.ok().flatten().flatten();
            let r = ssh
                .authenticate_publickey(
                    cfg.username.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
                .map_err(|e| DestinationError::Auth(e.to_string()))?;
            authed = r.success();
        }
        if !authed && let Some(p) = cfg.password.as_deref().filter(|p| !p.is_empty()) {
            let r = ssh
                .authenticate_password(cfg.username.clone(), p)
                .await
                .map_err(|e| DestinationError::Auth(e.to_string()))?;
            authed = r.success();
        }
        if !authed {
            return Err(DestinationError::Auth(format!(
                "the server rejected the credentials of {}",
                cfg.username
            )));
        }
        let channel = ssh
            .channel_open_session()
            .await
            .map_err(|e| DestinationError::Remote(format!("SSH channel: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| DestinationError::Remote(format!("SFTP subsystem: {e}")))?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| DestinationError::Remote(format!("SFTP: {e}")))?;
        let root = cfg.path.trim_end_matches('/').to_owned();
        let root = if root.is_empty() {
            "/".to_owned()
        } else {
            root
        };
        Ok(Self {
            describe: format!(
                "sftp {}@{}:{}{}",
                cfg.username, cfg.host, cfg.port, cfg.path
            ),
            root,
            _ssh: ssh,
            sftp: AsyncMutex::new(sftp),
        })
    }

    fn path_of(&self, key: &str) -> String {
        if self.root == "/" {
            format!("/{key}")
        } else {
            format!("{}/{key}", self.root)
        }
    }

    async fn mkdirs(&self, s: &SftpSession, dir: &str) -> Result<(), DestinationError> {
        // Create each missing component below the root.
        let rel = dir
            .strip_prefix(&self.root)
            .unwrap_or(dir)
            .trim_start_matches('/');
        let mut cur = self.root.clone();
        if !s.try_exists(cur.clone()).await.unwrap_or(false) {
            s.create_dir(cur.clone()).await.map_err(sftp_err)?;
        }
        for seg in rel.split('/').filter(|x| !x.is_empty()) {
            cur = if cur == "/" {
                format!("/{seg}")
            } else {
                format!("{cur}/{seg}")
            };
            if !s.try_exists(cur.clone()).await.unwrap_or(false) {
                match s.create_dir(cur.clone()).await {
                    Ok(()) => {
                        let mut a = FileAttributes::empty();
                        a.permissions = Some(0o700);
                        let _ = s.set_metadata(cur.clone(), a).await;
                    }
                    Err(e) => {
                        if !s.try_exists(cur.clone()).await.unwrap_or(false) {
                            return Err(sftp_err(e));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn sftp_err(e: russh_sftp::client::error::Error) -> DestinationError {
    let s = e.to_string();
    if s.to_ascii_lowercase().contains("no such file") {
        DestinationError::NotFound(s)
    } else {
        DestinationError::Remote(format!("SFTP: {s}"))
    }
}

#[async_trait]
impl Destination for Sftp {
    fn describe(&self) -> String {
        self.describe.clone()
    }

    async fn put(&self, key: &str, mut body: ObjectReader) -> Result<u64, DestinationError> {
        check_key(key)?;
        let path = self.path_of(key);
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
        let tmp = format!("{dir}/.{name}.tmp-{}", uuid::Uuid::now_v7().simple());
        let s = self.sftp.lock().await;
        self.mkdirs(&s, dir).await?;
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(0o600);
        let mut f = s
            .open_with_flags_and_attributes(
                tmp.clone(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                attrs,
            )
            .await
            .map_err(sftp_err)?;
        let copied = async {
            let n = tokio::io::copy(&mut body, &mut f).await?;
            f.flush().await?;
            f.shutdown().await?;
            Ok::<u64, std::io::Error>(n)
        }
        .await;
        drop(f);
        let n = match copied {
            Ok(n) => n,
            Err(e) => {
                let _ = s.remove_file(tmp).await;
                return Err(DestinationError::Remote(format!("SFTP write: {e}")));
            }
        };
        // posix-rename replaces atomically; plain rename fails when the
        // target exists on some servers.
        let renamed = match s.posix_rename(tmp.clone(), path.clone()).await {
            Ok(true) => Ok(()),
            _ => {
                let _ = s.remove_file(path.clone()).await;
                s.rename(tmp.clone(), path.clone()).await.map_err(sftp_err)
            }
        };
        if let Err(e) = renamed {
            let _ = s.remove_file(tmp).await;
            return Err(e);
        }
        Ok(n)
    }

    async fn get(&self, key: &str) -> Result<ObjectReader, DestinationError> {
        check_key(key)?;
        let s = self.sftp.lock().await;
        let f = s
            .open(self.path_of(key))
            .await
            .map_err(|e| match sftp_err(e) {
                DestinationError::NotFound(_) => DestinationError::NotFound(key.to_owned()),
                o => o,
            })?;
        Ok(Box::pin(f))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>, DestinationError> {
        check_prefix(prefix)?;
        let start_rel = prefix.rfind('/').map_or("", |i| &prefix[..i]).to_owned();
        let s = self.sftp.lock().await;
        let mut out = Vec::new();
        let mut stack = vec![start_rel];
        while let Some(rel) = stack.pop() {
            let dir = if rel.is_empty() {
                self.root.clone()
            } else {
                self.path_of(&rel)
            };
            let rd = match s.read_dir(dir).await {
                Ok(rd) => rd,
                Err(e) => match sftp_err(e) {
                    DestinationError::NotFound(_) => continue,
                    o => return Err(o),
                },
            };
            for entry in rd {
                let name = entry.file_name();
                if name.starts_with('.') {
                    continue;
                }
                let key = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                let md = entry.metadata();
                if md.is_dir() {
                    if prefix.starts_with(&format!("{key}/")) || key.starts_with(prefix) {
                        stack.push(key);
                    }
                } else if key.starts_with(prefix) {
                    out.push(ObjectInfo {
                        key,
                        size: md.size.unwrap_or(0),
                        modified: md
                            .mtime
                            .and_then(|t| OffsetDateTime::from_unix_timestamp(i64::from(t)).ok()),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn delete(&self, key: &str) -> Result<(), DestinationError> {
        check_key(key)?;
        let s = self.sftp.lock().await;
        match s.remove_file(self.path_of(key)).await {
            Ok(()) => {}
            Err(e) => match sftp_err(e) {
                DestinationError::NotFound(_) => return Ok(()),
                o => return Err(o),
            },
        }
        // Remove directories left empty below the root.
        let mut rel = key.rsplit_once('/').map(|(d, _)| d.to_owned());
        while let Some(r) = rel {
            if s.remove_dir(self.path_of(&r)).await.is_err() {
                break;
            }
            rel = r.rsplit_once('/').map(|(d, _)| d.to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl host-a";
    const ED2: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

    fn cfg() -> SftpConfig {
        SftpConfig {
            host: "sftp.example.com".into(),
            port: 22,
            username: "backup".into(),
            password: Some("pw".into()),
            private_key: None,
            path: "/srv/backups".into(),
            host_key: Some(ED.into()),
        }
    }

    #[test]
    fn host_keys() {
        assert!(same_key(ED, &ED.replace(" host-a", " other-comment")));
        assert!(!same_key(ED, ED2));
        assert!(!same_key(ED, "garbage"));
        let fp = fingerprint(ED).unwrap();
        assert!(fp.starts_with("SHA256:"), "{fp}");
        assert!(fingerprint("ssh-ed25519 nope").is_err());
    }

    #[test]
    fn validation() {
        assert!(cfg().validate().is_empty());
        let mut c = cfg();
        c.password = None;
        assert!(!c.validate().is_empty(), "needs a credential");
        let mut c = cfg();
        c.host_key = Some("not a key".into());
        assert!(!c.validate().is_empty());
        let mut c = cfg();
        c.path = "/a/../etc".into();
        assert!(!c.validate().is_empty());
        let mut c = cfg();
        c.host = "a b".into();
        assert!(!c.validate().is_empty());
    }

    #[tokio::test]
    async fn refuses_without_a_pinned_key_and_guards_ssrf() {
        let mut c = cfg();
        c.host_key = None;
        assert!(matches!(
            Sftp::connect(&c, &OpenContext::default()).await,
            Err(DestinationError::HostKey(_))
        ));
        let mut c = cfg();
        c.host = "169.254.169.254".into();
        assert!(matches!(
            scan_host_key(&c, &OpenContext::default()).await,
            Err(DestinationError::Refused(_))
        ));
    }
}
