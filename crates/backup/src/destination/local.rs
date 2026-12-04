//! A directory on the machine running the pipeline: the agent of the
//! server the destination names, or the CLI's own disk for disaster
//! recovery.
//!
//! Directories are created 0700 and files 0600 (root-owned on servers, so
//! other host users cannot read the encrypted objects or list them).
//! Objects are written to a hidden temporary name and renamed into place
//! after `fsync`, so a reader never sees half an object. System
//! directories are refused as roots.
//!
//! Destinations written to (configured in Kubeify, opened by agents) are
//! stricter ([`check_write_root`]): no home directories, temporary
//! directories or other services' data (`/root`, `/home`, `/tmp`,
//! `/var/lib/postgresql`, ...), and on the machine itself no symlink and
//! no world-writable directory on the way to the root (another local user
//! could redirect or replace the backups). Disaster recovery only reads a
//! copy the operator placed anywhere ([`Local::new_read_only`]).

use std::path::{Component, Path, PathBuf};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;

use super::{Destination, DestinationError, ObjectInfo, ObjectReader, check_key, check_prefix};

/// Configuration of a local destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalConfig {
    /// Absolute directory (created when missing).
    pub path: String,
}

/// Roots that are never accepted (and nothing below them).
const FORBIDDEN: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/proc",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/kubelet",
    "/var/lib/rancher",
    "/var/lib/kubeify-agent",
    "/var/run",
];

/// Roots refused for destinations Kubeify writes to (and nothing below
/// them): home and temporary directories, other services' data.
const SENSITIVE: &[&str] = &[
    "/root",
    "/home",
    "/tmp",
    "/var/tmp",
    "/var/log",
    "/var/spool",
    "/var/mail",
    "/var/lib/postgresql",
    "/var/lib/mysql",
    "/var/lib/redis",
    "/var/lib/mongodb",
    "/var/lib/kubeify",
    "/var/lib/systemd",
    "/var/lib/apt",
    "/var/lib/dpkg",
    "/var/cache",
    "/opt/kubeify",
];

impl LocalConfig {
    /// Field errors (a destination Kubeify writes to: [`check_write_root`]).
    #[must_use]
    pub fn validate(&self) -> Vec<(String, String)> {
        match check_write_root(&self.path) {
            Ok(_) => Vec::new(),
            Err(m) => vec![("path".into(), m)],
        }
    }

    /// Field errors for reading a copy (disaster recovery).
    #[must_use]
    pub fn validate_read(&self) -> Vec<(String, String)> {
        match check_root(&self.path) {
            Ok(_) => Vec::new(),
            Err(m) => vec![("path".into(), m)],
        }
    }
}

/// Test builds may write below the system temporary directory (test
/// fixtures live there); release builds never.
#[cfg(any(test, feature = "test-local-roots"))]
fn test_exempt(p: &Path) -> bool {
    let tmp = std::env::temp_dir();
    p.starts_with(&tmp) && p != tmp
}

#[cfg(not(any(test, feature = "test-local-roots")))]
fn test_exempt(_p: &Path) -> bool {
    false
}

/// [`check_root`] plus the roots refused for destinations Kubeify writes
/// to ([`SENSITIVE`]).
pub fn check_write_root(path: &str) -> Result<PathBuf, String> {
    let out = check_root(path)?;
    if test_exempt(&out) {
        return Ok(out);
    }
    for f in SENSITIVE {
        if out.starts_with(f) {
            return Err(format!(
                "{f} holds home directories, temporary files or another service's data; use a \
                 dedicated directory such as /srv/kubeify-backups or /var/backups/kubeify"
            ));
        }
    }
    Ok(out)
}

/// On this machine: every existing directory from `/` to `root` (and
/// `root` itself) is a real directory (no symlink) and not writable by
/// every user.
#[cfg(unix)]
pub fn check_on_disk(root: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut cur = PathBuf::from("/");
    let mut parts = vec![cur.clone()];
    for c in root.components() {
        if let Component::Normal(s) = c {
            cur.push(s);
            parts.push(cur.clone());
        }
    }
    let exempt_up_to = if test_exempt(root) {
        Some(std::env::temp_dir())
    } else {
        None
    };
    for p in parts {
        let m = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(format!("{}: {e}", p.display())),
        };
        let exempt = exempt_up_to.as_ref().is_some_and(|t| t.starts_with(&p));
        if m.file_type().is_symlink() && !exempt {
            return Err(format!(
                "{} is a symbolic link; name the real directory",
                p.display()
            ));
        }
        if !m.is_dir() && !m.file_type().is_symlink() {
            return Err(format!("{} is not a directory", p.display()));
        }
        if m.permissions().mode() & 0o002 != 0 && !exempt {
            return Err(format!(
                "{} is writable by every user, so another user could replace the backups",
                p.display()
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_on_disk(_root: &Path) -> Result<(), String> {
    Ok(())
}

/// Checks a local root: absolute, normalized, not a system directory.
pub fn check_root(path: &str) -> Result<PathBuf, String> {
    let p = Path::new(path.trim());
    if !p.is_absolute() {
        return Err("must be an absolute path".into());
    }
    if path.len() > 512 {
        return Err("at most 512 characters".into());
    }
    if path.trim().split('/').any(|s| s == "." || s == "..") {
        return Err("no '.' or '..' components".into());
    }
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(s) => {
                let s = s.to_str().ok_or("must be valid UTF-8")?;
                if s.chars().any(char::is_control) {
                    return Err("no control characters".into());
                }
                out.push(s);
            }
            _ => return Err("no '.' or '..' components".into()),
        }
    }
    if out == Path::new("/") {
        return Err("cannot be the root directory".into());
    }
    for f in FORBIDDEN {
        if out.starts_with(f) {
            return Err(format!("{f} is a system directory"));
        }
    }
    Ok(out)
}

/// A local destination.
#[derive(Debug, Clone)]
pub struct Local {
    root: PathBuf,
}

impl Local {
    /// Opens (does not create) a root Kubeify writes to: the path rules of
    /// [`check_write_root`] and the on-disk checks of [`check_on_disk`].
    pub fn new(cfg: &LocalConfig) -> Result<Self, DestinationError> {
        let root = check_write_root(&cfg.path)
            .map_err(|m| DestinationError::Config(format!("path: {m}")))?;
        check_on_disk(&root).map_err(|m| DestinationError::Config(format!("path: {m}")))?;
        Ok(Self { root })
    }

    /// Opens a copy to read (disaster recovery): only the basic path rules.
    pub fn new_read_only(cfg: &LocalConfig) -> Result<Self, DestinationError> {
        let root =
            check_root(&cfg.path).map_err(|m| DestinationError::Config(format!("path: {m}")))?;
        Ok(Self { root })
    }

    /// A destination at a trusted, program-chosen root (spool and store
    /// directories), skipping the user-input checks of [`check_root`].
    #[must_use]
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    fn path_of(&self, key: &str) -> PathBuf {
        let mut p = self.root.clone();
        for s in key.split('/') {
            p.push(s);
        }
        p
    }
}

async fn create_private_dirs(dir: &Path) -> Result<(), DestinationError> {
    let mut b = tokio::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    b.mode(0o700);
    b.create(dir).await?;
    Ok(())
}

#[async_trait]
impl Destination for Local {
    fn describe(&self) -> String {
        format!("local {}", self.root.display())
    }

    async fn put(&self, key: &str, mut body: ObjectReader) -> Result<u64, DestinationError> {
        check_key(key)?;
        let path = self.path_of(key);
        let dir = path
            .parent()
            .ok_or_else(|| DestinationError::Config("no parent directory".into()))?;
        create_private_dirs(dir).await?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("object");
        let tmp = dir.join(format!(".{name}.tmp-{}", uuid::Uuid::now_v7().simple()));
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp).await?;
        let res = async {
            let n = tokio::io::copy(&mut body, &mut f).await?;
            f.flush().await?;
            f.sync_all().await?;
            Ok::<u64, std::io::Error>(n)
        }
        .await;
        drop(f);
        match res {
            Ok(n) => {
                if let Err(e) = tokio::fs::rename(&tmp, &path).await {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(e.into());
                }
                Ok(n)
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                Err(DestinationError::Io(e.to_string()))
            }
        }
    }

    async fn get(&self, key: &str) -> Result<ObjectReader, DestinationError> {
        check_key(key)?;
        let f = tokio::fs::File::open(self.path_of(key))
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => DestinationError::NotFound(key.to_owned()),
                _ => DestinationError::Io(e.to_string()),
            })?;
        Ok(Box::pin(f))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>, DestinationError> {
        check_prefix(prefix)?;
        // Walk from the deepest directory the prefix names.
        let start_rel = match prefix.rfind('/') {
            Some(i) => &prefix[..i],
            None => "",
        };
        let start = if start_rel.is_empty() {
            self.root.clone()
        } else {
            self.path_of(start_rel)
        };
        let mut out = Vec::new();
        let mut stack = vec![(start, start_rel.to_owned())];
        while let Some((dir, rel)) = stack.pop() {
            let mut rd = match tokio::fs::read_dir(&dir).await {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            while let Some(entry) = rd.next_entry().await? {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let key = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                let ft = entry.file_type().await?;
                if ft.is_dir() {
                    if prefix.starts_with(&format!("{key}/")) || key.starts_with(prefix) {
                        stack.push((entry.path(), key));
                    }
                } else if ft.is_file() && key.starts_with(prefix) {
                    let md = entry.metadata().await?;
                    out.push(ObjectInfo {
                        key,
                        size: md.len(),
                        modified: md.modified().ok().map(OffsetDateTime::from),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn delete(&self, key: &str) -> Result<(), DestinationError> {
        check_key(key)?;
        let path = self.path_of(key);
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        // Remove directories left empty, up to (not including) the root.
        let mut dir = path.parent().map(Path::to_path_buf);
        while let Some(d) = dir {
            if d == self.root || !d.starts_with(&self.root) {
                break;
            }
            if tokio::fs::remove_dir(&d).await.is_err() {
                break;
            }
            dir = d.parent().map(Path::to_path_buf);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn roots() {
        assert!(check_root("/var/backups/kubeify").is_ok());
        assert!(check_root("/mnt/backup").is_ok());
        for bad in [
            "relative",
            "/",
            "/etc",
            "/etc/kubeify",
            "/proc/1",
            "/var/lib/docker/volumes",
            "/var/lib/kubeify-agent/x",
            "/a/../etc",
            "/a/./b",
        ] {
            assert!(check_root(bad).is_err(), "{bad}");
        }
        assert_eq!(check_root("/srv//b/").unwrap(), PathBuf::from("/srv/b"));
    }

    #[test]
    fn write_roots_refuse_sensitive_directories() {
        for bad in [
            "/root/backups",
            "/home/alice/b",
            "/tmp",
            "/var/tmp/x",
            "/var/lib/postgresql/16/main",
            "/var/log/kubeify",
        ] {
            assert!(check_write_root(bad).is_err(), "{bad}");
            // Disaster recovery may read a copy placed there.
            assert!(check_root(bad).is_ok(), "{bad}");
            assert!(LocalConfig { path: bad.into() }.validate_read().is_empty());
            assert!(!LocalConfig { path: bad.into() }.validate().is_empty());
        }
        for good in ["/srv/kubeify-backups", "/var/backups/kubeify", "/mnt/nas/k"] {
            assert!(check_write_root(good).is_ok(), "{good}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn on_disk_refuses_symlinks_and_world_writable_directories() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_on_disk(&real.join("store")).is_ok());
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let e = check_on_disk(&link.join("store")).unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        let e = Local::new(&LocalConfig {
            path: link.join("store").to_string_lossy().into_owned(),
        })
        .unwrap_err();
        assert!(e.to_string().contains("symbolic link"), "{e}");
        let open = tmp.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = check_on_disk(&open.join("store")).unwrap_err();
        assert!(e.contains("every user"), "{e}");
        // The root itself.
        let e = check_on_disk(&open).unwrap_err();
        assert!(e.contains("every user"), "{e}");
        // Reading a copy does not check.
        assert!(
            Local::new_read_only(&LocalConfig {
                path: link.join("store").to_string_lossy().into_owned(),
            })
            .is_ok()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn private_files_and_listing() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        let d = Local::new(&LocalConfig {
            path: root.to_string_lossy().into_owned(),
        })
        .unwrap();
        d.put("a/b/c.kbk", Box::pin(std::io::Cursor::new(vec![7_u8; 10])))
            .await
            .unwrap();
        d.put("a/x.json", Box::pin(std::io::Cursor::new(b"{}".to_vec())))
            .await
            .unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&root.join("a/b/c.kbk")), 0o600);
        assert_eq!(mode(&root.join("a/b")), 0o700);
        let mut keys: Vec<_> = d
            .list("a/")
            .await
            .unwrap()
            .into_iter()
            .map(|o| o.key)
            .collect();
        keys.sort();
        assert_eq!(keys, ["a/b/c.kbk", "a/x.json"]);
        assert_eq!(d.list("a/b/").await.unwrap().len(), 1);
        assert_eq!(d.list("zzz/").await.unwrap().len(), 0);
        let mut v = Vec::new();
        d.get("a/b/c.kbk")
            .await
            .unwrap()
            .read_to_end(&mut v)
            .await
            .unwrap();
        assert_eq!(v, vec![7_u8; 10]);
        d.delete("a/b/c.kbk").await.unwrap();
        d.delete("a/b/c.kbk").await.unwrap();
        assert!(!root.join("a/b").exists(), "empty directories are removed");
        assert!(root.join("a").exists());
    }
}
