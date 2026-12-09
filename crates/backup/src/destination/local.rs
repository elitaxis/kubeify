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
use tokio::io::AsyncWriteExt as _;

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

/// Why a directory on the way to a root Kubeify writes to is unsafe
/// (`None`: safe): owned by a user other than root (or this process's
/// user), writable by every user, or writable by a group other than root's.
/// Any of them could swap a directory for a symbolic link and redirect the
/// agent's (root's) writes.
#[cfg(unix)]
fn unsafe_dir(p: &Path, uid: u32, gid: u32, mode: u32) -> Option<String> {
    let euid = rustix::process::geteuid().as_raw();
    if uid != 0 && uid != euid {
        return Some(format!(
            "{} is owned by another user (uid {uid}), who could redirect the backups; make it \
             owned by root",
            p.display()
        ));
    }
    if mode & 0o002 != 0 {
        return Some(format!(
            "{} is writable by every user, so another user could replace the backups",
            p.display()
        ));
    }
    if mode & 0o020 != 0 && gid != 0 {
        return Some(format!(
            "{} is writable by its group (gid {gid}), whose members could replace the backups",
            p.display()
        ));
    }
    None
}

/// The directories from `/` to `root` (both included).
fn ancestors_of(root: &Path) -> Vec<PathBuf> {
    let mut cur = PathBuf::from("/");
    let mut parts = vec![cur.clone()];
    for c in root.components() {
        if let Component::Normal(s) = c {
            cur.push(s);
            parts.push(cur.clone());
        }
    }
    parts
}

/// On this machine: every existing directory from `/` to `root` (and
/// `root` itself) is a real directory (no symlink), owned by root and not
/// writable by other users ([`unsafe_dir`]).
#[cfg(unix)]
pub fn check_on_disk(root: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let exempt_up_to = if test_exempt(root) {
        Some(std::env::temp_dir())
    } else {
        None
    };
    for p in ancestors_of(root) {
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
        if !exempt && let Some(why) = unsafe_dir(&p, m.uid(), m.gid(), m.mode()) {
            return Err(why);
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

/// How a root is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootMode {
    /// A root Kubeify writes to (configured by users): walked from `/`
    /// without following symbolic links, every directory checked
    /// ([`unsafe_dir`]) on every operation.
    Strict,
    /// A program-chosen root (spool, store) or a copy an operator placed
    /// (disaster recovery): opened as named.
    Trusted,
}

/// A local destination.
///
/// Every operation opens the root again (strict roots: checked again on
/// the way) and walks the key one directory at a time relative to it with
/// `O_NOFOLLOW`: a symbolic link planted below the root, or a directory
/// on the way swapped after the destination was opened, is refused instead
/// of followed.
#[derive(Debug, Clone)]
pub struct Local {
    root: PathBuf,
    mode: RootMode,
}

impl Local {
    /// Opens (does not create) a root Kubeify writes to: the path rules of
    /// [`check_write_root`] and the on-disk checks of [`check_on_disk`].
    pub fn new(cfg: &LocalConfig) -> Result<Self, DestinationError> {
        let root = check_write_root(&cfg.path)
            .map_err(|m| DestinationError::Config(format!("path: {m}")))?;
        check_on_disk(&root).map_err(|m| DestinationError::Config(format!("path: {m}")))?;
        Ok(Self {
            root,
            mode: RootMode::Strict,
        })
    }

    /// Opens a copy to read (disaster recovery): only the basic path rules.
    pub fn new_read_only(cfg: &LocalConfig) -> Result<Self, DestinationError> {
        let root =
            check_root(&cfg.path).map_err(|m| DestinationError::Config(format!("path: {m}")))?;
        Ok(Self {
            root,
            mode: RootMode::Trusted,
        })
    }

    /// A destination at a trusted, program-chosen root (spool and store
    /// directories), skipping the user-input checks of [`check_root`].
    #[must_use]
    pub fn at(root: PathBuf) -> Self {
        Self {
            root,
            mode: RootMode::Trusted,
        }
    }

    /// Runs `f` on a blocking thread.
    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, DestinationError> + Send + 'static,
    ) -> Result<T, DestinationError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || f(&this))
            .await
            .map_err(|e| DestinationError::Io(e.to_string()))?
    }
}

#[cfg(unix)]
mod fsat {
    //! Directory walks relative to open directories, never following
    //! symbolic links (`openat` with `O_NOFOLLOW`).

    use std::os::fd::{AsFd, OwnedFd};
    use std::path::Path;

    use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::{DestinationError, Local, RootMode, ancestors_of, test_exempt, unsafe_dir};

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    pub(super) fn err(what: &str, e: Errno) -> DestinationError {
        match e {
            Errno::NOENT => DestinationError::NotFound(what.to_owned()),
            Errno::LOOP | Errno::NOTDIR => DestinationError::Io(format!(
                "{what}: a symbolic link or not a directory; Kubeify does not follow links in a \
                 backup destination"
            )),
            other => DestinationError::Io(format!("{what}: {}", std::io::Error::from(other))),
        }
    }

    /// Opens directory `name` in `dir` (creating it 0700 when `create`).
    /// `None`: missing.
    pub(super) fn sub(
        dir: &impl AsFd,
        name: &str,
        create: bool,
        what: &str,
    ) -> Result<Option<OwnedFd>, DestinationError> {
        match rfs::openat(dir, name, DIR, Mode::empty()) {
            Ok(fd) => Ok(Some(fd)),
            Err(Errno::NOENT) if create => {
                match rfs::mkdirat(dir, name, Mode::from_raw_mode(0o700)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(err(what, e)),
                }
                rfs::openat(dir, name, DIR, Mode::empty())
                    .map(Some)
                    .map_err(|e| err(what, e))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(err(what, e)),
        }
    }

    /// The root directory (`None`: missing and not created).
    pub(super) fn root(l: &Local, create: bool) -> Result<Option<OwnedFd>, DestinationError> {
        match l.mode {
            RootMode::Trusted => {
                let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
                match rfs::open(&l.root, flags, Mode::empty()) {
                    Ok(fd) => Ok(Some(fd)),
                    Err(Errno::NOENT) if create => {
                        let mut b = std::fs::DirBuilder::new();
                        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
                        b.recursive(true).create(&l.root)?;
                        rfs::open(&l.root, flags, Mode::empty())
                            .map(Some)
                            .map_err(|e| err(&l.root.display().to_string(), e))
                    }
                    Err(Errno::NOENT) => Ok(None),
                    Err(e) => Err(err(&l.root.display().to_string(), e)),
                }
            }
            RootMode::Strict => strict_root(&l.root, create),
        }
    }

    /// Walks from `/` to `root` without following links, checking every
    /// directory on the way.
    fn strict_root(root: &Path, create: bool) -> Result<Option<OwnedFd>, DestinationError> {
        let exempt_up_to = test_exempt(root).then(std::env::temp_dir);
        let mut fd = rfs::open("/", DIR, Mode::empty()).map_err(|e| err("/", e))?;
        let parts = ancestors_of(root);
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| DestinationError::Config("path: not UTF-8".into()))?;
                let exempt = exempt_up_to.as_ref().is_some_and(|t| t.starts_with(p));
                // Test fixtures below a temporary directory that is itself
                // reached through a link (macOS /tmp) may follow it.
                let next = if exempt {
                    rfs::openat(&fd, name, DIR.difference(OFlags::NOFOLLOW), Mode::empty())
                        .map(Some)
                        .or_else(|e| if e == Errno::NOENT { Ok(None) } else { Err(e) })
                        .map_err(|e| err(&p.display().to_string(), e))?
                } else {
                    sub(&fd, name, create, &p.display().to_string())?
                };
                let Some(next) = next else {
                    return Ok(None);
                };
                fd = next;
            }
            let exempt = exempt_up_to.as_ref().is_some_and(|t| t.starts_with(p));
            if !exempt {
                let st = rfs::fstat(&fd).map_err(|e| err(&p.display().to_string(), e))?;
                if let Some(why) = unsafe_dir(p, st.st_uid, st.st_gid, st.st_mode) {
                    return Err(DestinationError::Config(format!("path: {why}")));
                }
            }
        }
        Ok(Some(fd))
    }

    /// The directories of `key` below the root (root first, then one per
    /// directory segment) and the last segment. `None`: missing.
    pub(super) fn parents(
        l: &Local,
        key: &str,
        create: bool,
    ) -> Result<Option<(Vec<OwnedFd>, String)>, DestinationError> {
        let Some(root) = root(l, create)? else {
            return Ok(None);
        };
        let segs: Vec<&str> = key.split('/').collect();
        let (last, dirs) = segs
            .split_last()
            .ok_or_else(|| DestinationError::Config("empty key".into()))?;
        let mut fds = vec![root];
        for d in dirs {
            let Some(cur) = fds.last() else { break };
            match sub(cur, d, create, key)? {
                Some(fd) => fds.push(fd),
                None => return Ok(None),
            }
        }
        Ok(Some((fds, (*last).to_owned())))
    }

    /// Opens a regular file to read, never through a link.
    pub(super) fn open_file(
        dir: &impl AsFd,
        name: &str,
        key: &str,
    ) -> Result<OwnedFd, DestinationError> {
        let fd = rfs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| err(key, e))?;
        let st = rfs::fstat(&fd).map_err(|e| err(key, e))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(DestinationError::Io(format!("{key}: not a regular file")));
        }
        Ok(fd)
    }

    /// Creates a new file 0600 (never through a link).
    pub(super) fn create_file(
        dir: &impl AsFd,
        name: &str,
        key: &str,
    ) -> Result<OwnedFd, DestinationError> {
        rfs::openat(
            dir,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| err(key, e))
    }

    /// An entry's type, size and modification time (not following links).
    pub(super) fn stat_entry(
        dir: &impl AsFd,
        name: &str,
    ) -> Result<(FileType, u64, i64), DestinationError> {
        let st = rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| err(name, e))?;
        Ok((
            FileType::from_raw_mode(st.st_mode),
            u64::try_from(st.st_size).unwrap_or(0),
            st.st_mtime,
        ))
    }

    /// Names in a directory.
    pub(super) fn names(dir: &impl AsFd) -> Result<Vec<String>, DestinationError> {
        let dup = rfs::openat(
            dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| err(".", e))?;
        let mut d = rfs::Dir::read_from(&dup).map_err(|e| err(".", e))?;
        let mut out = Vec::new();
        while let Some(entry) = d.read() {
            let entry = entry.map_err(|e| err(".", e))?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name != "." && name != ".." {
                out.push(name.to_owned());
            }
        }
        Ok(out)
    }

    pub(super) use rfs::{AtFlags as At, renameat, unlinkat};
}

#[cfg(unix)]
#[async_trait]
impl Destination for Local {
    fn describe(&self) -> String {
        format!("local {}", self.root.display())
    }

    async fn put(&self, key: &str, mut body: ObjectReader) -> Result<u64, DestinationError> {
        check_key(key)?;
        let k = key.to_owned();
        let tmp_name = format!(
            ".{}.tmp-{}",
            key.rsplit('/').next().unwrap_or("object"),
            uuid::Uuid::now_v7().simple()
        );
        let t = tmp_name.clone();
        let (fds, name, file) = self
            .blocking(move |l| {
                let (fds, name) = fsat::parents(l, &k, true)?
                    .ok_or_else(|| DestinationError::NotFound(k.clone()))?;
                let dir = fds
                    .last()
                    .ok_or_else(|| DestinationError::Config("no parent directory".into()))?;
                let file = fsat::create_file(dir, &t, &k)?;
                Ok((fds, name, file))
            })
            .await?;
        let mut f = tokio::fs::File::from_std(std::fs::File::from(file));
        let res = async {
            let n = tokio::io::copy(&mut body, &mut f).await?;
            f.flush().await?;
            f.sync_all().await?;
            Ok::<u64, std::io::Error>(n)
        }
        .await;
        drop(f);
        let k = key.to_owned();
        self.blocking(move |_| {
            let Some(dir) = fds.last() else {
                return Err(DestinationError::Config("no parent directory".into()));
            };
            match res {
                Ok(n) => {
                    if let Err(e) = fsat::renameat(dir, &tmp_name, dir, &name) {
                        let _ = fsat::unlinkat(dir, &tmp_name, fsat::At::empty());
                        return Err(fsat::err(&k, e));
                    }
                    Ok(n)
                }
                Err(e) => {
                    let _ = fsat::unlinkat(dir, &tmp_name, fsat::At::empty());
                    Err(DestinationError::Io(e.to_string()))
                }
            }
        })
        .await
    }

    async fn get(&self, key: &str) -> Result<ObjectReader, DestinationError> {
        check_key(key)?;
        let k = key.to_owned();
        let fd = self
            .blocking(move |l| {
                let (fds, name) = fsat::parents(l, &k, false)?
                    .ok_or_else(|| DestinationError::NotFound(k.clone()))?;
                let dir = fds
                    .last()
                    .ok_or_else(|| DestinationError::NotFound(k.clone()))?;
                fsat::open_file(dir, &name, &k).map_err(|e| match e {
                    DestinationError::NotFound(_) => DestinationError::NotFound(k.clone()),
                    other => other,
                })
            })
            .await?;
        let f = std::fs::File::from(fd);
        // Opened non-blocking (a FIFO planted there would not hang the
        // open); reads of a regular file never block on that flag.
        Ok(Box::pin(tokio::fs::File::from_std(f)))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>, DestinationError> {
        check_prefix(prefix)?;
        let prefix = prefix.to_owned();
        self.blocking(move |l| {
            // Walk from the deepest directory the prefix names.
            let start_rel = match prefix.rfind('/') {
                Some(i) => prefix[..i].to_owned(),
                None => String::new(),
            };
            let Some(root) = fsat::root(l, false)? else {
                return Ok(Vec::new());
            };
            let mut start = root;
            if !start_rel.is_empty() {
                for seg in start_rel.split('/') {
                    match fsat::sub(&start, seg, false, &start_rel)? {
                        Some(fd) => start = fd,
                        None => return Ok(Vec::new()),
                    }
                }
            }
            let mut out = Vec::new();
            let mut stack = vec![(start, start_rel)];
            while let Some((dir, rel)) = stack.pop() {
                for name in fsat::names(&dir)? {
                    if name.starts_with('.') {
                        continue;
                    }
                    let key = if rel.is_empty() {
                        name.clone()
                    } else {
                        format!("{rel}/{name}")
                    };
                    let (ft, size, mtime) = match fsat::stat_entry(&dir, &name) {
                        Ok(x) => x,
                        Err(DestinationError::NotFound(_)) => continue,
                        Err(e) => return Err(e),
                    };
                    if ft == rustix::fs::FileType::Directory {
                        if (prefix.starts_with(&format!("{key}/")) || key.starts_with(&prefix))
                            && let Some(fd) = fsat::sub(&dir, &name, false, &key)?
                        {
                            stack.push((fd, key));
                        }
                    } else if ft == rustix::fs::FileType::RegularFile && key.starts_with(&prefix) {
                        out.push(ObjectInfo {
                            key,
                            size,
                            modified: OffsetDateTime::from_unix_timestamp(mtime).ok(),
                        });
                    }
                }
            }
            Ok(out)
        })
        .await
    }

    async fn delete(&self, key: &str) -> Result<(), DestinationError> {
        check_key(key)?;
        let k = key.to_owned();
        self.blocking(move |l| {
            let Some((fds, name)) = fsat::parents(l, &k, false)? else {
                return Ok(());
            };
            let Some(dir) = fds.last() else {
                return Ok(());
            };
            match fsat::unlinkat(dir, &name, fsat::At::empty()) {
                Ok(()) => {}
                Err(rustix::io::Errno::NOENT) => return Ok(()),
                Err(e) => return Err(fsat::err(&k, e)),
            }
            // Remove directories left empty, up to (not including) the root.
            let segs: Vec<&str> = k.split('/').collect();
            for i in (1..fds.len()).rev() {
                let (Some(parent), Some(seg)) = (fds.get(i - 1), segs.get(i - 1)) else {
                    break;
                };
                if fsat::unlinkat(parent, *seg, fsat::At::REMOVEDIR).is_err() {
                    break;
                }
            }
            Ok(())
        })
        .await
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

    /// Security review (low): a directory on the way to a root must be
    /// owned by root (or this process's user) and writable only by its
    /// owner (or root's group).
    #[cfg(unix)]
    #[test]
    fn directories_owned_or_writable_by_others_are_unsafe() {
        let me = rustix::process::geteuid().as_raw();
        let p = Path::new("/srv/b");
        assert!(unsafe_dir(p, 0, 0, 0o40755).is_none());
        assert!(unsafe_dir(p, me, 0, 0o40700).is_none());
        assert!(unsafe_dir(p, 0, 0, 0o40775).is_none(), "root's group");
        let other = if me == 4242 { 4243 } else { 4242 };
        let e = unsafe_dir(p, other, 0, 0o40755).unwrap();
        assert!(e.contains("owned by another user"), "{e}");
        let e = unsafe_dir(p, 0, 50, 0o40775).unwrap();
        assert!(e.contains("its group"), "{e}");
        let e = unsafe_dir(p, 0, 0, 0o41777).unwrap();
        assert!(e.contains("every user"), "{e}");
    }

    /// Security review (low): links planted below the root (or a directory
    /// on the way swapped for one after the destination was opened) are
    /// refused, not followed.
    #[cfg(unix)]
    #[tokio::test]
    async fn links_inside_the_root_are_never_followed() {
        use tokio::io::AsyncReadExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("secret"), b"not a backup").unwrap();
        for d in [
            Local::new(&LocalConfig {
                path: root.to_string_lossy().into_owned(),
            })
            .unwrap(),
            Local::at(root.clone()),
        ] {
            d.put("ok/a.kbk", Box::pin(std::io::Cursor::new(vec![1_u8; 4])))
                .await
                .unwrap();
            let _ = std::fs::remove_file(root.join("dir"));
            let _ = std::fs::remove_file(root.join("file"));
            std::os::unix::fs::symlink(&elsewhere, root.join("dir")).unwrap();
            std::os::unix::fs::symlink(elsewhere.join("secret"), root.join("file")).unwrap();
            // Writing through a directory link.
            assert!(
                d.put("dir/x.kbk", Box::pin(std::io::Cursor::new(vec![2_u8; 4])))
                    .await
                    .is_err()
            );
            assert!(!elsewhere.join("x.kbk").exists());
            // Reading through links.
            assert!(d.get("dir/secret").await.is_err());
            assert!(d.get("file").await.is_err());
            // Deleting through a link.
            d.delete("dir/secret").await.unwrap_err();
            assert!(elsewhere.join("secret").exists());
            // Listing skips links.
            let keys: Vec<String> = d
                .list("")
                .await
                .unwrap()
                .into_iter()
                .map(|o| o.key)
                .collect();
            assert_eq!(keys, ["ok/a.kbk"]);
            let mut v = Vec::new();
            d.get("ok/a.kbk")
                .await
                .unwrap()
                .read_to_end(&mut v)
                .await
                .unwrap();
            assert_eq!(v, vec![1_u8; 4]);
        }
        // A strict root swapped for a link after it was opened is refused.
        let d = Local::new(&LocalConfig {
            path: root.to_string_lossy().into_owned(),
        })
        .unwrap();
        std::fs::rename(&root, tmp.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &root).unwrap();
        assert!(d.get("secret").await.is_err());
        assert!(
            d.put("y.kbk", Box::pin(std::io::Cursor::new(vec![3_u8; 4])))
                .await
                .is_err()
        );
        assert!(!elsewhere.join("y.kbk").exists());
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
