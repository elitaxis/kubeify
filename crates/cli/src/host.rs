//! Host helpers: privilege checks, file writes with explicit modes and owners,
//! address detection and secret generation.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::error::{Error, Result};

/// Default state directory (root-only).
pub const DEFAULT_STATE_DIR: &str = "/etc/kubeify";
/// Default install log.
pub const DEFAULT_LOG_FILE: &str = "/var/log/kubeify/install.log";

/// Whether the effective user is root.
#[must_use]
pub fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Effective uid and gid.
#[must_use]
pub fn current_ids() -> (u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// Fails unless running on Linux x86_64/aarch64.
pub fn check_platform() -> Result<&'static str> {
    if std::env::consts::OS != "linux" {
        return Err(Error::UnsupportedPlatform(format!(
            "{} (Kubeify servers must run Linux)",
            std::env::consts::OS
        )));
    }
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64"),
        "aarch64" => Ok("aarch64"),
        other => Err(Error::UnsupportedPlatform(format!(
            "CPU architecture {other} (supported: x86_64, aarch64)"
        ))),
    }
}

/// How files the installer writes are owned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// Production: owned by root (or the consuming container's uid), private
    /// modes (0700 dirs, 0600/0400 files).
    Strict,
    /// Tests/non-root: owned by the current user, world-readable so container
    /// users can read bind-mounted files. Never used for real installs.
    Relaxed,
}

/// Writes files under a base directory with explicit modes and owners.
#[derive(Debug, Clone)]
pub struct FileWriter {
    /// Ownership policy.
    pub ownership: Ownership,
}

impl FileWriter {
    fn dir_mode(&self) -> u32 {
        match self.ownership {
            Ownership::Strict => 0o700,
            Ownership::Relaxed => 0o755,
        }
    }

    fn file_mode(&self, private: u32) -> u32 {
        match self.ownership {
            Ownership::Strict => private,
            Ownership::Relaxed => 0o644,
        }
    }

    /// Creates `dir` (and parents) with a private mode, owned by `owner`.
    pub fn ensure_dir(&self, dir: &Path, owner: Option<(u32, u32)>) -> Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(self.dir_mode())
            .create(dir)
            .map_err(|e| Error::io(dir, e))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(self.dir_mode()))
            .map_err(|e| Error::io(dir, e))?;
        self.chown(dir, owner)
    }

    /// Atomically writes `contents` to `path` (temp file + rename).
    pub fn write(
        &self,
        path: &Path,
        contents: &[u8],
        mode: u32,
        owner: Option<(u32, u32)>,
    ) -> Result<()> {
        let parent = path.parent().unwrap_or(Path::new("/"));
        let tmp = parent.join(format!(
            ".{}.tmp-{}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
            std::process::id()
        ));
        let mode = self.file_mode(mode);
        let result = (|| {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(mode)
                .open(&tmp)?;
            f.write_all(contents)?;
            f.sync_all()?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(Error::io(path, e));
        }
        self.chown(&tmp, owner)?;
        fs::rename(&tmp, path).map_err(|e| Error::io(path, e))
    }

    fn chown(&self, path: &Path, owner: Option<(u32, u32)>) -> Result<()> {
        match (self.ownership, owner) {
            (Ownership::Strict, Some((uid, gid))) => {
                std::os::unix::fs::chown(path, Some(uid), Some(gid)).map_err(|e| Error::io(path, e))
            }
            _ => Ok(()),
        }
    }
}

/// Reads a file if it exists.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(path, e)),
    }
}

/// Random secret: `bytes` random bytes, hex encoded.
pub fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf)
        .map_err(|e| Error::Invalid(format!("operating system RNG unavailable: {e}")))?;
    Ok(hex::encode(buf))
}

/// The address the host uses for outbound traffic (no packets are sent).
#[must_use]
pub fn primary_ip() -> Option<IpAddr> {
    let probe = |bind: &str, target: &str| {
        let s = UdpSocket::bind(bind).ok()?;
        s.connect(target).ok()?;
        s.local_addr().ok().map(|a| a.ip())
    };
    probe("0.0.0.0:0", "192.0.2.1:9")
        .filter(|ip| !ip.is_unspecified())
        .or_else(|| probe("[::]:0", "[2001:db8::1]:9").filter(|ip| !ip.is_unspecified()))
}

/// The kernel hostname.
#[must_use]
pub fn hostname() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Checks that `bind:port` can be listened on right now.
pub fn port_free(bind: IpAddr, port: u16) -> bool {
    std::net::TcpListener::bind((bind, port)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_atomically_with_mode() {
        let dir = tempfile::tempdir().unwrap();
        let w = FileWriter {
            ownership: Ownership::Strict,
        };
        let sub = dir.path().join("a/b");
        w.ensure_dir(&sub, None).unwrap();
        assert_eq!(
            fs::metadata(&sub).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let f = sub.join("secret");
        w.write(&f, b"one", 0o600, None).unwrap();
        w.write(&f, b"two", 0o400, None).unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(
            fs::read_dir(&sub).unwrap().count(),
            1,
            "no temp files left behind"
        );
    }

    #[test]
    fn relaxed_mode_is_readable() {
        let dir = tempfile::tempdir().unwrap();
        let w = FileWriter {
            ownership: Ownership::Relaxed,
        };
        let f = dir.path().join("x");
        w.write(&f, b"x", 0o400, Some((0, 0))).unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn random_hex_is_random() {
        let a = random_hex(16).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, random_hex(16).unwrap());
    }

    #[test]
    fn platform_is_supported_here() {
        assert!(check_platform().is_ok());
    }
}
