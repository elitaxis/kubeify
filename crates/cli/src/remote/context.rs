//! Packs a directory into the build context `kubeify build` uploads: a
//! gzip-compressed tar of everything `.dockerignore` keeps (the
//! Dockerfile and `.dockerignore` itself always), regular files,
//! directories and symbolic links (never followed; a link leading outside
//! the context is an error here already, as the control plane would
//! refuse it), owner 0:0. Sockets, FIFOs and devices are skipped, and so
//! are the files passed with `--secret` (by inode: hard links too), so a
//! secret never travels as part of the context.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use super::dockerignore::DockerIgnore;
use super::{RemoteError, Result};

/// A packed context.
#[derive(Debug)]
pub struct Packed {
    /// The archive (a temporary file, deleted on drop).
    pub file: tempfile::NamedTempFile,
    /// Its size.
    pub size: u64,
    /// SHA-256 (hex) of the archive.
    pub sha256: String,
    /// Regular files.
    pub files: u64,
    /// Directories and links.
    pub other: u64,
    /// Bytes of file content.
    pub content_bytes: u64,
    /// Special files left out.
    pub skipped: Vec<String>,
    /// `--secret` files (or hard links to them) inside the context, left
    /// out.
    pub secrets_left_out: Vec<String>,
}

/// Counts and hashes what goes to the file.
struct Hashing<W> {
    inner: W,
    hash: Sha256,
    size: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// The Dockerfile path inside the context for `-f` (relative to the
/// current directory, as with `docker build`), or `Dockerfile`.
///
/// # Errors
/// The file does not exist or is outside the context.
pub fn dockerfile_in(context: &Path, file: Option<&Path>) -> Result<String> {
    let Some(f) = file else {
        return Ok("Dockerfile".to_owned());
    };
    let ctx = context
        .canonicalize()
        .map_err(|e| RemoteError::usage(format!("{}: {e}", context.display())))?;
    let abs = f
        .canonicalize()
        .map_err(|e| RemoteError::usage(format!("the Dockerfile {}: {e}", f.display())))?;
    let rel = abs.strip_prefix(&ctx).map_err(|_| {
        RemoteError::usage(format!(
            "the Dockerfile {} is outside the build context {}; move it inside, or build from a parent directory",
            f.display(),
            context.display()
        ))
    })?;
    let rel = rel
        .to_str()
        .ok_or_else(|| RemoteError::usage("the Dockerfile path is not UTF-8"))?;
    if rel.is_empty() {
        return Err(RemoteError::usage("-f names a directory, not a Dockerfile"));
    }
    Ok(rel.to_owned())
}

fn io(path: &Path, e: &std::io::Error) -> RemoteError {
    RemoteError::usage(format!("{}: {e}", path.display()))
}

/// Packs `dir` (keeping `dockerfile`, relative to it, whatever
/// `.dockerignore` says; leaving out `secret_files`, the `--secret`
/// sources, wherever they are inside it).
///
/// # Errors
/// Unreadable files, non-UTF-8 names, links leading outside, an invalid
/// `.dockerignore`.
pub fn pack(dir: &Path, dockerfile: &str, secret_files: &[PathBuf]) -> Result<Packed> {
    let meta = std::fs::metadata(dir).map_err(|e| io(dir, &e))?;
    if !meta.is_dir() {
        return Err(RemoteError::usage(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    let ignore = match std::fs::read_to_string(dir.join(".dockerignore")) {
        Ok(t) => DockerIgnore::parse(&t)
            .map_err(|m| RemoteError::usage(format!(".dockerignore: {m}")))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => DockerIgnore::default(),
        Err(e) => return Err(io(&dir.join(".dockerignore"), &e)),
    };
    let tmp = tempfile::Builder::new()
        .prefix("kubeify-context-")
        .suffix(".tar.gz")
        .tempfile()
        .map_err(|e| RemoteError::usage(format!("cannot create a temporary file: {e}")))?;
    let out = tmp
        .reopen()
        .map_err(|e| RemoteError::usage(format!("cannot write a temporary file: {e}")))?;
    let hashing = Hashing {
        inner: BufWriter::new(out),
        hash: Sha256::new(),
        size: 0,
    };
    let gz = flate2::write::GzEncoder::new(hashing, flate2::Compression::default());
    let mut builder = tar::Builder::new(gz);
    builder.follow_symlinks(false);
    // A secret file is recognized by its inode (a hard link of it, or the
    // same file by another path, is the same secret).
    let secret_inodes: Vec<(u64, u64)> = secret_files
        .iter()
        .filter_map(|f| std::fs::metadata(f).ok())
        .map(|m| (m.dev(), m.ino()))
        .collect();
    let mut packer = Packer {
        root: dir.to_path_buf(),
        ignore,
        dockerfile: dockerfile.to_owned(),
        builder,
        files: 0,
        other: 0,
        content_bytes: 0,
        skipped: Vec::new(),
        secret_inodes,
        secrets_left_out: Vec::new(),
    };
    packer.walk(dir, "")?;
    let Packer {
        builder,
        files,
        other,
        content_bytes,
        skipped,
        secrets_left_out,
        ..
    } = packer;
    let gz = builder
        .into_inner()
        .map_err(|e| RemoteError::usage(format!("cannot write the context: {e}")))?;
    let mut hashing = gz
        .finish()
        .map_err(|e| RemoteError::usage(format!("cannot write the context: {e}")))?;
    hashing
        .flush()
        .map_err(|e| RemoteError::usage(format!("cannot write the context: {e}")))?;
    Ok(Packed {
        file: tmp,
        size: hashing.size,
        sha256: hex::encode(hashing.hash.finalize()),
        files,
        other,
        content_bytes,
        skipped,
        secrets_left_out,
    })
}

struct Packer<W: Write> {
    root: PathBuf,
    ignore: DockerIgnore,
    dockerfile: String,
    builder: tar::Builder<W>,
    files: u64,
    other: u64,
    content_bytes: u64,
    skipped: Vec<String>,
    secret_inodes: Vec<(u64, u64)>,
    secrets_left_out: Vec<String>,
}

impl<W: Write> Packer<W> {
    fn kept(&self, rel: &str) -> bool {
        rel == self.dockerfile || rel == ".dockerignore" || !self.ignore.excludes(rel)
    }

    fn header(meta: &std::fs::Metadata, kind: tar::EntryType) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(u64::try_from(meta.mtime()).unwrap_or(0));
        h.set_mode(match kind {
            tar::EntryType::Directory => 0o755,
            tar::EntryType::Symlink => 0o777,
            _ if meta.permissions().mode() & 0o111 != 0 => 0o755,
            _ => 0o644,
        });
        h
    }

    fn walk(&mut self, dir: &Path, prefix: &str) -> Result<()> {
        let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(dir)
            .map_err(|e| io(dir, &e))?
            .collect::<std::io::Result<_>>()
            .map_err(|e| io(dir, &e))?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_str().ok_or_else(|| {
                RemoteError::usage(format!("{} has a name that is not UTF-8", path.display()))
            })?;
            let rel = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let meta = std::fs::symlink_metadata(&path).map_err(|e| io(&path, &e))?;
            let kept = self.kept(&rel);
            let ft = meta.file_type();
            if ft.is_dir() {
                // An excluded directory is still walked when a `!` pattern
                // or the Dockerfile may re-include something inside.
                let inside = self.dockerfile.starts_with(&format!("{rel}/"));
                if kept {
                    let mut h = Self::header(&meta, tar::EntryType::Directory);
                    h.set_size(0);
                    self.builder
                        .append_data(&mut h, format!("{rel}/"), std::io::empty())
                        .map_err(|e| io(&path, &e))?;
                    self.other += 1;
                }
                if kept || inside || self.ignore.has_exclusions() {
                    self.walk(&path, &rel)?;
                }
            } else if !kept {
                continue;
            } else if ft.is_file() && self.secret_inodes.contains(&(meta.dev(), meta.ino())) {
                self.secrets_left_out.push(rel);
            } else if ft.is_file() {
                let mut h = Self::header(&meta, tar::EntryType::Regular);
                h.set_size(meta.len());
                let f = File::open(&path).map_err(|e| io(&path, &e))?;
                // A file that changes size while packed fails the archive
                // (tar refuses a short body).
                self.builder
                    .append_data(&mut h, &rel, f)
                    .map_err(|e| io(&path, &e))?;
                self.files += 1;
                self.content_bytes += meta.len();
            } else if ft.is_symlink() {
                let target = std::fs::read_link(&path).map_err(|e| io(&path, &e))?;
                let target = target.to_str().ok_or_else(|| {
                    RemoteError::usage(format!("{} links to a non-UTF-8 path", path.display()))
                })?;
                kubeify_core::deploy::context::check_symlink_target(&rel, target.as_bytes())
                    .map_err(|e| {
                        RemoteError::usage(format!(
                            "{e}; the build cannot use it (add it to .dockerignore, or make the link relative and inside {})",
                            self.root.display()
                        ))
                    })?;
                let mut h = Self::header(&meta, tar::EntryType::Symlink);
                h.set_size(0);
                self.builder
                    .append_link(&mut h, &rel, target)
                    .map_err(|e| io(&path, &e))?;
                self.other += 1;
            } else {
                self.skipped.push(rel);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use kubeify_core::deploy::context::{Limits, walk};

    fn names(p: &Packed) -> Vec<String> {
        let f = File::open(p.file.path()).unwrap();
        let mut a = tar::Archive::new(flate2::read::GzDecoder::new(f));
        let mut v: Vec<String> = a
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn honours_dockerignore_and_keeps_the_dockerfile() {
        let d = tempfile::tempdir().unwrap();
        let w = |p: &str, c: &str| {
            let path = d.path().join(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, c).unwrap();
        };
        w("Dockerfile", "FROM scratch\n");
        w(
            ".dockerignore",
            "node_modules\n*.log\nDockerfile\nsecret.env\n!keep.log\n",
        );
        w("src/main.rs", "fn main() {}\n");
        w("node_modules/x/index.js", "x");
        w("debug.log", "noise");
        w("keep.log", "kept");
        w("secret.env", "TOKEN=1");
        std::os::unix::fs::symlink("src/main.rs", d.path().join("link")).unwrap();
        let p = pack(d.path(), "Dockerfile", &[]).unwrap();
        assert_eq!(
            names(&p),
            [
                ".dockerignore",
                "Dockerfile",
                "keep.log",
                "link",
                "src/",
                "src/main.rs"
            ]
        );
        assert_eq!(p.files, 4);
        // The control plane's policy accepts it.
        let s = walk::<_, Vec<u8>>(File::open(p.file.path()).unwrap(), &Limits::default(), None)
            .unwrap();
        assert_eq!(s.files, 4);
        // The hash is of the file as written.
        let bytes = std::fs::read(p.file.path()).unwrap();
        assert_eq!(p.size, bytes.len() as u64);
        assert_eq!(p.sha256, hex::encode(Sha256::digest(&bytes)));
    }

    #[test]
    fn secret_files_never_travel_in_the_context() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("Dockerfile"), "FROM scratch\n").unwrap();
        std::fs::write(d.path().join(".npmrc"), "//registry/:_authToken=s3cr3t\n").unwrap();
        std::fs::create_dir(d.path().join("conf")).unwrap();
        // A hard link of it elsewhere in the context is the same secret.
        std::fs::hard_link(d.path().join(".npmrc"), d.path().join("conf/npmrc")).unwrap();
        std::fs::write(d.path().join("app.js"), "1\n").unwrap();
        let p = pack(d.path(), "Dockerfile", &[d.path().join(".npmrc")]).unwrap();
        let n = names(&p);
        assert!(!n.iter().any(|x| x.contains("npmrc")), "{n:?}");
        assert!(n.contains(&"app.js".to_owned()), "{n:?}");
        assert_eq!(p.secrets_left_out, [".npmrc", "conf/npmrc"]);
    }

    #[test]
    fn refuses_links_leading_outside() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("Dockerfile"), "FROM scratch\n").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.path().join("pw")).unwrap();
        let e = pack(d.path(), "Dockerfile", &[]).unwrap_err();
        assert!(e.message.contains("pw"), "{e}");
        // Ignored: fine.
        std::fs::write(d.path().join(".dockerignore"), "pw\n").unwrap();
        pack(d.path(), "Dockerfile", &[]).unwrap();
    }

    #[test]
    fn dockerfile_paths_follow_docker() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("app/docker")).unwrap();
        std::fs::write(d.path().join("app/docker/Dockerfile"), "FROM scratch").unwrap();
        std::fs::write(d.path().join("outside.Dockerfile"), "FROM scratch").unwrap();
        let ctx = d.path().join("app");
        assert_eq!(dockerfile_in(&ctx, None).unwrap(), "Dockerfile");
        assert_eq!(
            dockerfile_in(&ctx, Some(&d.path().join("app/docker/Dockerfile"))).unwrap(),
            "docker/Dockerfile"
        );
        assert!(dockerfile_in(&ctx, Some(&d.path().join("outside.Dockerfile"))).is_err());
        assert!(dockerfile_in(&ctx, Some(&d.path().join("app/missing"))).is_err());
    }
}
