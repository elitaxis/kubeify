//! `DockerReloadFiles`: a resource's file mounts replaced in place in its
//! running containers, then a reload command run in each (a public
//! database's renewed TLS certificate, without a restart).
//!
//! Every file mount is a single host file under the agent's files
//! directory (`<state>/files/<container>/<n>`, see
//! [`super::rollout::write_files`]) bind-mounted read-only. Writing that
//! host file in place (same inode) shows the new content in the container
//! at once and keeps it when the same container restarts. Only paths the
//! container already has as such a mount are written: the command cannot
//! create mounts or write anywhere else on the host.

use std::path::{Path, PathBuf};
use std::time::Duration;

use bollard::Docker;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;

use super::{Runtime, RuntimeError};

/// Most files one command may replace.
const MAX_FILES: usize = 16;
/// Largest content of one file.
const MAX_FILE_BYTES: usize = 256 * 1024;

/// Name of the manifest [`super::rollout::write_files`] writes next to a
/// container's file mounts (`<index>\t<path>` per line).
pub const MANIFEST: &str = "paths";

/// The host file that backs the mount at `path` of a container: found by
/// the manifest in `<files_dir>/<container>/` (Docker Desktop reports
/// rewritten bind-mount sources), else by the mount's source when it is a
/// plain child of that directory. Either way the container must have a
/// mount at `path`.
#[must_use]
pub fn mounted_source(
    mounts: &[bollard::models::MountPoint],
    files_dir: &Path,
    container: &str,
    path: &str,
    manifest: Option<&str>,
) -> Option<PathBuf> {
    let base = files_dir.join(container);
    let m = mounts
        .iter()
        .find(|m| m.destination.as_deref() == Some(path))?;
    let index = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    if let Some(text) = manifest {
        return text.lines().find_map(|l| {
            let (i, p) = l.split_once('\t')?;
            (p == path && index(i)).then(|| base.join(i))
        });
    }
    let src = PathBuf::from(m.source.as_deref()?);
    // A plain child of the container's own directory: no `..`, no nesting.
    (src.parent() == Some(base.as_path())
        && src.file_name().and_then(|n| n.to_str()).is_some_and(index))
    .then_some(src)
}

/// Writes `content` into the existing regular file `path` in place (same
/// inode, mode and owner), refusing symlinks (the directory is the agent's
/// own, root-only).
fn write_in_place(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let open = || {
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
    };
    let mut f = match open() {
        Ok(f) => f,
        // Read-only modes (0400, 0444) stop an agent without
        // CAP_DAC_OVERRIDE (root always can): its own file, so it lends
        // itself write access for the write and restores the mode.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o7777;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o200))?;
            let f = open();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
            f?
        }
        Err(e) => return Err(e),
    };
    f.write_all(content)?;
    f.sync_all()
}

/// Replaces one container's file mounts with new contents, all or nothing.
///
/// Each file mount is a single-file bind mount, which pins the inode the
/// host path had when the container started: writing a sibling and
/// renaming it over the path (the usual atomic replace) would change the
/// host's directory entry but never what the container sees. So the files
/// are rewritten in place ([`write_in_place`]), which is not atomic per
/// file; what keeps a certificate and its key consistent instead:
/// - engines read the files only when they start and when the reload
///   command runs, which happens after every file was written;
/// - everything that can be checked before a mount is touched is: each
///   target is a regular file (no symlink) and its current content is read;
/// - files are written in the order the command lists them: the control
///   plane sends the CA bundle first (new trust anchors only add trust, the
///   running chain still verifies), then the certificate chain and the key
///   last, back to back;
/// - a failed write puts the old content back into every file already
///   replaced (and the one that failed), so the container keeps its old,
///   matching certificate and key, and the next attempt starts over.
fn replace_all(targets: &[(PathBuf, &Vec<u8>)]) -> std::io::Result<()> {
    replace_all_with(targets, write_in_place)
}

fn replace_all_with(
    targets: &[(PathBuf, &Vec<u8>)],
    write: impl Fn(&Path, &[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut old = Vec::with_capacity(targets.len());
    for (path, _) in targets {
        if !std::fs::symlink_metadata(path)?.file_type().is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        old.push(std::fs::read(path)?);
    }
    for (i, (path, content)) in targets.iter().enumerate() {
        if let Err(e) = write(path, content) {
            for ((p, _), before) in targets.iter().zip(&old).take(i + 1) {
                if let Err(re) = write(p, before) {
                    tracing::warn!(path = %p.display(), error = %re, "cannot restore a file mount after a failed reload");
                }
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Runs a [`pb::DockerReloadFiles`].
pub async fn run(
    rt: &Runtime,
    docker: &Docker,
    cmd: &pb::DockerReloadFiles,
) -> Result<pb::DockerFilesReloaded, RuntimeError> {
    if cmd.resource_id.is_empty()
        || cmd.files.is_empty()
        || cmd.files.len() > MAX_FILES
        || cmd
            .files
            .iter()
            .any(|f| !f.path.starts_with('/') || f.content.len() > MAX_FILE_BYTES)
    {
        return Err(RuntimeError::new("invalid_command", "reload files"));
    }
    let containers = super::list_managed(
        docker,
        &[(naming::LABEL_RESOURCE, cmd.resource_id.as_str())],
    )
    .await?;
    let running: Vec<_> = containers
        .iter()
        .filter(|c| c.state.as_ref().map(ToString::to_string).as_deref() == Some("running"))
        .collect();
    if running.is_empty() {
        return Err(RuntimeError::new(
            "not_running",
            "the resource has no running container",
        ));
    }
    let files_dir = rt.files_dir();
    let timeout = Duration::from_secs(u64::from(if cmd.timeout_seconds == 0 {
        60
    } else {
        cmd.timeout_seconds.min(300)
    }));
    let mut out = pb::DockerFilesReloaded::default();
    for c in running {
        let name = super::summary_name(c);
        let mounts = c.mounts.clone().unwrap_or_default();
        // Every file first (all or nothing per container: a path that is
        // not one of its file mounts refuses the command before anything
        // is written).
        let manifest = std::fs::read_to_string(files_dir.join(&name).join(MANIFEST)).ok();
        let mut targets = Vec::with_capacity(cmd.files.len());
        for f in &cmd.files {
            let Some(src) =
                mounted_source(&mounts, &files_dir, &name, &f.path, manifest.as_deref())
            else {
                return Err(RuntimeError::new(
                    "file_not_mounted",
                    format!("{name} has no file mount at {}", f.path),
                ));
            };
            targets.push((src, &f.content));
        }
        replace_all(&targets).map_err(|e| {
            RuntimeError::new("files_failed", format!("replacing a file mount: {e}"))
        })?;
        if !cmd.reload.is_empty() {
            let r = super::exec_as(docker, &name, cmd.reload.clone(), Some("0"), timeout).await?;
            let tail: String = r
                .output
                .chars()
                .rev()
                .take(2000)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if r.exit_code != 0 {
                return Err(RuntimeError::new(
                    "reload_failed",
                    format!(
                        "reload in {name} exited with {}: {}",
                        r.exit_code,
                        tail.trim()
                    ),
                ));
            }
            if !tail.trim().is_empty() {
                out.output.push_str(&format!("{name}: {}\n", tail.trim()));
            }
        }
        out.containers.push(name);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bollard::models::MountPoint;

    fn mount(src: &str, dst: &str) -> MountPoint {
        MountPoint {
            source: Some(src.to_owned()),
            destination: Some(dst.to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn only_the_containers_own_file_mounts() {
        let dir = Path::new("/var/lib/kubeify/files");
        let mounts = vec![
            mount(
                "/var/lib/kubeify/files/db-0/1",
                "/etc/kubeify-tls/server.crt",
            ),
            mount(
                "/var/lib/kubeify/files/other/2",
                "/etc/kubeify-tls/server.key",
            ),
            mount(
                "/var/lib/kubeify/files/db-0/../x/3",
                "/etc/kubeify-tls/ca.crt",
            ),
            mount("/srv/data", "/data"),
        ];
        assert_eq!(
            mounted_source(&mounts, dir, "db-0", "/etc/kubeify-tls/server.crt", None),
            Some(PathBuf::from("/var/lib/kubeify/files/db-0/1"))
        );
        // Another container's file, a path escaping the directory, a
        // volume and a path that is not mounted are refused.
        for p in [
            "/etc/kubeify-tls/server.key",
            "/etc/kubeify-tls/ca.crt",
            "/data",
            "/etc/passwd",
        ] {
            assert_eq!(mounted_source(&mounts, dir, "db-0", p, None), None, "{p}");
        }
        // With the manifest (Docker Desktop rewrites bind-mount sources):
        // its index, in the container's own directory, for a path the
        // container mounts; nothing for a path it does not mount.
        let desktop = vec![mount(
            "/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/x/abc",
            "/etc/kubeify-tls/server.crt",
        )];
        let manifest = "0\t/etc/kubeify-tls/ca.crt\n1\t/etc/kubeify-tls/server.crt\n";
        assert_eq!(
            mounted_source(
                &desktop,
                dir,
                "db-0",
                "/etc/kubeify-tls/server.crt",
                Some(manifest)
            ),
            Some(PathBuf::from("/var/lib/kubeify/files/db-0/1"))
        );
        assert_eq!(
            mounted_source(
                &desktop,
                dir,
                "db-0",
                "/etc/kubeify-tls/ca.crt",
                Some(manifest)
            ),
            None
        );
        assert_eq!(
            mounted_source(
                &desktop,
                dir,
                "db-0",
                "/etc/kubeify-tls/server.crt",
                Some("../1\t/etc/kubeify-tls/server.crt\n")
            ),
            None
        );
    }

    #[test]
    fn a_failed_write_restores_the_files_already_replaced() {
        let dir =
            std::env::temp_dir().join(format!("kubeify-reload-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let (ca, crt, key) = (dir.join("0"), dir.join("1"), dir.join("2"));
        for (p, c) in [(&ca, "old ca"), (&crt, "old crt"), (&key, "old key")] {
            std::fs::write(p, c).unwrap();
        }
        let new = [b"new ca".to_vec(), b"new crt".to_vec(), b"new key".to_vec()];
        let targets: Vec<(PathBuf, &Vec<u8>)> = [&ca, &crt, &key]
            .into_iter()
            .cloned()
            .zip(new.iter())
            .collect();
        // The key's write fails: CA and chain go back to their old content.
        let failing = |p: &Path, c: &[u8]| {
            if p == key.as_path() && c.starts_with(b"new") {
                return Err(std::io::Error::other("disk full"));
            }
            write_in_place(p, c)
        };
        assert!(replace_all_with(&targets, failing).is_err());
        for (p, c) in [(&ca, "old ca"), (&crt, "old crt"), (&key, "old key")] {
            assert_eq!(std::fs::read(p).unwrap(), c.as_bytes(), "{}", p.display());
        }
        // A symlink among the targets: refused before anything is written.
        let link = dir.join("3");
        std::os::unix::fs::symlink(&key, &link).unwrap();
        let mut with_link = targets.clone();
        with_link.push((link, &new[2]));
        assert!(replace_all(&with_link).is_err());
        assert_eq!(std::fs::read(&ca).unwrap(), b"old ca");
        // All writable: every file replaced.
        replace_all(&targets).unwrap();
        for (p, c) in [(&ca, "new ca"), (&crt, "new crt"), (&key, "new key")] {
            assert_eq!(std::fs::read(p).unwrap(), c.as_bytes());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_keep_the_inode_and_refuse_symlinks() {
        use std::os::unix::fs::MetadataExt;
        let dir =
            std::env::temp_dir().join(format!("kubeify-reload-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("0");
        std::fs::write(&f, b"old content that is longer").unwrap();
        let ino = std::fs::metadata(&f).unwrap().ino();
        write_in_place(&f, b"new").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"new");
        assert_eq!(std::fs::metadata(&f).unwrap().ino(), ino);
        // A read-only secret file keeps its mode.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o400)).unwrap();
            write_in_place(&f, b"newer").unwrap();
            assert_eq!(std::fs::read(&f).unwrap(), b"newer");
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o400
            );
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let link = dir.join("1");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(write_in_place(&link, b"x").is_err());
        assert_eq!(std::fs::read(&f).unwrap(), b"newer");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
