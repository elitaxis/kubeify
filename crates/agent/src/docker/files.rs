//! Volume file browser (`DockerVolumeFiles`).
//!
//! Every operation runs against a short-lived helper container
//! (`kubeify-files-*`, busybox, no network, read-only root filesystem, all
//! capabilities dropped except file access ones, no new privileges) that
//! mounts **only** the requested volume at `/v` — read-only unless the
//! operation writes. Paths and symlinks are therefore resolved inside the
//! helper's own filesystem: a symlink in the volume that points to `/etc`
//! reaches the helper's throwaway busybox `/etc`, never the host, so
//! escaping the volume root reveals nothing. Paths are also normalized
//! (no `..`, no absolute paths) before they get here.
//!
//! Listing uses `find -print0` (NUL-separated names) plus Docker's archive
//! stat for typed metadata; reads and writes go through Docker's archive
//! API (tar), so no file content passes through a shell.

use std::collections::HashMap;

use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig, Mount, MountTypeEnum};
use futures::StreamExt;
use kubeify_core::deploy::naming;
use kubeify_core::ops::files::normalize_path;
use kubeify_proto::agent::v1 as pb;

use super::{RuntimeError, docker_status};

/// Most entries returned by a listing.
pub const MAX_ENTRIES: usize = 1000;
/// Largest read (download).
pub const MAX_READ: u64 = 4 * 1024 * 1024;
/// Largest write.
pub const MAX_WRITE: usize = 4 * 1024 * 1024;

const MOUNT: &str = "/v";

/// Go `os.FileMode` type bits (Docker's path stat).
const MODE_DIR: u32 = 1 << 31;
const MODE_SYMLINK: u32 = 1 << 27;
const MODE_TYPE: u32 =
    MODE_DIR | MODE_SYMLINK | (1 << 26) | (1 << 25) | (1 << 24) | (1 << 23) | (1 << 21) | (1 << 19);

fn kind_of(mode: u32) -> &'static str {
    if mode & MODE_DIR != 0 {
        "dir"
    } else if mode & MODE_SYMLINK != 0 {
        "symlink"
    } else if mode & MODE_TYPE == 0 {
        "file"
    } else {
        "other"
    }
}

fn helper_name() -> String {
    let mut b = [0_u8; 5];
    let _ = getrandom::fill(&mut b);
    format!(
        "kubeify-files-{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

/// Checks the volume belongs to the resource.
async fn check_volume(docker: &Docker, volume: &str, resource: &str) -> Result<(), RuntimeError> {
    let v = docker
        .inspect_volume(volume)
        .await
        .map_err(|_| RuntimeError::new("volume_not_found", format!("no volume {volume}")))?;
    if v.labels.get(naming::LABEL_MANAGED).map(String::as_str) != Some("true")
        || v.labels.get(naming::LABEL_RESOURCE).map(String::as_str) != Some(resource)
    {
        return Err(RuntimeError::new(
            "volume_not_managed",
            format!("{volume} is not a volume of this resource"),
        ));
    }
    Ok(())
}

/// A helper container mounting one volume; removed on [`Helper::remove`].
struct Helper<'a> {
    docker: &'a Docker,
    name: String,
}

impl<'a> Helper<'a> {
    async fn start(
        docker: &'a Docker,
        image: &str,
        volume: &str,
        resource: &str,
        writable: bool,
    ) -> Result<Self, RuntimeError> {
        if docker.inspect_image(image).await.is_err() {
            super::pull(docker, image, None, &super::ops::Quiet).await?;
        }
        let name = helper_name();
        let labels = HashMap::from([
            (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
            (naming::LABEL_ROLE.to_owned(), naming::ROLE_FILES.to_owned()),
            (naming::LABEL_RESOURCE.to_owned(), resource.to_owned()),
        ]);
        let body = ContainerCreateBody {
            image: Some(image.to_owned()),
            // Exits on its own if the agent never removes it.
            cmd: Some(vec!["sleep".into(), "300".into()]),
            user: Some("0:0".into()),
            labels: Some(labels),
            network_disabled: Some(true),
            host_config: Some(HostConfig {
                network_mode: Some("none".into()),
                readonly_rootfs: Some(true),
                cap_drop: Some(vec!["ALL".into()]),
                cap_add: Some(vec![
                    "CHOWN".into(),
                    "DAC_OVERRIDE".into(),
                    "DAC_READ_SEARCH".into(),
                    "FOWNER".into(),
                ]),
                security_opt: Some(vec!["no-new-privileges:true".into()]),
                pids_limit: Some(64),
                memory: Some(64 * 1024 * 1024),
                mounts: Some(vec![Mount {
                    target: Some(MOUNT.into()),
                    source: Some(volume.to_owned()),
                    typ: Some(MountTypeEnum::VOLUME),
                    read_only: Some(!writable),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        docker
            .create_container(
                Some(bollard::query_parameters::CreateContainerOptions {
                    name: Some(name.clone()),
                    platform: String::new(),
                }),
                body,
            )
            .await
            .map_err(|e| RuntimeError::docker("files_failed", "creating the file helper", &e))?;
        let h = Self { docker, name };
        if let Err(e) = docker
            .start_container(
                &h.name,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
        {
            h.remove().await;
            return Err(RuntimeError::docker(
                "files_failed",
                "starting the file helper",
                &e,
            ));
        }
        Ok(h)
    }

    async fn remove(&self) {
        let _ = self
            .docker
            .remove_container(
                &self.name,
                Some(bollard::query_parameters::RemoveContainerOptions {
                    force: true,
                    v: false,
                    link: false,
                }),
            )
            .await;
    }

    async fn stat(
        &self,
        path: &str,
    ) -> Result<Option<bollard::container::PathStatResponse>, RuntimeError> {
        match self
            .docker
            .get_container_archive_info(
                &self.name,
                Some(bollard::query_parameters::ContainerArchiveInfoOptions {
                    path: path.to_owned(),
                }),
            )
            .await
        {
            Ok(s) => Ok(Some(s)),
            Err(e) if docker_status(&e) == Some(404) => Ok(None),
            Err(bollard::errors::Error::HttpHeaderNotFoundError(_)) => Ok(None),
            Err(e) => Err(RuntimeError::docker("files_failed", "stat", &e)),
        }
    }

    async fn exec(&self, cmd: Vec<String>) -> Result<super::ExecOutput, RuntimeError> {
        super::exec(
            self.docker,
            &self.name,
            cmd,
            std::time::Duration::from_secs(60),
        )
        .await
    }
}

fn abs(rel: &str) -> String {
    if rel.is_empty() {
        MOUNT.to_owned()
    } else {
        format!("{MOUNT}/{rel}")
    }
}

fn mtime(s: Option<&str>) -> Option<prost_types::Timestamp> {
    let t = time::OffsetDateTime::parse(s?, &time::format_description::well_known::Rfc3339).ok()?;
    Some(prost_types::Timestamp {
        seconds: t.unix_timestamp(),
        nanos: i32::try_from(t.nanosecond()).unwrap_or(0),
    })
}

/// Reads the first regular file of a tar stream, up to `limit` bytes.
/// Returns `(data, truncated)`.
#[must_use]
pub fn untar_first(tar: &[u8], limit: u64) -> Option<(Vec<u8>, bool)> {
    let mut at = 0_usize;
    while at + 512 <= tar.len() {
        let h = &tar[at..at + 512];
        if h.iter().all(|b| *b == 0) {
            return None;
        }
        let size_field = std::str::from_utf8(&h[124..136]).ok()?;
        let size = u64::from_str_radix(size_field.trim_matches(|c: char| c == '\0' || c == ' '), 8)
            .ok()?;
        let typeflag = h[156];
        let data_at = at + 512;
        let padded = usize::try_from(size.div_ceil(512) * 512).ok()?;
        if typeflag == b'0' || typeflag == 0 {
            let take = usize::try_from(size.min(limit)).ok()?;
            let end = (data_at + take).min(tar.len());
            return Some((tar[data_at..end].to_vec(), size > limit));
        }
        // PAX / GNU long-name headers and directories: skip.
        at = data_at + padded;
    }
    None
}

/// Runs one file operation.
pub async fn run(
    docker: &Docker,
    cmd: &pb::DockerVolumeFiles,
) -> Result<pb::VolumeFilesResult, RuntimeError> {
    let rel =
        normalize_path(&cmd.path).map_err(|m| RuntimeError::new("path_invalid", m.to_owned()))?;
    check_volume(docker, &cmd.volume, &cmd.resource_id).await?;
    let writable = matches!(cmd.op.as_str(), "write" | "delete" | "mkdir");
    if !matches!(
        cmd.op.as_str(),
        "list" | "read" | "write" | "delete" | "mkdir"
    ) {
        return Err(RuntimeError::new(
            "invalid_command",
            "unknown file operation",
        ));
    }
    if writable && rel.is_empty() && cmd.op != "mkdir" {
        return Err(RuntimeError::new(
            "path_invalid",
            "the volume root itself cannot be written or deleted",
        ));
    }
    let helper = Helper::start(
        docker,
        &cmd.helper_image,
        &cmd.volume,
        &cmd.resource_id,
        writable,
    )
    .await?;
    let r = op(&helper, cmd, &rel).await;
    helper.remove().await;
    r
}

async fn op(
    h: &Helper<'_>,
    cmd: &pb::DockerVolumeFiles,
    rel: &str,
) -> Result<pb::VolumeFilesResult, RuntimeError> {
    let path = abs(rel);
    let mut out = pb::VolumeFilesResult::default();
    match cmd.op.as_str() {
        "list" => {
            let Some(st) = h.stat(&path).await? else {
                out.kind = "missing".into();
                return Ok(out);
            };
            out.kind = kind_of(st.file_mode).into();
            if out.kind != "dir" {
                out.entries.push(entry(&st, rel_name(rel)));
                return Ok(out);
            }
            let listing = h
                .exec(vec![
                    "find".into(),
                    path.clone(),
                    "-mindepth".into(),
                    "1".into(),
                    "-maxdepth".into(),
                    "1".into(),
                    "-print0".into(),
                ])
                .await?;
            // A cut listing ends in part of a name: keep whole names only.
            let complete = if listing.truncated {
                listing
                    .output
                    .rsplit_once('\0')
                    .map_or("", |(whole, _)| whole)
            } else {
                listing.output.as_str()
            };
            let mut names: Vec<&str> = complete
                .split('\0')
                .filter_map(|p| p.strip_prefix(&format!("{path}/")))
                .filter(|n| !n.is_empty() && !n.contains('/'))
                .collect();
            names.sort_unstable();
            if names.len() > MAX_ENTRIES || listing.truncated {
                out.truncated = true;
            }
            for n in names.into_iter().take(MAX_ENTRIES) {
                if let Some(st) = h.stat(&format!("{path}/{n}")).await? {
                    out.entries.push(entry(&st, n));
                }
            }
        }
        "read" => {
            let Some(st) = h.stat(&path).await? else {
                out.kind = "missing".into();
                return Ok(out);
            };
            out.kind = kind_of(st.file_mode).into();
            if out.kind != "file" {
                return Err(RuntimeError::new(
                    "not_a_file",
                    "only regular files can be read",
                ));
            }
            out.size = u64::try_from(st.size).unwrap_or(0);
            let limit = cmd.limit.clamp(1, MAX_READ);
            let mut stream = h.docker.download_from_container(
                &h.name,
                Some(bollard::query_parameters::DownloadFromContainerOptions {
                    path: path.clone(),
                }),
            );
            let mut tar = Vec::new();
            let cap = usize::try_from(limit)
                .unwrap_or(usize::MAX)
                .saturating_add(64 * 1024);
            while let Some(chunk) = stream.next().await {
                let chunk =
                    chunk.map_err(|e| RuntimeError::docker("files_failed", "reading", &e))?;
                tar.extend_from_slice(&chunk);
                if tar.len() >= cap {
                    break;
                }
            }
            let (data, truncated) = untar_first(&tar, limit)
                .ok_or_else(|| RuntimeError::new("files_failed", "unexpected archive"))?;
            out.data = data;
            out.truncated = truncated;
        }
        "write" => {
            if cmd.data.len() > MAX_WRITE {
                return Err(RuntimeError::new(
                    "file_too_large",
                    "at most 4 MiB per write",
                ));
            }
            if let Some(st) = h.stat(&path).await?
                && kind_of(st.file_mode) != "file"
            {
                return Err(RuntimeError::new(
                    "not_a_file",
                    "a directory or link is in the way",
                ));
            }
            let (parent, name) = match rel.rsplit_once('/') {
                Some((p, n)) => (abs(p), n.to_owned()),
                None => (MOUNT.to_owned(), rel.to_owned()),
            };
            let mk = h
                .exec(vec![
                    "mkdir".into(),
                    "-p".into(),
                    "--".into(),
                    parent.clone(),
                ])
                .await?;
            if mk.exit_code != 0 {
                return Err(RuntimeError::new(
                    "files_failed",
                    mk.output.trim().to_owned(),
                ));
            }
            let mode = if cmd.mode == 0 {
                0o644
            } else {
                cmd.mode & 0o7777
            };
            let tar = super::edge::tar(&[(name, cmd.data.clone(), mode)]);
            h.docker
                .upload_to_container(
                    &h.name,
                    Some(bollard::query_parameters::UploadToContainerOptions {
                        path: parent,
                        ..Default::default()
                    }),
                    bollard::body_full(tar.into()),
                )
                .await
                .map_err(|e| RuntimeError::docker("files_failed", "writing", &e))?;
            out.kind = "file".into();
            out.size = cmd.data.len() as u64;
        }
        "delete" => {
            let r = h
                .exec(vec!["rm".into(), "-rf".into(), "--".into(), path.clone()])
                .await?;
            if r.exit_code != 0 {
                return Err(RuntimeError::new(
                    "files_failed",
                    r.output.trim().to_owned(),
                ));
            }
            out.kind = "missing".into();
        }
        "mkdir" => {
            let r = h
                .exec(vec!["mkdir".into(), "-p".into(), "--".into(), path.clone()])
                .await?;
            if r.exit_code != 0 {
                return Err(RuntimeError::new(
                    "files_failed",
                    r.output.trim().to_owned(),
                ));
            }
            out.kind = "dir".into();
        }
        _ => {}
    }
    Ok(out)
}

fn rel_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

fn entry(st: &bollard::container::PathStatResponse, name: &str) -> pb::VolumeEntry {
    pb::VolumeEntry {
        name: name.to_owned(),
        kind: kind_of(st.file_mode).into(),
        size: u64::try_from(st.size).unwrap_or(0),
        modified_at: mtime(st.modification_time.as_deref()),
        mode: st.file_mode & 0o7777,
        target: st.link_target.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_roundtrip_and_limits() {
        let t = super::super::edge::tar(&[("a.txt".into(), b"hello world".to_vec(), 0o644)]);
        assert_eq!(untar_first(&t, 100), Some((b"hello world".to_vec(), false)));
        assert_eq!(untar_first(&t, 5), Some((b"hello".to_vec(), true)));
        assert_eq!(untar_first(&[0_u8; 1024], 5), None);
    }

    #[test]
    fn file_kinds() {
        assert_eq!(kind_of(MODE_DIR | 0o755), "dir");
        assert_eq!(kind_of(MODE_SYMLINK | 0o777), "symlink");
        assert_eq!(kind_of(0o644), "file");
        assert_eq!(kind_of((1 << 26) | 0o600), "other");
    }
}
