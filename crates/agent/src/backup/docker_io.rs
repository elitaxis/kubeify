//! Docker plumbing for backups: streaming `docker exec` output into the
//! artifact pipeline, feeding artifacts into `docker exec` stdin, helper
//! containers that mount one volume, and throwaway restore-test
//! containers.
//!
//! Nothing here writes plaintext to the host's disk: dumps flow from the
//! container's stdout through memory into the encryptor; restores flow
//! from the decryptor into the container's stdin.

use std::collections::HashMap;
use std::time::Duration;

use bollard::Docker;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::models::{ContainerCreateBody, HostConfig, Mount, MountTypeEnum};
use bytes::Bytes;
use futures::StreamExt;
use kubeify_backup::destination::ObjectReader;
use kubeify_core::deploy::naming;
use tokio::io::{AsyncRead, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::docker::RuntimeError;

/// Role label of backup helper containers.
pub const ROLE_BACKUP: &str = "backup";
/// Most stderr kept for error messages.
const STDERR_CAP: usize = 4 * 1024;

/// Below this much free space on the server's root filesystem, a failed
/// dump says the disk is full: Docker then cannot even start the dump
/// command (exit 126-128 with no output; Phase 10 chaos test), which
/// otherwise reads as an unexplained exit status.
const LOW_DISK_BYTES: u64 = 64 * 1024 * 1024;

/// `"; the server's disk is full (N MiB free)"` when the root filesystem
/// is nearly full, else nothing.
pub(crate) fn low_disk_note(root: &std::path::Path) -> String {
    let (total, avail) = crate::facts::disk(root);
    disk_note(root, total, avail)
}

fn disk_note(root: &std::path::Path, total: u64, avail: u64) -> String {
    if total > 0 && avail < LOW_DISK_BYTES {
        format!(
            "; the server's disk is full ({} MiB free on {})",
            avail / (1024 * 1024),
            root.display()
        )
    } else {
        String::new()
    }
}
/// Most stdout kept from a verification command.
const OUTPUT_CAP: usize = 16 * 1024;

fn random_suffix() -> String {
    let mut b = [0_u8; 5];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Runs `cmd` in `container` and returns its stdout as a reader. The reader
/// fails (instead of ending) when the command exits non-zero, so the
/// pipeline never commits a partial dump.
pub async fn exec_stdout(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
) -> Result<ObjectReader, RuntimeError> {
    let created = docker
        .create_exec(
            container,
            CreateExecOptions::<String> {
                cmd: Some(cmd),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| RuntimeError::docker("backup_source_failed", "exec", &e))?;
    let started = docker
        .start_exec(&created.id, None)
        .await
        .map_err(|e| RuntimeError::docker("backup_source_failed", "exec", &e))?;
    let StartExecResults::Attached { mut output, .. } = started else {
        return Err(RuntimeError::new(
            "backup_source_failed",
            "exec did not attach",
        ));
    };
    let (tx, mut rx) = mpsc::channel::<std::io::Result<Bytes>>(8);
    let docker = docker.clone();
    let id = created.id.clone();
    tokio::spawn(async move {
        let mut stderr = Vec::new();
        while let Some(chunk) = output.next().await {
            match chunk {
                Ok(LogOutput::StdOut { message }) => {
                    if tx.send(Ok(message)).await.is_err() {
                        // The pipeline gave up; nothing more to do.
                        return;
                    }
                }
                Ok(LogOutput::StdErr { message }) => {
                    if stderr.len() < STDERR_CAP {
                        stderr.extend_from_slice(&message[..message.len().min(STDERR_CAP)]);
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    let _ = tx
                        .send(Err(std::io::Error::other(format!("exec stream: {e}"))))
                        .await;
                    return;
                }
            }
        }
        let code = docker
            .inspect_exec(&id)
            .await
            .ok()
            .and_then(|i| i.exit_code)
            .unwrap_or(-1);
        if code != 0 {
            let msg = String::from_utf8_lossy(&stderr).trim().to_owned();
            let _ = tx
                .send(Err(std::io::Error::other(format!(
                    "the dump exited with status {code}{}{}",
                    if msg.is_empty() {
                        String::new()
                    } else {
                        format!(": {msg}")
                    },
                    low_disk_note(std::path::Path::new("/"))
                ))))
                .await;
        }
    });
    let stream = futures::stream::poll_fn(move |cx| rx.poll_recv(cx));
    Ok(Box::pin(tokio_util::io::StreamReader::new(stream)))
}

/// Output of [`exec_stdin`].
#[derive(Debug, Clone)]
pub struct ExecResult {
    /// Exit status.
    pub exit_code: i64,
    /// Bytes fed to stdin.
    pub bytes: u64,
    /// Combined output (capped).
    pub output: String,
}

/// Runs `cmd` in `container` with `input` on stdin; waits for it.
pub async fn exec_stdin<R: AsyncRead + Unpin + Send>(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    env: Option<Vec<String>>,
    mut input: R,
) -> Result<ExecResult, RuntimeError> {
    let created = docker
        .create_exec(
            container,
            CreateExecOptions::<String> {
                cmd: Some(cmd),
                env,
                attach_stdin: Some(true),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| RuntimeError::docker("restore_failed", "exec", &e))?;
    let started = docker
        .start_exec(&created.id, None)
        .await
        .map_err(|e| RuntimeError::docker("restore_failed", "exec", &e))?;
    let StartExecResults::Attached {
        mut output,
        input: mut stdin,
    } = started
    else {
        return Err(RuntimeError::new("restore_failed", "exec did not attach"));
    };
    let reader = tokio::spawn(async move {
        let mut out = Vec::new();
        while let Some(chunk) = output.next().await {
            let Ok(chunk) = chunk else { break };
            let b = chunk.into_bytes();
            if out.len() < OUTPUT_CAP {
                out.extend_from_slice(&b[..b.len().min(OUTPUT_CAP - out.len())]);
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    });
    let copied = tokio::io::copy(&mut input, &mut stdin).await;
    let _ = stdin.shutdown().await;
    drop(stdin);
    let output = reader.await.unwrap_or_default();
    let bytes = copied.map_err(|e| {
        RuntimeError::new(
            "restore_failed",
            format!("streaming the backup into the restore command failed: {e}"),
        )
    })?;
    let code = docker
        .inspect_exec(&created.id)
        .await
        .map_err(|e| RuntimeError::docker("restore_failed", "exec", &e))?
        .exit_code
        .unwrap_or(-1);
    Ok(ExecResult {
        exit_code: code,
        bytes,
        output,
    })
}

/// Runs `cmd` in `container` without input; returns exit code and output.
pub async fn exec_output(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    timeout: Duration,
) -> Result<(i64, String), RuntimeError> {
    let out = crate::docker::exec(docker, container, cmd, timeout).await?;
    Ok((out.exit_code, out.output))
}

/// A container the backup code created (removed with [`Owned::remove`]).
#[derive(Debug)]
pub struct Owned {
    docker: Docker,
    /// Container name.
    pub name: String,
}

impl Owned {
    /// Force-removes the container (and its anonymous volumes).
    pub async fn remove(&self) {
        let _ = self
            .docker
            .remove_container(
                &self.name,
                Some(bollard::query_parameters::RemoveContainerOptions {
                    force: true,
                    v: true,
                    link: false,
                }),
            )
            .await;
    }
}

async fn ensure_image(docker: &Docker, image: &str) -> Result<(), RuntimeError> {
    if docker.inspect_image(image).await.is_err() {
        crate::docker::pull(docker, image, None, &crate::docker::ops::Quiet).await?;
    }
    Ok(())
}

/// Checks that `volume` is a managed volume of `resource`.
pub async fn check_volume(
    docker: &Docker,
    volume: &str,
    resource: &str,
) -> Result<(), RuntimeError> {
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

/// Starts a helper container (busybox) mounting `volume` at `/v`:
/// no network, read-only root, file capabilities only.
pub async fn helper(
    docker: &Docker,
    image: &str,
    volume: &str,
    resource: &str,
    writable: bool,
) -> Result<Owned, RuntimeError> {
    ensure_image(docker, image).await?;
    let name = format!("kubeify-backup-{}", random_suffix());
    let labels = HashMap::from([
        (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
        (naming::LABEL_ROLE.to_owned(), ROLE_BACKUP.to_owned()),
        (naming::LABEL_RESOURCE.to_owned(), resource.to_owned()),
    ]);
    let body = ContainerCreateBody {
        image: Some(image.to_owned()),
        // Exits on its own if the agent never removes it (6 h).
        cmd: Some(vec!["sleep".into(), "21600".into()]),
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
                "FSETID".into(),
            ]),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            pids_limit: Some(64),
            memory: Some(256 * 1024 * 1024),
            mounts: Some(vec![Mount {
                target: Some("/v".into()),
                source: Some(volume.to_owned()),
                typ: Some(MountTypeEnum::VOLUME),
                read_only: Some(!writable),
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    };
    create_and_start(docker, &name, body).await
}

async fn create_and_start(
    docker: &Docker,
    name: &str,
    body: ContainerCreateBody,
) -> Result<Owned, RuntimeError> {
    docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(name.to_owned()),
                platform: String::new(),
            }),
            body,
        )
        .await
        .map_err(|e| RuntimeError::docker("backup_helper_failed", "creating a container", &e))?;
    let owned = Owned {
        docker: docker.clone(),
        name: name.to_owned(),
    };
    if let Err(e) = docker
        .start_container(
            name,
            None::<bollard::query_parameters::StartContainerOptions>,
        )
        .await
    {
        owned.remove().await;
        return Err(RuntimeError::docker(
            "backup_helper_failed",
            "starting a container",
            &e,
        ));
    }
    Ok(owned)
}

/// A throwaway volume (restore tests).
pub async fn scratch_volume(
    docker: &Docker,
    name: &str,
    labels: &HashMap<String, String>,
) -> Result<(), RuntimeError> {
    docker
        .create_volume(bollard::models::VolumeCreateRequest {
            name: Some(name.to_owned()),
            labels: Some(labels.clone()),
            ..Default::default()
        })
        .await
        .map_err(|e| RuntimeError::docker("restore_test_failed", "creating a volume", &e))?;
    Ok(())
}

/// Removes a volume (best effort).
pub async fn remove_volume(docker: &Docker, name: &str) {
    let _ = docker
        .remove_volume(
            name,
            Some(bollard::query_parameters::RemoveVolumeOptions { force: true }),
        )
        .await;
}

/// Capabilities a restore-test container keeps (everything else is
/// dropped): an engine image's entrypoint takes its data directory over
/// (`chown`/`chmod` as root) and drops to the engine's user (`gosu`,
/// `su-exec`); extracting a volume archive keeps owners and modes. No
/// `MKNOD`, `NET_RAW`, `SETFCAP`, `SETPCAP`, `SYS_CHROOT` or
/// `AUDIT_WRITE`: a tenant's archive or dump has no use for them.
fn scratch_caps(volume_archive: bool) -> Vec<String> {
    let mut caps = vec!["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID"];
    if !volume_archive {
        caps.extend(["SETUID", "SETGID", "KILL"]);
    }
    caps.into_iter().map(str::to_owned).collect()
}

/// The host settings of a restore-test container. `volume_archive`: the
/// busybox helper that extracts a volume archive (read-only root, root
/// user, file capabilities only) rather than a database engine.
pub(crate) fn scratch_host_config(
    volume: &str,
    data_path: &str,
    volume_archive: bool,
) -> HostConfig {
    HostConfig {
        network_mode: Some("none".into()),
        security_opt: Some(vec!["no-new-privileges:true".into()]),
        cap_drop: Some(vec!["ALL".into()]),
        cap_add: Some(scratch_caps(volume_archive)),
        readonly_rootfs: volume_archive.then_some(true),
        pids_limit: Some(512),
        memory: Some(1024 * 1024 * 1024),
        mounts: Some(vec![Mount {
            target: Some(data_path.to_owned()),
            source: Some(volume.to_owned()),
            typ: Some(MountTypeEnum::VOLUME),
            read_only: Some(false),
            ..Default::default()
        }]),
        ..Default::default()
    }
}

/// Starts a throwaway database container for a restore test: the pinned
/// engine image, generated credentials, no network, its own data volume,
/// only the capabilities its entrypoint needs ([`scratch_host_config`]).
/// A volume archive's restore test runs the helper image itself
/// (`image == helper_image`).
pub async fn scratch_container(
    docker: &Docker,
    s: &kubeify_proto::agent::v1::BackupScratchTarget,
    volume: &str,
    labels: &HashMap<String, String>,
) -> Result<Owned, RuntimeError> {
    let (name, image, command, data_path) = (&s.name, &s.image, &s.command, &s.data_path);
    ensure_image(docker, image).await?;
    let mut env: Vec<String> = s.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    env.sort();
    let volume_archive = !s.helper_image.is_empty() && s.image == s.helper_image;
    let body = ContainerCreateBody {
        image: Some(image.to_owned()),
        env: Some(env),
        cmd: (!command.is_empty()).then(|| command.to_vec()),
        user: volume_archive.then(|| "0:0".to_owned()),
        labels: Some(labels.clone()),
        host_config: Some(scratch_host_config(volume, data_path, volume_archive)),
        ..Default::default()
    };
    create_and_start(docker, name, body).await
}

/// Stops the running containers of `resource` (replicas only); returns
/// their names to start them again.
pub async fn stop_resource(docker: &Docker, resource: &str) -> Result<Vec<String>, RuntimeError> {
    let list = crate::docker::list_managed(
        docker,
        &[
            (naming::LABEL_RESOURCE, resource),
            (naming::LABEL_ROLE, naming::ROLE_REPLICA),
        ],
    )
    .await?;
    let mut stopped = Vec::new();
    for c in list {
        if c.state.as_ref().map(ToString::to_string).as_deref() != Some("running") {
            continue;
        }
        let name = crate::docker::summary_name(&c);
        docker
            .stop_container(
                &name,
                Some(bollard::query_parameters::StopContainerOptions {
                    t: Some(60),
                    signal: None,
                }),
            )
            .await
            .map_err(|e| RuntimeError::docker("restore_failed", "stopping the resource", &e))?;
        stopped.push(name);
    }
    Ok(stopped)
}

/// Starts containers again.
pub async fn start_containers(docker: &Docker, names: &[String]) -> Result<(), RuntimeError> {
    let mut first = None;
    for n in names {
        if let Err(e) = docker
            .start_container(n, None::<bollard::query_parameters::StartContainerOptions>)
            .await
        {
            first.get_or_insert(RuntimeError::docker(
                "restore_restart_failed",
                &format!("starting {n} again"),
                &e,
            ));
        }
    }
    first.map_or(Ok(()), Err)
}

/// The container to exec in: `container` when given (checked to be a
/// running managed container of `resource`), otherwise the first running
/// replica of `resource`.
pub async fn resolve_container(
    docker: &Docker,
    container: &str,
    resource: &str,
) -> Result<String, RuntimeError> {
    if !container.is_empty() {
        crate::docker::channel::check_container(docker, container, resource).await?;
        return Ok(container.to_owned());
    }
    let list = crate::docker::list_managed(
        docker,
        &[
            (naming::LABEL_RESOURCE, resource),
            (naming::LABEL_ROLE, naming::ROLE_REPLICA),
        ],
    )
    .await?;
    list.iter()
        .find(|c| c.state.as_ref().map(ToString::to_string).as_deref() == Some("running"))
        .map(crate::docker::summary_name)
        .ok_or_else(|| {
            RuntimeError::new(
                "container_not_running",
                "the resource has no running container on this server",
            )
        })
}

#[cfg(test)]
mod disk_note_tests {
    use super::*;

    #[test]
    fn a_failed_dump_names_a_full_disk() {
        let root = std::path::Path::new("/");
        assert_eq!(
            disk_note(root, 4 << 30, 3 << 20),
            "; the server's disk is full (3 MiB free on /)"
        );
        assert_eq!(disk_note(root, 4 << 30, 1 << 30), "");
        // Unknown (statvfs failed): no claim.
        assert_eq!(disk_note(root, 0, 0), "");
    }
}

#[cfg(test)]
mod scratch_tests {
    use super::*;

    #[test]
    fn restore_tests_run_with_few_capabilities() {
        let db = scratch_host_config("v", "/var/lib/postgresql/data", false);
        assert_eq!(db.cap_drop, Some(vec!["ALL".to_owned()]));
        let caps = db.cap_add.clone().unwrap();
        for needed in ["CHOWN", "SETUID", "SETGID"] {
            assert!(caps.iter().any(|c| c == needed), "{caps:?}");
        }
        for dropped in ["MKNOD", "NET_RAW", "SETFCAP", "SYS_CHROOT"] {
            assert!(!caps.iter().any(|c| c == dropped), "{caps:?}");
        }
        assert_eq!(
            db.security_opt,
            Some(vec!["no-new-privileges:true".to_owned()])
        );
        assert_eq!(db.network_mode.as_deref(), Some("none"));
        assert_eq!(db.readonly_rootfs, None, "engines write outside the volume");

        // Extracting a tenant's volume archive: read-only root, no setuid.
        let tar = scratch_host_config("v", "/v", true);
        assert_eq!(tar.readonly_rootfs, Some(true));
        let caps = tar.cap_add.unwrap();
        assert!(
            !caps.iter().any(|c| c == "SETUID" || c == "SETGID"),
            "{caps:?}"
        );
        assert!(tar.pids_limit.is_some() && tar.memory.is_some());
    }
}
