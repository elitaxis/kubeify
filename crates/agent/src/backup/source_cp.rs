//! Kubeify self-backup source: a consistent `pg_dump -Fc` of the
//! control-plane database (Phase 7, self-backup half).
//!
//! - **Bundled**: `pg_dump` runs inside the stack's own Postgres container
//!   (the installer labels it `dev.kubeify.managed=true` and
//!   `dev.kubeify.component=postgres`; anything else is refused) over the
//!   local socket.
//! - **External**: a throwaway container of the release's pinned Postgres
//!   image on the host network runs `pg_dump` against the URL. The
//!   password is handed over as `PGPASSWORD` in the exec's environment
//!   (never in an argument, so other users of the host cannot read it from
//!   the process list); the rest of the URL is not secret.
//!
//! `pg_dump` takes one consistent snapshot (a single repeatable-read
//! transaction) while the control plane keeps running. The returned reader
//! fails at its end when `pg_dump` exits non-zero, so a broken dump is
//! never committed as a backup.

use std::collections::HashMap;

use bollard::Docker;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::models::{ContainerCreateBody, HostConfig};
use bytes::Bytes;
use futures::StreamExt;
use kubeify_backup::destination::ObjectReader;
use kubeify_proto::agent::v1 as pb;
use tokio::sync::mpsc;

/// Labels the installer puts on its own containers.
const LABEL_MANAGED: &str = "dev.kubeify.managed";
const LABEL_COMPONENT: &str = "dev.kubeify.component";
/// Most stderr kept for the error message.
const STDERR_CAP: usize = 4 * 1024;

/// Streams `pg_dump -Fc` of the control-plane database. Returns the dump
/// reader and a handle resolving to the dump's outcome (the reader itself
/// already fails when the dump does).
pub async fn control_plane_database_source(
    docker: &Docker,
    src: &pb::BackupControlPlaneDatabase,
) -> Result<(ObjectReader, tokio::task::JoinHandle<Result<(), String>>), String> {
    if src.url.is_empty() {
        bundled(docker, src).await
    } else {
        external(docker, src).await
    }
}

/// A Postgres role or database name we pass on (plain identifiers only).
fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && !s.starts_with('-')
}

async fn bundled(
    docker: &Docker,
    src: &pb::BackupControlPlaneDatabase,
) -> Result<(ObjectReader, tokio::task::JoinHandle<Result<(), String>>), String> {
    if !valid_ident(&src.user) || !valid_ident(&src.database) {
        return Err("invalid database user or name".into());
    }
    let info = docker
        .inspect_container(
            &src.container,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .map_err(|e| {
            format!(
                "Kubeify couldn’t access its database on the main server ({}). Details: {e}",
                src.container
            )
        })?;
    let labels = info.config.and_then(|c| c.labels).unwrap_or_default();
    if labels.get(LABEL_MANAGED).map(String::as_str) != Some("true")
        || labels.get(LABEL_COMPONENT).map(String::as_str) != Some("postgres")
    {
        return Err(format!(
            "{} isn’t the main Kubeify server’s PostgreSQL database.",
            src.container
        ));
    }
    let cmd = vec![
        "pg_dump".to_owned(),
        "-Fc".to_owned(),
        "--no-password".to_owned(),
        "-U".to_owned(),
        src.user.clone(),
        src.database.clone(),
    ];
    stream_exec(docker, &src.container, cmd, Vec::new(), None).await
}

/// A reference pinned by digest (`name@sha256:<64 hex>`).
fn pinned(image: &str) -> bool {
    image.rsplit_once("@sha256:").is_some_and(|(n, d)| {
        !n.is_empty() && d.len() == 64 && d.chars().all(|c| c.is_ascii_hexdigit())
    })
}

async fn external(
    docker: &Docker,
    src: &pb::BackupControlPlaneDatabase,
) -> Result<(ObjectReader, tokio::task::JoinHandle<Result<(), String>>), String> {
    if !pinned(&src.image) {
        return Err(
            "Choose an exact PostgreSQL image version for external database exports.".into(),
        );
    }
    let split = kubeify_core::selfbackup::split_db_password(&src.url)?;
    let mut suffix = [0_u8; 5];
    let _ = getrandom::fill(&mut suffix);
    let name = format!(
        "kubeify-cp-dump-{}",
        suffix
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    pull(docker, &src.image).await?;
    let labels = HashMap::from([
        ("kubeify.managed".to_owned(), "true".to_owned()),
        ("kubeify.role".to_owned(), "backup".to_owned()),
    ]);
    docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(name.clone()),
                platform: String::new(),
            }),
            ContainerCreateBody {
                image: Some(src.image.clone()),
                entrypoint: Some(vec!["sleep".into()]),
                cmd: Some(vec!["86400".into()]),
                labels: Some(labels),
                host_config: Some(HostConfig {
                    network_mode: Some("host".into()),
                    security_opt: Some(vec!["no-new-privileges:true".into()]),
                    pids_limit: Some(64),
                    auto_remove: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| format!("creating the dump helper: {e}"))?;
    if let Err(e) = docker
        .start_container(
            &name,
            None::<bollard::query_parameters::StartContainerOptions>,
        )
        .await
    {
        remove(docker, &name).await;
        return Err(format!("starting the dump helper: {e}"));
    }
    // Every secret of the URL (password, `?password=`, `?sslpassword=`)
    // goes through the environment, never an argument (`ps`).
    let mut env = split.env();
    let root_cert = !src.root_cert_pem.is_empty();
    if root_cert {
        env.push(format!(
            "{}={}",
            kubeify_core::selfbackup::ROOT_CERT_ENV,
            String::from_utf8_lossy(&src.root_cert_pem)
        ));
    }
    let cmd = split.command_with_root_cert(
        vec![
            "pg_dump".to_owned(),
            "-Fc".to_owned(),
            "--no-password".to_owned(),
            format!("--dbname={}", split.url),
        ],
        root_cert,
    );
    match stream_exec(docker, &name, cmd, env, Some(name.clone())).await {
        Ok(r) => Ok(r),
        Err(e) => {
            remove(docker, &name).await;
            Err(e)
        }
    }
}

async fn pull(docker: &Docker, image: &str) -> Result<(), String> {
    if docker.inspect_image(image).await.is_ok() {
        return Ok(());
    }
    let mut s = docker.create_image(
        Some(bollard::query_parameters::CreateImageOptions {
            from_image: Some(image.to_owned()),
            ..Default::default()
        }),
        None,
        None,
    );
    while let Some(r) = s.next().await {
        r.map_err(|e| format!("pulling {image}: {e}"))?;
    }
    Ok(())
}

async fn remove(docker: &Docker, name: &str) {
    let _ = docker
        .remove_container(
            name,
            Some(bollard::query_parameters::RemoveContainerOptions {
                force: true,
                v: true,
                ..Default::default()
            }),
        )
        .await;
}

/// Runs `cmd` in `container` and streams its stdout. The reader fails at
/// its end when the command exits non-zero; `cleanup` (a helper
/// container) is removed once the command finished.
async fn stream_exec(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    env: Vec<String>,
    cleanup: Option<String>,
) -> Result<(ObjectReader, tokio::task::JoinHandle<Result<(), String>>), String> {
    let created = docker
        .create_exec(
            container,
            CreateExecOptions::<String> {
                cmd: Some(cmd),
                env: (!env.is_empty()).then_some(env),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| format!("pg_dump: {e}"))?;
    let started = docker
        .start_exec(&created.id, None)
        .await
        .map_err(|e| format!("pg_dump: {e}"))?;
    let StartExecResults::Attached { mut output, .. } = started else {
        return Err("pg_dump: exec did not attach".into());
    };
    let (tx, mut rx) = mpsc::channel::<std::io::Result<Bytes>>(8);
    let docker = docker.clone();
    let id = created.id.clone();
    let handle = tokio::spawn(async move {
        let mut stderr = Vec::new();
        let mut gave_up = false;
        while let Some(chunk) = output.next().await {
            match chunk {
                Ok(LogOutput::StdOut { message }) => {
                    if !gave_up && tx.send(Ok(message)).await.is_err() {
                        gave_up = true;
                    }
                }
                Ok(LogOutput::StdErr { message }) => {
                    if stderr.len() < STDERR_CAP {
                        let room = STDERR_CAP - stderr.len();
                        stderr.extend_from_slice(&message[..message.len().min(room)]);
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    let msg = format!("pg_dump output: {e}");
                    let _ = tx.send(Err(std::io::Error::other(msg.clone()))).await;
                    if let Some(c) = &cleanup {
                        remove(&docker, c).await;
                    }
                    return Err(msg);
                }
            }
        }
        let code = docker
            .inspect_exec(&id)
            .await
            .ok()
            .and_then(|i| i.exit_code)
            .unwrap_or(-1);
        if let Some(c) = &cleanup {
            remove(&docker, c).await;
        }
        if code == 0 {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&stderr).trim().to_owned();
        let msg = format!(
            "pg_dump exited with status {code}{}",
            if text.is_empty() {
                String::new()
            } else {
                format!(": {text}")
            }
        );
        let _ = tx.send(Err(std::io::Error::other(msg.clone()))).await;
        Err(msg)
    });
    let stream = futures::stream::poll_fn(move |cx| rx.poll_recv(cx));
    Ok((Box::pin(tokio_util::io::StreamReader::new(stream)), handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_and_images() {
        assert!(valid_ident("kubeify"));
        assert!(!valid_ident("-c"));
        assert!(!valid_ident("a b"));
        assert!(!valid_ident(""));
        assert!(pinned(&format!(
            "mirror.gcr.io/library/postgres:16@sha256:{}",
            "a".repeat(64)
        )));
        assert!(!pinned("postgres:16"));
    }
}
