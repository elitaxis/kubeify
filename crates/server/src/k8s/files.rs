//! File browser for PersistentVolumeClaims (Kubernetes mode; read-only).
//!
//! A helper pod (`<slug>-files`, busybox, pinned by digest) mounts the claim
//! **read-only** at `/data` and nothing else; listings and reads run as
//! `exec` with argument vectors (no shell), on paths normalized by
//! [`normalize_path`] (no `..`, no control characters). Symlinks can only
//! point into the helper's own filesystem. The pod runs as root (volume
//! files are often root-owned) with every capability dropped except
//! `DAC_OVERRIDE` (read any file), no privilege escalation, no service
//! account token, and deletes itself after ten minutes
//! (`activeDeadlineSeconds`). With a ReadWriteOnce claim it is placed on the
//! node of a pod that already mounts the claim.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{
    Capabilities, Container, PersistentVolumeClaimVolumeSource, Pod, PodSpec, SecurityContext,
    Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, AttachParams, ListParams, PostParams};
use kubeify_core::ops::files::normalize_path;
use serde::Serialize;
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

use super::labels as l;

/// The helper image.
pub const HELPER_IMAGE: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
/// Largest file read.
pub const MAX_READ: usize = 1024 * 1024;
/// Most entries listed.
pub const MAX_ENTRIES: usize = 2000;

/// A directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[schema(as = KubernetesClaimEntry)]
pub struct Entry {
    /// Name.
    pub name: String,
    /// `file`, `directory`, `symlink`, `other`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Size in bytes.
    pub size: u64,
    /// Modified (Unix seconds).
    pub modified: i64,
}

/// Parses `stat -c '%F|%s|%Y|%n'` output.
#[must_use]
pub fn parse_stat(out: &str) -> Vec<Entry> {
    out.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(4, '|');
            let ftype = parts.next()?;
            let size = parts.next()?.parse().ok()?;
            let modified = parts.next()?.parse().ok()?;
            let path = parts.next()?;
            let name = path.rsplit('/').next()?.to_owned();
            let kind = match ftype {
                "regular file" | "regular empty file" => "file",
                "directory" => "directory",
                "symbolic link" => "symlink",
                _ => "other",
            };
            Some(Entry {
                name,
                kind: kind.into(),
                size,
                modified,
            })
        })
        .take(MAX_ENTRIES)
        .collect()
}

fn helper_name(slug: &str, claim: &str) -> String {
    let h = hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(claim.as_bytes())[..4]);
    format!("{}-files-{h}", &slug[..slug.len().min(40)])
}

async fn node_of_claim(api: &Api<Pod>, claim: &str) -> Option<String> {
    let pods = api.list(&ListParams::default()).await.ok()?;
    pods.items.into_iter().find_map(|p| {
        let uses = p.spec.as_ref()?.volumes.as_ref()?.iter().any(|v| {
            v.persistent_volume_claim
                .as_ref()
                .is_some_and(|c| c.claim_name == claim)
        });
        if uses { p.spec?.node_name } else { None }
    })
}

/// Ensures the helper pod for `claim` runs; returns its name.
pub async fn helper(
    client: &kube::Client,
    ns: &str,
    resource: Uuid,
    labels: BTreeMap<String, String>,
    slug: &str,
    claim: &str,
) -> Result<String, String> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let name = helper_name(slug, claim);
    let ready = |p: &Pod| {
        p.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Running")
            && p.metadata.deletion_timestamp.is_none()
    };
    match api.get_opt(&name).await.map_err(|e| e.to_string())? {
        Some(p) if ready(&p) => return Ok(name),
        Some(p) if p.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Pending") => {}
        Some(_) => {
            let _ = api.delete(&name, &kube::api::DeleteParams::default()).await;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        None => {}
    }
    if api
        .get_opt(&name)
        .await
        .map_err(|e| e.to_string())?
        .is_none()
    {
        let mut labels = labels;
        labels.insert(l::ROLE.into(), "files".into());
        let _ = resource;
        let pod = Pod {
            metadata: ObjectMeta {
                name: Some(name.clone()),
                namespace: Some(ns.to_owned()),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            spec: Some(PodSpec {
                containers: vec![Container {
                    name: "files".into(),
                    image: Some(HELPER_IMAGE.into()),
                    command: Some(vec!["sleep".into(), "600".into()]),
                    volume_mounts: Some(vec![VolumeMount {
                        name: "data".into(),
                        mount_path: "/data".into(),
                        read_only: Some(true),
                        ..VolumeMount::default()
                    }]),
                    // The documented exception to the workload checks
                    // (`check_object`): it runs as root with only
                    // DAC_OVERRIDE so it can read files of any owner on
                    // the claim, which it mounts read-only; Kubeify's own
                    // pinned image, a fixed command, no token, no
                    // privilege escalation, the runtime's seccomp profile.
                    security_context: Some(SecurityContext {
                        allow_privilege_escalation: Some(false),
                        read_only_root_filesystem: Some(true),
                        seccomp_profile: Some(k8s_openapi::api::core::v1::SeccompProfile {
                            type_: "RuntimeDefault".into(),
                            localhost_profile: None,
                        }),
                        capabilities: Some(Capabilities {
                            drop: Some(vec!["ALL".into()]),
                            add: Some(vec!["DAC_OVERRIDE".into()]),
                        }),
                        ..SecurityContext::default()
                    }),
                    ..Container::default()
                }],
                volumes: Some(vec![Volume {
                    name: "data".into(),
                    persistent_volume_claim: Some(PersistentVolumeClaimVolumeSource {
                        claim_name: claim.to_owned(),
                        read_only: Some(true),
                    }),
                    ..Volume::default()
                }]),
                node_name: node_of_claim(&api, claim).await,
                restart_policy: Some("Never".into()),
                active_deadline_seconds: Some(600),
                automount_service_account_token: Some(false),
                service_account_name: Some(super::render::SERVICE_ACCOUNT.into()),
                termination_grace_period_seconds: Some(1),
                ..PodSpec::default()
            }),
            ..Pod::default()
        };
        api.create(&PostParams::default(), &pod)
            .await
            .map_err(|e| format!("cannot start the file browser: {e}"))?;
    }
    for _ in 0..60 {
        if let Ok(p) = api.get(&name).await
            && ready(&p)
        {
            return Ok(name);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    Err("the file browser did not start within a minute".into())
}

async fn exec(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    cmd: Vec<String>,
    max: usize,
) -> Result<(Vec<u8>, String), String> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let params = AttachParams::default()
        .container("files")
        .stderr(true)
        .stdout(true);
    let mut p = api
        .exec(pod, cmd, &params)
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut err = String::new();
    if let Some(mut so) = p.stdout() {
        let mut buf = vec![0_u8; 64 * 1024];
        loop {
            match so.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > max {
                        break;
                    }
                }
            }
        }
    }
    if let Some(mut se) = p.stderr() {
        let _ = se.read_to_string(&mut err).await;
    }
    let _ = p.join().await;
    Ok((out, err))
}

/// Lists a directory of a claim.
pub async fn list(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    path: &str,
) -> Result<Vec<Entry>, String> {
    let rel = normalize_path(path)?;
    let dir = if rel.is_empty() {
        "/data".to_owned()
    } else {
        format!("/data/{rel}")
    };
    let (out, err) = exec(
        client,
        ns,
        pod,
        vec![
            "find".into(),
            dir,
            "-mindepth".into(),
            "1".into(),
            "-maxdepth".into(),
            "1".into(),
            "-exec".into(),
            "stat".into(),
            "-c".into(),
            "%F|%s|%Y|%n".into(),
            "{}".into(),
            "+".into(),
        ],
        8 * 1024 * 1024,
    )
    .await?;
    if out.is_empty() && !err.trim().is_empty() {
        return Err(err.trim().to_owned());
    }
    let mut entries = parse_stat(&String::from_utf8_lossy(&out));
    entries.sort_by(|a, b| (a.kind != "directory", &a.name).cmp(&(b.kind != "directory", &b.name)));
    Ok(entries)
}

/// Reads a file of a claim (at most [`MAX_READ`] bytes; `truncated`).
pub async fn read(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    path: &str,
) -> Result<(Vec<u8>, bool), String> {
    let rel = normalize_path(path)?;
    if rel.is_empty() {
        return Err("not a file".into());
    }
    let (mut out, err) = exec(
        client,
        ns,
        pod,
        vec![
            "head".into(),
            "-c".into(),
            (MAX_READ + 1).to_string(),
            format!("/data/{rel}"),
        ],
        MAX_READ + 1,
    )
    .await?;
    if out.is_empty() && !err.trim().is_empty() {
        return Err(err.trim().to_owned());
    }
    let truncated = out.len() > MAX_READ;
    out.truncate(MAX_READ);
    Ok((out, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_output() {
        let e = parse_stat(
            "directory|4096|1733220000|/data/logs\nregular file|12|1733220001|/data/a|b.txt\nsymbolic link|7|1733220002|/data/link\nregular empty file|0|1|/data/empty\ngarbage\n",
        );
        assert_eq!(e.len(), 4);
        assert_eq!(e[0].kind, "directory");
        assert_eq!(e[1].name, "a|b.txt", "names may contain |");
        assert_eq!(e[2].kind, "symlink");
        assert_eq!(e[3].kind, "file");
        assert!(helper_name(&"x".repeat(50), "claim").len() <= 63);
    }
}
