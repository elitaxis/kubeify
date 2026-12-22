//! The Kubeify-managed private registry (Phase 3 builds).
//!
//! `kubeify-registry` runs the pinned CNCF distribution image on the
//! registry server, published **only** on that server's mesh address
//! (D7), with a TLS certificate from the internal CA and token
//! authentication: clients present short-lived, repository-scoped tokens
//! the control plane signs (the registry trusts only the token-signing
//! certificate). Storage is a named volume.
//!
//! Garbage collection deletes tags the control plane selected (images no
//! longer referenced by a resource's kept releases) and then runs the
//! registry's own garbage collector for untagged manifests and blobs.

use std::collections::HashMap;

use bollard::models::{
    ContainerCreateBody, HostConfig, HostConfigLogConfig, Mount, MountTypeEnum, PortBinding,
    RestartPolicy, RestartPolicyNameEnum,
};
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;

use super::{Report, Runtime, RuntimeError, docker_status};

const CONFIG_PATH: &str = "/etc/distribution/config.yml";
const STORAGE: &str = "/var/lib/registry";

fn yaml_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

/// The registry configuration.
fn config(cmd: &pb::RegistryEnsure) -> String {
    format!(
        "version: 0.1\n\
         log:\n  level: info\n  formatter: text\n\
         storage:\n  filesystem:\n    rootdirectory: {STORAGE}\n  delete:\n    enabled: true\n  maintenance:\n    uploadpurging:\n      enabled: true\n      age: 72h\n      interval: 24h\n      dryrun: false\n\
         http:\n  addr: :5000\n  tls:\n    certificate: /etc/distribution/tls.crt\n    key: /etc/distribution/tls.key\n  headers:\n    X-Content-Type-Options: [nosniff]\n\
         auth:\n  token:\n    realm: {}\n    service: {}\n    issuer: {}\n    rootcertbundle: /etc/distribution/token.crt\n",
        yaml_str(&cmd.realm),
        yaml_str(&cmd.service),
        yaml_str(&cmd.issuer),
    )
}

/// Ensures the registry container runs with this configuration (recreated
/// when `config_hash` changes; data stays in the volume).
pub async fn ensure(
    rt: &Runtime,
    cmd: &pb::RegistryEnsure,
    report: &dyn Report,
) -> Result<pb::RegistryStatus, RuntimeError> {
    let bind: std::net::IpAddr = cmd.bind_address.parse().map_err(|_| {
        RuntimeError::new("invalid_command", "the registry bind address is not an IP")
    })?;
    if bind.is_unspecified() {
        return Err(RuntimeError::new(
            "invalid_command",
            "the registry is never published on every address",
        ));
    }
    let port = u16::try_from(cmd.port)
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| RuntimeError::new("invalid_command", "registry port"))?;
    let docker = rt.client()?;
    let address = if bind.is_ipv6() {
        format!("[{bind}]:{port}")
    } else {
        format!("{bind}:{port}")
    };
    if let Ok(c) = docker
        .inspect_container(
            naming::REGISTRY_CONTAINER,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
    {
        let same = c
            .config
            .as_ref()
            .and_then(|x| x.labels.as_ref())
            .and_then(|l| l.get(naming::LABEL_CONFIG_HASH))
            .is_some_and(|v| *v == cmd.config_hash);
        if same {
            if c.state.as_ref().and_then(|s| s.running) != Some(true) {
                docker
                    .start_container(
                        naming::REGISTRY_CONTAINER,
                        None::<bollard::query_parameters::StartContainerOptions>,
                    )
                    .await
                    .map_err(|e| {
                        RuntimeError::docker("registry_failed", "starting the registry", &e)
                    })?;
            }
            return Ok(pb::RegistryStatus {
                address,
                running: true,
                container_id: c.id.unwrap_or_default(),
                recreated: false,
            });
        }
        report.log(
            pb::log_chunk::Stream::System,
            "[registry] updating the registry",
        );
        super::stop_and_remove(&docker, naming::REGISTRY_CONTAINER, 10).await?;
    }
    super::pull(&docker, &cmd.image, None, &super::ops::Quiet).await?;
    for v in [naming::REGISTRY_VOLUME] {
        docker
            .create_volume(bollard::models::VolumeCreateRequest {
                name: Some(v.to_owned()),
                labels: Some(HashMap::from([
                    (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (
                        naming::LABEL_ROLE.to_owned(),
                        naming::ROLE_REGISTRY.to_owned(),
                    ),
                ])),
                ..Default::default()
            })
            .await
            .map_err(|e| RuntimeError::docker("registry_failed", "registry volume", &e))?;
    }
    let body = ContainerCreateBody {
        image: Some(cmd.image.clone()),
        cmd: Some(vec!["serve".into(), CONFIG_PATH.into()]),
        labels: Some(HashMap::from([
            (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
            (
                naming::LABEL_ROLE.to_owned(),
                naming::ROLE_REGISTRY.to_owned(),
            ),
            (
                naming::LABEL_CONFIG_HASH.to_owned(),
                cmd.config_hash.clone(),
            ),
        ])),
        exposed_ports: Some(vec!["5000/tcp".to_owned()]),
        host_config: Some(HostConfig {
            // Published on the mesh address only (D7).
            port_bindings: Some(HashMap::from([(
                "5000/tcp".to_owned(),
                Some(vec![PortBinding {
                    host_ip: Some(bind.to_string()),
                    host_port: Some(port.to_string()),
                }]),
            )])),
            mounts: Some(vec![Mount {
                target: Some(STORAGE.into()),
                source: Some(naming::REGISTRY_VOLUME.into()),
                typ: Some(MountTypeEnum::VOLUME),
                ..Default::default()
            }]),
            restart_policy: Some(RestartPolicy {
                name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
                maximum_retry_count: None,
            }),
            log_config: Some(HostConfigLogConfig {
                typ: Some("json-file".into()),
                config: Some(HashMap::from([
                    ("max-size".to_owned(), "10m".to_owned()),
                    ("max-file".to_owned(), "3".to_owned()),
                ])),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let created = docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(naming::REGISTRY_CONTAINER.to_owned()),
                platform: String::new(),
            }),
            body,
        )
        .await
        .map_err(|e| RuntimeError::docker("registry_failed", "creating the registry", &e))?;
    let files = vec![
        (CONFIG_PATH.to_owned(), config(cmd).into_bytes(), 0o644),
        (
            "/etc/distribution/tls.crt".to_owned(),
            cmd.tls_cert_pem.clone(),
            0o644,
        ),
        (
            "/etc/distribution/tls.key".to_owned(),
            cmd.tls_key_pem.clone(),
            0o600,
        ),
        (
            "/etc/distribution/token.crt".to_owned(),
            cmd.token_cert_pem.clone(),
            0o644,
        ),
    ];
    let staged = async {
        docker
            .upload_to_container(
                naming::REGISTRY_CONTAINER,
                Some(bollard::query_parameters::UploadToContainerOptions {
                    path: "/".to_owned(),
                    ..Default::default()
                }),
                bollard::body_full(super::edge::tar(&files).into()),
            )
            .await
            .map_err(|e| RuntimeError::docker("registry_failed", "configuring the registry", &e))?;
        docker
            .start_container(
                naming::REGISTRY_CONTAINER,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
            .map_err(|e| RuntimeError::docker("registry_failed", "starting the registry", &e))
    }
    .await;
    if let Err(e) = staged {
        let _ = super::stop_and_remove(&docker, naming::REGISTRY_CONTAINER, 1).await;
        return Err(e);
    }
    // It must stay up (a bad certificate or config exits at once).
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let running = docker
        .inspect_container(
            naming::REGISTRY_CONTAINER,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .ok()
        .and_then(|c| c.state.and_then(|s| s.running))
        == Some(true);
    if !running {
        let logs = super::tail_logs(&docker, naming::REGISTRY_CONTAINER, 20).await;
        return Err(RuntimeError::new(
            "registry_failed",
            format!(
                "the registry exited: {}",
                logs.join(" / ").chars().take(600).collect::<String>()
            ),
        ));
    }
    report.log(
        pb::log_chunk::Stream::System,
        &format!("[registry] Available at {address} on the private network only."),
    );
    Ok(pb::RegistryStatus {
        address,
        running: true,
        container_id: created.id,
        recreated: true,
    })
}

/// Deletes tags, then garbage-collects untagged manifests and unreferenced
/// blobs.
pub async fn gc(rt: &Runtime, cmd: &pb::RegistryGc) -> Result<pb::RegistryGcResult, RuntimeError> {
    let docker = rt.client()?;
    match docker
        .inspect_container(
            naming::REGISTRY_CONTAINER,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
    {
        Ok(_) => {}
        Err(e) if docker_status(&e) == Some(404) => {
            return Ok(pb::RegistryGcResult::default());
        }
        Err(e) => return Err(RuntimeError::docker("registry_failed", "the registry", &e)),
    }
    let mut deleted = 0;
    let mut deleted_tags = Vec::new();
    for t in &cmd.tags {
        if !super::build::valid_tag(&t.repository, &t.tag) {
            return Err(RuntimeError::new(
                "invalid_command",
                format!("refusing to delete {}:{}", t.repository, t.tag),
            ));
        }
        let path = format!(
            "{STORAGE}/docker/registry/v2/repositories/{}/_manifests/tags/{}",
            t.repository, t.tag
        );
        let out = super::exec(
            &docker,
            naming::REGISTRY_CONTAINER,
            vec!["rm".into(), "-rf".into(), path],
            std::time::Duration::from_secs(60),
        )
        .await?;
        if out.exit_code == 0 {
            deleted += 1;
            deleted_tags.push(t.clone());
        }
    }
    let out = super::exec(
        &docker,
        naming::REGISTRY_CONTAINER,
        vec![
            "registry".into(),
            "garbage-collect".into(),
            "--delete-untagged".into(),
            CONFIG_PATH.into(),
        ],
        std::time::Duration::from_secs(1800),
    )
    .await?;
    if out.exit_code != 0 {
        return Err(RuntimeError::new(
            "registry_gc_failed",
            out.output
                .lines()
                .rev()
                .take(5)
                .collect::<Vec<_>>()
                .join(" / "),
        ));
    }
    let tail: Vec<&str> = out.output.lines().rev().take(20).collect();
    Ok(pb::RegistryGcResult {
        deleted_tags: deleted,
        output: tail.into_iter().rev().collect::<Vec<_>>().join("\n"),
        deleted: deleted_tags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_has_token_auth_and_deletes() {
        let c = config(&pb::RegistryEnsure {
            realm: "https://cp.example/api/v1/registry/token".into(),
            service: "kubeify-registry".into(),
            issuer: "kubeify".into(),
            ..Default::default()
        });
        assert!(c.contains("rootcertbundle: /etc/distribution/token.crt"));
        assert!(c.contains("service: \"kubeify-registry\""));
        assert!(c.contains("delete:\n    enabled: true"));
        assert!(c.contains("certificate: /etc/distribution/tls.crt"));
    }
}
