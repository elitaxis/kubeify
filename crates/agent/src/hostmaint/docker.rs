//! Docker side of host maintenance: the ordered drain (stop/start of
//! resource replicas), health, the prune inventory and the prune itself.
//!
//! Only containers labelled as Kubeify replicas are stopped or started.
//! The prune removes exactly the objects it is given, after re-checking
//! each one: an image still used by any container or named by a protected
//! reference, a running container, or a mounted volume is skipped.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use bollard::Docker;
use bollard::models::ContainerSummary;
use bollard::query_parameters as qp;
use kubeify_core::deploy::naming;
use kubeify_core::hostmaint::prune::{ImageInfo, image_matches};
use kubeify_proto::agent::v1 as pb;

use crate::docker::{list_managed, summary_name};

/// Replicas of a resource (any state).
async fn replicas(docker: &Docker, resource: &str) -> Result<Vec<ContainerSummary>, String> {
    list_managed(
        docker,
        &[
            (naming::LABEL_RESOURCE, resource),
            (naming::LABEL_ROLE, naming::ROLE_REPLICA),
        ],
    )
    .await
    .map_err(|e| e.message)
}

fn state_of(c: &ContainerSummary) -> String {
    c.state.map(|s| s.to_string()).unwrap_or_default()
}

/// Stops the running replicas of `resources`, in order. Returns the
/// containers stopped.
pub async fn stop_resources(
    docker: &Docker,
    resources: &[String],
    log: &(dyn Fn(String) + Send + Sync),
) -> Result<Vec<pb::WorkloadState>, String> {
    let mut out = Vec::new();
    for r in resources {
        for c in replicas(docker, r).await? {
            if state_of(&c) != "running" {
                continue;
            }
            let name = summary_name(&c);
            log(format!("stopping {name}"));
            docker
                .stop_container(&name, None::<qp::StopContainerOptions>)
                .await
                .map_err(|e| format!("cannot stop {name}: {e}"))?;
            out.push(pb::WorkloadState {
                resource_id: r.clone(),
                container: name,
                state: "exited".into(),
                detail: String::new(),
            });
        }
    }
    Ok(out)
}

/// Starts the replicas of `resources` in order, waiting for each resource
/// to be healthy (up to `wait` per resource) before the next.
pub async fn start_resources(
    docker: &Docker,
    resources: &[String],
    wait: Duration,
    log: &(dyn Fn(String) + Send + Sync),
) -> Vec<pb::WorkloadState> {
    let mut out = Vec::new();
    for r in resources {
        match replicas(docker, r).await {
            Ok(list) => {
                for c in &list {
                    if state_of(c) == "running" {
                        continue;
                    }
                    let name = summary_name(c);
                    log(format!("starting {name}"));
                    if let Err(e) = docker
                        .start_container(&name, None::<qp::StartContainerOptions>)
                        .await
                    {
                        log(format!("cannot start {name}: {e}"));
                    }
                }
            }
            Err(e) => log(format!(
                "Kubeify couldn’t list the copies of {r}. Details: {e}"
            )),
        }
        out.extend(wait_healthy(docker, std::slice::from_ref(r), wait).await);
    }
    out
}

/// The state of each replica of `resources`, waiting up to `wait` for all
/// of them to be running (and healthy when they have a health check).
pub async fn wait_healthy(
    docker: &Docker,
    resources: &[String],
    wait: Duration,
) -> Vec<pb::WorkloadState> {
    let deadline = Instant::now() + wait;
    loop {
        let states = workload_states(docker, resources).await;
        let ok = states
            .iter()
            .all(|s| matches!(s.state.as_str(), "running" | "healthy"));
        if ok || Instant::now() >= deadline {
            return states;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn workload_states(docker: &Docker, resources: &[String]) -> Vec<pb::WorkloadState> {
    let mut out = Vec::new();
    for r in resources {
        let list = match replicas(docker, r).await {
            Ok(l) => l,
            Err(e) => {
                out.push(pb::WorkloadState {
                    resource_id: r.clone(),
                    container: String::new(),
                    state: "missing".into(),
                    detail: e,
                });
                continue;
            }
        };
        if list.is_empty() {
            out.push(pb::WorkloadState {
                resource_id: r.clone(),
                container: String::new(),
                state: "missing".into(),
                detail: "No copies on this server".into(),
            });
        }
        for c in list {
            let name = summary_name(&c);
            let state = state_of(&c);
            let health = c
                .health
                .as_ref()
                .and_then(|h| h.status)
                .map(|s| s.to_string())
                .unwrap_or_default();
            let (state, detail) = match (state.as_str(), health.as_str()) {
                ("running", "healthy") => ("healthy", String::new()),
                ("running", "starting") => ("starting", "health check starting".into()),
                ("running", "unhealthy") => ("unhealthy", "health check failing".into()),
                ("running", _) => ("running", String::new()),
                (s, _) => ("exited", format!("container is {s}")),
            };
            out.push(pb::WorkloadState {
                resource_id: r.clone(),
                container: name,
                state: state.into(),
                detail,
            });
        }
    }
    out
}

/// Edge (Traefik) state: present, running, accepting TCP on its published
/// HTTP port.
pub async fn edge_state(docker: &Docker) -> (bool, bool, bool) {
    let Ok(c) = docker
        .inspect_container(naming::EDGE_CONTAINER, None::<qp::InspectContainerOptions>)
        .await
    else {
        return (false, false, false);
    };
    let running = c.state.as_ref().and_then(|s| s.running).unwrap_or(false);
    let port = c
        .host_config
        .as_ref()
        .and_then(|h| h.port_bindings.as_ref())
        .and_then(|pb| {
            pb.iter()
                .filter(|(k, _)| k.ends_with("/tcp"))
                .filter_map(|(k, v)| {
                    let container: u16 = k.trim_end_matches("/tcp").parse().ok()?;
                    let host: u16 = v.as_ref()?.first()?.host_port.as_ref()?.parse().ok()?;
                    Some((container, host))
                })
                .min_by_key(|(c, _)| *c)
                .map(|(_, h)| h)
        });
    let serving = match (running, port) {
        (true, Some(p)) => tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(("127.0.0.1", p)),
        )
        .await
        .is_ok_and(|r| r.is_ok()),
        // An edge that publishes nothing (front door through the
        // control-plane Traefik) serves when it runs.
        (true, None) => true,
        _ => false,
    };
    (true, running, serving)
}

/// The edge container's image reference, image ID and repository digests.
pub async fn edge_image(docker: &Docker) -> Option<(String, String, Vec<String>)> {
    let c = docker
        .inspect_container(naming::EDGE_CONTAINER, None::<qp::InspectContainerOptions>)
        .await
        .ok()?;
    let reference = c.config.as_ref()?.image.clone().unwrap_or_default();
    let id = c.image.clone().unwrap_or_default();
    let digests = docker
        .inspect_image(&id)
        .await
        .ok()
        .and_then(|i| i.repo_digests)
        .unwrap_or_default();
    Some((reference, id, digests))
}

/// Waits until the Engine answers (up to `wait`); its version.
pub async fn wait_engine(docker: &Docker, wait: Duration) -> Option<String> {
    let deadline = Instant::now() + wait;
    loop {
        if docker.ping().await.is_ok()
            && let Ok(v) = docker.version().await
        {
            return Some(v.version.unwrap_or_default());
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Everything a prune plan needs.
pub async fn inventory(docker: &Docker) -> Result<pb::DockerInventory, String> {
    let containers = docker
        .list_containers(Some(qp::ListContainersOptions {
            all: true,
            size: true,
            ..Default::default()
        }))
        .await
        .map_err(|e| format!("cannot list containers: {e}"))?;
    let mut image_use: HashMap<String, u32> = HashMap::new();
    let mut volume_use: HashMap<String, u32> = HashMap::new();
    let mut out = pb::DockerInventory::default();
    for c in &containers {
        if let Some(id) = &c.image_id {
            *image_use.entry(id.clone()).or_default() += 1;
        }
        for m in c.mounts.iter().flatten() {
            if let Some(n) = &m.name {
                *volume_use.entry(n.clone()).or_default() += 1;
            }
        }
        out.containers.push(pb::docker_inventory::Container {
            id: c.id.clone().unwrap_or_default(),
            name: summary_name(c),
            image: c.image.clone().unwrap_or_default(),
            image_id: c.image_id.clone().unwrap_or_default(),
            state: state_of(c),
            labels: c.labels.clone().unwrap_or_default().into_iter().collect(),
            size: to_u64(c.size_rw.unwrap_or(0)),
            created: c.created.unwrap_or(0),
        });
    }
    let images = docker
        .list_images(Some(qp::ListImagesOptions {
            all: false,
            ..Default::default()
        }))
        .await
        .map_err(|e| format!("cannot list images: {e}"))?;
    for i in images {
        out.images.push(pb::docker_inventory::Image {
            containers: image_use.get(&i.id).copied().unwrap_or(0),
            id: i.id,
            repo_tags: i.repo_tags,
            repo_digests: i.repo_digests,
            size: to_u64(i.size),
            created: i.created,
            labels: i.labels.into_iter().collect(),
        });
    }
    // Volume sizes and build cache come from `system df`.
    let df = docker
        .df(Some(qp::DataUsageOptions {
            _type: None,
            verbose: true,
        }))
        .await
        .ok();
    let mut volume_sizes: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(df) = &df {
        for v in df
            .volumes_disk_usage
            .as_ref()
            .and_then(|v| v.items.as_ref())
            .into_iter()
            .flatten()
        {
            if let (Some(n), Some(s)) = (
                v.get("Name").and_then(|n| n.as_str()),
                v.pointer("/UsageData/Size")
                    .and_then(serde_json::Value::as_i64),
            ) && s >= 0
            {
                volume_sizes.insert(n.to_owned(), to_u64(s));
            }
        }
        if let Some(bc) = &df.build_cache_disk_usage {
            let total = bc.total_count.unwrap_or(0);
            let active = bc.active_count.unwrap_or(0);
            out.build_cache_unused_entries =
                u32::try_from((total - active).max(0)).unwrap_or(u32::MAX);
            out.build_cache_unused_bytes = to_u64(bc.reclaimable.unwrap_or(0));
        }
        let u = |v: Option<i64>| to_u64(v.unwrap_or(0));
        let images = df.images_disk_usage.clone().unwrap_or_default();
        let containers = df.containers_disk_usage.clone().unwrap_or_default();
        let volumes = df.volumes_disk_usage.clone().unwrap_or_default();
        let cache = df.build_cache_disk_usage.clone().unwrap_or_default();
        out.usage = Some(pb::DockerDiskUsage {
            images_bytes: u(images.total_size),
            containers_bytes: u(containers.total_size),
            volumes_bytes: u(volumes.total_size),
            build_cache_bytes: u(cache.total_size),
            reclaimable_bytes: u(images.reclaimable)
                .saturating_add(u(containers.reclaimable))
                .saturating_add(u(volumes.reclaimable))
                .saturating_add(u(cache.reclaimable)),
        });
    }
    let volumes = docker
        .list_volumes(None::<qp::ListVolumesOptions>)
        .await
        .map_err(|e| format!("cannot list volumes: {e}"))?;
    for v in volumes.volumes.into_iter().flatten() {
        out.volumes.push(pb::docker_inventory::Volume {
            containers: volume_use.get(&v.name).copied().unwrap_or(0),
            size: volume_sizes.get(&v.name).copied(),
            labels: v.labels.into_iter().collect(),
            name: v.name,
        });
    }
    Ok(out)
}

fn image_info(i: &pb::docker_inventory::Image) -> ImageInfo {
    ImageInfo {
        id: i.id.clone(),
        repo_tags: i.repo_tags.clone(),
        repo_digests: i.repo_digests.clone(),
        size: i.size,
        created: i.created,
        labels: i.labels.clone().into_iter().collect(),
        containers: i.containers,
    }
}

fn item(kind: &str, id: &str, size: u64, reason: &str) -> pb::docker_prune_result::Item {
    pb::docker_prune_result::Item {
        kind: kind.into(),
        id: id.into(),
        size,
        reason: reason.into(),
    }
}

/// Removes exactly the listed objects (re-checked against a fresh
/// inventory).
pub async fn prune(
    docker: &Docker,
    cmd: &pb::DockerPruneExecute,
    log: &(dyn Fn(String) + Send + Sync),
) -> Result<pb::DockerPruneResult, String> {
    let inv = inventory(docker).await?;
    let protected: BTreeSet<String> = cmd.protected_images.iter().cloned().collect();
    let live_resources: BTreeSet<String> = cmd.live_resources.iter().cloned().collect();
    let mut out = pb::DockerPruneResult::default();

    // Containers first: removing them can free images.
    for id in &cmd.container_ids {
        let Some(c) = inv.containers.iter().find(|c| &c.id == id) else {
            out.skipped
                .push(item("container", id, 0, "no longer exists"));
            continue;
        };
        if matches!(c.state.as_str(), "running" | "restarting" | "paused") {
            out.skipped
                .push(item("container", id, c.size, "it is running"));
            continue;
        }
        match docker
            .remove_container(
                id,
                Some(qp::RemoveContainerOptions {
                    force: false,
                    v: false,
                    link: false,
                }),
            )
            .await
        {
            Ok(()) => {
                log(format!("removed container {}", c.name));
                out.reclaimed_bytes += c.size;
                out.removed.push(item("container", id, c.size, ""));
            }
            Err(e) => out.skipped.push(item(
                "container",
                id,
                c.size,
                &format!("Docker refused: {e}"),
            )),
        }
    }

    // Image use is recounted after the container removals.
    let inv = if cmd.container_ids.is_empty() {
        inv
    } else {
        inventory(docker).await?
    };
    for id in &cmd.image_ids {
        let Some(i) = inv.images.iter().find(|i| &i.id == id) else {
            out.skipped.push(item("image", id, 0, "no longer exists"));
            continue;
        };
        if i.containers > 0 {
            out.skipped
                .push(item("image", id, i.size, "a container uses it"));
            continue;
        }
        if image_matches(&image_info(i), &protected) {
            out.skipped.push(item(
                "image",
                id,
                i.size,
                "a retained release, rollback target or Kubeify itself uses it",
            ));
            continue;
        }
        // Untag name by name (never forced); the last one deletes the image.
        let mut names: Vec<String> = i
            .repo_tags
            .iter()
            .filter(|t| !t.starts_with("<none>"))
            .cloned()
            .collect();
        if names.is_empty() {
            names.push(id.clone());
        }
        let mut failed = None;
        for n in &names {
            if let Err(e) = docker
                .remove_image(n, None::<qp::RemoveImageOptions>, None)
                .await
            {
                failed = Some(e.to_string());
                break;
            }
        }
        // Digest-only names left: remove by ID.
        if failed.is_none()
            && docker.inspect_image(id).await.is_ok()
            && let Err(e) = docker
                .remove_image(id, None::<qp::RemoveImageOptions>, None)
                .await
        {
            failed = Some(e.to_string());
        }
        match failed {
            None => {
                log(format!("removed image {}", names.join(", ")));
                out.reclaimed_bytes += i.size;
                out.removed.push(item("image", id, i.size, ""));
            }
            Some(e) => out
                .skipped
                .push(item("image", id, i.size, &format!("Docker refused: {e}"))),
        }
    }

    for name in &cmd.volume_names {
        let Some(v) = inv.volumes.iter().find(|v| &v.name == name) else {
            out.skipped
                .push(item("volume", name, 0, "no longer exists"));
            continue;
        };
        let size = v.size.unwrap_or(0);
        let labels: std::collections::BTreeMap<String, String> = v
            .labels
            .iter()
            .map(|(k, x)| (k.clone(), x.clone()))
            .collect();
        if let Some(why) = kubeify_core::hostmaint::prune::volume_kept_because(
            name,
            &labels,
            v.containers,
            &live_resources,
        ) {
            out.skipped.push(item("volume", name, size, why));
            continue;
        }
        match docker
            .remove_volume(name, Some(qp::RemoveVolumeOptions { force: false }))
            .await
        {
            Ok(()) => {
                log(format!("removed volume {name}"));
                out.reclaimed_bytes += size;
                out.removed.push(item("volume", name, size, ""));
            }
            Err(e) => out
                .skipped
                .push(item("volume", name, size, &format!("Docker refused: {e}"))),
        }
    }

    if cmd.build_cache {
        match docker
            .prune_build(Some(qp::PruneBuildOptions {
                all: Some(false),
                ..Default::default()
            }))
            .await
        {
            Ok(r) => {
                let bytes = to_u64(r.space_reclaimed.unwrap_or(0));
                log(format!("removed unused build cache ({bytes} bytes)"));
                out.reclaimed_bytes += bytes;
                out.removed
                    .push(item("build_cache", "build-cache", bytes, ""));
            }
            Err(e) => out.skipped.push(item(
                "build_cache",
                "build-cache",
                0,
                &format!("Docker refused: {e}"),
            )),
        }
    }
    Ok(out)
}
