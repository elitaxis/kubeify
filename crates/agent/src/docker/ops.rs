//! Status, stop, remove and image housekeeping.

use std::collections::BTreeSet;

use bollard::Docker;
use futures::StreamExt;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;

use super::edge;
use super::rollout::remove_files;
use super::{Report, Runtime, RuntimeError, docker_status, list_managed, summary_name};

/// A reporter that drops everything (internal pulls).
#[derive(Debug, Clone, Copy)]
pub struct Quiet;

impl Report for Quiet {
    fn progress(&self, _: Option<u32>, _: String) {}
    fn log(&self, _: pb::log_chunk::Stream, _: &str) {}
}

fn parse_time(s: &str) -> Option<prost_types::Timestamp> {
    let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
    (t.year() > 1).then(|| prost_types::Timestamp {
        seconds: t.unix_timestamp(),
        nanos: i32::try_from(t.nanosecond()).unwrap_or(0),
    })
}

/// How many containers' usage is sampled at once. One non-streaming
/// `docker stats` waits for a second CPU sample (about a second), so asking
/// for every container one after another took ~20 s on a server with a
/// dozen replicas (Phase 10 load test); in parallel it takes about one
/// sample period.
const USAGE_CONCURRENCY: usize = 16;

async fn usage(docker: &Docker, name: &str) -> (f64, u64, u64) {
    let mut s = docker.stats(
        name,
        Some(bollard::query_parameters::StatsOptions {
            stream: false,
            one_shot: false,
        }),
    );
    let Some(Ok(st)) = s.next().await else {
        return (0.0, 0, 0);
    };
    let cpu = st.cpu_stats.clone().unwrap_or_default();
    let pre = st.precpu_stats.clone().unwrap_or_default();
    let total = cpu
        .cpu_usage
        .as_ref()
        .and_then(|u| u.total_usage)
        .unwrap_or(0);
    let pre_total = pre
        .cpu_usage
        .as_ref()
        .and_then(|u| u.total_usage)
        .unwrap_or(0);
    let sys = cpu.system_cpu_usage.unwrap_or(0);
    let pre_sys = pre.system_cpu_usage.unwrap_or(0);
    let cpus = f64::from(cpu.online_cpus.unwrap_or(1).max(1));
    let cpu_pct = if sys > pre_sys && total > pre_total {
        (total - pre_total) as f64 / (sys - pre_sys) as f64 * cpus * 100.0
    } else {
        0.0
    };
    let mem = st.memory_stats.unwrap_or_default();
    (cpu_pct, mem.usage.unwrap_or(0), mem.limit.unwrap_or(0))
}

/// Statuses of the replicas of `resources` (every managed replica when
/// empty).
pub async fn container_statuses(
    docker: &Docker,
    resources: &[String],
    include_usage: bool,
) -> Result<Vec<pb::ContainerStatus>, RuntimeError> {
    container_statuses_of(docker, resources, include_usage, false).await
}

/// [`container_statuses`]; with `all_roles`, every managed container of the
/// resources (hooks, job runs, file helpers) instead of replicas only.
pub async fn container_statuses_of(
    docker: &Docker,
    resources: &[String],
    include_usage: bool,
    all_roles: bool,
) -> Result<Vec<pb::ContainerStatus>, RuntimeError> {
    let list = if all_roles {
        list_managed(docker, &[]).await?
    } else {
        list_managed(docker, &[(naming::LABEL_ROLE, naming::ROLE_REPLICA)]).await?
    };
    let wanted: BTreeSet<&str> = resources.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    // (index in `out`, container name) of the running containers to sample.
    let mut sample: Vec<(usize, String)> = Vec::new();
    for c in list {
        let labels = c.labels.clone().unwrap_or_default();
        let resource = labels
            .get(naming::LABEL_RESOURCE)
            .cloned()
            .unwrap_or_default();
        if !wanted.is_empty() && !wanted.contains(resource.as_str()) {
            continue;
        }
        let name = summary_name(&c);
        let Ok(ins) = docker
            .inspect_container(
                &name,
                None::<bollard::query_parameters::InspectContainerOptions>,
            )
            .await
        else {
            continue;
        };
        let st = ins.state.clone().unwrap_or_default();
        let state = st
            .status
            .map_or_else(|| "unknown".to_owned(), |s| s.to_string());
        let health = st
            .health
            .and_then(|h| h.status)
            .map_or_else(|| "none".to_owned(), |h| h.to_string());
        if include_usage && st.running == Some(true) {
            sample.push((out.len(), name.clone()));
        }
        out.push(pb::ContainerStatus {
            resource_id: resource,
            name,
            id: c.id.clone().unwrap_or_default(),
            deployment_id: labels
                .get(naming::LABEL_DEPLOYMENT)
                .cloned()
                .unwrap_or_default(),
            state,
            health: if health.is_empty() {
                "none".into()
            } else {
                health
            },
            restart_count: u32::try_from(ins.restart_count.unwrap_or(0)).unwrap_or(0),
            started_at: st.started_at.as_deref().and_then(parse_time),
            cpu_percent: 0.0,
            memory_bytes: 0,
            memory_limit_bytes: 0,
            image: c.image.clone().unwrap_or_default(),
            replica: labels
                .get(naming::LABEL_REPLICA)
                .and_then(|r| r.parse().ok())
                .unwrap_or(0),
            exit_code: st.exit_code.unwrap_or(0),
            role: labels.get(naming::LABEL_ROLE).cloned().unwrap_or_default(),
            component: labels
                .get(naming::LABEL_COMPONENT)
                .cloned()
                .unwrap_or_default(),
        });
    }
    let usages: Vec<(usize, (f64, u64, u64))> = futures::stream::iter(sample)
        .map(|(i, name)| async move { (i, usage(docker, &name).await) })
        .buffer_unordered(USAGE_CONCURRENCY)
        .collect()
        .await;
    for (i, (cpu, mem, limit)) in usages {
        if let Some(c) = out.get_mut(i) {
            c.cpu_percent = cpu;
            c.memory_bytes = mem;
            c.memory_limit_bytes = limit;
        }
    }
    out.sort_by(|a, b| {
        (&a.resource_id, a.replica, &a.name).cmp(&(&b.resource_id, b.replica, &b.name))
    });
    Ok(out)
}

/// The edge route keys of a resource: its own and its compose services'
/// (`<resource>_<service>`).
pub(crate) fn route_keys(rt: &Runtime, resource: &str) -> Vec<String> {
    let prefix = format!("{resource}_");
    let mut keys: Vec<String> = edge::all_routes(&rt.edge_dir())
        .into_keys()
        .filter(|k| k == resource || k.starts_with(&prefix))
        .collect();
    if !keys.iter().any(|k| k == resource) {
        keys.push(resource.to_owned());
    }
    keys
}

/// Stops every replica of a resource after taking it out of the edge.
pub async fn stop_resource(
    rt: &Runtime,
    cmd: &pb::DockerStopResource,
    report: &dyn Report,
) -> Result<pb::DockerRemoved, RuntimeError> {
    let docker = rt.client()?;
    let edge_settings = cmd.edge.clone().unwrap_or_default();
    for key in route_keys(rt, &cmd.resource_id) {
        if let Some(mut r) = edge::load(&rt.edge_dir(), &key) {
            r.backends.clear();
            edge::apply(&docker, &rt.edge_dir(), &edge_settings, r, report).await?;
        }
    }
    let list = list_managed(&docker, &[(naming::LABEL_RESOURCE, &cmd.resource_id)]).await?;
    let mut n = 0;
    for c in &list {
        let name = summary_name(c);
        report.log(pb::log_chunk::Stream::System, &format!("[stop] {name}"));
        super::stop_and_remove(&docker, &name, cmd.stop_grace_seconds.max(1)).await?;
        remove_files(&rt.files_dir(), &name);
        n += 1;
    }
    Ok(pb::DockerRemoved {
        containers: n,
        volumes: 0,
        images: 0,
        ..Default::default()
    })
}

/// Removes a resource from this server: containers, edge routes, file
/// mounts and (optionally) its volumes and its environment network when
/// nothing else uses it.
pub async fn remove_resource(
    rt: &Runtime,
    cmd: &pb::DockerRemoveResource,
    report: &dyn Report,
) -> Result<pb::DockerRemoved, RuntimeError> {
    let docker = rt.client()?;
    let edge_settings = cmd.edge.clone().unwrap_or_default();
    for key in route_keys(rt, &cmd.resource_id) {
        edge::remove(&docker, &rt.edge_dir(), &edge_settings, &key, report).await?;
    }
    let mut out = pb::DockerRemoved::default();
    for c in list_managed(&docker, &[(naming::LABEL_RESOURCE, &cmd.resource_id)]).await? {
        let name = summary_name(&c);
        super::stop_and_remove(&docker, &name, 10).await?;
        remove_files(&rt.files_dir(), &name);
        out.containers += 1;
    }
    if cmd.remove_volumes {
        // The named volumes plus every volume labelled with the resource.
        let mut names: BTreeSet<String> = cmd.volumes.iter().cloned().collect();
        if let Ok(list) = docker
            .list_volumes(Some(bollard::query_parameters::ListVolumesOptions {
                filters: Some(super::label_filter(&[(
                    naming::LABEL_RESOURCE,
                    &cmd.resource_id,
                )])),
            }))
            .await
        {
            names.extend(list.volumes.unwrap_or_default().into_iter().map(|v| v.name));
        }
        for v in &names {
            // Only volumes Kubeify created for this resource.
            let Ok(vol) = docker.inspect_volume(v).await else {
                continue;
            };
            let labels = vol.labels;
            if labels.get(naming::LABEL_MANAGED).map(String::as_str) != Some("true")
                || labels.get(naming::LABEL_RESOURCE) != Some(&cmd.resource_id)
            {
                continue;
            }
            match docker
                .remove_volume(v, None::<bollard::query_parameters::RemoveVolumeOptions>)
                .await
            {
                Ok(()) => out.volumes += 1,
                Err(e) if docker_status(&e) == Some(404) => {}
                Err(e) => {
                    return Err(RuntimeError::docker(
                        "volume_failed",
                        &format!("removing volume {v}"),
                        &e,
                    ));
                }
            }
        }
    }
    if !cmd.network.is_empty() {
        remove_network_if_unused(&docker, &cmd.network).await?;
    }
    // A compose stack's private network.
    if let Ok(id) = uuid::Uuid::parse_str(&cmd.resource_id) {
        remove_network_if_unused(&docker, &naming::stack_network(id)).await?;
    }
    Ok(out)
}

/// Removes an environment network once only Kubeify's helpers are on it.
async fn remove_network_if_unused(docker: &Docker, network: &str) -> Result<(), RuntimeError> {
    let Ok(n) = docker
        .inspect_network(
            network,
            None::<bollard::query_parameters::InspectNetworkOptions>,
        )
        .await
    else {
        return Ok(());
    };
    if n.labels
        .unwrap_or_default()
        .get(naming::LABEL_MANAGED)
        .map(String::as_str)
        != Some("true")
    {
        return Ok(());
    }
    let attached: Vec<String> = n
        .containers
        .unwrap_or_default()
        .values()
        .filter_map(|c| c.name.clone())
        .collect();
    let helpers = [naming::EDGE_CONTAINER, naming::PROBE_CONTAINER];
    if attached.iter().any(|c| !helpers.contains(&c.as_str())) {
        return Ok(());
    }
    for h in attached {
        super::disconnect(docker, network, &h).await?;
    }
    match docker.remove_network(network).await {
        Ok(()) => Ok(()),
        Err(e) if matches!(docker_status(&e), Some(404 | 409)) => Ok(()),
        Err(e) => Err(RuntimeError::docker(
            "network_failed",
            &format!("removing network {network}"),
            &e,
        )),
    }
}

/// Removes images no container uses (in-use ones are skipped).
pub async fn remove_images(
    rt: &Runtime,
    images: &[String],
) -> Result<pb::DockerRemoved, RuntimeError> {
    let docker = rt.client()?;
    let mut out = pb::DockerRemoved::default();
    for i in images {
        match docker
            .remove_image(
                i,
                None::<bollard::query_parameters::RemoveImageOptions>,
                None,
            )
            .await
        {
            Ok(_) => {
                out.images += 1;
                out.removed_images.push(i.clone());
            }
            // Already gone: not on the host any more either.
            Err(e) if docker_status(&e) == Some(404) => out.removed_images.push(i.clone()),
            // In use: kept.
            Err(e) if docker_status(&e) == Some(409) => {}
            Err(e) => {
                tracing::warn!(image = %i, error = %super::docker_message(&e), "cannot remove image");
            }
        }
    }
    Ok(out)
}
