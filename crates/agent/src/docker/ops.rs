//! Status, stop, remove and image housekeeping.

use std::collections::{BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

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

/// How many containers' usage is read at once.
const USAGE_CONCURRENCY: usize = 16;

/// The shortest time CPU use is measured over: Docker's host CPU counter
/// moves in 10 ms ticks, so a shorter one is mostly rounding.
const CPU_WINDOW_MIN: Duration = Duration::from_millis(250);
/// The longest: an older reading would average over the distant past. Above
/// the control plane's `deploy.status_interval` (30 s by default), whose
/// reports therefore keep every replica's last reading usable.
const CPU_WINDOW_MAX: Duration = Duration::from_secs(90);

/// The CPU counters of a container at one moment. CPU use is the difference
/// of two of them, so the last one of each container is kept
/// ([`CPU_READINGS`]): a non-streaming `docker stats` that is not `one-shot`
/// takes both itself and waits one to two seconds in between.
#[derive(Debug, Clone)]
struct CpuReading {
    /// When it was read.
    at: Instant,
    /// The container's start (its counter starts over with it).
    started_at: Option<String>,
    /// CPU time the container used, in nanoseconds.
    total: u64,
    /// CPU time of the whole host, in nanoseconds.
    system: u64,
    cpus: u32,
    /// CPU use found with this reading (percent of one core).
    percent: Option<f64>,
}

impl CpuReading {
    /// CPU use since `prev`, unless that one cannot be compared with.
    fn since(&self, prev: &Self) -> Option<f64> {
        let window = self.at.saturating_duration_since(prev.at);
        if window > CPU_WINDOW_MAX || self.started_at != prev.started_at {
            return None;
        }
        if window < CPU_WINDOW_MIN {
            return prev.percent;
        }
        let total = self.total.checked_sub(prev.total)?;
        let system = self.system.checked_sub(prev.system).filter(|d| *d > 0)?;
        Some(total as f64 / system as f64 * f64::from(self.cpus) * 100.0)
    }
}

/// The last CPU reading of each container, by container ID.
static CPU_READINGS: LazyLock<Mutex<HashMap<String, CpuReading>>> = LazyLock::new(Mutex::default);

/// Reads a container's counters, memory use and memory limit once, without
/// waiting. `None` when it does not run (any more).
async fn read_usage(
    docker: &Docker,
    id: &str,
    started_at: Option<&str>,
) -> Option<(CpuReading, u64, u64)> {
    let mut s = docker.stats(
        id,
        Some(bollard::query_parameters::StatsOptions {
            stream: false,
            one_shot: true,
        }),
    );
    let st = s.next().await?.ok()?;
    let cpu = st.cpu_stats.unwrap_or_default();
    let mem = st.memory_stats.unwrap_or_default();
    let reading = CpuReading {
        at: Instant::now(),
        started_at: started_at.map(str::to_owned),
        total: cpu.cpu_usage.and_then(|u| u.total_usage)?,
        system: cpu.system_cpu_usage.filter(|s| *s > 0)?,
        cpus: cpu.online_cpus.unwrap_or(1).max(1),
        percent: None,
    };
    Some((reading, mem.usage.unwrap_or(0), mem.limit.unwrap_or(0)))
}

/// CPU use (percent of one core), memory use and memory limit of a running
/// container. CPU use is since the container's last reading; only without a
/// usable one (the first time it is seen) this waits [`CPU_WINDOW_MIN`] for
/// a second.
async fn usage(docker: &Docker, id: &str, started_at: Option<&str>) -> (f64, u64, u64) {
    let Some((mut now, mut mem, mut limit)) = read_usage(docker, id, started_at).await else {
        return (0.0, 0, 0);
    };
    let prev = CPU_READINGS.lock().ok().and_then(|r| r.get(id).cloned());
    if let Some((prev, cpu)) = prev.and_then(|p| now.since(&p).map(|cpu| (p, cpu))) {
        if now.at.saturating_duration_since(prev.at) < CPU_WINDOW_MIN {
            // Keep the older reading: replacing it on every call would never
            // let the window grow under frequent calls.
            return (cpu, mem, limit);
        }
        now.percent = Some(cpu);
    } else {
        tokio::time::sleep(CPU_WINDOW_MIN).await;
        let Some((second, m, l)) = read_usage(docker, id, started_at).await else {
            return (0.0, mem, limit);
        };
        let cpu = second.since(&now);
        (now, mem, limit) = (second, m, l);
        now.percent = cpu;
    }
    let cpu = now.percent.unwrap_or(0.0);
    if let Ok(mut r) = CPU_READINGS.lock() {
        // Readings too old to use, of removed containers among others.
        r.retain(|_, p| p.at.elapsed() <= CPU_WINDOW_MAX);
        r.insert(id.to_owned(), now);
    }
    (cpu, mem, limit)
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
    // (index in `out`, container ID, start) of the running containers to
    // sample.
    let mut sample: Vec<(usize, String, Option<String>)> = Vec::new();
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
            let id = c.id.clone().unwrap_or_else(|| name.clone());
            sample.push((out.len(), id, st.started_at.clone()));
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
        .map(|(i, id, start)| async move { (i, usage(docker, &id, start.as_deref()).await) })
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

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// A reading `ms` after `start` on a host with 4 CPUs.
    fn reading(start: Instant, ms: u64, total: u64, percent: Option<f64>) -> CpuReading {
        CpuReading {
            at: start + Duration::from_millis(ms),
            started_at: Some("2026-12-27T10:00:00Z".into()),
            total,
            system: 1_000 * MS + ms * 4 * MS,
            cpus: 4,
            percent,
        }
    }

    #[test]
    fn cpu_use_is_the_difference_of_two_readings() {
        let t = Instant::now();
        let first = reading(t, 0, 500 * MS, None);
        // 300 ms of CPU time in one second: 30 % of one core.
        let cpu = reading(t, 1_000, 800 * MS, None).since(&first).unwrap();
        assert!((cpu - 30.0).abs() < 1e-9, "{cpu}");
        // Two cores busy.
        let cpu = reading(t, 1_000, 2_500 * MS, None).since(&first).unwrap();
        assert!((cpu - 200.0).abs() < 1e-9, "{cpu}");
        // Idle is a figure too, not a missing one.
        assert_eq!(reading(t, 1_000, 500 * MS, None).since(&first), Some(0.0));
    }

    #[test]
    fn readings_that_cannot_be_compared_are_not() {
        let t = Instant::now();
        let first = reading(t, 0, 500 * MS, Some(12.0));
        // Too close: the figure found last time stands.
        assert_eq!(reading(t, 100, 900 * MS, None).since(&first), Some(12.0));
        // Too old.
        assert_eq!(reading(t, 91_000, 900 * MS, None).since(&first), None);
        // Restarted in between, even when the new counter is ahead.
        let mut restarted = reading(t, 1_000, 900 * MS, None);
        restarted.started_at = Some("2026-12-27T10:00:01Z".into());
        assert_eq!(restarted.since(&first), None);
        // A counter that went back.
        assert_eq!(reading(t, 1_000, 100 * MS, None).since(&first), None);
    }
}
