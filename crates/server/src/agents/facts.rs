//! Host facts and metrics as stored (JSON in `servers.facts`) and returned
//! by the API, converted from the agent's protobuf messages.

use kubeify_db::servers::MetricsSample;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

/// Operating system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OsFacts {
    /// os-release `ID` (e.g. `debian`).
    pub id: String,
    /// os-release `VERSION_ID` (e.g. `13`).
    pub version: String,
    /// os-release `PRETTY_NAME`.
    pub pretty_name: String,
    /// Kernel release.
    pub kernel: String,
    /// `x86_64` or `aarch64`.
    pub arch: String,
    /// cgroup version (1 or 2; 0 = unknown).
    pub cgroup_version: u32,
}

/// Docker Engine state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DockerState {
    /// The Engine answers on the local socket.
    Running,
    /// The socket exists but the Engine does not answer.
    NotResponding,
    /// No Docker on this host.
    NotInstalled,
    /// Not reported.
    Unknown,
}

/// Docker Engine facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DockerFactsView {
    /// State.
    pub state: DockerState,
    /// Engine version.
    pub version: String,
    /// API version.
    pub api_version: String,
    /// Storage driver.
    pub storage_driver: String,
    /// Data root.
    pub root_dir: String,
    /// Running containers.
    pub containers_running: u32,
    /// All containers.
    pub containers_total: u32,
    /// Images.
    pub images: u32,
    /// containerd version.
    pub containerd_version: String,
    /// Why it is not running (no secrets).
    pub error: String,
}

/// Clock synchronisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TimeSyncState {
    /// NTP synchronized.
    Synchronized,
    /// Not synchronized.
    NotSynchronized,
    /// Could not be determined.
    Unknown,
}

/// Host facts collected by the agent (`host_facts` command).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HostFactsView {
    /// Host name.
    pub hostname: String,
    /// Agent version.
    pub agent_version: String,
    /// OS and kernel.
    pub os: OsFacts,
    /// CPU model.
    pub cpu_model: String,
    /// Logical CPUs.
    pub cpu_cores: u32,
    /// Memory.
    pub memory_total_bytes: u64,
    /// Available memory at collection time.
    pub memory_available_bytes: u64,
    /// Root filesystem size.
    pub disk_total_bytes: u64,
    /// Root filesystem free space at collection time.
    pub disk_available_bytes: u64,
    /// Seconds since boot.
    pub uptime_seconds: u64,
    /// Docker Engine.
    pub docker: DockerFactsView,
    /// Clock synchronisation.
    pub time_sync: TimeSyncState,
    /// Time service (e.g. `systemd-timesyncd`).
    pub time_sync_service: String,
    /// Ports something listens on (TCP) or is bound to (UDP); never handed
    /// out as published host ports.
    #[serde(default)]
    pub listening_ports: Vec<ListeningPortView>,
    /// Platforms the host runs by emulation (QEMU in binfmt_misc, e.g.
    /// `linux/arm64` on an amd64 host): builds may target them there when
    /// no server runs them natively (decision n86). Empty from older
    /// agents.
    #[serde(default)]
    pub build_emulation: Vec<String>,
}

/// A port in use on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ListeningPortView {
    /// Port.
    pub port: u16,
    /// `tcp` or `udp`.
    pub protocol: String,
}

fn duration_secs(d: Option<&prost_types::Duration>) -> u64 {
    d.map_or(0, |d| u64::try_from(d.seconds).unwrap_or(0))
}

impl From<&pb::HostFacts> for HostFactsView {
    fn from(f: &pb::HostFacts) -> Self {
        let agent = f.agent.clone().unwrap_or_default();
        let docker = f.docker.clone().unwrap_or_default();
        let ts = f.time_sync.clone().unwrap_or_default();
        Self {
            hostname: agent.hostname,
            agent_version: agent.agent_version,
            os: OsFacts {
                id: agent.os_id,
                version: agent.os_version,
                pretty_name: agent.os_pretty_name,
                kernel: agent.kernel_version,
                arch: agent.arch,
                cgroup_version: f.cgroup_version,
            },
            cpu_model: f.cpu_model.clone(),
            cpu_cores: f.cpu_cores,
            memory_total_bytes: f.memory_total_bytes,
            memory_available_bytes: f.memory_available_bytes,
            disk_total_bytes: f.disk_total_bytes,
            disk_available_bytes: f.disk_available_bytes,
            uptime_seconds: duration_secs(f.uptime.as_ref()),
            docker: DockerFactsView {
                state: match pb::docker_facts::State::try_from(docker.state) {
                    Ok(pb::docker_facts::State::Running) => DockerState::Running,
                    Ok(pb::docker_facts::State::NotResponding) => DockerState::NotResponding,
                    Ok(pb::docker_facts::State::NotInstalled) => DockerState::NotInstalled,
                    _ => DockerState::Unknown,
                },
                version: docker.version,
                api_version: docker.api_version,
                storage_driver: docker.storage_driver,
                root_dir: docker.root_dir,
                containers_running: docker.containers_running,
                containers_total: docker.containers_total,
                images: docker.images,
                containerd_version: f.containerd_version.clone(),
                error: docker.error,
            },
            time_sync: match pb::time_sync::State::try_from(ts.state) {
                Ok(pb::time_sync::State::Synchronized) => TimeSyncState::Synchronized,
                Ok(pb::time_sync::State::NotSynchronized) => TimeSyncState::NotSynchronized,
                _ => TimeSyncState::Unknown,
            },
            time_sync_service: ts.service,
            listening_ports: f
                .listening_ports
                .iter()
                .filter_map(|p| {
                    Some(ListeningPortView {
                        port: u16::try_from(p.port).ok()?,
                        protocol: if p.protocol == "udp" { "udp" } else { "tcp" }.to_owned(),
                    })
                })
                .collect(),
            build_emulation: f
                .build_emulation
                .iter()
                .filter(|p| kubeify_core::deploy::build::PLATFORMS.contains(&p.as_str()))
                .take(16)
                .cloned()
                .collect(),
        }
    }
}

/// One health sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MetricsView {
    /// Sample time.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// CPU utilisation, 0–100.
    pub cpu_percent: f32,
    /// 1-minute load average.
    pub load_1: f32,
    /// Memory total.
    pub memory_total_bytes: u64,
    /// Memory available.
    pub memory_available_bytes: u64,
    /// Root filesystem size.
    pub disk_total_bytes: u64,
    /// Root filesystem free.
    pub disk_available_bytes: u64,
    /// Docker data (images, containers, volumes, build cache), when measured.
    pub docker_disk_bytes: Option<u64>,
    /// What a Docker prune could reclaim, when measured.
    pub docker_reclaimable_bytes: Option<u64>,
}

fn u(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn i(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl From<&MetricsSample> for MetricsView {
    fn from(m: &MetricsSample) -> Self {
        Self {
            at: m.at,
            cpu_percent: m.cpu_percent,
            load_1: m.load_1,
            memory_total_bytes: u(m.memory_total_bytes),
            memory_available_bytes: u(m.memory_available_bytes),
            disk_total_bytes: u(m.disk_total_bytes),
            disk_available_bytes: u(m.disk_available_bytes),
            docker_disk_bytes: m.docker_disk_bytes.map(u),
            docker_reclaimable_bytes: m.docker_reclaimable_bytes.map(u),
        }
    }
}

/// Converts an agent snapshot into a stored sample.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn sample_from(
    server_id: kubeify_core::ServerId,
    m: &pb::MetricsSnapshot,
    now: OffsetDateTime,
) -> MetricsSample {
    let at = m
        .sampled_at
        .as_ref()
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t.seconds).ok())
        .unwrap_or(now)
        .replace_nanosecond(0)
        .unwrap_or(now);
    let docker = m.docker_disk.as_ref();
    MetricsSample {
        server_id,
        at,
        cpu_percent: m.cpu_percent.clamp(0.0, 100.0) as f32,
        load_1: m.load_1.max(0.0) as f32,
        memory_total_bytes: i(m.memory_total_bytes),
        memory_available_bytes: i(m.memory_available_bytes),
        disk_total_bytes: i(m.disk_total_bytes),
        disk_available_bytes: i(m.disk_available_bytes),
        docker_disk_bytes: docker.map(|d| {
            i(d.images_bytes
                .saturating_add(d.containers_bytes)
                .saturating_add(d.volumes_bytes)
                .saturating_add(d.build_cache_bytes))
        }),
        docker_reclaimable_bytes: docker.map(|d| i(d.reclaimable_bytes)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_convert() {
        let f = pb::HostFacts {
            agent: Some(pb::AgentInfo {
                hostname: "h".into(),
                os_id: "debian".into(),
                arch: "x86_64".into(),
                ..Default::default()
            }),
            cpu_cores: 4,
            docker: Some(pb::DockerFacts {
                state: pb::docker_facts::State::Running.into(),
                version: "29.0".into(),
                ..Default::default()
            }),
            time_sync: Some(pb::TimeSync {
                state: pb::time_sync::State::Synchronized.into(),
                service: "chrony".into(),
            }),
            uptime: Some(prost_types::Duration {
                seconds: 90,
                nanos: 0,
            }),
            ..Default::default()
        };
        let v = HostFactsView::from(&f);
        assert_eq!(v.os.id, "debian");
        assert_eq!(v.docker.state, DockerState::Running);
        assert_eq!(v.time_sync, TimeSyncState::Synchronized);
        assert_eq!(v.uptime_seconds, 90);
        let back: HostFactsView =
            serde_json::from_value(serde_json::to_value(&v).unwrap()).unwrap();
        assert_eq!(back, v);
    }

    #[test]
    fn samples_clamp_and_sum() {
        let now = OffsetDateTime::now_utc();
        let m = pb::MetricsSnapshot {
            cpu_percent: 140.0,
            memory_total_bytes: 10,
            docker_disk: Some(pb::DockerDiskUsage {
                images_bytes: 1,
                containers_bytes: 2,
                volumes_bytes: 3,
                build_cache_bytes: 4,
                reclaimable_bytes: 5,
            }),
            ..Default::default()
        };
        let s = sample_from(kubeify_core::ServerId::generate(), &m, now);
        assert!((s.cpu_percent - 100.0).abs() < f32::EPSILON);
        assert_eq!(s.docker_disk_bytes, Some(10));
        assert_eq!(s.docker_reclaimable_bytes, Some(5));
        assert_eq!(s.at.nanosecond(), 0);
    }
}
