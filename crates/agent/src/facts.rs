//! Host facts and resource usage: `/proc`, `statvfs`, `timedatectl`, and
//! the Docker Engine over its local socket only (bollard).

use std::path::{Path, PathBuf};
use std::time::Duration;

use kubeify_proto::agent::v1 as pb;

/// Where facts come from (overridable for tests).
#[derive(Debug, Clone)]
pub struct FactsSource {
    /// Docker Engine socket.
    pub docker_socket: String,
    /// Filesystem measured for disk usage.
    pub root: PathBuf,
}

impl Default for FactsSource {
    fn default() -> Self {
        Self {
            docker_socket: "/var/run/docker.sock".to_owned(),
            root: PathBuf::from("/"),
        }
    }
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// os-release fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsRelease {
    /// `ID`.
    pub id: String,
    /// `VERSION_ID`.
    pub version_id: String,
    /// `PRETTY_NAME`.
    pub pretty_name: String,
}

/// Parses os-release text.
#[must_use]
pub fn parse_os_release(text: &str) -> OsRelease {
    let mut r = OsRelease::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim().trim_matches('"').trim_matches('\'').to_owned();
        match k.trim() {
            "ID" => r.id = v,
            "VERSION_ID" => r.version_id = v,
            "PRETTY_NAME" => r.pretty_name = v,
            _ => {}
        }
    }
    r
}

/// `/etc/os-release` (falling back to `/usr/lib/os-release`).
#[must_use]
pub fn os_release() -> OsRelease {
    let text = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    parse_os_release(&text)
}

/// Host name.
#[must_use]
pub fn hostname() -> String {
    let h = read("/proc/sys/kernel/hostname");
    let h = h.trim();
    if h.is_empty() {
        "unknown".to_owned()
    } else {
        h.to_owned()
    }
}

/// `/etc/machine-id`.
#[must_use]
pub fn machine_id() -> String {
    read("/etc/machine-id").trim().to_owned()
}

/// Kernel release.
#[must_use]
pub fn kernel_release() -> String {
    read("/proc/sys/kernel/osrelease").trim().to_owned()
}

/// Logical CPUs and model name.
#[must_use]
pub fn cpu_info() -> (u32, String) {
    let text = read("/proc/cpuinfo");
    let model = text
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            matches!(k.trim(), "model name" | "Model" | "cpu model").then(|| v.trim().to_owned())
        })
        .unwrap_or_default();
    (cpu_cores(), model)
}

/// Logical CPUs available to the agent, looked up once (metrics report it
/// every sample; the lookup reads cgroup files).
#[must_use]
pub fn cpu_cores() -> u32 {
    static CORES: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *CORES.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
            .unwrap_or(1)
    })
}

/// Memory figures in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemInfo {
    /// Total.
    pub total: u64,
    /// Available.
    pub available: u64,
    /// Swap total.
    pub swap_total: u64,
    /// Swap free.
    pub swap_free: u64,
}

/// Parses `/proc/meminfo` text.
#[must_use]
pub fn parse_meminfo(text: &str) -> MemInfo {
    let mut m = MemInfo::default();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        let bytes = value.parse::<u64>().unwrap_or(0).saturating_mul(1024);
        match key {
            "MemTotal:" => m.total = bytes,
            "MemAvailable:" => m.available = bytes,
            "SwapTotal:" => m.swap_total = bytes,
            "SwapFree:" => m.swap_free = bytes,
            _ => {}
        }
    }
    m
}

/// Total and available bytes of the filesystem holding `path`.
#[must_use]
pub fn disk(path: &Path) -> (u64, u64) {
    match rustix::fs::statvfs(path) {
        Ok(s) => (
            s.f_blocks.saturating_mul(s.f_frsize),
            s.f_bavail.saturating_mul(s.f_frsize),
        ),
        Err(_) => (0, 0),
    }
}

/// Seconds since boot.
#[must_use]
pub fn uptime() -> u64 {
    read("/proc/uptime")
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .map_or(0, |s| {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let v = s.max(0.0) as u64;
            v
        })
}

/// Load averages (1, 5, 15 minutes).
#[must_use]
pub fn loadavg() -> (f64, f64, f64) {
    let text = read("/proc/loadavg");
    let mut it = text
        .split_whitespace()
        .map(|s| s.parse::<f64>().unwrap_or(0.0));
    (
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
    )
}

/// (idle, total) jiffies from the first line of `/proc/stat`.
#[must_use]
pub fn parse_cpu_times(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse().ok())
        .collect();
    if v.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal (guest is in user).
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    let total: u64 = v.iter().take(8).sum();
    Some((idle, total))
}

/// CPU utilisation over `window` (0–100).
pub async fn cpu_percent(window: Duration) -> f64 {
    let a = parse_cpu_times(&read("/proc/stat"));
    tokio::time::sleep(window).await;
    let b = parse_cpu_times(&read("/proc/stat"));
    match (a, b) {
        (Some((i1, t1)), Some((i2, t2))) if t2 > t1 => {
            #[allow(clippy::cast_precision_loss)]
            let busy = 1.0 - (i2.saturating_sub(i1)) as f64 / (t2 - t1) as f64;
            (busy * 100.0).clamp(0.0, 100.0)
        }
        _ => 0.0,
    }
}

/// cgroup version (2, 1, or 0 when unknown).
#[must_use]
pub fn cgroup_version() -> u32 {
    if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        2
    } else if Path::new("/sys/fs/cgroup").exists() {
        1
    } else {
        0
    }
}

async fn run_quiet(cmd: &str, args: &[&str]) -> Option<(bool, String)> {
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::process::Command::new(cmd)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    Some((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).trim().to_owned(),
    ))
}

/// Clock synchronisation (systemd's view) and the active time service.
pub async fn time_sync() -> pb::TimeSync {
    let state = match run_quiet("timedatectl", &["show", "-p", "NTPSynchronized", "--value"]).await
    {
        Some((true, v)) if v == "yes" => pb::time_sync::State::Synchronized,
        Some((true, v)) if v == "no" => pb::time_sync::State::NotSynchronized,
        _ => pb::time_sync::State::Unknown,
    };
    let mut service = String::new();
    for s in [
        "systemd-timesyncd",
        "chrony",
        "chronyd",
        "ntpsec",
        "ntp",
        "ntpd",
    ] {
        if let Some((true, _)) = run_quiet("systemctl", &["is-active", "--quiet", s]).await {
            service = s.to_owned();
            break;
        }
    }
    pb::TimeSync {
        state: state.into(),
        service,
    }
}

fn docker(socket: &str) -> Result<bollard::Docker, String> {
    // A throwaway Engine over TCP (tests only; agents use the socket).
    if !socket.starts_with("tcp://") && !Path::new(socket).exists() {
        return Err("no Docker socket".to_owned());
    }
    crate::docker::shared_client(socket)
        .map(|d| d.with_timeout(std::time::Duration::from_secs(20)))
        .map_err(|e| e.to_string())
}

/// Docker Engine facts and the containerd version.
pub async fn docker_facts(socket: &str) -> (pb::DockerFacts, String) {
    use pb::docker_facts::State;
    let client = match docker(socket) {
        Ok(c) => c,
        Err(e) => {
            return (
                pb::DockerFacts {
                    state: State::NotInstalled.into(),
                    error: e,
                    ..Default::default()
                },
                String::new(),
            );
        }
    };
    let version = tokio::time::timeout(Duration::from_secs(10), client.version()).await;
    let version = match version {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            return (
                pb::DockerFacts {
                    state: State::NotResponding.into(),
                    error: e.to_string(),
                    ..Default::default()
                },
                String::new(),
            );
        }
        Err(_) => {
            return (
                pb::DockerFacts {
                    state: State::NotResponding.into(),
                    error: "the Docker Engine did not answer within 10 s".into(),
                    ..Default::default()
                },
                String::new(),
            );
        }
    };
    let containerd = version
        .components
        .unwrap_or_default()
        .into_iter()
        .find(|c| c.name.eq_ignore_ascii_case("containerd"))
        .map(|c| c.version)
        .unwrap_or_default();
    let info = tokio::time::timeout(Duration::from_secs(10), client.info())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let n = |v: Option<i64>| u32::try_from(v.unwrap_or(0)).unwrap_or(0);
    (
        pb::DockerFacts {
            state: State::Running.into(),
            version: version.version.unwrap_or_default(),
            api_version: version.api_version.unwrap_or_default(),
            storage_driver: info.driver.unwrap_or_default(),
            root_dir: info.docker_root_dir.unwrap_or_default(),
            containers_running: n(info.containers_running),
            containers_total: n(info.containers),
            images: n(info.images),
            error: String::new(),
        },
        containerd,
    )
}

/// Docker disk usage (`docker system df`).
pub async fn docker_disk(socket: &str) -> Option<pb::DockerDiskUsage> {
    let client = docker(socket).ok()?;
    let df = tokio::time::timeout(
        Duration::from_secs(60),
        client.df(None::<bollard::query_parameters::DataUsageOptions>),
    )
    .await
    .ok()?
    .ok()?;
    let u = |v: Option<i64>| u64::try_from(v.unwrap_or(0)).unwrap_or(0);
    let images = df.images_disk_usage.unwrap_or_default();
    let containers = df.containers_disk_usage.unwrap_or_default();
    let volumes = df.volumes_disk_usage.unwrap_or_default();
    let cache = df.build_cache_disk_usage.unwrap_or_default();
    Some(pb::DockerDiskUsage {
        images_bytes: u(images.total_size),
        containers_bytes: u(containers.total_size),
        volumes_bytes: u(volumes.total_size),
        build_cache_bytes: u(cache.total_size),
        reclaimable_bytes: u(images.reclaimable)
            .saturating_add(u(containers.reclaimable))
            .saturating_add(u(volumes.reclaimable))
            .saturating_add(u(cache.reclaimable)),
    })
}

/// Most listening ports reported.
const MAX_LISTENING: usize = 4096;

/// Ports in `/proc/net/{tcp,tcp6}` (state `0A`, listening) and
/// `/proc/net/{udp,udp6}` (state `07`, bound), as `(port, protocol)`.
#[must_use]
pub fn parse_proc_net(text: &str, protocol: &str) -> Vec<(u16, String)> {
    let want = if protocol == "udp" { "07" } else { "0A" };
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let local = it.nth(1)?;
            let state = it.nth(1)?;
            if state != want {
                return None;
            }
            let port = u16::from_str_radix(local.rsplit_once(':')?.1, 16).ok()?;
            (port != 0).then(|| (port, protocol.to_owned()))
        })
        .collect()
}

/// Ports something listens on or is bound to on this host.
#[must_use]
pub fn listening_ports() -> Vec<pb::ListeningPort> {
    let mut all = std::collections::BTreeSet::new();
    for (file, proto) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp"),
    ] {
        all.extend(parse_proc_net(&read(file), proto));
    }
    all.into_iter()
        .take(MAX_LISTENING)
        .map(|(port, protocol)| pb::ListeningPort {
            port: u32::from(port),
            protocol,
        })
        .collect()
}

/// Everything for the `host_facts` command.
pub async fn host_facts(src: &FactsSource) -> pb::HostFacts {
    let (cores, model) = cpu_info();
    let mem = parse_meminfo(&read("/proc/meminfo"));
    let (disk_total, disk_avail) = disk(&src.root);
    let (docker, containerd) = docker_facts(&src.docker_socket).await;
    pb::HostFacts {
        agent: Some(crate::agent_info()),
        cpu_cores: cores,
        memory_total_bytes: mem.total,
        memory_available_bytes: mem.available,
        disk_total_bytes: disk_total,
        disk_available_bytes: disk_avail,
        uptime: Some(prost_types::Duration {
            seconds: i64::try_from(uptime()).unwrap_or(0),
            nanos: 0,
        }),
        cpu_model: model,
        docker: Some(docker),
        containerd_version: containerd,
        time_sync: Some(time_sync().await),
        cgroup_version: cgroup_version(),
        listening_ports: listening_ports(),
        host_addresses: kubeify_core::validate::net::local_addresses()
            .iter()
            .take(256)
            .map(ToString::to_string)
            .collect(),
        build_emulation: build_emulation(std::path::Path::new("/proc/sys/fs/binfmt_misc")),
    }
}

/// QEMU interpreters registered in binfmt_misc (`qemu-<arch>` entries, as
/// `tonistiigi/binfmt --install` makes them) and the platforms each lets
/// this host run by emulation. Only enabled entries count; the host's own
/// platform is never listed.
const QEMU_PLATFORMS: &[(&str, &[&str])] = &[
    ("qemu-x86_64", &["linux/amd64"]),
    ("qemu-i386", &["linux/386"]),
    ("qemu-aarch64", &["linux/arm64"]),
    ("qemu-arm", &["linux/arm/v7", "linux/arm/v6"]),
    ("qemu-ppc64le", &["linux/ppc64le"]),
    ("qemu-s390x", &["linux/s390x"]),
    ("qemu-riscv64", &["linux/riscv64"]),
];

/// Platforms this host runs by emulation (see [`QEMU_PLATFORMS`]).
#[must_use]
pub fn build_emulation(binfmt_dir: &std::path::Path) -> Vec<String> {
    let own = kubeify_core::deploy::multiarch::server_platform(std::env::consts::ARCH);
    let mut out = Vec::new();
    for (entry, platforms) in QEMU_PLATFORMS {
        let text = std::fs::read_to_string(binfmt_dir.join(entry)).unwrap_or_default();
        if !text.lines().next().is_some_and(|l| l.trim() == "enabled") {
            continue;
        }
        for p in *platforms {
            if Some(*p) != own && !out.iter().any(|o: &String| o == p) {
                out.push((*p).to_owned());
            }
        }
    }
    out
}

/// Everything for the `metrics_snapshot` command.
pub async fn metrics(src: &FactsSource, cpu_window: Duration, docker: bool) -> pb::MetricsSnapshot {
    let cpu = cpu_percent(cpu_window).await;
    let mem = parse_meminfo(&read("/proc/meminfo"));
    let (disk_total, disk_avail) = disk(&src.root);
    let (l1, l5, l15) = loadavg();
    let docker_disk = if docker {
        docker_disk(&src.docker_socket).await
    } else {
        None
    };
    let now = time::OffsetDateTime::now_utc();
    pb::MetricsSnapshot {
        sampled_at: Some(prost_types::Timestamp {
            seconds: now.unix_timestamp(),
            nanos: 0,
        }),
        cpu_percent: cpu,
        cpu_cores: cpu_cores(),
        load_1: l1,
        load_5: l5,
        load_15: l15,
        memory_total_bytes: mem.total,
        memory_available_bytes: mem.available,
        swap_total_bytes: mem.swap_total,
        swap_free_bytes: mem.swap_free,
        disk_total_bytes: disk_total,
        disk_available_bytes: disk_avail,
        docker_disk,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_release() {
        let r = parse_os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\n",
        );
        assert_eq!(r.id, "debian");
        assert_eq!(r.version_id, "13");
        assert_eq!(r.pretty_name, "Debian GNU/Linux 13 (trixie)");
    }

    #[test]
    fn parses_meminfo() {
        let m = parse_meminfo(
            "MemTotal:  1000 kB\nMemFree: 1 kB\nMemAvailable: 500 kB\nSwapTotal: 0 kB\n",
        );
        assert_eq!(m.total, 1_024_000);
        assert_eq!(m.available, 512_000);
        assert_eq!(m.swap_total, 0);
    }

    #[test]
    fn reads_qemu_emulators_from_binfmt_misc() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("qemu-s390x"),
            "enabled\ninterpreter /usr/bin/qemu-s390x\nflags: F\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("qemu-riscv64"), "disabled\n").unwrap();
        std::fs::write(dir.path().join("qemu-arm"), "enabled\n").unwrap();
        std::fs::write(dir.path().join("status"), "enabled\n").unwrap();
        let got = build_emulation(dir.path());
        assert!(got.contains(&"linux/s390x".to_owned()), "{got:?}");
        assert!(got.contains(&"linux/arm/v7".to_owned()), "{got:?}");
        assert!(got.contains(&"linux/arm/v6".to_owned()), "{got:?}");
        assert!(!got.contains(&"linux/riscv64".to_owned()), "{got:?}");
        assert!(build_emulation(&dir.path().join("missing")).is_empty());
    }

    #[test]
    fn parses_cpu_times() {
        let (idle, total) =
            parse_cpu_times("cpu  10 0 10 70 10 0 0 0 0 0\ncpu0 1 2 3 4\n").unwrap();
        assert_eq!(idle, 80);
        assert_eq!(total, 100);
        assert!(parse_cpu_times("intr 1 2").is_none());
    }

    #[test]
    fn proc_net_parsing() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
   1: 0100007F:1F91 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0
";
        assert_eq!(parse_proc_net(tcp, "tcp"), vec![(8080, "tcp".to_owned())]);
        let udp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3 2 0 0
";
        assert_eq!(parse_proc_net(udp, "udp"), vec![(51820, "udp".to_owned())]);
    }

    #[tokio::test]
    async fn collects_something_on_linux() {
        let src = FactsSource {
            docker_socket: "/nonexistent/docker.sock".into(),
            root: PathBuf::from("/"),
        };
        let f = host_facts(&src).await;
        assert!(f.cpu_cores >= 1);
        assert!(f.memory_total_bytes > 0);
        assert_eq!(
            f.docker.unwrap().state,
            i32::from(pb::docker_facts::State::NotInstalled)
        );
        let m = metrics(&src, Duration::from_millis(50), true).await;
        assert!(m.disk_total_bytes > 0);
        assert!(m.docker_disk.is_none());
    }
}
