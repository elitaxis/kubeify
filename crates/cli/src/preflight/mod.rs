//! Preflight: what this server has, what Kubeify needs, and what happens
//! next — before anything is changed.
//!
//! [`facts::gather`] reads the host through a [`facts::Probe`];
//! [`evaluate`] turns [`facts::Facts`] into a [`Report`] (pure, unit-tested
//! per distribution); [`Report::render`] prints the table and
//! [`crate::prereq`] plans what can be installed automatically.
//!
//! Minimums (documented in `docs/install.md`):
//! - CPU: x86_64 or aarch64; 2+ logical CPUs recommended
//! - RAM: 1 GiB minimum, 2 GiB recommended
//! - Disk: 5 GiB free minimum, 20 GiB recommended (on Docker's filesystem)
//! - Kernel 5.4+ (WireGuard is built in from 5.6; EL9 backports it)
//! - Docker Engine 24.0+
//! - PostgreSQL 16+ (bundled, or `--database-url`)

pub mod distro;
pub mod facts;

use std::fmt::Write as _;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use self::distro::Family;
use self::facts::{EngineState, Facts, ModuleState};
use crate::extdb;

/// Runtime mode (`--mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Docker Engine only.
    #[default]
    Docker,
    /// Docker for builds, Kubernetes (k3s or an imported cluster) for apps.
    K8s,
}

/// Private network provider (`--mesh`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mesh {
    /// Built-in WireGuard mesh.
    #[default]
    Wireguard,
    /// Tailscale or Headscale.
    Tailscale,
}

impl Mode {
    /// Flag value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::K8s => "k8s",
        }
    }
}

impl Mesh {
    /// Flag value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wireguard => "wireguard",
            Self::Tailscale => "tailscale",
        }
    }
}

/// Minimum Docker Engine version.
pub const MIN_DOCKER: (u64, u64) = (24, 0);
/// RAM below this fails (a "1 GB" VPS reports a little less than 1 GiB).
pub const MIN_RAM: u64 = 900 << 20;
/// RAM below this warns.
pub const RECOMMENDED_RAM: u64 = 1900 << 20;
/// Free disk below this fails.
pub const MIN_DISK: u64 = 5 << 30;
/// Free disk below this warns.
pub const RECOMMENDED_DISK: u64 = 20 << 30;
/// Oldest kernel without a warning.
pub const MIN_KERNEL: (u64, u64) = (5, 4);

/// Result of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Not applicable with these options.
    Skip,
    /// Fine.
    Ok,
    /// Works, but not recommended (or checked only partly).
    Warn,
    /// Missing; Kubeify can install or enable it (after asking).
    Fix,
    /// Blocks the install; manual action needed.
    Fail,
}

impl Status {
    fn icon(self, unicode: bool) -> &'static str {
        match (self, unicode) {
            (Self::Ok, true) => "✓",
            (Self::Warn, true) => "!",
            (Self::Fix, true) => "+",
            (Self::Fail, true) => "✗",
            (Self::Skip, true) => "–",
            (Self::Ok, false) => "OK",
            (Self::Warn, false) => "!!",
            (Self::Fix, false) => "++",
            (Self::Fail, false) => "XX",
            (Self::Skip, false) => "--",
        }
    }
}

/// Something the installer can do about a check (see [`crate::prereq`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Fixable {
    /// Install Docker Engine from Docker's repository.
    InstallDocker,
    /// Start (and enable) the installed Docker service.
    StartDocker,
    /// Install `wireguard-tools`.
    InstallWireguardTools,
    /// Install/enable a time synchronization service.
    EnableTimeSync,
}

/// One row of the preflight table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    /// Stable identifier (`docker`, `port-8443`, ...).
    pub id: String,
    /// Row title.
    pub title: String,
    /// Result.
    pub status: Status,
    /// What was found.
    pub found: String,
    /// What Kubeify needs.
    pub required: String,
    /// What happens next.
    pub next: String,
    /// Automatic fix, when one exists on this distribution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<Fixable>,
    /// Exact manual steps (failures and warnings without an automatic fix).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub manual: Vec<String>,
}

/// Database choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Database {
    /// Kubeify-managed Postgres container.
    Bundled,
    /// External server (`--database-url`), probed in [`Facts::database`].
    External,
}

/// What the preflight checks against.
#[derive(Debug, Clone)]
pub struct Options {
    /// `--mode`.
    pub mode: Mode,
    /// `--mesh`.
    pub mesh: Mesh,
    /// Bootstrap dashboard port.
    pub port: u16,
    /// Database.
    pub database: Database,
    /// `--database-allow-insecure-tls`: a plaintext-capable URL to a
    /// public host is a warning instead of a failure.
    pub database_allow_insecure_tls: bool,
}

/// The full preflight result.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Rows, in display order.
    pub checks: Vec<Check>,
    /// Distribution family when it is supported for automatic installs.
    pub family: Option<Family>,
    /// Supported distribution id and version (e.g. `debian 13`).
    pub distro: Option<String>,
}

impl Report {
    /// Rows that block the install.
    pub fn blocking(&self) -> impl Iterator<Item = &Check> {
        self.checks.iter().filter(|c| c.status == Status::Fail)
    }
    /// Rows the installer can fix.
    pub fn fixable(&self) -> impl Iterator<Item = &Check> {
        self.checks.iter().filter(|c| c.status == Status::Fix)
    }
    /// Nothing blocks and nothing needs installing.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.checks
            .iter()
            .all(|c| !matches!(c.status, Status::Fail | Status::Fix))
    }
    /// A check by id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.id == id)
    }

    /// The table, wrapped to `width` columns: status, check, found and
    /// required, with "what happens next" on an indented line below rows
    /// that need attention.
    #[must_use]
    pub fn render(&self, width: usize, unicode: bool) -> String {
        let headers = ["", "Check", "Found", "Required"];
        let rows: Vec<[String; 4]> = self
            .checks
            .iter()
            .map(|c| {
                [
                    c.status.icon(unicode).to_owned(),
                    c.title.clone(),
                    c.found.clone(),
                    c.required.clone(),
                ]
            })
            .collect();
        let col = |i: usize, cap: usize| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .chain([headers[i].chars().count()])
                .max()
                .unwrap_or(0)
                .min(cap)
        };
        let w0 = col(0, 2);
        let w1 = col(1, 18);
        let w2 = col(2, 36);
        let w3 = width.saturating_sub(w0 + w1 + w2 + 6).max(20);
        let widths = [w0, w1, w2, w3];
        let indent = w0 + 2 + w1 + 2;
        let arrow = if unicode { "→ " } else { "-> " };
        let next_w = width.saturating_sub(indent + arrow.chars().count()).max(20);
        let mut out = String::new();
        let line = |out: &mut String, cells: [&str; 4]| {
            let wrapped: Vec<Vec<String>> =
                cells.iter().zip(widths).map(|(c, w)| wrap(c, w)).collect();
            let height = wrapped.iter().map(Vec::len).max().unwrap_or(1);
            for row in 0..height {
                let mut s = String::new();
                for (i, cell) in wrapped.iter().enumerate() {
                    let text = cell.get(row).map_or("", String::as_str);
                    let pad = widths[i].saturating_sub(text.chars().count());
                    let _ = write!(s, "{text}{}  ", " ".repeat(pad));
                }
                out.push_str(s.trim_end());
                out.push('\n');
            }
        };
        line(&mut out, headers);
        for (r, c) in rows.iter().zip(&self.checks) {
            line(&mut out, [&r[0], &r[1], &r[2], &r[3]]);
            if !c.next.is_empty() && c.status != Status::Ok {
                for (i, l) in wrap(&c.next, next_w).into_iter().enumerate() {
                    let lead = if i == 0 {
                        arrow.to_owned()
                    } else {
                        " ".repeat(arrow.chars().count())
                    };
                    let _ = writeln!(out, "{}{lead}{l}", " ".repeat(indent));
                }
            }
        }
        out
    }
}

/// Word-wraps `text` to `width` columns (long words are split).
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        let mut word = word.to_owned();
        while word.chars().count() > width {
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
            }
            let head: String = word.chars().take(width).collect();
            word = word.chars().skip(width).collect();
            lines.push(head);
        }
        let need = cur.chars().count() + usize::from(!cur.is_empty()) + word.chars().count();
        if need > width && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(&word);
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

/// Human-readable size (GiB with one decimal, or MiB).
#[must_use]
pub fn human_bytes(b: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let gib = b as f64 / f64::from(1u32 << 30);
    if gib >= 1.0 {
        format!("{gib:.1} GiB")
    } else {
        format!("{} MiB", b >> 20)
    }
}

/// `major.minor` from a version string like `6.12.48+deb13-amd64` or `29.1.0`.
#[must_use]
pub fn major_minor(v: &str) -> Option<(u64, u64)> {
    let v = v.trim().trim_start_matches('v');
    let mut it = v.split(|c: char| !c.is_ascii_digit());
    let major = it.next()?.parse().ok()?;
    let minor = it.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

fn check(
    id: &str,
    title: &str,
    status: Status,
    found: String,
    required: &str,
    next: &str,
) -> Check {
    Check {
        id: id.to_owned(),
        title: title.to_owned(),
        status,
        found,
        required: required.to_owned(),
        next: next.to_owned(),
        fix: None,
        manual: Vec::new(),
    }
}

const DOCKER_DOCS: &str = "https://docs.docker.com/engine/install/";

/// Evaluates the facts. Pure.
#[must_use]
pub fn evaluate(f: &Facts, o: &Options) -> Report {
    let supported = f.os.as_ref().and_then(distro::supported);
    let family = supported.map(|s| s.family);
    let mut checks = Vec::new();

    // OS.
    checks.push(match (&f.os, supported) {
        (Some(os), Some(_)) => check(
            "os",
            "Operating system",
            Status::Ok,
            os.pretty_name.clone(),
            distro::SUPPORT_SUMMARY,
            "",
        ),
        (Some(os), None) => {
            let mut c = check(
                "os",
                "Operating system",
                Status::Warn,
                os.pretty_name.clone(),
                distro::SUPPORT_SUMMARY,
                "not tested; Kubeify installs if Docker is already there, but cannot install missing prerequisites for you",
            );
            c.manual = vec![format!(
                "Install Docker Engine for your distribution ({DOCKER_DOCS}), make sure it runs, then run the installer again."
            )];
            c
        }
        (None, _) => check(
            "os",
            "Operating system",
            Status::Warn,
            "unknown (no /etc/os-release)".into(),
            distro::SUPPORT_SUMMARY,
            "cannot install missing prerequisites automatically",
        ),
    });

    // Architecture.
    checks.push(match f.arch.as_str() {
        "x86_64" | "aarch64" => check(
            "arch",
            "CPU architecture",
            Status::Ok,
            f.arch.clone(),
            "x86_64 or aarch64",
            "",
        ),
        other => check(
            "arch",
            "CPU architecture",
            Status::Fail,
            other.to_owned(),
            "x86_64 or aarch64",
            "Kubeify images are built for x86_64 and aarch64 only",
        ),
    });

    // Privileges.
    checks.push(if f.root {
        check("root", "Privileges", Status::Ok, "root".into(), "root", "")
    } else {
        check(
            "root",
            "Privileges",
            Status::Warn,
            "not root".into(),
            "root (to install)",
            "some checks are limited; run as root (sudo) to install",
        )
    });

    // Kernel.
    checks.push(
        match f
            .kernel
            .as_deref()
            .and_then(|k| major_minor(k).map(|v| (k, v)))
        {
            Some((k, v)) if v >= MIN_KERNEL => check(
                "kernel",
                "Kernel",
                Status::Ok,
                k.to_owned(),
                "5.4 or newer",
                "",
            ),
            Some((k, _)) => check(
                "kernel",
                "Kernel",
                Status::Warn,
                k.to_owned(),
                "5.4 or newer",
                "old kernel: upgrade through your distribution (Kubeify never reboots the server)",
            ),
            None => check(
                "kernel",
                "Kernel",
                Status::Warn,
                "unknown".into(),
                "5.4 or newer",
                "could not read the kernel version",
            ),
        },
    );

    // systemd.
    checks.push(if f.systemd {
        check(
            "systemd",
            "Service manager",
            Status::Ok,
            "systemd".into(),
            "systemd",
            "",
        )
    } else {
        check(
            "systemd",
            "Service manager",
            Status::Warn,
            "not systemd".into(),
            "systemd",
            "services cannot be enabled automatically; start Docker yourself",
        )
    });

    // cgroups.
    checks.push(if f.cgroup2 {
        check("cgroups", "cgroups", Status::Ok, "v2 (unified)".into(), "v2", "")
    } else {
        let mut c = check(
            "cgroups",
            "cgroups",
            Status::Warn,
            "v1 or hybrid".into(),
            "v2",
            "works for now; resource limits and Kubernetes mode need cgroup v2",
        );
        c.manual = vec![
            "Add systemd.unified_cgroup_hierarchy=1 to the kernel command line (GRUB_CMDLINE_LINUX in /etc/default/grub), regenerate the GRUB config and reboot when convenient. Kubeify never reboots for you.".into(),
        ];
        c
    });

    // CPU.
    checks.push(if f.cpus >= 2 {
        check(
            "cpu",
            "CPU",
            Status::Ok,
            format!("{} logical CPUs", f.cpus),
            "2+ recommended",
            "",
        )
    } else {
        check(
            "cpu",
            "CPU",
            Status::Warn,
            format!("{} logical CPU", f.cpus),
            "2+ recommended",
            "builds and deploys will be slow",
        )
    });

    // Memory.
    checks.push(match f.mem_total_bytes {
        Some(m) if m >= RECOMMENDED_RAM => check(
            "memory",
            "Memory",
            Status::Ok,
            human_bytes(m),
            "1 GiB min, 2 GiB recommended",
            "",
        ),
        Some(m) if m >= MIN_RAM => check(
            "memory",
            "Memory",
            Status::Warn,
            human_bytes(m),
            "1 GiB min, 2 GiB recommended",
            "enough for the control plane; little room for apps",
        ),
        Some(m) => check(
            "memory",
            "Memory",
            Status::Fail,
            human_bytes(m),
            "1 GiB min, 2 GiB recommended",
            "add memory: the control plane alone needs about 600 MiB",
        ),
        None => check(
            "memory",
            "Memory",
            Status::Warn,
            "unknown".into(),
            "1 GiB min, 2 GiB recommended",
            "could not read /proc/meminfo",
        ),
    });

    // Disk.
    checks.push(match &f.disk {
        Some((path, b)) if *b >= RECOMMENDED_DISK => check(
            "disk",
            "Free disk",
            Status::Ok,
            format!("{} on {path}", human_bytes(*b)),
            "5 GiB min, 20 GiB recommended",
            "",
        ),
        Some((path, b)) if *b >= MIN_DISK => check(
            "disk",
            "Free disk",
            Status::Warn,
            format!("{} on {path}", human_bytes(*b)),
            "5 GiB min, 20 GiB recommended",
            "enough to install; images and backups will need more",
        ),
        Some((path, b)) => check(
            "disk",
            "Free disk",
            Status::Fail,
            format!("{} on {path}", human_bytes(*b)),
            "5 GiB min, 20 GiB recommended",
            "free up disk space",
        ),
        None => check(
            "disk",
            "Free disk",
            Status::Warn,
            "unknown".into(),
            "5 GiB min, 20 GiB recommended",
            "could not measure free space",
        ),
    });

    checks.push(time_check(f, family));
    let docker = docker_check(f, family);
    let docker_ok = docker.status == Status::Ok;
    let docker_will_install = docker.fix == Some(Fixable::InstallDocker);
    checks.push(docker);
    checks.push(containerd_check(f, docker_ok, docker_will_install));
    checks.push(mesh_check(f, o.mesh, family));
    for (port, needed_now) in [(o.port, true), (80, false), (443, false)] {
        if port == o.port && !needed_now {
            continue; // --port 80/443: one row is enough
        }
        checks.push(port_check(f, port, needed_now));
    }
    checks.push(firewall_check(f, family));
    checks.push(kubernetes_check(f, o.mode));
    checks.push(database_check(f, &o.database));
    if let Some(c) = database_tls_check(f, o) {
        checks.push(c);
    }

    Report {
        checks,
        family,
        distro: supported.map(|s| format!("{} {}", s.id, s.version)),
    }
}

fn time_check(f: &Facts, family: Option<Family>) -> Check {
    let t = &f.time;
    let title = "Time sync";
    let required = "NTP synchronization (chrony or systemd-timesyncd)";
    let svc = t.active_service.as_deref().unwrap_or("NTP");
    if t.synchronized == Some(true) {
        return check(
            "time",
            title,
            Status::Ok,
            format!("synchronized ({svc})"),
            required,
            "",
        );
    }
    if t.active_service.is_some() || t.ntp_enabled == Some(true) {
        return check(
            "time",
            title,
            Status::Warn,
            format!("{svc} enabled, not yet synchronized"),
            required,
            "usually settles within minutes; TLS and tokens need a correct clock",
        );
    }
    if let Some(kind) = &f.container {
        return check(
            "time",
            title,
            Status::Ok,
            format!("container ({kind}): the host keeps time"),
            required,
            "",
        );
    }
    let mut c = check(
        "time",
        title,
        Status::Warn,
        "no time synchronization".into(),
        required,
        "",
    );
    if family.is_some() && f.systemd {
        c.status = Status::Fix;
        c.fix = Some(Fixable::EnableTimeSync);
        c.next = "will enable time sync (asks first)".into();
    } else {
        c.next = "enable NTP with your distribution's tools".into();
        c.manual = vec![
            "Install and enable chrony (or systemd-timesyncd), e.g. `apt-get install chrony` / `dnf install chrony`, then `systemctl enable --now chronyd`.".into(),
        ];
    }
    c
}

fn docker_check(f: &Facts, family: Option<Family>) -> Check {
    let title = "Docker Engine";
    let required = "24.0 or newer, running";
    let d = &f.docker;
    match &d.engine {
        EngineState::Running {
            version,
            api_version,
        } => {
            let found = format!("{version} (API {api_version}), running");
            match major_minor(version) {
                Some(v) if v >= MIN_DOCKER => {
                    check("docker", title, Status::Ok, found, required, "")
                }
                _ => {
                    let mut c = check(
                        "docker",
                        title,
                        Status::Fail,
                        found,
                        required,
                        "upgrade Docker Engine yourself (Kubeify does not replace an existing Docker installation)",
                    );
                    c.manual = vec![format!(
                        "Upgrade Docker Engine to 24.0 or newer following {DOCKER_DOCS} (your running containers restart during the upgrade), then run the installer again."
                    )];
                    c
                }
            }
        }
        EngineState::PermissionDenied => check(
            "docker",
            title,
            if f.root { Status::Fail } else { Status::Warn },
            "installed; socket not accessible to this user".into(),
            required,
            "run as root",
        ),
        EngineState::Unreachable { reason } => {
            if d.binary.is_some() {
                let mut c = check(
                    "docker",
                    title,
                    Status::Fail,
                    "installed, not running".into(),
                    required,
                    "start Docker",
                );
                if f.systemd {
                    c.status = Status::Fix;
                    c.fix = Some(Fixable::StartDocker);
                    c.next = "will start and enable the docker service (asks first)".into();
                } else {
                    c.manual = vec!["Start the Docker daemon (dockerd) with your init system, then run the installer again.".into()];
                }
                tracing::debug!("Docker Engine API: {reason}");
                c
            } else if family.is_some() && f.systemd {
                let mut c = check(
                    "docker",
                    title,
                    Status::Fix,
                    "not installed".into(),
                    required,
                    "will install Docker CE from download.docker.com (asks first)",
                );
                c.fix = Some(Fixable::InstallDocker);
                c
            } else {
                let mut c = check(
                    "docker",
                    title,
                    Status::Fail,
                    "not installed".into(),
                    required,
                    "install Docker Engine (steps below)",
                );
                c.manual = vec![format!(
                    "Install Docker Engine for your distribution: {DOCKER_DOCS} — then `systemctl enable --now docker` and run the installer again."
                )];
                c
            }
        }
    }
}

fn containerd_check(f: &Facts, docker_ok: bool, docker_will_install: bool) -> Check {
    let title = "containerd";
    let required = "installed with Docker";
    match &f.docker.containerd {
        Some(v) => check("containerd", title, Status::Ok, v.clone(), required, ""),
        None if docker_will_install => check(
            "containerd",
            title,
            Status::Fix,
            "not installed".into(),
            required,
            "installed together with Docker (containerd.io)",
        ),
        None if docker_ok => check(
            "containerd",
            title,
            Status::Ok,
            "managed by Docker".into(),
            required,
            "",
        ),
        None => check(
            "containerd",
            title,
            Status::Skip,
            "not found".into(),
            required,
            "comes with Docker Engine",
        ),
    }
}

fn mesh_check(f: &Facts, mesh: Mesh, family: Option<Family>) -> Check {
    match mesh {
        Mesh::Wireguard => {
            let title = "WireGuard";
            let required = "kernel module + wireguard-tools";
            let module = match f.wireguard_module {
                ModuleState::Loaded => "module loaded",
                ModuleState::Builtin => "built into the kernel",
                ModuleState::Available => "module available",
                ModuleState::Missing => "kernel module missing",
                ModuleState::Unknown => "kernel module: unknown",
            };
            let tool = f
                .wg_tool
                .as_deref()
                .and_then(|t| t.split_whitespace().nth(1))
                .map_or_else(|| "no wg tool".to_owned(), |v| format!("wg {v}"));
            let found = format!("{module}, {tool}");
            if f.wireguard_module == ModuleState::Missing {
                let mut c = check(
                    "mesh",
                    title,
                    Status::Fail,
                    found,
                    required,
                    "this kernel has no WireGuard module; use a distribution kernel or --mesh=tailscale",
                );
                c.manual = vec![
                    "Install your distribution's standard kernel (WireGuard is included since Linux 5.6 and in EL9), reboot when convenient, or choose --mesh=tailscale.".into(),
                ];
                return c;
            }
            if f.wg_tool.is_some() {
                let status = if f.wireguard_module == ModuleState::Unknown {
                    Status::Warn
                } else {
                    Status::Ok
                };
                let next = if status == Status::Warn {
                    "could not confirm kernel support (container?)"
                } else {
                    "kubeify0 comes up with this host's agent"
                };
                return check("mesh", title, status, found, required, next);
            }
            let mut c = check("mesh", title, Status::Warn, found, required, "");
            if family.is_some() {
                c.status = Status::Fix;
                c.fix = Some(Fixable::InstallWireguardTools);
                c.next = "will install wireguard-tools (asks first)".into();
            } else {
                c.next = "install wireguard-tools with your package manager".into();
                c.manual = vec!["Install the wireguard-tools package (provides `wg`).".into()];
            }
            c
        }
        Mesh::Tailscale => {
            let title = "Tailscale";
            let required = "tailscale installed";
            match &f.tailscale {
                Some(v) => check(
                    "mesh",
                    title,
                    Status::Ok,
                    format!("tailscale {v}"),
                    required,
                    "",
                ),
                None => {
                    let mut c = check(
                        "mesh",
                        title,
                        Status::Warn,
                        "not installed".into(),
                        required,
                        "install Tailscale before servers join (steps below); not needed for this install",
                    );
                    c.manual = vec![
                        "Install Tailscale from its official package repository (https://tailscale.com/download/linux), e.g. `curl -fsSL https://tailscale.com/install.sh | sh`, then `tailscale up --login-server <headscale-url>` if you use Headscale.".into(),
                    ];
                    c
                }
            }
        }
    }
}

fn port_check(f: &Facts, port: u16, needed_now: bool) -> Check {
    let id = format!("port-{port}");
    let title = format!("Port {port}/tcp");
    let in_use = f.listening.iter().any(|(_, p)| *p == port);
    let required = if needed_now {
        "free (bootstrap dashboard)"
    } else {
        "free (apps and panel domain, later)"
    };
    if !in_use {
        return check(&id, &title, Status::Ok, "free".into(), required, "");
    }
    if needed_now && f.docker.kubeify_traefik {
        return check(
            &id,
            &title,
            Status::Ok,
            "in use by Kubeify (kubeify-traefik)".into(),
            required,
            "",
        );
    }
    let addrs: Vec<String> = f
        .listening
        .iter()
        .filter(|(_, p)| *p == port)
        .map(|(a, _)| match a {
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        })
        .collect();
    let found = format!("in use ({})", addrs.join(", "));
    if needed_now {
        let mut c = check(
            &id,
            &title,
            Status::Fail,
            found,
            required,
            "free the port or pass --port <other>",
        );
        c.manual = vec![format!(
            "Find the program with `ss -ltnp 'sport = :{port}'`, stop it, or choose another dashboard port with --port."
        )];
        c
    } else {
        check(
            &id,
            &title,
            Status::Warn,
            found,
            required,
            "not used by this release; free it before adding a panel domain or publishing apps",
        )
    }
}

fn firewall_check(f: &Facts, family: Option<Family>) -> Check {
    let title = "Firewall tool";
    let required = "nftables, ufw or firewalld";
    if f.firewalls.is_empty() {
        let mut c = check(
            "firewall",
            title,
            Status::Warn,
            "none found".into(),
            required,
            "needed for the host firewall (the installer asks before changing it)",
        );
        c.manual = vec![match family {
            Some(Family::Apt) => "apt-get install nftables".into(),
            Some(Family::Dnf) => "dnf install nftables".into(),
            None => "Install nftables with your package manager.".into(),
        }];
        return c;
    }
    let found = f
        .firewalls
        .iter()
        .map(|t| match t.active {
            Some(true) => format!("{} (active)", t.name),
            Some(false) => format!("{} (inactive)", t.name),
            None => t.name.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    check(
        "firewall",
        title,
        Status::Ok,
        found,
        required,
        "rules are configured when servers join the mesh; this install changes no firewall rules",
    )
}

fn kubernetes_check(f: &Facts, mode: Mode) -> Check {
    let title = "Kubernetes";
    let required = "k3s or a reachable --kubeconfig";
    if mode == Mode::Docker {
        return check(
            "kubernetes",
            title,
            Status::Skip,
            "-".into(),
            "not needed (--mode=docker)",
            "",
        );
    }
    if let Some(kc) = &f.kubeconfig {
        let server = kc.server.clone().unwrap_or_else(|| "?".into());
        return match &kc.reachable {
            Ok(()) => check(
                "kubernetes",
                title,
                Status::Ok,
                format!("{} → {server} reachable", kc.path.display()),
                required,
                "",
            ),
            Err(e) => {
                let mut c = check(
                    "kubernetes",
                    title,
                    Status::Fail,
                    format!("{}: {e}", kc.path.display()),
                    required,
                    "fix the kubeconfig or network path to the API server",
                );
                c.manual = vec![format!(
                    "Check that {server} is reachable from this server (firewall, VPN) and that the kubeconfig is current."
                )];
                c
            }
        };
    }
    match &f.k3s {
        Some(v) if f.k3s_managed => check(
            "kubernetes",
            title,
            Status::Ok,
            format!("{v} (installed by Kubeify)"),
            required,
            "",
        ),
        Some(v) => check(
            "kubernetes",
            title,
            Status::Warn,
            format!("{v} (not installed by Kubeify)"),
            required,
            "Kubeify does not adopt a k3s it did not install: import that cluster from Servers → Clusters with its kubeconfig, or uninstall it before Kubeify creates a cluster on this server",
        ),
        None => check(
            "kubernetes",
            title,
            Status::Ok,
            "no k3s yet".into(),
            required,
            "after install, create a cluster from Servers → Clusters (Kubeify installs a pinned, checksum-verified k3s on the servers you choose), or pass --kubeconfig and import that cluster there",
        ),
    }
}

fn database_check(f: &Facts, db: &Database) -> Check {
    let title = "PostgreSQL";
    let required = "16 or newer";
    match (db, &f.database) {
        (Database::Bundled, _) => {
            let found = if f.docker.kubeify_db_volume {
                "bundled container (existing data kept)"
            } else {
                "bundled container (postgres:16)"
            };
            check("database", title, Status::Ok, found.into(), required, "")
        }
        (Database::External, None) => check(
            "database",
            title,
            Status::Fail,
            "external URL not checked".into(),
            required,
            "internal error: the URL was not probed",
        ),
        (Database::External, Some(d)) => match &d.result {
            Ok(info) if info.version_num >= extdb::MIN_VERSION_NUM => check(
                "database",
                title,
                Status::Ok,
                format!(
                    "{} at {}{}",
                    info.version.split_whitespace().next().unwrap_or("?"),
                    d.redacted_url,
                    if info.initialized {
                        " (existing Kubeify data)"
                    } else {
                        ""
                    }
                ),
                required,
                "",
            ),
            Ok(info) => {
                let mut c = check(
                    "database",
                    title,
                    Status::Fail,
                    format!("{} at {}", info.version, d.redacted_url),
                    required,
                    "upgrade the database server to PostgreSQL 16+",
                );
                c.manual = vec!["Upgrade the external server to PostgreSQL 16 or newer, or omit --database-url to use the bundled database.".into()];
                c
            }
            Err(e) => {
                let mut c = check(
                    "database",
                    title,
                    Status::Fail,
                    format!("{}: {e}", d.redacted_url),
                    required,
                    "fix the URL, credentials or network access",
                );
                c.manual = vec!["Make sure the database accepts connections from this server (pg_hba.conf, firewall) and the URL's credentials are right.".into()];
                c
            }
        },
    }
}

/// External database: is the connection encrypted and the server's
/// certificate verified ([`kubeify_core::pgtls`])?
fn database_tls_check(f: &Facts, o: &Options) -> Option<Check> {
    use kubeify_core::pgtls::{ADVICE, TlsVerdict};
    if o.database != Database::External {
        return None;
    }
    let d = f.database.as_ref()?;
    let title = "Database TLS";
    let required = "sslmode=verify-full (or a private network)";
    Some(match &d.tls {
        TlsVerdict::Ok => check(
            "database-tls",
            title,
            Status::Ok,
            "verified TLS, or a private network".into(),
            required,
            "",
        ),
        TlsVerdict::Weak(m) => check(
            "database-tls",
            title,
            Status::Warn,
            m.clone(),
            required,
            ADVICE,
        ),
        TlsVerdict::Insecure(m) if o.database_allow_insecure_tls => check(
            "database-tls",
            title,
            Status::Warn,
            format!("{m} (accepted with --database-allow-insecure-tls)"),
            required,
            ADVICE,
        ),
        TlsVerdict::Insecure(m) => {
            let mut c = check(
                "database-tls",
                title,
                Status::Fail,
                m.clone(),
                required,
                ADVICE,
            );
            c.manual = vec![
                "Point --database-url-file at a URL with ?sslmode=verify-full&sslrootcert=<CA file>, or, to accept plaintext on this network path anyway, pass --database-allow-insecure-tls.".into(),
            ];
            c
        }
    })
}

#[cfg(test)]
mod tests {
    use super::facts::tests::{FakeProbe, ROCKY9, fresh_debian};
    use super::facts::{GatherOptions, gather};
    use super::*;
    use crate::extdb::DbInfo;

    fn opts() -> Options {
        Options {
            mode: Mode::Docker,
            mesh: Mesh::Wireguard,
            port: 8443,
            database: Database::Bundled,
            database_allow_insecure_tls: false,
        }
    }

    async fn report(p: &FakeProbe, o: &Options) -> Report {
        let g = GatherOptions {
            database_url: (o.database == Database::External)
                .then(|| "postgres://k:pw@db:5432/k".to_owned()),
            ..GatherOptions::default()
        };
        evaluate(&gather(p, &g).await, o)
    }

    fn status(r: &Report, id: &str) -> Status {
        r.get(id).map(|c| c.status).unwrap_or(Status::Skip)
    }

    #[tokio::test]
    async fn fresh_supported_vm_offers_fixes() {
        let r = report(&fresh_debian(), &opts()).await;
        assert_eq!(r.family, Some(Family::Apt));
        assert_eq!(r.distro.as_deref(), Some("debian 13"));
        assert_eq!(status(&r, "os"), Status::Ok);
        assert_eq!(status(&r, "docker"), Status::Fix);
        assert_eq!(r.get("docker").unwrap().fix, Some(Fixable::InstallDocker));
        assert_eq!(status(&r, "containerd"), Status::Fix);
        assert_eq!(
            r.get("mesh").unwrap().fix,
            Some(Fixable::InstallWireguardTools)
        );
        assert_eq!(status(&r, "time"), Status::Ok);
        assert_eq!(status(&r, "port-8443"), Status::Ok);
        assert_eq!(status(&r, "kubernetes"), Status::Skip);
        assert_eq!(r.blocking().count(), 0);
        assert!(!r.ready());
        let fixes: Vec<_> = r.fixable().filter_map(|c| c.fix).collect();
        assert_eq!(
            fixes,
            [Fixable::InstallDocker, Fixable::InstallWireguardTools]
        );
    }

    #[tokio::test]
    async fn docker_states() {
        let running = |v: &str| {
            let mut p = fresh_debian().bin("dockerd");
            p.engine = Some(EngineState::Running {
                version: v.into(),
                api_version: "1.52".into(),
            });
            p
        };
        let r = report(&running("29.1.0"), &opts()).await;
        assert_eq!(status(&r, "docker"), Status::Ok);
        assert_eq!(status(&r, "containerd"), Status::Ok);
        let r = report(&running("20.10.24"), &opts()).await;
        assert_eq!(
            status(&r, "docker"),
            Status::Fail,
            "too old: manual upgrade"
        );
        assert!(!r.get("docker").unwrap().manual.is_empty());

        let stopped = fresh_debian().bin("dockerd");
        let r = report(&stopped, &opts()).await;
        assert_eq!(r.get("docker").unwrap().fix, Some(Fixable::StartDocker));
    }

    #[tokio::test]
    async fn unsupported_distro_needs_manual_steps() {
        let p = fresh_debian().file("/etc/os-release", "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n");
        let r = report(&p, &opts()).await;
        assert_eq!(status(&r, "os"), Status::Warn);
        assert_eq!(status(&r, "docker"), Status::Fail);
        assert!(r.get("docker").unwrap().manual[0].contains("docs.docker.com"));
        assert_eq!(status(&r, "mesh"), Status::Warn);
        assert_eq!(r.fixable().count(), 0);
    }

    #[tokio::test]
    async fn rocky_is_dnf() {
        let p = fresh_debian().file("/etc/os-release", ROCKY9);
        let r = report(&p, &opts()).await;
        assert_eq!(r.family, Some(Family::Dnf));
        assert_eq!(r.distro.as_deref(), Some("rocky 9"));
    }

    #[tokio::test]
    async fn ports_and_resources() {
        let p = fresh_debian()
            .file(
                "/proc/net/tcp",
                "hdr\n 0: 00000000:20FB 00000000:0000 0A 0\n 1: 00000000:0050 00000000:0000 0A 0\n",
            )
            .file("/proc/meminfo", "MemTotal: 524288 kB\n");
        let r = report(&p, &opts()).await;
        assert_eq!(status(&r, "port-8443"), Status::Fail);
        assert_eq!(status(&r, "port-80"), Status::Warn);
        assert_eq!(status(&r, "port-443"), Status::Ok);
        assert_eq!(status(&r, "memory"), Status::Fail);

        let mut o = opts();
        o.port = 9443;
        let r = report(&p, &o).await;
        assert_eq!(status(&r, "port-9443"), Status::Ok);
        assert!(r.get("port-8443").is_none());
    }

    #[tokio::test]
    async fn time_sync_fix_only_on_real_hosts() {
        let mut p = fresh_debian();
        p.commands
            .remove("timedatectl show -p NTP -p NTPSynchronized");
        p.commands.remove("systemctl is-active systemd-timesyncd");
        let r = report(&p, &opts()).await;
        assert_eq!(r.get("time").unwrap().fix, Some(Fixable::EnableTimeSync));
        let c = p.cmd("systemd-detect-virt --container", 0, "docker\n");
        let r = report(&c, &opts()).await;
        assert_eq!(
            status(&r, "time"),
            Status::Ok,
            "containers use the host clock"
        );
    }

    #[tokio::test]
    async fn mesh_and_kubernetes_options() {
        let mut o = opts();
        o.mesh = Mesh::Tailscale;
        o.mode = Mode::K8s;
        let r = report(&fresh_debian(), &o).await;
        assert_eq!(r.get("mesh").unwrap().title, "Tailscale");
        assert_eq!(status(&r, "mesh"), Status::Warn);
        assert_eq!(status(&r, "kubernetes"), Status::Ok);
        assert_eq!(r.get("kubernetes").unwrap().found, "no k3s yet");
        // A k3s Kubeify did not install is not adopted.
        let p = fresh_debian().cmd("k3s --version", 0, "k3s version v1.33.4+k3s1 (abc)\n");
        let r = report(&p, &o).await;
        assert_eq!(status(&r, "kubernetes"), Status::Warn);
        let p = fresh_debian()
            .cmd("k3s --version", 0, "k3s version v1.36.6+k3s1 (abc)\n")
            .file("/var/lib/kubeify-agent/k3s.json", "{}");
        let r = report(&p, &o).await;
        assert_eq!(status(&r, "kubernetes"), Status::Ok);

        let p = fresh_debian().file("/sys/module/wireguard", "").cmd(
            "wg --version",
            0,
            "wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/\n",
        );
        let r = report(&p, &opts()).await;
        assert_eq!(
            r.get("mesh").unwrap().found,
            "module loaded, wg v1.0.20210914"
        );
        assert_eq!(status(&r, "mesh"), Status::Ok);
    }

    #[tokio::test]
    async fn external_database() {
        let mut o = opts();
        o.database = Database::External;
        let mut p = fresh_debian();
        let r = report(&p, &o).await;
        assert_eq!(status(&r, "database"), Status::Fail);
        assert!(!r.get("database").unwrap().found.contains(":pw@"));
        p.db = Some(Ok(DbInfo {
            version: "15.8".into(),
            version_num: 150_008,
            initialized: false,
        }));
        assert_eq!(status(&report(&p, &o).await, "database"), Status::Fail);
        p.db = Some(Ok(DbInfo {
            version: "16.4 (Debian 16.4-1)".into(),
            version_num: 160_004,
            initialized: true,
        }));
        let r = report(&p, &o).await;
        assert_eq!(status(&r, "database"), Status::Ok);
        assert_eq!(
            r.get("database").unwrap().found,
            "16.4 at postgres://k:***@db:5432/k (existing Kubeify data)"
        );
    }

    #[tokio::test]
    async fn external_database_tls() {
        let mut o = opts();
        o.database = Database::External;
        let p = fresh_debian();
        let at = |url: &'static str, o: Options| {
            let p = &p;
            async move {
                let g = GatherOptions {
                    database_url: Some(url.to_owned()),
                    ..GatherOptions::default()
                };
                evaluate(&gather(p, &g).await, &o)
            }
        };
        // Private network (the fixture's `db`): fine whatever the mode.
        let r = report(&p, &o).await;
        assert_eq!(status(&r, "database-tls"), Status::Ok);
        let r = at(
            "postgres://k:pw@db.example.com/k?sslmode=verify-full",
            o.clone(),
        )
        .await;
        assert_eq!(status(&r, "database-tls"), Status::Ok);
        let r = at(
            "postgres://k:pw@db.example.com/k?sslmode=require",
            o.clone(),
        )
        .await;
        assert_eq!(status(&r, "database-tls"), Status::Warn);
        let r = at("postgres://k:pw@db.example.com/k", o.clone()).await;
        let c = r.get("database-tls").unwrap();
        assert_eq!(c.status, Status::Fail);
        assert!(!c.found.contains("pw"), "{}", c.found);
        assert!(c.manual[0].contains("--database-allow-insecure-tls"));
        let mut allowed = o.clone();
        allowed.database_allow_insecure_tls = true;
        let r = at("postgres://k:pw@db.example.com/k?sslmode=prefer", allowed).await;
        assert_eq!(status(&r, "database-tls"), Status::Warn);
        // Bundled: no row.
        assert_eq!(
            status(&report(&p, &opts()).await, "database-tls"),
            Status::Skip
        );
    }

    #[tokio::test]
    async fn table_renders_and_wraps() {
        let r = report(&fresh_debian(), &opts()).await;
        let t = r.render(100, true);
        assert!(t.lines().next().unwrap().contains("Check"));
        assert!(t.contains("✓  Operating system"));
        assert!(t.contains("→ will install Docker CE"), "{t}");
        assert!(t.lines().all(|l| l.chars().count() <= 100), "{t}");
        let narrow = r.render(80, false);
        assert!(narrow.contains("++  Docker Engine"));
        assert!(narrow.lines().all(|l| l.chars().count() <= 80), "{narrow}");
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["checks"][0]["status"], "ok");
    }

    #[test]
    fn helpers() {
        assert_eq!(major_minor("6.12.48+deb13-amd64"), Some((6, 12)));
        assert_eq!(major_minor("v29.1"), Some((29, 1)));
        assert_eq!(major_minor("x"), None);
        assert_eq!(human_bytes(8 << 30), "8.0 GiB");
        assert_eq!(human_bytes(512 << 20), "512 MiB");
        assert_eq!(wrap("aaa bbb ccc", 7), ["aaa bbb", "ccc"]);
        assert_eq!(wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        assert_eq!(wrap("", 4), [""]);
    }
}
