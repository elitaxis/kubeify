//! Parsers for package-manager output (apt/dpkg, dnf/rpm) and the
//! classification of packages into update items.
//!
//! Security flagging:
//!
//! - **apt**: a candidate comes from a security suite when one of the
//!   suites apt names for it ends in `-security`
//!   (`trixie-security`, `jammy-security`) — Debian and Ubuntu publish
//!   security fixes only there.
//! - **dnf**: a package is a security update when `dnf updateinfo list
//!   --security` names an advisory for it (dnf4 `Important/Sec.` columns or
//!   dnf5's `security` type column).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A package with a newer candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upgradable {
    /// Package name (without architecture).
    pub name: String,
    /// Installed version (empty when the tool does not say).
    pub current: String,
    /// Candidate version.
    pub candidate: String,
    /// Architecture.
    pub arch: String,
    /// Repository or suites the candidate comes from.
    pub origin: String,
    /// From a security repository or named by a security advisory.
    pub security: bool,
    /// Advisory IDs (dnf).
    pub advisories: Vec<String>,
}

/// A Debian or Ubuntu security suite, including Debian's older
/// `codename/updates` spelling and Ubuntu's ESM security pockets.
#[must_use]
pub fn apt_security(suites: &str) -> bool {
    suites
        .split(',')
        .map(str::trim)
        .any(|s| s.ends_with("-security") || s.ends_with("/updates"))
}

/// Parses `apt list --upgradable` (warning and `Listing...` lines are
/// skipped):
///
/// ```text
/// libssl3t64/stable-security,trixie-security 3.5.1-1+deb13u1 amd64 [upgradable from: 3.5.1-1]
/// ```
#[must_use]
pub fn parse_apt_upgradable(text: &str) -> Vec<Upgradable> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((head, rest)) = line.split_once(' ') else {
            continue;
        };
        let Some((name, suites)) = head.split_once('/') else {
            continue;
        };
        if name.is_empty() || !rest.contains("upgradable from:") {
            continue;
        }
        let mut fields = rest.split_whitespace();
        let candidate = fields.next().unwrap_or_default().to_owned();
        let arch = fields.next().unwrap_or_default().to_owned();
        let current = rest
            .split_once("upgradable from:")
            .map(|(_, v)| v.trim().trim_end_matches(']').trim().to_owned())
            .unwrap_or_default();
        let security = apt_security(suites);
        out.push(Upgradable {
            name: name.to_owned(),
            current,
            candidate,
            arch,
            origin: suites.to_owned(),
            security,
            advisories: Vec::new(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

/// Parses `dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n'`:
/// installed packages (`ii`) with their versions.
#[must_use]
pub fn parse_dpkg_query(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let mut f = line.split('\t');
        let (Some(name), Some(version)) = (f.next(), f.next()) else {
            continue;
        };
        let status = f.next().unwrap_or("ii").trim();
        if name.is_empty() || version.is_empty() || !status.starts_with('i') {
            continue;
        }
        let name = name.split(':').next().unwrap_or(name);
        out.insert(name.to_owned(), version.trim().to_owned());
    }
    out
}

/// Architectures that end an RPM NEVRA.
const RPM_ARCHES: [&str; 7] = [
    "x86_64", "aarch64", "noarch", "i686", "ppc64le", "s390x", "src",
];

/// `name.arch` → `(name, arch)` when `arch` is a known architecture.
fn split_arch(s: &str) -> Option<(&str, &str)> {
    let (n, a) = s.rsplit_once('.')?;
    RPM_ARCHES.contains(&a).then_some((n, a))
}

/// Parses `dnf -q check-update` (exit status 100 when updates exist).
/// Long names wrap onto the next line; the `Obsoleting Packages` section
/// ends the list.
///
/// ```text
/// openssl-libs.x86_64      1:3.0.7-27.el9      baseos
/// ```
#[must_use]
pub fn parse_dnf_check_update(text: &str) -> Vec<Upgradable> {
    let mut out = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("Obsoleting") {
            break;
        }
        if t.is_empty()
            || t.starts_with("Last metadata")
            || t.starts_with("Security:")
            || t.starts_with("Updating")
            || t.starts_with("Repositories loaded")
            || t.starts_with("Available upgrades")
        {
            pending.clear();
            continue;
        }
        pending.extend(t.split_whitespace().map(str::to_owned));
        if pending.len() < 3 {
            continue;
        }
        let fields = std::mem::take(&mut pending);
        let Some((name, arch)) = split_arch(&fields[0]) else {
            continue;
        };
        out.push(Upgradable {
            name: name.to_owned(),
            current: String::new(),
            candidate: fields[1].clone(),
            arch: arch.to_owned(),
            origin: fields[2].clone(),
            security: false,
            advisories: Vec::new(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

/// A package name from a NEVRA (`openssl-libs-1:3.0.7-27.el9.x86_64` →
/// `openssl-libs`).
#[must_use]
pub fn nevra_name(nevra: &str) -> Option<&str> {
    let (nvr, _) = split_arch(nevra)?;
    let (nv, _release) = nvr.rsplit_once('-')?;
    let (name, _version) = nv.rsplit_once('-')?;
    (!name.is_empty()).then_some(name)
}

/// Parses `dnf -q updateinfo list --security` (dnf4 and dnf5 layouts) into
/// package name → advisory IDs.
///
/// ```text
/// RLSA-2024:1234 Important/Sec.  openssl-libs-1:3.0.7-27.el9.x86_64       (dnf4)
/// RLSA-2024:1234  security  Important  openssl-libs-1:3.0.7-27.el9.x86_64 2024-03-01 (dnf5)
/// ```
#[must_use]
pub fn parse_dnf_security(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let security = fields
            .iter()
            .any(|f| f.ends_with("/Sec.") || f.eq_ignore_ascii_case("security"));
        if !security {
            continue;
        }
        let Some(name) = fields.iter().find_map(|f| nevra_name(f)) else {
            continue;
        };
        let advisory = fields[0].to_owned();
        let list = out.entry(name.to_owned()).or_default();
        if !list.contains(&advisory) {
            list.push(advisory);
        }
    }
    out
}

/// Parses `rpm -q --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'`
/// (lines like `package foo is not installed` are skipped).
#[must_use]
pub fn parse_rpm_query(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some((name, version)) = line.split_once('\t') else {
            continue;
        };
        let version = version.trim();
        let version = version.strip_prefix("0:").unwrap_or(version);
        if !name.is_empty() && !version.is_empty() {
            out.insert(name.trim().to_owned(), version.to_owned());
        }
    }
    out
}

/// The update item a package belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Component {
    /// OS packages that are not one of the items below.
    Os,
    /// The kernel (new kernels need a reboot).
    Kernel,
    /// Docker Engine (and its CLI and plugins).
    Docker,
    /// containerd.
    Containerd,
    /// k3s (a binary, not a package).
    K3s,
    /// The edge Traefik (an image).
    Traefik,
    /// WireGuard tools.
    Wireguard,
    /// Tailscale.
    Tailscale,
    /// The Kubeify agent (a binary; self-update).
    Agent,
}

impl Component {
    /// Every component, in the order an "update all" applies them: the ones
    /// that touch no workloads first, the restarting ones after, the
    /// kernel (staged only) last.
    pub const ALL: [Self; 9] = [
        Self::Os,
        Self::Wireguard,
        Self::Tailscale,
        Self::Traefik,
        Self::Agent,
        Self::Containerd,
        Self::Docker,
        Self::K3s,
        Self::Kernel,
    ];

    /// Stable name (API, stored).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Os => "os",
            Self::Kernel => "kernel",
            Self::Docker => "docker",
            Self::Containerd => "containerd",
            Self::K3s => "k3s",
            Self::Traefik => "traefik",
            Self::Wireguard => "wireguard",
            Self::Tailscale => "tailscale",
            Self::Agent => "agent",
        }
    }

    /// Parses [`Self::as_str`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// Display name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Os => "Operating system packages",
            Self::Kernel => "Kernel",
            Self::Docker => "Docker",
            Self::Containerd => "containerd",
            Self::K3s => "k3s",
            Self::Traefik => "Web router",
            Self::Wireguard => "WireGuard tools",
            Self::Tailscale => "Tailscale",
            Self::Agent => "Kubeify agent",
        }
    }

    /// Applying it stops or restarts workloads (Docker, containerd, k3s)
    /// or needs a reboot to take effect (kernel).
    #[must_use]
    pub const fn affects_workloads(self) -> bool {
        matches!(
            self,
            Self::Docker | Self::Containerd | Self::K3s | Self::Kernel
        )
    }

    /// Applied with the package manager.
    #[must_use]
    pub const fn is_package(self) -> bool {
        matches!(
            self,
            Self::Os
                | Self::Kernel
                | Self::Docker
                | Self::Containerd
                | Self::Wireguard
                | Self::Tailscale
        )
    }

    /// Position in an "update all".
    #[must_use]
    pub fn order(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }
}

/// Docker Engine packages (the pinned Docker repository).
pub const DOCKER_PACKAGES: [&str; 5] = [
    "docker-ce",
    "docker-ce-cli",
    "docker-ce-rootless-extras",
    "docker-buildx-plugin",
    "docker-compose-plugin",
];

/// The Docker Engine as packaged by distributions (Debian/Ubuntu
/// `docker.io`, Fedora `moby-engine`, …): updating any of these restarts
/// the Engine just like Docker's own packages (Sol R1 #2).
const DISTRO_DOCKER_PACKAGES: [&str; 5] = [
    "docker.io",
    "docker-cli",
    "docker-buildx",
    "docker",
    "docker-engine",
];

/// The container runtime under the Engine: updating it restarts running
/// containers (or the Engine with them).
const RUNTIME_PACKAGES: [&str; 4] = ["containerd", "containerd.io", "runc", "docker-runc"];

/// The component of a package.
///
/// Every package that restarts the Docker Engine or the containers'
/// runtime (Docker's repository, distribution packages, Moby) is the Docker
/// or containerd item, so it is never mistaken for a quiet OS update: an
/// update of one needs the planned outage (drain) and, when automatic, the
/// policy's Docker opt-in.
#[must_use]
pub fn classify(name: &str) -> Component {
    // apt may qualify a name with its architecture (`containerd:amd64`).
    let name = name.split_once(':').map_or(name, |(n, _)| n);
    if DOCKER_PACKAGES.contains(&name)
        || DISTRO_DOCKER_PACKAGES.contains(&name)
        || name.starts_with("docker-ce")
        || name.starts_with("docker-buildx")
    {
        return Component::Docker;
    }
    if RUNTIME_PACKAGES.contains(&name) || matches!(name, "moby-containerd" | "moby-runc") {
        return Component::Containerd;
    }
    if name.starts_with("moby-") {
        // moby-engine, moby-cli, moby-buildx, moby-compose, moby-tini, …
        return Component::Docker;
    }
    match name {
        "wireguard-tools" | "wireguard" => return Component::Wireguard,
        "tailscale" => return Component::Tailscale,
        "kernel"
        | "kernel-core"
        | "kernel-modules"
        | "kernel-modules-core"
        | "kernel-modules-extra" => return Component::Kernel,
        _ => {}
    }
    let kernel_prefixes = [
        "linux-image-",
        "linux-modules-",
        "linux-headers-",
        "linux-generic",
        "linux-virtual",
        "linux-kbuild-",
    ];
    if kernel_prefixes.iter().any(|p| name.starts_with(p)) {
        return Component::Kernel;
    }
    Component::Os
}

/// The Docker Engine / container runtime packages among `names` (a
/// resolved package transaction): changing any of them restarts workloads.
#[must_use]
pub fn runtime_packages<I, S>(names: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    names
        .into_iter()
        .filter(|n| {
            matches!(
                classify(n.as_ref()),
                Component::Docker | Component::Containerd
            )
        })
        .map(|n| n.as_ref().to_owned())
        .collect()
}

/// Every Docker Engine / container runtime package name Kubeify knows
/// (what [`classify`] puts in the Docker and containerd items, by name;
/// `moby-*` and `docker-ce*` beyond these are matched by prefix). The agent
/// reads their installed versions before and after a package transaction
/// to catch a runtime change the checked transaction did not include.
pub const KNOWN_RUNTIME_PACKAGES: [&str; 22] = [
    "docker-ce",
    "docker-ce-cli",
    "docker-ce-rootless-extras",
    "docker-buildx-plugin",
    "docker-compose-plugin",
    "docker.io",
    "docker-cli",
    "docker-buildx",
    "docker",
    "docker-engine",
    "containerd",
    "containerd.io",
    "runc",
    "docker-runc",
    "moby-engine",
    "moby-cli",
    "moby-buildx",
    "moby-compose",
    "moby-containerd",
    "moby-runc",
    "moby-tini",
    "moby-filesystem",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_runtime_packages_are_runtime() {
        assert_eq!(
            runtime_packages(KNOWN_RUNTIME_PACKAGES).len(),
            KNOWN_RUNTIME_PACKAGES.len()
        );
        for n in DOCKER_PACKAGES
            .iter()
            .chain(DISTRO_DOCKER_PACKAGES.iter())
            .chain(RUNTIME_PACKAGES.iter())
        {
            assert!(KNOWN_RUNTIME_PACKAGES.contains(n), "{n} is not listed");
        }
    }

    const APT: &str = "WARNING: apt does not have a stable CLI interface. Use with caution in scripts.

Listing...
base-files/stable 13.8+deb13u2 amd64 [upgradable from: 13.8+deb13u1]
containerd.io/trixie 2.1.5-1~debian.13~trixie amd64 [upgradable from: 2.1.4-1~debian.13~trixie]
docker-ce/trixie 5:29.1.3-1~debian.13~trixie amd64 [upgradable from: 5:29.0.0-1~debian.13~trixie]
libssl3t64/stable-security,trixie-security 3.5.1-1+deb13u1 amd64 [upgradable from: 3.5.1-1]
linux-image-amd64/stable-security 6.12.48-1 amd64 [upgradable from: 6.12.38-1]
openssh-server/jammy-updates,jammy-security 1:8.9p1-3ubuntu0.13 amd64 [upgradable from: 1:8.9p1-3ubuntu0.11]
";

    #[test]
    fn apt_list_parsing_flags_security_suites() {
        let list = parse_apt_upgradable(APT);
        assert_eq!(list.len(), 6);
        let ssl = list.iter().find(|u| u.name == "libssl3t64").unwrap();
        assert!(ssl.security);
        assert_eq!(ssl.current, "3.5.1-1");
        assert_eq!(ssl.candidate, "3.5.1-1+deb13u1");
        assert_eq!(ssl.arch, "amd64");
        let base = list.iter().find(|u| u.name == "base-files").unwrap();
        assert!(!base.security);
        let docker = list.iter().find(|u| u.name == "docker-ce").unwrap();
        assert_eq!(docker.current, "5:29.0.0-1~debian.13~trixie");
        assert!(!docker.security);
        assert!(
            list.iter()
                .find(|u| u.name == "openssh-server")
                .unwrap()
                .security
        );
        assert_eq!(classify("linux-image-amd64"), Component::Kernel);
        assert_eq!(classify("containerd.io"), Component::Containerd);
    }

    /// Sol R1 #2: the Engine and runtime as distributions package them are
    /// the Docker/containerd items, never quiet OS packages.
    #[test]
    fn distribution_docker_and_runtime_packages_are_not_os() {
        for n in [
            "docker-ce",
            "docker-ce-cli",
            "docker-ce-rootless-extras",
            "docker.io",
            "docker-cli",
            "docker-buildx",
            "docker-buildx-plugin",
            "docker-compose-plugin",
            "moby-engine",
            "moby-cli",
            "moby-buildx",
            "moby-compose",
            "docker",
        ] {
            assert_eq!(classify(n), Component::Docker, "{n}");
        }
        for n in [
            "containerd",
            "containerd.io",
            "containerd:amd64",
            "runc",
            "moby-containerd",
            "moby-runc",
        ] {
            assert_eq!(classify(n), Component::Containerd, "{n}");
        }
        for n in [
            "docker-compose-v1-shim-free",
            "libssl3t64",
            "dockerfile-mode",
            "openssl",
        ] {
            assert_ne!(classify(n), Component::Docker, "{n}");
            assert_ne!(classify(n), Component::Containerd, "{n}");
        }
        assert!(Component::Containerd.affects_workloads());
    }

    /// Every package of the Docker/containerd items is a runtime package.
    #[test]
    fn runtime_packages_in_a_list() {
        let got = runtime_packages(["libssl3t64", "runc", "docker.io:amd64", "openssl"]);
        assert_eq!(got, vec!["runc".to_owned(), "docker.io:amd64".to_owned()]);
    }

    #[test]
    fn apt_parsing_ignores_noise() {
        assert!(parse_apt_upgradable("Listing... Done\n\nN: some note\n").is_empty());
        assert!(parse_apt_upgradable("foo/bar baz\n").is_empty());
    }

    #[test]
    fn dpkg_query_keeps_installed_only() {
        let m = parse_dpkg_query(
            "docker-ce\t5:29.0.0-1~debian.13~trixie\tii \nold\t1.0\trc \nlibc6:amd64\t2.41-12\tii \n",
        );
        assert_eq!(m.get("docker-ce").unwrap(), "5:29.0.0-1~debian.13~trixie");
        assert!(!m.contains_key("old"));
        assert_eq!(m.get("libc6").unwrap(), "2.41-12");
    }

    const DNF4: &str = "Last metadata expiration check: 0:01:02 ago on Tue 01 Dec 2026.

containerd.io.x86_64                 1.7.29-3.1.el9                docker-ce-stable
kernel.x86_64                        5.14.0-427.16.1.el9_4         baseos
openssl-libs.x86_64                  1:3.0.7-27.el9                baseos
a-very-long-package-name-that-wraps.noarch
                                     2.0-1.el9                     appstream
Obsoleting Packages
grub2-tools.x86_64                   1:2.06-80.el9                 baseos
";

    #[test]
    fn dnf_check_update_parsing() {
        let list = parse_dnf_check_update(DNF4);
        let names: Vec<_> = list.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "a-very-long-package-name-that-wraps",
                "containerd.io",
                "kernel",
                "openssl-libs"
            ]
        );
        let ssl = list.iter().find(|u| u.name == "openssl-libs").unwrap();
        assert_eq!(ssl.candidate, "1:3.0.7-27.el9");
        assert_eq!(ssl.origin, "baseos");
        assert_eq!(classify("kernel"), Component::Kernel);
    }

    #[test]
    fn dnf_security_both_layouts() {
        let dnf4 = "RLSA-2024:1234 Important/Sec.  openssl-libs-1:3.0.7-27.el9.x86_64\n\
                    RLBA-2024:9999 bugfix         tzdata-2024a-1.el9.noarch\n\
                    RLSA-2024:2222 Moderate/Sec.  kernel-5.14.0-427.16.1.el9_4.x86_64\n";
        let m = parse_dnf_security(dnf4);
        assert_eq!(m.get("openssl-libs").unwrap(), &["RLSA-2024:1234"]);
        assert!(m.contains_key("kernel"));
        assert!(!m.contains_key("tzdata"));
        let dnf5 = "Name            Type     Severity  Package                                Issued\n\
                    FEDORA-2026-ab  security Important curl-8.9.1-3.fc41.x86_64              2026-11-01 10:00:00\n\
                    FEDORA-2026-cd  bugfix   None      vim-9.1-1.fc41.x86_64                 2026-11-01 10:00:00\n";
        let m = parse_dnf_security(dnf5);
        assert_eq!(m.get("curl").unwrap(), &["FEDORA-2026-ab"]);
        assert!(!m.contains_key("vim"));
    }

    #[test]
    fn nevra_names() {
        assert_eq!(
            nevra_name("openssl-libs-1:3.0.7-27.el9.x86_64"),
            Some("openssl-libs")
        );
        assert_eq!(
            nevra_name("kernel-5.14.0-427.16.1.el9_4.x86_64"),
            Some("kernel")
        );
        assert_eq!(nevra_name("not-a-nevra"), None);
    }

    #[test]
    fn rpm_query_parsing() {
        let m = parse_rpm_query(
            "containerd.io\t0:1.7.28-1.el9\nopenssl-libs\t1:3.0.7-25.el9\npackage foo is not installed\n",
        );
        assert_eq!(m.get("containerd.io").unwrap(), "1.7.28-1.el9");
        assert_eq!(m.get("openssl-libs").unwrap(), "1:3.0.7-25.el9");
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn components_round_trip_and_order() {
        for c in Component::ALL {
            assert_eq!(Component::parse(c.as_str()), Some(c));
        }
        assert!(Component::Os.order() < Component::Docker.order());
        assert!(Component::Docker.order() < Component::Kernel.order());
        assert!(Component::Docker.affects_workloads());
        assert!(!Component::Os.affects_workloads());
        assert!(!Component::Wireguard.affects_workloads());
    }
}
