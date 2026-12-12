//! Host maintenance (Phase 8): dependency updates per server and Docker
//! prune. Pure logic shared by the control plane and the agent:
//!
//! - [`version`]: dpkg and RPM version ordering.
//! - [`packages`]: apt/dpkg and dnf/rpm output parsers (security
//!   flagging) and the package → update item classification.
//! - [`plan`]: the Docker-mode drain order (databases last off, first on).
//! - [`prune`]: what a Docker prune may remove and what it never touches.
//! - [`changelog_url`]: where to read about a new version.

pub mod packages;
pub mod plan;
pub mod prune;
pub mod version;

pub use packages::Component;

/// Agent capability: a `HostUpdateApply` is guarded. The agent honours
/// `refuse_runtime_changes`, `runtime_drain_resource_ids`,
/// `write_deadline` (checked after the package manager's lock is taken),
/// `refuse_removals` and `restore`, installs exactly the transaction it
/// resolved, checks afterwards that nothing outside it changed, and
/// reports `rolled_back` only after verifying every changed package is
/// back. Automatic security updates need it (n70).
pub const GUARDED_APPLY_CAPABILITY: &str = "host_update_guarded";

/// The distro family of a server (from os-release `ID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distro {
    /// Debian.
    Debian,
    /// Ubuntu.
    Ubuntu,
    /// RHEL, Rocky, Alma, CentOS Stream.
    Rhel,
    /// Rocky Linux.
    Rocky,
    /// AlmaLinux.
    Alma,
    /// Fedora.
    Fedora,
    /// Anything else.
    Other,
}

impl Distro {
    /// From os-release `ID`.
    #[must_use]
    pub fn from_os_id(id: &str) -> Self {
        match id {
            "debian" => Self::Debian,
            "ubuntu" => Self::Ubuntu,
            "rhel" | "centos" => Self::Rhel,
            "rocky" => Self::Rocky,
            "almalinux" => Self::Alma,
            "fedora" => Self::Fedora,
            _ => Self::Other,
        }
    }
}

/// A changelog or advisory link for an item at version `latest`
/// (`None` when there is no stable place to point at).
#[must_use]
pub fn changelog_url(component: Component, latest: &str, distro: Distro) -> Option<String> {
    let up = version::upstream(latest);
    match component {
        Component::Docker => {
            let major = up.split('.').next().unwrap_or_default();
            (!major.is_empty())
                .then(|| format!("https://docs.docker.com/engine/release-notes/{major}/"))
        }
        Component::Containerd => (!up.is_empty())
            .then(|| format!("https://github.com/containerd/containerd/releases/tag/v{up}")),
        Component::K3s => (!latest.is_empty()).then(|| {
            format!(
                "https://github.com/k3s-io/k3s/releases/tag/{}",
                latest.replace('+', "%2B")
            )
        }),
        Component::Traefik => (!up.is_empty()).then(|| {
            format!(
                "https://github.com/traefik/traefik/releases/tag/v{}",
                up.trim_start_matches('v')
            )
        }),
        Component::Tailscale => Some("https://tailscale.com/changelog".into()),
        Component::Wireguard => Some("https://git.zx2c4.com/wireguard-tools/log/".into()),
        Component::Agent => Some("https://github.com/elitaxis/kubeify/releases".into()),
        Component::Os | Component::Kernel => match distro {
            Distro::Debian => Some("https://www.debian.org/security/".into()),
            Distro::Ubuntu => Some("https://ubuntu.com/security/notices".into()),
            Distro::Rhel => Some("https://access.redhat.com/security/security-updates/".into()),
            Distro::Rocky => Some("https://errata.rockylinux.org/".into()),
            Distro::Alma => Some("https://errata.almalinux.org/".into()),
            Distro::Fedora => Some("https://bodhi.fedoraproject.org/updates/".into()),
            Distro::Other => None,
        },
    }
}

/// A per-package link: the Debian/Ubuntu package tracker, or the
/// advisory page of a dnf advisory.
#[must_use]
pub fn package_url(name: &str, advisory: Option<&str>, distro: Distro) -> Option<String> {
    if let Some(a) = advisory {
        return match distro {
            Distro::Rhel => Some(format!("https://access.redhat.com/errata/{a}")),
            Distro::Rocky => Some(format!("https://errata.rockylinux.org/{a}")),
            Distro::Alma => Some(format!(
                "https://errata.almalinux.org/{}.html",
                a.replace(':', "-")
            )),
            Distro::Fedora => Some(format!("https://bodhi.fedoraproject.org/updates/{a}")),
            _ => None,
        };
    }
    match distro {
        Distro::Debian => Some(format!("https://tracker.debian.org/pkg/{name}")),
        Distro::Ubuntu => Some(format!("https://launchpad.net/ubuntu/+source/{name}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changelog_links() {
        assert_eq!(
            changelog_url(
                Component::Docker,
                "5:29.1.3-1~debian.13~trixie",
                Distro::Debian
            )
            .as_deref(),
            Some("https://docs.docker.com/engine/release-notes/29/")
        );
        assert_eq!(
            changelog_url(Component::K3s, "v1.34.1+k3s1", Distro::Debian).as_deref(),
            Some("https://github.com/k3s-io/k3s/releases/tag/v1.34.1%2Bk3s1")
        );
        assert_eq!(
            changelog_url(Component::Containerd, "1.7.29-1.el9", Distro::Rocky).as_deref(),
            Some("https://github.com/containerd/containerd/releases/tag/v1.7.29")
        );
        assert!(changelog_url(Component::Os, "1", Distro::Other).is_none());
        assert_eq!(
            package_url("openssl", Some("RLSA-2024:1234"), Distro::Rocky).as_deref(),
            Some("https://errata.rockylinux.org/RLSA-2024:1234")
        );
        assert_eq!(
            package_url("openssl", None, Distro::Debian).as_deref(),
            Some("https://tracker.debian.org/pkg/openssl")
        );
    }
}
