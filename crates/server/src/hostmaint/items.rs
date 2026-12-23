//! The Updates list of a server: the agent's detection, plus what only the
//! control plane knows (k3s catalogue, the pinned edge image, the newest
//! Kubeify release for the agent).

use std::collections::BTreeMap;

use kubeify_core::cluster::k3s::{self, Version};
use kubeify_core::hostmaint::packages::classify;
use kubeify_core::hostmaint::{Component, Distro, changelog_url, package_url, version};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A package with a newer candidate (stored form of the agent's report).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanPackage {
    /// Name.
    pub name: String,
    /// Installed version.
    pub current: String,
    /// Candidate.
    pub candidate: String,
    /// Suites or repository.
    pub origin: String,
    /// Security update.
    pub security: bool,
    /// Advisories (dnf).
    #[serde(default)]
    pub advisories: Vec<String>,
}

/// The agent's detection, as stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// `apt` / `dnf` / empty.
    #[serde(default)]
    pub package_manager: String,
    /// Upgradable packages.
    #[serde(default)]
    pub packages: Vec<ScanPackage>,
    /// Installed versions of tracked packages.
    #[serde(default)]
    pub installed: BTreeMap<String, String>,
    /// `uname -r`.
    #[serde(default)]
    pub running_kernel: String,
    /// Newest installed kernel.
    #[serde(default)]
    pub newest_kernel: String,
    /// A reboot is pending.
    #[serde(default)]
    pub reboot_required: bool,
    /// Why.
    #[serde(default)]
    pub reboot_reasons: Vec<String>,
    /// k3s on the node.
    #[serde(default)]
    pub k3s_version: String,
    /// Edge image reference.
    #[serde(default)]
    pub edge_image: String,
    /// Edge image repository digests.
    #[serde(default)]
    pub edge_repo_digests: Vec<String>,
    /// Installer-managed Traefik image, independent of the workload edge.
    #[serde(default)]
    pub control_plane_traefik_image: String,
    /// Problems.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// os-release ID.
    #[serde(default)]
    pub os_id: String,
}

impl From<&pb::HostUpdatesReport> for ScanReport {
    fn from(r: &pb::HostUpdatesReport) -> Self {
        Self {
            package_manager: r.package_manager.clone(),
            packages: r
                .packages
                .iter()
                .map(|p| ScanPackage {
                    name: p.name.clone(),
                    current: p.current.clone(),
                    candidate: p.candidate.clone(),
                    origin: p.origin.clone(),
                    security: p.security,
                    advisories: p.advisories.clone(),
                })
                .collect(),
            installed: r.installed.clone().into_iter().collect(),
            running_kernel: r.running_kernel.clone(),
            newest_kernel: r.newest_kernel.clone(),
            reboot_required: r.reboot_required,
            reboot_reasons: r.reboot_reasons.clone(),
            k3s_version: r.k3s_version.clone(),
            edge_image: r.edge_image.clone(),
            edge_repo_digests: r.edge_repo_digests.clone(),
            control_plane_traefik_image: r.control_plane_traefik_image.clone(),
            warnings: r.warnings.clone(),
            os_id: r.os_id.clone(),
        }
    }
}

/// How an item is updated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = UpdateItemAction)]
pub enum ItemAction {
    /// Through this server's update runs.
    Update,
    /// With Kubeify's own release process (Settings → Updates).
    SelfUpdate,
    /// Nothing to do.
    None,
}

/// A package in an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = UpdatePackage)]
pub struct PackageView {
    /// Name.
    pub name: String,
    /// Installed version.
    pub current: String,
    /// Candidate version.
    pub latest: String,
    /// From a security repository or named by a security advisory.
    pub security: bool,
    /// Advisory IDs (dnf).
    pub advisories: Vec<String>,
    /// Package tracker or advisory page.
    pub url: Option<String>,
}

/// One row of the Updates list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = UpdateItem)]
pub struct UpdateItemView {
    /// `os`, `kernel`, `docker`, `containerd`, `k3s`, `traefik`,
    /// `control_plane_traefik`, `wireguard`, `tailscale`, `agent`.
    pub component: String,
    /// Display name.
    pub label: String,
    /// Installed version (OS packages: none; see `packages`).
    pub current: Option<String>,
    /// Newest version offered.
    pub latest: Option<String>,
    /// An update can be applied.
    pub update_available: bool,
    /// Security updates in it.
    pub security_updates: u32,
    /// Release notes or advisories.
    pub changelog_url: Option<String>,
    /// Applying it stops or restarts workloads (Docker, containerd, k3s) or
    /// needs a reboot (kernel).
    pub affects_workloads: bool,
    /// How it is updated.
    pub action: ItemAction,
    /// Plain-language detail (e.g. why it cannot be updated here).
    pub note: Option<String>,
    /// The packages it updates (package items).
    pub packages: Vec<PackageView>,
    /// For k3s: the version an upgrade goes to now (one minor at a time).
    pub target: Option<String>,
}

/// The server's k3s cluster membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterContext {
    /// Cluster name.
    pub name: String,
    /// Kubeify provisioned it (imported clusters are read-only).
    pub provisioned: bool,
    /// The node's kubelet version.
    pub kubelet_version: Option<String>,
}

/// What the control plane adds to the detection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context {
    /// Agent version on the server.
    pub agent_version: String,
    /// Newest Kubeify release (agent), if known.
    pub agent_latest: Option<String>,
    /// The pinned edge image.
    pub edge_image: String,
    /// Control-plane Traefik in a newer verified Kubeify release.
    pub control_plane_traefik: Option<String>,
    /// Cluster membership.
    pub cluster: Option<ClusterContext>,
}

fn digest_of(reference: &str) -> Option<&str> {
    reference.rsplit_once('@').map(|(_, d)| d)
}

/// The tag of an image reference (`traefik:v3.5@sha256:..` → `v3.5`).
fn tag_of(reference: &str) -> Option<String> {
    let name = reference.split('@').next().unwrap_or(reference);
    let last = name.rsplit('/').next().unwrap_or(name);
    last.split_once(':').map(|(_, t)| t.to_owned())
}

fn image_label(reference: &str, digests: &[String]) -> String {
    let tag = tag_of(reference);
    match digest_of(reference).or_else(|| digests.first().and_then(|d| digest_of(d))) {
        Some(d) => tag.map_or_else(|| short_digest(d), |t| format!("{t} ({})", short_digest(d))),
        None => tag.unwrap_or_else(|| "untagged".into()),
    }
}

/// Digest equality also covers a registry mirror or a tag alias.
pub(super) fn matches_image(current: &str, digests: &[String], target: &str) -> bool {
    current == target
        || digest_of(target).is_some_and(|d| {
            digest_of(current) == Some(d) || digests.iter().any(|rd| digest_of(rd) == Some(d))
        })
}

fn newer_image(current: &str, target: &str) -> bool {
    let version = |image| {
        let tag = tag_of(image)?;
        let tag = tag.trim_start_matches('v');
        semver::Version::parse(tag)
            .ok()
            .or_else(|| semver::Version::parse(&format!("{tag}.0")).ok())
    };
    matches!((version(current), version(target)), (Some(a), Some(b)) if a > b)
}

fn short_digest(d: &str) -> String {
    let raw = d.strip_prefix("sha256:").unwrap_or(d);
    raw.chars().take(12).collect()
}

/// The k3s version an upgrade can go to now (newest within one minor of
/// `current`) and the newest in the catalogue.
#[must_use]
pub fn k3s_targets(current: &str) -> (Option<String>, Option<String>) {
    let Some(cur) = Version::parse(current) else {
        return (None, None);
    };
    let mut releases: Vec<(Version, &str)> = k3s::RELEASES
        .iter()
        .filter_map(|r| Version::parse(r.version).map(|v| (v, r.version)))
        .collect();
    releases.sort();
    let newest = releases.last().map(|(_, s)| (*s).to_owned());
    let next = releases
        .iter()
        .filter(|(v, _)| *v > cur && v.major == cur.major && v.minor <= cur.minor + 1)
        .max()
        .map(|(_, s)| (*s).to_owned());
    (next, newest)
}

/// Builds the list.
#[must_use]
pub fn build(report: &ScanReport, ctx: &Context) -> Vec<UpdateItemView> {
    let distro = Distro::from_os_id(&report.os_id);
    let mut by: BTreeMap<Component, Vec<&ScanPackage>> = BTreeMap::new();
    for p in &report.packages {
        by.entry(classify(&p.name)).or_default().push(p);
    }
    let package_view = |p: &ScanPackage| PackageView {
        name: p.name.clone(),
        current: p.current.clone(),
        latest: p.candidate.clone(),
        security: p.security,
        advisories: p.advisories.clone(),
        url: package_url(&p.name, p.advisories.first().map(String::as_str), distro),
    };
    let mut items = Vec::new();
    let has_pm = !report.package_manager.is_empty();
    // Package items.
    // The package that carries an item's version: Docker's own package
    // first, then the distributions' (`docker.io`, `moby-engine`).
    let docker_main: &[&str] = &["docker-ce", "docker.io", "moby-engine"];
    let containerd_main: &[&str] = &["containerd.io", "containerd", "moby-containerd"];
    for (component, mains) in [
        (Component::Os, &[][..]),
        (Component::Kernel, &[][..]),
        (Component::Docker, docker_main),
        (Component::Containerd, containerd_main),
        (Component::Wireguard, &["wireguard-tools"][..]),
        (Component::Tailscale, &["tailscale"][..]),
    ] {
        let pkgs = by.get(&component).cloned().unwrap_or_default();
        let main = mains
            .iter()
            .copied()
            .find(|m| report.installed.contains_key(*m) || pkgs.iter().any(|p| p.name == *m));
        let installed_main = main.and_then(|m| report.installed.get(m).cloned());
        // Optional components appear only when installed (or upgradable).
        let optional = matches!(
            component,
            Component::Wireguard | Component::Tailscale | Component::Docker | Component::Containerd
        );
        if optional && pkgs.is_empty() && installed_main.is_none() {
            continue;
        }
        if component == Component::Kernel && pkgs.is_empty() && report.running_kernel.is_empty() {
            continue;
        }
        let main_pkg = main.and_then(|m| pkgs.iter().find(|p| p.name == m).copied());
        let (current, latest) = match component {
            Component::Os => (None, None),
            Component::Kernel => (
                (!report.running_kernel.is_empty()).then(|| report.running_kernel.clone()),
                pkgs.iter()
                    .find(|p| p.name.starts_with("linux-image") || p.name.starts_with("kernel"))
                    .or_else(|| pkgs.first())
                    .map(|p| p.candidate.clone()),
            ),
            _ => (
                installed_main
                    .clone()
                    .or_else(|| main_pkg.map(|p| p.current.clone())),
                main_pkg
                    .map(|p| p.candidate.clone())
                    .or_else(|| pkgs.first().map(|p| p.candidate.clone()))
                    .or_else(|| installed_main.clone()),
            ),
        };
        let security = u32::try_from(pkgs.iter().filter(|p| p.security).count()).unwrap_or(0);
        let available = !pkgs.is_empty();
        let changelog = match component {
            Component::Os | Component::Kernel => changelog_url(component, "", distro),
            _ => latest
                .as_deref()
                .and_then(|l| changelog_url(component, l, distro)),
        };
        let note = match component {
            Component::Kernel if available => Some(
                "The new kernel takes effect after a restart. You confirm the restart separately."
                    .into(),
            ),
            Component::Docker | Component::Containerd if available => Some(
                "Docker restarts. Apps stop first, then databases. Databases start again before apps."
                    .into(),
            ),
            Component::Tailscale if available => Some(
                "Restarting Tailscale interrupts the private network for a few seconds.".into(),
            ),
            _ if !has_pm => Some("This server needs apt or dnf to install updates.".into()),
            _ => None,
        };
        items.push(UpdateItemView {
            component: component.as_str().into(),
            label: component.label().into(),
            current,
            latest: if component == Component::Os && available {
                Some(format!(
                    "{} package{}",
                    pkgs.len(),
                    if pkgs.len() == 1 { "" } else { "s" }
                ))
            } else {
                latest
            },
            update_available: available,
            security_updates: security,
            changelog_url: changelog,
            affects_workloads: component.affects_workloads(),
            action: if available {
                ItemAction::Update
            } else {
                ItemAction::None
            },
            note,
            packages: pkgs.iter().map(|p| package_view(p)).collect(),
            target: None,
        });
    }

    // k3s (provisioned clusters only).
    if let Some(c) = &ctx.cluster {
        let current = (!report.k3s_version.is_empty())
            .then(|| report.k3s_version.clone())
            .or_else(|| c.kubelet_version.clone());
        let (next, newest) = current.as_deref().map(k3s_targets).unwrap_or((None, None));
        let (action, note) = if !c.provisioned {
            (
                ItemAction::None,
                Some(format!(
                    "The people who manage the imported cluster {} must upgrade it.",
                    c.name
                )),
            )
        } else if next.is_some() {
            (
                ItemAction::Update,
                Some(format!(
                    "Each server in cluster {} moves up one minor version at a time. Kubeify moves apps off each server before updating it and checks it before allowing new apps.",
                    c.name
                )),
            )
        } else {
            (ItemAction::None, None)
        };
        items.push(UpdateItemView {
            component: Component::K3s.as_str().into(),
            label: Component::K3s.label().into(),
            current,
            latest: newest.clone().or_else(|| next.clone()),
            update_available: c.provisioned && next.is_some(),
            security_updates: 0,
            changelog_url: next
                .as_deref()
                .or(newest.as_deref())
                .and_then(|v| changelog_url(Component::K3s, v, distro)),
            affects_workloads: true,
            action,
            note,
            packages: Vec::new(),
            target: next,
        });
    }

    // Traefik (the edge, when this server runs one).
    if !report.edge_image.is_empty() && !ctx.edge_image.is_empty() {
        let ahead = newer_image(&report.edge_image, &ctx.edge_image);
        let up_to_date = ahead
            || matches_image(
                &report.edge_image,
                &report.edge_repo_digests,
                &ctx.edge_image,
            );
        let latest_tag = tag_of(&ctx.edge_image);
        items.push(UpdateItemView {
            component: Component::Traefik.as_str().into(),
            label: Component::Traefik.label().into(),
            current: Some(image_label(&report.edge_image, &report.edge_repo_digests)),
            latest: Some(image_label(&ctx.edge_image, &[])),
            update_available: !up_to_date,
            security_updates: 0,
            changelog_url: latest_tag
                .as_deref()
                .and_then(|t| changelog_url(Component::Traefik, t, distro)),
            affects_workloads: false,
            action: if up_to_date {
                ItemAction::None
            } else {
                ItemAction::Update
            },
            note: if ahead {
                Some("The web router is newer than the version selected for this server.".into())
            } else if up_to_date {
                None
            } else {
                Some("Replacing the web router pauses web traffic for a few seconds.".into())
            },
            packages: Vec::new(),
            target: None,
        });
    }

    // The installer's proxy can be the only Traefik on a control plane.
    // A host routing push cannot update it. Only offer a signed self-update.
    let proxy = &report.control_plane_traefik_image;
    if !proxy.is_empty() {
        let target = ctx
            .control_plane_traefik
            .as_deref()
            .filter(|image| !matches_image(proxy, &[], image) && !newer_image(proxy, image));
        items.push(UpdateItemView {
            component: "control_plane_traefik".into(),
            label: "Main Kubeify web router".into(),
            current: Some(image_label(proxy, &[])),
            latest: Some(image_label(target.unwrap_or(proxy), &[])),
            update_available: target.is_some(),
            security_updates: 0,
            changelog_url: target
                .and_then(tag_of)
                .as_deref()
                .and_then(|t| changelog_url(Component::Traefik, t, distro)),
            affects_workloads: false,
            action: if target.is_some() {
                ItemAction::SelfUpdate
            } else {
                ItemAction::None
            },
            note: Some(
                "Update the main Kubeify server’s web router with Kubeify in Settings → Updates."
                    .into(),
            ),
            packages: Vec::new(),
            target: None,
        });
    }

    // The Kubeify agent (self-update owns it).
    let agent_newer = ctx.agent_latest.as_deref().is_some_and(|l| {
        version::compare_release(l, &ctx.agent_version) == std::cmp::Ordering::Greater
    });
    items.push(UpdateItemView {
        component: Component::Agent.as_str().into(),
        label: Component::Agent.label().into(),
        current: (!ctx.agent_version.is_empty()).then(|| ctx.agent_version.clone()),
        latest: ctx
            .agent_latest
            .clone()
            .or_else(|| Some(ctx.agent_version.clone())),
        update_available: agent_newer,
        security_updates: 0,
        changelog_url: changelog_url(Component::Agent, "", distro),
        affects_workloads: false,
        action: if agent_newer {
            ItemAction::SelfUpdate
        } else {
            ItemAction::None
        },
        note: agent_newer.then(|| {
            "Kubeify updates its agents in groups of servers. Go to Settings → Updates.".into()
        }),
        packages: Vec::new(),
        target: None,
    });
    items.sort_by_key(|i| Component::parse(&i.component).map_or(99, Component::order));
    items
}

/// A fingerprint of what is available (to announce `update.available`
/// once per change).
#[must_use]
pub fn fingerprint(items: &[UpdateItemView]) -> String {
    let mut parts: Vec<String> = items
        .iter()
        .filter(|i| i.update_available)
        .map(|i| {
            let pkgs: Vec<String> = i
                .packages
                .iter()
                .map(|p| format!("{}={}", p.name, p.latest))
                .collect();
            format!(
                "{}:{}:{}",
                i.component,
                i.latest.as_deref().unwrap_or(""),
                pkgs.join(",")
            )
        })
        .collect();
    parts.sort();
    parts.join(";")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, cur: &str, cand: &str, sec: bool) -> ScanPackage {
        ScanPackage {
            name: name.into(),
            current: cur.into(),
            candidate: cand.into(),
            origin: if sec {
                "trixie-security".into()
            } else {
                "trixie".into()
            },
            security: sec,
            advisories: Vec::new(),
        }
    }

    fn report() -> ScanReport {
        ScanReport {
            package_manager: "apt".into(),
            packages: vec![
                pkg("libssl3t64", "3.5.1-1", "3.5.1-1+deb13u1", true),
                pkg("base-files", "13.8", "13.8+deb13u2", false),
                pkg(
                    "docker-ce",
                    "5:29.0.0-1~debian.13~trixie",
                    "5:29.1.3-1~debian.13~trixie",
                    false,
                ),
                pkg("linux-image-amd64", "6.12.38-1", "6.12.48-1", true),
            ],
            installed: [
                (
                    "docker-ce".to_owned(),
                    "5:29.0.0-1~debian.13~trixie".to_owned(),
                ),
                ("containerd.io".to_owned(), "2.1.5-1".to_owned()),
            ]
            .into(),
            running_kernel: "6.12.38+deb13-amd64".into(),
            os_id: "debian".into(),
            edge_image: "mirror.gcr.io/library/traefik:v3.4@sha256:old".into(),
            edge_repo_digests: vec!["mirror.gcr.io/library/traefik@sha256:old".into()],
            ..ScanReport::default()
        }
    }

    #[test]
    fn builds_items_with_security_counts() {
        let ctx = Context {
            agent_version: "0.1.0".into(),
            agent_latest: Some("0.2.0".into()),
            edge_image: "mirror.gcr.io/library/traefik:v3.5@sha256:new".into(),
            ..Context::default()
        };
        let items = build(&report(), &ctx);
        let names: Vec<_> = items.iter().map(|i| i.component.as_str()).collect();
        assert_eq!(
            names,
            ["os", "traefik", "agent", "containerd", "docker", "kernel"]
        );
        let os = &items[0];
        assert_eq!(os.security_updates, 1);
        assert_eq!(os.latest.as_deref(), Some("2 packages"));
        assert!(!os.affects_workloads);
        let docker = items.iter().find(|i| i.component == "docker").unwrap();
        assert!(docker.update_available && docker.affects_workloads);
        assert_eq!(
            docker.changelog_url.as_deref(),
            Some("https://docs.docker.com/engine/release-notes/29/")
        );
        let containerd = items.iter().find(|i| i.component == "containerd").unwrap();
        assert!(!containerd.update_available);
        assert_eq!(containerd.current.as_deref(), Some("2.1.5-1"));
        let kernel = items.iter().find(|i| i.component == "kernel").unwrap();
        assert_eq!(kernel.security_updates, 1);
        assert!(kernel.note.as_deref().unwrap().contains("restart"));
        let traefik = items.iter().find(|i| i.component == "traefik").unwrap();
        assert!(traefik.update_available);
        assert_eq!(traefik.latest.as_deref(), Some("v3.5 (new)"));
        let agent = items.iter().find(|i| i.component == "agent").unwrap();
        assert_eq!(agent.action, ItemAction::SelfUpdate);
        // No WireGuard or Tailscale installed: not listed.
        assert!(!names.contains(&"wireguard"));
    }

    #[test]
    fn edge_tracks_the_release_and_never_offers_a_downgrade() {
        let inputs: serde_json::Value =
            serde_json::from_str(include_str!("../../../../deploy/release/release.json")).unwrap();
        let pin = &inputs["dependencies"]["traefik"];
        let image = crate::config::DEFAULT_EDGE_IMAGE;
        assert_eq!(tag_of(image).as_deref(), pin["tag"].as_str());
        assert_eq!(digest_of(image), pin["digest"].as_str());
        let ctx = Context {
            edge_image: image.into(),
            ..Context::default()
        };
        let edge = |r| {
            build(&r, &ctx)
                .into_iter()
                .find(|i| i.component == "traefik")
                .unwrap()
        };
        let mut r = report();
        r.edge_image = "mirror.gcr.io/library/traefik:v3.5@sha256:old".into();
        let upgrade = edge(r.clone());
        assert_eq!(upgrade.action, ItemAction::Update);
        assert!(upgrade.update_available);
        assert_eq!(
            upgrade.changelog_url.unwrap(),
            format!(
                "https://github.com/traefik/traefik/releases/tag/{}",
                pin["tag"].as_str().unwrap()
            )
        );
        r.edge_image = image.into();
        assert!(!edge(r.clone()).update_available);
        r.edge_image = "mirror.gcr.io/library/traefik:v99.0.0@sha256:ahead".into();
        assert!(!edge(r).update_available);
    }

    #[test]
    fn installer_traefik_is_a_separate_self_update_even_without_an_edge() {
        let mut r = ScanReport {
            control_plane_traefik_image: "docker.io/library/traefik@sha256:old".into(),
            ..ScanReport::default()
        };
        let ctx = Context {
            control_plane_traefik: Some("docker.io/library/traefik:v3.8.0@sha256:new".into()),
            edge_image: crate::config::DEFAULT_EDGE_IMAGE.into(),
            ..Context::default()
        };
        let items = build(&r, &ctx);
        assert!(!items.iter().any(|i| i.component == "traefik"));
        let proxy = items
            .iter()
            .find(|i| i.component == "control_plane_traefik")
            .unwrap();
        assert_eq!(proxy.action, ItemAction::SelfUpdate);
        assert!(proxy.update_available);
        r.control_plane_traefik_image = "mirror.example/traefik@sha256:new".into();
        assert!(!build(&r, &ctx).iter().any(|i| i.update_available));
    }

    #[test]
    fn traefik_up_to_date_by_digest() {
        let mut r = report();
        r.edge_repo_digests = vec!["mirror.gcr.io/library/traefik@sha256:new".into()];
        let ctx = Context {
            edge_image: "mirror.gcr.io/library/traefik:v3.5@sha256:new".into(),
            ..Context::default()
        };
        let t = build(&r, &ctx)
            .into_iter()
            .find(|i| i.component == "traefik")
            .unwrap();
        assert!(!t.update_available);
    }

    #[test]
    fn k3s_one_minor_at_a_time() {
        let releases: Vec<&str> = k3s::RELEASES.iter().map(|r| r.version).collect();
        let mut sorted: Vec<Version> = releases.iter().filter_map(|v| Version::parse(v)).collect();
        sorted.sort();
        let oldest = sorted.first().unwrap();
        let cur = format!(
            "v{}.{}.0+k3s1",
            oldest.major,
            oldest.minor.saturating_sub(1)
        );
        let (next, newest) = k3s_targets(&cur);
        let next = Version::parse(&next.unwrap()).unwrap();
        assert_eq!(next.minor, oldest.minor);
        assert_eq!(
            Version::parse(&newest.unwrap()).unwrap(),
            *sorted.last().unwrap()
        );
        // Already newest: nothing to do.
        let top = k3s::RELEASES
            .iter()
            .max_by_key(|r| Version::parse(r.version))
            .unwrap()
            .version;
        assert_eq!(k3s_targets(top).0, None);
        // Imported clusters are never upgraded here.
        let ctx = Context {
            cluster: Some(ClusterContext {
                name: "prod".into(),
                provisioned: false,
                kubelet_version: Some(cur.clone()),
            }),
            ..Context::default()
        };
        let k = build(&ScanReport::default(), &ctx)
            .into_iter()
            .find(|i| i.component == "k3s")
            .unwrap();
        assert!(!k.update_available);
        assert_eq!(k.action, ItemAction::None);
    }

    #[test]
    fn fingerprint_changes_with_candidates() {
        let ctx = Context::default();
        let a = fingerprint(&build(&report(), &ctx));
        let mut r = report();
        r.packages[0].candidate = "3.5.1-1+deb13u2".into();
        let b = fingerprint(&build(&r, &ctx));
        assert_ne!(a, b);
        assert_eq!(a, fingerprint(&build(&report(), &ctx)));
    }
}
