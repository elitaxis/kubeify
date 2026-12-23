//! Docker prune selection: what a prune on one server would remove.
//!
//! Rules (the server recomputes the protected images and live resources
//! when a prune runs, and the agent re-checks them and the in-use rules
//! against a fresh inventory right before removing):
//!
//! - **Never**: running containers; images any container (running or
//!   stopped) uses; images of retained releases or rollback targets (by
//!   digest, tag or ID); Kubeify's system images; volumes a container
//!   mounts; volumes of live Kubeify resources; Kubeify's system volumes
//!   (registry data); stopped replicas of a resource (start or delete the
//!   resource instead).
//! - **Selected by default** (Kubeify's own leftovers): unused images of
//!   earlier Kubeify releases on this server, stopped Kubeify helper
//!   containers (deploy commands, job runs, file browsers, builds), and
//!   build cache the Engine reports as not in use.
//! - **Listed, never pre-selected** (the admin must pick each): unused
//!   images Kubeify did not pull, stopped containers Kubeify did not
//!   create, and unused volumes — choosing a volume additionally needs a
//!   typed confirmation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::deploy::naming;

/// An image on the server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInfo {
    /// Image ID (`sha256:...`).
    pub id: String,
    /// `repo:tag` names.
    pub repo_tags: Vec<String>,
    /// `repo@sha256:...` names.
    pub repo_digests: Vec<String>,
    /// Size in bytes.
    pub size: u64,
    /// Created (Unix seconds).
    pub created: i64,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Containers (any state) using it.
    pub containers: u32,
}

/// A container on the server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerInfo {
    /// Container ID.
    pub id: String,
    /// Name (without the leading `/`).
    pub name: String,
    /// Image reference it was created from.
    pub image: String,
    /// Image ID.
    pub image_id: String,
    /// `running`, `exited`, `created`, ...
    pub state: String,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Writable layer size in bytes.
    pub size: u64,
    /// Created (Unix seconds).
    pub created: i64,
}

/// A volume on the server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeInfo {
    /// Name.
    pub name: String,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Containers (any state) mounting it.
    pub containers: u32,
    /// Size in bytes (when the Engine measured it).
    pub size: Option<u64>,
}

/// What the Engine reports about the server's objects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    /// Images.
    pub images: Vec<ImageInfo>,
    /// Containers.
    pub containers: Vec<ContainerInfo>,
    /// Volumes.
    pub volumes: Vec<VolumeInfo>,
    /// Build cache entries not in use.
    pub build_cache_unused_entries: u32,
    /// Their size in bytes.
    pub build_cache_unused_bytes: u64,
}

/// What the control plane knows must stay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keep {
    /// Images of retained releases and rollback targets (and in-flight
    /// deployments) on this server.
    pub retained_images: BTreeSet<String>,
    /// Images Kubeify itself runs (edge, probe, helpers, registry,
    /// BuildKit, the control plane's own images).
    pub system_images: BTreeSet<String>,
    /// Every image any Kubeify deployment on this server ever used (to
    /// recognise Kubeify's leftovers).
    pub kubeify_images: BTreeSet<String>,
    /// The managed registry's address (`10.0.0.1:5000`): its images are
    /// Kubeify's.
    pub managed_registry: Option<String>,
    /// IDs of live resources (their volumes are never offered).
    pub live_resources: BTreeSet<String>,
}

/// Object kinds a prune can remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", schema(as = PruneObjectKind))]
pub enum ObjectKind {
    /// An image.
    Image,
    /// A stopped container.
    Container,
    /// A volume.
    Volume,
    /// Unused build cache (one entry for all of it).
    BuildCache,
}

/// One removable object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(as = PruneCandidate))]
pub struct Candidate {
    /// Kind.
    pub kind: ObjectKind,
    /// ID (image/container ID, volume name, `build-cache`).
    pub id: String,
    /// Display name (tag, container or volume name).
    pub name: String,
    /// Bytes it frees (0 when unknown).
    pub size: u64,
    /// Created by Kubeify.
    pub kubeify: bool,
    /// Pre-selected (Kubeify's own leftovers).
    pub default_selected: bool,
    /// Why it is removable, in plain words.
    pub reason: String,
}

/// An object a prune will never remove, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(as = PruneProtected))]
pub struct Protected {
    /// Kind.
    pub kind: ObjectKind,
    /// ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Why it stays.
    pub reason: String,
}

/// The result of planning.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Removable objects.
    pub candidates: Vec<Candidate>,
    /// Unused objects that stay (with reasons); objects in use are not
    /// listed.
    pub protected: Vec<Protected>,
}

/// `docker.io/library/x` → `x`, `docker.io/u/x` → `u/x`.
fn normalize(reference: &str) -> String {
    let r = reference.trim();
    let r = r.strip_prefix("docker.io/").unwrap_or(r);
    let r = r.strip_prefix("index.docker.io/").unwrap_or(r);
    let r = r.strip_prefix("library/").unwrap_or(r);
    r.to_owned()
}

/// The digest part of a reference (`...@sha256:abc` → `sha256:abc`).
fn digest(reference: &str) -> Option<&str> {
    reference.rsplit_once('@').map(|(_, d)| d)
}

/// `repo:tag@sha256:x` → `repo@sha256:x` (Docker records digests without
/// the tag).
fn strip_tag_before_digest(reference: &str) -> String {
    match reference.rsplit_once('@') {
        Some((name, d)) => {
            let name = match name.rsplit_once(':') {
                // A colon after the last slash is a tag (not a port).
                Some((n, t)) if !t.contains('/') => n,
                _ => name,
            };
            format!("{name}@{d}")
        }
        None => reference.to_owned(),
    }
}

/// Whether `image` is named by one of `refs` (ID, tag or digest; a
/// reference with a digest matches every local name with that digest).
#[must_use]
pub fn image_matches(image: &ImageInfo, refs: &BTreeSet<String>) -> bool {
    refs.iter().any(|r| {
        let r = r.trim();
        if r.is_empty() {
            return false;
        }
        if r == image.id || (r.starts_with("sha256:") && image.id.ends_with(r)) {
            return true;
        }
        if let Some(d) = digest(r) {
            let want = normalize(&strip_tag_before_digest(r));
            return image
                .repo_digests
                .iter()
                .any(|rd| normalize(rd) == want || digest(rd) == Some(d));
        }
        let want = normalize(r);
        let want_tagged = if want.rsplit_once(':').is_some_and(|(_, t)| !t.contains('/')) {
            want.clone()
        } else {
            format!("{want}:latest")
        };
        image.repo_tags.iter().any(|t| normalize(t) == want_tagged)
    })
}

/// The repository host of a reference (`10.0.0.1:5000/org/app@...` →
/// `10.0.0.1:5000`), if it names one.
fn host_of(reference: &str) -> Option<&str> {
    let (first, _) = reference.split_once('/')?;
    (first.contains('.') || first.contains(':') || first == "localhost").then_some(first)
}

fn image_name(i: &ImageInfo) -> String {
    i.repo_tags
        .iter()
        .find(|t| !t.starts_with("<none>"))
        .or_else(|| i.repo_digests.first())
        .cloned()
        .unwrap_or_else(|| short_id(&i.id))
}

fn short_id(id: &str) -> String {
    let raw = id.strip_prefix("sha256:").unwrap_or(id);
    raw.chars().take(12).collect()
}

/// Kubeify roles of short-lived helper containers (safe to remove once
/// stopped).
const HELPER_ROLES: [&str; 5] = [
    naming::ROLE_HOOK,
    naming::ROLE_JOB,
    naming::ROLE_FILES,
    naming::ROLE_BUILD,
    naming::ROLE_PROBE,
];

/// System volumes that are Kubeify state, never offered (nor removed).
#[must_use]
pub fn system_volume(name: &str) -> bool {
    name == naming::REGISTRY_VOLUME || name == naming::REGISTRY_CONFIG_VOLUME
}

/// Why a volume chosen for removal must stay now (checked again right
/// before removing): mounted, Kubeify's own, or data of a resource that
/// exists now. `None`: it may go.
#[must_use]
pub fn volume_kept_because(
    name: &str,
    labels: &BTreeMap<String, String>,
    containers: u32,
    live_resources: &BTreeSet<String>,
) -> Option<&'static str> {
    if containers > 0 {
        return Some("A running or stopped app uses this storage.");
    }
    if system_volume(name) {
        return Some("Kubeify uses this storage for its image registry.");
    }
    if labels
        .get(naming::LABEL_RESOURCE)
        .is_some_and(|r| live_resources.contains(r))
    {
        return Some("A resource still uses this data.");
    }
    None
}

/// Plans a prune.
#[must_use]
pub fn plan(inv: &Inventory, keep: &Keep) -> Plan {
    let mut out = Plan::default();

    for i in &inv.images {
        if i.containers > 0 {
            continue;
        }
        let name = image_name(i);
        let protect = |reason: &str, out: &mut Plan| {
            out.protected.push(Protected {
                kind: ObjectKind::Image,
                id: i.id.clone(),
                name: name.clone(),
                size: i.size,
                reason: reason.to_owned(),
            });
        };
        if image_matches(i, &keep.retained_images) {
            protect(
                "A saved version still needs this image, possibly for a rollback.",
                &mut out,
            );
            continue;
        }
        if image_matches(i, &keep.system_images) {
            protect("Kubeify uses this image.", &mut out);
            continue;
        }
        let labelled = i.labels.keys().any(|k| k.starts_with("kubeify."));
        let in_registry = keep.managed_registry.as_deref().is_some_and(|reg| {
            i.repo_tags
                .iter()
                .chain(&i.repo_digests)
                .any(|r| host_of(r) == Some(reg))
        });
        let kubeify = labelled || in_registry || image_matches(i, &keep.kubeify_images);
        out.candidates.push(Candidate {
            kind: ObjectKind::Image,
            id: i.id.clone(),
            name,
            size: i.size,
            kubeify,
            default_selected: kubeify,
            reason: if kubeify {
                "Kubeify no longer keeps this version for rollback.".into()
            } else {
                "No copy uses this image. Kubeify didn’t download it.".into()
            },
        });
    }

    for c in &inv.containers {
        if matches!(c.state.as_str(), "running" | "restarting" | "paused") {
            continue;
        }
        let managed = c.labels.get(naming::LABEL_MANAGED).map(String::as_str) == Some("true");
        let role = c
            .labels
            .get(naming::LABEL_ROLE)
            .map(String::as_str)
            .unwrap_or("");
        if managed && !HELPER_ROLES.contains(&role) {
            out.protected.push(Protected {
                kind: ObjectKind::Container,
                id: c.id.clone(),
                name: c.name.clone(),
                size: c.size,
                reason: if role == naming::ROLE_REPLICA {
                    "This copy is stopped. Start or delete the resource instead.".into()
                } else {
                    "This part of Kubeify has stopped.".into()
                },
            });
            continue;
        }
        out.candidates.push(Candidate {
            kind: ObjectKind::Container,
            id: c.id.clone(),
            name: c.name.clone(),
            size: c.size,
            kubeify: managed,
            default_selected: managed,
            reason: if managed {
                format!("This Kubeify task has finished ({role}).")
            } else {
                format!(
                    "This copy has stopped. Kubeify didn’t create it (image {}).",
                    c.image
                )
            },
        });
    }

    for v in &inv.volumes {
        if v.containers > 0 {
            continue;
        }
        let resource = v.labels.get(naming::LABEL_RESOURCE);
        let managed = v.labels.get(naming::LABEL_MANAGED).map(String::as_str) == Some("true")
            || resource.is_some()
            || v.name.starts_with("kubeify-");
        let size = v.size.unwrap_or(0);
        if system_volume(&v.name) {
            out.protected.push(Protected {
                kind: ObjectKind::Volume,
                id: v.name.clone(),
                name: v.name.clone(),
                size,
                reason: "Kubeify uses this storage for its image registry.".into(),
            });
            continue;
        }
        if let Some(r) = resource
            && keep.live_resources.contains(r)
        {
            out.protected.push(Protected {
                kind: ObjectKind::Volume,
                id: v.name.clone(),
                name: v.name.clone(),
                size,
                reason: "Delete the resource that owns this data to free up the space.".into(),
            });
            continue;
        }
        out.candidates.push(Candidate {
            kind: ObjectKind::Volume,
            id: v.name.clone(),
            name: v.name.clone(),
            size,
            kubeify: managed,
            // Volumes hold data: never pre-selected.
            default_selected: false,
            reason: if managed {
                "Nothing uses this storage. The resource or build that created it is gone.".into()
            } else {
                "No copy uses this storage. Kubeify didn’t create it.".into()
            },
        });
    }

    if inv.build_cache_unused_entries > 0 {
        out.candidates.push(Candidate {
            kind: ObjectKind::BuildCache,
            id: "build-cache".into(),
            name: format!(
                "{} unused build cache entr{}",
                inv.build_cache_unused_entries,
                if inv.build_cache_unused_entries == 1 {
                    "y"
                } else {
                    "ies"
                }
            ),
            size: inv.build_cache_unused_bytes,
            kubeify: false,
            default_selected: true,
            reason: "No build is using these saved files.".into(),
        });
    }

    out.candidates.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| b.default_selected.cmp(&a.default_selected))
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volumes_are_rechecked_when_removed() {
        let live: BTreeSet<String> = ["r1".to_owned()].into();
        let labels = |r: &str| -> BTreeMap<String, String> {
            [(naming::LABEL_RESOURCE.to_owned(), r.to_owned())].into()
        };
        assert_eq!(
            volume_kept_because("v", &labels("r1"), 0, &live),
            Some("A resource still uses this data.")
        );
        assert_eq!(volume_kept_because("v", &labels("gone"), 0, &live), None);
        assert_eq!(
            volume_kept_because("v", &BTreeMap::new(), 1, &live),
            Some("A running or stopped app uses this storage.")
        );
        assert!(volume_kept_because(naming::REGISTRY_VOLUME, &BTreeMap::new(), 0, &live).is_some());
    }

    fn img(id: &str, tags: &[&str], digests: &[&str], containers: u32) -> ImageInfo {
        ImageInfo {
            id: id.into(),
            repo_tags: tags.iter().map(|s| (*s).to_owned()).collect(),
            repo_digests: digests.iter().map(|s| (*s).to_owned()).collect(),
            size: 100,
            created: 0,
            labels: BTreeMap::new(),
            containers,
        }
    }

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn container(id: &str, state: &str, labels: &[(&str, &str)]) -> ContainerInfo {
        ContainerInfo {
            id: id.into(),
            name: format!("c-{id}"),
            image: "x".into(),
            image_id: "sha256:x".into(),
            state: state.into(),
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            size: 5,
            created: 0,
        }
    }

    #[test]
    fn referenced_images_are_never_candidates() {
        let inv = Inventory {
            images: vec![
                // Retained release pulled by digest (no tags).
                img(
                    "sha256:aaa",
                    &[],
                    &["registry.example.com/app@sha256:d1"],
                    0,
                ),
                // Retained by tag + digest reference written with a tag.
                img("sha256:bbb", &["nginx:1.27"], &["nginx@sha256:d2"], 0),
                // Rollback target referenced by ID.
                img("sha256:ccc", &[], &[], 0),
                // An old Kubeify release.
                img(
                    "sha256:ddd",
                    &[],
                    &["registry.example.com/app@sha256:d0"],
                    0,
                ),
                // In use.
                img("sha256:eee", &["busybox:1"], &[], 2),
                // Someone else's image.
                img("sha256:fff", &["mytool:dev"], &[], 0),
                // System image.
                img(
                    "sha256:ggg",
                    &[],
                    &["mirror.gcr.io/library/traefik@sha256:t1"],
                    0,
                ),
                // Managed registry image.
                img("sha256:hhh", &["10.0.0.1:5000/org/app:5"], &[], 0),
            ],
            ..Inventory::default()
        };
        let keep = Keep {
            retained_images: set(&[
                "registry.example.com/app@sha256:d1",
                "docker.io/library/nginx:1.27@sha256:d2",
                "sha256:ccc",
            ]),
            system_images: set(&["mirror.gcr.io/library/traefik:v3.5@sha256:t1"]),
            kubeify_images: set(&["registry.example.com/app@sha256:d0"]),
            managed_registry: Some("10.0.0.1:5000".into()),
            live_resources: BTreeSet::new(),
        };
        let p = plan(&inv, &keep);
        let ids: Vec<_> = p.candidates.iter().map(|c| c.id.as_str()).collect();
        for kept in [
            "sha256:aaa",
            "sha256:bbb",
            "sha256:ccc",
            "sha256:eee",
            "sha256:ggg",
        ] {
            assert!(!ids.contains(&kept), "{kept} must stay: {ids:?}");
        }
        let old = p.candidates.iter().find(|c| c.id == "sha256:ddd").unwrap();
        assert!(old.kubeify && old.default_selected);
        let reg = p.candidates.iter().find(|c| c.id == "sha256:hhh").unwrap();
        assert!(reg.kubeify && reg.default_selected);
        let other = p.candidates.iter().find(|c| c.id == "sha256:fff").unwrap();
        assert!(!other.kubeify && !other.default_selected);
        assert_eq!(
            p.protected
                .iter()
                .filter(|x| x.kind == ObjectKind::Image)
                .count(),
            4
        );
    }

    #[test]
    fn containers_and_volumes() {
        let live = "11111111-1111-1111-1111-111111111111";
        let gone = "22222222-2222-2222-2222-222222222222";
        let inv = Inventory {
            containers: vec![
                container("run", "running", &[]),
                container(
                    "replica",
                    "exited",
                    &[("kubeify.managed", "true"), ("kubeify.role", "replica")],
                ),
                container(
                    "hook",
                    "exited",
                    &[("kubeify.managed", "true"), ("kubeify.role", "hook")],
                ),
                container("theirs", "exited", &[]),
            ],
            volumes: vec![
                VolumeInfo {
                    name: "mounted".into(),
                    labels: BTreeMap::new(),
                    containers: 1,
                    size: Some(1),
                },
                VolumeInfo {
                    name: "kubeify-live".into(),
                    labels: [("kubeify.resource".to_owned(), live.to_owned())].into(),
                    containers: 0,
                    size: Some(10),
                },
                VolumeInfo {
                    name: "kubeify-gone".into(),
                    labels: [("kubeify.resource".to_owned(), gone.to_owned())].into(),
                    containers: 0,
                    size: Some(10),
                },
                VolumeInfo {
                    name: "kubeify-registry-data".into(),
                    labels: BTreeMap::new(),
                    containers: 0,
                    size: None,
                },
                VolumeInfo {
                    name: "random".into(),
                    labels: BTreeMap::new(),
                    containers: 0,
                    size: None,
                },
            ],
            build_cache_unused_entries: 3,
            build_cache_unused_bytes: 4096,
            ..Inventory::default()
        };
        let keep = Keep {
            live_resources: set(&[live]),
            ..Keep::default()
        };
        let p = plan(&inv, &keep);
        let find = |id: &str| p.candidates.iter().find(|c| c.id == id);
        assert!(find("run").is_none());
        assert!(find("replica").is_none());
        assert!(find("hook").unwrap().default_selected);
        assert!(!find("theirs").unwrap().default_selected);
        assert!(find("mounted").is_none());
        assert!(find("kubeify-live").is_none());
        assert!(find("kubeify-registry-data").is_none());
        // Volumes are listed but never pre-selected.
        assert!(!find("kubeify-gone").unwrap().default_selected);
        assert!(!find("random").unwrap().default_selected);
        assert!(find("build-cache").unwrap().default_selected);
        assert!(
            p.candidates
                .iter()
                .filter(|c| c.kind == ObjectKind::Volume)
                .all(|c| !c.default_selected)
        );
    }

    #[test]
    fn tag_matching_defaults_to_latest() {
        let i = img("sha256:1", &["alpine:latest"], &[], 0);
        assert!(image_matches(&i, &set(&["alpine"])));
        assert!(image_matches(
            &i,
            &set(&["docker.io/library/alpine:latest"])
        ));
        assert!(!image_matches(&i, &set(&["alpine:3"])));
        let p = img("sha256:2", &["localhost:5000/app:1"], &[], 0);
        assert!(image_matches(&p, &set(&["localhost:5000/app:1"])));
        assert!(!image_matches(&p, &set(&["localhost:5000/app"])));
    }
}
