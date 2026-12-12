//! Kubeify-managed **workloads** on this host: containers, networks and
//! volumes the agent created for apps, databases, cron runs, builds, the
//! edge router and helpers — everything labelled `kubeify.managed=true`
//! (`kubeify_core::deploy::naming`). Distinct from the control-plane stack
//! the installer runs (`dev.kubeify.*` labels), which `uninstall` handles
//! separately.
//!
//! An object counts only when it also carries what Kubeify itself puts on
//! its objects — a resource or environment ID (`kubeify.resource`,
//! `kubeify.environment`, UUIDs) or a Kubeify system role (edge, probe,
//! build, BuildKit, registry, file helper) — so a foreign container that
//! merely copies `kubeify.managed=true` is never removed.
//!
//! `kubeify uninstall --purge` lists exactly these objects, asks before
//! removing containers and networks, and deletes volumes (application and
//! database data) only after a separate confirmation that `--yes` never
//! gives — or with the explicit `--delete-workload-volumes` flag.

use std::collections::HashMap;

use async_trait::async_trait;
use bollard::Docker;
use kubeify_core::deploy::naming;

use crate::error::{Error, Result};

/// A managed container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    /// Name.
    pub name: String,
    /// `kubeify.role` (replica, hook, job, edge, probe, files, build, ...).
    pub role: String,
    /// Resource slug, when labelled.
    pub resource: String,
    /// Running.
    pub running: bool,
    /// Image ID (`sha256:…`), empty when unknown.
    pub image: String,
}

/// Everything Kubeify-managed on this host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inventory {
    /// Containers.
    pub containers: Vec<Container>,
    /// Networks.
    pub networks: Vec<String>,
    /// Volumes (data).
    pub volumes: Vec<String>,
    /// Kubeify's own cache volumes (the vulnerability database): no
    /// application data, removed with the containers.
    pub caches: Vec<String>,
}

impl Inventory {
    /// Nothing managed here.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.containers.is_empty()
            && self.networks.is_empty()
            && self.volumes.is_empty()
            && self.caches.is_empty()
    }

    /// The images Kubeify's own system containers ran (edge router,
    /// probes, scanner, BuildKit, registry, file helpers): pulled by
    /// Kubeify, removed with them on purge. Application images are not
    /// among them.
    #[must_use]
    pub fn system_images(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .containers
            .iter()
            .filter(|c| SYSTEM_ROLES.contains(&c.role.as_str()) && !c.image.is_empty())
            .map(|c| c.image.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// What would be removed, as text (one object per line).
    #[must_use]
    pub fn describe(&self) -> String {
        let mut s = String::new();
        for c in &self.containers {
            let what = if c.resource.is_empty() {
                c.role.clone()
            } else {
                format!("{} of {}", c.role, c.resource)
            };
            s.push_str(&format!(
                "  - container {} ({what}, {})\n",
                c.name,
                if c.running { "running" } else { "stopped" }
            ));
        }
        for n in &self.networks {
            s.push_str(&format!("  - network {n}\n"));
        }
        for v in &self.caches {
            s.push_str(&format!(
                "  - volume {v} (Kubeify's cache, no application data)\n"
            ));
        }
        for i in self.system_images() {
            s.push_str(&format!(
                "  - image {i} (used by Kubeify's own containers)\n"
            ));
        }
        s.push_str(
            "  - Kubeify's own pinned images (edge router, probes, BuildKit, registry, \
             scanner) that no container uses\n",
        );
        s
    }
}

/// What was removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removed {
    /// Containers.
    pub containers: Vec<String>,
    /// Networks.
    pub networks: Vec<String>,
    /// Volumes.
    pub volumes: Vec<String>,
    /// Images.
    pub images: Vec<String>,
}

/// The Docker operations the purge needs.
#[async_trait]
pub trait WorkloadDocker: Send + Sync {
    /// Containers (all states) carrying every label in `labels`: name,
    /// labels, running, image ID.
    async fn containers(&self, labels: &[(&str, &str)]) -> Result<Vec<ContainerRow>>;
    /// Networks carrying every label (name, labels).
    async fn networks(
        &self,
        labels: &[(&str, &str)],
    ) -> Result<Vec<(String, HashMap<String, String>)>>;
    /// Volumes carrying every label (name, labels).
    async fn volumes(
        &self,
        labels: &[(&str, &str)],
    ) -> Result<Vec<(String, HashMap<String, String>)>>;
    /// Force-removes a container (missing is fine).
    async fn remove_container(&self, name: &str) -> Result<()>;
    /// Removes a network (missing is fine).
    async fn remove_network(&self, name: &str) -> Result<()>;
    /// Removes a volume (missing is fine).
    async fn remove_volume(&self, name: &str) -> Result<()>;
    /// Removes an image by ID or reference (never forced).
    async fn remove_image(&self, id: &str) -> Result<ImageRemoval>;
}

/// What removing an image did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageRemoval {
    /// Removed.
    Removed,
    /// Still used by a container: kept.
    InUse,
    /// Not on this host.
    Missing,
}

/// A listed container: name, labels, running, image ID.
pub type ContainerRow = (String, HashMap<String, String>, bool, String);

fn filters(labels: &[(&str, &str)]) -> HashMap<String, Vec<String>> {
    let mut v = vec![format!("{}=true", naming::LABEL_MANAGED)];
    v.extend(labels.iter().map(|(k, val)| format!("{k}={val}")));
    HashMap::from([("label".to_owned(), v)])
}

fn docker_err(op: &str, e: &bollard::errors::Error) -> Error {
    Error::DockerUnavailable(format!("{op}: {e}"))
}

fn status(e: &bollard::errors::Error) -> Option<u16> {
    match e {
        bollard::errors::Error::DockerResponseServerError { status_code, .. } => Some(*status_code),
        _ => None,
    }
}

#[async_trait]
impl WorkloadDocker for Docker {
    async fn containers(&self, labels: &[(&str, &str)]) -> Result<Vec<ContainerRow>> {
        let list = self
            .list_containers(Some(bollard::query_parameters::ListContainersOptions {
                all: true,
                filters: Some(filters(labels)),
                ..Default::default()
            }))
            .await
            .map_err(|e| docker_err("listing containers", &e))?;
        Ok(list
            .into_iter()
            .map(|c| {
                let name = c
                    .names
                    .as_ref()
                    .and_then(|n| n.first())
                    .map(|n| n.trim_start_matches('/').to_owned())
                    .unwrap_or_default();
                let running = c.state == Some(bollard::models::ContainerSummaryStateEnum::RUNNING);
                (
                    name,
                    c.labels.unwrap_or_default(),
                    running,
                    c.image_id.unwrap_or_default(),
                )
            })
            .filter(|(n, _, _, _)| !n.is_empty())
            .collect())
    }

    async fn networks(
        &self,
        labels: &[(&str, &str)],
    ) -> Result<Vec<(String, HashMap<String, String>)>> {
        let list = self
            .list_networks(Some(bollard::query_parameters::ListNetworksOptions {
                filters: Some(filters(labels)),
            }))
            .await
            .map_err(|e| docker_err("listing networks", &e))?;
        Ok(list
            .into_iter()
            .filter_map(|n| n.name.map(|name| (name, n.labels.unwrap_or_default())))
            .collect())
    }

    async fn volumes(
        &self,
        labels: &[(&str, &str)],
    ) -> Result<Vec<(String, HashMap<String, String>)>> {
        let list = self
            .list_volumes(Some(bollard::query_parameters::ListVolumesOptions {
                filters: Some(filters(labels)),
            }))
            .await
            .map_err(|e| docker_err("listing volumes", &e))?;
        Ok(list
            .volumes
            .unwrap_or_default()
            .into_iter()
            .map(|v| (v.name, v.labels))
            .collect())
    }

    async fn remove_container(&self, name: &str) -> Result<()> {
        match bollard::Docker::remove_container(
            self,
            name,
            Some(bollard::query_parameters::RemoveContainerOptions {
                force: true,
                v: false,
                link: false,
            }),
        )
        .await
        {
            Ok(()) => Ok(()),
            Err(e) if status(&e) == Some(404) => Ok(()),
            Err(e) => Err(docker_err(&format!("removing container {name}"), &e)),
        }
    }

    async fn remove_network(&self, name: &str) -> Result<()> {
        match bollard::Docker::remove_network(self, name).await {
            Ok(()) => Ok(()),
            Err(e) if status(&e) == Some(404) => Ok(()),
            Err(e) => Err(docker_err(&format!("removing network {name}"), &e)),
        }
    }

    async fn remove_volume(&self, name: &str) -> Result<()> {
        match bollard::Docker::remove_volume(
            self,
            name,
            None::<bollard::query_parameters::RemoveVolumeOptions>,
        )
        .await
        {
            Ok(()) => Ok(()),
            Err(e) if status(&e) == Some(404) => Ok(()),
            Err(e) => Err(docker_err(&format!("removing volume {name}"), &e)),
        }
    }

    async fn remove_image(&self, id: &str) -> Result<ImageRemoval> {
        match bollard::Docker::remove_image(
            self,
            id,
            None::<bollard::query_parameters::RemoveImageOptions>,
            None,
        )
        .await
        {
            Ok(_) => Ok(ImageRemoval::Removed),
            Err(e) if status(&e) == Some(404) => Ok(ImageRemoval::Missing),
            Err(e) if status(&e) == Some(409) => Ok(ImageRemoval::InUse),
            Err(e) => Err(docker_err(&format!("removing image {id}"), &e)),
        }
    }
}

/// Roles of Kubeify's own per-server objects (no resource ID).
const SYSTEM_ROLES: &[&str] = &[
    naming::ROLE_EDGE,
    naming::ROLE_PROBE,
    naming::ROLE_BUILD,
    naming::ROLE_BUILDKIT,
    naming::ROLE_REGISTRY,
    naming::ROLE_FILES,
    naming::ROLE_VULNSCAN,
];

/// Whether a `kubeify.managed=true` object really is Kubeify's: it carries
/// a resource or environment ID, or a Kubeify system role.
fn is_kubeify_object(labels: &HashMap<String, String>) -> bool {
    let uuid = |k: &str| {
        labels
            .get(k)
            .is_some_and(|v| v.parse::<kubeify_core::ResourceId>().is_ok())
    };
    uuid(naming::LABEL_RESOURCE)
        || uuid(naming::LABEL_ENVIRONMENT)
        || labels
            .get(naming::LABEL_ROLE)
            .is_some_and(|r| SYSTEM_ROLES.contains(&r.as_str()))
}

/// Lists managed workloads (narrowed by `scope` labels, for tests).
pub async fn inventory(d: &dyn WorkloadDocker, scope: &[(&str, &str)]) -> Result<Inventory> {
    let mut containers: Vec<Container> = d
        .containers(scope)
        .await?
        .into_iter()
        .filter(|(_, labels, _, _)| is_kubeify_object(labels))
        .map(|(name, labels, running, image)| Container {
            role: labels
                .get(naming::LABEL_ROLE)
                .cloned()
                .unwrap_or_else(|| "other".into()),
            resource: labels
                .get(naming::LABEL_RESOURCE_SLUG)
                .cloned()
                .unwrap_or_default(),
            name,
            running,
            image,
        })
        .collect();
    containers.sort_by(|a, b| (&a.role, &a.name).cmp(&(&b.role, &b.name)));
    let keep = |v: Vec<(String, HashMap<String, String>)>| -> Vec<String> {
        let mut out: Vec<String> = v
            .into_iter()
            .filter(|(_, l)| is_kubeify_object(l))
            .map(|(n, _)| n)
            .collect();
        out.sort();
        out
    };
    let networks = keep(d.networks(scope).await?);
    let cache = |l: &HashMap<String, String>| {
        l.get(naming::LABEL_ROLE).map(String::as_str) == Some(naming::ROLE_VULNSCAN)
    };
    let all_volumes = d.volumes(scope).await?;
    let caches = keep(
        all_volumes
            .iter()
            .filter(|(_, l)| cache(l))
            .cloned()
            .collect(),
    );
    let volumes = keep(all_volumes.into_iter().filter(|(_, l)| !cache(l)).collect());
    Ok(Inventory {
        containers,
        networks,
        volumes,
        caches,
    })
}

/// Removes the containers and networks of `inv` (and its volumes when
/// `volumes`). Stops at the first failure.
pub async fn purge(d: &dyn WorkloadDocker, inv: &Inventory, volumes: bool) -> Result<Removed> {
    let mut out = Removed::default();
    for c in &inv.containers {
        d.remove_container(&c.name).await?;
        out.containers.push(c.name.clone());
    }
    for n in &inv.networks {
        d.remove_network(n).await?;
        out.networks.push(n.clone());
    }
    for v in &inv.caches {
        d.remove_volume(v).await?;
        out.volumes.push(v.clone());
    }
    if volumes {
        for v in &inv.volumes {
            d.remove_volume(v).await?;
            out.volumes.push(v.clone());
        }
    }
    Ok(out)
}

/// The images a purge removes: those Kubeify's system containers ran
/// (`ran`, image IDs) and Kubeify's pinned system images by their known
/// references (live test 2026-12-12, second run: the edge's Traefik, Trivy
/// and BuildKit images stayed once their containers were gone). Never an
/// application's image: only these references, and Docker keeps any image
/// a container still uses.
#[must_use]
pub fn purge_image_list(ran: &[String]) -> Vec<String> {
    let mut out: Vec<String> = ran.to_vec();
    for r in kubeify_core::deploy::system_images::defaults() {
        let r = kubeify_core::deploy::system_images::by_digest(r);
        if !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

/// What [`purge_images`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImagesRemoved {
    /// Removed.
    pub removed: Vec<String>,
    /// Kept: still used by a container.
    pub in_use: Vec<String>,
}

/// Removes Kubeify's system images ([`purge_image_list`]; after the
/// containers, and after the control-plane stack, which may share the
/// Traefik image). An image still in use is kept; one not on this host is
/// skipped.
pub async fn purge_images(d: &dyn WorkloadDocker, images: &[String]) -> Result<ImagesRemoved> {
    let mut out = ImagesRemoved::default();
    for i in images {
        match d.remove_image(i).await? {
            ImageRemoval::Removed => out.removed.push(i.clone()),
            ImageRemoval::InUse => out.in_use.push(i.clone()),
            ImageRemoval::Missing => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A fake Docker holding labelled objects.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) containers: Mutex<Vec<(String, HashMap<String, String>)>>,
        pub(crate) networks: Mutex<Vec<(String, HashMap<String, String>)>>,
        pub(crate) volumes: Mutex<Vec<(String, HashMap<String, String>)>>,
        /// Image IDs present.
        pub(crate) images: Mutex<Vec<String>>,
    }

    fn matches(labels: &HashMap<String, String>, want: &[(&str, &str)]) -> bool {
        labels.get(naming::LABEL_MANAGED).map(String::as_str) == Some("true")
            && want
                .iter()
                .all(|(k, v)| labels.get(*k).map(String::as_str) == Some(*v))
    }

    #[async_trait]
    impl WorkloadDocker for Fake {
        async fn containers(&self, l: &[(&str, &str)]) -> Result<Vec<ContainerRow>> {
            Ok(self
                .containers
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, x)| matches(x, l))
                .map(|(n, x)| {
                    let image = x.get("test.image").cloned().unwrap_or_default();
                    (n.clone(), x.clone(), true, image)
                })
                .collect())
        }
        async fn networks(
            &self,
            l: &[(&str, &str)],
        ) -> Result<Vec<(String, HashMap<String, String>)>> {
            Ok(self
                .networks
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, x)| matches(x, l))
                .cloned()
                .collect())
        }
        async fn volumes(
            &self,
            l: &[(&str, &str)],
        ) -> Result<Vec<(String, HashMap<String, String>)>> {
            Ok(self
                .volumes
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, x)| matches(x, l))
                .cloned()
                .collect())
        }
        async fn remove_container(&self, name: &str) -> Result<()> {
            self.containers.lock().unwrap().retain(|(n, _)| n != name);
            Ok(())
        }
        async fn remove_network(&self, name: &str) -> Result<()> {
            self.networks.lock().unwrap().retain(|(n, _)| n != name);
            Ok(())
        }
        async fn remove_volume(&self, name: &str) -> Result<()> {
            self.volumes.lock().unwrap().retain(|(n, _)| n != name);
            Ok(())
        }
        async fn remove_image(&self, id: &str) -> Result<ImageRemoval> {
            let used = self
                .containers
                .lock()
                .unwrap()
                .iter()
                .any(|(_, l)| l.get("test.image").map(String::as_str) == Some(id));
            if !self.images.lock().unwrap().iter().any(|i| i == id) {
                return Ok(ImageRemoval::Missing);
            }
            if used {
                return Ok(ImageRemoval::InUse);
            }
            self.images.lock().unwrap().retain(|i| i != id);
            Ok(ImageRemoval::Removed)
        }
    }

    pub(crate) fn managed(extra: &[(&str, &str)]) -> HashMap<String, String> {
        let mut m: HashMap<String, String> = extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        m.insert(naming::LABEL_MANAGED.into(), "true".into());
        m
    }

    const RESOURCE: &str = "01900000-0000-7000-8000-000000000001";

    pub(crate) fn fake_host() -> Fake {
        let f = Fake::default();
        f.containers.lock().unwrap().extend([
            (
                "web-a1-0".to_owned(),
                managed(&[
                    ("kubeify.role", "replica"),
                    ("kubeify.resource", RESOURCE),
                    ("kubeify.resource.slug", "web"),
                ]),
            ),
            // Copies Kubeify's managed label but carries no resource ID or
            // system role: not Kubeify's.
            (
                "impostor".to_owned(),
                managed(&[("kubeify.role", "replica"), ("kubeify.resource", "web")]),
            ),
            (
                "kubeify-edge".to_owned(),
                managed(&[("kubeify.role", "edge"), ("test.image", "sha256:traefik")]),
            ),
            // The control-plane stack (installer labels) and a user's own
            // container are never workloads.
            (
                "kubeify-server".to_owned(),
                HashMap::from([("dev.kubeify.managed".to_owned(), "true".to_owned())]),
            ),
            ("my-own-nginx".to_owned(), HashMap::new()),
        ]);
        f.networks.lock().unwrap().extend([
            (
                "kubeify-env-1".to_owned(),
                managed(&[("kubeify.environment", RESOURCE)]),
            ),
            ("bridge".to_owned(), HashMap::new()),
            ("impostor-net".to_owned(), managed(&[])),
        ]);
        f.volumes.lock().unwrap().extend([
            (
                "kubeify-r1-data".to_owned(),
                managed(&[("kubeify.resource", RESOURCE)]),
            ),
            ("my-data".to_owned(), HashMap::new()),
            ("impostor-data".to_owned(), managed(&[])),
            (
                "kubeify-vulndb".to_owned(),
                managed(&[("kubeify.role", "vulnscan")]),
            ),
        ]);
        f.images
            .lock()
            .unwrap()
            .extend(["sha256:traefik".to_owned(), "sha256:app".to_owned()]);
        f
    }

    #[tokio::test]
    async fn purge_lists_and_removes_only_managed_objects() {
        let f = fake_host();
        let inv = inventory(&f, &[]).await.unwrap();
        assert_eq!(
            inv.containers
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            vec!["kubeify-edge", "web-a1-0"]
        );
        assert_eq!(inv.networks, vec!["kubeify-env-1"]);
        assert_eq!(inv.volumes, vec!["kubeify-r1-data"]);
        let text = inv.describe();
        assert!(
            text.contains("container web-a1-0 (replica of web, running)"),
            "{text}"
        );
        assert!(!text.contains("my-own-nginx") && !text.contains("kubeify-server"));

        // Without volumes: data stays (Kubeify's cache volume goes).
        assert_eq!(inv.caches, vec!["kubeify-vulndb"]);
        let r = purge(&f, &inv, false).await.unwrap();
        assert_eq!(r.containers.len(), 2);
        assert_eq!(r.volumes, vec!["kubeify-vulndb"]);
        let names: Vec<String> = f
            .containers
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.0.clone())
            .collect();
        assert_eq!(names, vec!["impostor", "kubeify-server", "my-own-nginx"]);
        assert_eq!(f.volumes.lock().unwrap().len(), 3);
        assert_eq!(
            f.networks.lock().unwrap().len(),
            2,
            "bridge and the impostor stay"
        );

        // With explicit volume removal.
        let inv = inventory(&f, &[]).await.unwrap();
        let r = purge(&f, &inv, true).await.unwrap();
        assert_eq!(r.volumes, vec!["kubeify-r1-data"]);
        assert_eq!(
            f.volumes.lock().unwrap().len(),
            2,
            "my-data and the impostor stay"
        );
        assert!(inventory(&f, &[]).await.unwrap().is_empty());
    }
}
