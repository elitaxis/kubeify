//! Diff the desired [`Stack`] against Docker and converge.
//!
//! Rules:
//! - Objects are only touched if they carry this instance's label; a
//!   same-named object that Kubeify did not create is a conflict, never
//!   overwritten.
//! - Volumes are created if missing and **never** removed here.
//! - A container is kept when its config-hash label matches, started when it
//!   matches but is stopped, and recreated otherwise.
//! - Containers are (re)started in stack order and each must become ready
//!   (healthy, or stably running when it has no health check) before the next.

use std::fmt;
use std::time::Duration;

use crate::docker::{
    ContainerSpec, DockerApi, Health, LABEL_CONFIG_HASH, LABEL_INSTANCE, NetworkSpec, RunState,
    VolumeSpec,
};
use crate::error::{Error, Result};
use crate::stack::Stack;

/// What happens to one container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerAction {
    /// Does not exist yet.
    Create,
    /// Exists with a different configuration.
    Recreate(String),
    /// Up to date but not running.
    Start,
    /// Up to date and running.
    Keep,
}

/// The changes needed to reach the desired stack.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// Networks to create.
    pub create_networks: Vec<NetworkSpec>,
    /// Volumes to create.
    pub create_volumes: Vec<VolumeSpec>,
    /// Images to pull.
    pub pulls: Vec<String>,
    /// Per container, in start order.
    pub containers: Vec<(String, ContainerAction)>,
    /// Containers of this instance that are no longer wanted.
    pub remove_containers: Vec<String>,
}

impl Plan {
    /// True when nothing would change.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.create_networks.is_empty()
            && self.create_volumes.is_empty()
            && self.pulls.is_empty()
            && self.remove_containers.is_empty()
            && self
                .containers
                .iter()
                .all(|(_, a)| *a == ContainerAction::Keep)
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for n in &self.create_networks {
            let kind = if n.internal {
                "internal, no internet access"
            } else {
                "bridge"
            };
            writeln!(f, "  + create network {} ({kind})", n.name)?;
        }
        for v in &self.create_volumes {
            writeln!(f, "  + create volume {}", v.name)?;
        }
        for p in &self.pulls {
            writeln!(f, "  + pull image {p}")?;
        }
        for c in &self.remove_containers {
            writeln!(f, "  - remove container {c} (no longer part of Kubeify)")?;
        }
        for (name, action) in &self.containers {
            match action {
                ContainerAction::Create => writeln!(f, "  + create and start container {name}")?,
                ContainerAction::Recreate(why) => {
                    writeln!(
                        f,
                        "  ~ recreate container {name} ({why}; data volumes are kept)"
                    )?;
                }
                ContainerAction::Start => writeln!(f, "  > start container {name}")?,
                ContainerAction::Keep => writeln!(f, "  = keep container {name} (up to date)")?,
            }
        }
        Ok(())
    }
}

fn owned_by(labels: &std::collections::BTreeMap<String, String>, instance: &str) -> bool {
    labels.get(LABEL_INSTANCE).is_some_and(|v| v == instance)
}

fn foreign(kind: &str, name: &str) -> Error {
    Error::Conflict(format!(
        "a Docker {kind} named '{name}' already exists but was not created by this Kubeify \
         install. Kubeify will not modify it; rename or remove it, then run the installer again"
    ))
}

/// Computes the plan. Read-only.
pub async fn plan(docker: &dyn DockerApi, stack: &Stack) -> Result<Plan> {
    let mut plan = Plan::default();
    for net in &stack.networks {
        match docker.network(&net.name).await? {
            None => plan.create_networks.push(net.clone()),
            Some(found) if !owned_by(&found.labels, &stack.instance) => {
                return Err(foreign("network", &net.name));
            }
            Some(found) if found.internal != net.internal => {
                return Err(Error::Conflict(format!(
                    "network '{}' exists with internal={} but internal={} is required; \
                     run `kubeify uninstall` (keeps your data) and install again",
                    net.name, found.internal, net.internal
                )));
            }
            Some(found) if net.subnet.is_some() && found.subnet != net.subnet => {
                return Err(Error::Conflict(format!(
                    "network '{}' uses subnet {} but {} is required; run `kubeify uninstall` \
                     (keeps your data) and install again, or pass --internal-subnet {}",
                    net.name,
                    found.subnet.as_deref().unwrap_or("(none)"),
                    net.subnet.as_deref().unwrap_or("(any)"),
                    found.subnet.as_deref().unwrap_or("<cidr>"),
                )));
            }
            Some(_) => {}
        }
    }
    for vol in &stack.volumes {
        match docker.volume(&vol.name).await? {
            None => plan.create_volumes.push(vol.clone()),
            Some(labels) if !owned_by(&labels, &stack.instance) => {
                return Err(foreign("volume", &vol.name));
            }
            Some(_) => {}
        }
    }
    for c in &stack.containers {
        if !plan.pulls.contains(&c.image) && !docker.image_present(&c.image).await? {
            plan.pulls.push(c.image.clone());
        }
    }
    for c in &stack.containers {
        let action = match docker.container(&c.name).await? {
            None => ContainerAction::Create,
            Some(found) if !owned_by(&found.labels, &stack.instance) => {
                return Err(foreign("container", &c.name));
            }
            Some(found) => {
                let same = found.labels.get(LABEL_CONFIG_HASH) == Some(&c.config_hash());
                match (same, &found.state) {
                    (true, RunState::Running) => ContainerAction::Keep,
                    (true, _) => ContainerAction::Start,
                    (false, _) if found.image != c.image => {
                        ContainerAction::Recreate("new image".into())
                    }
                    (false, _) => ContainerAction::Recreate("configuration changed".into()),
                }
            }
        };
        plan.containers.push((c.name.clone(), action));
    }
    let wanted: Vec<&str> = stack.containers.iter().map(|c| c.name.as_str()).collect();
    for existing in docker
        .list_containers(&[(LABEL_INSTANCE, &stack.instance)])
        .await?
    {
        if !wanted.contains(&existing.name.as_str()) {
            plan.remove_containers.push(existing.name);
        }
    }
    Ok(plan)
}

/// Tunables for [`apply`].
#[derive(Debug, Clone, Copy)]
pub struct ApplyOptions {
    /// Poll interval while waiting for readiness.
    pub poll: Duration,
    /// Consecutive "running" observations that count as ready for containers
    /// without a health check.
    pub stable_polls: u32,
    /// Multiplier for every container's ready timeout (tests use < 1).
    pub timeout_scale: f64,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(1),
            stable_polls: 5,
            timeout_scale: 1.0,
        }
    }
}

/// Executes `plan` against Docker. `report` receives one line per action.
pub async fn apply(
    docker: &dyn DockerApi,
    stack: &Stack,
    plan: &Plan,
    opts: ApplyOptions,
    report: &(dyn Fn(&str) + Sync),
) -> Result<()> {
    for n in &plan.create_networks {
        report(&format!("creating network {}", n.name));
        docker.create_network(n).await?;
    }
    for v in &plan.create_volumes {
        report(&format!("creating volume {}", v.name));
        docker.create_volume(v).await?;
    }
    for image in &plan.pulls {
        report(&format!("pulling {image}"));
        docker.pull_image(image).await?;
    }
    for name in &plan.remove_containers {
        report(&format!("removing old container {name}"));
        docker.stop_container(name, 30).await?;
        docker.remove_container(name).await?;
    }
    for (name, action) in &plan.containers {
        let Some(spec) = stack.containers.iter().find(|c| &c.name == name) else {
            continue;
        };
        match action {
            ContainerAction::Create => {
                report(&format!("starting {name}"));
                docker.create_container(spec).await?;
                docker.start_container(name).await?;
            }
            ContainerAction::Recreate(why) => {
                report(&format!("replacing {name} ({why})"));
                docker.stop_container(name, 30).await?;
                docker.remove_container(name).await?;
                docker.create_container(spec).await?;
                docker.start_container(name).await?;
            }
            ContainerAction::Start => {
                report(&format!("starting {name}"));
                docker.start_container(name).await?;
            }
            ContainerAction::Keep => {}
        }
        wait_ready(docker, spec, opts).await?;
        report(&format!("{name} is ready"));
    }
    Ok(())
}

/// Waits until `spec`'s container is healthy (or stably running).
pub async fn wait_ready(
    docker: &dyn DockerApi,
    spec: &ContainerSpec,
    opts: ApplyOptions,
) -> Result<()> {
    let timeout = Duration::from_secs_f64(f64::from(spec.ready_timeout_s) * opts.timeout_scale);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stable = 0;
    let mut last = String::from("not started");
    loop {
        let Some(info) = docker.container(&spec.name).await? else {
            return Err(unhealthy(docker, &spec.name, "the container disappeared".into()).await);
        };
        match (&info.state, &info.health) {
            (RunState::Running, Health::Healthy) => return Ok(()),
            (RunState::Running, Health::None) => {
                stable += 1;
                if stable >= opts.stable_polls {
                    return Ok(());
                }
            }
            (RunState::Running, Health::Unhealthy(out)) => {
                return Err(
                    unhealthy(docker, &spec.name, format!("health check failing: {out}")).await,
                );
            }
            (RunState::Exited(code), _) => {
                return Err(
                    unhealthy(docker, &spec.name, format!("exited with code {code}")).await,
                );
            }
            (state, health) => {
                stable = 0;
                last = format!("{state:?}/{health:?}");
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(unhealthy(
                docker,
                &spec.name,
                format!(
                    "not ready after {}s (last state: {last})",
                    timeout.as_secs()
                ),
            )
            .await);
        }
        tokio::time::sleep(opts.poll).await;
    }
}

async fn unhealthy(docker: &dyn DockerApi, name: &str, why: String) -> Error {
    let logs = docker.logs_tail(name, 25).await.unwrap_or_default();
    let detail = if logs.trim().is_empty() {
        why
    } else {
        format!(
            "{why}\n--- last log lines of {name} ---\n{}",
            logs.trim_end()
        )
    };
    Error::Unhealthy {
        name: name.to_owned(),
        detail,
    }
}

/// What [`remove_instance`] removed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Removed {
    /// Containers.
    pub containers: Vec<String>,
    /// Networks.
    pub networks: Vec<String>,
    /// Volumes.
    pub volumes: Vec<String>,
}

/// Removes an instance's containers and networks, and its volumes only when
/// `volumes` is true. Objects without the instance label are never touched.
pub async fn remove_instance(
    docker: &dyn DockerApi,
    instance: &str,
    networks: &[String],
    volumes: Option<&[String]>,
) -> Result<Removed> {
    let mut removed = Removed::default();
    for c in docker
        .list_containers(&[(LABEL_INSTANCE, instance)])
        .await?
    {
        docker.stop_container(&c.name, 30).await?;
        docker.remove_container(&c.name).await?;
        removed.containers.push(c.name);
    }
    for n in networks {
        if let Some(info) = docker.network(n).await?
            && owned_by(&info.labels, instance)
        {
            docker.remove_network(n).await?;
            removed.networks.push(n.clone());
        }
    }
    for v in volumes.unwrap_or_default() {
        if let Some(labels) = docker.volume(v).await?
            && owned_by(&labels, instance)
        {
            docker.remove_volume(v).await?;
            removed.volumes.push(v.clone());
        }
    }
    Ok(removed)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::docker::{
        ContainerInfo, DockerError, EngineInfo, LABEL_COMPONENT, LABEL_MANAGED, NetworkInfo,
    };
    use crate::stack::{self, tests::config, tests::images};

    #[derive(Default)]
    pub(crate) struct FakeState {
        pub(crate) networks: BTreeMap<String, NetworkInfo>,
        pub(crate) volumes: BTreeMap<String, BTreeMap<String, String>>,
        pub(crate) images: BTreeSet<String>,
        pub(crate) containers: BTreeMap<String, ContainerInfo>,
        pub(crate) health_on_start: BTreeMap<String, Health>,
        pub(crate) calls: Vec<String>,
        /// Scripted reply of `exec`.
        pub(crate) exec_reply: Option<crate::docker::ExecOutput>,
        /// Containers whose start fails (they stay created).
        pub(crate) fail_start: BTreeSet<String>,
    }

    #[derive(Default)]
    pub(crate) struct FakeDocker(pub(crate) Mutex<FakeState>);

    impl FakeDocker {
        fn with<T>(&self, f: impl FnOnce(&mut FakeState) -> T) -> T {
            f(&mut self.0.lock().unwrap())
        }
        pub(crate) fn calls(&self) -> Vec<String> {
            self.with(|s| std::mem::take(&mut s.calls))
        }
    }

    #[async_trait]
    impl DockerApi for FakeDocker {
        async fn version(&self) -> Result<EngineInfo, DockerError> {
            Ok(EngineInfo {
                version: "29.0.0".into(),
                api_version: "1.52".into(),
            })
        }
        async fn network(&self, name: &str) -> Result<Option<NetworkInfo>, DockerError> {
            Ok(self.with(|s| s.networks.get(name).cloned()))
        }
        async fn create_network(&self, spec: &NetworkSpec) -> Result<(), DockerError> {
            self.with(|s| {
                s.calls.push(format!("create-network {}", spec.name));
                s.networks.insert(
                    spec.name.clone(),
                    NetworkInfo {
                        name: spec.name.clone(),
                        internal: spec.internal,
                        subnet: spec.subnet.clone(),
                        labels: spec.labels.clone(),
                    },
                );
            });
            Ok(())
        }
        async fn remove_network(&self, name: &str) -> Result<(), DockerError> {
            self.with(|s| {
                s.calls.push(format!("remove-network {name}"));
                s.networks.remove(name);
            });
            Ok(())
        }
        async fn volume(
            &self,
            name: &str,
        ) -> Result<Option<BTreeMap<String, String>>, DockerError> {
            Ok(self.with(|s| s.volumes.get(name).cloned()))
        }
        async fn create_volume(&self, spec: &VolumeSpec) -> Result<(), DockerError> {
            self.with(|s| {
                s.calls.push(format!("create-volume {}", spec.name));
                s.volumes.insert(spec.name.clone(), spec.labels.clone());
            });
            Ok(())
        }
        async fn remove_volume(&self, name: &str) -> Result<(), DockerError> {
            self.with(|s| {
                s.calls.push(format!("remove-volume {name}"));
                s.volumes.remove(name);
            });
            Ok(())
        }
        async fn image_present(&self, reference: &str) -> Result<bool, DockerError> {
            Ok(self.with(|s| s.images.contains(reference)))
        }
        async fn pull_image(&self, reference: &str) -> Result<(), DockerError> {
            self.with(|s| {
                s.calls.push(format!("pull {reference}"));
                s.images.insert(reference.into());
            });
            Ok(())
        }
        async fn container(&self, name: &str) -> Result<Option<ContainerInfo>, DockerError> {
            Ok(self.with(|s| s.containers.get(name).cloned()))
        }
        async fn list_containers(
            &self,
            labels: &[(&str, &str)],
        ) -> Result<Vec<ContainerInfo>, DockerError> {
            Ok(self.with(|s| {
                s.containers
                    .values()
                    .filter(|c| {
                        labels
                            .iter()
                            .all(|(k, v)| c.labels.get(*k).map(String::as_str) == Some(*v))
                    })
                    .cloned()
                    .collect()
            }))
        }
        async fn create_container(&self, spec: &ContainerSpec) -> Result<(), DockerError> {
            let mut labels = spec.labels.clone();
            labels.insert(LABEL_CONFIG_HASH.into(), spec.config_hash());
            labels.insert(LABEL_COMPONENT.into(), spec.component.clone());
            self.with(|s| {
                s.calls.push(format!("create {}", spec.name));
                s.containers.insert(
                    spec.name.clone(),
                    ContainerInfo {
                        name: spec.name.clone(),
                        image: spec.image.clone(),
                        labels,
                        state: RunState::Created,
                        health: Health::None,
                    },
                );
            });
            Ok(())
        }
        async fn start_container(&self, name: &str) -> Result<(), DockerError> {
            self.with(|s| {
                s.calls.push(format!("start {name}"));
                if s.fail_start.contains(name) {
                    return Err(DockerError::Api {
                        op: format!("start {name}"),
                        message: "cannot assign requested address".into(),
                    });
                }
                let health = s
                    .health_on_start
                    .get(name)
                    .cloned()
                    .unwrap_or(Health::Healthy);
                let c = s
                    .containers
                    .get_mut(name)
                    .ok_or_else(|| DockerError::NotFound(name.into()))?;
                c.state = RunState::Running;
                c.health = health;
                Ok(())
            })
        }
        async fn stop_container(&self, name: &str, _t: u32) -> Result<(), DockerError> {
            self.with(|s| {
                s.calls.push(format!("stop {name}"));
                if let Some(c) = s.containers.get_mut(name) {
                    c.state = RunState::Exited(0);
                }
            });
            Ok(())
        }
        async fn remove_container(&self, name: &str) -> Result<(), DockerError> {
            self.with(|s| {
                s.calls.push(format!("remove {name}"));
                s.containers.remove(name);
            });
            Ok(())
        }
        async fn logs_tail(&self, name: &str, _lines: u32) -> Result<String, DockerError> {
            Ok(format!("log of {name}"))
        }
        async fn exec(
            &self,
            container: &str,
            argv: &[String],
        ) -> Result<crate::docker::ExecOutput, DockerError> {
            self.with(|s| {
                s.calls.push(format!("exec {container} {}", argv.join(" ")));
                Ok(s.exec_reply.clone().unwrap_or_default())
            })
        }
    }

    const FAST: ApplyOptions = ApplyOptions {
        poll: Duration::from_millis(1),
        stable_polls: 2,
        timeout_scale: 0.001,
    };

    fn noop(_: &str) {}

    #[tokio::test]
    async fn fresh_install_creates_everything_in_order() {
        let d = FakeDocker::default();
        let s = stack::build(&config("kubeify"), &images());
        let p = plan(&d, &s).await.unwrap();
        assert_eq!(p.create_networks.len(), 2);
        assert_eq!(p.create_volumes.len(), 2);
        assert_eq!(p.pulls.len(), 3);
        assert!(
            p.containers
                .iter()
                .all(|(_, a)| *a == ContainerAction::Create)
        );
        apply(&d, &s, &p, FAST, &noop).await.unwrap();
        let starts: Vec<_> = d
            .calls()
            .into_iter()
            .filter(|c| c.starts_with("start "))
            .collect();
        assert_eq!(
            starts,
            [
                "start kubeify-postgres",
                "start kubeify-server",
                "start kubeify-traefik"
            ]
        );
        let again = plan(&d, &s).await.unwrap();
        assert!(again.is_noop(), "second run is a no-op:\n{again}");
    }

    #[tokio::test]
    async fn upgrade_recreates_only_changed_containers_and_keeps_volumes() {
        let d = FakeDocker::default();
        let s = stack::build(&config("kubeify"), &images());
        let p = plan(&d, &s).await.unwrap();
        apply(&d, &s, &p, FAST, &noop).await.unwrap();
        d.calls();

        let mut imgs = images();
        imgs.server = "ghcr.io/elitaxis/kubeify-server@sha256:ee".into();
        let s2 = stack::build(&config("kubeify"), &imgs);
        let p2 = plan(&d, &s2).await.unwrap();
        assert_eq!(p2.pulls, vec![imgs.server.clone()]);
        // Version label changes nothing here (same config), only the server image.
        let changed: Vec<_> = p2
            .containers
            .iter()
            .filter(|(_, a)| *a != ContainerAction::Keep)
            .collect();
        assert_eq!(
            changed,
            vec![&(
                "kubeify-server".to_owned(),
                ContainerAction::Recreate("new image".into())
            )]
        );
        apply(&d, &s2, &p2, FAST, &noop).await.unwrap();
        let calls = d.calls();
        assert!(!calls.iter().any(|c| c.starts_with("remove-volume")));
        assert!(calls.contains(&"remove kubeify-server".to_owned()));
    }

    /// An upgrade that changes only the server image keeps Traefik, also
    /// with the mesh entrypoint published, as long as the plan keeps the
    /// mesh address (`install::verified_mesh_route`); planning without it
    /// (the unverified fallback) recreates Traefik.
    #[tokio::test]
    async fn a_server_upgrade_keeps_traefik_with_its_mesh_entrypoint() {
        let d = FakeDocker::default();
        let mut cfg = config("kubeify");
        cfg.version = "1.4.5".into();
        cfg.mesh.address = Some("10.213.128.1".into());
        let s = stack::build(&cfg, &images());
        apply(&d, &s, &plan(&d, &s).await.unwrap(), FAST, &noop)
            .await
            .unwrap();
        d.calls();

        let mut imgs = images();
        imgs.server = "ghcr.io/elitaxis/kubeify-server@sha256:ee".into();
        cfg.version = "1.4.6".into();
        let p = plan(&d, &stack::build(&cfg, &imgs)).await.unwrap();
        assert!(
            p.containers
                .contains(&("kubeify-traefik".into(), ContainerAction::Keep)),
            "{p}"
        );
        assert!(
            p.containers.contains(&(
                "kubeify-server".into(),
                ContainerAction::Recreate("new image".into())
            )),
            "{p}"
        );

        let mut unverified = cfg.clone();
        unverified.mesh.address = None;
        let p = plan(&d, &stack::build(&unverified, &imgs)).await.unwrap();
        assert!(
            p.containers.contains(&(
                "kubeify-traefik".into(),
                ContainerAction::Recreate("configuration changed".into())
            )),
            "{p}"
        );
    }

    #[tokio::test]
    async fn stopped_container_is_started_not_recreated() {
        let d = FakeDocker::default();
        let s = stack::build(&config("kubeify"), &images());
        apply(&d, &s, &plan(&d, &s).await.unwrap(), FAST, &noop)
            .await
            .unwrap();
        d.stop_container("kubeify-traefik", 1).await.unwrap();
        let p = plan(&d, &s).await.unwrap();
        assert!(
            p.containers
                .contains(&("kubeify-traefik".into(), ContainerAction::Start))
        );
    }

    #[tokio::test]
    async fn foreign_objects_are_conflicts() {
        let d = FakeDocker::default();
        d.with(|st| {
            st.volumes
                .insert("kubeify-postgres-data".into(), BTreeMap::new());
        });
        let s = stack::build(&config("kubeify"), &images());
        assert!(matches!(plan(&d, &s).await, Err(Error::Conflict(_))));

        let d = FakeDocker::default();
        d.with(|st| {
            st.containers.insert(
                "kubeify-traefik".into(),
                ContainerInfo {
                    name: "kubeify-traefik".into(),
                    image: "nginx".into(),
                    labels: BTreeMap::new(),
                    state: RunState::Running,
                    health: Health::None,
                },
            );
        });
        assert!(matches!(plan(&d, &s).await, Err(Error::Conflict(_))));
    }

    #[tokio::test]
    async fn orphans_of_this_instance_are_removed() {
        let d = FakeDocker::default();
        let s = stack::build(&config("kubeify"), &images());
        apply(&d, &s, &plan(&d, &s).await.unwrap(), FAST, &noop)
            .await
            .unwrap();
        d.with(|st| {
            st.containers.insert(
                "kubeify-old".into(),
                ContainerInfo {
                    name: "kubeify-old".into(),
                    image: "x".into(),
                    labels: BTreeMap::from([
                        (LABEL_INSTANCE.into(), "kubeify".into()),
                        (LABEL_MANAGED.into(), "true".into()),
                    ]),
                    state: RunState::Running,
                    health: Health::None,
                },
            );
        });
        let p = plan(&d, &s).await.unwrap();
        assert_eq!(p.remove_containers, vec!["kubeify-old".to_owned()]);
    }

    /// An upgrade from 1.1: its dashboard container is no longer part of
    /// the stack (the installer removes it once the server serves the
    /// dashboard, `commands::install`).
    #[tokio::test]
    async fn the_old_dashboard_container_is_planned_for_removal() {
        let d = FakeDocker::default();
        let s = stack::build(&config("kubeify"), &images());
        apply(&d, &s, &plan(&d, &s).await.unwrap(), FAST, &noop)
            .await
            .unwrap();
        d.with(|st| {
            st.containers.insert(
                "kubeify-web".into(),
                ContainerInfo {
                    name: "kubeify-web".into(),
                    image: "ghcr.io/elitaxis/kubeify-web@sha256:cc".into(),
                    labels: BTreeMap::from([
                        (LABEL_INSTANCE.into(), "kubeify".into()),
                        (LABEL_MANAGED.into(), "true".into()),
                    ]),
                    state: RunState::Running,
                    health: Health::None,
                },
            );
        });
        let p = plan(&d, &s).await.unwrap();
        assert_eq!(p.remove_containers, vec!["kubeify-web".to_owned()]);
        assert!(p.containers.iter().all(|(n, _)| n != "kubeify-web"));
    }

    #[tokio::test]
    async fn unhealthy_container_fails_with_logs_and_stops_rollout() {
        let d = FakeDocker::default();
        d.with(|st| {
            st.health_on_start
                .insert("kubeify-server".into(), Health::Unhealthy("db down".into()));
        });
        let s = stack::build(&config("kubeify"), &images());
        let err = apply(&d, &s, &plan(&d, &s).await.unwrap(), FAST, &noop)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("db down") && msg.contains("log of kubeify-server"),
            "{msg}"
        );
        assert!(
            d.with(|st| !st.containers.contains_key("kubeify-traefik")),
            "later containers not started"
        );
    }

    #[tokio::test]
    async fn starting_container_times_out() {
        let d = FakeDocker::default();
        d.with(|st| {
            st.health_on_start
                .insert("kubeify-postgres".into(), Health::Starting);
        });
        let s = stack::build(&config("kubeify"), &images());
        let err = apply(&d, &s, &plan(&d, &s).await.unwrap(), FAST, &noop)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not ready after"), "{err}");
    }

    #[tokio::test]
    async fn uninstall_keeps_volumes_unless_asked() {
        let d = FakeDocker::default();
        let s = stack::build(&config("kubeify"), &images());
        apply(&d, &s, &plan(&d, &s).await.unwrap(), FAST, &noop)
            .await
            .unwrap();
        let nets: Vec<String> = s.networks.iter().map(|n| n.name.clone()).collect();
        let vols: Vec<String> = s.volumes.iter().map(|v| v.name.clone()).collect();
        let r = remove_instance(&d, "kubeify", &nets, None).await.unwrap();
        assert_eq!(r.containers.len(), 3);
        assert_eq!(r.networks.len(), 2);
        assert!(r.volumes.is_empty());
        assert_eq!(d.with(|st| st.volumes.len()), 2);
        let r = remove_instance(&d, "kubeify", &nets, Some(&vols))
            .await
            .unwrap();
        assert_eq!(r.volumes.len(), 2);
    }

    #[test]
    fn plan_renders_readably() {
        let p = Plan {
            containers: vec![("a".into(), ContainerAction::Recreate("new image".into()))],
            ..Default::default()
        };
        assert!(
            p.to_string()
                .contains("recreate container a (new image; data volumes are kept)")
        );
    }
}
