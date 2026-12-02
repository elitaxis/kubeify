//! Docker Engine access behind a trait.
//!
//! [`DockerApi`] is the narrow set of Engine API operations the installer
//! needs. [`Engine`] implements it with `bollard`; tests use an in-memory fake
//! (see `reconcile::tests`). The installer never shells out to `docker`.

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;
use bollard::Docker;
use bollard::models::{
    ContainerCreateBody, ContainerStateStatusEnum, EndpointSettings, HealthConfig,
    HealthStatusEnum, HostConfig, HostConfigLogConfig, Ipam, IpamConfig, Mount, MountTypeEnum,
    NetworkConnectRequest, NetworkCreateRequest, NetworkingConfig, PortBinding, RestartPolicy,
    RestartPolicyNameEnum, VolumeCreateRequest,
};
use bollard::query_parameters::{
    CreateContainerOptions, CreateImageOptions, ListContainersOptions, LogsOptions,
    RemoveContainerOptions, RemoveVolumeOptions, StopContainerOptions,
};
use futures::StreamExt;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Label marking every object the installer owns.
pub const LABEL_MANAGED: &str = "dev.kubeify.managed";
/// Label with the install instance (name prefix).
pub const LABEL_INSTANCE: &str = "dev.kubeify.instance";
/// Label with the component name (`postgres`, `server`, `web`, `traefik`).
pub const LABEL_COMPONENT: &str = "dev.kubeify.component";
/// Label with the hash of the container's desired configuration.
pub const LABEL_CONFIG_HASH: &str = "dev.kubeify.config-hash";
/// Label with the Kubeify release version that created the container.
pub const LABEL_VERSION: &str = "dev.kubeify.version";

/// Docker Engine API failures.
#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    /// The object does not exist.
    #[error("{0} not found")]
    NotFound(String),
    /// Anything else the Engine reported.
    #[error("Docker Engine API error during {op}: {message}")]
    Api {
        /// The operation.
        op: String,
        /// Engine message.
        message: String,
    },
}

impl DockerError {
    fn api(op: impl Into<String>, e: impl std::fmt::Display) -> Self {
        Self::Api {
            op: op.into(),
            message: e.to_string(),
        }
    }
}

type DResult<T> = Result<T, DockerError>;

/// Engine identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineInfo {
    /// Engine version (e.g. `29.1.0`).
    pub version: String,
    /// API version.
    pub api_version: String,
}

/// A network to create.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkSpec {
    /// Network name.
    pub name: String,
    /// `internal: true` networks have no route to the outside world.
    pub internal: bool,
    /// Fixed IPv4 subnet (CIDR); `None` lets Docker choose.
    pub subnet: Option<String>,
    /// Labels.
    pub labels: BTreeMap<String, String>,
}

/// An existing network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInfo {
    /// Network name.
    pub name: String,
    /// Whether it is internal.
    pub internal: bool,
    /// Its (first) IPv4 subnet, as Docker reports it.
    pub subnet: Option<String>,
    /// Labels.
    pub labels: BTreeMap<String, String>,
}

/// A named volume to create.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeSpec {
    /// Volume name.
    pub name: String,
    /// Labels.
    pub labels: BTreeMap<String, String>,
}

/// A container mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum MountSpec {
    /// A named volume.
    Volume {
        /// Volume name.
        name: String,
        /// Path in the container.
        target: String,
        /// Mount read-only.
        read_only: bool,
    },
    /// A host directory or file.
    Bind {
        /// Host path.
        source: String,
        /// Path in the container.
        target: String,
        /// Mount read-only.
        read_only: bool,
    },
}

/// A published port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortSpec {
    /// Container port (TCP).
    pub container: u16,
    /// Host port.
    pub host: u16,
    /// Host address (`0.0.0.0`, a specific IP, ...).
    pub host_ip: String,
}

/// Container health check (all durations in seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthSpec {
    /// Exec-form test, e.g. `["CMD", "pg_isready"]`.
    pub test: Vec<String>,
    /// Interval between checks.
    pub interval_s: u32,
    /// Per-check timeout.
    pub timeout_s: u32,
    /// Grace period after start.
    pub start_period_s: u32,
    /// Failures before unhealthy.
    pub retries: u32,
}

/// Everything that defines a container. Its [`ContainerSpec::config_hash`]
/// decides whether an existing container is kept or recreated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerSpec {
    /// Container name.
    pub name: String,
    /// Component name (also a label).
    pub component: String,
    /// Image, always `repository@sha256:...`.
    pub image: String,
    /// Command override.
    pub cmd: Option<Vec<String>>,
    /// Environment (`KEY=value`), kept sorted.
    pub env: Vec<String>,
    /// `uid[:gid]` to run as (image default when `None`).
    pub user: Option<String>,
    /// Networks with DNS aliases; the first is used at creation.
    pub networks: Vec<(String, Vec<String>)>,
    /// Mounts.
    pub mounts: Vec<MountSpec>,
    /// Published ports.
    pub ports: Vec<PortSpec>,
    /// Health check override (`None` keeps the image's `HEALTHCHECK`).
    pub health: Option<HealthSpec>,
    /// Read-only root filesystem.
    pub read_only: bool,
    /// tmpfs mounts (path → options).
    pub tmpfs: BTreeMap<String, String>,
    /// Capabilities to add after dropping all (`None`: keep Docker defaults).
    pub cap_add: Option<Vec<String>>,
    /// Labels (the hash label is added on creation).
    pub labels: BTreeMap<String, String>,
    /// How long to wait for the container to become ready (not hashed).
    #[serde(skip)]
    pub ready_timeout_s: u32,
}

impl ContainerSpec {
    /// Stable hash of the spec. The release-version label is excluded so an
    /// upgrade only recreates containers whose image or settings changed.
    #[must_use]
    pub fn config_hash(&self) -> String {
        let mut hashed = self.clone();
        hashed.labels.remove(LABEL_VERSION);
        // Serialization of these plain structs cannot fail; fall back to the
        // Debug form just in case so the hash is still deterministic.
        let bytes =
            serde_json::to_vec(&hashed).unwrap_or_else(|_| format!("{hashed:?}").into_bytes());
        hex::encode(Sha256::digest(&bytes))
    }
}

/// Container run state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    /// Created, never started.
    Created,
    /// Running.
    Running,
    /// Restarting after a crash.
    Restarting,
    /// Exited with a code.
    Exited(i64),
    /// Anything else (paused, dead, removing).
    Other(String),
}

/// Health as reported by Docker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// No health check configured.
    None,
    /// Within the start period / not yet passed.
    Starting,
    /// Passing.
    Healthy,
    /// Failing; last check output.
    Unhealthy(String),
}

/// An existing container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInfo {
    /// Name (without leading `/`).
    pub name: String,
    /// Image reference it was created from.
    pub image: String,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Run state.
    pub state: RunState,
    /// Health.
    pub health: Health,
}

/// Output of a command run inside a container ([`DockerApi::exec`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    /// Exit code (`-1` if the Engine did not report one).
    pub exit_code: i64,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

/// The Engine operations the installer uses.
#[async_trait]
pub trait DockerApi: Send + Sync {
    /// Engine version (also a liveness check).
    async fn version(&self) -> DResult<EngineInfo>;
    /// Looks up a network.
    async fn network(&self, name: &str) -> DResult<Option<NetworkInfo>>;
    /// Creates a network.
    async fn create_network(&self, spec: &NetworkSpec) -> DResult<()>;
    /// Removes a network.
    async fn remove_network(&self, name: &str) -> DResult<()>;
    /// Looks up a volume's labels.
    async fn volume(&self, name: &str) -> DResult<Option<BTreeMap<String, String>>>;
    /// Creates a volume.
    async fn create_volume(&self, spec: &VolumeSpec) -> DResult<()>;
    /// Removes a volume.
    async fn remove_volume(&self, name: &str) -> DResult<()>;
    /// Whether an image is present locally.
    async fn image_present(&self, reference: &str) -> DResult<bool>;
    /// Pulls `repository@digest`.
    async fn pull_image(&self, reference: &str) -> DResult<()>;
    /// Inspects a container by name.
    async fn container(&self, name: &str) -> DResult<Option<ContainerInfo>>;
    /// Lists containers (running or not) carrying all of `labels`.
    async fn list_containers(&self, labels: &[(&str, &str)]) -> DResult<Vec<ContainerInfo>>;
    /// Creates a container (attached to all its networks), not started.
    async fn create_container(&self, spec: &ContainerSpec) -> DResult<()>;
    /// Starts a container.
    async fn start_container(&self, name: &str) -> DResult<()>;
    /// Stops a container (no error if already stopped).
    async fn stop_container(&self, name: &str, timeout_s: u32) -> DResult<()>;
    /// Removes a container (force).
    async fn remove_container(&self, name: &str) -> DResult<()>;
    /// Last `lines` lines of a container's output.
    async fn logs_tail(&self, name: &str, lines: u32) -> DResult<String>;
    /// Runs `argv` inside a running container (as the container's user,
    /// with its environment) and collects its output.
    async fn exec(&self, container: &str, argv: &[String]) -> DResult<ExecOutput>;
}

/// [`DockerApi`] over the local Docker Engine socket.
#[derive(Debug, Clone)]
pub struct Engine {
    docker: Docker,
}

impl Engine {
    /// Connects using `DOCKER_HOST` or the default local socket.
    pub fn connect() -> DResult<Self> {
        Docker::connect_with_local_defaults()
            .map(|docker| Self { docker })
            .map_err(|e| DockerError::api("connect", e))
    }

    /// The Docker client (workload purge, `crate::workloads`).
    #[must_use]
    pub fn client(&self) -> &Docker {
        &self.docker
    }
}

fn status_code(e: &bollard::errors::Error) -> Option<u16> {
    match e {
        bollard::errors::Error::DockerResponseServerError { status_code, .. } => Some(*status_code),
        _ => None,
    }
}

fn not_found_to_none<T>(r: Result<T, bollard::errors::Error>, op: &str) -> DResult<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if status_code(&e) == Some(404) => Ok(None),
        Err(e) => Err(DockerError::api(op, e)),
    }
}

fn to_map(m: Option<HashMap<String, String>>) -> BTreeMap<String, String> {
    m.unwrap_or_default().into_iter().collect()
}

fn secs_to_ns(s: u32) -> i64 {
    i64::from(s) * 1_000_000_000
}

/// Builds the Engine create body for a spec (public for tests).
#[must_use]
pub fn create_body(spec: &ContainerSpec) -> ContainerCreateBody {
    let mut labels: HashMap<String, String> = spec.labels.clone().into_iter().collect();
    labels.insert(LABEL_CONFIG_HASH.into(), spec.config_hash());
    labels.insert(LABEL_COMPONENT.into(), spec.component.clone());

    let mounts = spec
        .mounts
        .iter()
        .map(|m| match m {
            MountSpec::Volume {
                name,
                target,
                read_only,
            } => Mount {
                typ: Some(MountTypeEnum::VOLUME),
                source: Some(name.clone()),
                target: Some(target.clone()),
                read_only: Some(*read_only),
                ..Default::default()
            },
            MountSpec::Bind {
                source,
                target,
                read_only,
            } => Mount {
                typ: Some(MountTypeEnum::BIND),
                source: Some(source.clone()),
                target: Some(target.clone()),
                read_only: Some(*read_only),
                ..Default::default()
            },
        })
        .collect();

    let port_bindings: HashMap<String, Option<Vec<PortBinding>>> = spec
        .ports
        .iter()
        .map(|p| {
            (
                format!("{}/tcp", p.container),
                Some(vec![PortBinding {
                    host_ip: Some(p.host_ip.clone()),
                    host_port: Some(p.host.to_string()),
                }]),
            )
        })
        .collect();
    let exposed: Vec<String> = spec
        .ports
        .iter()
        .map(|p| format!("{}/tcp", p.container))
        .collect();

    let (cap_drop, cap_add) = match &spec.cap_add {
        Some(add) => (Some(vec!["ALL".to_owned()]), Some(add.clone())),
        None => (None, None),
    };

    let host_config = HostConfig {
        mounts: Some(mounts),
        port_bindings: (!port_bindings.is_empty()).then_some(port_bindings),
        restart_policy: Some(RestartPolicy {
            name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
            maximum_retry_count: None,
        }),
        readonly_rootfs: Some(spec.read_only),
        tmpfs: (!spec.tmpfs.is_empty()).then(|| spec.tmpfs.clone().into_iter().collect()),
        cap_drop,
        cap_add,
        security_opt: Some(vec!["no-new-privileges:true".into()]),
        init: Some(false),
        log_config: Some(HostConfigLogConfig {
            typ: Some("json-file".into()),
            config: Some(HashMap::from([
                ("max-size".into(), "10m".into()),
                ("max-file".into(), "3".into()),
            ])),
        }),
        network_mode: spec.networks.first().map(|(n, _)| n.clone()),
        ..Default::default()
    };

    let networking_config = spec
        .networks
        .first()
        .map(|(net, aliases)| NetworkingConfig {
            endpoints_config: Some(HashMap::from([(
                net.clone(),
                EndpointSettings {
                    aliases: Some(aliases.clone()),
                    ..Default::default()
                },
            )])),
        });

    ContainerCreateBody {
        image: Some(spec.image.clone()),
        cmd: spec.cmd.clone(),
        env: Some(spec.env.clone()),
        user: spec.user.clone(),
        labels: Some(labels),
        exposed_ports: (!exposed.is_empty()).then_some(exposed),
        healthcheck: spec.health.as_ref().map(|h| HealthConfig {
            test: Some(h.test.clone()),
            interval: Some(secs_to_ns(h.interval_s)),
            timeout: Some(secs_to_ns(h.timeout_s)),
            start_period: Some(secs_to_ns(h.start_period_s)),
            start_interval: Some(secs_to_ns(1)),
            retries: Some(i64::from(h.retries)),
        }),
        host_config: Some(host_config),
        networking_config,
        ..Default::default()
    }
}

fn split_digest_ref(reference: &str) -> (String, Option<String>) {
    match reference.split_once('@') {
        Some((repo, digest)) => (repo.to_owned(), Some(digest.to_owned())),
        None => (reference.to_owned(), None),
    }
}

#[async_trait]
impl DockerApi for Engine {
    async fn version(&self) -> DResult<EngineInfo> {
        let v = self
            .docker
            .version()
            .await
            .map_err(|e| DockerError::api("version", e))?;
        Ok(EngineInfo {
            version: v.version.unwrap_or_default(),
            api_version: v.api_version.unwrap_or_default(),
        })
    }

    async fn network(&self, name: &str) -> DResult<Option<NetworkInfo>> {
        let n = not_found_to_none(
            self.docker
                .inspect_network(
                    name,
                    None::<bollard::query_parameters::InspectNetworkOptions>,
                )
                .await,
            "inspect network",
        )?;
        Ok(n.map(|n| NetworkInfo {
            name: n.name.unwrap_or_default(),
            internal: n.internal.unwrap_or(false),
            subnet: n
                .ipam
                .and_then(|ipam| ipam.config)
                .into_iter()
                .flatten()
                .filter_map(|c| c.subnet)
                .find(|s| !s.contains(':')),
            labels: to_map(n.labels),
        }))
    }

    async fn create_network(&self, spec: &NetworkSpec) -> DResult<()> {
        self.docker
            .create_network(NetworkCreateRequest {
                name: spec.name.clone(),
                driver: Some("bridge".into()),
                internal: Some(spec.internal),
                attachable: Some(false),
                labels: Some(spec.labels.clone().into_iter().collect()),
                ipam: spec.subnet.as_ref().map(|subnet| Ipam {
                    config: Some(vec![IpamConfig {
                        subnet: Some(subnet.clone()),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .map(|_| ())
            .map_err(|e| DockerError::api(format!("create network {}", spec.name), e))
    }

    async fn remove_network(&self, name: &str) -> DResult<()> {
        match self.docker.remove_network(name).await {
            Ok(()) => Ok(()),
            Err(e) if status_code(&e) == Some(404) => Ok(()),
            Err(e) => Err(DockerError::api(format!("remove network {name}"), e)),
        }
    }

    async fn volume(&self, name: &str) -> DResult<Option<BTreeMap<String, String>>> {
        let v = not_found_to_none(self.docker.inspect_volume(name).await, "inspect volume")?;
        Ok(v.map(|v| v.labels.into_iter().collect()))
    }

    async fn create_volume(&self, spec: &VolumeSpec) -> DResult<()> {
        self.docker
            .create_volume(VolumeCreateRequest {
                name: Some(spec.name.clone()),
                labels: Some(spec.labels.clone().into_iter().collect()),
                ..Default::default()
            })
            .await
            .map(|_| ())
            .map_err(|e| DockerError::api(format!("create volume {}", spec.name), e))
    }

    async fn remove_volume(&self, name: &str) -> DResult<()> {
        match self
            .docker
            .remove_volume(name, Some(RemoveVolumeOptions { force: false }))
            .await
        {
            Ok(()) => Ok(()),
            Err(e) if status_code(&e) == Some(404) => Ok(()),
            Err(e) => Err(DockerError::api(format!("remove volume {name}"), e)),
        }
    }

    async fn image_present(&self, reference: &str) -> DResult<bool> {
        Ok(
            not_found_to_none(self.docker.inspect_image(reference).await, "inspect image")?
                .is_some(),
        )
    }

    async fn pull_image(&self, reference: &str) -> DResult<()> {
        let (repo, digest) = split_digest_ref(reference);
        let options = CreateImageOptions {
            from_image: Some(repo),
            tag: digest,
            ..Default::default()
        };
        let mut stream = self.docker.create_image(Some(options), None, None);
        while let Some(item) = stream.next().await {
            item.map_err(|e| DockerError::api(format!("pull {reference}"), e))?;
        }
        Ok(())
    }

    async fn container(&self, name: &str) -> DResult<Option<ContainerInfo>> {
        let c = not_found_to_none(
            self.docker
                .inspect_container(
                    name,
                    None::<bollard::query_parameters::InspectContainerOptions>,
                )
                .await,
            "inspect container",
        )?;
        Ok(c.map(|c| {
            let state = c.state.unwrap_or_default();
            let run = match state.status {
                Some(ContainerStateStatusEnum::RUNNING) => RunState::Running,
                Some(ContainerStateStatusEnum::CREATED) => RunState::Created,
                Some(ContainerStateStatusEnum::RESTARTING) => RunState::Restarting,
                Some(ContainerStateStatusEnum::EXITED) => {
                    RunState::Exited(state.exit_code.unwrap_or(-1))
                }
                other => RunState::Other(format!("{other:?}").to_lowercase()),
            };
            let health = match state.health {
                None => Health::None,
                Some(h) => match h.status {
                    Some(HealthStatusEnum::HEALTHY) => Health::Healthy,
                    Some(HealthStatusEnum::STARTING) => Health::Starting,
                    Some(HealthStatusEnum::UNHEALTHY) => Health::Unhealthy(
                        h.log
                            .and_then(|l| l.last().and_then(|r| r.output.clone()))
                            .unwrap_or_default()
                            .trim()
                            .to_owned(),
                    ),
                    _ => Health::None,
                },
            };
            let config = c.config.unwrap_or_default();
            ContainerInfo {
                name: c
                    .name
                    .unwrap_or_default()
                    .trim_start_matches('/')
                    .to_owned(),
                image: config.image.unwrap_or_default(),
                labels: to_map(config.labels),
                state: run,
                health,
            }
        }))
    }

    async fn list_containers(&self, labels: &[(&str, &str)]) -> DResult<Vec<ContainerInfo>> {
        let filters = HashMap::from([(
            "label".to_owned(),
            labels
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>(),
        )]);
        let list = self
            .docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                filters: Some(filters),
                ..Default::default()
            }))
            .await
            .map_err(|e| DockerError::api("list containers", e))?;
        let mut out = Vec::new();
        for summary in list {
            let Some(name) = summary
                .names
                .and_then(|n| n.first().map(|s| s.trim_start_matches('/').to_owned()))
            else {
                continue;
            };
            if let Some(info) = self.container(&name).await? {
                out.push(info);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn create_container(&self, spec: &ContainerSpec) -> DResult<()> {
        let op = format!("create container {}", spec.name);
        self.docker
            .create_container(
                Some(CreateContainerOptions {
                    name: Some(spec.name.clone()),
                    ..Default::default()
                }),
                create_body(spec),
            )
            .await
            .map_err(|e| DockerError::api(&op, e))?;
        for (net, aliases) in spec.networks.iter().skip(1) {
            self.docker
                .connect_network(
                    net,
                    NetworkConnectRequest {
                        container: spec.name.clone(),
                        endpoint_config: Some(EndpointSettings {
                            aliases: Some(aliases.clone()),
                            ..Default::default()
                        }),
                    },
                )
                .await
                .map_err(|e| DockerError::api(format!("connect {} to {net}", spec.name), e))?;
        }
        Ok(())
    }

    async fn start_container(&self, name: &str) -> DResult<()> {
        match self
            .docker
            .start_container(
                name,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(e) if status_code(&e) == Some(304) => Ok(()),
            Err(e) => Err(DockerError::api(format!("start {name}"), e)),
        }
    }

    async fn stop_container(&self, name: &str, timeout_s: u32) -> DResult<()> {
        let t = i32::try_from(timeout_s).unwrap_or(i32::MAX);
        match self
            .docker
            .stop_container(
                name,
                Some(StopContainerOptions {
                    t: Some(t),
                    signal: None,
                }),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(e) if matches!(status_code(&e), Some(304 | 404)) => Ok(()),
            Err(e) => Err(DockerError::api(format!("stop {name}"), e)),
        }
    }

    async fn remove_container(&self, name: &str) -> DResult<()> {
        match self
            .docker
            .remove_container(
                name,
                Some(RemoveContainerOptions {
                    force: true,
                    v: false,
                    link: false,
                }),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(e) if status_code(&e) == Some(404) => Ok(()),
            Err(e) => Err(DockerError::api(format!("remove {name}"), e)),
        }
    }

    async fn logs_tail(&self, name: &str, lines: u32) -> DResult<String> {
        let mut stream = self.docker.logs(
            name,
            Some(LogsOptions {
                stdout: true,
                stderr: true,
                tail: lines.to_string(),
                ..Default::default()
            }),
        );
        let mut out = String::new();
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(c) => out.push_str(&c.to_string()),
                Err(e) => return Err(DockerError::api(format!("logs {name}"), e)),
            }
        }
        Ok(out)
    }

    async fn exec(&self, container: &str, argv: &[String]) -> DResult<ExecOutput> {
        use bollard::container::LogOutput;
        use bollard::exec::{CreateExecOptions, StartExecResults};
        let op = || format!("exec in {container}");
        let created = self
            .docker
            .create_exec(
                container,
                CreateExecOptions {
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    attach_stdin: Some(false),
                    tty: Some(false),
                    cmd: Some(argv.to_vec()),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| DockerError::api(op(), e))?;
        let mut out = ExecOutput::default();
        if let StartExecResults::Attached { mut output, .. } = self
            .docker
            .start_exec(&created.id, None)
            .await
            .map_err(|e| DockerError::api(op(), e))?
        {
            while let Some(chunk) = output.next().await {
                match chunk.map_err(|e| DockerError::api(op(), e))? {
                    LogOutput::StdOut { message } => {
                        out.stdout.push_str(&String::from_utf8_lossy(&message));
                    }
                    LogOutput::StdErr { message } => {
                        out.stderr.push_str(&String::from_utf8_lossy(&message));
                    }
                    _ => {}
                }
            }
        }
        let inspected = self
            .docker
            .inspect_exec(&created.id)
            .await
            .map_err(|e| DockerError::api(op(), e))?;
        out.exit_code = inspected.exit_code.unwrap_or(-1);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ContainerSpec {
        ContainerSpec {
            name: "k-traefik".into(),
            component: "traefik".into(),
            image: "traefik@sha256:00".into(),
            cmd: Some(vec!["--configFile=/etc/traefik/traefik.yml".into()]),
            env: vec![],
            user: Some("65532:65532".into()),
            networks: vec![
                ("k-edge".into(), vec![]),
                ("k-internal".into(), vec!["traefik".into()]),
            ],
            mounts: vec![MountSpec::Bind {
                source: "/etc/kubeify/traefik".into(),
                target: "/etc/traefik".into(),
                read_only: true,
            }],
            ports: vec![PortSpec {
                container: 8443,
                host: 9443,
                host_ip: "0.0.0.0".into(),
            }],
            health: None,
            read_only: true,
            tmpfs: BTreeMap::new(),
            cap_add: Some(vec![]),
            labels: BTreeMap::from([(LABEL_INSTANCE.into(), "k".into())]),
            ready_timeout_s: 10,
        }
    }

    #[test]
    fn hash_changes_with_spec() {
        let a = spec();
        let mut b = spec();
        assert_eq!(a.config_hash(), b.config_hash());
        b.image = "traefik@sha256:01".into();
        assert_ne!(a.config_hash(), b.config_hash());
    }

    #[test]
    fn create_body_is_hardened() {
        let body = create_body(&spec());
        let hc = body.host_config.unwrap();
        assert_eq!(hc.cap_drop, Some(vec!["ALL".to_owned()]));
        assert_eq!(hc.readonly_rootfs, Some(true));
        assert_eq!(
            hc.security_opt,
            Some(vec!["no-new-privileges:true".to_owned()])
        );
        assert_eq!(hc.network_mode.as_deref(), Some("k-edge"));
        let pb = hc.port_bindings.unwrap();
        assert_eq!(
            pb["8443/tcp"].as_ref().unwrap()[0].host_port.as_deref(),
            Some("9443")
        );
        let labels = body.labels.unwrap();
        assert!(labels.contains_key(LABEL_CONFIG_HASH));
        assert_eq!(labels[LABEL_COMPONENT], "traefik");
    }

    #[test]
    fn digest_refs_split() {
        assert_eq!(
            split_digest_ref("ghcr.io/a/b@sha256:ff"),
            ("ghcr.io/a/b".to_owned(), Some("sha256:ff".to_owned()))
        );
        assert_eq!(split_digest_ref("busybox"), ("busybox".to_owned(), None));
    }
}
