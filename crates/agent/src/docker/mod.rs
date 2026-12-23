//! Docker workloads (Phase 3): the agent side of deployments.
//!
//! - [`rollout`]: health-gated, zero-downtime rollouts of one resource's
//!   replicas (pull, pre-deploy hook, new replicas, health gate, traffic
//!   switch, post-deploy hook, drain).
//! - [`edge`]: the per-server edge router (`kubeify-edge`, Traefik with
//!   the file provider) that owns published host ports and switches their
//!   traffic between replicas.
//! - [`probe`]: health probes (HTTP/TCP from the `kubeify-probe` helper on
//!   the environment network, commands inside the replica).
//! - [`ops`]: status, stop, remove and image housekeeping.
//! - [`reload`]: file mounts replaced in place in running containers (a
//!   database's renewed TLS certificate) and a reload command run in them.
//!
//! The agent only touches Docker objects labelled `kubeify.managed=true`
//! (see `kubeify_core::deploy::naming`); everything is found by label, so
//! the agent keeps no state of its own apart from the edge routes and file
//! mounts under its state directory.

pub mod build;
pub(crate) mod build_context;
pub mod channel;
pub mod edge;
pub mod engine_http;
pub mod files;
pub(crate) mod github_runner;
pub mod image_index;
pub mod jobs;
pub mod logs;
pub mod ops;
pub mod probe;
pub mod registry;
pub mod reload;
pub mod rollout;
pub mod vulnscan;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use bollard::Docker;
use bollard::models::ExecConfig;
use bollard::query_parameters::ListContainersOptions;
use futures::StreamExt;
use kubeify_core::deploy::build::Scrubber;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;

/// A failed Docker operation: a stable code for the control plane and a
/// message safe to show (never secret values).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct RuntimeError {
    /// Stable code (e.g. `health_check_failed`).
    pub code: &'static str,
    /// What happened.
    pub message: String,
}

impl RuntimeError {
    /// A new error.
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Wraps a Docker API error.
    #[must_use]
    pub fn docker(code: &'static str, what: &str, e: &bollard::errors::Error) -> Self {
        Self::new(code, format!("{what}: {}", docker_message(e)))
    }
}

/// The message of a Docker API error without request details.
#[must_use]
pub fn docker_message(e: &bollard::errors::Error) -> String {
    match e {
        bollard::errors::Error::DockerResponseServerError { message, .. } => message.clone(),
        other => other.to_string(),
    }
}

/// HTTP status of a Docker API error, if it was an API answer.
#[must_use]
pub fn docker_status(e: &bollard::errors::Error) -> Option<u16> {
    match e {
        bollard::errors::Error::DockerResponseServerError { status_code, .. } => Some(*status_code),
        _ => None,
    }
}

/// Where command output goes (progress and log lines for the control
/// plane).
pub trait Report: Send + Sync {
    /// A progress update; `message` is JSON `{"stage": ..., "detail": ...}`.
    fn progress(&self, percent: Option<u32>, message: String);
    /// One output line.
    fn log(&self, stream: pb::log_chunk::Stream, line: &str);
    /// The command started a write that must finish even when it is
    /// cancelled or times out (a restore writing its target): the command
    /// wrapper stops dropping it after the cleanup grace.
    fn write_started(&self) {}
}

/// Reports a stage change.
pub fn stage(report: &dyn Report, percent: u32, stage: &str, detail: &str) {
    report.progress(
        Some(percent),
        serde_json::json!({"stage": stage, "detail": detail}).to_string(),
    );
    report.log(
        pb::log_chunk::Stream::System,
        &format!("[{stage}] {detail}"),
    );
}

/// Replaces every secret value in `line` with `[redacted]` (multi-line
/// values line by line; see [`Scrubber`]). Prefer building one
/// [`Scrubber`] for many lines.
#[must_use]
pub fn mask(line: &str, secrets: &[String]) -> String {
    Scrubber::new(secrets).scrub(line)
}

/// The scrubber for a workload's secret values: secret environment
/// variables and secret files (whole and line by line, so a key file a
/// hook prints line by line is masked too).
#[must_use]
pub fn workload_scrubber(w: &pb::Workload, extra: impl IntoIterator<Item = String>) -> Scrubber {
    Scrubber::new(
        w.secret_env
            .iter()
            .filter_map(|k| w.env.get(k).cloned())
            .chain(
                w.files
                    .iter()
                    .filter(|f| f.secret)
                    .map(|f| String::from_utf8_lossy(&f.content).into_owned()),
            )
            .chain(extra),
    )
}

/// Request timeout of [`shared_client`] (callers wanting less use
/// `Docker::with_timeout` on their clone).
pub const CLIENT_TIMEOUT_SECS: u64 = 300;

/// One Docker Engine client per socket for the whole agent. A bollard
/// client pools its connections, so sharing it saves a new connection (and
/// client) per call; a restarted Engine is reached again on the next
/// request. A missing socket is not remembered: the next call tries again.
/// Where a Docker socket setting points: `tcp://host:port` (tests), or a
/// Unix socket given as a path or as `unix:///path`. Every connection and
/// existence check goes through this one reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerEndpoint<'a> {
    /// `tcp://<addr>`.
    Tcp(&'a str),
    /// The socket's path (`unix://` stripped).
    Unix(&'a str),
}

/// Reads a Docker socket setting ([`DockerEndpoint`]).
#[must_use]
pub fn docker_endpoint(socket: &str) -> DockerEndpoint<'_> {
    if let Some(addr) = socket.strip_prefix("tcp://") {
        DockerEndpoint::Tcp(addr)
    } else {
        DockerEndpoint::Unix(socket.strip_prefix("unix://").unwrap_or(socket))
    }
}

/// Whether the Docker socket a setting names may be connected to: a Unix
/// socket that exists, or any TCP address (tests).
#[must_use]
pub fn docker_socket_present(socket: &str) -> bool {
    match docker_endpoint(socket) {
        DockerEndpoint::Tcp(_) => true,
        DockerEndpoint::Unix(path) => std::path::Path::new(path).exists(),
    }
}

pub fn shared_client(socket: &str) -> Result<Docker, bollard::errors::Error> {
    static CLIENTS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, Docker>>> =
        std::sync::LazyLock::new(Default::default);
    if let Some(d) = CLIENTS.lock().ok().and_then(|c| c.get(socket).cloned()) {
        return Ok(d);
    }
    let docker = match docker_endpoint(socket) {
        DockerEndpoint::Tcp(addr) => {
            Docker::connect_with_http(addr, CLIENT_TIMEOUT_SECS, bollard::API_DEFAULT_VERSION)?
        }
        DockerEndpoint::Unix(path) => {
            Docker::connect_with_unix(path, CLIENT_TIMEOUT_SECS, bollard::API_DEFAULT_VERSION)?
        }
    };
    if let Ok(mut c) = CLIENTS.lock() {
        c.entry(socket.to_owned()).or_insert_with(|| docker.clone());
    }
    Ok(docker)
}

/// Where the Docker Engine looks for per-registry CA certificates.
pub const DEFAULT_DOCKER_CERTS_DIR: &str = "/etc/docker/certs.d";

/// The Docker runtime of this server.
#[derive(Debug, Clone)]
pub struct Runtime {
    socket: String,
    state_dir: PathBuf,
    certs_dir: PathBuf,
}

impl Runtime {
    /// A runtime using the Docker socket and the agent's state directory.
    #[must_use]
    pub fn new(socket: impl Into<String>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            state_dir: state_dir.into(),
            certs_dir: PathBuf::from(DEFAULT_DOCKER_CERTS_DIR),
        }
    }

    /// Uses another `certs.d` directory (tests run the Engine in a
    /// container that mounts it).
    #[must_use]
    pub fn with_certs_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.certs_dir = dir.into();
        self
    }

    /// The agent's state directory.
    #[must_use]
    pub fn state_dir(&self) -> &std::path::Path {
        &self.state_dir
    }

    /// The Docker Engine's socket (`/var/run/docker.sock`, `unix://…`, or
    /// `tcp://…` in tests).
    #[must_use]
    pub fn socket(&self) -> &str {
        &self.socket
    }

    /// The Docker Engine client (a Unix socket; `tcp://` only for tests
    /// against a throwaway Engine), shared by the whole agent: see
    /// [`shared_client`].
    pub fn client(&self) -> Result<Docker, RuntimeError> {
        shared_client(&self.socket)
            .map_err(|e| RuntimeError::docker("docker_unavailable", "cannot reach Docker", &e))
    }

    /// Makes the Docker Engine trust `ca_pem` for `registry` (`host:port`)
    /// by writing `<certs.d>/<registry>/ca.crt` (unchanged files are left
    /// alone).
    pub fn trust_registry(&self, registry: &str, ca_pem: &[u8]) -> Result<(), RuntimeError> {
        use std::os::unix::fs::DirBuilderExt;
        let ok = !registry.is_empty()
            && registry.len() <= 255
            && registry.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
            })
            && !registry.starts_with('.');
        if !ok || ca_pem.is_empty() {
            return Err(RuntimeError::new("invalid_command", "registry trust"));
        }
        let io =
            |e: std::io::Error| RuntimeError::new("registry_trust_failed", format!("certs.d: {e}"));
        let dir = self.certs_dir.join(registry);
        let file = dir.join("ca.crt");
        if std::fs::read(&file).is_ok_and(|cur| cur == ca_pem) {
            return Ok(());
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dir)
            .map_err(io)?;
        let tmp = dir.join(".ca.crt.tmp");
        std::fs::write(&tmp, ca_pem).map_err(io)?;
        std::fs::rename(&tmp, &file).map_err(io)
    }

    /// File mounts of containers (root-only; contents of secret files).
    #[must_use]
    pub fn files_dir(&self) -> PathBuf {
        self.state_dir.join("files")
    }

    /// Edge router routes.
    #[must_use]
    pub fn edge_dir(&self) -> PathBuf {
        self.state_dir.join("edge")
    }
}

/// Label filter for `list_containers`.
#[must_use]
pub fn label_filter(labels: &[(&str, &str)]) -> HashMap<String, Vec<String>> {
    let mut v = vec![format!("{}=true", naming::LABEL_MANAGED)];
    v.extend(labels.iter().map(|(k, val)| format!("{k}={val}")));
    HashMap::from([("label".to_owned(), v)])
}

/// Managed containers matching labels (all states).
pub async fn list_managed(
    docker: &Docker,
    labels: &[(&str, &str)],
) -> Result<Vec<bollard::models::ContainerSummary>, RuntimeError> {
    docker
        .list_containers(Some(ListContainersOptions {
            all: true,
            filters: Some(label_filter(labels)),
            ..Default::default()
        }))
        .await
        .map_err(|e| RuntimeError::docker("docker_failed", "listing containers", &e))
}

/// The container's name without Docker's leading `/`.
#[must_use]
pub fn summary_name(c: &bollard::models::ContainerSummary) -> String {
    c.names
        .as_ref()
        .and_then(|n| n.first())
        .map(|n| n.trim_start_matches('/').to_owned())
        .unwrap_or_default()
}

/// Output of a command run with `docker exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    /// Exit status (`-1` when unknown).
    pub exit_code: i64,
    /// Combined stdout and stderr (the first [`EXEC_OUTPUT_LIMIT`] bytes,
    /// or the limit given to [`exec_capped`]).
    pub output: String,
    /// The command printed more than the limit (`output` is cut there).
    pub truncated: bool,
}

/// How much of a command's output [`exec`] keeps.
pub const EXEC_OUTPUT_LIMIT: usize = 16 * 1024;

/// Appends `chunk` to `buf` up to `limit` bytes in all. Returns whether
/// anything was cut.
fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], limit: usize) -> bool {
    let room = limit.saturating_sub(buf.len());
    buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
    chunk.len() > room
}

/// Runs a command in a running container and waits (bounded by
/// `timeout`).
pub async fn exec(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    timeout: Duration,
) -> Result<ExecOutput, RuntimeError> {
    exec_as(docker, container, cmd, None, timeout).await
}

/// [`exec`] keeping up to `limit` bytes of output (a whole API response
/// rather than a log tail).
pub async fn exec_capped(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    timeout: Duration,
    limit: usize,
) -> Result<ExecOutput, RuntimeError> {
    exec_inner(docker, container, cmd, None, timeout, limit).await
}

/// [`exec`] as `user` (`None`: the container's user).
pub async fn exec_as(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    user: Option<&str>,
    timeout: Duration,
) -> Result<ExecOutput, RuntimeError> {
    exec_inner(docker, container, cmd, user, timeout, EXEC_OUTPUT_LIMIT).await
}

async fn exec_inner(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    user: Option<&str>,
    timeout: Duration,
    limit: usize,
) -> Result<ExecOutput, RuntimeError> {
    let work = async {
        let created = docker
            .create_exec(
                container,
                ExecConfig {
                    cmd: Some(cmd),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    user: user.map(str::to_owned),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| RuntimeError::docker("exec_failed", "exec", &e))?;
        let mut output = Vec::new();
        let mut truncated = false;
        if let bollard::exec::StartExecResults::Attached {
            output: mut out, ..
        } = docker
            .start_exec(&created.id, None)
            .await
            .map_err(|e| RuntimeError::docker("exec_failed", "exec", &e))?
        {
            // Read to the end (the exit code is known only then), keeping
            // the first `limit` bytes.
            while let Some(chunk) = out.next().await {
                let Ok(chunk) = chunk else { break };
                truncated |= append_capped(&mut output, &chunk.into_bytes(), limit);
            }
        }
        let inspect = docker
            .inspect_exec(&created.id)
            .await
            .map_err(|e| RuntimeError::docker("exec_failed", "exec", &e))?;
        Ok(ExecOutput {
            exit_code: inspect.exit_code.unwrap_or(-1),
            output: String::from_utf8_lossy(&output).into_owned(),
            truncated,
        })
    };
    tokio::time::timeout(timeout, work)
        .await
        .unwrap_or_else(|_| {
            Err(RuntimeError::new(
                "exec_timeout",
                format!("timed out after {} s", timeout.as_secs()),
            ))
        })
}

/// [`pull`], first making the Engine trust the registry's CA when the
/// credentials carry one (the managed registry).
pub async fn pull_trusted(
    rt: &Runtime,
    docker: &Docker,
    image: &str,
    auth: Option<&pb::RegistryAuth>,
    report: &dyn Report,
) -> Result<pb::DockerPulledImage, RuntimeError> {
    if let Some(a) = auth.filter(|a| !a.ca_pem.is_empty()) {
        rt.trust_registry(&a.server, &a.ca_pem)?;
    }
    pull(docker, image, auth, report).await
}

/// Pulls `image` (skipped when present locally and pinned) and returns
/// the pinned reference and image ID.
pub async fn pull(
    docker: &Docker,
    image: &str,
    auth: Option<&pb::RegistryAuth>,
    report: &dyn Report,
) -> Result<pb::DockerPulledImage, RuntimeError> {
    let parsed = kubeify_core::validate::ImageRef::parse(image)
        .map_err(|e| RuntimeError::new("invalid_image", e.to_string()))?;
    let present = docker.inspect_image(image).await.ok();
    if present.is_none() || !parsed.is_pinned() {
        let creds = auth
            .filter(|a| !a.username.is_empty() || !a.registry_token.is_empty())
            .map(|a| {
                if a.registry_token.is_empty() {
                    bollard::auth::DockerCredentials {
                        username: Some(a.username.clone()),
                        password: Some(a.password.clone()),
                        serveraddress: Some(a.server.clone()),
                        ..Default::default()
                    }
                } else {
                    bollard::auth::DockerCredentials {
                        registrytoken: Some(a.registry_token.clone()),
                        serveraddress: Some(a.server.clone()),
                        ..Default::default()
                    }
                }
            });
        let opts = bollard::query_parameters::CreateImageOptions {
            from_image: Some(image.to_owned()),
            ..Default::default()
        };
        let mut stream = docker.create_image(Some(opts), None, creds);
        let mut last = String::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(info) => {
                    if let Some(status) = info.status
                        && status != last
                        && (status.starts_with("Digest")
                            || status.starts_with("Status")
                            || status.contains("complete"))
                    {
                        report.log(pb::log_chunk::Stream::System, &status);
                        last = status;
                    }
                }
                Err(e) => {
                    return Err(RuntimeError::docker(
                        "image_pull_failed",
                        &format!("pulling {image}"),
                        &e,
                    ));
                }
            }
        }
    }
    let inspect = docker
        .inspect_image(image)
        .await
        .map_err(|e| RuntimeError::docker("image_pull_failed", "inspecting the image", &e))?;
    // Pulled by digest: that digest (an image can carry several repository
    // digests, e.g. its index's and its platform manifest's).
    let digest = parsed
        .digest()
        .cloned()
        .or_else(|| {
            inspect
                .repo_digests
                .unwrap_or_default()
                .into_iter()
                .filter_map(|d| {
                    let r = kubeify_core::validate::ImageRef::parse(&d).ok()?;
                    (r.name() == parsed.name())
                        .then(|| r.digest().cloned())
                        .flatten()
                })
                .next()
        })
        .ok_or_else(|| {
            RuntimeError::new(
                "image_digest_unknown",
                format!("The image registry didn’t report the exact version of {image}."),
            )
        })?;
    Ok(pb::DockerPulledImage {
        pinned: parsed.with_digest(digest).to_string(),
        image_id: inspect.id.unwrap_or_default(),
    })
}

/// Creates the Docker networks a command will attach containers to
/// (environment, compose-stack and build networks) ahead of it, so the host
/// firewall can classify their bridges before anything runs on them.
/// Returns whether the command uses such networks; `Err` when a build's
/// network cannot be created (the build must not run on a bridge the
/// firewall has not classified: it fails closed).
pub async fn prepare_networks(rt: &Runtime, kind: &pb::command::Kind) -> Result<bool, String> {
    use pb::command::Kind;
    let docker = match rt.client() {
        Ok(d) => d,
        // A build must not start without its classified network.
        Err(e) if matches!(kind, Kind::BuildImage(_)) => {
            return Err(format!(
                "cannot reach Docker to prepare the build network: {e}"
            ));
        }
        Err(_) => return Ok(false),
    };
    let workload = match kind {
        Kind::DockerRollout(r) => r.workload.as_ref(),
        Kind::DockerRunJob(j) => j.workload.as_ref(),
        Kind::BuildImage(b) => {
            // The managed registry (it has a CA bundle) is on the mesh:
            // the build network may reach it on its port, nothing else.
            if let Some(port) = b
                .registry
                .as_ref()
                .filter(|r| !r.ca_pem.is_empty())
                .and_then(|r| r.address.rsplit_once(':'))
                .and_then(|(_, p)| p.parse::<u16>().ok())
            {
                let _ = std::fs::write(
                    rt.state_dir().join(crate::firewall::REGISTRY_PORT_FILE),
                    port.to_string(),
                );
            }
            // Each org builds on its own network (untrusted builds on the
            // org's separate untrusted one).
            // An uploaded context's own daemon (n88) runs there too: the
            // network its build derives (`Builder::for_upload`).
            let org = uuid::Uuid::parse_str(&b.org_id).ok();
            let untrusted = b.untrusted || b.context.is_some();
            return if ensure_build_network(&docker, org, untrusted).await {
                Ok(true)
            } else {
                Err("cannot create the build network".to_owned())
            };
        }
        // Git lookups run in a helper container on the system build
        // network (no org, no user code).
        Kind::GitResolve(_) => return Ok(ensure_build_network(&docker, None, false).await),
        // Detection reads the checkout and runs `railpack prepare` (no
        // build, no user code) in a helper container of no org.
        Kind::SourceDetect(_) => return Ok(ensure_build_network(&docker, None, false).await),
        _ => None,
    };
    let Some(w) = workload.filter(|w| !w.host_network && !w.network.is_empty()) else {
        return Ok(false);
    };
    let mut labels = rollout::base_labels(w);
    labels.remove(naming::LABEL_RESOURCE);
    labels.remove(naming::LABEL_RESOURCE_SLUG);
    let mut ok = ensure_network(&docker, &w.network, labels.clone())
        .await
        .is_ok();
    for n in &w.extra_networks {
        let mut l = labels.clone();
        l.insert(naming::LABEL_RESOURCE.to_owned(), w.resource_id.clone());
        ok &= ensure_network(&docker, &n.name, l).await.is_ok();
    }
    Ok(ok)
}

/// The bridge an untrusted build (a fork's pull request, or an uploaded
/// context, n88) runs on: its network's ID and driver options, for the
/// firewall's positive confirmation (`Manager::build_bridge_ready`).
/// `Ok(None)` for other commands and trusted builds.
///
/// # Errors
/// Docker is unreachable or the network is missing (fail closed).
pub async fn untrusted_build_bridge(
    rt: &Runtime,
    kind: &pb::command::Kind,
) -> Result<Option<(String, HashMap<String, String>)>, String> {
    let pb::command::Kind::BuildImage(b) = kind else {
        return Ok(None);
    };
    if !(b.untrusted || b.context.is_some()) {
        return Ok(None);
    }
    let org =
        uuid::Uuid::parse_str(&b.org_id).map_err(|_| "the build names no valid org".to_owned())?;
    let name = naming::untrusted_build_network(org);
    let docker = rt.client().map_err(|e| e.to_string())?;
    let n = docker
        .inspect_network(
            &name,
            None::<bollard::query_parameters::InspectNetworkOptions>,
        )
        .await
        .map_err(|e| format!("cannot inspect the build network {name}: {e}"))?;
    let id =
        n.id.ok_or_else(|| format!("the build network {name} has no ID"))?;
    Ok(Some((id, n.options.unwrap_or_default())))
}

/// Ensures a build network exists: the org's own (`kubeify-build-<org>`)
/// or, for helpers of no org, the system build network. Labelled, so the
/// host firewall treats every one of them as a build network.
async fn ensure_build_network(docker: &Docker, org: Option<uuid::Uuid>, untrusted: bool) -> bool {
    let mut labels = HashMap::from([
        (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
        (
            naming::LABEL_ROLE.to_owned(),
            naming::ROLE_BUILDKIT.to_owned(),
        ),
    ]);
    let name = match org {
        Some(o) if untrusted => {
            labels.insert(naming::LABEL_BUILD_ORG.to_owned(), o.to_string());
            labels.insert(
                naming::LABEL_BUILD_TRUST.to_owned(),
                naming::BUILD_TRUST_UNTRUSTED.to_owned(),
            );
            naming::untrusted_build_network(o)
        }
        Some(o) => {
            labels.insert(naming::LABEL_BUILD_ORG.to_owned(), o.to_string());
            naming::build_network(o)
        }
        None => naming::SYSTEM_BUILD_NETWORK.to_owned(),
    };
    ensure_network(docker, &name, labels).await.is_ok()
}

/// Ensures a user-defined bridge network exists.
pub async fn ensure_network(
    docker: &Docker,
    name: &str,
    labels: HashMap<String, String>,
) -> Result<(), RuntimeError> {
    if docker
        .inspect_network(
            name,
            None::<bollard::query_parameters::InspectNetworkOptions>,
        )
        .await
        .is_ok()
    {
        return Ok(());
    }
    match docker
        .create_network(bollard::models::NetworkCreateRequest {
            name: name.to_owned(),
            driver: Some("bridge".to_owned()),
            labels: Some(labels),
            ..Default::default()
        })
        .await
    {
        Ok(_) => Ok(()),
        // Created concurrently.
        Err(e) if docker_status(&e) == Some(409) => Ok(()),
        Err(e) => Err(RuntimeError::docker(
            "network_failed",
            &format!("creating network {name}"),
            &e,
        )),
    }
}

/// Connects a container to a network (no-op if already connected).
pub async fn connect(
    docker: &Docker,
    network: &str,
    container: &str,
    aliases: Option<Vec<String>>,
) -> Result<(), RuntimeError> {
    match docker
        .connect_network(
            network,
            bollard::models::NetworkConnectRequest {
                container: container.to_owned(),
                endpoint_config: Some(bollard::models::EndpointSettings {
                    aliases,
                    ..Default::default()
                }),
            },
        )
        .await
    {
        Ok(()) => Ok(()),
        Err(e)
            if docker_status(&e) == Some(403) || docker_message(&e).contains("already exists") =>
        {
            Ok(())
        }
        Err(e) => Err(RuntimeError::docker(
            "network_failed",
            &format!("connecting {container} to {network}"),
            &e,
        )),
    }
}

/// Disconnects a container from a network (no-op if not connected).
pub async fn disconnect(
    docker: &Docker,
    network: &str,
    container: &str,
) -> Result<(), RuntimeError> {
    match docker
        .disconnect_network(
            network,
            bollard::models::NetworkDisconnectRequest {
                container: container.to_owned(),
                force: Some(true),
            },
        )
        .await
    {
        Ok(()) => Ok(()),
        Err(e) if matches!(docker_status(&e), Some(404 | 403)) => Ok(()),
        Err(e) => Err(RuntimeError::docker(
            "network_failed",
            &format!("disconnecting {container} from {network}"),
            &e,
        )),
    }
}

/// Stops (gracefully, `grace`) and removes a container; missing is fine.
pub async fn stop_and_remove(docker: &Docker, name: &str, grace: u32) -> Result<(), RuntimeError> {
    match docker
        .stop_container(
            name,
            Some(bollard::query_parameters::StopContainerOptions {
                t: Some(i32::try_from(grace).unwrap_or(i32::MAX)),
                signal: None,
            }),
        )
        .await
    {
        Ok(()) => {}
        Err(e) if matches!(docker_status(&e), Some(304 | 404)) => {}
        Err(e) => {
            return Err(RuntimeError::docker(
                "container_stop_failed",
                &format!("stopping {name}"),
                &e,
            ));
        }
    }
    match docker
        .remove_container(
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
        Err(e) if matches!(docker_status(&e), Some(404 | 409)) => Ok(()),
        Err(e) => Err(RuntimeError::docker(
            "container_remove_failed",
            &format!("removing {name}"),
            &e,
        )),
    }
}

/// Last `lines` log lines of a container (both streams).
pub async fn tail_logs(docker: &Docker, name: &str, lines: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut stream = docker.logs(
        name,
        Some(bollard::query_parameters::LogsOptions {
            stdout: true,
            stderr: true,
            tail: lines.to_string(),
            ..Default::default()
        }),
    );
    while let Some(Ok(chunk)) = stream.next().await {
        for l in String::from_utf8_lossy(&chunk.into_bytes()).lines() {
            out.push(l.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round 5 (C6): a socket set as a path or as `unix://<path>` is the
    /// same socket for every connection and existence check.
    #[test]
    fn docker_sockets_read_the_same_in_both_spellings() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("docker.sock");
        std::fs::write(&sock, b"").unwrap();
        let plain = sock.display().to_string();
        let uri = format!("unix://{plain}");
        assert_eq!(docker_endpoint(&plain), DockerEndpoint::Unix(&plain));
        assert_eq!(docker_endpoint(&uri), DockerEndpoint::Unix(&plain));
        assert!(docker_socket_present(&plain));
        assert!(docker_socket_present(&uri));
        let gone = format!("unix://{}", dir.path().join("none.sock").display());
        assert!(!docker_socket_present(&gone));
        assert_eq!(
            docker_endpoint("tcp://127.0.0.1:2375"),
            DockerEndpoint::Tcp("127.0.0.1:2375")
        );
        assert!(docker_socket_present("tcp://127.0.0.1:2375"));
    }

    /// Docker delivers exec output in chunks of up to ~32 KiB: a response
    /// spread over several chunks is kept whole up to the limit, and cut
    /// exactly at it (2026-12-13: the second chunk of a 50 KB Traefik
    /// router listing was dropped and the edge never confirmed a change).
    #[test]
    fn exec_output_keeps_every_chunk_up_to_the_limit() {
        let chunks = [vec![b'a'; 32 * 1024], vec![b'b'; 18 * 1024]];
        let mut buf = Vec::new();
        let mut truncated = false;
        for c in &chunks {
            truncated |= append_capped(&mut buf, c, 1024 * 1024);
        }
        assert!(!truncated);
        assert_eq!(buf, chunks.concat());

        let mut buf = Vec::new();
        let mut truncated = false;
        for c in &chunks {
            truncated |= append_capped(&mut buf, c, EXEC_OUTPUT_LIMIT);
        }
        assert!(truncated);
        assert_eq!(buf.len(), EXEC_OUTPUT_LIMIT);

        // Exactly the limit is not a cut; one byte more is.
        let mut buf = Vec::new();
        assert!(!append_capped(&mut buf, b"abcd", 4));
        assert!(append_capped(&mut buf, b"e", 4));
        assert_eq!(buf, b"abcd");
    }

    #[test]
    fn workload_scrubber_masks_env_files_and_extra_values() {
        let w = pb::Workload {
            env: [
                ("TOKEN".to_owned(), "tok-123456".to_owned()),
                ("PLAIN".to_owned(), "visible-value".to_owned()),
            ]
            .into_iter()
            .collect(),
            secret_env: vec!["TOKEN".to_owned()],
            files: vec![pb::FileSpec {
                path: "/run/key.pem".to_owned(),
                content:
                    b"-----BEGIN KEY-----\nAAAAsecretline1\nBBBBsecretline2\n-----END KEY-----\n"
                        .to_vec(),
                secret: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let s = workload_scrubber(&w, Some("registry-pass".to_owned()));
        assert_eq!(
            s.scrub("[pre_deploy] tok-123456 visible-value registry-pass"),
            "[pre_deploy] [redacted] visible-value [redacted]"
        );
        // A hook printing the key file line by line.
        assert_eq!(
            s.scrub("[pre_deploy] AAAAsecretline1"),
            "[pre_deploy] [redacted]"
        );
        assert_eq!(s.scrub("BBBBsecretline2"), "[redacted]");
    }

    #[test]
    fn masking_and_filters() {
        let secrets = vec!["hunter22".to_owned(), "abc".to_owned()];
        assert_eq!(
            mask("password=hunter22 short=abc", &secrets),
            "password=[redacted] short=abc",
            "values shorter than 4 bytes are not masked (too noisy)"
        );
        let f = label_filter(&[("kubeify.resource", "x")]);
        assert_eq!(
            f["label"],
            vec![
                "kubeify.managed=true".to_owned(),
                "kubeify.resource=x".to_owned()
            ]
        );
    }
}
