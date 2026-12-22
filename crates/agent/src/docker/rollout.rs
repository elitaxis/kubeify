//! Health-gated, zero-downtime rollouts.
//!
//! ```text
//!  pull ─▶ pre-deploy hook ─▶ [stop-first only: stop old]
//!       ─▶ start new replicas (unique names only)
//!       ─▶ health gate (all new replicas)  ── fail ─▶ remove new, old keep serving
//!       ─▶ switch: new replicas join the service aliases; edge routes → new
//!       ─▶ post-deploy hook                ── fail ─▶ switch back, remove new
//!       ─▶ drain: old replicas leave the edge, wait drain_seconds, stop gracefully
//! ```
//!
//! - New replicas start on the environment network under their unique
//!   container name only; the service alias (the resource slug) is added
//!   after they pass the health gate (disconnect + reconnect with aliases),
//!   so other resources never resolve an unready replica.
//! - Published ports go through the edge router: its backend set changes
//!   atomically and old replicas are only stopped after it applied the
//!   change and `drain_seconds` passed.
//! - Cancellation is honoured until traffic switched; after that the
//!   rollout completes (stopping half-way would leave mixed releases).
//! - Without `recreate` (scale, start), healthy replicas of the same
//!   release and configuration are kept and only the difference is
//!   started or stopped.
//! - Stop-first (the old replicas stop before the new ones start) only for
//!   databases (`stop_first`: one server per data volume) and host-network
//!   replicas (they hold the host's ports); every other replacement is a
//!   surge: all new replicas pass the health gate before any old one stops.
//! - Replicas without a health check also wait (at most
//!   [`super::probe::READINESS_WAIT`]) for the port traffic reaches them on
//!   before the switch.
//! - Progress is reported as structured JSON ([`Progress`]): the stage,
//!   the strategy and old/new replica counts.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use bollard::Docker;
use bollard::models::{
    ContainerCreateBody, EndpointSettings, HealthConfig, HostConfig, HostConfigLogConfig, Mount,
    MountTypeEnum, NetworkingConfig, RestartPolicy, RestartPolicyNameEnum,
};
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use tokio_util::sync::CancellationToken;

use super::edge::{self, ResourceRoutes, Route};
use super::{Report, Runtime, RuntimeError};
use kubeify_core::deploy::build::Scrubber;

/// A replica found on the server.
#[derive(Debug, Clone)]
struct Existing {
    name: String,
    deployment: String,
    config_hash: String,
    replica: u32,
    running: bool,
}

/// Masks secret values in everything reported (hook output, the log
/// tails of failed replicas, progress).
pub(crate) struct Masked<'a> {
    pub(crate) inner: &'a dyn Report,
    pub(crate) scrub: Scrubber,
}

impl Report for Masked<'_> {
    fn progress(&self, percent: Option<u32>, message: String) {
        self.inner.progress(percent, self.scrub.scrub(&message));
    }
    fn log(&self, stream: pb::log_chunk::Stream, line: &str) {
        self.inner.log(stream, &self.scrub.scrub_cow(line));
    }
}

fn now_ts() -> prost_types::Timestamp {
    let now = time::OffsetDateTime::now_utc();
    prost_types::Timestamp {
        seconds: now.unix_timestamp(),
        nanos: i32::try_from(now.nanosecond()).unwrap_or(0),
    }
}

struct Stages(Vec<pb::RolloutStage>);

impl Stages {
    fn begin(&mut self, name: &str) {
        self.0.push(pb::RolloutStage {
            name: name.to_owned(),
            started_at: Some(now_ts()),
            finished_at: None,
            ok: false,
            message: String::new(),
        });
    }
    fn end(&mut self, ok: bool, message: &str) {
        if let Some(s) = self.0.last_mut() {
            s.finished_at = Some(now_ts());
            s.ok = ok;
            s.message = message.to_owned();
        }
    }
}

/// How a rollout replaces the running replicas, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strategy {
    /// New replicas start and pass the health gate before traffic moves
    /// and the old ones stop.
    Rolling,
    /// The old replicas stop first: one-click databases (`stop_first`, one
    /// server per data volume).
    StopFirstData,
    /// The old replicas stop first: host-network replicas hold the host's
    /// ports, so two cannot run at once.
    StopFirstHostNetwork,
}

impl Strategy {
    pub(crate) fn of(w: &pb::Workload) -> Self {
        if w.stop_first {
            Self::StopFirstData
        } else if w.host_network {
            Self::StopFirstHostNetwork
        } else {
            Self::Rolling
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Rolling => "rolling",
            Self::StopFirstData | Self::StopFirstHostNetwork => "stop_first",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Rolling => "",
            Self::StopFirstData => "database",
            Self::StopFirstHostNetwork => "host_network",
        }
    }
}

/// Structured rollout progress: every stage change is reported as
/// `{"stage", "detail", "rollout": {strategy, reason, component, old_total,
/// old_serving, new_total, new_healthy}}` (the control plane shows it live;
/// older control planes read `stage` and `detail` only).
struct Progress<'a> {
    report: &'a dyn Report,
    strategy: Strategy,
    component: String,
    old_total: usize,
    old_serving: usize,
    new_total: usize,
    new_healthy: usize,
}

impl Progress<'_> {
    fn json(&self, stage: &str, detail: &str) -> String {
        serde_json::json!({
            "stage": stage,
            "detail": detail,
            "rollout": {
                "strategy": self.strategy.name(),
                "reason": self.strategy.reason(),
                "component": self.component,
                "old_total": self.old_total,
                "old_serving": self.old_serving,
                "new_total": self.new_total,
                "new_healthy": self.new_healthy,
            },
        })
        .to_string()
    }

    /// A stage change (progress and a log line, like [`stage`]).
    fn stage(&self, percent: u32, stage: &str, detail: &str) {
        self.report
            .progress(Some(percent), self.json(stage, detail));
        self.report.log(
            pb::log_chunk::Stream::System,
            &format!("[{stage}] {detail}"),
        );
    }

    /// Updated counts within a stage (progress only).
    fn update(&self, percent: u32, stage: &str, detail: &str) {
        self.report
            .progress(Some(percent), self.json(stage, detail));
    }
}

/// Base labels of a workload's objects.
pub(crate) fn base_labels(w: &pb::Workload) -> HashMap<String, String> {
    HashMap::from([
        (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
        (naming::LABEL_ORG.to_owned(), w.org_id.clone()),
        (naming::LABEL_PROJECT.to_owned(), w.project_id.clone()),
        (
            naming::LABEL_ENVIRONMENT.to_owned(),
            w.environment_id.clone(),
        ),
        (naming::LABEL_RESOURCE.to_owned(), w.resource_id.clone()),
        (
            naming::LABEL_RESOURCE_SLUG.to_owned(),
            w.resource_slug.clone(),
        ),
    ])
    .into_iter()
    .chain(
        (!w.component.is_empty())
            .then(|| (naming::LABEL_COMPONENT.to_owned(), w.component.clone())),
    )
    .collect()
}

fn generation() -> String {
    let mut b = [0_u8; 4];
    if getrandom::fill(&mut b).is_err() {
        let n = time::OffsetDateTime::now_utc().unix_timestamp_nanos();
        b = (n as u32).to_le_bytes();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn existing(
    docker: &Docker,
    resource: &str,
    component: &str,
) -> Result<Vec<Existing>, RuntimeError> {
    let list = super::list_managed(
        docker,
        &[
            (naming::LABEL_RESOURCE, resource),
            (naming::LABEL_ROLE, naming::ROLE_REPLICA),
        ],
    )
    .await?;
    Ok(list
        .into_iter()
        // Compose services are rolled out one at a time: only this
        // component's replicas (none for single-workload resources).
        .filter(|c| {
            c.labels
                .as_ref()
                .and_then(|l| l.get(naming::LABEL_COMPONENT))
                .map_or("", String::as_str)
                == component
        })
        .map(|c| {
            let labels = c.labels.clone().unwrap_or_default();
            Existing {
                name: super::summary_name(&c),
                deployment: labels
                    .get(naming::LABEL_DEPLOYMENT)
                    .cloned()
                    .unwrap_or_default(),
                config_hash: labels
                    .get(naming::LABEL_CONFIG_HASH)
                    .cloned()
                    .unwrap_or_default(),
                replica: labels
                    .get(naming::LABEL_REPLICA)
                    .and_then(|r| r.parse().ok())
                    .unwrap_or(0),
                running: c.state == Some(bollard::models::ContainerSummaryStateEnum::RUNNING),
            }
        })
        .collect())
}

/// The agent's own check of host path mounts, after resolving symbolic
/// links on this host: `/proc`, `/sys` and `/dev` (where `/proc/1/root` is
/// the host's whole filesystem) and container runtime sockets are never
/// mounted, whatever the control plane sent. A path that does not exist
/// yet is checked as written (Docker refuses missing bind sources).
pub(crate) fn check_host_mounts(w: &pb::Workload) -> Result<(), RuntimeError> {
    for m in &w.host_mounts {
        let resolved = std::fs::canonicalize(&m.host_path)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| m.host_path.clone());
        for p in [m.host_path.as_str(), resolved.as_str()] {
            if kubeify_core::deploy::policy::forbidden_host_path(p) {
                return Err(RuntimeError::new(
                    "host_path_forbidden",
                    format!(
                        "Kubeify can’t use {} ({p}) because it’s under /proc, /sys or /dev.",
                        m.host_path
                    ),
                ));
            }
        }
        // The socket rule is the control plane's to waive, except through a
        // link: a path that only resolves to a runtime socket is refused.
        if !kubeify_core::deploy::policy::exposes_runtime_socket(&m.host_path)
            && kubeify_core::deploy::policy::exposes_runtime_socket(&resolved)
        {
            return Err(RuntimeError::new(
                "host_path_forbidden",
                format!(
                    "{} points to {resolved}, which would let the app control how the server runs other apps.",
                    m.host_path
                ),
            ));
        }
    }
    Ok(())
}

/// Writes file mounts for a container under the agent's state directory
/// (directory 0700, files with their own mode and owner) and returns the
/// bind mounts.
pub(crate) fn write_files(
    files_dir: &Path,
    container: &str,
    w: &pb::Workload,
) -> Result<Vec<Mount>, RuntimeError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let io = |e: std::io::Error| {
        RuntimeError::new(
            "files_failed",
            format!("Kubeify couldn’t make the files available in the app. Details: {e}"),
        )
    };
    let mut entries: Vec<(String, Vec<u8>, u32, u32, u32)> = w
        .files
        .iter()
        .map(|f| (f.path.clone(), f.content.clone(), f.mode, f.uid, f.gid))
        .collect();
    if w.secret_env_as_files {
        // Readable only by the user the container runs as: a numeric
        // `user` (`1000`, `1000:1000`) owns them; a named user cannot be
        // resolved outside the image, so its files stay root's (the image
        // must run as root, or use a numeric user).
        let (uid, gid) = numeric_user(&w.user).unwrap_or((0, 0));
        for name in &w.secret_env {
            if let Some(v) = w.env.get(name) {
                entries.push((
                    format!("/run/secrets/{name}"),
                    v.clone().into_bytes(),
                    0o400,
                    uid,
                    gid,
                ));
            }
        }
    }
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let dir = files_dir.join(container);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(io)?;
    let mut mounts = Vec::new();
    // Which file backs which mount path (`<index>\t<path>` lines): a live
    // file replacement (`super::reload`) finds the host file by it.
    let manifest: String = entries
        .iter()
        .enumerate()
        .map(|(i, e)| format!("{i}\t{}\n", e.0))
        .collect();
    let mf = dir.join(super::reload::MANIFEST);
    std::fs::write(&mf, manifest).map_err(io)?;
    std::fs::set_permissions(&mf, std::fs::Permissions::from_mode(0o600)).map_err(io)?;
    for (i, (path, content, mode, uid, gid)) in entries.into_iter().enumerate() {
        let src = dir.join(i.to_string());
        std::fs::write(&src, &content).map_err(io)?;
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(mode & 0o777))
            .map_err(io)?;
        // Only root can give files away; an unprivileged agent (tests)
        // keeps its own owner.
        if let Err(e) = std::os::unix::fs::chown(&src, Some(uid), Some(gid))
            && e.kind() != std::io::ErrorKind::PermissionDenied
        {
            return Err(io(e));
        }
        mounts.push(Mount {
            target: Some(path),
            source: Some(src.to_string_lossy().into_owned()),
            typ: Some(MountTypeEnum::BIND),
            read_only: Some(true),
            ..Default::default()
        });
    }
    Ok(mounts)
}

/// `uid` or `uid:gid` (numbers only) from a container `user`; the group is
/// 0 when only a uid is given (what Docker uses for a uid without a
/// passwd entry). `None` for names (`app`, `app:app`, `1000:staff`) and
/// the default (empty).
pub(crate) fn numeric_user(user: &str) -> Option<(u32, u32)> {
    let user = user.trim();
    if user.is_empty() {
        return None;
    }
    let (u, g) = user.split_once(':').unwrap_or((user, ""));
    let uid = u.parse::<u32>().ok()?;
    let gid = if g.is_empty() {
        0
    } else {
        g.parse::<u32>().ok()?
    };
    Some((uid, gid))
}

/// Removes a container's file mounts.
pub fn remove_files(files_dir: &Path, container: &str) {
    let _ = std::fs::remove_dir_all(files_dir.join(container));
}

fn restart_policy(name: &str) -> RestartPolicy {
    let (name, retries) = match name {
        "no" => (RestartPolicyNameEnum::NO, None),
        "always" => (RestartPolicyNameEnum::ALWAYS, None),
        "on-failure" => (RestartPolicyNameEnum::ON_FAILURE, Some(10)),
        _ => (RestartPolicyNameEnum::UNLESS_STOPPED, None),
    };
    RestartPolicy {
        name: Some(name),
        maximum_retry_count: retries,
    }
}

fn secs_ns(s: u32) -> i64 {
    i64::from(s) * 1_000_000_000
}

/// The container definition of a replica (or, with `hook`, a one-off hook
/// container running `hook` instead of the workload's command).
pub(crate) fn container_body(
    w: &pb::Workload,
    name: &str,
    replica: u32,
    generation: &str,
    mounts: Vec<Mount>,
    hook: Option<&pb::HookSpec>,
) -> ContainerCreateBody {
    let mut env: Vec<String> = w
        .env
        .iter()
        .filter(|(k, _)| !(w.secret_env_as_files && w.secret_env.contains(k)))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if w.secret_env_as_files {
        for k in &w.secret_env {
            env.push(format!("{k}_FILE=/run/secrets/{k}"));
        }
    }
    env.push(format!("KUBEIFY_DEPLOYMENT_ID={}", w.deployment_id));
    env.sort();
    let mut labels: HashMap<String, String> = w.labels.clone().into_iter().collect();
    labels.extend(base_labels(w));
    labels.insert(naming::LABEL_DEPLOYMENT.to_owned(), w.deployment_id.clone());
    labels.insert(naming::LABEL_CONFIG_HASH.to_owned(), w.config_hash.clone());
    labels.insert(naming::LABEL_GENERATION.to_owned(), generation.to_owned());
    labels.insert(naming::LABEL_REPLICA.to_owned(), replica.to_string());
    labels.insert(
        naming::LABEL_ROLE.to_owned(),
        if hook.is_some() {
            naming::ROLE_HOOK
        } else {
            naming::ROLE_REPLICA
        }
        .to_owned(),
    );
    let mut all_mounts: Vec<Mount> = w
        .volumes
        .iter()
        .map(|v| Mount {
            target: Some(v.path.clone()),
            source: Some(v.name.clone()),
            typ: Some(MountTypeEnum::VOLUME),
            read_only: Some(v.read_only),
            ..Default::default()
        })
        .collect();
    all_mounts.extend(w.host_mounts.iter().map(|m| Mount {
        target: Some(m.path.clone()),
        source: Some(m.host_path.clone()),
        typ: Some(MountTypeEnum::BIND),
        read_only: Some(m.read_only),
        ..Default::default()
    }));
    all_mounts.extend(mounts);
    let healthcheck = w
        .health_check
        .as_ref()
        .filter(|h| h.kind == "command" && hook.is_none())
        .map(|h| HealthConfig {
            test: Some(
                std::iter::once("CMD".to_owned())
                    .chain(h.command.iter().cloned())
                    .collect(),
            ),
            interval: Some(secs_ns(h.interval_seconds.max(1))),
            timeout: Some(secs_ns(h.timeout_seconds.max(1))),
            retries: Some(i64::from(h.retries.max(1))),
            start_period: Some(secs_ns(h.start_period_seconds)),
            start_interval: None,
        });
    let (cmd, entrypoint) = match hook {
        Some(h) => (Some(h.command.clone()), None),
        None => (
            w.has_command.then(|| w.command.clone()),
            w.has_entrypoint.then(|| w.entrypoint.clone()),
        ),
    };
    let (network_mode, networking_config) = if w.host_network {
        (Some("host".to_owned()), None)
    } else {
        (
            Some(w.network.clone()),
            Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(
                    w.network.clone(),
                    EndpointSettings {
                        aliases: Some(vec![name.to_owned()]),
                        ..Default::default()
                    },
                )])),
            }),
        )
    };
    ContainerCreateBody {
        image: Some(w.image.clone()),
        cmd,
        entrypoint: entrypoint.map(|e| if e.is_empty() { vec![String::new()] } else { e }),
        env: Some(env),
        user: (!w.user.is_empty()).then(|| w.user.clone()),
        working_dir: (!w.working_dir.is_empty()).then(|| w.working_dir.clone()),
        hostname: (!w.host_network).then(|| name.chars().take(63).collect()),
        labels: Some(labels),
        exposed_ports: Some(
            w.ports
                .iter()
                .map(|p| format!("{}/{}", p.container_port, p.protocol))
                .collect(),
        ),
        healthcheck,
        stop_timeout: Some(i64::from(w.stop_grace_seconds.max(1))),
        host_config: Some(HostConfig {
            // No setuid/file-capability escalation inside the container
            // (Kubernetes mode: allowPrivilegeEscalation: false). Images
            // that drop privileges at start (gosu, su-exec) still can.
            // A privileged container is root on the host anyway, and
            // tools inside it (sudo) may rely on setuid.
            security_opt: (!w.privileged).then(|| vec!["no-new-privileges:true".to_owned()]),
            pids_limit: Some(i64::from(if w.pids_limit > 0 {
                w.pids_limit
            } else {
                kubeify_core::deploy::spec::DEFAULT_PIDS_LIMIT
            })),
            memory: (w.memory_bytes > 0).then(|| i64::try_from(w.memory_bytes).unwrap_or(i64::MAX)),
            nano_cpus: (w.cpu_millicores > 0).then(|| i64::from(w.cpu_millicores) * 1_000_000),
            restart_policy: Some(if hook.is_some() {
                restart_policy("no")
            } else {
                restart_policy(&w.restart_policy)
            }),
            mounts: Some(all_mounts),
            privileged: Some(w.privileged),
            cap_add: (!w.cap_add.is_empty()).then(|| w.cap_add.clone()),
            cap_drop: (!w.cap_drop.is_empty()).then(|| w.cap_drop.clone()),
            readonly_rootfs: w.read_only.then_some(true),
            init: w.init.then_some(true),
            network_mode,
            log_config: Some(HostConfigLogConfig {
                typ: Some("json-file".into()),
                config: Some(HashMap::from([
                    ("max-size".to_owned(), "10m".to_owned()),
                    ("max-file".to_owned(), "3".to_owned()),
                ])),
            }),
            ..Default::default()
        }),
        networking_config,
        ..Default::default()
    }
}

async fn create_and_start(
    docker: &Docker,
    rt: &Runtime,
    w: &pb::Workload,
    name: &str,
    replica: u32,
    gen_id: &str,
    hook: Option<&pb::HookSpec>,
) -> Result<(), RuntimeError> {
    check_host_mounts(w)?;
    let mounts = write_files(&rt.files_dir(), name, w)?;
    let body = container_body(w, name, replica, gen_id, mounts, hook);
    docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(name.to_owned()),
                platform: String::new(),
            }),
            body,
        )
        .await
        .map_err(|e| {
            RuntimeError::docker("container_create_failed", &format!("Creating {name}"), &e)
        })?;
    // A compose service also joins its stack's network (as itself; the
    // service name is added at the traffic switch).
    if !w.host_network {
        for n in &w.extra_networks {
            super::connect(docker, &n.name, name, Some(vec![name.to_owned()])).await?;
        }
    }
    docker
        .start_container(
            name,
            None::<bollard::query_parameters::StartContainerOptions>,
        )
        .await
        .map_err(|e| {
            RuntimeError::docker("container_start_failed", &format!("Starting {name}"), &e)
        })
}

/// What a rollout does after setting up the probe helper.
#[derive(Debug)]
enum ProbeSetup {
    /// The helper runs: probes as configured.
    Ready,
    /// An explicit HTTP or TCP health check cannot run without it.
    Fatal(RuntimeError),
    /// Only the implicit readiness wait needed it: gate on the container
    /// running instead (the warning goes to the deploy log).
    LivenessOnly(String),
}

fn probe_setup_outcome(explicit: bool, setup: Result<(), RuntimeError>) -> ProbeSetup {
    match setup {
        Ok(()) => ProbeSetup::Ready,
        Err(e) if explicit => ProbeSetup::Fatal(e),
        Err(e) => ProbeSetup::LivenessOnly(format!(
            "[health] Warning: The connection check couldn’t start. Kubeify will switch as soon as the new copies are running. Set a health check to wait until they’re ready. Details: {}",
            e.message
        )),
    }
}

async fn discard(docker: &Docker, rt: &Runtime, names: &[String], grace: u32) {
    for n in names {
        if let Err(e) = super::stop_and_remove(docker, n, grace).await {
            tracing::warn!(container = %n, error = %e, "cannot remove a container");
        }
        remove_files(&rt.files_dir(), n);
    }
}

/// Runs a pre/post-deploy hook as a one-off container; output is reported
/// (masked) and a non-zero exit fails it.
async fn run_hook(
    docker: &Docker,
    rt: &Runtime,
    w: &pb::Workload,
    which: &str,
    hook: &pb::HookSpec,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let code = if which == "pre_deploy" {
        "pre_deploy_failed"
    } else {
        "post_deploy_failed"
    };
    let short: String = {
        let hex: Vec<char> = w.deployment_id.chars().filter(|c| *c != '-').collect();
        hex[hex.len().saturating_sub(8)..].iter().collect()
    };
    let name = format!(
        "{}-{short}-{}",
        naming::workload_prefix(&w.resource_slug, &w.component),
        which.replace('_', "")
    );
    // A leftover from an interrupted attempt.
    discard(docker, rt, std::slice::from_ref(&name), 1).await;
    create_and_start(docker, rt, w, &name, 0, "hook", Some(hook)).await?;
    let timeout = Duration::from_secs(u64::from(hook.timeout_seconds.clamp(1, 3600)));
    let mut waiter = docker.wait_container(
        &name,
        None::<bollard::query_parameters::WaitContainerOptions>,
    );
    let outcome = tokio::select! {
        r = futures::StreamExt::next(&mut waiter) => match r {
            Some(Ok(resp)) => Ok(resp.status_code),
            // bollard reports non-zero exits as an error carrying the code.
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => Ok(code),
            Some(Err(e)) => Err(RuntimeError::docker(code, &format!("{which} hook"), &e)),
            None => Err(RuntimeError::new(code, format!("The {which} command didn’t report a result."))),
        },
        () = tokio::time::sleep(timeout) => Err(RuntimeError::new(code, format!("The {which} command ran for more than {} seconds.", timeout.as_secs()))),
        () = cancel.cancelled() => Err(RuntimeError::new("cancelled", "cancelled")),
    };
    for line in super::tail_logs(docker, &name, 200).await {
        report.log(pb::log_chunk::Stream::Stdout, &format!("[{which}] {line}"));
    }
    discard(docker, rt, std::slice::from_ref(&name), 1).await;
    match outcome? {
        0 => Ok(()),
        status => Err(RuntimeError::new(
            code,
            format!("The {which} command finished with an error (code {status})."),
        )),
    }
}

/// Points the service aliases at `containers` (adds them; the old replicas
/// keep theirs until they stop).
async fn join_aliases(
    docker: &Docker,
    w: &pb::Workload,
    containers: &[String],
) -> Result<(), RuntimeError> {
    if w.host_network {
        return Ok(());
    }
    for c in containers {
        super::disconnect(docker, &w.network, c).await?;
        let mut aliases = w.aliases.clone();
        aliases.push(c.clone());
        super::connect(docker, &w.network, c, Some(aliases)).await?;
        for n in &w.extra_networks {
            super::disconnect(docker, &n.name, c).await?;
            let mut aliases = n.aliases.clone();
            aliases.push(c.clone());
            super::connect(docker, &n.name, c, Some(aliases)).await?;
        }
    }
    Ok(())
}

fn routes(w: &pb::Workload, backends: Vec<String>) -> ResourceRoutes {
    ResourceRoutes {
        resource_id: naming::route_key(&w.resource_id, &w.component),
        network: w.network.clone(),
        ports: w
            .ports
            .iter()
            .filter(|p| p.host_port > 0)
            .map(|p| Route {
                host_port: u16::try_from(p.host_port).unwrap_or(0),
                protocol: p.protocol.clone(),
                container_port: u16::try_from(p.container_port).unwrap_or(0),
            })
            .collect(),
        backends,
    }
}

async fn statuses(docker: &Docker, resource: &str) -> Vec<pb::ContainerStatus> {
    super::ops::container_statuses(docker, &[resource.to_owned()], false)
        .await
        .unwrap_or_default()
}

/// Runs a rollout. Errors carry the partial result (`kept_previous`,
/// stages).
pub async fn rollout(
    rt: &Runtime,
    cmd: &pb::DockerRollout,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::DockerRolloutResult, (RuntimeError, pb::DockerRolloutResult)> {
    let Some(w) = cmd.workload.as_ref() else {
        return Err((
            RuntimeError::new("invalid_command", "There’s no app to update."),
            pb::DockerRolloutResult::default(),
        ));
    };
    let edge_settings = cmd.edge.clone().unwrap_or_default();
    let scrub = super::workload_scrubber(
        w,
        cmd.registry_auth
            .iter()
            .flat_map(|a| [a.password.clone(), a.registry_token.clone()]),
    );
    let report = Masked {
        inner: report,
        scrub,
    };
    let mut stages = Stages(Vec::new());
    let fail = |e: RuntimeError, kept: bool, stages: Stages| {
        (
            e,
            pb::DockerRolloutResult {
                containers: Vec::new(),
                kept_previous: kept,
                stages: stages.0,
            },
        )
    };
    let docker = match rt.client() {
        Ok(d) => d,
        Err(e) => return Err(fail(e, true, stages)),
    };

    // Network and volumes.
    if !w.host_network {
        let mut labels = base_labels(w);
        labels.remove(naming::LABEL_RESOURCE);
        labels.remove(naming::LABEL_RESOURCE_SLUG);
        if let Err(e) = super::ensure_network(&docker, &w.network, labels.clone()).await {
            return Err(fail(e, true, stages));
        }
        for n in &w.extra_networks {
            let mut labels = labels.clone();
            labels.insert(naming::LABEL_RESOURCE.to_owned(), w.resource_id.clone());
            if let Err(e) = super::ensure_network(&docker, &n.name, labels).await {
                return Err(fail(e, true, stages));
            }
        }
    }
    for v in &w.volumes {
        let mut labels: HashMap<String, String> = v.labels.clone().into_iter().collect();
        labels.insert(naming::LABEL_MANAGED.to_owned(), "true".to_owned());
        if let Err(e) = docker
            .create_volume(bollard::models::VolumeCreateRequest {
                name: Some(v.name.clone()),
                labels: Some(labels),
                ..Default::default()
            })
            .await
        {
            return Err(fail(
                RuntimeError::docker("volume_failed", &format!("Storage volume {}", v.name), &e),
                true,
                stages,
            ));
        }
    }

    // What exists.
    let current = match existing(&docker, &w.resource_id, &w.component).await {
        Ok(c) => c,
        Err(e) => return Err(fail(e, true, stages)),
    };
    let target = w.replicas as usize;
    let (mut keep, mut old): (Vec<Existing>, Vec<Existing>) = current.into_iter().partition(|c| {
        !cmd.recreate
            && c.running
            && c.deployment == w.deployment_id
            && c.config_hash == w.config_hash
    });
    keep.sort_by_key(|c| c.replica);
    if keep.len() > target {
        old.extend(keep.split_off(target));
    }
    let needed = target - keep.len();
    let old_running = old.iter().any(|c| c.running) || !keep.is_empty();
    let mut progress = Progress {
        report: &report,
        strategy: Strategy::of(w),
        component: w.component.clone(),
        old_total: old.len() + keep.len(),
        old_serving: old.iter().filter(|c| c.running).count() + keep.len(),
        new_total: needed,
        new_healthy: 0,
    };

    // Pull.
    progress.stage(10, "pull", &format!("Downloading {}", w.image));
    stages.begin("pull");
    // Scaling a compose service that was removed to zero pulls nothing.
    if w.replicas > 0
        && let Err(e) =
            super::pull_trusted(rt, &docker, &w.image, cmd.registry_auth.as_ref(), &report).await
    {
        stages.end(false, &e.message);
        return Err(fail(e, true, stages));
    }
    stages.end(true, "");

    if cancel.is_cancelled() {
        return Err(fail(
            RuntimeError::new("cancelled", "cancelled"),
            true,
            stages,
        ));
    }

    // Pre-deploy hook.
    if cmd.run_hooks
        && let Some(hook) = w.pre_deploy.as_ref().filter(|h| !h.command.is_empty())
    {
        progress.stage(25, "pre_deploy", "Running the command before deploy");
        stages.begin("pre_deploy");
        if let Err(e) = run_hook(&docker, rt, w, "pre_deploy", hook, &report, cancel).await {
            stages.end(false, &e.message);
            return Err(fail(e, old_running, stages));
        }
        stages.end(true, "");
    }

    // Start new replicas.
    let gen_id = generation();
    let first_index = keep.iter().map(|c| c.replica + 1).max().unwrap_or(0);
    let mut new_names = Vec::new();
    let mut implicit = super::probe::implicit_check(w);
    let explicit_probe = w
        .health_check
        .as_ref()
        .is_some_and(|h| h.kind == "http" || h.kind == "tcp");
    if needed > 0 && !w.host_network && (explicit_probe || implicit.is_some()) {
        let setup =
            super::probe::ensure_probe(&docker, &edge_settings.probe_image, &w.network).await;
        match probe_setup_outcome(explicit_probe, setup) {
            ProbeSetup::Ready => {}
            ProbeSetup::Fatal(e) => return Err(fail(e, old_running, stages)),
            // The implicit readiness wait is optional (Sol R2 #7): without
            // the helper the replicas are gated on running, like a
            // workload without a port.
            ProbeSetup::LivenessOnly(warning) => {
                report.log(pb::log_chunk::Stream::System, &warning);
                implicit = None;
            }
        }
    }
    if progress.strategy != Strategy::Rolling && needed > 0 && !old.is_empty() {
        // One host-network replica: the old one has to go first (it holds
        // the host ports). Databases (`stop_first`) never run two server
        // processes on one data volume.
        let why = if progress.strategy == Strategy::StopFirstData {
            "only one database server can use each storage volume"
        } else {
            "the current copies use the server’s network ports directly"
        };
        progress.stage(
            35,
            "stop_old",
            &format!(
                "Stopping the old copies first ({}) because {why}",
                old.len()
            ),
        );
        stages.begin("stop_old");
        // Every old replica must be confirmed stopped before a new one
        // starts (Sol R1 #4): a stop Docker failed while the process lives
        // on would put two servers on one data volume.
        let mut stops = Vec::with_capacity(old.len());
        for c in &old {
            let stopped = super::stop_and_remove(&docker, &c.name, w.stop_grace_seconds).await;
            let state = liveness(&docker, &c.name).await;
            if matches!(state, Liveness::Gone | Liveness::Stopped) {
                remove_files(&rt.files_dir(), &c.name);
            }
            stops.push(StopCheck {
                name: c.name.clone(),
                error: stopped.err().map(|e| e.message),
                state,
            });
        }
        if let Err((e, still_serving)) = stop_first_verdict(&stops) {
            stages.end(false, &e.message);
            report.log(pb::log_chunk::Stream::System, &e.message);
            return Err(fail(e, still_serving || !keep.is_empty(), stages));
        }
        old.clear();
        progress.old_serving = keep.len();
        stages.end(true, "");
    }
    progress.stage(40, "start", &format!("Starting new copies ({needed})"));
    stages.begin("start");
    for i in 0..needed {
        let idx = first_index + u32::try_from(i).unwrap_or(0);
        let name = naming::replica_container(
            &naming::workload_prefix(&w.resource_slug, &w.component),
            &gen_id,
            idx,
        );
        if let Err(e) = create_and_start(&docker, rt, w, &name, idx, &gen_id, None).await {
            new_names.push(name);
            stages.end(false, &e.message);
            for l in
                super::tail_logs(&docker, new_names.last().map_or("", String::as_str), 50).await
            {
                report.log(pb::log_chunk::Stream::Stderr, &l);
            }
            discard(&docker, rt, &new_names, 1).await;
            return Err(fail(e, old_running, stages));
        }
        new_names.push(name);
    }
    stages.end(true, "");

    // Health gate: every new replica, reported as each one passes; the
    // first failure ends the gate.
    if !new_names.is_empty() {
        progress.stage(
            55,
            "health",
            &format!(
                "Waiting for the new copies to pass their health checks (0/{})",
                new_names.len()
            ),
        );
        stages.begin("health");
        let mut checks: futures::stream::FuturesUnordered<_> = new_names
            .iter()
            .map(|n| {
                let docker = docker.clone();
                let implicit = implicit.clone();
                async move {
                    let mut r = super::probe::wait_healthy(
                        &docker,
                        n,
                        w.health_check.as_ref(),
                        w.host_network,
                        cancel,
                    )
                    .await
                    .map(|()| true);
                    // No health check: wait for the port traffic reaches
                    // (bounded; an app listening elsewhere switches anyway).
                    if let (Ok(_), Some(check)) = (&r, implicit.as_ref()) {
                        r = super::probe::wait_listening(
                            &docker,
                            n,
                            check,
                            super::probe::READINESS_WAIT,
                            cancel,
                        )
                        .await;
                    }
                    (n.clone(), r)
                }
            })
            .collect();
        let mut failed: Option<(String, String)> = None;
        while let Some((name, r)) = futures::StreamExt::next(&mut checks).await {
            match r {
                Ok(listening) => {
                    if !listening && let Some(check) = implicit.as_ref() {
                        report.log(
                            pb::log_chunk::Stream::System,
                            &format!(
                                "[health] {name} is running but didn’t accept connections on port {} within {} seconds. Kubeify will switch anyway. Set a health check to wait until it’s ready.",
                                check.port,
                                super::probe::READINESS_WAIT.as_secs()
                            ),
                        );
                    }
                    progress.new_healthy += 1;
                    progress.update(
                        55,
                        "health",
                        &format!(
                            "{name} passed its health check ({}/{})",
                            progress.new_healthy,
                            new_names.len()
                        ),
                    );
                }
                Err(why) => {
                    failed = Some((name, why));
                    break;
                }
            }
        }
        drop(checks);
        if let Some((name, why)) = failed {
            report.log(
                pb::log_chunk::Stream::System,
                &format!(
                    "[health] {name}: {}. Last log lines:",
                    why.trim_end().trim_end_matches('.')
                ),
            );
            for l in super::tail_logs(&docker, &name, 50).await {
                report.log(pb::log_chunk::Stream::Stderr, &l);
            }
            stages.end(false, &why);
            discard(&docker, rt, &new_names, 1).await;
            let (code, msg) = if cancel.is_cancelled() {
                ("cancelled", "cancelled".to_owned())
            } else {
                (
                    "health_check_failed",
                    format!("{name} didn’t pass its health check. Details: {why}"),
                )
            };
            return Err(fail(RuntimeError::new(code, msg), old_running, stages));
        }
        stages.end(true, "");
    }
    if cancel.is_cancelled() {
        discard(&docker, rt, &new_names, 1).await;
        return Err(fail(
            RuntimeError::new("cancelled", "cancelled"),
            old_running,
            stages,
        ));
    }

    // Switch traffic (point of no return for cancellation).
    progress.stage(70, "switch", "Sending traffic to the new copies");
    stages.begin("switch");
    let mut serving: Vec<String> = keep.iter().map(|c| c.name.clone()).collect();
    serving.extend(new_names.iter().cloned());
    let previous_routes = edge::load(
        &rt.edge_dir(),
        &naming::route_key(&w.resource_id, &w.component),
    );
    let switched = async {
        join_aliases(&docker, w, &new_names).await?;
        if !w.host_network {
            edge::apply(
                &docker,
                &rt.edge_dir(),
                &edge_settings,
                routes(w, serving.clone()),
                &report,
            )
            .await?;
        }
        Ok::<(), RuntimeError>(())
    }
    .await;
    if let Err(e) = switched {
        stages.end(false, &e.message);
        if let Some(prev) = previous_routes.clone() {
            let _ = edge::apply(&docker, &rt.edge_dir(), &edge_settings, prev, &report).await;
        }
        discard(&docker, rt, &new_names, 1).await;
        return Err(fail(e, old_running, stages));
    }
    stages.end(true, "");

    // Post-deploy hook.
    if cmd.run_hooks
        && let Some(hook) = w.post_deploy.as_ref().filter(|h| !h.command.is_empty())
    {
        progress.stage(80, "post_deploy", "Running the command after deploy");
        stages.begin("post_deploy");
        let never = CancellationToken::new();
        if let Err(e) = run_hook(&docker, rt, w, "post_deploy", hook, &report, &never).await {
            stages.end(false, &e.message);
            report.log(
                pb::log_chunk::Stream::System,
                "[post_deploy] The command failed. Sending traffic back to the previous copies.",
            );
            let back: Vec<String> = keep
                .iter()
                .chain(old.iter().filter(|c| c.running))
                .map(|c| c.name.clone())
                .collect();
            if !w.host_network {
                let _ = edge::apply(
                    &docker,
                    &rt.edge_dir(),
                    &edge_settings,
                    routes(w, back),
                    &report,
                )
                .await;
            }
            discard(&docker, rt, &new_names, w.stop_grace_seconds).await;
            return Err(fail(e, old_running, stages));
        }
        stages.end(true, "");
    }

    // Drain and stop the old replicas.
    if !old.is_empty() {
        progress.stage(
            90,
            "drain",
            &format!(
                "Letting old copies finish requests before stopping them ({})",
                old.len()
            ),
        );
        stages.begin("drain");
        if old.iter().any(|c| c.running) {
            tokio::time::sleep(Duration::from_secs(u64::from(w.drain_seconds))).await;
        }
        let names: Vec<String> = old.iter().map(|c| c.name.clone()).collect();
        discard(&docker, rt, &names, w.stop_grace_seconds).await;
        stages.end(true, "");
    }
    progress.old_serving = keep.len();
    progress.stage(
        100,
        "healthy",
        &format!("Copies serving traffic: {}", serving.len()),
    );
    Ok(pb::DockerRolloutResult {
        containers: statuses(&docker, &w.resource_id).await,
        kept_previous: false,
        stages: stages.0,
    })
}

/// Whether an old replica's process still runs (after a stop).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Liveness {
    /// The container is gone.
    Gone,
    /// It exists and does not run.
    Stopped,
    /// It runs (or restarts, or is paused: its process holds the volume).
    Running,
    /// Docker could not tell.
    Unknown(String),
}

/// The state of `name` according to Docker.
async fn liveness(docker: &Docker, name: &str) -> Liveness {
    match docker
        .inspect_container(
            name,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
    {
        Ok(c) => liveness_of(c.state.as_ref()),
        Err(e) if super::docker_status(&e) == Some(404) => Liveness::Gone,
        Err(e) => Liveness::Unknown(e.to_string()),
    }
}

/// The liveness an inspect's `State` shows. Only an explicit
/// `Running: false` (and not restarting or paused) counts as stopped; a
/// missing `State` or `Running` is indeterminate (Sol R2, R1 #4).
fn liveness_of(s: Option<&bollard::models::ContainerState>) -> Liveness {
    let Some(s) = s else {
        return Liveness::Unknown("Docker didn’t report the copy’s status.".into());
    };
    if s.running == Some(true) || s.restarting == Some(true) || s.paused == Some(true) {
        return Liveness::Running;
    }
    match s.running {
        Some(false) => Liveness::Stopped,
        _ => Liveness::Unknown("Docker didn’t say whether the copy is running.".into()),
    }
}

/// One old replica's stop in a stop-first replacement.
#[derive(Debug, Clone)]
struct StopCheck {
    name: String,
    /// What Docker answered to the stop or removal.
    error: Option<String>,
    /// Its state afterwards.
    state: Liveness,
}

/// Whether a stop-first replacement may start new replicas: only when
/// every old replica is confirmed stopped. `Err((error, still_serving))`:
/// nothing new starts; `still_serving` says whether an old replica may
/// still run (and serve).
fn stop_first_verdict(stops: &[StopCheck]) -> Result<(), (RuntimeError, bool)> {
    let running: Vec<&StopCheck> = stops
        .iter()
        .filter(|s| s.state == Liveness::Running)
        .collect();
    let unknown: Vec<&StopCheck> = stops
        .iter()
        .filter(|s| matches!(s.state, Liveness::Unknown(_)))
        .collect();
    if running.is_empty() && unknown.is_empty() {
        return Ok(());
    }
    let why = |s: &StopCheck| match (&s.error, &s.state) {
        (Some(e), _) => format!("{} ({e})", s.name),
        (None, Liveness::Unknown(e)) => format!("{} (its state is unknown: {e})", s.name),
        (None, _) => s.name.clone(),
    };
    let msg = if running.is_empty() {
        format!(
            "Kubeify couldn’t confirm that the previous copy stopped. It may still be serving requests. No new copy started because two servers must never share the same storage volume. Details: {}",
            unknown
                .iter()
                .map(|s| why(s))
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else {
        format!(
            "The previous copy didn’t stop and is still serving requests. No new copy started because two servers must never share the same storage volume. Details: {}",
            running
                .iter()
                .chain(&unknown)
                .map(|s| why(s))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    Err((RuntimeError::new("stop_old_failed", msg), true))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workload() -> pb::Workload {
        pb::Workload {
            org_id: "o".into(),
            project_id: "p".into(),
            environment_id: "e".into(),
            resource_id: "r".into(),
            resource_slug: "web".into(),
            deployment_id: "0190a0a0-0000-7000-8000-00000000abcd".into(),
            image: "nginx@sha256:aa".into(),
            env: [
                ("A".to_owned(), "1".to_owned()),
                ("PASSWORD".to_owned(), "hunter22".to_owned()),
            ]
            .into_iter()
            .collect(),
            secret_env: vec!["PASSWORD".into()],
            ports: vec![
                pb::PortMapping {
                    container_port: 80,
                    protocol: "tcp".into(),
                    host_port: 20000,
                },
                pb::PortMapping {
                    container_port: 9090,
                    protocol: "tcp".into(),
                    host_port: 0,
                },
            ],
            replicas: 2,
            memory_bytes: 64 << 20,
            cpu_millicores: 500,
            restart_policy: "unless-stopped".into(),
            network: "kubeify-env-e".into(),
            aliases: vec!["web".into()],
            stop_grace_seconds: 10,
            config_hash: "h".into(),
            labels: [("team".to_owned(), "a".to_owned())].into_iter().collect(),
            ..Default::default()
        }
    }

    #[test]
    fn numeric_users_own_their_secret_files() {
        assert_eq!(numeric_user("1000"), Some((1000, 0)));
        assert_eq!(numeric_user("1000:2000"), Some((1000, 2000)));
        assert_eq!(numeric_user(" 0:0 "), Some((0, 0)));
        assert_eq!(numeric_user(""), None);
        assert_eq!(numeric_user("node"), None);
        assert_eq!(numeric_user("1000:staff"), None);
        assert_eq!(numeric_user("app:1000"), None);

        let dir = tempfile::tempdir().unwrap();
        let mut w = workload();
        w.secret_env_as_files = true;
        w.user = "1000:1000".into();
        let mounts = write_files(dir.path(), "web-aa-0", &w).unwrap();
        let m = mounts
            .iter()
            .find(|m| m.target.as_deref() == Some("/run/secrets/PASSWORD"))
            .unwrap();
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(m.source.as_ref().unwrap()).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o400);
        // Only root can give a file away: as root the owner is the
        // container's user.
        if std::fs::metadata(dir.path()).unwrap().uid() == 0 {
            assert_eq!((meta.uid(), meta.gid()), (1000, 1000));
        }
    }

    #[test]
    fn container_definition() {
        let w = workload();
        let b = container_body(&w, "web-aa-0", 0, "aa", Vec::new(), None);
        let env = b.env.clone().unwrap();
        assert!(env.contains(&"PASSWORD=hunter22".to_owned()));
        assert!(env.iter().any(|e| e.starts_with("KUBEIFY_DEPLOYMENT_ID=")));
        let labels = b.labels.clone().unwrap();
        assert_eq!(labels["kubeify.managed"], "true");
        assert_eq!(labels["kubeify.role"], "replica");
        assert_eq!(labels["team"], "a");
        let hc = b.host_config.clone().unwrap();
        assert_eq!(hc.memory, Some(64 << 20));
        assert_eq!(hc.nano_cpus, Some(500_000_000));
        assert_eq!(hc.privileged, Some(false));
        // Hardened by default: no privilege escalation, bounded processes.
        assert_eq!(
            hc.security_opt,
            Some(vec!["no-new-privileges:true".to_owned()])
        );
        assert_eq!(
            hc.pids_limit,
            Some(i64::from(kubeify_core::deploy::spec::DEFAULT_PIDS_LIMIT))
        );
        let mut custom = workload();
        custom.pids_limit = 256;
        let hc2 = container_body(&custom, "web-aa-0", 0, "aa", Vec::new(), None)
            .host_config
            .unwrap();
        assert_eq!(hc2.pids_limit, Some(256));
        // Hook containers are hardened the same way.
        let hook = pb::HookSpec {
            command: vec!["true".into()],
            ..Default::default()
        };
        let hc3 = container_body(&workload(), "web-aa-pre", 0, "aa", Vec::new(), Some(&hook))
            .host_config
            .unwrap();
        assert_eq!(hc3.security_opt, hc.security_opt);
        // A privileged container (admin-approved) keeps setuid working.
        let mut privileged = workload();
        privileged.privileged = true;
        let hc4 = container_body(&privileged, "web-aa-0", 0, "aa", Vec::new(), None)
            .host_config
            .unwrap();
        assert_eq!(hc4.security_opt, None);
        assert!(
            hc.port_bindings.is_none(),
            "replicas never publish host ports"
        );
        assert_eq!(hc.network_mode.as_deref(), Some("kubeify-env-e"));
        let ep = &b.networking_config.unwrap().endpoints_config.unwrap()["kubeify-env-e"];
        assert_eq!(
            ep.aliases.clone().unwrap(),
            vec!["web-aa-0".to_owned()],
            "the service alias is only added after the health gate"
        );

        let mut w = workload();
        w.secret_env_as_files = true;
        let b = container_body(&w, "web-aa-0", 0, "aa", Vec::new(), None);
        let env = b.env.unwrap();
        assert!(!env.iter().any(|e| e.contains("hunter22")));
        assert!(env.contains(&"PASSWORD_FILE=/run/secrets/PASSWORD".to_owned()));

        let hook = pb::HookSpec {
            command: vec!["migrate".into()],
            timeout_seconds: 10,
        };
        let b = container_body(&workload(), "web-x-pre", 0, "hook", Vec::new(), Some(&hook));
        assert_eq!(b.cmd.unwrap(), vec!["migrate".to_owned()]);
        assert_eq!(b.labels.unwrap()["kubeify.role"], "hook");
    }

    #[test]
    fn secret_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut w = workload();
        w.secret_env_as_files = true;
        w.files.push(pb::FileSpec {
            path: "/etc/app/key".into(),
            content: b"k3y".to_vec(),
            mode: 0o400,
            uid: 0,
            gid: 0,
            secret: true,
        });
        let mounts = write_files(dir.path(), "web-aa-0", &w).unwrap();
        assert_eq!(mounts.len(), 2);
        let targets: Vec<_> = mounts.iter().map(|m| m.target.clone().unwrap()).collect();
        assert!(targets.contains(&"/etc/app/key".to_owned()));
        assert!(targets.contains(&"/run/secrets/PASSWORD".to_owned()));
        let d = std::fs::metadata(dir.path().join("web-aa-0")).unwrap();
        assert_eq!(d.permissions().mode() & 0o777, 0o700);
        for m in &mounts {
            let meta = std::fs::metadata(m.source.as_ref().unwrap()).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o400);
            assert_eq!(m.read_only, Some(true));
        }
        remove_files(dir.path(), "web-aa-0");
        assert!(!dir.path().join("web-aa-0").exists());
    }

    #[test]
    fn edge_routes_only_published_ports() {
        let r = routes(&workload(), vec!["web-aa-0".into()]);
        assert_eq!(r.ports.len(), 1);
        assert_eq!(r.ports[0].host_port, 20000);
        assert_eq!(generation().len(), 8);
    }

    /// Sec B #5: the agent refuses `/proc`, `/sys`, `/dev` and links into
    /// them on its own.
    #[test]
    fn agent_refuses_forbidden_host_paths() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("root-link");
        std::os::unix::fs::symlink("/proc/1", &link).unwrap();
        for path in ["/proc/1/root", "/sys", link.to_str().unwrap()] {
            let mut w = workload();
            w.host_mounts.push(pb::HostMountSpec {
                host_path: path.to_owned(),
                path: "/host".into(),
                read_only: true,
            });
            let e = check_host_mounts(&w).unwrap_err();
            assert_eq!(e.code, "host_path_forbidden", "{path}");
        }
        let mut ok = workload();
        ok.host_mounts.push(pb::HostMountSpec {
            host_path: dir.path().to_string_lossy().into_owned(),
            path: "/data".into(),
            read_only: false,
        });
        assert!(check_host_mounts(&ok).is_ok());
    }

    fn stop(name: &str, error: Option<&str>, state: Liveness) -> StopCheck {
        StopCheck {
            name: name.into(),
            error: error.map(Into::into),
            state,
        }
    }

    /// Sol R1 #4: a stop-first replacement starts nothing new unless every
    /// old replica is confirmed stopped, and says whether one still serves.
    #[test]
    fn stop_first_needs_every_old_replica_confirmed_stopped() {
        assert!(stop_first_verdict(&[]).is_ok());
        // Docker failed, but the container is gone or not running: fine.
        assert!(
            stop_first_verdict(&[
                stop("db-1", Some("removing db-1: conflict"), Liveness::Stopped),
                stop("db-2", None, Liveness::Gone),
            ])
            .is_ok()
        );
        // The stop failed and the process lives on: abort, still serving.
        let (e, serving) = stop_first_verdict(&[stop(
            "db-1",
            Some("stopping db-1: Docker responded with status code 500"),
            Liveness::Running,
        )])
        .unwrap_err();
        assert_eq!(e.code, "stop_old_failed");
        assert!(serving);
        assert!(e.message.contains("db-1") && e.message.contains("status code 500"));
        assert!(e.message.contains("still serving"), "{}", e.message);
        // Docker cannot tell: abort too (may still serve).
        let (e, serving) = stop_first_verdict(&[
            stop("db-1", None, Liveness::Gone),
            stop("db-2", Some("timeout"), Liveness::Unknown("timeout".into())),
        ])
        .unwrap_err();
        assert!(serving);
        assert!(e.message.contains("may still be serving"), "{}", e.message);
    }

    /// Sol R2 #7: an app with a port and no health check still deploys
    /// when the probe helper cannot start (its image cannot be pulled):
    /// gated on running, with a warning in the deploy log. An explicit
    /// HTTP or TCP check cannot run without the helper: the rollout fails.
    #[test]
    fn a_failed_probe_helper_only_fails_explicit_checks() {
        let err = || RuntimeError::new("pull_failed", "registry unreachable");
        assert!(matches!(
            probe_setup_outcome(false, Ok(())),
            ProbeSetup::Ready
        ));
        assert!(matches!(
            probe_setup_outcome(true, Ok(())),
            ProbeSetup::Ready
        ));
        match probe_setup_outcome(true, Err(err())) {
            ProbeSetup::Fatal(e) => assert_eq!(e.code, "pull_failed"),
            other => panic!("{other:?}"),
        }
        match probe_setup_outcome(false, Err(err())) {
            ProbeSetup::LivenessOnly(w) => {
                assert!(w.starts_with("[health] Warning:"), "{w}");
                assert!(w.contains("registry unreachable"), "{w}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// Sol R2 (R1 #4 tightened): only an explicit `Running: false` is a
    /// stopped container; an inspect without `State` or `Running` is
    /// indeterminate, so the stop-first replacement does not go ahead.
    #[test]
    fn absent_inspect_state_is_indeterminate() {
        use bollard::models::ContainerState;
        assert!(matches!(liveness_of(None), Liveness::Unknown(_)));
        assert!(matches!(
            liveness_of(Some(&ContainerState::default())),
            Liveness::Unknown(_)
        ));
        let st = |running: Option<bool>, restarting: Option<bool>, paused: Option<bool>| {
            ContainerState {
                running,
                restarting,
                paused,
                ..ContainerState::default()
            }
        };
        assert_eq!(
            liveness_of(Some(&st(Some(false), None, None))),
            Liveness::Stopped
        );
        assert_eq!(
            liveness_of(Some(&st(Some(false), Some(false), Some(false)))),
            Liveness::Stopped
        );
        assert_eq!(
            liveness_of(Some(&st(Some(true), None, None))),
            Liveness::Running
        );
        assert_eq!(
            liveness_of(Some(&st(None, Some(true), None))),
            Liveness::Running
        );
        assert_eq!(
            liveness_of(Some(&st(Some(false), None, Some(true)))),
            Liveness::Running
        );
        assert!(matches!(
            liveness_of(Some(&st(None, Some(false), Some(false)))),
            Liveness::Unknown(_)
        ));
        // Indeterminate stops block the replacement.
        let state = liveness_of(None);
        assert!(stop_first_verdict(&[stop("db-1", None, state)]).is_err());
    }
}
