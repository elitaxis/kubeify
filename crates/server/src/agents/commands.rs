//! Commands for agents: the async API other modules call (deploys in
//! Phase 3, updates in Phase 8), and its cross-instance routing.
//!
//! ```text
//!  caller (any instance)                       instance holding the agent's stream
//!  ─────────────────────                       ───────────────────────────────────
//!  dispatch(): INSERT agent_commands (pending)
//!              NOTIFY kubeify_agent_commands ──▶ LISTEN: claim (pending → running,
//!                                                holder = me), send Command frame,
//!                                                relay Progress / LogChunk / Result
//!                                                into the row, NOTIFY
//!  wait() ◀──── LISTEN kubeify_agent_command_events ◀──┘   (+ polling fallback)
//!  cancel(): flag row, NOTIFY ─────────────────▶ send Cancel frame to the agent
//! ```
//!
//! - **Typed**: [`AgentCommand`] in, [`CommandOutput`] out; the wire form is
//!   the protobuf `Command`/`CommandResult` stored in the row.
//! - **Idempotent**: an idempotency key returns the existing command for the
//!   same server instead of queueing a second one.
//! - **Deadlines**: `deliver_by` (agent must be reachable by then, else
//!   `agent_unavailable`) and an overall `timeout` (the holder cancels the
//!   command on the agent and records `timed_out`; the agent also enforces it).
//! - **HA**: NOTIFY is best-effort, so holders also scan for pending
//!   commands of their sessions periodically, and the agents leader fails
//!   commands whose holder died or whose deadlines passed.
//! - **Reconnects**: agents report in-flight request IDs in `Hello`; the new
//!   holder re-attaches them, so a command survives the agent moving to
//!   another control-plane instance.

use std::time::Duration;

use kubeify_core::{AgentCommandId, ServerId};
use kubeify_db::servers::{self as db, CommandRecord, CommandState};
use kubeify_db::{DbError, PgPool};
use kubeify_proto::agent::v1 as pb;
use prost::Message;
use time::OffsetDateTime;

use super::facts::HostFactsView;
use crate::secrets::{Keyring, SecretContext};

/// Most output stored per command.
pub const LOG_CAP_BYTES: i64 = 1024 * 1024;
/// Longest accepted `Sleep`.
pub const MAX_SLEEP: Duration = Duration::from_secs(600);
/// Longest overall deadline of a command that is not long-running
/// ([`AgentCommand::long_running`]); longer timeouts are capped.
pub const MAX_COMMAND_TIMEOUT: Duration = Duration::from_secs(3600);
/// Longest overall deadline of a long-running command (builds: their
/// timeout of at most four hours, plus clean-up).
pub const MAX_LONG_COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 3600);

/// A command an agent can execute.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentCommand {
    /// Round trip.
    Ping,
    /// Collect host facts.
    HostFacts,
    /// Sample resource usage.
    Metrics {
        /// Also measure Docker disk usage (slower).
        include_docker_disk: bool,
    },
    /// Diagnostic: hold for the duration (progress every second).
    Sleep(Duration),
    /// Apply a mesh assignment (with the current control endpoints).
    ApplyMesh(Box<pb::ApplyMesh>),
    /// Report the mesh interface state.
    MeshStatus,
    /// Key rotation stage 1: generate a new mesh key on the node.
    PrepareMeshKey,
    /// Report the host firewall state.
    FirewallStatus,
    /// Docker: pull an image and report its pinned reference (carries
    /// registry credentials).
    DockerPullImage(Box<pb::DockerPullImage>),
    /// Docker: health-gated rollout of a resource (carries its environment,
    /// secret files and registry credentials).
    DockerRollout(Box<pb::DockerRollout>),
    /// Docker: stop a resource's replicas.
    DockerStopResource(Box<pb::DockerStopResource>),
    /// Docker: remove a resource from the server.
    DockerRemoveResource(Box<pb::DockerRemoveResource>),
    /// Docker: container status of resources.
    DockerResourceStatus(Box<pb::DockerResourceStatus>),
    /// Docker: remove unused images.
    DockerRemoveImages(Box<pb::DockerRemoveImages>),
    /// Operations: an interactive terminal (sent on the agent's stream
    /// directly, never queued: see `crate::ops::channels`).
    OpenChannel(Box<pb::OpenChannel>),
    /// Operations: start/stop/restart/remove one container.
    DockerContainerAction(Box<pb::DockerContainerAction>),
    /// Operations: volume file browser.
    DockerVolumeFiles(Box<pb::DockerVolumeFiles>),
    /// Operations: a scheduled-job run (carries the app's environment).
    DockerRunJob(Box<pb::DockerRunJob>),
    /// Operations: replace file mounts of running containers in place and
    /// reload (a database's renewed TLS certificate; carries its key).
    DockerReloadFiles(Box<pb::DockerReloadFiles>),
    /// Builds: resolve a Git ref, scan host keys, read a file (carries Git
    /// credentials).
    GitResolve(Box<pb::GitResolve>),
    /// Builds: fetch, build with BuildKit and push (carries Git
    /// credentials, build secrets and registry credentials).
    BuildImage(Box<pb::BuildImage>),
    /// Builds: remove a resource's build cache.
    BuildCacheClear(Box<pb::BuildCacheClear>),
    /// Builds: run the managed registry (carries its TLS key).
    RegistryEnsure(Box<pb::RegistryEnsure>),
    /// Builds: registry garbage collection.
    RegistryGc(Box<pb::RegistryGc>),
    /// Builds: fetch a repository and detect how it would build (carries
    /// Git credentials).
    SourceDetect(Box<pb::SourceDetect>),
    /// Builds: push one image index over the per-platform images of a
    /// multi-arch build (carries registry credentials; decision n86).
    PushImageIndex(Box<pb::PushImageIndex>),
    /// TLS (Phase 5): the full certificate set of one Traefik (carries
    /// private keys).
    ApplyCertificates(Box<pb::ApplyCertificates>),
    /// Routing (Phase 5): the server's full HTTP routing (carries
    /// basic-auth hashes).
    EdgeApplyRouting(Box<pb::EdgeApplyRouting>),
    /// Clusters (Phase 6): install or upgrade k3s (carries join tokens).
    K3sInstall(Box<pb::K3sInstall>),
    /// Clusters (Phase 6): remove k3s from the server.
    K3sUninstall(Box<pb::K3sUninstall>),
    /// Clusters (Phase 6): report k3s on the server.
    K3sStatus,
    /// Backups (Phase 7): back up sources to destinations (carries the
    /// content key and destination credentials).
    BackupRun(Box<pb::BackupRun>),
    /// Backups: verify and restore a backup (carries the content key and
    /// destination credentials).
    BackupRestore(Box<pb::BackupRestore>),
    /// Backups: configure the mesh backup store of the server (token
    /// hashes).
    BackupStoreConfigure(Box<pb::BackupStoreConfigure>),
    /// Backups: delete backups from a destination (credentials).
    BackupPrune(Box<pb::BackupPrune>),
    /// Backups: check a destination (credentials).
    BackupDestinationTest(Box<pb::BackupDestinationTest>),
    /// Host maintenance (Phase 8): detect available updates.
    HostUpdatesScan {
        /// Refresh the package lists first.
        refresh: bool,
    },
    /// Host maintenance: upgrade or roll back named packages (optional
    /// Docker-mode drain).
    HostUpdateApply(Box<pb::HostUpdateApply>),
    /// Host maintenance: health verification.
    HostHealthCheck(Box<pb::HostHealthCheck>),
    /// Host maintenance: ordered stop/start of workloads.
    HostWorkloads(Box<pb::HostWorkloads>),
    /// Host maintenance: reboot (explicitly confirmed only).
    HostReboot(Box<pb::HostReboot>),
    /// Host maintenance: Docker objects for a prune plan.
    DockerInventory,
    /// Host maintenance: remove exactly the listed Docker objects.
    DockerPruneExecute(Box<pb::DockerPruneExecute>),
    /// Self-update (Phase 8): read a release manifest, signature or channel
    /// pointer from the release source the host sees.
    ReleaseFetch(Box<pb::ReleaseFetch>),
    /// Self-update: start `kubeify update`/`rollback` on a control-plane
    /// host (detached).
    SelfUpdateHost(Box<pb::SelfUpdateHost>),
    /// Self-update: report a host update.
    SelfUpdateHostStatus(Box<pb::SelfUpdateHostStatus>),
    /// Self-update: replace the agent binary and restart.
    SelfUpdateAgent(Box<pb::SelfUpdateAgent>),
    /// Self-update: restore the agent's previous binary and restart.
    SelfUpdateAgentRollback,
    /// Image vulnerability scanning with the pinned scanner.
    ImageScan(Box<pb::ImageScan>),
    /// Ephemeral GitHub Actions runner (single-use JIT credentials).
    GithubRunner(Box<pb::GithubRunner>),
    /// Reconcile the local cache set and optionally verify rootless BuildKit.
    GithubRunnerMaintenance(pb::GithubRunnerMaintenance),
}

/// Whether a command of this kind (see [`AgentCommand::kind`]) can start
/// or stop something that listens on a host port: when one finishes, the
/// server's stored listening ports (host facts) are collected again, so
/// a port it freed can be handed out without waiting for the hourly
/// collection.
#[must_use]
pub fn changes_host_ports(kind: &str) -> bool {
    matches!(
        kind,
        "docker_rollout"
            | "docker_stop_resource"
            | "docker_remove_resource"
            | "docker_container_action"
            | "edge_apply_routing"
            | "host_workloads"
            | "host_update_apply"
            | "registry_ensure"
            | "backup_store_configure"
            | "k3s_install"
            | "k3s_uninstall"
    )
}

impl AgentCommand {
    /// Stable kind name (stored, logged).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::HostFacts => "host_facts",
            Self::Metrics { .. } => "metrics_snapshot",
            Self::Sleep(_) => "sleep",
            Self::ApplyMesh(_) => "apply_mesh",
            Self::MeshStatus => "mesh_status",
            Self::PrepareMeshKey => "prepare_mesh_key",
            Self::FirewallStatus => "firewall_status",
            Self::DockerPullImage(_) => "docker_pull_image",
            Self::DockerRollout(_) => "docker_rollout",
            Self::DockerStopResource(_) => "docker_stop_resource",
            Self::DockerRemoveResource(_) => "docker_remove_resource",
            Self::DockerResourceStatus(_) => "docker_resource_status",
            Self::DockerRemoveImages(_) => "docker_remove_images",
            Self::OpenChannel(_) => "open_channel",
            Self::DockerContainerAction(_) => "docker_container_action",
            Self::DockerVolumeFiles(_) => "docker_volume_files",
            Self::DockerRunJob(_) => "docker_run_job",
            Self::DockerReloadFiles(_) => "docker_reload_files",
            Self::GitResolve(_) => "git_resolve",
            Self::BuildImage(_) => "build_image",
            Self::BuildCacheClear(_) => "build_cache_clear",
            Self::RegistryEnsure(_) => "registry_ensure",
            Self::RegistryGc(_) => "registry_gc",
            Self::SourceDetect(_) => "source_detect",
            Self::PushImageIndex(_) => "push_image_index",
            Self::ApplyCertificates(_) => "apply_certificates",
            Self::EdgeApplyRouting(_) => "edge_apply_routing",
            Self::K3sInstall(_) => "k3s_install",
            Self::K3sUninstall(_) => "k3s_uninstall",
            Self::K3sStatus => "k3s_status",
            Self::BackupRun(_) => "backup_run",
            Self::BackupRestore(_) => "backup_restore",
            Self::BackupStoreConfigure(_) => "backup_store_configure",
            Self::BackupPrune(_) => "backup_prune",
            Self::BackupDestinationTest(_) => "backup_destination_test",
            Self::HostUpdatesScan { .. } => "host_updates_scan",
            Self::HostUpdateApply(_) => "host_update_apply",
            Self::HostHealthCheck(_) => "host_health_check",
            Self::HostWorkloads(_) => "host_workloads",
            Self::HostReboot(_) => "host_reboot",
            Self::DockerInventory => "docker_inventory",
            Self::DockerPruneExecute(_) => "docker_prune_execute",
            Self::ReleaseFetch(_) => "release_fetch",
            Self::SelfUpdateHost(_) => "self_update_host",
            Self::SelfUpdateHostStatus(_) => "self_update_host_status",
            Self::SelfUpdateAgent(_) => "self_update_agent",
            Self::SelfUpdateAgentRollback => "self_update_agent_rollback",
            Self::ImageScan(_) => "image_scan",
            Self::GithubRunner(_) => "github_runner",
            Self::GithubRunnerMaintenance(_) => "github_runner_maintenance",
        }
    }

    /// Commands whose payload contains secrets: stored sealed (encrypted
    /// with the instance data key) in `agent_commands`.
    #[must_use]
    pub fn carries_secrets(&self) -> bool {
        match self {
            Self::DockerRollout(_)
            | Self::BuildImage(_)
            | Self::RegistryEnsure(_)
            | Self::PushImageIndex(_) => true,
            Self::ApplyCertificates(_) => true,
            Self::EdgeApplyRouting(_) => true,
            Self::K3sInstall(_) => true,
            Self::BackupRun(_)
            | Self::BackupRestore(_)
            | Self::BackupStoreConfigure(_)
            | Self::BackupPrune(_)
            | Self::BackupDestinationTest(_) => true,
            Self::DockerPullImage(p) => p.auth.is_some(),
            Self::DockerRunJob(_) | Self::DockerReloadFiles(_) | Self::GithubRunner(_) => true,
            Self::DockerVolumeFiles(f) => !f.data.is_empty(),
            Self::GitResolve(g) => g
                .source
                .as_ref()
                .is_some_and(|s| !s.ssh_private_key.is_empty() || !s.https_token.is_empty()),
            Self::SourceDetect(g) => g
                .source
                .as_ref()
                .is_some_and(|s| !s.ssh_private_key.is_empty() || !s.https_token.is_empty()),
            _ => false,
        }
    }

    /// Which org's data a secret-carrying command holds, as far as the
    /// command itself says ([`org_of`] resolves resource and backup IDs).
    fn org_hint(&self) -> Option<OrgHint> {
        let parse = |s: &str| s.parse::<uuid::Uuid>().ok();
        match self {
            Self::DockerRollout(r) => r
                .workload
                .as_ref()
                .and_then(|w| parse(&w.org_id))
                .map(OrgHint::Org),
            Self::DockerRunJob(j) => j
                .workload
                .as_ref()
                .and_then(|w| parse(&w.org_id))
                .map(OrgHint::Org),
            Self::BuildImage(b) => parse(&b.org_id).map(OrgHint::Org),
            Self::PushImageIndex(b) => parse(&b.org_id).map(OrgHint::Org),
            Self::GithubRunner(r) => parse(&r.org_id).map(OrgHint::Org),
            Self::DockerVolumeFiles(f) => parse(&f.resource_id).map(OrgHint::Resource),
            Self::BackupRun(b) => parse(&b.backup_id).map(OrgHint::Backup),
            Self::BackupRestore(b) => parse(&b.backup_id).map(OrgHint::Backup),
            _ => None,
        }
    }

    /// Kinds whose timeout may exceed [`MAX_COMMAND_TIMEOUT`] (builds:
    /// up to their configured build timeout). Every other command needs a
    /// timeout of at most an hour, so a command can never stay `running`
    /// forever.
    #[must_use]
    pub const fn long_running(&self) -> bool {
        matches!(
            self,
            Self::BuildImage(_)
                | Self::GithubRunner(_)
                | Self::OpenChannel(_)
                | Self::BackupRun(_)
                | Self::BackupRestore(_)
                | Self::HostUpdateApply(_)
        )
    }

    /// The protobuf command.
    #[must_use]
    pub fn to_proto(
        &self,
        timeout: Option<Duration>,
        idempotency_key: Option<&str>,
    ) -> pb::Command {
        let kind = match self {
            Self::Ping => pb::command::Kind::Ping(pb::Ping {}),
            Self::HostFacts => pb::command::Kind::GetHostFacts(pb::GetHostFacts {}),
            Self::Metrics {
                include_docker_disk,
            } => pb::command::Kind::GetMetrics(pb::GetMetrics {
                cpu_sample: Some(proto_duration(Duration::from_secs(1))),
                include_docker_disk: *include_docker_disk,
            }),
            Self::Sleep(d) => pb::command::Kind::Sleep(pb::Sleep {
                duration: Some(proto_duration((*d).min(MAX_SLEEP))),
            }),
            Self::ApplyMesh(a) => pb::command::Kind::ApplyMesh((**a).clone()),
            Self::MeshStatus => pb::command::Kind::GetMeshStatus(pb::GetMeshStatus {}),
            Self::PrepareMeshKey => pb::command::Kind::PrepareMeshKey(pb::PrepareMeshKey {}),
            Self::FirewallStatus => pb::command::Kind::GetFirewallStatus(pb::GetFirewallStatus {}),
            Self::DockerPullImage(c) => pb::command::Kind::DockerPullImage((**c).clone()),
            Self::DockerRollout(c) => pb::command::Kind::DockerRollout((**c).clone()),
            Self::DockerStopResource(c) => pb::command::Kind::DockerStopResource((**c).clone()),
            Self::DockerRemoveResource(c) => pb::command::Kind::DockerRemoveResource((**c).clone()),
            Self::DockerResourceStatus(c) => pb::command::Kind::DockerResourceStatus((**c).clone()),
            Self::DockerRemoveImages(c) => pb::command::Kind::DockerRemoveImages((**c).clone()),
            Self::OpenChannel(c) => pb::command::Kind::OpenChannel((**c).clone()),
            Self::DockerContainerAction(c) => {
                pb::command::Kind::DockerContainerAction((**c).clone())
            }
            Self::DockerVolumeFiles(c) => pb::command::Kind::DockerVolumeFiles((**c).clone()),
            Self::DockerRunJob(c) => pb::command::Kind::DockerRunJob((**c).clone()),
            Self::DockerReloadFiles(c) => pb::command::Kind::DockerReloadFiles((**c).clone()),
            Self::GitResolve(c) => pb::command::Kind::GitResolve((**c).clone()),
            Self::BuildImage(c) => pb::command::Kind::BuildImage((**c).clone()),
            Self::BuildCacheClear(c) => pb::command::Kind::BuildCacheClear((**c).clone()),
            Self::RegistryEnsure(c) => pb::command::Kind::RegistryEnsure((**c).clone()),
            Self::RegistryGc(c) => pb::command::Kind::RegistryGc((**c).clone()),
            Self::SourceDetect(c) => pb::command::Kind::SourceDetect((**c).clone()),
            Self::PushImageIndex(c) => pb::command::Kind::PushImageIndex((**c).clone()),
            Self::ApplyCertificates(c) => pb::command::Kind::ApplyCertificates((**c).clone()),
            Self::EdgeApplyRouting(c) => pb::command::Kind::EdgeApplyRouting((**c).clone()),
            Self::K3sInstall(c) => pb::command::Kind::K3sInstall((**c).clone()),
            Self::K3sUninstall(c) => pb::command::Kind::K3sUninstall(**c),
            Self::K3sStatus => pb::command::Kind::K3sStatus(pb::K3sStatus {}),
            Self::BackupRun(c) => pb::command::Kind::BackupRun((**c).clone()),
            Self::BackupRestore(c) => pb::command::Kind::BackupRestore((**c).clone()),
            Self::BackupStoreConfigure(c) => pb::command::Kind::BackupStoreConfigure((**c).clone()),
            Self::BackupPrune(c) => pb::command::Kind::BackupPrune((**c).clone()),
            Self::BackupDestinationTest(c) => {
                pb::command::Kind::BackupDestinationTest((**c).clone())
            }
            Self::HostUpdatesScan { refresh } => {
                pb::command::Kind::HostUpdatesScan(pb::HostUpdatesScan { refresh: *refresh })
            }
            Self::HostUpdateApply(c) => pb::command::Kind::HostUpdateApply((**c).clone()),
            Self::HostHealthCheck(c) => pb::command::Kind::HostHealthCheck((**c).clone()),
            Self::HostWorkloads(c) => pb::command::Kind::HostWorkloads((**c).clone()),
            Self::HostReboot(c) => pb::command::Kind::HostReboot((**c).clone()),
            Self::DockerInventory => {
                pb::command::Kind::DockerInventory(pb::DockerInventoryRequest {})
            }
            Self::DockerPruneExecute(c) => pb::command::Kind::DockerPruneExecute((**c).clone()),
            Self::ReleaseFetch(c) => pb::command::Kind::ReleaseFetch((**c).clone()),
            Self::SelfUpdateHost(c) => pb::command::Kind::SelfUpdateHost((**c).clone()),
            Self::SelfUpdateHostStatus(c) => pb::command::Kind::SelfUpdateHostStatus((**c).clone()),
            Self::SelfUpdateAgent(c) => pb::command::Kind::SelfUpdateAgent((**c).clone()),
            Self::SelfUpdateAgentRollback => {
                pb::command::Kind::SelfUpdateAgentRollback(pb::SelfUpdateAgentRollback {})
            }
            Self::ImageScan(c) => pb::command::Kind::ImageScan((**c).clone()),
            Self::GithubRunner(c) => pb::command::Kind::GithubRunner((**c).clone()),
            Self::GithubRunnerMaintenance(c) => {
                pb::command::Kind::GithubRunnerMaintenance(c.clone())
            }
        };
        pb::Command {
            timeout: timeout.map(proto_duration),
            idempotency_key: idempotency_key.unwrap_or_default().to_owned(),
            kind: Some(kind),
        }
    }
}

/// `std` duration → protobuf duration.
#[must_use]
pub fn proto_duration(d: Duration) -> prost_types::Duration {
    prost_types::Duration {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        nanos: i32::try_from(d.subsec_nanos()).unwrap_or(0),
    }
}

/// Protobuf timestamp of `t`.
#[must_use]
pub fn proto_time(t: OffsetDateTime) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: t.unix_timestamp(),
        nanos: i32::try_from(t.nanosecond()).unwrap_or(0),
    }
}

/// Decoded output of a successful command.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandOutput {
    /// `ping`.
    Pong,
    /// `host_facts`.
    HostFacts(Box<HostFactsView>),
    /// `metrics_snapshot` (the sample, and the raw snapshot).
    Metrics(Box<pb::MetricsSnapshot>),
    /// `sleep` finished.
    Slept,
    /// `apply_mesh`, `mesh_status`, `prepare_mesh_key`.
    MeshStatus(Box<pb::MeshStatus>),
    /// `firewall_status`.
    FirewallStatus(Box<pb::FirewallStatus>),
    /// `docker_pull_image`.
    DockerPulledImage(Box<pb::DockerPulledImage>),
    /// `docker_rollout` (also on failure: the partial result).
    DockerRollout(Box<pb::DockerRolloutResult>),
    /// `docker_resource_status`.
    DockerResourceStatus(Box<pb::DockerResourceStatusReport>),
    /// `docker_stop_resource`, `docker_remove_resource`, `docker_remove_images`.
    DockerRemoved(Box<pb::DockerRemoved>),
    /// `open_channel` ended.
    ChannelClosed(Box<pb::ChannelClosed>),
    /// `docker_volume_files`.
    VolumeFiles(Box<pb::VolumeFilesResult>),
    /// `docker_run_job`.
    DockerJob(Box<pb::DockerJobResult>),
    /// `docker_reload_files`.
    DockerFilesReloaded(Box<pb::DockerFilesReloaded>),
    /// `git_resolve`.
    GitResolved(Box<pb::GitResolved>),
    /// `build_image`.
    BuildImage(Box<pb::BuildImageResult>),
    /// `registry_ensure`.
    RegistryStatus(Box<pb::RegistryStatus>),
    /// `registry_gc`.
    RegistryGc(Box<pb::RegistryGcResult>),
    /// `source_detect`.
    SourceDetected(Box<pb::SourceDetected>),
    /// `push_image_index`.
    ImageIndexPushed(Box<pb::ImageIndexPushed>),
    /// `apply_certificates`.
    CertificatesApplied(Box<pb::CertificatesApplied>),
    /// `edge_apply_routing`.
    EdgeRouting(Box<pb::EdgeRoutingStatus>),
    /// `k3s_install` (the kubeconfig in it is sealed).
    K3sInstalled(Box<pb::K3sInstalled>),
    /// `k3s_uninstall`, `k3s_status`.
    K3sStatus(Box<pb::K3sNodeStatus>),
    /// `backup_run`.
    BackupRun(Box<pb::BackupRunResult>),
    /// `backup_restore`.
    BackupRestore(Box<pb::BackupRestoreResult>),
    /// `backup_store_configure`.
    BackupStore(Box<pb::BackupStoreStatus>),
    /// `backup_prune`.
    BackupPrune(Box<pb::BackupPruneResult>),
    /// `backup_destination_test`.
    BackupDestinationTest(Box<pb::BackupDestinationTestResult>),
    /// `host_updates_scan`.
    HostUpdates(Box<pb::HostUpdatesReport>),
    /// `host_update_apply` (also on failure: what happened).
    HostUpdateApplied(Box<pb::HostUpdateApplied>),
    /// `host_health_check`, `host_workloads`.
    HostHealth(Box<pb::HostHealth>),
    /// `host_reboot`.
    HostReboot(Box<pb::HostRebootScheduled>),
    /// `docker_inventory`.
    DockerInventory(Box<pb::DockerInventory>),
    /// `docker_prune_execute`.
    DockerPrune(Box<pb::DockerPruneResult>),
    /// `release_fetch`.
    ReleaseFile(Box<pb::ReleaseFile>),
    /// `self_update_host`, `self_update_host_status`.
    SelfUpdateHost(Box<pb::SelfUpdateHostReport>),
    /// `self_update_agent`, `self_update_agent_rollback`.
    SelfUpdateAgent(Box<pb::SelfUpdateAgentResult>),
    /// `image_scan`.
    ImageScan(Box<pb::ImageScanResult>),
    /// No output.
    None,
}

impl CommandOutput {
    /// Decodes the output of a `CommandResult`.
    #[must_use]
    pub fn from_result(r: &pb::CommandResult) -> Self {
        match &r.output {
            Some(pb::command_result::Output::Pong(_)) => Self::Pong,
            Some(pb::command_result::Output::HostFacts(f)) => {
                Self::HostFacts(Box::new(HostFactsView::from(f)))
            }
            Some(pb::command_result::Output::Metrics(m)) => Self::Metrics(Box::new(*m)),
            Some(pb::command_result::Output::Slept(_)) => Self::Slept,
            Some(pb::command_result::Output::MeshStatus(m)) => {
                Self::MeshStatus(Box::new(m.clone()))
            }
            Some(pb::command_result::Output::FirewallStatus(f)) => {
                Self::FirewallStatus(Box::new(f.clone()))
            }
            Some(pb::command_result::Output::DockerPulledImage(p)) => {
                Self::DockerPulledImage(Box::new(p.clone()))
            }
            Some(pb::command_result::Output::DockerRollout(r)) => {
                Self::DockerRollout(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::DockerResourceStatus(r)) => {
                Self::DockerResourceStatus(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::DockerRemoved(r)) => {
                Self::DockerRemoved(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::ChannelClosed(c)) => {
                Self::ChannelClosed(Box::new(c.clone()))
            }
            Some(pb::command_result::Output::VolumeFiles(f)) => {
                Self::VolumeFiles(Box::new(f.clone()))
            }
            Some(pb::command_result::Output::DockerJob(j)) => Self::DockerJob(Box::new(*j)),
            Some(pb::command_result::Output::DockerFilesReloaded(r)) => {
                Self::DockerFilesReloaded(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::GitResolved(r)) => {
                Self::GitResolved(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::BuildImage(r)) => {
                Self::BuildImage(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::RegistryStatus(r)) => {
                Self::RegistryStatus(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::SourceDetected(r)) => {
                Self::SourceDetected(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::ImageIndexPushed(r)) => {
                Self::ImageIndexPushed(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::RegistryGc(r)) => {
                Self::RegistryGc(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::CertificatesApplied(r)) => {
                Self::CertificatesApplied(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::EdgeRouting(r)) => {
                Self::EdgeRouting(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::K3sInstalled(r)) => {
                Self::K3sInstalled(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::K3sStatus(r)) => Self::K3sStatus(Box::new(r.clone())),
            Some(pb::command_result::Output::BackupRun(r)) => Self::BackupRun(Box::new(r.clone())),
            Some(pb::command_result::Output::BackupRestore(r)) => {
                Self::BackupRestore(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::BackupStore(r)) => {
                Self::BackupStore(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::BackupPrune(r)) => {
                Self::BackupPrune(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::BackupDestinationTest(r)) => {
                Self::BackupDestinationTest(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::HostUpdates(r)) => {
                Self::HostUpdates(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::HostUpdateApplied(r)) => {
                Self::HostUpdateApplied(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::HostHealth(r)) => {
                Self::HostHealth(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::HostReboot(r)) => {
                Self::HostReboot(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::DockerInventory(r)) => {
                Self::DockerInventory(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::DockerPrune(r)) => {
                Self::DockerPrune(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::ReleaseFile(r)) => {
                Self::ReleaseFile(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::SelfUpdateHost(r)) => {
                Self::SelfUpdateHost(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::SelfUpdateAgent(r)) => {
                Self::SelfUpdateAgent(Box::new(r.clone()))
            }
            Some(pb::command_result::Output::ImageScan(r)) => Self::ImageScan(Box::new(r.clone())),
            None => Self::None,
        }
    }
}

/// The finished (or current) state of a command, decoded.
#[derive(Debug, Clone)]
pub struct CommandOutcome {
    /// Command ID.
    pub id: AgentCommandId,
    /// State.
    pub state: CommandState,
    /// Output (succeeded commands).
    pub output: Option<CommandOutput>,
    /// Error code (failures).
    pub error_code: Option<String>,
    /// Error message (failures).
    pub error_message: Option<String>,
    /// Last progress.
    pub progress_percent: Option<i16>,
    /// Last progress message.
    pub progress_message: Option<String>,
}

impl CommandOutcome {
    /// Decodes a row.
    #[must_use]
    pub fn from_record(r: &CommandRecord) -> Self {
        let output = r
            .result
            .as_deref()
            .and_then(|b| pb::CommandResult::decode(b).ok())
            .map(|res| CommandOutput::from_result(&res));
        Self {
            id: r.id,
            state: r.state,
            output,
            error_code: r.error_code.clone(),
            error_message: r.error_message.clone(),
            progress_percent: r.progress_percent,
            progress_message: r.progress_message.clone(),
        }
    }
}

/// Options for [`super::AgentHub::dispatch`].
#[derive(Debug, Clone)]
pub struct DispatchOptions {
    /// How long the command may wait for the agent to be reachable.
    pub deliver_within: Duration,
    /// Overall deadline from dispatch (delivery + execution), capped at
    /// [`MAX_COMMAND_TIMEOUT`]. `None` (no deadline) is only accepted for
    /// [`AgentCommand::long_running`] kinds.
    pub timeout: Option<Duration>,
    /// Deduplicates repeated dispatches for the same server.
    pub idempotency_key: Option<String>,
    /// Who asked (shown in the command row; e.g. `user:<id>`, `job:<id>`).
    pub requested_by: String,
}

impl Default for DispatchOptions {
    fn default() -> Self {
        Self {
            deliver_within: Duration::from_secs(60),
            timeout: Some(Duration::from_secs(300)),
            idempotency_key: None,
            requested_by: "system".to_owned(),
        }
    }
}

/// Command API failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CommandError {
    /// The server does not exist or was removed.
    #[error("server {0} does not exist")]
    UnknownServer(ServerId),
    /// The command does not exist.
    #[error("agent command {0} does not exist")]
    UnknownCommand(AgentCommandId),
    /// Waiting gave up (the command keeps going).
    #[error("timed out waiting for agent command {0}")]
    WaitTimeout(AgentCommandId),
    /// The agent's stream closed while a direct request was running.
    #[error("the agent disconnected")]
    Disconnected,
    /// The agent replied with something unexpected.
    #[error("unexpected agent reply: {0}")]
    Protocol(String),
    /// A command that is not long-running was dispatched without a timeout.
    #[error("agent command '{0}' needs a timeout")]
    NoTimeout(&'static str),
    /// A command carrying secrets was queued without a keyring.
    #[error("agent command '{0}' carries secrets and must be sealed")]
    NeedsKeyring(&'static str),
    /// Sealing the payload failed.
    #[error("cannot seal the command payload: {0}")]
    Seal(String),
    /// Database error.
    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<CommandError> for kubeify_core::Error {
    fn from(e: CommandError) -> Self {
        match e {
            CommandError::UnknownServer(id) => Self::NotFound {
                kind: "server",
                id: id.to_string(),
            },
            CommandError::UnknownCommand(id) => Self::NotFound {
                kind: "agent command",
                id: id.to_string(),
            },
            CommandError::WaitTimeout(_) => Self::Timeout,
            CommandError::Disconnected => Self::Unavailable("the agent disconnected".into()),
            CommandError::Db(d) => d.into(),
            other => Self::internal(other),
        }
    }
}

/// What changed about a command (from `LISTEN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandNotice {
    /// Command.
    pub id: AgentCommandId,
    /// What happened.
    pub kind: NoticeKind,
}

/// Kinds of command notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// Progress was recorded.
    Progress,
    /// Output was stored.
    Log,
    /// The command reached a terminal state.
    Finished,
}

impl NoticeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Progress => "progress",
            Self::Log => "log",
            Self::Finished => "finished",
        }
    }
}

/// Payload on [`db::CHANNEL_COMMAND_EVENTS`].
#[must_use]
pub fn notice_payload(id: AgentCommandId, kind: NoticeKind) -> String {
    format!("{id}:{}", kind.as_str())
}

/// Parses a [`db::CHANNEL_COMMAND_EVENTS`] payload.
#[must_use]
pub fn parse_notice(payload: &str) -> Option<CommandNotice> {
    let (id, kind) = payload.split_once(':')?;
    let kind = match kind {
        "progress" => NoticeKind::Progress,
        "log" => NoticeKind::Log,
        "finished" => NoticeKind::Finished,
        _ => return None,
    };
    Some(CommandNotice {
        id: id.parse().ok()?,
        kind,
    })
}

/// What the command channel carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// A command was queued.
    Queued(AgentCommandId),
    /// Cancellation was requested.
    Cancel(AgentCommandId),
}

/// Payload on [`db::CHANNEL_COMMANDS`].
#[must_use]
pub fn route_payload(r: Route) -> String {
    match r {
        Route::Queued(id) => format!("queue:{id}"),
        Route::Cancel(id) => format!("cancel:{id}"),
    }
}

/// Parses a [`db::CHANNEL_COMMANDS`] payload.
#[must_use]
pub fn parse_route(payload: &str) -> Option<Route> {
    let (kind, id) = payload.split_once(':')?;
    let id = id.parse().ok()?;
    match kind {
        "queue" => Some(Route::Queued(id)),
        "cancel" => Some(Route::Cancel(id)),
        _ => None,
    }
}

/// Maps a protobuf status to a terminal state.
#[must_use]
pub fn state_of(status: i32) -> CommandState {
    match pb::command_result::Status::try_from(status) {
        Ok(pb::command_result::Status::Succeeded) => CommandState::Succeeded,
        Ok(pb::command_result::Status::Cancelled) => CommandState::Cancelled,
        Ok(pb::command_result::Status::TimedOut) => CommandState::TimedOut,
        Ok(pb::command_result::Status::Unsupported) => CommandState::Unsupported,
        _ => CommandState::Failed,
    }
}

/// Inserts a command row and its routing notification inside `conn` (the
/// caller's transaction, so a job can queue agent work atomically with its
/// own writes). Returns the row and whether it was newly created. Commands
/// that carry secrets ([`AgentCommand::carries_secrets`]) need
/// [`queue_sealed_in`].
pub async fn queue_in(
    conn: &mut sqlx::PgConnection,
    server_id: ServerId,
    command: &AgentCommand,
    opts: &DispatchOptions,
) -> Result<(CommandRecord, bool), CommandError> {
    queue_sealed_in(conn, None, server_id, command, opts).await
}

/// What a command names that leads to its org.
#[derive(Debug, Clone, Copy)]
enum OrgHint {
    Org(uuid::Uuid),
    Resource(uuid::Uuid),
    Backup(uuid::Uuid),
}

/// The org a secret-carrying command was queued for (`None`: instance
/// work, or nothing says), recorded so deleting the org purges it.
async fn org_of(
    conn: &mut sqlx::PgConnection,
    command: &AgentCommand,
) -> Result<Option<kubeify_core::OrgId>, DbError> {
    let id = match command.org_hint() {
        None => None,
        Some(OrgHint::Org(id)) => Some(id),
        Some(OrgHint::Resource(id)) => {
            sqlx::query_scalar::<_, uuid::Uuid>("SELECT org_id FROM resources WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *conn)
                .await?
        }
        Some(OrgHint::Backup(id)) => {
            sqlx::query_scalar::<_, uuid::Uuid>("SELECT org_id FROM backups WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *conn)
                .await?
        }
    };
    Ok(id.map(kubeify_core::OrgId::from_uuid))
}

/// Encryption context of a sealed command payload (instance data key,
/// bound to the command ID).
#[must_use]
pub fn sealed_context(id: AgentCommandId) -> SecretContext {
    SecretContext::instance("agent_command.payload").for_object(id)
}

/// [`queue_in`] that stores the payload of a secret-carrying command
/// encrypted with the instance data key (`keyring` required for those).
pub async fn queue_sealed_in(
    conn: &mut sqlx::PgConnection,
    keyring: Option<&Keyring>,
    server_id: ServerId,
    command: &AgentCommand,
    opts: &DispatchOptions,
) -> Result<(CommandRecord, bool), CommandError> {
    let server = db::get_server(&mut *conn, server_id)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or(CommandError::UnknownServer(server_id))?;
    let timeout = match opts.timeout {
        Some(t) if command.long_running() => Some(t.min(MAX_LONG_COMMAND_TIMEOUT)),
        Some(t) => Some(t.min(MAX_COMMAND_TIMEOUT)),
        None if command.long_running() => None,
        None => return Err(CommandError::NoTimeout(command.kind())),
    };
    let now = OffsetDateTime::now_utc();
    let to_time = |d: Duration| time::Duration::try_from(d).unwrap_or(time::Duration::MAX);
    let deadline = timeout.map(|t| now + to_time(t));
    let deliver_by = match deadline {
        Some(d) => (now + to_time(opts.deliver_within)).min(d),
        None => now + to_time(opts.deliver_within),
    };
    // The agent enforces the remaining time after delivery.
    let id = AgentCommandId::generate();
    let plain = zeroize::Zeroizing::new(
        command
            .to_proto(timeout, opts.idempotency_key.as_deref())
            .encode_to_vec(),
    );
    let sealed = command.carries_secrets();
    let org_id = if sealed {
        org_of(&mut *conn, command).await?
    } else {
        None
    };
    let payload = if sealed {
        let keyring = keyring.ok_or(CommandError::NeedsKeyring(command.kind()))?;
        keyring
            .encrypt(&sealed_context(id), &plain)
            .await
            .map_err(|e| CommandError::Seal(e.to_string()))?
    } else {
        plain.to_vec()
    };
    let (record, created) = db::insert_command(
        conn,
        &db::NewCommand {
            id,
            server_id: server.id,
            kind: command.kind(),
            payload: &payload,
            idempotency_key: opts.idempotency_key.as_deref(),
            requested_by: &opts.requested_by,
            deliver_by,
            deadline,
            sealed,
            org_id,
        },
    )
    .await?;
    if created {
        db::notify(
            &mut *conn,
            db::CHANNEL_COMMANDS,
            &route_payload(Route::Queued(record.id)),
        )
        .await?;
    }
    Ok((record, created))
}

/// Requests cancellation of a command (any instance).
pub async fn request_cancel(
    pool: &PgPool,
    id: AgentCommandId,
    reason: &str,
) -> Result<CommandState, CommandError> {
    let mut tx = pool.begin().await.map_err(DbError::from)?;
    let state = db::request_cancel(&mut tx, id, reason)
        .await?
        .ok_or(CommandError::UnknownCommand(id))?;
    if state == CommandState::Running {
        db::notify(
            &mut *tx,
            db::CHANNEL_COMMANDS,
            &route_payload(Route::Cancel(id)),
        )
        .await?;
    } else if state == CommandState::Cancelled {
        db::notify(
            &mut *tx,
            db::CHANNEL_COMMAND_EVENTS,
            &notice_payload(id, NoticeKind::Finished),
        )
        .await?;
    }
    tx.commit().await.map_err(DbError::from)?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_roundtrip() {
        let id = AgentCommandId::generate();
        for r in [Route::Queued(id), Route::Cancel(id)] {
            assert_eq!(parse_route(&route_payload(r)), Some(r));
        }
        for k in [NoticeKind::Progress, NoticeKind::Log, NoticeKind::Finished] {
            assert_eq!(
                parse_notice(&notice_payload(id, k)),
                Some(CommandNotice { id, kind: k })
            );
        }
        assert_eq!(parse_route("queue:nope"), None);
        assert_eq!(
            parse_route("other:0190a0a0-0000-7000-8000-000000000000"),
            None
        );
        assert_eq!(parse_notice("x"), None);
    }

    #[test]
    fn commands_encode_their_kind() {
        let c = AgentCommand::Sleep(Duration::from_secs(9999))
            .to_proto(Some(Duration::from_secs(5)), Some("k"));
        let Some(pb::command::Kind::Sleep(s)) = c.kind else {
            panic!("not sleep")
        };
        assert_eq!(s.duration.unwrap().seconds, 600, "capped");
        assert_eq!(c.idempotency_key, "k");
        assert_eq!(c.timeout.unwrap().seconds, 5);
        assert_eq!(AgentCommand::Ping.kind(), "ping");
        assert_eq!(
            AgentCommand::Metrics {
                include_docker_disk: false
            }
            .kind(),
            "metrics_snapshot"
        );
    }

    #[test]
    fn github_runner_is_long_running_sealed_and_redacted() {
        let org = uuid::Uuid::now_v7();
        let cmd = AgentCommand::GithubRunner(Box::new(pb::GithubRunner {
            org_id: org.to_string(),
            runner_name: format!("kubeify-{}", uuid::Uuid::now_v7()),
            jit_config: "private-material".into(),
            cache_key: String::new(),
            slot: 1,
            ..Default::default()
        }));
        assert!(cmd.carries_secrets());
        assert!(cmd.long_running());
        assert!(matches!(cmd.org_hint(), Some(OrgHint::Org(id)) if id == org));
        let wire = cmd.to_proto(Some(MAX_LONG_COMMAND_TIMEOUT), None);
        assert!(!format!("{wire:?}").contains("private-material"));
        assert!(matches!(
            wire.kind,
            Some(pb::command::Kind::GithubRunner(_))
        ));
    }

    #[test]
    fn status_mapping() {
        use pb::command_result::Status;
        assert_eq!(state_of(Status::Succeeded.into()), CommandState::Succeeded);
        assert_eq!(
            state_of(Status::Unsupported.into()),
            CommandState::Unsupported
        );
        assert_eq!(state_of(Status::TimedOut.into()), CommandState::TimedOut);
        assert_eq!(state_of(99), CommandState::Failed);
    }
}
