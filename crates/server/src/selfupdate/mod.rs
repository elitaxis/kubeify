//! Kubeify's own self-update (Phase 8, spec §1 "Updates for Kubeify
//! itself", decision D6).
//!
//! - **Discovery** ([`discovery`]): the leader reads the channel pointer(s)
//!   of the release source (GitHub Releases or a mirror; `file://` mirrors
//!   through the control-plane host's agent), fetches the newest offered
//!   release's manifest and minisign signature, verifies them with the key
//!   embedded at build time ([`trust_key`]; development builds only with a
//!   development key, never for the official location), checks
//!   compatibility, stores the verified manifest and records
//!   `self_update.available` once per release (Phase 9 notifies on it).
//!   Air-gapped installs upload the manifest instead (verified the same way).
//! - **Plans** ([`plan`]): versions, images by digest, the expand and
//!   contract migrations still to run, the control-plane hosts (one at a
//!   time) and the agent batches.
//! - **Runs** ([`run`]): a durable, resumable job (`self_update.run`) with
//!   steps — preflight (signature, compatibility, self-backup recency,
//!   agents online), each control-plane host in turn (its agent starts
//!   `kubeify update` detached: download, pull, expand migrations while the
//!   old release serves, readiness-gated swap; the job then checks the new
//!   instance and the host's agent and rolls back on failure), contract
//!   migrations once every instance runs the new release, then agents in
//!   batches (canary first; stop beyond the failure threshold; failed agents
//!   restore their previous binary themselves).
//! - **Schedule** ([`window`]): optional automatic updates in a weekly
//!   window.
//! - **Agents** ([`agents`]): per-server agent version, target and "update
//!   this agent" (used by the server's Updates tab too).

pub mod admin;
pub mod agents;
pub mod discovery;
pub mod plan;
pub mod run;
pub mod window;

use std::sync::Arc;
use std::time::Duration;

use kubeify_core::{Error, ServerId};
use kubeify_db::self_update as db;
use kubeify_db::servers::{self as servers_db, ServerStatus};
use kubeify_db::{DbError, LeaderConfig, LeaderElection};
use kubeify_proto::agent::v1 as pb;
use kubeify_release::manifest::{self, Manifest};
use kubeify_release::source::ReleaseSource;
use kubeify_release::trust;
use semver::Version;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::metrics::Metrics;
use crate::state::AppState;

/// Leader role of discovery and the auto-update window.
pub const ROLE: &str = "self-update";
/// How often the leader looks at the schedule.
pub const TICK: Duration = Duration::from_secs(60);
/// An instance whose heartbeat is older than this is not live.
pub const LIVE_WITHIN: Duration = Duration::from_secs(30);

static TEST_VERSION: std::sync::RwLock<Option<Version>> = std::sync::RwLock::new(None);

/// The version this instance runs.
#[must_use]
pub fn current_version() -> Version {
    if let Ok(g) = TEST_VERSION.read()
        && let Some(v) = g.as_ref()
    {
        return v.clone();
    }
    crate::build_info::VERSION
        .parse()
        .unwrap_or_else(|_| Version::new(0, 0, 0))
}

/// Test hook: pretends this process runs `v` (`None`: the real version).
#[doc(hidden)]
pub fn set_test_version(v: Option<Version>) {
    if let Ok(mut g) = TEST_VERSION.write() {
        *g = v;
    }
}

/// A finished agent command, as the self-updater needs it.
#[derive(Debug, Clone)]
pub struct Reply {
    /// Output of a successful command.
    pub output: Option<CommandOutput>,
    /// Failure code.
    pub error_code: Option<String>,
    /// Failure message.
    pub error_message: Option<String>,
    /// Final state (`succeeded`, `failed`, …).
    pub state: String,
}

/// How the self-updater reaches agents (tests replace it).
#[async_trait::async_trait]
pub trait AgentLink: Send + Sync + std::fmt::Debug {
    /// Runs `cmd` on `server`'s agent and waits for the result.
    async fn run(
        &self,
        state: &AppState,
        server: ServerId,
        cmd: AgentCommand,
        opts: DispatchOptions,
    ) -> Result<Reply, String>;
}

/// Through the agent hub (production).
#[derive(Debug)]
struct HubLink;

#[async_trait::async_trait]
impl AgentLink for HubLink {
    async fn run(
        &self,
        state: &AppState,
        server: ServerId,
        cmd: AgentCommand,
        opts: DispatchOptions,
    ) -> Result<Reply, String> {
        let hub = crate::backup::hub(state).map_err(|e| e.public_message())?;
        let out = hub
            .run(server, &cmd, &opts)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Reply {
            output: out.output,
            error_code: out.error_code,
            error_message: out.error_message,
            state: out.state.as_str().to_owned(),
        })
    }
}

static TEST_LINK: std::sync::RwLock<Option<Arc<dyn AgentLink>>> = std::sync::RwLock::new(None);

/// Test hook: replaces how agents are reached in this process.
#[doc(hidden)]
pub fn set_test_link(link: Option<Arc<dyn AgentLink>>) {
    if let Ok(mut g) = TEST_LINK.write() {
        *g = link;
    }
}

/// Runs an agent command for the self-updater.
pub async fn agent_run(
    state: &AppState,
    server: ServerId,
    cmd: AgentCommand,
    opts: DispatchOptions,
) -> Result<Reply, String> {
    let link: Arc<dyn AgentLink> = match TEST_LINK.read() {
        Ok(g) => g.clone().unwrap_or_else(|| Arc::new(HubLink)),
        Err(_) => Arc::new(HubLink),
    };
    link.run(state, server, cmd, opts).await
}

/// Where releases come from: `updates.download_url`, else the install's
/// recorded `--download-url`, else GitHub Releases.
pub async fn source_url(state: &AppState) -> String {
    if let Some(u) = &state.config.updates.download_url {
        return u.clone();
    }
    let recorded = kubeify_db::self_backup::settings(&state.pool)
        .await
        .ok()
        .and_then(|s| s.install_settings)
        .and_then(|v| serde_json::from_value::<kubeify_core::selfbackup::InstallSettings>(v).ok())
        .map(|s| s.download_url)
        .filter(|u| !u.trim().is_empty());
    recorded.unwrap_or_else(|| trust::OFFICIAL_DOWNLOAD_URL.to_owned())
}

/// The registry mirror the installer recorded, if any.
pub async fn registry_mirror(state: &AppState) -> Option<String> {
    kubeify_db::self_backup::settings(&state.pool)
        .await
        .ok()
        .and_then(|s| s.install_settings)
        .and_then(|v| serde_json::from_value::<kubeify_core::selfbackup::InstallSettings>(v).ok())
        .and_then(|s| s.registry)
}

/// The key release manifests are verified with. `source`: where the
/// manifest came from (`None`: uploaded by an administrator).
pub fn trust_key(
    state: &AppState,
    source: Option<&str>,
) -> Result<(minisign_verify::PublicKey, bool), Error> {
    trust_key_for(&state.config.updates, source)
}

/// [`trust_key`] from the configuration alone.
pub fn trust_key_for(
    cfg: &crate::config::UpdatesConfig,
    source: Option<&str>,
) -> Result<(minisign_verify::PublicKey, bool), Error> {
    let embedded = trust::embedded();
    let path = &cfg.dev_trust_key_file;
    let dev = match embedded.kind {
        trust::BuildKind::Development => std::fs::read_to_string(path).ok(),
        trust::BuildKind::Release => None,
    };
    let label = path.display().to_string();
    trust::resolve(
        embedded,
        source,
        dev.as_deref().map(|t| (label.as_str(), t)),
    )
    .map_err(|e| Error::PreconditionFailed(e.0))
}

/// Verifies a manifest + signature (optionally for `version`).
pub fn verify(
    state: &AppState,
    bytes: &[u8],
    signature: &str,
    source: Option<&str>,
    version: Option<&Version>,
) -> Result<Manifest, Error> {
    verify_for(&state.config.updates, bytes, signature, source, version)
}

/// [`verify`] from the configuration alone.
pub fn verify_for(
    cfg: &crate::config::UpdatesConfig,
    bytes: &[u8],
    signature: &str,
    source: Option<&str>,
    version: Option<&Version>,
) -> Result<Manifest, Error> {
    let (key, _) = trust_key_for(cfg, source)?;
    manifest::verify(bytes, signature, &key, version).map_err(|e| {
        Error::InvalidInput(vec![kubeify_core::FieldError {
            field: "manifest".into(),
            code: "release_untrusted".into(),
            message: e.to_string(),
        }])
    })
}

/// The control-plane hosts (servers whose agent `kubeify install`
/// enrolled), in rollout order (by name).
pub async fn control_plane_hosts(state: &AppState) -> Result<Vec<servers_db::Server>, Error> {
    let mut hosts: Vec<_> = servers_db::list_servers(&state.pool, false)
        .await?
        .into_iter()
        // One declared gone for good is never updated or waited for.
        .filter(|s| s.is_control_plane && !s.gone)
        .collect();
    hosts.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(hosts)
}

/// Reads `path` (under `<base>/download/`) from the release source: over
/// HTTP(S) from here, or through an online control-plane host's agent for a
/// `file://` mirror (this container cannot see host paths).
pub async fn fetch_release_file(
    state: &AppState,
    base: &str,
    path: &str,
    limit: u64,
) -> Result<Option<Vec<u8>>, Error> {
    if base.starts_with("file://") {
        let host = control_plane_hosts(state)
            .await?
            .into_iter()
            .find(|s| s.status == ServerStatus::Online)
            .ok_or_else(|| {
                Error::Unavailable(
                    "The update files are on the main Kubeify server. Reconnect its Kubeify agent to read them."
                        .into(),
                )
            })?;
        let out = agent_run(
            state,
            host.id,
            AgentCommand::ReleaseFetch(Box::new(pb::ReleaseFetch {
                base_url: base.to_owned(),
                path: path.to_owned(),
            })),
            DispatchOptions {
                deliver_within: Duration::from_secs(30),
                timeout: Some(Duration::from_secs(120)),
                idempotency_key: None,
                requested_by: "self-update".into(),
            },
        )
        .await
        .map_err(Error::Unavailable)?;
        return match (out.output, out.error_code.as_deref()) {
            (Some(CommandOutput::ReleaseFile(f)), _) => Ok(Some(f.data)),
            (_, Some("not_found")) => Ok(None),
            _ => Err(Error::Unavailable(out.error_message.unwrap_or_else(|| {
                format!("Kubeify couldn’t read {path}. Details: {}", out.state)
            }))),
        };
    }
    let src = ReleaseSource::new(base)
        .with_user_agent(format!("kubeify-server/{}", crate::build_info::VERSION));
    let url = format!("{}/download/{path}", src.base());
    let got = tokio::task::spawn_blocking(move || src.fetch(&url, limit))
        .await
        .map_err(|e| Error::Unavailable(e.to_string()))?;
    match got {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(Error::Unavailable(e.to_string())),
    }
}

/// Registers the job handler.
pub fn register(
    registry: &mut kubeify_db::queue::JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    registry.register(crate::jobs::Instrumented::new(
        run::SelfUpdateHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Starts discovery and the auto-update window (leader-elected).
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    let s = state.clone();
    vec![
        election,
        tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| leader_loop(s.clone(), leadership),
        )),
    ]
}

async fn leader_loop(state: AppState, leadership: kubeify_db::Leadership) {
    let tick = TICK.min(state.config.updates.check_interval);
    let mut every = tokio::time::interval(tick);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = leadership.lost() => return,
            _ = every.tick() => {}
        }
        let now = OffsetDateTime::now_utc();
        if state.config.updates.enabled
            && let Ok(s) = db::settings(&state.pool).await
        {
            let due = s.last_checked_at.is_none_or(|t| {
                now - t
                    >= time::Duration::try_from(state.config.updates.check_interval)
                        .unwrap_or(time::Duration::hours(6))
            });
            if due && let Err(e) = discovery::check(&state).await {
                tracing::warn!(error = %e, "release check failed");
            }
        }
        if let Err(e) = window::tick(&state, now).await {
            tracing::warn!(error = %e, "auto-update pass failed");
        }
    }
}

/// Server ID helper for steps keyed `control_plane:<id>`.
#[must_use]
pub fn step_server(key: &str) -> Option<ServerId> {
    key.split_once(':')
        .and_then(|(_, id)| id.parse::<uuid::Uuid>().ok())
        .map(ServerId::from)
}
