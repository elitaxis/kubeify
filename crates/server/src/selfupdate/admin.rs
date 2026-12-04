//! `kubeify-server update …` on the control-plane host (run inside the
//! server container by the `kubeify` CLI; JSON on stdout).
//!
//! - `status`: what `kubeify update` checks before and after a swap — the
//!   answering version, applied migrations, live instances, the
//!   control-plane hosts' agents, the self-backup policy and whether the
//!   running release's contract migrations already ran.
//! - `agents`: after a `kubeify update` on the host, record the release's
//!   signed manifest (verified) and start the agent rollout in batches.

use base64::Engine as _;
use kubeify_core::Error;
use kubeify_db::PgPool;
use kubeify_db::self_update as db;
use kubeify_db::servers::{self as servers_db, ServerStatus};
use serde::Serialize;
use time::OffsetDateTime;

use super::current_version;
use crate::config::Config;

/// A live instance.
#[derive(Debug, Clone, Serialize)]
pub struct InstanceRow {
    /// Version.
    pub version: String,
    /// Container host name.
    pub hostname: String,
}

/// A control-plane host's agent.
#[derive(Debug, Clone, Serialize)]
pub struct AgentRow {
    /// Server ID.
    pub id: String,
    /// Agent version.
    pub version: String,
    /// Connected.
    pub online: bool,
}

/// `update status`.
#[derive(Debug, Clone, Serialize)]
pub struct HostStatus {
    /// Version of this binary.
    pub version: String,
    /// Applied migration versions.
    pub applied: Vec<i64>,
    /// Live instances.
    pub instances: Vec<InstanceRow>,
    /// Control-plane hosts' agents.
    pub agents: Vec<AgentRow>,
    /// Newest successful self-backup (unix seconds).
    pub last_backup_at: Option<i64>,
    /// A recent self-backup is required before updates.
    pub require_backup: bool,
    /// How recent (hours).
    pub backup_max_age_hours: i64,
    /// Channel.
    pub channel: String,
    /// The contract migrations of the running release ran (through the
    /// control plane's update run): no rollback.
    pub contract_applied: bool,
}

/// `kubeify-server update status`.
pub async fn status(pool: &PgPool) -> Result<HostStatus, Error> {
    let settings = db::settings(pool).await?;
    let since = OffsetDateTime::now_utc() - time::Duration::seconds(30);
    let instances = db::live_instances(pool, since)
        .await?
        .into_iter()
        .map(|i| InstanceRow {
            version: i.version,
            hostname: i.hostname,
        })
        .collect();
    let agents = servers_db::list_servers(pool, false)
        .await?
        .into_iter()
        .filter(|s| s.is_control_plane)
        .map(|s| AgentRow {
            id: s.id.to_string(),
            version: s.agent_version,
            online: s.status == ServerStatus::Online,
        })
        .collect();
    let last = kubeify_db::self_backup::last_outcome(pool).await?;
    let contract_applied = db::last_run_to(pool, &current_version().to_string())
        .await?
        .is_some_and(|r| r.contract_applied_at.is_some());
    Ok(HostStatus {
        version: current_version().to_string(),
        applied: kubeify_db::migrate::applied(pool)
            .await?
            .into_iter()
            .collect(),
        instances,
        agents,
        last_backup_at: last.last_success_at.map(OffsetDateTime::unix_timestamp),
        require_backup: settings.require_backup,
        backup_max_age_hours: i64::from(settings.backup_max_age_hours),
        channel: settings.channel,
        contract_applied,
    })
}

/// `kubeify-server update agents`: verify and store the release this binary
/// is, then roll the agents (when any is behind).
pub async fn record_cli_update(
    pool: &PgPool,
    config: &Config,
    from: &str,
    manifest_b64: &str,
    signature_b64: &str,
) -> Result<serde_json::Value, Error> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let bad = |what: &str| {
        Error::InvalidInput(vec![kubeify_core::FieldError {
            field: what.into(),
            code: "invalid".into(),
            message: "not base64".into(),
        }])
    };
    let bytes = b64
        .decode(manifest_b64.trim())
        .map_err(|_| bad("manifest"))?;
    let sig = b64
        .decode(signature_b64.trim())
        .map_err(|_| bad("signature"))?;
    let sig = String::from_utf8(sig).map_err(|_| bad("signature"))?;
    let me = current_version();
    let m = super::verify_for(&config.updates, &bytes, &sig, None, Some(&me))?;
    db::upsert_release(
        pool,
        &db::NewRelease {
            version: &m.version.to_string(),
            channel: m.channel.as_str(),
            manifest: &bytes,
            signature: &sig,
            released_at: m.released_at,
            source: "upload",
            uploaded_by: None,
        },
    )
    .await?;
    let behind = servers_db::list_servers(pool, false)
        .await?
        .into_iter()
        .filter(|s| !s.is_control_plane)
        .any(|s| {
            s.agent_version
                .parse::<semver::Version>()
                .map_or(true, |v| v < me)
        });
    if !behind {
        return Ok(serde_json::json!({ "run_id": null, "agents": "up to date" }));
    }
    let id = super::run::start_agents(pool, from, &me.to_string(), "cli", None).await?;
    Ok(serde_json::json!({ "run_id": id }))
}
