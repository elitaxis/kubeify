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
    /// Why the running release's contract migrations must wait — the same
    /// rule (and rows) as the control plane's contract step
    /// ([`super::run::contract_blockers`]); empty: they may run.
    pub contract_blockers: Vec<String>,
    /// Control-plane hosts (not removed).
    pub control_plane_hosts: usize,
    /// The active update run, if any (`from → to, state`).
    pub active_run: Option<String>,
    /// Who holds the control-plane replacement lease, if anyone.
    pub replacement_lease: Option<String>,
    /// Something is Tailscale only (decision n94): why a release that does
    /// not know it cannot be rolled back to ("doesn’t know …").
    pub tailscale_only: Option<String>,
    /// The releases that ran here and know Tailscale-only domains.
    pub tailscale_releases: Vec<String>,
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
    let servers = servers_db::list_servers(pool, false).await?;
    let agents = servers
        .iter()
        .filter(|s| s.is_control_plane && !s.gone)
        .map(|s| AgentRow {
            id: s.id.to_string(),
            version: s.agent_version.clone(),
            online: s.status == ServerStatus::Online,
        })
        .collect();
    let control_plane_hosts = servers
        .iter()
        .filter(|s| s.is_control_plane && s.removed_at.is_none() && !s.gone)
        .count();
    let contract_blockers = super::run::contract_blockers(
        &super::run::contract_instances(pool).await?,
        &servers,
        &[],
        &current_version().to_string(),
    );
    let active_run = db::active_run(pool)
        .await?
        .map(|r| format!("{} → {}, {}", r.from_version, r.to_version, r.state));
    let replacement_lease = db::replacement_lease(pool).await?.map(|l| l.holder);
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
        contract_blockers,
        control_plane_hosts,
        active_run,
        replacement_lease,
        tailscale_only: crate::tailscale::blocks_rollback(
            &mut *pool.acquire().await.map_err(kubeify_db::DbError::from)?,
        )
        .await?,
        tailscale_releases: servers_db::releases_with(
            pool,
            crate::tailscale::CONTROL_PLANE_FEATURE,
        )
        .await?,
    })
}

/// How long a `kubeify update` lease lasts unless given back.
pub const LEASE_TTL_SECS: i64 = 3 * 3600;

/// `kubeify-server update lease acquire`: before `kubeify update` replaces
/// its host. Refused while an update run is active, while another
/// `kubeify update` holds the lease, and — in a multi-host control plane —
/// when no other healthy instance would keep serving
/// ([`kubeify_release::update::may_replace`]). `force` (with a reason)
/// skips the guards and is audited.
pub async fn acquire_lease(
    pool: &PgPool,
    holder: &str,
    force: bool,
    reason: Option<&str>,
) -> Result<serde_json::Value, Error> {
    let refuse = |why: String| Ok(serde_json::json!({ "acquired": false, "reason": why }));
    let holder = holder.trim();
    if holder.is_empty() || holder.len() > 200 {
        return Err(Error::PreconditionFailed("invalid lease holder".into()));
    }
    let reason = reason.map(str::trim).filter(|r| !r.is_empty());
    if force && reason.is_none() {
        return Err(Error::PreconditionFailed(
            "forcing needs a reason (it is audited)".into(),
        ));
    }
    let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
    db::lock_replacement(&mut tx).await?;
    if !force {
        if let Some(r) = db::active_run(&mut *tx).await? {
            return refuse(format!(
                "an update run is in progress ({} → {}, {}); the control plane replaces the \
                 hosts itself",
                r.from_version, r.to_version, r.state
            ));
        }
        let hosts = servers_db::list_servers(&mut *tx, false)
            .await?
            .iter()
            .filter(|s| s.is_control_plane && s.removed_at.is_none() && !s.gone)
            .count();
        let since = OffsetDateTime::now_utc() - time::Duration::seconds(30);
        let live = db::live_instances(&mut *tx, since).await?.len();
        let elsewhere = u32::try_from(live.saturating_sub(1)).unwrap_or(0);
        let hosts32 = u32::try_from(hosts).unwrap_or(u32::MAX);
        if !kubeify_release::update::may_replace(elsewhere, hosts32) {
            return refuse(format!(
                "{hosts} control-plane hosts but no other healthy instance ({live} live): \
                 replacing this host would leave the API without a healthy instance; update \
                 from the dashboard, or wait until another host is healthy"
            ));
        }
    }
    if !db::take_replacement_lease(&mut tx, holder, LEASE_TTL_SECS, force, reason).await? {
        let other = db::replacement_lease(&mut *tx).await?;
        return refuse(match other {
            Some(l) => format!(
                "`kubeify update` on {} is replacing its host (lease until {})",
                l.holder, l.expires_at
            ),
            None => "another host replacement is in progress".into(),
        });
    }
    if force {
        crate::audit::record_system(
            &mut tx,
            crate::audit::AuditEntry::new(
                "self_update.cli_forced",
                crate::audit::AuditTarget::instance("control_plane", None, holder.to_owned()),
            )
            .metadata(serde_json::json!({ "holder": holder, "reason": reason })),
        )
        .await?;
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(serde_json::json!({ "acquired": true }))
}

/// Whether the control plane's hosts are being replaced: by an update or
/// rollback run (not in its last step, the other servers' agents), or under
/// a lease. None starts before the caller's transaction ends.
pub async fn replacing(conn: &mut sqlx::PgConnection) -> Result<bool, kubeify_db::DbError> {
    db::lock_replacement(&mut *conn).await?;
    let run = db::active_run(&mut *conn).await?.is_some_and(|r| {
        r.kind != "agents"
            && r.current_step.as_deref() != Some(kubeify_release::update::Step::Agents.key())
    });
    Ok(run || db::replacement_lease(&mut *conn).await?.is_some())
}

/// `kubeify-server update lease reserve`: the new release, right before it
/// replaces the old one, when that one could not be asked for a lease
/// (`kubeify update --force`, or a server too old to give one). While it is
/// held nothing can become Tailscale only (n94), so an update that fails its
/// checks finds nothing the old release would open to the internet. A lease
/// or an update run that is there already does the same: nothing changes.
/// Given back by [`record_cli_update`], once the update is confirmed.
pub async fn reserve_lease(pool: &PgPool, holder: &str) -> Result<serde_json::Value, Error> {
    let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
    let held = replacing(&mut tx).await?;
    if !held {
        db::reserve_replacement(&mut tx, holder.trim(), LEASE_TTL_SECS).await?;
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(serde_json::json!({ "reserved": !held }))
}

/// `kubeify-server update lease release`.
pub async fn release_lease(pool: &PgPool, holder: &str) -> Result<serde_json::Value, Error> {
    let released = db::release_replacement_lease(pool, holder.trim()).await?;
    Ok(serde_json::json!({ "released": released }))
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
    // The update passed its checks: no automatic rollback comes any more.
    db::release_reserved(pool).await?;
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
