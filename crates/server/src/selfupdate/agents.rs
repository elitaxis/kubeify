//! Per-server agent version state and "update this agent" — what the
//! dashboard's Settings → Updates list and each server's Updates tab
//! (host maintenance) show for the Kubeify agent.
//!
//! The **target** of every agent is the control plane's release (the
//! version of the instance answering). An agent is behind when its
//! reported version is older; it is updated with the signed manifest of
//! that release (it must be stored: discovered, uploaded, or recorded by
//! `kubeify update`).

use kubeify_core::{Error, ServerId};
use kubeify_db::DbError;
use kubeify_db::self_update as db;
use kubeify_db::servers::{self as servers_db, ServerStatus};
use semver::Version;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{current_version, discovery, run, source_url};
use crate::state::AppState;

/// The last update of a server's agent.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AgentUpdateView {
    /// `updating`, `succeeded`, `failed`, `rolled_back`.
    pub state: String,
    /// Version before.
    pub from_version: String,
    /// Target.
    pub to_version: String,
    /// Why it failed.
    pub error: Option<String>,
    /// The update run, if part of one.
    pub run_id: Option<Uuid>,
    /// Started.
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

/// A server's Kubeify agent: current vs target version.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AgentVersionView {
    /// Server ID.
    pub server_id: Uuid,
    /// Server name.
    pub name: String,
    /// Control-plane host (its agent is updated with the control plane).
    pub is_control_plane: bool,
    /// Connected now.
    pub online: bool,
    /// Version the agent reports (empty before its first connection).
    pub current_version: String,
    /// Version it should run: the control plane's release.
    pub target_version: String,
    /// Older than the target.
    pub update_available: bool,
    /// "Update this agent" is possible now (online, behind, the release's
    /// signed manifest is known, no update of it and no update run in
    /// progress), else why not.
    pub can_update: bool,
    /// Why it cannot be updated now.
    pub blocked_reason: Option<String>,
    /// Release notes of the target.
    pub release_notes_url: String,
    /// The last agent update.
    pub last_update: Option<AgentUpdateView>,
}

fn last(u: Option<db::AgentUpdate>) -> Option<AgentUpdateView> {
    u.map(|u| AgentUpdateView {
        state: u.state,
        from_version: u.from_version,
        to_version: u.to_version,
        error: u.error,
        run_id: u.run_id,
        started_at: u.started_at,
        finished_at: u.finished_at,
    })
}

fn view(
    s: &servers_db::Server,
    update: Option<db::AgentUpdate>,
    target: &Version,
    release_known: bool,
    run_active: bool,
    lease: Option<&str>,
) -> AgentVersionView {
    let current: Option<Version> = s.agent_version.parse().ok();
    let behind = current.as_ref().is_none_or(|c| c < target);
    let online = s.status == ServerStatus::Online;
    let updating = update.as_ref().is_some_and(|u| u.state == "updating");
    let blocked = if !behind {
        Some("the agent is up to date".to_owned())
    } else if run_active {
        Some(
            "a Kubeify update run is in progress; it updates the agents itself (wait for it to \
             finish)"
                .to_owned(),
        )
    } else if let Some(holder) = lease {
        Some(lease_blocked(holder))
    } else if !online {
        Some("the agent is offline".to_owned())
    } else if updating {
        Some("an update of this agent is running".to_owned())
    } else if !release_known {
        Some(format!(
            "the signed manifest of {target} is not known to the control plane (check for \
             updates, or upload it in Settings → Updates)"
        ))
    } else {
        None
    };
    AgentVersionView {
        server_id: s.id.as_uuid(),
        name: s.name.clone(),
        is_control_plane: s.is_control_plane,
        online,
        current_version: s.agent_version.clone(),
        target_version: target.to_string(),
        update_available: behind,
        can_update: blocked.is_none(),
        blocked_reason: blocked,
        release_notes_url: format!("https://github.com/elitaxis/kubeify/releases/tag/v{target}"),
        last_update: last(update),
    }
}

/// Why an agent update waits while `kubeify update`/a plain upgrade holds
/// the control-plane replacement lease (DS 7–8 N4): that update swaps the
/// agents itself.
fn lease_blocked(holder: &str) -> String {
    format!(
        "a control-plane host is being replaced ({holder}); it updates the agents itself (wait \
         for it to finish)"
    )
}

async fn release_known(state: &AppState, target: &Version) -> bool {
    discovery::verified_release(state, &target.to_string())
        .await
        .is_ok()
}

/// Every server's agent.
pub async fn list(state: &AppState) -> Result<Vec<AgentVersionView>, Error> {
    let target = current_version();
    let known = release_known(state, &target).await;
    let run_active = db::active_run(&state.pool).await?.is_some();
    let lease = db::replacement_lease(&state.pool).await?.map(|l| l.holder);
    let updates = db::agent_updates(&state.pool).await?;
    let servers = servers_db::list_servers(&state.pool, false).await?;
    Ok(servers
        .iter()
        .map(|s| {
            let u = updates
                .iter()
                .find(|u| u.server_id == s.id.as_uuid())
                .cloned();
            view(s, u, &target, known, run_active, lease.as_deref())
        })
        .collect())
}

/// One server's agent.
pub async fn get(state: &AppState, server: ServerId) -> Result<AgentVersionView, Error> {
    let s = servers_db::get_server(&state.pool, server)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| Error::NotFound {
            kind: "server",
            id: server.to_string(),
        })?;
    let target = current_version();
    let known = release_known(state, &target).await;
    let run_active = db::active_run(&state.pool).await?.is_some();
    let lease = db::replacement_lease(&state.pool).await?.map(|l| l.holder);
    let u = db::agent_update(&state.pool, server.as_uuid()).await?;
    Ok(view(&s, u, &target, known, run_active, lease.as_deref()))
}

/// "Update this agent": starts the update in the background and returns
/// the server's agent state (`last_update.state = updating`).
pub async fn start_update(
    state: &AppState,
    server: ServerId,
    by: Option<Uuid>,
) -> Result<AgentVersionView, Error> {
    let v = get(state, server).await?;
    if let Some(why) = &v.blocked_reason {
        return Err(Error::PreconditionFailed(why.clone()));
    }
    let (_, release) = discovery::verified_release(state, &v.target_version).await?;
    let download_url = source_url(state).await;
    let s = servers_db::get_server(&state.pool, server)
        .await?
        .ok_or_else(|| Error::NotFound {
            kind: "server",
            id: server.to_string(),
        })?;
    // Recorded before returning so the caller sees "updating" at once; a
    // conditional transition, so two updates never own this agent (the
    // view above may be stale by now). Under the replacement lock, so a
    // host replacement's lease taken meanwhile is seen (DS 7–8 N4).
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    db::lock_replacement(&mut tx).await?;
    if let Some(l) = db::replacement_lease(&mut *tx).await? {
        return Err(Error::PreconditionFailed(lease_blocked(&l.holder)));
    }
    if !db::start_agent_update(
        &mut *tx,
        server.as_uuid(),
        None,
        &v.current_version,
        &release.version,
        by,
    )
    .await?
    {
        return Err(Error::PreconditionFailed(
            "an update of this agent is running".into(),
        ));
    }
    tx.commit().await.map_err(DbError::from)?;
    let st = state.clone();
    tokio::spawn(async move {
        if let Err(e) = run::update_claimed_agent(&st, &s, None, &release, &download_url).await {
            tracing::warn!(server = %server, error = %e, "agent update failed");
        }
    });
    get(state, server).await
}
