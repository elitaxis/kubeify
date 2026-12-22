//! Update detection: asks the agent, stores the report, announces new
//! updates once.

use std::time::Duration;

use kubeify_core::{Error as CoreError, ServerId};
use kubeify_db::hostmaint as db;
use kubeify_db::servers::{CommandState, Server};
use serde_json::json;
use time::OffsetDateTime;

use super::items::{self, ClusterContext, Context, ScanReport, UpdateItemView};
use super::{events, hub, latest_release, membership};
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::state::AppState;

/// Longest detection (refreshing package lists can be slow).
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Runs a detection on `server` and stores it.
///
/// # Errors
///
/// The agent is unreachable or the detection failed (recorded too).
pub async fn detect(
    state: &AppState,
    server: &Server,
    refresh: bool,
    requested_by: &str,
) -> Result<ScanReport, CoreError> {
    let hub = hub(state)?;
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(60),
        timeout: Some(SCAN_TIMEOUT),
        // Reusing a completed command can return the pre-update report
        // even after the server has changed. Only coalesce periodic work.
        idempotency_key: (requested_by == "host_maintenance").then(|| {
            format!(
                "hostmaint:scan:{}:{}",
                server.id,
                OffsetDateTime::now_utc().unix_timestamp() / 60
            )
        }),
        requested_by: requested_by.to_owned(),
    };
    let now = OffsetDateTime::now_utc();
    let outcome = hub
        .run(server.id, &AgentCommand::HostUpdatesScan { refresh }, &opts)
        .await
        .map_err(|e| {
            CoreError::Unavailable(format!(
                "Kubeify couldn’t reach the server. Check its connection. Details: {e}"
            ))
        });
    let report = match outcome {
        Ok(o) if o.state == CommandState::Succeeded => match o.output {
            Some(CommandOutput::HostUpdates(r)) => ScanReport::from(&*r),
            _ => {
                let msg = "The server didn’t report available updates. Update the Kubeify agent.";
                db::scan_failed(&state.pool, server.id.as_uuid(), now, msg).await?;
                return Err(CoreError::Unavailable(msg.into()));
            }
        },
        Ok(o) => {
            let msg = o.error_message.unwrap_or_else(|| {
                format!(
                    "The update check ended with this result: {}",
                    o.state.as_str()
                )
            });
            db::scan_failed(&state.pool, server.id.as_uuid(), now, &msg).await?;
            return Err(CoreError::Unavailable(msg));
        }
        Err(e) => {
            db::scan_failed(&state.pool, server.id.as_uuid(), now, &e.to_string()).await?;
            return Err(e);
        }
    };
    let value = serde_json::to_value(&report).map_err(|e| {
        CoreError::Internal(format!("Kubeify couldn’t save the update report. Details: {e}").into())
    })?;
    db::put_scan(&state.pool, server.id.as_uuid(), now, &value).await?;
    let list = items_for(state, server, &report).await?;
    announce(state, server, &list).await;
    Ok(report)
}

/// The Updates list of `server` for a stored report.
///
/// # Errors
///
/// Database errors.
pub async fn items_for(
    state: &AppState,
    server: &Server,
    report: &ScanReport,
) -> Result<Vec<UpdateItemView>, CoreError> {
    let m = membership(state, server.id).await?;
    let latest = latest_release(state).await;
    let control_plane_traefik = latest
        .as_ref()
        .filter(|_| !report.control_plane_traefik_image.is_empty())
        .and_then(|r| kubeify_release::Manifest::parse(&r.manifest).ok())
        .filter(|m| m.version > crate::selfupdate::current_version())
        .and_then(|m| {
            let image = m.dependency(kubeify_release::manifest::DEP_TRAEFIK).ok()?;
            Some(format!(
                "{}:{}@{}",
                image.repository, image.tag, image.digest
            ))
        });
    let ctx = Context {
        agent_version: server.agent_version.clone(),
        agent_latest: latest.map(|r| r.version),
        control_plane_traefik,
        edge_image: state.config.deploy.edge_image.clone(),
        cluster: m.cluster_id.map(|_| ClusterContext {
            name: m.cluster_name.clone().unwrap_or_default(),
            provisioned: m.provisioned,
            kubelet_version: m.kubelet_version.clone(),
        }),
    };
    Ok(items::build(report, &ctx))
}

/// The stored report of a server (`None`: never detected).
///
/// # Errors
///
/// Database errors.
pub async fn stored(
    state: &AppState,
    server: ServerId,
) -> Result<Option<(db::Scan, ScanReport)>, CoreError> {
    let Some(s) = db::scan(&state.pool, server.as_uuid()).await? else {
        return Ok(None);
    };
    let report = serde_json::from_value(s.report.clone()).unwrap_or_default();
    Ok(Some((s, report)))
}

/// Records `update.available` when the set of available updates changed
/// since the last announcement (and is not empty).
async fn announce(state: &AppState, server: &Server, list: &[UpdateItemView]) {
    let fp = items::fingerprint(list);
    let available: Vec<&UpdateItemView> = list.iter().filter(|i| i.update_available).collect();
    let changed = match db::set_announced(&state.pool, server.id.as_uuid(), &fp).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "cannot record the update announcement");
            return;
        }
    };
    if !changed || available.is_empty() {
        return;
    }
    let security: u32 = available.iter().map(|i| i.security_updates).sum();
    events::record(
        state,
        "update.available",
        server.id.as_uuid(),
        &server.name,
        json!({
            "items": available.iter().map(|i| json!({
                "component": i.component,
                "current": i.current,
                "latest": i.latest,
                "security_updates": i.security_updates,
            })).collect::<Vec<_>>(),
            "security_updates": security,
        }),
    )
    .await;
}
