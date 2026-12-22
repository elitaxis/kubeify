//! Container status reporting: every instance asks the agents it holds,
//! every `deploy.status_interval`, for the containers of the resources
//! placed on them (directly on the agent stream, no command row) and stores
//! a summary per resource (`resources.status`) when it changed — CPU and
//! memory figures alone do not count — or the stored one is older than
//! [`STATUS_REFRESH`]. A page asking for one resource's containers always
//! gets (and stores) a fresh report.

use std::collections::BTreeMap;
use std::time::Duration;

use kubeify_core::ResourceId;
use kubeify_db::deploy as db;
use kubeify_proto::agent::v1 as pb;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::state::AppState;

/// A periodic report rewrites an unchanged status this often (so CPU and
/// memory figures and `status_at` never fall far behind).
pub const STATUS_REFRESH: Duration = Duration::from_secs(300);
/// How long the agent may take to report.
const STATUS_TIMEOUT: Duration = Duration::from_secs(30);

/// A status without its volatile figures (CPU, memory use).
fn stable(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(cs) = v.get_mut("containers").and_then(Value::as_array_mut) {
        for c in cs {
            if let Some(o) = c.as_object_mut() {
                o.remove("cpu_percent");
                o.remove("memory_bytes");
            }
        }
    }
    v
}

/// Whether a periodic report must be stored over `old` (stored at `at`).
fn must_store(old: Option<&Value>, at: Option<time::OffsetDateTime>, new: &Value) -> bool {
    let fresh = at.is_some_and(|t| {
        time::OffsetDateTime::now_utc() - t
            < time::Duration::try_from(STATUS_REFRESH).unwrap_or_default()
    });
    !fresh || old.is_none_or(|o| stable(o) != stable(new))
}

fn ts(t: Option<&prost_types::Timestamp>) -> Value {
    t.and_then(|t| time::OffsetDateTime::from_unix_timestamp(t.seconds).ok())
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .map_or(Value::Null, Value::String)
}

/// One container as stored / returned.
#[must_use]
pub fn container_json(c: &pb::ContainerStatus) -> Value {
    json!({
        "name": c.name,
        "id": c.id.chars().take(12).collect::<String>(),
        "deployment_id": c.deployment_id,
        "replica": c.replica,
        "state": c.state,
        "health": c.health,
        "restart_count": c.restart_count,
        "started_at": ts(c.started_at.as_ref()),
        "cpu_percent": (c.cpu_percent * 10.0).round() / 10.0,
        "memory_bytes": c.memory_bytes,
        "memory_limit_bytes": c.memory_limit_bytes,
        "image": c.image,
        "exit_code": c.exit_code,
        "component": c.component,
    })
}

fn is_healthy(c: &pb::ContainerStatus) -> bool {
    c.state == "running" && c.health != "unhealthy" && c.health != "starting"
}

/// The release whose replicas count during a rolling update: the newest
/// release present once it has every desired replica healthy (the old
/// ones are draining), else the current one while the new one starts.
/// `None` when every container belongs to one release (or none says).
fn serving_release<'a>(
    desired: usize,
    current: Option<&'a str>,
    containers: &'a [pb::ContainerStatus],
) -> Option<&'a str> {
    let mut releases: Vec<&str> = containers
        .iter()
        .filter(|c| c.state == "running" && !c.deployment_id.is_empty())
        .map(|c| c.deployment_id.as_str())
        .collect();
    releases.sort_unstable();
    releases.dedup();
    if releases.len() < 2 {
        return None;
    }
    // Deployment IDs are UUIDv7: the largest is the newest release.
    let newest = *releases.last()?;
    let healthy = |id: &str| {
        containers
            .iter()
            .filter(|c| c.deployment_id == id && is_healthy(c))
            .count()
    };
    if desired > 0 && healthy(newest) >= desired {
        return Some(newest);
    }
    current.filter(|id| releases.contains(id))
}

/// A resource's status summary from its containers: `running` (all desired
/// replicas running and none unhealthy), `degraded`, `stopped`, or
/// `failed` (desired but nothing runs). During a rolling update only the
/// serving release's replicas count ([`serving_release`]); the others are
/// `draining` (older) or `starting` (newer) and said so in the summary
/// ("Running, 1 of 1 healthy, 1 draining").
#[must_use]
pub fn summarize(
    desired: u32,
    desired_state: &str,
    current: Option<&str>,
    containers: &[pb::ContainerStatus],
) -> Value {
    let desired = if desired_state == "stopped" {
        0
    } else {
        desired as usize
    };
    let serving = serving_release(desired, current, containers);
    let counted = |c: &&pb::ContainerStatus| serving.is_none_or(|id| c.deployment_id == id);
    let running = containers
        .iter()
        .filter(counted)
        .filter(|c| c.state == "running")
        .count();
    let healthy = containers
        .iter()
        .filter(counted)
        .filter(|c| is_healthy(c))
        .count();
    let others = |newer: bool| {
        serving.map_or(0, |id| {
            containers
                .iter()
                .filter(|c| c.state == "running" && !c.deployment_id.is_empty())
                .filter(|c| {
                    if newer {
                        c.deployment_id.as_str() > id
                    } else {
                        c.deployment_id.as_str() < id
                    }
                })
                .count()
        })
    };
    let (draining, starting) = (others(false), others(true));
    let mut extra = String::new();
    if draining > 0 {
        extra.push_str(&format!(", {draining} finishing requests"));
    }
    if starting > 0 {
        extra.push_str(&format!(", {starting} starting"));
    }
    let state = if desired == 0 {
        if running == 0 { "stopped" } else { "degraded" }
    } else if healthy >= desired {
        "running"
    } else if running == 0 {
        "failed"
    } else {
        "degraded"
    };
    json!({
        "state": state,
        "desired": desired,
        "running": running,
        "healthy": healthy,
        "draining": draining,
        "starting": starting,
        "summary": match state {
            "running" => format!("Running, {healthy} of {desired} healthy{extra}"),
            "stopped" => format!("Stopped{extra}"),
            "failed" => format!("No copies running (0 of {desired}){extra}"),
            _ => format!("Needs attention, {healthy} of {desired} healthy{extra}"),
        },
        "containers": containers.iter().map(container_json).collect::<Vec<_>>(),
    })
}

/// Asks one server for the status of its resources and stores it.
pub async fn collect(state: &AppState, server: kubeify_core::ServerId) -> Result<(), String> {
    collect_only(state, server, None).await
}

/// [`collect`], limited to one resource when `only` is set (what a page
/// asking for one resource's containers needs: the agent then inspects and
/// samples that resource's containers only, not the whole server's).
pub async fn collect_only(
    state: &AppState,
    server: kubeify_core::ServerId,
    only: Option<ResourceId>,
) -> Result<(), String> {
    let Some(hub) = state.agents.as_ref() else {
        return Ok(());
    };
    let resources = db::list_server_resources(&state.pool, server)
        .await
        .map_err(|e| e.to_string())?;
    let resources: Vec<_> = resources
        .into_iter()
        .filter(|r| only.is_none_or(|id| r.id == id))
        .filter(|r| {
            r.kind()
                .is_ok_and(kubeify_core::deploy::ResourceKind::runs_containers)
        })
        .collect();
    if resources.is_empty() {
        return Ok(());
    }
    let cmd = AgentCommand::DockerResourceStatus(Box::new(pb::DockerResourceStatus {
        resource_ids: resources.iter().map(|r| r.id.to_string()).collect(),
        include_usage: true,
        all_roles: false,
    }));
    let report = if let Some(handle) = hub.session(server) {
        // This instance holds the stream: ask directly (no command row).
        let r = handle
            .request(&cmd, STATUS_TIMEOUT)
            .await
            .map_err(|e| e.to_string())?;
        match CommandOutput::from_result(&r) {
            CommandOutput::DockerResourceStatus(report) => report,
            _ if !r.error_message.is_empty() => return Err(r.error_message),
            _ => return Err("no status".into()),
        }
    } else {
        // Another instance holds it (a page asked for one resource).
        let opts = DispatchOptions {
            deliver_within: Duration::from_secs(10),
            timeout: Some(STATUS_TIMEOUT),
            idempotency_key: None,
            requested_by: "status".to_owned(),
        };
        let out = hub
            .run(server, &cmd, &opts)
            .await
            .map_err(|e| e.to_string())?;
        let Some(CommandOutput::DockerResourceStatus(report)) = out.output else {
            return Err(out.error_message.unwrap_or_else(|| "no status".into()));
        };
        report
    };
    let mut by: BTreeMap<String, Vec<pb::ContainerStatus>> = BTreeMap::new();
    for c in report.containers {
        by.entry(c.resource_id.clone()).or_default().push(c);
    }
    for r in &resources {
        let spec =
            serde_json::from_value::<kubeify_core::deploy::ResourceSpec>(r.spec.clone()).ok();
        let mut desired = spec.as_ref().map_or(1, |s| s.replicas);
        // A compose stack: the replicas of every service of its release.
        if spec
            .as_ref()
            .is_some_and(|s| matches!(s.source, Some(kubeify_core::deploy::Source::Compose(_))))
        {
            desired = match r.current_deployment_id {
                Some(id) => db::get_deployment(&state.pool, id)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|d| {
                        d.config["compose"]["services"].as_array().map(|a| {
                            a.iter()
                                .filter_map(|s| s["spec"]["replicas"].as_u64())
                                .map(|n| u32::try_from(n).unwrap_or(0))
                                .sum()
                        })
                    })
                    .unwrap_or(0),
                None => 0,
            };
        }
        let containers = by.remove(&r.id.to_string()).unwrap_or_default();
        let current = r.current_deployment_id.map(|d| d.to_string());
        let summary = summarize(desired, &r.desired_state, current.as_deref(), &containers);
        if only.is_none() && !must_store(r.status.as_ref(), r.status_at, &summary) {
            continue;
        }
        db::set_status(&state.pool, r.id, &summary)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Refreshes one resource's status now (if its server is reachable).
pub async fn refresh(state: &AppState, resource: ResourceId) {
    if let Ok(Some(r)) = db::get_resource(&state.pool, resource).await
        && let Some(server) = r.server_id
        // Only ask servers that are connected (an offline one would make the
        // caller wait for the delivery deadline); the last report stands.
        && kubeify_db::servers::get_server(&state.pool, server)
            .await
            .ok()
            .flatten()
            .is_some_and(|s| s.status == kubeify_db::servers::ServerStatus::Online)
        && let Err(e) = collect_only(state, server, Some(resource)).await
    {
        tracing::debug!(resource = %resource, error = %e, "status refresh failed");
    }
}

/// Runs until `stop`: collects status for the agents connected to this
/// instance.
pub async fn run(state: AppState, stop: CancellationToken) {
    let Some(hub) = state.agents.clone() else {
        return;
    };
    let mut tick = tokio::time::interval(state.config.deploy.status_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        for s in hub.local_sessions() {
            if let Err(e) = collect(&state, s.server_id).await {
                tracing::debug!(server = %s.server_id, error = %e, "container status collection failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volatile_figures_alone_are_not_stored() {
        let a = json!({"state": "running", "containers": [
            {"name": "web", "cpu_percent": 1.5, "memory_bytes": 10, "restart_count": 0}]});
        let mut b = a.clone();
        b["containers"][0]["cpu_percent"] = json!(9.9);
        b["containers"][0]["memory_bytes"] = json!(99);
        let now = time::OffsetDateTime::now_utc();
        assert!(!must_store(Some(&a), Some(now), &b));
        // Stale: stored anyway.
        assert!(must_store(
            Some(&a),
            Some(now - time::Duration::minutes(6)),
            &b
        ));
        assert!(must_store(None, None, &b));
        let mut c = a.clone();
        c["containers"][0]["restart_count"] = json!(1);
        assert!(must_store(Some(&a), Some(now), &c));
    }

    fn c(state: &str, health: &str) -> pb::ContainerStatus {
        pb::ContainerStatus {
            state: state.into(),
            health: health.into(),
            ..Default::default()
        }
    }

    fn r(release: &str, state: &str, health: &str) -> pb::ContainerStatus {
        pb::ContainerStatus {
            deployment_id: release.into(),
            ..c(state, health)
        }
    }

    #[test]
    fn rolling_update_counts_the_serving_release() {
        // UUIDv7-shaped IDs: the later one sorts after the earlier one.
        let old = "01900000-0000-7000-8000-000000000001";
        let new = "01900000-0000-7000-8000-000000000002";
        // Traffic switched, the old replica drains (F13: was "2 of 1").
        let s = summarize(
            1,
            "running",
            Some(old),
            &[r(old, "running", "none"), r(new, "running", "healthy")],
        );
        assert_eq!(s["state"], "running");
        assert_eq!(s["healthy"], 1);
        assert_eq!(s["running"], 1);
        assert_eq!(s["draining"], 1);
        assert_eq!(
            s["summary"],
            "Running, 1 of 1 healthy, 1 finishing requests"
        );
        // The same after the deployment finished and became current.
        let s = summarize(
            1,
            "running",
            Some(new),
            &[r(old, "running", "none"), r(new, "running", "healthy")],
        );
        assert_eq!(
            s["summary"],
            "Running, 1 of 1 healthy, 1 finishing requests"
        );
        // The new replica is still starting: the current one serves.
        let s = summarize(
            1,
            "running",
            Some(old),
            &[r(old, "running", "none"), r(new, "running", "starting")],
        );
        assert_eq!(s["state"], "running");
        assert_eq!(s["starting"], 1);
        assert_eq!(s["summary"], "Running, 1 of 1 healthy, 1 starting");
        // A stopped old container is not draining; one release only.
        let s = summarize(
            2,
            "running",
            Some(new),
            &[
                r(old, "exited", "none"),
                r(new, "running", "none"),
                r(new, "running", "none"),
            ],
        );
        assert_eq!(s["summary"], "Running, 2 of 2 healthy");
        assert_eq!(s["draining"], 0);
    }

    #[test]
    fn summaries() {
        let s = summarize(
            2,
            "running",
            None,
            &[c("running", "none"), c("running", "healthy")],
        );
        assert_eq!(s["state"], "running");
        assert_eq!(s["summary"], "Running, 2 of 2 healthy");
        let s = summarize(
            2,
            "running",
            None,
            &[c("running", "unhealthy"), c("exited", "none")],
        );
        assert_eq!(s["state"], "degraded");
        assert_eq!(s["summary"], "Needs attention, 0 of 2 healthy");
        assert_eq!(summarize(1, "running", None, &[])["state"], "failed");
        assert_eq!(
            summarize(1, "running", None, &[])["summary"],
            "No copies running (0 of 1)"
        );
        assert_eq!(summarize(0, "stopped", None, &[])["summary"], "Stopped");
        assert_eq!(summarize(3, "stopped", None, &[])["state"], "stopped");
    }
}
