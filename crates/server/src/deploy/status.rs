//! Container status reporting: every instance asks the agents it holds,
//! every `deploy.status_interval`, for the containers of the resources
//! placed on them and stores a summary per resource (`resources.status`).

use std::collections::BTreeMap;
use std::time::Duration;

use kubeify_core::ResourceId;
use kubeify_db::deploy as db;
use kubeify_proto::agent::v1 as pb;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::state::AppState;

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

/// A resource's status summary from its containers: `running` (all desired
/// replicas running and none unhealthy), `degraded`, `stopped`, or
/// `failed` (desired but nothing runs).
#[must_use]
pub fn summarize(desired: u32, desired_state: &str, containers: &[pb::ContainerStatus]) -> Value {
    let running = containers.iter().filter(|c| c.state == "running").count();
    let healthy = containers
        .iter()
        .filter(|c| c.state == "running" && c.health != "unhealthy" && c.health != "starting")
        .count();
    let desired = if desired_state == "stopped" {
        0
    } else {
        desired as usize
    };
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
        "summary": match state {
            "running" => format!("Running, {healthy} of {desired} healthy"),
            "stopped" => "Stopped".to_owned(),
            "failed" => format!("Not running (0 of {desired})"),
            _ => format!("Degraded, {healthy} of {desired} healthy"),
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
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(10),
        timeout: Some(Duration::from_secs(30)),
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
        let summary = summarize(desired, &r.desired_state, &containers);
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

    fn c(state: &str, health: &str) -> pb::ContainerStatus {
        pb::ContainerStatus {
            state: state.into(),
            health: health.into(),
            ..Default::default()
        }
    }

    #[test]
    fn summaries() {
        let s = summarize(
            2,
            "running",
            &[c("running", "none"), c("running", "healthy")],
        );
        assert_eq!(s["state"], "running");
        assert_eq!(s["summary"], "Running, 2 of 2 healthy");
        let s = summarize(
            2,
            "running",
            &[c("running", "unhealthy"), c("exited", "none")],
        );
        assert_eq!(s["state"], "degraded");
        assert_eq!(summarize(1, "running", &[])["state"], "failed");
        assert_eq!(summarize(3, "stopped", &[])["state"], "stopped");
    }
}
