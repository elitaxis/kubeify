//! Docker deployments (Phase 3): the control-plane side.
//!
//! ```text
//!  API (deploy/redeploy/rollback/restart/start/stop/scale)
//!    └─ ops::start: snapshot (variables resolved, secrets sealed), policy check,
//!       deployment row (queued) + `deploy.run` job, in one audited transaction
//!  job `deploy.run` (any instance, durable, idempotent)
//!    ├─ docker_pull_image   tag → digest, pinned in the snapshot   (deploy only)
//!    ├─ runtime policy      authoritative pre-start check
//!    ├─ docker_rollout      sealed command: health-gated rolling update on the agent
//!    │     progress / logs ─▶ deployment stages, logs, job progress (WebSocket)
//!    └─ outcome             succeeded → current release; failed → previous keeps serving
//!  status loop (each instance, for the agents it holds)
//!    └─ docker_resource_status → resources.status
//!  housekeeping (maintenance leader)
//!    └─ teardown of deleted resources (`resource.teardown`), interrupted deployments
//! ```
//!
//! Builds ([`build`], [`git`], [`registry`]): sources other than images
//! go through the build stage (BuildKit on a build server, push to the
//! managed or an external registry) which pins `image_digest` before the
//! roll-out; compose stacks roll out per service. Extension points: the
//! agent commands in [`crate::agents::commands::AgentCommand`] (`Docker*`,
//! reusable by operations: status, stop, remove), [`policy::effective`]
//! (org/project runtime policy toggles). Deploy controls (freeze windows,
//! allowed sources, quotas, approvals) live in [`controls`] and are
//! applied by [`ops::start`], the one entry point of every trigger.

pub mod build;
pub mod build_cache;
pub mod build_insights;
pub mod cli_build;
pub mod controls;
pub mod dedication;
pub mod git;
pub mod image_updates;
pub mod job;
pub mod multiarch;
pub mod ops;
pub mod placement;
pub mod policy;
pub mod registry;
pub mod retention;
pub mod snapshot;
pub mod status;

use std::sync::Arc;

use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{ResourceKind, Stage, StageState, naming};
use kubeify_db::DbError;
use kubeify_db::deploy::{Deployment, Resource};
use kubeify_db::queue::{EnqueueOptions, JobRegistry};
use kubeify_proto::agent::v1 as pb;
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::config::DeployConfig;
use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

pub use job::{
    DeployHandler, DeployJob, ImageUpdateDeployJob, TeardownHandler, TeardownJob, UploadDeployJob,
};

/// The user-facing message of a refused managed-registry image.
pub(crate) fn registry_refusal(e: &kubeify_core::Error) -> String {
    e.field_errors()
        .first()
        .map_or_else(|| e.to_string(), |f| f.message.clone())
}

/// Registers the deployment job handlers.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    let deploy = DeployHandler {
        state: state.clone(),
    };
    registry.register(Instrumented::new(deploy.clone(), metrics.clone()))?;
    registry.register(Instrumented::new(
        job::ImageUpdateDeployHandler(deploy.clone()),
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        job::UploadDeployHandler(deploy),
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        TeardownHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        image_updates::ImageCheckHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        self::registry::RegistryGcHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Edge router and probe images for agents.
#[must_use]
pub fn edge_settings(cfg: &DeployConfig) -> pb::EdgeSettings {
    pb::EdgeSettings {
        image: cfg.edge_image.clone(),
        probe_image: cfg.probe_image.clone(),
        web_port: u32::from(cfg.edge_web_port),
        websecure_port: u32::from(cfg.edge_websecure_port),
    }
}

fn now() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Initial stage list: `queued` running; build/push skipped for images.
#[must_use]
pub fn initial_stages(needs_build: bool) -> Value {
    let skipped = if needs_build {
        StageState::Pending
    } else {
        StageState::Skipped
    };
    Value::Array(
        Stage::ALL
            .iter()
            .map(|s| {
                let state = match s {
                    Stage::Queued => StageState::Running,
                    Stage::Build | Stage::Push => skipped,
                    _ => StageState::Pending,
                };
                json!({
                    "stage": s, "state": state,
                    "started_at": (*s == Stage::Queued).then(now),
                    "finished_at": Value::Null, "message": ""
                })
            })
            .collect(),
    )
}

/// Updates one stage (timestamps follow the state).
pub fn set_stage(stages: &mut Value, stage: Stage, state: StageState, message: Option<&str>) {
    let Some(list) = stages.as_array_mut() else {
        return;
    };
    let key = serde_json::to_value(stage).unwrap_or(Value::Null);
    for s in list.iter_mut() {
        if s["stage"] == key {
            if state == StageState::Running && s["started_at"].is_null() {
                s["started_at"] = Value::String(now());
            }
            if matches!(
                state,
                StageState::Succeeded | StageState::Failed | StageState::Cancelled
            ) {
                if s["started_at"].is_null() {
                    s["started_at"] = Value::String(now());
                }
                s["finished_at"] = Value::String(now());
            }
            s["state"] = serde_json::to_value(state).unwrap_or(Value::Null);
            if let Some(m) = message {
                s["message"] = Value::String(m.to_owned());
            }
        }
    }
}

/// Rollout phases the agent reports (`stage` of its progress JSON), in
/// order; `stop_old` only for stop-first rollouts.
pub const ROLLOUT_PHASES: &[&str] = &[
    "pull",
    "pre_deploy",
    "stop_old",
    "start",
    "health",
    "switch",
    "post_deploy",
    "drain",
    "healthy",
];

/// Merges `update` (an object) into the `rollout` object of the `roll_out`
/// stage: the live rollout view (phase, strategy, old/new replica counts;
/// see `StageView::rollout`). Keys set to `null` are removed.
pub fn set_rollout(stages: &mut Value, update: &Value) {
    let (Some(list), Some(update)) = (stages.as_array_mut(), update.as_object()) else {
        return;
    };
    let key = serde_json::to_value(Stage::RollOut).unwrap_or(Value::Null);
    for s in list.iter_mut() {
        if s["stage"] != key {
            continue;
        }
        if !s["rollout"].is_object() {
            s["rollout"] = json!({});
        }
        if let Some(obj) = s["rollout"].as_object_mut() {
            for (k, v) in update {
                if v.is_null() {
                    obj.remove(k);
                } else {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
    }
}

/// The rollout fields of an agent progress message (`{"stage", "detail",
/// "rollout": {..}}`), for [`set_rollout`]; `None` when it is not a rollout
/// phase (a build step, or a pull's layer progress without a stage).
#[must_use]
pub fn rollout_update(progress: &Value) -> Option<Value> {
    let stage = progress["stage"].as_str()?;
    if !ROLLOUT_PHASES.contains(&stage) {
        return None;
    }
    let mut out = json!({
        "phase": stage,
        "detail": progress["detail"].as_str().unwrap_or_default(),
    });
    if let Some(r) = progress["rollout"].as_object() {
        for k in [
            "strategy",
            "old_total",
            "old_serving",
            "new_total",
            "new_healthy",
        ] {
            if let Some(v) = r.get(k).filter(|v| !v.is_null()) {
                out[k] = v.clone();
            }
        }
        // Empty strings mean "none" on the wire.
        for k in ["reason", "component"] {
            if let Some(v) = r.get(k).and_then(Value::as_str) {
                out[k] = if v.is_empty() {
                    Value::Null
                } else {
                    Value::String(v.to_owned())
                };
            }
        }
    }
    Some(out)
}

/// How a Docker-mode rollout replaces running replicas: `("rolling",
/// None)`, or `("stop_first", Some(reason))` for one-click databases (one
/// server per data volume) and host-network apps (they hold the host's
/// ports).
#[must_use]
pub fn docker_strategy(kind: &str, spec: &ResourceSpec) -> (&'static str, Option<&'static str>) {
    if kind == ResourceKind::Database.as_str() {
        ("stop_first", Some("database"))
    } else if spec.host_network {
        ("stop_first", Some("host_network"))
    } else {
        ("rolling", None)
    }
}

/// Marks every pending stage `cancelled` (the deployment ended early).
pub fn close_stages(stages: &mut Value) {
    if let Some(list) = stages.as_array_mut() {
        for s in list.iter_mut() {
            if s["state"] == "pending" || s["state"] == "running" {
                s["state"] = json!("cancelled");
                if s["finished_at"].is_null() {
                    s["finished_at"] = Value::String(now());
                }
            }
        }
    }
}

/// Docker volume names a resource owns (for teardown).
#[must_use]
pub fn owned_volumes(resource: &Resource) -> Vec<String> {
    if resource.kind == ResourceKind::Volume.as_str() {
        return vec![naming::shared_volume(resource.id.as_uuid())];
    }
    serde_json::from_value::<ResourceSpec>(resource.spec.clone())
        .map(|s| {
            s.volumes
                .iter()
                .filter(|v| !v.shared)
                .map(|v| naming::private_volume(resource.id.as_uuid(), &v.name))
                .collect()
        })
        .unwrap_or_default()
}

/// Queues the removal of a resource's containers (and, with
/// `remove_volumes`, its volumes) from its server, in `conn`'s
/// transaction.
pub async fn queue_teardown(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    resource: &Resource,
    remove_volumes: bool,
) -> Result<(), DbError> {
    // Volumes removal happens once (the rows go away afterwards); stopping
    // may happen again after a restore, so its key changes with the row.
    let key = if remove_volumes {
        format!("{}:volumes", resource.id)
    } else {
        format!(
            "{}:{}",
            resource.id,
            resource.updated_at.unix_timestamp_nanos()
        )
    };
    enqueue_teardown(state, conn, resource, remove_volumes, &key).await
}

/// Queues the teardowns of deleted resources that were never recorded as
/// done ([`kubeify_db::deploy::missing_teardowns`]): what they published may
/// still answer, and keeps their project from being Tailscale only (n94).
/// Never more than one at a time for a resource, nor more than one an hour
/// unless its server reconnected. Returns how many.
pub async fn requeue_teardowns(state: &AppState) -> Result<usize, DbError> {
    let mut n = 0;
    for id in kubeify_db::deploy::missing_teardowns(&state.pool, 50).await? {
        let mut tx = state.pool.begin().await?;
        let Some(r) = kubeify_db::deploy::lock_resource(&mut tx, id).await? else {
            continue;
        };
        let key = format!("{id}:again:{}", uuid::Uuid::now_v7());
        enqueue_teardown(state, &mut tx, &r, false, &key).await?;
        tx.commit().await?;
        n += 1;
    }
    Ok(n)
}

async fn enqueue_teardown(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    resource: &Resource,
    remove_volumes: bool,
    key: &str,
) -> Result<(), DbError> {
    let Some(server) = resource.server_id else {
        return crate::k8s::queue_teardown(state, conn, resource, remove_volumes, key).await;
    };
    let job = TeardownJob {
        resource_id: resource.id,
        server_id: server,
        remove_volumes,
        volumes: owned_volumes(resource),
        network: naming::environment_network(resource.environment_id.as_uuid()),
    };
    state
        .queue
        .enqueue_in(
            conn,
            &job,
            EnqueueOptions::new()
                .idempotency_key(format!("teardown:{key}"))
                .fairness_key(crate::jobs::org_key(resource.org_id.as_uuid())),
        )
        .await?;
    Ok(())
}

/// Builds the agent workload of a deployment.
pub fn workload(
    resource: &Resource,
    d: &Deployment,
    spec: &ResourceSpec,
    bundle: &snapshot::SecretBundle,
    image: &str,
) -> pb::Workload {
    let cfg = &d.config;
    let ports = cfg["ports"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|p| pb::PortMapping {
            container_port: p["container_port"].as_u64().unwrap_or(0) as u32,
            protocol: p["protocol"].as_str().unwrap_or("tcp").to_owned(),
            host_port: p["host_port"].as_u64().unwrap_or(0) as u32,
        })
        .chain(
            spec.ports
                .iter()
                .filter(|p| p.publish.is_none())
                .map(|p| pb::PortMapping {
                    container_port: u32::from(p.container_port),
                    protocol: p.protocol.clone(),
                    host_port: 0,
                }),
        )
        .collect();
    let volumes = cfg["volumes"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|v| {
            let owner = v["resource_id"]
                .as_str()
                .map_or_else(|| resource.id.to_string(), str::to_owned);
            pb::VolumeSpec {
                name: v["docker_name"].as_str().unwrap_or_default().to_owned(),
                path: v["path"].as_str().unwrap_or_default().to_owned(),
                read_only: v["read_only"].as_bool().unwrap_or(false),
                labels: [
                    (naming::LABEL_RESOURCE.to_owned(), owner),
                    (
                        naming::LABEL_ENVIRONMENT.to_owned(),
                        resource.environment_id.to_string(),
                    ),
                ]
                .into_iter()
                .collect(),
            }
        })
        .collect();
    let hc = spec.health_check.as_ref().map(|h| {
        let (kind, port, path, command) = match &h.probe {
            kubeify_core::deploy::spec::Probe::Http { port, path } => {
                ("http", u32::from(*port), path.clone(), Vec::new())
            }
            kubeify_core::deploy::spec::Probe::Tcp { port } => {
                ("tcp", u32::from(*port), String::new(), Vec::new())
            }
            kubeify_core::deploy::spec::Probe::Command { command } => {
                ("command", 0, String::new(), command.clone())
            }
        };
        pb::HealthCheckSpec {
            kind: kind.to_owned(),
            port,
            path,
            command,
            interval_seconds: h.interval_seconds,
            timeout_seconds: h.timeout_seconds,
            retries: h.retries,
            start_period_seconds: h.start_period_seconds,
        }
    });
    let hook = |h: &Option<kubeify_core::deploy::spec::Hook>| {
        h.as_ref().map(|h| pb::HookSpec {
            command: h.command.clone(),
            timeout_seconds: h.timeout_seconds,
        })
    };
    pb::Workload {
        org_id: resource.org_id.to_string(),
        project_id: resource.project_id.to_string(),
        environment_id: resource.environment_id.to_string(),
        resource_id: resource.id.to_string(),
        resource_slug: resource.slug.clone(),
        deployment_id: d.release_id.unwrap_or(d.id).to_string(),
        image: image.to_owned(),
        command: spec.command.clone().unwrap_or_default(),
        has_command: spec.command.is_some(),
        entrypoint: spec.entrypoint.clone().unwrap_or_default(),
        has_entrypoint: spec.entrypoint.is_some(),
        working_dir: spec.working_dir.clone().unwrap_or_default(),
        user: spec.user.clone().unwrap_or_default(),
        env: bundle.env.clone().into_iter().collect(),
        secret_env: bundle.secret_env.clone(),
        secret_env_as_files: spec.secret_env == kubeify_core::deploy::spec::SecretEnvMode::File,
        ports,
        replicas: u32::try_from(d.replicas.max(0)).unwrap_or(0),
        cpu_millicores: spec.limits.cpu_millicores.unwrap_or(0),
        memory_bytes: u64::from(spec.limits.memory_mb.unwrap_or(0)) * 1024 * 1024,
        pids_limit: spec.limits.pids.unwrap_or(0),
        restart_policy: spec.restart.as_docker().to_owned(),
        health_check: hc,
        volumes,
        files: bundle
            .files
            .iter()
            .map(|f| pb::FileSpec {
                path: f.path.clone(),
                content: f.content.clone(),
                mode: f.mode,
                uid: f.uid,
                gid: f.gid,
                secret: f.secret,
            })
            .collect(),
        labels: spec.labels.clone().into_iter().collect(),
        pre_deploy: hook(&spec.pre_deploy),
        post_deploy: hook(&spec.post_deploy),
        stop_grace_seconds: spec.stop_grace_seconds,
        drain_seconds: spec.drain_seconds,
        privileged: spec.privileged,
        host_network: spec.host_network,
        host_mounts: spec
            .host_mounts
            .iter()
            .map(|m| pb::HostMountSpec {
                host_path: m.host_path.clone(),
                path: m.path.clone(),
                read_only: m.read_only,
            })
            .collect(),
        config_hash: d.config_hash.clone(),
        network: naming::environment_network(resource.environment_id.as_uuid()),
        aliases: vec![resource.slug.clone()],
        // One-click databases never run two servers on one data volume.
        stop_first: resource.kind == ResourceKind::Database.as_str(),
        ..Default::default()
    }
}

/// Hard-deletes resources whose recovery window passed and, in the same
/// transaction, queues the removal of their volumes and records the audit
/// entries: either a resource is gone and its teardown is queued, or
/// nothing changed (a failure leaves every row for the next run). Returns
/// how many were purged.
pub async fn purge_due(state: &AppState) -> Result<usize, DbError> {
    use kubeify_db::deploy as db;
    let mut tx = state.pool.begin().await?;
    let purged = db::purge_resources(&mut *tx, 100).await?;
    for p in &purged {
        if let Some(server) = p.server_id {
            // Volumes are found by their resource label on the server.
            let job = TeardownJob {
                resource_id: p.id,
                server_id: server,
                remove_volumes: true,
                volumes: Vec::new(),
                network: String::new(),
            };
            state
                .queue
                .enqueue_in(
                    &mut tx,
                    &job,
                    EnqueueOptions::new()
                        .idempotency_key(format!("teardown:{}:volumes", p.id))
                        .fairness_key(crate::jobs::org_key(p.org_id.as_uuid())),
                )
                .await?;
        }
        crate::audit::record_system(
            &mut tx,
            crate::audit::AuditEntry::new(
                "resource.purge",
                crate::audit::AuditTarget::org(p.org_id, "resource", p.id, &p.slug),
            ),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(purged.len())
}

/// Housekeeping run by the maintenance leader: tears down resources whose
/// recovery window passed (and those of deleted projects/environments),
/// and fails deployments whose job ended without finishing them.
pub async fn housekeeping(state: &AppState) -> Result<(), DbError> {
    housekeeping_fast(state).await?;
    housekeeping_slow(state).await
}

/// The time-sensitive part of [`housekeeping`] (every maintenance tick):
/// stop resources of deleted scopes, clear leftover volume file data,
/// expire/start deployment requests, blank withdrawn preview secrets and
/// recover interrupted deployments.
pub async fn housekeeping_fast(state: &AppState) -> Result<(), DbError> {
    use kubeify_db::deploy as db;
    // Resources of deleted projects/environments: stop them (keep data
    // until the scope is purged; then remove everything).
    for r in db::resources_in_deleted_scopes(&state.pool).await? {
        let Some(full) = db::get_resource(&state.pool, r.id).await? else {
            continue;
        };
        let mut tx = state.pool.begin().await?;
        let purging = sqlx::query_scalar!(
            r#"SELECT (e.purge_after <= now() + interval '1 minute'
                       OR p.purge_after <= now() + interval '1 minute') AS "purging!"
               FROM environments e JOIN projects p ON p.id = e.project_id
               WHERE e.id = $1"#,
            full.environment_id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(true);
        queue_teardown(state, &mut tx, &full, purging).await?;
        db::set_desired_state(&mut *tx, full.id, "stopped").await?;
        tx.commit().await?;
    }
    match requeue_teardowns(state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            resources = n,
            "removing deleted resources' containers again"
        ),
        Err(e) => tracing::warn!(error = %e, "cannot queue missing teardowns"),
    }
    // Volume file contents left in finished commands (a crash or a dropped
    // request before the API cleared them).
    match kubeify_db::ops::forget_finished_file_commands(&state.pool).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(commands = n, "cleared leftover volume file command data"),
        Err(e) => tracing::warn!(error = %e, "cannot clear leftover volume file command data"),
    }
    // Deployment requests: expiry, and approved ones waiting for a freeze
    // to end or another deployment to finish.
    if let Err(e) = controls::housekeeping(state).await {
        tracing::warn!(error = %e, "deployment request housekeeping failed");
    }
    // Secret values copied into previews whose template no longer allows
    // them (also part of the GitHub housekeeping below).
    match crate::github::preview::withdraw_secrets(state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            count = n,
            "blanked copied secrets in previews whose template no longer allows them"
        ),
        Err(e) => tracing::warn!(error = %e, "cannot blank withdrawn preview secrets"),
    }
    // Image updates whose check is due.
    if let Err(e) = image_updates::schedule(state).await {
        tracing::warn!(error = %e, "cannot schedule image update checks");
    }
    // Uploaded build contexts whose build ended or that nobody used (n88).
    if let Err(e) =
        kubeify_db::build_contexts::expire(&state.pool, cli_build::stale_upload(state)).await
    {
        tracing::warn!(error = %e, "cannot expire build contexts");
    }
    job::reconcile_interrupted(state).await
}

/// The pruning part of [`housekeeping`] (every `jobs.prune_interval`):
/// purge resources past their recovery window, schedule registry garbage
/// collection, GitHub retention and preview TTLs, deployment history.
pub async fn housekeeping_slow(state: &AppState) -> Result<(), DbError> {
    // Resources past their recovery window.
    purge_due(state).await?;
    if let Err(e) = self::registry::maybe_schedule_gc(state).await {
        tracing::warn!(error = %e, "cannot schedule registry garbage collection");
    }
    // Build insights and cache bookkeeping (n87).
    if let Err(e) = kubeify_db::build_insights::prune_step_durations(&state.pool).await {
        tracing::warn!(error = %e, "cannot prune build step durations");
    }
    if let Err(e) = kubeify_db::build_insights::prune_orphans(&state.pool).await {
        tracing::warn!(error = %e, "cannot prune build cache entries");
    }
    // Pull request previews (TTL, orphans) and GitHub retention.
    if let Err(e) = crate::github::report::housekeeping(state).await {
        tracing::warn!(error = %e, "GitHub housekeeping failed");
    }
    match retention::prune_history(state).await {
        Ok((0, 0)) => {}
        Ok((deployments, lines)) => tracing::info!(
            deployments,
            log_lines = lines,
            "pruned old deployment history"
        ),
        Err(e) => tracing::warn!(error = %e, "cannot prune deployment history"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollout_progress_lands_on_the_roll_out_stage() {
        let mut stages = initial_stages(false);
        set_rollout(&mut stages, &json!({"strategy": "rolling", "reason": null}));
        // An agent's progress: phase, counts, empty strings for "none".
        let p = json!({"stage": "health", "detail": "web-1 is healthy (1/2)", "rollout": {
            "strategy": "rolling", "reason": "", "component": "",
            "old_total": 2, "old_serving": 2, "new_total": 2, "new_healthy": 1}});
        set_rollout(&mut stages, &rollout_update(&p).unwrap());
        let ro = stages
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["stage"] == "roll_out")
            .unwrap()["rollout"]
            .clone();
        assert_eq!(ro["phase"], "health");
        assert_eq!(ro["new_healthy"], 1);
        assert_eq!(ro["old_serving"], 2);
        assert!(
            ro.get("reason").is_none() && ro.get("component").is_none(),
            "{ro}"
        );
        // Other stages never carry it.
        assert!(
            stages
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["stage"] != "roll_out")
                .all(|s| s.get("rollout").is_none())
        );
        // Older agents: stage and detail only.
        let old = rollout_update(&json!({"stage": "switch", "detail": "switching"})).unwrap();
        assert_eq!(old, json!({"phase": "switch", "detail": "switching"}));
        // Not a rollout phase (build steps, pull layer progress).
        assert!(rollout_update(&json!({"stage": "build", "detail": "x"})).is_none());
        assert!(rollout_update(&json!({"detail": "layer 3/7"})).is_none());
    }

    #[test]
    fn stop_first_only_for_databases_and_host_network() {
        let spec = ResourceSpec::default();
        assert_eq!(docker_strategy("app", &spec), ("rolling", None));
        assert_eq!(
            docker_strategy("database", &spec),
            ("stop_first", Some("database"))
        );
        let host = ResourceSpec {
            host_network: true,
            ..ResourceSpec::default()
        };
        assert_eq!(
            docker_strategy("service", &host),
            ("stop_first", Some("host_network"))
        );
    }
}
