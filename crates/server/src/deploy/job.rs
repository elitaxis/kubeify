//! The `deploy.run` and `resource.teardown` jobs (and `deploy.image_update`
//! and `deploy.upload`: an image update's and a `kubeify build`'s
//! `deploy.run` under kinds older workers do not claim).
//!
//! `deploy.run` is idempotent: every agent command it dispatches carries an
//! idempotency key derived from the deployment (`deploy:<id>:pull`,
//! `deploy:<id>:rollout`), so a retried or resumed job re-attaches to the
//! command already running instead of starting a second rollout.

use std::time::Duration;

use kubeify_core::deploy::build::Scrubber;
use kubeify_core::deploy::{DeploymentState, Stage, StageState, Trigger};
use kubeify_core::{AgentCommandId, DeploymentId, ResourceId, ServerId};
use kubeify_db::deploy::{self as db, Deployment, DeploymentOutcome};
use kubeify_db::queue::{CancelReason, Job, JobContext, JobError, JobHandler, JobState};
use kubeify_db::servers::CommandState;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use super::{close_stages, edge_settings, set_stage, snapshot};
use crate::agents::AgentHub;
use crate::agents::commands::{AgentCommand, CommandOutcome, CommandOutput, DispatchOptions};
use crate::state::AppState;

/// Runs one deployment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployJob {
    /// The deployment.
    pub deployment_id: DeploymentId,
}

impl Job for DeployJob {
    const KIND: &'static str = "deploy.run";
    const MAX_ATTEMPTS: u32 = 3;
}

/// Runs one image update's deployment (Sol R3 B1): a kind control planes
/// before image updates do not claim. Their `deploy.run` worker knows
/// nothing of the checked digests in the snapshot (`image_update.pins`):
/// it would pull whatever the tag points at when it runs, or rebuild a
/// compose stack, during a rolling upgrade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageUpdateDeployJob {
    /// The deployment.
    pub deployment_id: DeploymentId,
}

impl Job for ImageUpdateDeployJob {
    const KIND: &'static str = "deploy.image_update";
    const MAX_ATTEMPTS: u32 = 3;
}

/// Runs one deployment built from a context uploaded with `kubeify build`
/// (n88; build only or `--deploy`): a kind control planes before n88 do
/// not claim. Their `deploy.run` worker knows nothing of `config.upload`:
/// it would build and deploy the repository's head instead during a
/// rolling upgrade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadDeployJob {
    /// The deployment.
    pub deployment_id: DeploymentId,
}

impl Job for UploadDeployJob {
    const KIND: &'static str = "deploy.upload";
    const MAX_ATTEMPTS: u32 = 3;
}

/// Removes a resource's containers (and optionally volumes) from its
/// server. Self-contained: works after the resource row is gone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeardownJob {
    /// Resource.
    pub resource_id: ResourceId,
    /// Its server.
    pub server_id: ServerId,
    /// Also remove its volumes.
    pub remove_volumes: bool,
    /// Volume names (the agent also finds them by label).
    #[serde(default)]
    pub volumes: Vec<String>,
    /// Environment network to remove when nothing else uses it.
    #[serde(default)]
    pub network: String,
}

impl Job for TeardownJob {
    const KIND: &'static str = "resource.teardown";
    const MAX_ATTEMPTS: u32 = 8;
}

/// Handler for [`DeployJob`].
#[derive(Debug, Clone)]
pub struct DeployHandler {
    /// Server state.
    pub state: AppState,
}

/// Handler for [`TeardownJob`].
#[derive(Debug, Clone)]
pub struct TeardownHandler {
    /// Server state.
    pub state: AppState,
}

/// How a deployment ended.
#[derive(Debug)]
pub struct End {
    pub(crate) state: DeploymentState,
    pub(crate) code: Option<String>,
    pub(crate) message: Option<String>,
    pub(crate) kept_previous: bool,
    pub(crate) result: Option<Value>,
}

impl End {
    pub(crate) fn failed(code: &str, message: impl Into<String>, kept_previous: bool) -> Self {
        Self {
            state: DeploymentState::Failed,
            code: Some(code.to_owned()),
            message: Some(message.into()),
            kept_previous,
            result: None,
        }
    }

    pub(crate) fn cancelled(code: &str, message: impl Into<String>) -> Self {
        Self {
            state: DeploymentState::Cancelled,
            code: Some(code.to_owned()),
            message: Some(message.into()),
            kept_previous: true,
            result: None,
        }
    }
}

/// Which stages a relayed command reports into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relay {
    /// Pull and rollout progress: the `roll_out` stage.
    Rollout,
    /// Build progress: `build`, then `push` once the agent pushes.
    Build,
}

fn hub(state: &AppState) -> Result<&AgentHub, JobError> {
    state.agents.as_ref().ok_or_else(|| {
        JobError::permanent(
            "Server connections are turned off. Ask a Kubeify admin to enable them.",
        )
    })
}

pub(crate) async fn log(state: &AppState, id: DeploymentId, stream: &str, line: &str) {
    let mut conn = match state.pool.acquire().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "cannot write deployment log");
            return;
        }
    };
    if let Err(e) = db::append_logs(&mut conn, id, &[(stream, line)]).await {
        tracing::warn!(error = %e, "cannot write deployment log");
    }
}

async fn finish(
    state: &AppState,
    d: &Deployment,
    stages: &mut Value,
    end: End,
) -> Result<(), JobError> {
    finish_with(state, d, stages, end, None).await
}

/// An image update's deployment skipped before it ran: what its watch
/// records, and the key it releases ([`super::image_updates::skip_in`]).
struct Skip<'a> {
    message: &'a str,
    key: Option<&'a str>,
}

/// [`finish`]; with `skip`, the watch records the skip and frees the digest
/// set in the transaction that ends the deployment (Sol R4 L2): only when
/// this call ended it (the exact attempt), and never one without the other.
async fn finish_with(
    state: &AppState,
    d: &Deployment,
    stages: &mut Value,
    end: End,
    skip: Option<Skip<'_>>,
) -> Result<(), JobError> {
    // A build-only deployment (`kubeify build`, n88) rolls nothing out.
    let build_only = d.trigger().is_ok_and(|t| t == Trigger::Build);
    match end.state {
        DeploymentState::Succeeded if build_only => {
            set_stage(
                stages,
                Stage::RollOut,
                StageState::Skipped,
                Some("Build only"),
            );
            set_stage(
                stages,
                Stage::Healthy,
                StageState::Skipped,
                Some("Build only"),
            );
        }
        DeploymentState::Succeeded => {
            set_stage(stages, Stage::RollOut, StageState::Succeeded, None);
            set_stage(
                stages,
                Stage::Healthy,
                StageState::Succeeded,
                Some("Serving traffic"),
            );
        }
        DeploymentState::Failed => {
            // The stage that was running failed (build, push or roll-out).
            let running = stages.as_array().and_then(|a| {
                a.iter()
                    .find(|s| s["state"] == "running" && s["stage"] != "queued")
                    .and_then(|s| serde_json::from_value::<Stage>(s["stage"].clone()).ok())
            });
            set_stage(
                stages,
                running.unwrap_or(Stage::RollOut),
                StageState::Failed,
                end.message.as_deref(),
            );
        }
        _ => {}
    }
    close_stages(stages);
    // The outcome and its audit event (`deployment.succeeded` /
    // `deployment.failed`, by Kubeify) commit together.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let finished = db::finish_deployment(
        &mut *tx,
        d.id,
        &DeploymentOutcome {
            state: end.state,
            stages,
            error_code: end.code.as_deref(),
            error_message: end.message.as_deref(),
            kept_previous: end.kept_previous,
            result: end.result.as_ref(),
        },
    )
    .await?;
    if finished {
        // A build still running ends with its deployment (n87).
        if matches!(
            end.state,
            DeploymentState::Failed | DeploymentState::Cancelled
        ) {
            kubeify_db::build_insights::end_running(
                &mut *tx,
                d.id.as_uuid(),
                end.state.as_str(),
                end.code.as_deref(),
            )
            .await?;
        }
        let slug = db::get_resource(&mut *tx, d.resource_id)
            .await?
            .map_or_else(|| d.resource_id.to_string(), |r| r.slug);
        if let Some(entry) = outcome_audit(d, &slug, &end) {
            crate::audit::record_system(&mut tx, entry).await?;
        }
        if let Some(ev) = crate::notify::sources::deploy_finished(
            d,
            &slug,
            end.state,
            end.code.as_deref(),
            end.message.as_deref(),
            end.kept_previous,
        ) {
            crate::notify::emit(&mut tx, ev).await?;
        }
        if let Some(s) = &skip {
            super::image_updates::skip_in(&mut tx, d.resource_id, s.message, s.key).await?;
        }
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    if !finished {
        return Ok(());
    }
    let summary = match end.state {
        DeploymentState::Succeeded => "Deploy finished.".to_owned(),
        s => format!(
            "deployment {}: {}{}",
            s.as_str(),
            end.message.as_deref().unwrap_or(""),
            if end.kept_previous {
                " (the previous version is still live)"
            } else {
                ""
            }
        ),
    };
    log(state, d.id, "system", &summary).await;
    if end.state == DeploymentState::Succeeded && !build_only {
        // The release is up: the server's edge has joined its environment
        // network, so routing (and its "waits for its environment network"
        // warnings) can catch up now.
        crate::routing::kick_after_deploy(state, d.server_id, d.environment_id);
    }
    if end.state == DeploymentState::Succeeded && d.trigger()?.creates_release() {
        db::set_current_deployment(&state.pool, d.resource_id, d.id).await?;
        retire_images(state, d).await;
        // Scan the release's images for vulnerabilities (in the background).
        crate::vulnscan::after_deploy(state, d.id);
    }
    Ok(())
}

/// The audit event of a finished deployment (succeeded or failed; a
/// cancellation is audited when it is requested). Metadata carries no
/// secrets: the number, trigger, error code and message (already scrubbed
/// of secret values) and whether the previous release kept serving.
fn outcome_audit(d: &Deployment, slug: &str, end: &End) -> Option<crate::audit::AuditEntry> {
    let action = match end.state {
        DeploymentState::Succeeded => "deployment.succeeded",
        DeploymentState::Failed => "deployment.failed",
        _ => return None,
    };
    let target = crate::audit::AuditTarget::org(d.org_id, "resource", d.resource_id, slug)
        .in_project(d.project_id)
        .in_environment(d.environment_id);
    Some(
        crate::audit::AuditEntry::new(action, target).metadata(json!({
            "deployment_id": d.id,
            "number": d.number,
            "trigger": d.trigger().map_or(d.trigger.as_str(), |t| t.as_str()),
            "error_code": end.code,
            "error_message": end.message,
            "kept_previous": end.kept_previous,
        })),
    )
}

/// Removes images of releases outside the resource's rollback window
/// (best effort; images in use are kept by Docker).
async fn retire_images(state: &AppState, d: &Deployment) {
    let Ok(Some(resource)) = db::get_resource(&state.pool, d.resource_id).await else {
        return;
    };
    let keep = serde_json::from_value::<kubeify_core::deploy::ResourceSpec>(resource.spec.clone())
        .map(|s| s.keep_images as usize)
        .unwrap_or(kubeify_core::deploy::spec::DEFAULT_KEEP_IMAGES as usize);
    let Ok(releases) = db::successful_releases(&state.pool, d.resource_id, 200).await else {
        return;
    };
    let plan = super::retention::retire_plan(&releases, keep);
    if plan.is_empty() || state.agents.is_none() {
        return;
    }
    let old: std::collections::BTreeSet<String> =
        plan.iter().flat_map(|(_, i)| i.iter().cloned()).collect();
    let cmd = AgentCommand::DockerRemoveImages(Box::new(pb::DockerRemoveImages {
        images: old.iter().cloned().collect(),
    }));
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(300),
        timeout: Some(Duration::from_secs(600)),
        idempotency_key: Some(format!("deploy:{}:retire", d.id)),
        requested_by: format!("deployment:{}", d.id),
    };
    // In the background (the deployment is done): wait for the agent's
    // answer and record only the releases whose images it actually removed
    // — they stay out of the rollback window even if `keep_images` is
    // raised later. Images still in use (or a failed command) keep their
    // releases available.
    let (state, server, id) = (state.clone(), d.server_id, d.id);
    tokio::spawn(async move {
        let Some(hub) = state.agents.as_ref() else {
            return;
        };
        let removed = match hub.run(server, &cmd, &opts).await {
            Ok(o) if o.state == CommandState::Succeeded => match o.output {
                Some(CommandOutput::DockerRemoved(r)) => {
                    super::retention::reported_removed(&old, r.removed_images, r.images)
                }
                _ => std::collections::BTreeSet::new(),
            },
            Ok(o) => {
                tracing::warn!(deployment = %id, state = ?o.state, "image cleanup did not finish");
                return;
            }
            Err(e) => {
                tracing::warn!(deployment = %id, error = %e, "cannot run image cleanup");
                return;
            }
        };
        let retired = super::retention::fully_removed(&plan, &removed);
        if let Err(e) = db::mark_images_retired(&state.pool, &retired).await {
            tracing::warn!(deployment = %id, error = %e, "cannot record retired releases");
        }
    });
}

/// Copies a command's progress and output into the deployment and waits
/// for its outcome. On user cancellation the agent command is cancelled
/// (the agent cleans up) and the outcome still awaited.
pub(crate) async fn relay(
    state: &AppState,
    hub: &AgentHub,
    d: &Deployment,
    stages: &mut Value,
    cmd: AgentCommandId,
    ctx: &JobContext,
    mode: Relay,
) -> Result<CommandOutcome, JobError> {
    let mut rx = hub.subscribe();
    let scrub = scrubber(state, d).await;
    let mut seq = 0;
    let mut partial = String::new();
    let mut last_progress: Option<String> = None;
    let mut cancel_sent = false;
    loop {
        for chunk in hub
            .logs(cmd, seq)
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?
        {
            seq = chunk.seq;
            let text = String::from_utf8_lossy(&chunk.data);
            let clean = scrub.scrub(&text);
            if clean != text {
                // The agent masks secrets already; this is the second line
                // of defence, for the stored chunk too.
                let mut conn = state
                    .pool
                    .acquire()
                    .await
                    .map_err(kubeify_db::DbError::from)?;
                kubeify_db::servers::replace_log_chunk(&mut conn, cmd, chunk.seq, clean.as_bytes())
                    .await?;
            }
            partial.push_str(&clean);
            let mut lines: Vec<(String, String)> = Vec::new();
            while let Some(i) = partial.find('\n') {
                let line: String = partial.drain(..=i).collect();
                lines.push((chunk.stream.clone(), scrub.scrub(line.trim_end())));
            }
            if !lines.is_empty() {
                let refs: Vec<(&str, &str)> = lines
                    .iter()
                    .map(|(s, l)| (s.as_str(), l.as_str()))
                    .collect();
                let mut conn = state
                    .pool
                    .acquire()
                    .await
                    .map_err(kubeify_db::DbError::from)?;
                db::append_logs(&mut conn, d.id, &refs).await?;
            }
        }
        let outcome = hub
            .get(cmd)
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        if outcome.progress_message != last_progress {
            last_progress.clone_from(&outcome.progress_message);
            if let Some(msg) = &outcome.progress_message {
                let parsed: Value = serde_json::from_str(msg).unwrap_or(json!({"detail": msg}));
                let detail = parsed["detail"]
                    .as_str()
                    .unwrap_or_default()
                    .trim_end()
                    .trim_end_matches('.');
                let stage = parsed["stage"].as_str().unwrap_or("roll_out");
                let text = format!("{stage}: {detail}");
                let dstate = match mode {
                    Relay::Rollout => {
                        set_stage(stages, Stage::RollOut, StageState::Running, Some(detail));
                        if let Some(update) = super::rollout_update(&parsed) {
                            super::set_rollout(stages, &update);
                        }
                        DeploymentState::Deploying
                    }
                    Relay::Build if stage == "push" => {
                        set_stage(stages, Stage::Build, StageState::Succeeded, None);
                        set_stage(stages, Stage::Push, StageState::Running, Some(detail));
                        DeploymentState::Pushing
                    }
                    Relay::Build => {
                        set_stage(stages, Stage::Build, StageState::Running, Some(detail));
                        DeploymentState::Building
                    }
                };
                db::set_deployment_state(&state.pool, d.id, dstate, stages).await?;
                let pct = outcome.progress_percent.and_then(|p| u8::try_from(p).ok());
                let _ = ctx.progress(pct, &text).await;
            }
        }
        if outcome.state.is_terminal() {
            if !partial.trim().is_empty() {
                log(state, d.id, "system", &scrub.scrub(partial.trim_end())).await;
            }
            let mut outcome = outcome;
            outcome.error_message = outcome.error_message.map(|m| scrub.scrub(&m));
            return Ok(outcome);
        }
        tokio::select! {
            () = ctx.cancelled(), if !cancel_sent => {
                match ctx.cancel_reason() {
                    Some(CancelReason::Requested) => {
                        cancel_sent = true;
                        log(state, d.id, "system", "Cancellation requested.").await;
                        let _ = hub.cancel(cmd, "Deploy cancelled.").await;
                    }
                    // Shutdown or lost lease: the job resumes elsewhere and
                    // re-attaches to the same command.
                    _ => return Err(JobError::Cancelled),
                }
            }
            n = rx.recv() => match n {
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => tokio::time::sleep(Duration::from_millis(500)).await,
            },
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}

/// A scrubber for the deployment's secret values (from its sealed
/// snapshot; empty when there is none or it cannot be opened).
pub(crate) async fn scrubber(state: &AppState, d: &Deployment) -> Scrubber {
    let Some(ct) = d.secrets_ciphertext.as_deref() else {
        return Scrubber::default();
    };
    match snapshot::open_bundle(&state.keyring, d.org_id, d.resource_id, ct).await {
        Ok(b) => Scrubber::new(b.secret_values().iter().map(|v| v.as_str())),
        Err(e) => {
            tracing::warn!(deployment = %d.id, error = %e, "cannot open the snapshot to scrub logs");
            Scrubber::default()
        }
    }
}

/// The log's first line: "deployment #3 (deploy) by Ada on core-1" (the
/// server by name; its ID only when the server row is gone).
async fn first_line(state: &AppState, d: &Deployment, trigger: Trigger) -> String {
    let server = kubeify_db::servers::get_server(&state.pool, d.server_id)
        .await
        .ok()
        .flatten()
        .map_or_else(|| format!("server {}", d.server_id), |s| s.name);
    format!(
        "Deploy #{} ({}) by {} on {server}",
        d.number,
        trigger.as_str(),
        d.requested_label,
    )
}

fn opts(state: &AppState, d: &Deployment, what: &str, timeout: Duration) -> DispatchOptions {
    let _ = state;
    DispatchOptions {
        deliver_within: Duration::from_secs(120),
        timeout: Some(timeout),
        idempotency_key: Some(format!("deploy:{}:{what}", d.id)),
        requested_by: format!("deployment:{}", d.id),
    }
}

fn command_failure(o: &CommandOutcome) -> (String, String) {
    (
        o.error_code
            .clone()
            .unwrap_or_else(|| o.state.as_str().to_owned()),
        o.error_message.clone().unwrap_or_else(|| {
            format!(
                "The server finished the command with this result: {}",
                o.state.as_str()
            )
        }),
    )
}

/// The end of a build-only deployment (n88) whose image is pinned.
fn build_only_end(d: &Deployment) -> End {
    End {
        state: DeploymentState::Succeeded,
        code: None,
        message: None,
        kept_previous: true,
        result: Some(json!({"build_only": true, "image_digest": d.image_digest})),
    }
}

impl DeployHandler {
    async fn run(&self, d: Deployment, ctx: &JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let hub = hub(state)?;
        let mut stages = d.stages.clone();
        let Some(resource) = db::get_resource(&state.pool, d.resource_id).await? else {
            return finish(
                state,
                &d,
                &mut stages,
                End::failed("resource_deleted", "This resource no longer exists.", false),
            )
            .await;
        };
        if resource.deleted_at.is_some() {
            return finish(
                state,
                &d,
                &mut stages,
                End {
                    state: DeploymentState::Cancelled,
                    code: Some("resource_deleted".into()),
                    message: Some("This resource was deleted.".into()),
                    kept_previous: false,
                    result: None,
                },
            )
            .await;
        }
        let trigger = d.trigger()?;
        // An image update's deployment is its release's snapshot, re-pinned
        // (see `image_updates::repin_snapshot`): nothing is built.
        let image_pins = (trigger == Trigger::Deploy)
            .then(|| super::image_updates::pins_of(&d.config))
            .flatten();
        let builds = snapshot::spec_of(&d.config)
            .map(|s| snapshot::needs_build(&s))
            .unwrap_or(false)
            && d.image_digest.is_none()
            && matches!(trigger, Trigger::Deploy | Trigger::Build)
            && image_pins.is_none();
        set_stage(&mut stages, Stage::Queued, StageState::Succeeded, None);
        // A build-only deployment whose image was pinned by an attempt that
        // lost its lease before it finished: it is built, finish it.
        if trigger == Trigger::Build && d.image_digest.is_some() {
            set_stage(&mut stages, Stage::Build, StageState::Succeeded, None);
            set_stage(&mut stages, Stage::Push, StageState::Succeeded, None);
            return finish(state, &d, &mut stages, build_only_end(&d)).await;
        }
        if trigger == Trigger::Build && !builds {
            return finish(
                state,
                &d,
                &mut stages,
                End::failed(
                    "source_not_buildable",
                    "This deploy has nothing to build.",
                    true,
                ),
            )
            .await;
        }
        if !builds {
            set_stage(
                &mut stages,
                Stage::RollOut,
                StageState::Running,
                Some("Starting"),
            );
            db::set_deployment_state(&state.pool, d.id, DeploymentState::Deploying, &stages)
                .await?;
        }
        if ctx.attempt() == 1 {
            log(state, d.id, "system", &first_line(state, &d, trigger).await).await;
            // Too many secret bytes to search for: every line is masked
            // whole (fail closed); say so once, unmasked (it names no value).
            if scrubber(state, &d).await.masks_everything() {
                log(
                    state,
                    d.id,
                    "system",
                    kubeify_core::deploy::build::MASKED_WHOLE_NOTICE,
                )
                .await;
            }
        }
        let timeout = state.config.deploy.rollout_timeout;
        let edge = edge_settings(&state.config.deploy);
        // Kubernetes mode: the environment is bound to a cluster.
        let k8s_target = crate::k8s::deploy::target(state, resource.environment_id)
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        // Which strategy replaces the running replicas (shown before the
        // agent reports; it confirms it with every phase).
        if let Ok(spec) = snapshot::spec_of(&d.config) {
            let strategy = match &k8s_target {
                Some(_) => (
                    match spec.kubernetes.rollout {
                        kubeify_core::deploy::kubernetes::RolloutStrategy::BlueGreen {} => {
                            "blue_green"
                        }
                        kubeify_core::deploy::kubernetes::RolloutStrategy::Canary(_) => "canary",
                        _ => "rolling",
                    },
                    None,
                ),
                None => super::docker_strategy(&resource.kind, &spec),
            };
            super::set_rollout(
                &mut stages,
                &json!({"strategy": strategy.0, "reason": strategy.1}),
            );
        }
        // Dedication, checked again where the work runs (final council
        // round 2, Sol #1): the target may have been dedicated to another
        // org since the deployment was queued. Stopping stays possible.
        if trigger != Trigger::Stop {
            let server = k8s_target.is_none().then_some(d.server_id);
            let mut refused = super::dedication::foreign_dedication(
                &state.pool,
                resource.org_id,
                resource.environment_id,
                server,
            )
            .await;
            // Kubernetes mode: the server that resolves (or built) the
            // release's image receives the org's registry credentials.
            if k8s_target.is_some() && trigger.creates_release() && matches!(refused, Ok(None)) {
                refused = super::dedication::anchor_dedicated_elsewhere(
                    &state.pool,
                    resource.org_id,
                    d.server_id,
                )
                .await;
            }
            match refused {
                Ok(None) => {}
                Ok(Some(msg)) => {
                    return finish(
                        state,
                        &d,
                        &mut stages,
                        End::failed("target_dedicated_elsewhere", msg, true),
                    )
                    .await;
                }
                Err(e) => return Err(JobError::retryable(e.to_string())),
            }
        }
        if let Some(t) = &k8s_target
            && !trigger.creates_release()
            && trigger != Trigger::Build
        {
            let end =
                crate::k8s::deploy::run(state, &resource, &d, &mut stages, ctx, t.clone()).await?;
            let cancelled = end.state == DeploymentState::Cancelled;
            finish(state, &d, &mut stages, end).await?;
            return if cancelled {
                Err(JobError::Cancelled)
            } else {
                Ok(())
            };
        }

        if trigger == Trigger::Stop {
            let cmd = AgentCommand::DockerStopResource(Box::new(pb::DockerStopResource {
                resource_id: resource.id.to_string(),
                stop_grace_seconds: snapshot::spec_of(&d.config)
                    .map(|s| s.stop_grace_seconds)
                    .unwrap_or(10),
                edge: Some(edge),
            }));
            let rec = hub
                .dispatch(d.server_id, &cmd, &opts(state, &d, "stop", timeout))
                .await
                .map_err(|e| JobError::retryable(e.to_string()))?;
            db::set_deployment_command(&state.pool, d.id, rec.id).await?;
            let out = relay(state, hub, &d, &mut stages, rec.id, ctx, Relay::Rollout).await?;
            let end = if out.state == CommandState::Succeeded {
                End {
                    state: DeploymentState::Succeeded,
                    code: None,
                    message: None,
                    kept_previous: false,
                    result: None,
                }
            } else {
                let (c, m) = command_failure(&out);
                End::failed(&c, m, false)
            };
            return finish(state, &d, &mut stages, end).await;
        }

        let mut d = d;
        // Build and push (sources other than images; only new releases).
        if builds {
            if let Err(end) =
                super::build::run(state, hub, &resource, &mut d, &mut stages, ctx).await?
            {
                let cancelled = end.state == DeploymentState::Cancelled;
                finish(state, &d, &mut stages, end).await?;
                return if cancelled {
                    Err(JobError::Cancelled)
                } else {
                    Ok(())
                };
            }
            // Build only (`kubeify build` without --deploy): done.
            if trigger == Trigger::Build {
                return finish(state, &d, &mut stages, build_only_end(&d)).await;
            }
            set_stage(
                &mut stages,
                Stage::RollOut,
                StageState::Running,
                Some("Starting"),
            );
            db::set_deployment_state(&state.pool, d.id, DeploymentState::Deploying, &stages)
                .await?;
        }
        // The resource's own registry credentials go only to the registry
        // they are for (never to the registry of another image).
        let own_auth = |image: String| {
            let resource = resource.clone();
            async move {
                super::build::own_auth_for(state, &resource, &image)
                    .await
                    .map_err(|e| {
                        JobError::permanent(format!(
                            "Kubeify couldn’t use the image registry sign-in details. Details: {e}"
                        ))
                    })
            }
        };
        // An image update: only while the release it was made from is
        // current and runs the checked tags; a stack's checked services are
        // pinned now (the others keep the release's images).
        if let Some(pins) = &image_pins {
            let current =
                super::image_updates::still_current(state, &resource, &d.config, pins).await?;
            if let Err(m) = current {
                let end = End::cancelled(super::image_updates::CONFIGURATION_CHANGED, m.clone());
                let key = super::image_updates::key_of(&d.config);
                let skip = Skip {
                    message: &m,
                    key: key.as_deref(),
                };
                return finish_with(state, &d, &mut stages, end, Some(skip)).await;
            }
            if d.image_digest.is_none() && d.config["compose"]["services"].is_array() {
                let pinned = super::build::repin_compose(
                    state,
                    hub,
                    &resource,
                    &mut d,
                    pins,
                    &mut stages,
                    ctx,
                )
                .await?;
                if let Err(end) = pinned {
                    return finish(state, &d, &mut stages, end).await;
                }
            }
        }
        // Resolve the tag to a digest and pin it in the snapshot.
        if d.image_digest.is_none() {
            let image = d
                .image
                .clone()
                .ok_or_else(|| JobError::permanent("Choose an image for this deploy."))?;
            // An image update pulls the digest it checked.
            let pin = image_pins
                .iter()
                .flatten()
                .find(|p| p.service.is_none())
                .cloned();
            let pull = match &pin {
                Some(p) => super::image_updates::pinned_reference(p)
                    .ok_or_else(|| JobError::permanent("Check the image name and version."))?,
                None => image.clone(),
            };
            let auth = own_auth(image.clone()).await?;
            set_stage(
                &mut stages,
                Stage::RollOut,
                StageState::Running,
                Some(&format!("Downloading {image}")),
            );
            db::set_deployment_state(&state.pool, d.id, DeploymentState::Deploying, &stages)
                .await?;
            let cmd = AgentCommand::DockerPullImage(Box::new(pb::DockerPullImage {
                image: pull.clone(),
                auth,
            }));
            let rec = hub
                .dispatch(d.server_id, &cmd, &opts(state, &d, "pull", timeout))
                .await
                .map_err(|e| JobError::retryable(e.to_string()))?;
            let out = relay(state, hub, &d, &mut stages, rec.id, ctx, Relay::Rollout).await?;
            let pinned = match (&out.state, &out.output) {
                (CommandState::Succeeded, Some(CommandOutput::DockerPulledImage(p))) => {
                    p.pinned.clone()
                }
                _ => {
                    let (c, m) = command_failure(&out);
                    let end = if out.state == CommandState::Cancelled {
                        End {
                            state: DeploymentState::Cancelled,
                            code: Some(c),
                            message: Some(m),
                            kept_previous: true,
                            result: None,
                        }
                    } else {
                        End::failed(&c, m, true)
                    };
                    return finish(state, &d, &mut stages, end).await;
                }
            };
            if let Some(p) = &pin
                && !pinned.ends_with(&format!("@{}", p.digest))
            {
                let m = format!(
                    "The server downloaded {pinned} instead of the version Kubeify checked ({}).",
                    p.digest
                );
                return finish(
                    state,
                    &d,
                    &mut stages,
                    End::failed("image_digest_mismatch", m, true),
                )
                .await;
            }
            let mut config = d.config.clone();
            config["image_digest"] = Value::String(pinned.clone());
            let hash = snapshot::hash_config(&config);
            let secrets = d.secrets_ciphertext.clone().unwrap_or_default();
            db::set_deployment_snapshot(&state.pool, d.id, &pinned, &config, &hash, &secrets)
                .await?;
            log(
                state,
                d.id,
                "system",
                &format!("Exact image version: {pinned}"),
            )
            .await;
            d.image_digest = Some(pinned);
            d.config = config;
            d.config_hash = hash;
        }
        let image = d
            .image_digest
            .clone()
            .ok_or_else(|| JobError::permanent("No exact image version selected."))?;
        let spec = snapshot::spec_of(&d.config).map_err(|e| JobError::permanent(e.to_string()))?;
        // Built images live in the managed (or the org's external) registry.
        let auth = own_auth(image.clone()).await?;
        let auth = match super::build::pull_auth(state, &resource, &image, auth).await {
            Ok(a) => a,
            Err(e @ kubeify_core::Error::InvalidInput(_)) => {
                let msg = super::registry_refusal(&e);
                return finish(
                    state,
                    &d,
                    &mut stages,
                    End::failed("registry_repository_not_owned", msg, true),
                )
                .await;
            }
            Err(e) => return Err(JobError::retryable(e.to_string())),
        };

        // The pre-start runtime policy check (authoritative), with the
        // same per-kind exemptions as the entry check (one-click databases
        // running their curated image).
        if let Err(e) = super::policy::enforce_resource(&state.pool, &resource, &spec).await {
            let (code, msg) = match &e {
                kubeify_core::Error::PolicyViolation { rule, message } => {
                    (format!("policy_violation:{rule}"), message.clone())
                }
                other => ("policy_violation".to_owned(), other.to_string()),
            };
            return finish(state, &d, &mut stages, End::failed(&code, msg, true)).await;
        }

        // A Tailscale-only project (n94), with the compose file as the
        // build read it from the repository: nothing starts that would open
        // the project to the internet.
        {
            let mut conn = state
                .pool
                .acquire()
                .await
                .map_err(kubeify_db::DbError::from)?;
            if let Some(m) =
                crate::tailscale::deploy_refusal(&mut conn, resource.project_id, &d.config).await?
            {
                drop(conn);
                return finish(
                    state,
                    &d,
                    &mut stages,
                    End::failed(crate::tailscale::PROJECT_ONLY, m, true),
                )
                .await;
            }
        }

        let secrets = d
            .secrets_ciphertext
            .as_deref()
            .ok_or_else(|| JobError::permanent("This deploy has no saved settings."))?;
        let bundle = snapshot::open_bundle(&state.keyring, resource.org_id, resource.id, secrets)
            .await
            .map_err(|e| {
                JobError::permanent(format!(
                    "Kubeify couldn’t open the saved settings. Details: {e}"
                ))
            })?;
        if let Some(t) = k8s_target {
            let end = if d.config["compose"]["services"].is_array() {
                End::failed(
                    "compose_not_supported",
                    "Compose needs Docker mode. In a Kubernetes environment, deploy each service separately.",
                    true,
                )
            } else {
                crate::k8s::deploy::run(state, &resource, &d, &mut stages, ctx, t).await?
            };
            let cancelled = end.state == DeploymentState::Cancelled;
            finish(state, &d, &mut stages, end).await?;
            return if cancelled {
                Err(JobError::Cancelled)
            } else {
                Ok(())
            };
        }
        // Compose stacks roll out service by service.
        if d.config["compose"]["services"].is_array() {
            let end = super::build::rollout_compose(
                state,
                hub,
                &resource,
                &d,
                &mut stages,
                ctx,
                trigger,
                &bundle,
            )
            .await?;
            let cancelled = end.state == DeploymentState::Cancelled;
            finish(state, &d, &mut stages, end).await?;
            return if cancelled {
                Err(JobError::Cancelled)
            } else {
                Ok(())
            };
        }
        let workload = super::workload(&resource, &d, &spec, &bundle, &image);
        let cmd = AgentCommand::DockerRollout(Box::new(pb::DockerRollout {
            workload: Some(workload),
            recreate: !matches!(trigger, Trigger::Scale | Trigger::Start),
            edge: Some(edge),
            registry_auth: auth,
            run_hooks: trigger.creates_release(),
        }));
        let rec = hub
            .dispatch(d.server_id, &cmd, &opts(state, &d, "rollout", timeout))
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        db::set_deployment_command(&state.pool, d.id, rec.id).await?;
        let out = relay(state, hub, &d, &mut stages, rec.id, ctx, Relay::Rollout).await?;
        let result = match &out.output {
            Some(CommandOutput::DockerRollout(r)) => Some(rollout_json(r)),
            _ => None,
        };
        let kept = match &out.output {
            Some(CommandOutput::DockerRollout(r)) => r.kept_previous,
            _ => true,
        };
        let end = match out.state {
            CommandState::Succeeded => End {
                state: DeploymentState::Succeeded,
                code: None,
                message: None,
                kept_previous: false,
                result,
            },
            CommandState::Cancelled => {
                let (c, m) = command_failure(&out);
                End {
                    state: DeploymentState::Cancelled,
                    code: Some(c),
                    message: Some(m),
                    kept_previous: kept,
                    result,
                }
            }
            _ => {
                let (c, m) = command_failure(&out);
                End {
                    result,
                    ..End::failed(&c, m, kept)
                }
            }
        };
        let cancelled = end.state == DeploymentState::Cancelled;
        finish(state, &d, &mut stages, end).await?;
        if cancelled {
            Err(JobError::Cancelled)
        } else {
            Ok(())
        }
    }
}

fn ts(t: Option<&prost_types::Timestamp>) -> Value {
    t.and_then(|t| time::OffsetDateTime::from_unix_timestamp(t.seconds).ok())
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .map_or(Value::Null, Value::String)
}

/// The agent's rollout result as stored JSON.
#[must_use]
pub fn rollout_json(r: &pb::DockerRolloutResult) -> Value {
    json!({
        "kept_previous": r.kept_previous,
        "containers": r.containers.iter().map(super::status::container_json).collect::<Vec<_>>(),
        "steps": r.stages.iter().map(|s| json!({
            "name": s.name, "ok": s.ok, "message": s.message,
            "started_at": ts(s.started_at.as_ref()), "finished_at": ts(s.finished_at.as_ref()),
        })).collect::<Vec<_>>(),
    })
}

impl JobHandler for DeployHandler {
    type Job = DeployJob;

    async fn handle(&self, job: DeployJob, ctx: JobContext) -> Result<(), JobError> {
        self.handle_deployment(job.deployment_id, ctx).await
    }
}

/// Handler for [`ImageUpdateDeployJob`]: the same deployment run.
#[derive(Debug, Clone)]
pub struct ImageUpdateDeployHandler(pub DeployHandler);

impl JobHandler for ImageUpdateDeployHandler {
    type Job = ImageUpdateDeployJob;

    async fn handle(&self, job: ImageUpdateDeployJob, ctx: JobContext) -> Result<(), JobError> {
        self.0.handle_deployment(job.deployment_id, ctx).await
    }
}

/// Handler for [`UploadDeployJob`]: the same deployment run.
#[derive(Debug, Clone)]
pub struct UploadDeployHandler(pub DeployHandler);

impl JobHandler for UploadDeployHandler {
    type Job = UploadDeployJob;

    async fn handle(&self, job: UploadDeployJob, ctx: JobContext) -> Result<(), JobError> {
        self.0.handle_deployment(job.deployment_id, ctx).await
    }
}

impl DeployHandler {
    async fn handle_deployment(
        &self,
        deployment_id: DeploymentId,
        ctx: JobContext,
    ) -> Result<(), JobError> {
        let Some(d) = db::get_deployment(&self.state.pool, deployment_id).await? else {
            return Ok(());
        };
        if d.state()?.is_terminal() {
            // A retry after the deployment ended. An image update skipped
            // by an earlier attempt that died before freeing its digest set
            // (possible before the skip and the end shared a transaction,
            // Sol R4 L2): free it now.
            if d.error_code.as_deref() == Some(super::image_updates::CONFIGURATION_CHANGED)
                && d.idempotency_key.is_some()
                && let Some(key) = super::image_updates::key_of(&d.config)
                && d.idempotency_key.as_deref()
                    == Some(super::image_updates::request_key(&key).as_str())
            {
                kubeify_db::image_updates::release(
                    &self.state.pool,
                    d.resource_id,
                    &key,
                    &super::image_updates::request_key(&key),
                )
                .await?;
            }
            return Ok(());
        }
        let mut stages = d.stages.clone();
        match self.run(d.clone(), &ctx).await {
            Ok(()) => Ok(()),
            Err(JobError::Cancelled) if ctx.cancel_reason() == Some(CancelReason::Requested) => {
                let _ = finish(
                    &self.state,
                    &d,
                    &mut stages,
                    End {
                        state: DeploymentState::Cancelled,
                        code: Some("cancelled".into()),
                        message: Some("cancelled".into()),
                        kept_previous: true,
                        result: None,
                    },
                )
                .await;
                Err(JobError::Cancelled)
            }
            Err(JobError::Cancelled) => Err(JobError::Cancelled),
            Err(e @ JobError::Permanent { .. }) => {
                let _ = finish(
                    &self.state,
                    &d,
                    &mut stages,
                    End::failed("deploy_failed", e.to_string(), true),
                )
                .await;
                Err(e)
            }
            Err(e) if ctx.is_final_attempt() => {
                let _ = finish(
                    &self.state,
                    &d,
                    &mut stages,
                    End::failed("deploy_failed", e.to_string(), true),
                )
                .await;
                Err(e)
            }
            Err(e) => {
                log(
                    &self.state,
                    d.id,
                    "system",
                    &format!(
                        "Attempt {} failed. Trying again. Details: {e}",
                        ctx.attempt()
                    ),
                )
                .await;
                Err(e)
            }
        }
    }
}

impl JobHandler for TeardownHandler {
    type Job = TeardownJob;

    async fn handle(&self, job: TeardownJob, ctx: JobContext) -> Result<(), JobError> {
        let hub = hub(&self.state)?;
        let cmd = AgentCommand::DockerRemoveResource(Box::new(pb::DockerRemoveResource {
            resource_id: job.resource_id.to_string(),
            remove_volumes: job.remove_volumes,
            volumes: job.volumes.clone(),
            edge: Some(edge_settings(&self.state.config.deploy)),
            network: job.network.clone(),
        }));
        let opts = DispatchOptions {
            deliver_within: Duration::from_secs(600),
            timeout: Some(Duration::from_secs(900)),
            idempotency_key: Some(format!("teardown:{}:{}", ctx.id(), ctx.attempt())),
            requested_by: format!("job:{}", ctx.id()),
        };
        let out = hub
            .run(job.server_id, &cmd, &opts)
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        if out.state == CommandState::Succeeded {
            // What it published answers no more (`tailscale::switch`).
            db::torn_down(&self.state.pool, job.resource_id, Some(job.server_id)).await?;
            Ok(())
        } else {
            let (c, m) = command_failure(&out);
            Err(JobError::retryable(format!("{c}: {m}")))
        }
    }
}

/// Fails deployments whose job ended (or vanished) without finishing them
/// (e.g. the job was cancelled while queued, or a crash outlived its
/// retries).
pub async fn reconcile_interrupted(state: &AppState) -> Result<(), kubeify_db::DbError> {
    let rows = sqlx::query!(
        r#"SELECT d.id AS "id: DeploymentId", j.state AS "job_state?"
           FROM deployments d LEFT JOIN jobs j ON j.id = d.job_id
           WHERE d.state IN ('queued', 'building', 'pushing', 'deploying')
             AND d.created_at < now() - interval '30 seconds'
             AND (j.id IS NULL OR j.state IN ('succeeded', 'failed', 'cancelled'))"#
    )
    .fetch_all(&state.pool)
    .await?;
    for r in rows {
        let Some(d) = db::get_deployment(&state.pool, r.id).await? else {
            continue;
        };
        let mut stages = d.stages.clone();
        let cancelled = r.job_state.as_deref() == Some(JobState::Cancelled.as_str());
        let end = if cancelled {
            End {
                state: DeploymentState::Cancelled,
                code: Some("cancelled".into()),
                message: Some("Cancelled before starting.".into()),
                kept_previous: true,
                result: None,
            }
        } else {
            End::failed(
                "interrupted",
                "The deploy ended before it could finish.",
                true,
            )
        };
        if let Err(e) = finish(state, &d, &mut stages, end).await {
            tracing::warn!(deployment = %d.id, error = %e, "cannot close an interrupted deployment");
        }
    }
    Ok(())
}

/// Cancels a deployment: a queued one is closed at once; a running one
/// asks its job (which cancels the agent command; the previous release
/// keeps serving unless traffic already switched).
pub async fn cancel(state: &AppState, d: &Deployment) -> Result<(), kubeify_core::Error> {
    let Some(job) = d.job_id else {
        return Ok(());
    };
    match state
        .queue
        .cancel(job, Some("Cancelled by a user."))
        .await?
    {
        kubeify_db::queue::CancelOutcome::Cancelled
        | kubeify_db::queue::CancelOutcome::NotFound => {
            let mut stages = d.stages.clone();
            finish(
                state,
                d,
                &mut stages,
                End {
                    state: DeploymentState::Cancelled,
                    code: Some("cancelled".into()),
                    message: Some("Cancelled before starting.".into()),
                    kept_previous: true,
                    result: None,
                },
            )
            .await
            .map_err(|e| kubeify_core::Error::internal(std::io::Error::other(e.to_string())))?;
        }
        kubeify_db::queue::CancelOutcome::Requested
        | kubeify_db::queue::CancelOutcome::AlreadyFinished(_) => {
            if let (Some(cmd), Some(hub)) = (d.agent_command_id, state.agents.as_ref()) {
                let _ = hub.cancel(cmd, "Deploy cancelled.").await;
            }
        }
    }
    Ok(())
}
