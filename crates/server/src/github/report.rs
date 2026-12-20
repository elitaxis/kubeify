//! The GitHub reporter (one loop per control-plane instance; rows are
//! claimed with `FOR UPDATE SKIP LOCKED`, so instances never double-post):
//!
//! - **commit statuses**: deployments of GitHub-sourced resources (pushes,
//!   previews and manual deploys) are tracked per commit and context
//!   `kubeify/<project>/<environment>/<resource>`; `pending` while queued,
//!   building or deploying (or awaiting approval), then `success`,
//!   `failure` (the deploy failed) or `error` (cancelled or refused), with
//!   a link to the deployment in the dashboard. Failed reports back off
//!   exponentially (at most 10 attempts).
//! - **preview comments**: one comment per pull request and template,
//!   created once and edited in place when the preview changes.
//! - **housekeeping** ([`housekeeping`], run by the maintenance leader):
//!   secret values copied into live previews are blanked once their
//!   template stops allowing them (previews or secret copying turned off);
//!   previews past their TTL and orphaned previews are torn down;
//!   deliveries older than 14 days (or beyond 2000 per app), body hashes
//!   older than 90 days, statuses older than 30 days and abandoned manifest
//!   flows are removed.

use std::time::Duration;

use kubeify_core::Error as CoreError;
use kubeify_db::github::{self as gdb, StatusWrite};
use kubeify_db::tenancy;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use super::{client, preview, trigger};
use crate::state::AppState;

/// How often the reporter runs when nothing wakes it (retries with
/// backoff, deployments finishing on another instance without a job
/// event reaching this one).
pub const INTERVAL: Duration = Duration::from_secs(15);
/// Least time between two passes (job events wake the reporter).
pub const MIN_GAP: Duration = Duration::from_secs(2);
/// How long "no GitHub installation exists" is believed before it is
/// checked again (a GitHub webhook job checks at once: an installation
/// arrives as one).
pub const NO_INSTALLATION_TTL: Duration = Duration::from_secs(60);

/// What a job event means to the reporter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    /// Nothing to report (other job kinds, progress).
    No,
    /// A deployment's job changed state.
    Deployment,
    /// A GitHub webhook job changed state (perhaps a new installation), or
    /// events were missed.
    GitHub,
}

fn wake_for(event: &kubeify_db::queue::JobEvent) -> Wake {
    use kubeify_db::queue::{Job as _, JobEvent};
    let JobEvent::State { kind, .. } = event else {
        return Wake::No;
    };
    if kind == crate::deploy::job::DeployJob::KIND
        || kind == crate::deploy::job::ImageUpdateDeployJob::KIND
        || kind == crate::deploy::job::UploadDeployJob::KIND
        || kind == trigger::DeployLaterJob::KIND
    {
        Wake::Deployment
    } else if kind == super::webhook::WebhookJob::KIND {
        Wake::GitHub
    } else {
        Wake::No
    }
}

/// Runs until `stop`. A pass runs every [`INTERVAL`] and soon after a
/// deployment's or webhook's job changes state (deployments are driven by
/// jobs), at most every [`MIN_GAP`]; with no GitHub App installed it does
/// nothing but check that every [`NO_INSTALLATION_TTL`] (or after a webhook).
pub async fn run(state: AppState, stop: CancellationToken) {
    use tokio::sync::broadcast::error::RecvError;
    let mut events = state.events.subscribe();
    // When "no installation" was last confirmed.
    let mut none_since: Option<tokio::time::Instant> = None;
    let mut last_pass: Option<tokio::time::Instant> = None;
    loop {
        // Unrelated events do not push the periodic pass back.
        let deadline = tokio::time::Instant::now() + INTERVAL;
        let wake = loop {
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep_until(deadline) => break Wake::No,
                e = events.recv() => match e {
                    Ok(e) => match wake_for(&e) {
                        Wake::No => {}
                        w => break w,
                    },
                    Err(RecvError::Lagged(_)) => break Wake::GitHub,
                    Err(RecvError::Closed) => {
                        tokio::select! {
                            () = stop.cancelled() => return,
                            () = tokio::time::sleep_until(deadline) => break Wake::No,
                        }
                    }
                },
            }
        };
        if let Some(t) = last_pass {
            let wait = MIN_GAP.saturating_sub(t.elapsed());
            if !wait.is_zero() {
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(wait) => {}
                }
            }
        }
        // Events seen meanwhile are covered by this pass.
        events = events.resubscribe();
        if wake != Wake::GitHub && none_since.is_some_and(|t| t.elapsed() < NO_INSTALLATION_TTL) {
            continue;
        }
        match gdb::any_installation(&state.pool).await {
            Ok(false) => {
                none_since = Some(tokio::time::Instant::now());
                continue;
            }
            Ok(true) => none_since = None,
            Err(e) => {
                tracing::debug!(error = %e, "GitHub reporting failed");
                continue;
            }
        }
        last_pass = Some(tokio::time::Instant::now());
        if let Err(e) = once(&state).await {
            tracing::debug!(error = %e, "GitHub reporting failed");
        }
    }
}

/// One reporting pass (also called by tests).
pub async fn once(state: &AppState) -> Result<(), CoreError> {
    discover(state).await?;
    gdb::sync_status_states(&state.pool).await?;
    report_statuses(state).await?;
    comments(state).await?;
    Ok(())
}

/// Housekeeping: **leader only** (the maintenance leader calls it; tests
/// call it directly). Previews idle past their TTL and previews nothing
/// tracks any more are torn down (rows locked, so a concurrent event and
/// the sweep never both act on one); old deliveries, body hashes, statuses,
/// waiting-deploy rows and abandoned manifest flows are removed.
pub async fn housekeeping(state: &AppState) -> Result<(), CoreError> {
    let withdrawn = preview::withdraw_secrets(state).await?;
    if withdrawn > 0 {
        tracing::info!(
            count = withdrawn,
            "blanked copied secrets in previews whose template no longer allows them"
        );
    }
    let expired = preview::expire(state).await?;
    if expired > 0 {
        tracing::info!(count = expired, "removed expired pull request previews");
    }
    let swept = preview::sweep(state).await?;
    if swept > 0 {
        tracing::info!(count = swept, "removed orphaned pull request previews");
    }
    gdb::prune_deliveries(&state.pool, 14, 2000).await?;
    gdb::prune_delivery_hashes(&state.pool).await?;
    gdb::prune_statuses(&state.pool).await?;
    gdb::prune_pending_deploys(&state.pool).await?;
    gdb::purge_expired_pending(&state.pool).await?;
    Ok(())
}

/// Starts tracking deployments of GitHub-sourced resources that no status
/// row points at yet (manual deploys; approved requests).
async fn discover(state: &AppState) -> Result<(), CoreError> {
    for d in gdb::untracked_deployments(&state.pool).await? {
        let src = &d.config["source"]["repository"];
        let Ok(installation) = serde_json::from_value::<uuid::Uuid>(src["installation_id"].clone())
        else {
            continue;
        };
        let Some(repository) = src["repository"].as_str() else {
            continue;
        };
        let sha = d
            .config
            .pointer("/origin/commit")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| d.commit_sha.clone());
        let Some(sha) = sha.filter(|s| kubeify_core::deploy::build::is_commit_sha(s)) else {
            continue;
        };
        let Some(r) = kubeify_db::deploy::get_resource(&state.pool, d.resource_id).await? else {
            continue;
        };
        if gdb::get_installation(&state.pool, installation)
            .await?
            .is_none_or(|i| i.org_id != d.org_id)
        {
            continue;
        }
        let (Some(p), Some(e)) = (
            tenancy::get_project(&state.pool, r.project_id).await?,
            tenancy::get_environment(&state.pool, r.environment_id).await?,
        ) else {
            continue;
        };
        let url = trigger::target_url(state, r.id, Some(d.id));
        gdb::upsert_status(
            &state.pool,
            &StatusWrite {
                org_id: d.org_id,
                installation_ref: installation,
                repository,
                sha: &sha,
                context: &trigger::context(&p.slug, &e.slug, &r.slug),
                resource_id: r.id,
                deployment_id: Some(d.id),
                state: "pending",
                description: "Deploy queued",
                target_url: url.as_deref(),
            },
        )
        .await?;
    }
    Ok(())
}

/// Reports due commit statuses. Each row is claimed with one statement and
/// written back with another: no transaction stays open while GitHub is
/// called.
async fn report_statuses(state: &AppState) -> Result<(), CoreError> {
    for id in gdb::due_status_ids(&state.pool, 20).await? {
        let Some(s) = gdb::claim_status(&state.pool, id).await? else {
            continue;
        };
        let result = async {
            let inst = gdb::get_installation(&state.pool, s.installation_ref)
                .await?
                .ok_or_else(|| CoreError::Conflict("installation gone".into()))?;
            let app = gdb::get_app(&state.pool, inst.app_ref)
                .await?
                .ok_or_else(|| CoreError::Conflict("app gone".into()))?;
            let mut body = json!({
                "state": s.desired_state,
                "description": s.desired_description.chars().take(140).collect::<String>(),
                "context": s.context,
            });
            if let Some(u) = &s.target_url {
                body["target_url"] = json!(u);
            }
            client::create_status(
                state,
                &app,
                inst.installation_id,
                &s.repository,
                &s.sha,
                &body,
            )
            .await
            .map_err(|e| CoreError::Conflict(e.to_string()))
        }
        .await;
        match result {
            Ok(()) => {
                gdb::status_reported(&state.pool, s.id, &s.desired_state, &s.desired_description)
                    .await?;
            }
            Err(e) => {
                tracing::debug!(status = %s.id, error = %e, "cannot report a commit status");
                gdb::status_failed(&state.pool, s.id, &e.to_string()).await?;
            }
        }
    }
    Ok(())
}

/// Posts or edits preview comments. Each preview is claimed with one
/// statement and written back with another: no transaction or row lock is
/// held while GitHub is called.
async fn comments(state: &AppState) -> Result<(), CoreError> {
    for candidate in gdb::previews_to_comment(&state.pool).await? {
        let Some(p) = gdb::claim_preview_comment(&state.pool, candidate.id).await? else {
            continue;
        };
        let Some(held) = gdb::preview_comment_claim(&state.pool, p.id).await? else {
            continue;
        };
        let result = comment_once(state, &p, held).await;
        if let Err(e) = result {
            // The claim lapses after two minutes: that is the retry delay.
            tracing::debug!(preview = %p.id, error = %e, "cannot post the preview comment");
        }
    }
    Ok(())
}

async fn comment_once(
    state: &AppState,
    p: &gdb::Preview,
    held: time::OffsetDateTime,
) -> Result<(), CoreError> {
    let template = tenancy::get_environment(&state.pool, p.template_environment_id)
        .await?
        .map_or_else(|| "?".to_owned(), |e| e.slug);
    let (lines, states) = match (p.state.as_str(), p.environment_id) {
        ("active", Some(env)) => preview::comment_lines(state, env).await?,
        _ => (Vec::new(), Vec::new()),
    };
    let dashboard = match (state.public_base_url(), p.environment_id) {
        (Some(b), Some(env)) if p.state == "active" => Some(format!(
            "{}/projects/{}/environments/{env}",
            b.trim_end_matches('/'),
            p.project_id
        )),
        _ => None,
    };
    let body = preview::comment_body(p, &template, &lines, &states, dashboard.as_deref());
    let hash = hex::encode(Sha256::digest(body.as_bytes()));
    if p.comment_hash.as_deref() == Some(hash.as_str()) {
        gdb::release_preview_comment(&state.pool, p.id).await?;
        return Ok(());
    }
    let Some(inst) = gdb::get_installation(&state.pool, p.installation_ref).await? else {
        return Ok(());
    };
    let Some(app) = gdb::get_app(&state.pool, inst.app_ref).await? else {
        return Ok(());
    };
    let number = i64::from(p.pull_request);
    // Slow GitHub answers (or a slow token exchange) can outlast the
    // claim: extend it right before the call, and leave the preview alone
    // when another worker took it over meanwhile.
    if gdb::refresh_preview_comment_claim(&state.pool, p.id, held)
        .await?
        .is_none()
    {
        tracing::debug!(preview = %p.id, "preview comment claim lapsed; another worker has it");
        return Ok(());
    }
    let posted = match p.comment_id {
        Some(id) => {
            client::update_comment(state, &app, inst.installation_id, &p.repository, id, &body)
                .await
                .map(|()| id)
        }
        None => {
            client::create_comment(
                state,
                &app,
                inst.installation_id,
                &p.repository,
                number,
                &body,
            )
            .await
        }
    };
    match posted {
        Ok(id) => gdb::set_preview_comment(&state.pool, p.id, id, &hash).await?,
        // The comment was deleted on GitHub: post a new one next time.
        Err(e) if e.is_not_found() && p.comment_id.is_some() => {
            gdb::clear_preview_comment(&state.pool, p.id).await?;
        }
        Err(e) => return Err(CoreError::Conflict(e.to_string())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use kubeify_core::JobId;
    use kubeify_db::queue::{JobEvent, JobState};

    use super::{Wake, wake_for};

    fn state(kind: &str) -> JobEvent {
        JobEvent::State {
            job_id: JobId::generate(),
            kind: kind.to_owned(),
            state: JobState::Succeeded,
            attempt: 1,
            error: None,
        }
    }

    #[test]
    fn only_deployment_and_webhook_state_changes_wake_the_reporter() {
        assert_eq!(wake_for(&state("deploy.run")), Wake::Deployment);
        assert_eq!(wake_for(&state("deploy.image_update")), Wake::Deployment);
        assert_eq!(wake_for(&state("deploy.upload")), Wake::Deployment);
        assert_eq!(wake_for(&state("github.deploy_later")), Wake::Deployment);
        assert_eq!(wake_for(&state("github.webhook")), Wake::GitHub);
        for other in ["backup.run", "cron.run", "notify.deliver", "cert.issue"] {
            assert_eq!(wake_for(&state(other)), Wake::No, "{other}");
        }
        let progress = JobEvent::Progress {
            job_id: JobId::generate(),
            kind: "deploy.run".to_owned(),
            percent: Some(50),
            message: "building".to_owned(),
        };
        assert_eq!(wake_for(&progress), Wake::No);
    }
}
