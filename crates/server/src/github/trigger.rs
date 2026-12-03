//! Deploys the GitHub integration triggers (pushes, pull request
//! previews). **Every one goes through [`crate::deploy::ops::start`]**, the
//! entry point manual deploys use, with a [`DeployOrigin`] describing the
//! event — so freeze windows, allowed sources, runtime policies, quotas
//! and approvals apply exactly as they do to people. The caller is the
//! system actor labelled `github:<login>` in the audit log.

use kubeify_core::authz::Actor;
use kubeify_core::deploy::{DeployOrigin, Trigger};
use kubeify_core::{DeploymentId, Error as CoreError, ResourceId};
use kubeify_db::deploy as ddb;
use kubeify_db::github::{self as gdb, StatusWrite};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::actor::{Caller, RequestMeta};
use crate::deploy::ops::{self, Outcome, Request};
use crate::error::ApiError;
use crate::state::AppState;

/// What a triggered deploy became.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Started {
    /// Queued (or already queued for this commit).
    Queued(DeploymentId),
    /// Waiting for approval (protected environment).
    AwaitingApproval(Uuid),
    /// Refused by a deploy control or invalid (code, message).
    Refused(String, String),
    /// Another deployment of the resource is still running: a
    /// [`DeployLaterJob`] starts this one when it ends.
    Waiting,
}

/// Starts a GitHub-triggered deploy once the resource's running deployment
/// ended (polled every 20 seconds for up to 40 minutes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployLaterJob {
    /// Resource.
    pub resource_id: ResourceId,
    /// Installation (Kubeify ID).
    pub installation_ref: Uuid,
    /// The event.
    pub origin: DeployOrigin,
}

impl Job for DeployLaterJob {
    const KIND: &'static str = "github.deploy_later";
    const MAX_ATTEMPTS: u32 = 120;
}

/// Handler for [`DeployLaterJob`].
#[derive(Debug, Clone)]
pub struct DeployLaterHandler {
    /// Server state.
    pub state: AppState,
}

impl JobHandler for DeployLaterHandler {
    type Job = DeployLaterJob;

    async fn handle(&self, job: DeployLaterJob, _ctx: JobContext) -> Result<(), JobError> {
        match attempt(
            &self.state,
            job.resource_id,
            job.installation_ref,
            job.origin,
            false,
        )
        .await
        {
            Ok(Started::Waiting) => Err(JobError::retry_after(
                "another deployment of the resource is still running",
                std::time::Duration::from_secs(20),
            )),
            Ok(_) => Ok(()),
            Err(e) => Err(JobError::retryable(e.to_string())),
        }
    }
}

/// The system caller of GitHub-triggered deploys.
#[must_use]
pub fn caller(actor: Option<&str>) -> Caller {
    let label = format!(
        "github:{}",
        actor
            .unwrap_or("app")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '[' || *c == ']')
            .take(64)
            .collect::<String>()
    );
    Caller::new(Actor::system(), label, RequestMeta::default())
}

/// The status context of a resource: `kubeify/<project>/<environment>/<resource>`.
#[must_use]
pub fn context(project: &str, env: &str, resource: &str) -> String {
    format!("kubeify/{project}/{env}/{resource}")
}

/// The dashboard page of a deployment (or of the resource).
#[must_use]
pub fn target_url(
    state: &AppState,
    resource: ResourceId,
    deployment: Option<DeploymentId>,
) -> Option<String> {
    let base = state
        .config
        .server
        .public_base_url
        .as_deref()?
        .trim_end_matches('/');
    Some(match deployment {
        Some(d) => format!("{base}/resources/{resource}/deployments/{d}"),
        None => format!("{base}/resources/{resource}"),
    })
}

/// Starts a deploy of `resource` for a GitHub event and records the
/// commit status to report. Errors are infrastructure failures (retry);
/// refusals are [`Started::Refused`]. While another deployment of the
/// resource runs, the deploy is queued for later ([`Started::Waiting`]).
pub async fn deploy(
    state: &AppState,
    resource_id: ResourceId,
    installation_ref: Uuid,
    origin: DeployOrigin,
) -> Result<Started, CoreError> {
    attempt(state, resource_id, installation_ref, origin, true).await
}

async fn attempt(
    state: &AppState,
    resource_id: ResourceId,
    installation_ref: Uuid,
    origin: DeployOrigin,
    enqueue_when_busy: bool,
) -> Result<Started, CoreError> {
    let Some(resource) = ddb::get_resource(&state.pool, resource_id)
        .await?
        .filter(|r| r.deleted_at.is_none())
    else {
        return Ok(Started::Refused(
            "not_found".into(),
            "the resource is gone".into(),
        ));
    };
    let (Some(project), Some(env)) = (
        tenancy::get_project(&state.pool, resource.project_id).await?,
        tenancy::get_environment(&state.pool, resource.environment_id).await?,
    ) else {
        return Ok(Started::Refused(
            "not_found".into(),
            "the environment is gone".into(),
        ));
    };
    let ctx = context(&project.slug, &env.slug, &resource.slug);
    let key = format!(
        "github:{}:{}:{}",
        origin.kind.as_str(),
        origin.pull_request.unwrap_or(0),
        origin.commit
    );
    // Busy (and not a replay of a deploy already made for this event):
    // wait instead of being refused as a conflict.
    if ddb::deployment_by_key(&state.pool, resource.id, &key)
        .await?
        .is_none()
        && ddb::active_deployment(&state.pool, resource.id)
            .await?
            .is_some()
    {
        if enqueue_when_busy {
            state
                .queue
                .enqueue(
                    &DeployLaterJob {
                        resource_id: resource.id,
                        installation_ref,
                        origin: origin.clone(),
                    },
                    EnqueueOptions::new()
                        .idempotency_key(format!("github-later:{}:{key}", resource.id))
                        .delay(std::time::Duration::from_secs(20)),
                )
                .await?;
        }
        gdb::upsert_status(
            &state.pool,
            &StatusWrite {
                org_id: resource.org_id,
                installation_ref,
                repository: &origin.repository,
                sha: &origin.commit,
                context: &ctx,
                resource_id: resource.id,
                deployment_id: None,
                state: "pending",
                description: "Waiting for the running deploy to finish",
                target_url: target_url(state, resource.id, None).as_deref(),
            },
        )
        .await?;
        return Ok(Started::Waiting);
    }
    let caller = caller(origin.actor.as_deref());
    let req = Request {
        idempotency_key: Some(key),
        origin: Some(origin.clone()),
        ..Request::new(Trigger::Deploy)
    };
    let started = match ops::start(state, &caller, &resource, &project, &env, req).await {
        Ok(Outcome::Queued { deployment, .. }) => Started::Queued(deployment.id),
        Ok(Outcome::AwaitingApproval { request, .. }) => Started::AwaitingApproval(request.id),
        Err(e) if e.status().is_server_error() => {
            return Err(CoreError::internal(std::io::Error::other(
                e.to_problem().detail.unwrap_or_default(),
            )));
        }
        Err(e) => Started::Refused(
            e.reason()
                .map(str::to_owned)
                .or_else(|| e.code().map(|c| c.as_str().to_owned()))
                .unwrap_or_else(|| "refused".into()),
            e.to_problem().detail.unwrap_or_default(),
        ),
    };
    let (state_s, description, deployment) = match &started {
        Started::Queued(d) => ("pending", "Deploy queued".to_owned(), Some(*d)),
        Started::AwaitingApproval(_) => {
            ("pending", "Awaiting approval in Kubeify".to_owned(), None)
        }
        Started::Refused(code, msg) => ("error", description_of_refusal(code, msg), None),
        Started::Waiting => return Ok(Started::Waiting),
    };
    let url = target_url(state, resource.id, deployment);
    gdb::upsert_status(
        &state.pool,
        &StatusWrite {
            org_id: resource.org_id,
            installation_ref,
            repository: &origin.repository,
            sha: &origin.commit,
            context: &ctx,
            resource_id: resource.id,
            deployment_id: deployment,
            state: state_s,
            description: &description,
            target_url: url.as_deref(),
        },
    )
    .await?;
    Ok(started)
}

/// A short status description of a refusal (GitHub allows 140
/// characters).
#[must_use]
pub fn description_of_refusal(code: &str, message: &str) -> String {
    let head = match code {
        "frozen" => "Deploy blocked: freeze window",
        "source_not_allowed" => "Deploy blocked: source not allowed",
        "policy_violation" => "Deploy blocked by policy",
        "quota_exceeded" => "Deploy blocked: quota exceeded",
        _ => "Deploy not started",
    };
    let msg: String = message.chars().filter(|c| !c.is_control()).collect();
    let mut s = if msg.is_empty() {
        head.to_owned()
    } else {
        format!("{head}: {msg}")
    };
    if s.chars().count() > 140 {
        s = s.chars().take(139).collect::<String>() + "…";
    }
    s
}

/// Turns an API error into a refusal tuple (for callers that create
/// resources before deploying).
#[must_use]
pub fn refusal(e: &ApiError) -> (String, String) {
    (
        e.reason()
            .map(str::to_owned)
            .or_else(|| e.code().map(|c| c.as_str().to_owned()))
            .unwrap_or_else(|| "refused".into()),
        e.to_problem().detail.unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contexts_and_descriptions() {
        assert_eq!(
            context("shop", "production", "api"),
            "kubeify/shop/production/api"
        );
        assert_eq!(
            description_of_refusal("frozen", "until Monday"),
            "Deploy blocked: freeze window: until Monday"
        );
        let long = description_of_refusal("x", &"y".repeat(500));
        assert_eq!(long.chars().count(), 140);
        assert_eq!(caller(Some("octo cat\n")).label, "github:octocat");
        assert_eq!(
            caller(Some("dependabot[bot]")).label,
            "github:dependabot[bot]"
        );
        assert_eq!(caller(None).label, "github:app");
    }
}
