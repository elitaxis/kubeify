//! Deploys the GitHub integration triggers (pushes, pull request
//! previews). **Every one goes through [`crate::deploy::ops::start`]**, the
//! entry point manual deploys use, with a [`DeployOrigin`] describing the
//! event — so freeze windows, allowed sources, runtime policies, quotas
//! and approvals apply exactly as they do to people. The caller is the
//! system actor labelled `github:<login>` in the audit log.

use kubeify_core::authz::Actor;
use kubeify_core::deploy::{DeployOrigin, OriginKind, Trigger};
use kubeify_core::{DeploymentId, Error as CoreError, ErrorCode, ResourceId};
use kubeify_db::deploy as ddb;
use kubeify_db::github::{self as gdb, PendingWrite, StatusWrite};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::actor::{Caller, RequestMeta};
use crate::deploy::ops::{self, Outcome, Request};
use crate::error::ApiError;
use crate::state::AppState;

/// What a triggered deploy became.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Started {
    /// Queued (or already queued for this event).
    Queued(DeploymentId),
    /// Waiting for approval (protected environment).
    AwaitingApproval(Uuid),
    /// Refused by a deploy control or invalid (code, message).
    Refused(String, String),
    /// Another deployment of the resource is still running: a
    /// [`DeployLaterJob`] starts the latest waiting event when it ends.
    Waiting,
    /// A newer event for the same resource and branch (or pull request)
    /// arrived first: this one never deploys.
    Superseded,
}

/// The webhook delivery a deploy comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// `X-GitHub-Delivery`.
    pub delivery_id: String,
    /// When Kubeify received it (orders events of a branch).
    #[serde(with = "time::serde::rfc3339")]
    pub received_at: OffsetDateTime,
}

/// Starts the latest GitHub deploy waiting for a resource once its running
/// deployment ended (polled every 20 seconds for up to 40 minutes; then an
/// `error` status is reported).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployLaterJob {
    /// Resource.
    pub resource_id: ResourceId,
    /// `branch:<name>` or `pr:<number>`.
    pub key: String,
    /// The waiting row's generation this job serves.
    pub generation: Uuid,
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

    async fn handle(&self, job: DeployLaterJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(row) = gdb::get_pending_deploy(&state.pool, job.resource_id, &job.key).await?
        else {
            return Ok(());
        };
        if row.state != "pending" || row.generation != job.generation {
            return Ok(());
        }
        let Ok(origin) = serde_json::from_value::<DeployOrigin>(row.origin.clone()) else {
            gdb::finish_pending_deploy(&state.pool, row.resource_id, &row.key, row.version).await?;
            return Ok(());
        };
        let event = Event {
            delivery_id: row.delivery_id.clone(),
            received_at: row.received_at,
        };
        let last = ctx.attempt() >= DeployLaterJob::MAX_ATTEMPTS;
        let started = attempt(
            state,
            job.resource_id,
            row.installation_ref,
            &origin,
            &event,
        )
        .await;
        match started {
            Ok(Started::Waiting) if !last => Err(JobError::retry_after(
                "another deployment of the resource is still running",
                std::time::Duration::from_secs(20),
            )),
            Err(e) if !last => Err(JobError::retryable(e.to_string())),
            other => {
                if !matches!(
                    other,
                    Ok(Started::Queued(_) | Started::AwaitingApproval(_) | Started::Refused(..))
                ) {
                    // Gave up (still busy after 40 minutes, or failing):
                    // say so on the commit instead of leaving it pending.
                    give_up(state, job.resource_id, row.installation_ref, &origin)
                        .await
                        .map_err(|e| JobError::retryable(e.to_string()))?;
                }
                if gdb::finish_pending_deploy(&state.pool, row.resource_id, &row.key, row.version)
                    .await?
                {
                    Ok(())
                } else {
                    // A newer event arrived meanwhile: deploy it next.
                    Err(JobError::retry_after(
                        "a newer event is waiting",
                        std::time::Duration::from_secs(1),
                    ))
                }
            }
        }
    }
}

/// Reports `error` on a commit whose deploy waited too long.
async fn give_up(
    state: &AppState,
    resource_id: ResourceId,
    installation_ref: Uuid,
    origin: &DeployOrigin,
) -> Result<(), CoreError> {
    let Some(resource) = ddb::get_resource(&state.pool, resource_id).await? else {
        return Ok(());
    };
    let (Some(project), Some(env)) = (
        tenancy::get_project(&state.pool, resource.project_id).await?,
        tenancy::get_environment(&state.pool, resource.environment_id).await?,
    ) else {
        return Ok(());
    };
    gdb::upsert_status(
        &state.pool,
        &StatusWrite {
            org_id: resource.org_id,
            installation_ref,
            repository: &origin.repository,
            sha: &origin.commit,
            context: &context(&project.slug, &env.slug, &resource.slug),
            resource_id: resource.id,
            deployment_id: None,
            state: "error",
            description: "Deploy not started: the running deploy did not finish in time",
            target_url: target_url(state, resource.id, None).as_deref(),
        },
    )
    .await?;
    Ok(())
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

/// Longest commit status context Kubeify sends. Slugs are at most 40
/// characters, so a full context can reach 130; contexts are kept
/// conservatively short for GitHub (and GitHub Enterprise Server) and
/// their lists.
pub const MAX_CONTEXT: usize = 100;

/// The status context of a resource: `kubeify/<project>/<environment>/<resource>`.
/// Longer than [`MAX_CONTEXT`]: cut, with `~` and a short hash of the full
/// context appended, so contexts stay unique and stable.
#[must_use]
pub fn context(project: &str, env: &str, resource: &str) -> String {
    use sha2::{Digest, Sha256};
    let full = format!("kubeify/{project}/{env}/{resource}");
    if full.chars().count() <= MAX_CONTEXT {
        return full;
    }
    let tail = format!("~{}", &hex::encode(Sha256::digest(full.as_bytes()))[..10]);
    let head: String = full
        .chars()
        .take(MAX_CONTEXT - tail.chars().count())
        .collect();
    format!("{head}{tail}")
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

/// The waiting-row key of an event: one latest event per branch (pushes)
/// or pull request (previews).
#[must_use]
pub fn pending_key(origin: &DeployOrigin) -> String {
    match (origin.kind, origin.pull_request) {
        (OriginKind::PullRequest, Some(n)) => format!("pr:{n}"),
        _ => format!("branch:{}", origin.branch),
    }
}

/// The idempotency key of a GitHub deploy: one per delivery and resource,
/// so a redelivery never deploys twice while a later push of an earlier
/// commit (a force-push back) deploys again.
#[must_use]
pub fn deploy_key(delivery_id: &str, resource: ResourceId) -> String {
    format!("github:{delivery_id}:{resource}")
}

/// Starts a deploy of `resource` for a GitHub event and records the
/// commit status to report. Errors are infrastructure failures (retry);
/// refusals are [`Started::Refused`]. The event is recorded as the latest
/// for its resource and branch first: an older event that arrives later
/// is [`Started::Superseded`]; while another deployment of the resource
/// runs, the latest event waits ([`Started::Waiting`]).
pub async fn deploy(
    state: &AppState,
    resource_id: ResourceId,
    installation_ref: Uuid,
    origin: DeployOrigin,
    event: &Event,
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
    let key = pending_key(&origin);
    let origin_json = serde_json::to_value(&origin).map_err(CoreError::internal)?;
    let Some(row) = gdb::upsert_pending_deploy(
        &state.pool,
        &PendingWrite {
            resource_id,
            key: &key,
            org_id: resource.org_id,
            installation_ref,
            delivery_id: &event.delivery_id,
            received_at: event.received_at,
            origin: &origin_json,
        },
    )
    .await?
    else {
        // A newer event of this branch was recorded first.
        if let (Some(project), Some(env)) = (
            tenancy::get_project(&state.pool, resource.project_id).await?,
            tenancy::get_environment(&state.pool, resource.environment_id).await?,
        ) {
            gdb::upsert_status(
                &state.pool,
                &StatusWrite {
                    org_id: resource.org_id,
                    installation_ref,
                    repository: &origin.repository,
                    sha: &origin.commit,
                    context: &context(&project.slug, &env.slug, &resource.slug),
                    resource_id: resource.id,
                    deployment_id: None,
                    state: "error",
                    description: "Not deployed: superseded by a newer commit",
                    target_url: target_url(state, resource.id, None).as_deref(),
                },
            )
            .await?;
        }
        return Ok(Started::Superseded);
    };
    let started = attempt(state, resource_id, installation_ref, &origin, event).await?;
    if started == Started::Waiting {
        state
            .queue
            .enqueue(
                &DeployLaterJob {
                    resource_id,
                    key: key.clone(),
                    generation: row.generation,
                },
                EnqueueOptions::new()
                    .idempotency_key(format!("github-later:{}", row.generation))
                    .delay(std::time::Duration::from_secs(20)),
            )
            .await?;
    } else {
        // Done with this event (a newer one that raced in keeps the row
        // pending and is handled by its own delivery or the waiting job).
        gdb::finish_pending_deploy(&state.pool, resource_id, &key, row.version).await?;
    }
    Ok(started)
}

/// Reports that a deploy waits for the running one.
async fn waiting(
    state: &AppState,
    resource: &ddb::Resource,
    installation_ref: Uuid,
    origin: &DeployOrigin,
    ctx: &str,
) -> Result<(), CoreError> {
    gdb::upsert_status(
        &state.pool,
        &StatusWrite {
            org_id: resource.org_id,
            installation_ref,
            repository: &origin.repository,
            sha: &origin.commit,
            context: ctx,
            resource_id: resource.id,
            deployment_id: None,
            state: "pending",
            description: "Waiting for the running deploy to finish",
            target_url: target_url(state, resource.id, None).as_deref(),
        },
    )
    .await?;
    Ok(())
}

async fn attempt(
    state: &AppState,
    resource_id: ResourceId,
    installation_ref: Uuid,
    origin: &DeployOrigin,
    event: &Event,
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
        tenancy::get_environment(&state.pool, resource.environment_id)
            .await?
            .filter(|e| e.deleted_at.is_none()),
    ) else {
        return Ok(Started::Refused(
            "not_found".into(),
            "the environment is gone".into(),
        ));
    };
    // A waiting deploy can outlive its installation's suspension or
    // removal: never deploy (or report) for one that is not usable now.
    match gdb::get_installation(&state.pool, installation_ref).await? {
        Some(i) if i.org_id != resource.org_id => {
            return Ok(Started::Refused(
                "not_found".into(),
                "the GitHub installation is gone".into(),
            ));
        }
        Some(i) if i.suspended => {
            return Ok(Started::Refused(
                "github_installation_suspended".into(),
                "the GitHub installation is suspended".into(),
            ));
        }
        Some(_) => {}
        None => {
            return Ok(Started::Refused(
                "not_found".into(),
                "the GitHub installation is gone".into(),
            ));
        }
    }
    let ctx = context(&project.slug, &env.slug, &resource.slug);
    let key = deploy_key(&event.delivery_id, resource.id);
    // Busy (and not a replay of a deploy already made for this event):
    // wait instead of being refused as a conflict.
    if ddb::deployment_by_key(&state.pool, resource.id, &key)
        .await?
        .is_none()
        && ddb::active_deployment(&state.pool, resource.id)
            .await?
            .is_some()
    {
        waiting(state, &resource, installation_ref, origin, &ctx).await?;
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
        // Another deployment started between the check and the insert
        // (e.g. a concurrent webhook job): wait for it.
        Err(e)
            if e.code() == Some(ErrorCode::Conflict)
                && e.reason().is_none()
                && ddb::active_deployment(&state.pool, resource.id)
                    .await?
                    .is_some() =>
        {
            waiting(state, &resource, installation_ref, origin, &ctx).await?;
            return Ok(Started::Waiting);
        }
        Err(e) => {
            let (c, m) = refusal(&e);
            Started::Refused(c, m)
        }
    };
    let (state_s, description, deployment) = match &started {
        Started::Queued(d) => ("pending", "Deploy queued".to_owned(), Some(*d)),
        Started::AwaitingApproval(_) => {
            ("pending", "Awaiting approval in Kubeify".to_owned(), None)
        }
        Started::Refused(code, msg) => ("error", description_of_refusal(code, msg), None),
        Started::Waiting | Started::Superseded => return Ok(started),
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
        // P4 R1: clamped, unique and stable.
        let (p, e) = ("p".repeat(40), "e".repeat(40));
        let a = context(&p, &e, &format!("{}a", "r".repeat(39)));
        let b = context(&p, &e, &format!("{}b", "r".repeat(39)));
        assert_eq!(a.chars().count(), MAX_CONTEXT);
        assert_ne!(a, b);
        assert_eq!(a, context(&p, &e, &format!("{}a", "r".repeat(39))));
        assert!(a.starts_with("kubeify/ppp"));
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

    #[test]
    fn keys() {
        let r = ResourceId::generate();
        // Per delivery and resource: a redelivery dedupes, a later push of
        // the same commit (force-push back) is a new key.
        assert_eq!(deploy_key("d-1", r), format!("github:d-1:{r}"));
        assert_ne!(deploy_key("d-1", r), deploy_key("d-2", r));
        let push = DeployOrigin {
            kind: OriginKind::Push,
            branch: "main".into(),
            ..DeployOrigin::default()
        };
        assert_eq!(pending_key(&push), "branch:main");
        let pr = DeployOrigin {
            kind: OriginKind::PullRequest,
            branch: "feature".into(),
            pull_request: Some(7),
            ..DeployOrigin::default()
        };
        assert_eq!(pending_key(&pr), "pr:7");
    }
}
