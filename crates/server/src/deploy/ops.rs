//! Starting deployments (every trigger) from the API.

use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{DeploymentState, ResourceKind, Trigger};
use kubeify_core::{DeploymentId, Error as CoreError};
use kubeify_db::deploy::{self as db, Deployment, NewDeployment, Resource};
use kubeify_db::queue::EnqueueOptions;
use kubeify_db::tenancy::{Environment, Project};
use serde_json::{Value, json};

use super::job::DeployJob;
use super::{initial_stages, snapshot};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::ApiError;
use crate::state::AppState;

/// What to start.
#[derive(Debug, Clone)]
pub struct Request {
    /// Trigger.
    pub trigger: Trigger,
    /// Deduplicates retries of the same request.
    pub idempotency_key: Option<String>,
    /// Rollback target.
    pub rollback_to: Option<DeploymentId>,
    /// New replica count (scale).
    pub replicas: Option<u32>,
}

fn conflict(msg: impl Into<String>) -> ApiError {
    CoreError::Conflict(msg.into()).into()
}

/// The audit target of a resource.
#[must_use]
pub fn resource_audit(r: &Resource) -> AuditTarget {
    AuditTarget::org(r.org_id, "resource", r.id, &r.slug)
        .in_project(r.project_id)
        .in_environment(r.environment_id)
}

/// Where a new deployment's snapshot comes from.
struct Source {
    config: Value,
    config_hash: String,
    secrets: Vec<u8>,
    image: Option<String>,
    image_digest: Option<String>,
    source_deployment_id: Option<DeploymentId>,
    release_id: Option<DeploymentId>,
    replicas: i32,
}

fn from_release(d: &Deployment, replicas: i32, own_release: bool) -> Result<Source, ApiError> {
    let secrets = d
        .secrets_ciphertext
        .clone()
        .ok_or_else(|| conflict("the release has no snapshot to reuse"))?;
    Ok(Source {
        config: d.config.clone(),
        config_hash: d.config_hash.clone(),
        secrets,
        image: d.image.clone(),
        image_digest: d.image_digest.clone(),
        source_deployment_id: Some(d.id),
        release_id: if own_release {
            None
        } else {
            Some(d.release_id.unwrap_or(d.id))
        },
        replicas,
    })
}

/// Creates a deployment for `req` (audited) and queues its job. With a
/// known idempotency key the existing deployment is returned instead
/// (`created = false`; nothing is written).
pub async fn start(
    state: &AppState,
    caller: &Caller,
    resource: &Resource,
    project: &Project,
    env: &Environment,
    req: Request,
) -> Result<(Deployment, bool), ApiError> {
    if let Some(key) = &req.idempotency_key
        && let Some(existing) = db::deployment_by_key(&state.pool, resource.id, key).await?
    {
        return Ok((existing, false));
    }
    let kind = resource.kind()?;
    if !kind.runs_containers() {
        return Err(conflict(format!(
            "{} resources do not deploy",
            kind.as_str()
        )));
    }
    // One-click databases run exactly one server (one data directory).
    if kind == ResourceKind::Database
        && req.trigger == Trigger::Scale
        && req.replicas.is_some_and(|n| n > 1)
    {
        return Err(conflict("databases run a single replica"));
    }
    let spec: ResourceSpec = serde_json::from_value(resource.spec.clone())
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
    let server_id = resource
        .server_id
        .ok_or_else(|| conflict("the resource is not placed on a server"))?;
    let current = match resource.current_deployment_id {
        Some(id) => db::get_deployment(&state.pool, id).await?,
        None => None,
    };
    let need_release = || {
        current.clone().ok_or_else(|| {
            conflict("the resource has no successful deployment yet; deploy it first")
        })
    };
    let desired_replicas = i32::try_from(spec.replicas).unwrap_or(1);
    let source = match req.trigger {
        Trigger::Deploy => {
            super::policy::enforce(
                &state.pool,
                resource.org_id,
                resource.project_id,
                resource.environment_id,
                &spec,
            )
            .await?;
            crate::api::resources::check_registry_images(
                state,
                resource.org_id,
                resource.id,
                &spec,
            )
            .await?;
            let snap = snapshot::build(state, resource, &spec, project, env).await?;
            Source {
                config: snap.config,
                config_hash: snap.config_hash,
                secrets: snap.secrets,
                image: spec.image().map(str::to_owned),
                image_digest: None,
                source_deployment_id: None,
                release_id: None,
                replicas: desired_replicas,
            }
        }
        Trigger::Redeploy => from_release(&need_release()?, desired_replicas, true)?,
        Trigger::Rollback => {
            let target_id = req.rollback_to.ok_or_else(|| {
                ApiError::invalid_field(
                    "deployment_id",
                    "required",
                    "the deployment to roll back to",
                )
            })?;
            let target = db::get_deployment(&state.pool, target_id)
                .await?
                .filter(|d| d.resource_id == resource.id)
                .ok_or_else(|| {
                    ApiError::from(CoreError::NotFound {
                        kind: "deployment",
                        id: target_id.to_string(),
                    })
                })?;
            let ok = target.state()? == DeploymentState::Succeeded
                && target.trigger()?.creates_release();
            if !ok {
                return Err(conflict(format!(
                    "deployment #{} is not a successful release",
                    target.number
                )));
            }
            from_release(&target, desired_replicas, true)?
        }
        Trigger::Restart | Trigger::Start => {
            from_release(&need_release()?, desired_replicas, false)?
        }
        Trigger::Stop => {
            let release = need_release()?;
            let mut s = from_release(&release, 0, false)?;
            s.replicas = 0;
            s
        }
        Trigger::Scale if matches!(spec.source, Some(kubeify_core::deploy::Source::Compose(_))) => {
            return Err(conflict(
                "a compose stack scales per service: set deploy.replicas in the compose file and deploy",
            ));
        }
        Trigger::Scale => {
            let n = req.replicas.unwrap_or(spec.replicas);
            from_release(&need_release()?, i32::try_from(n).unwrap_or(1), false)?
        }
    };
    let id = DeploymentId::generate();
    let stages = initial_stages(req.trigger == Trigger::Deploy && snapshot::needs_build(&spec));
    let mut m = Mutation::begin(&state.pool, caller).await?;
    let locked = db::lock_resource(m.conn(), resource.id)
        .await?
        .filter(|r| r.deleted_at.is_none())
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "resource",
                id: resource.id.to_string(),
            })
        })?;
    if let Some(active) = db::active_deployment(m.conn(), resource.id).await? {
        return Err(conflict(format!(
            "deployment #{} is still {}; wait for it or cancel it",
            active.number, active.state
        )));
    }
    let mut entries = Vec::new();
    if req.trigger == Trigger::Scale {
        let mut new_spec = spec.clone();
        new_spec.replicas = u32::try_from(source.replicas).unwrap_or(1);
        let value =
            serde_json::to_value(&new_spec).map_err(|e| ApiError::from(CoreError::internal(e)))?;
        db::set_spec(m.conn(), resource.id, &value).await?;
        entries.push(
            AuditEntry::new("resource.scale", resource_audit(&locked)).diff(
                Some(&json!({"replicas": spec.replicas})),
                Some(&json!({"replicas": new_spec.replicas})),
            ),
        );
    }
    let label = caller.label.clone();
    let d = db::insert_deployment(
        m.conn(),
        &NewDeployment {
            id,
            resource: &locked,
            server_id,
            trigger: req.trigger,
            stages: &stages,
            release_id: source.release_id,
            source_deployment_id: source.source_deployment_id,
            image: source.image.as_deref(),
            image_digest: source.image_digest.as_deref(),
            config: &source.config,
            config_hash: &source.config_hash,
            secrets_ciphertext: Some(&source.secrets),
            replicas: source.replicas,
            idempotency_key: req.idempotency_key.as_deref(),
            requested_by: caller.user_id(),
            requested_label: &label,
        },
    )
    .await
    .map_err(|e| {
        if e.unique_violation().is_some() {
            conflict("another deployment of this resource just started")
        } else {
            e.into()
        }
    })?;
    match req.trigger {
        Trigger::Stop => db::set_desired_state(m.conn(), resource.id, "stopped").await?,
        Trigger::Start | Trigger::Deploy | Trigger::Redeploy | Trigger::Rollback => {
            db::set_desired_state(m.conn(), resource.id, "running").await?;
        }
        Trigger::Restart | Trigger::Scale => {}
    }
    let job = state
        .queue
        .enqueue_in(
            m.conn(),
            &DeployJob { deployment_id: id },
            EnqueueOptions::new().idempotency_key(format!("deploy:{id}")),
        )
        .await?
        .id();
    db::set_deployment_job(m.conn(), id, job).await?;
    entries.push(
        AuditEntry::new(
            format!("deployment.{}", req.trigger.as_str()),
            resource_audit(&locked),
        )
        .metadata(json!({
            "deployment_id": id,
            "number": d.number,
            "config_hash": d.config_hash,
            "image": d.image,
            "replicas": d.replicas,
            "source_deployment_id": d.source_deployment_id,
        })),
    );
    m.commit_many(entries).await?;
    let d = db::get_deployment(&state.pool, id).await?.ok_or_else(|| {
        ApiError::from(CoreError::internal(std::io::Error::other(
            "deployment vanished",
        )))
    })?;
    Ok((d, true))
}

/// Whether a kind can be deployed (for API docs and early checks).
#[must_use]
pub fn deployable(kind: ResourceKind) -> bool {
    kind.runs_containers() && kind.is_available()
}
