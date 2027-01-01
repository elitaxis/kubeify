//! The deploy entry point: every trigger (the dashboard and API, the CLI,
//! one-click databases, GitHub pushes and pull requests) starts
//! deployments through [`start`], which applies the deploy controls (spec
//! §4) in one place:
//!
//! ```text
//!  start(Request)
//!    ├─ idempotency replay        → the deployment / request the key made
//!    ├─ freeze windows            → refused: frozen            (deploy, redeploy, rollback)
//!    ├─ snapshot                  (variables resolved, secrets sealed; GitHub: commit pinned)
//!    ├─ allowed sources           → refused: source_not_allowed (deploy, rollback)
//!    ├─ runtime policy            → refused: policy_violation{rule}
//!    ├─ quotas (project, env)     → refused: quota_exceeded{dimension}
//!    ├─ protected environment     → AwaitingApproval(deployment request, snapshot fixed)
//!    └─ deployment row + job      → Queued(deployment)
//! ```
//!
//! An approved request is started by [`super::controls::requests::dispatch`]
//! through [`insert_and_enqueue`], with the same freeze/policy/quota checks.

use kubeify_core::authz::Permission;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{DeployOrigin, DeploymentState, ResourceKind, Trigger};
use kubeify_core::{DeploymentId, Error as CoreError, ServerId, UserId};
use kubeify_db::deploy::{self as db, Deployment, NewDeployment, Resource};
use kubeify_db::deploy_controls::DeploymentRequest;
use kubeify_db::queue::EnqueueOptions;
use kubeify_db::tenancy::{Environment, Project};
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::controls;
use super::job::{DeployJob, ImageUpdateDeployJob, UploadDeployJob};
use super::{initial_stages, snapshot};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::ApiError;
use crate::state::AppState;

/// Longest free-text reason (freeze override, emergency rollback, note to
/// approvers).
pub const MAX_REASON_LEN: usize = 1000;

/// What to start. Build it with [`Request::new`] and struct update syntax
/// (`Request { origin: Some(o), ..Request::new(Trigger::Deploy) }`) so new
/// fields never break callers.
#[derive(Debug, Clone)]
pub struct Request {
    /// What to do.
    pub trigger: Trigger,
    /// Deduplicates retries of the same request (also across approval:
    /// replaying the key returns the deployment request it created).
    pub idempotency_key: Option<String>,
    /// Rollback target.
    pub rollback_to: Option<DeploymentId>,
    /// New replica count (scale).
    pub replicas: Option<u32>,
    /// The source event (GitHub push / pull request); `None` = manual.
    /// Allowed sources match its repository and branch; a deploy pins the
    /// build to its commit.
    pub origin: Option<DeployOrigin>,
    /// Why (required with `override_freeze` and `emergency`; shown to
    /// approvers otherwise).
    pub reason: Option<String>,
    /// Deploy despite an active freeze window (`deploy:override_freeze`).
    pub override_freeze: bool,
    /// Roll back without approval and despite freeze windows
    /// (`deploy:emergency_rollback`, rollbacks only).
    pub emergency: bool,
    /// A one-click database's exposure change, stored in the same
    /// transaction as the deployment (or with the deployment request, and
    /// applied when it is dispatched). The caller passes the resource with
    /// the prospective spec.
    pub exposure: Option<Exposure>,
    /// Refuse (`409 resource_stopped`) when the resource is stopped by the
    /// time its row is locked, like a restart: a system redeploy (a
    /// certificate renewal's, an image update's) must not start a resource
    /// someone stopped after it was decided. Kept with a deployment request:
    /// one dispatched after approval onto a stopped resource is skipped
    /// (`stale`, `resource_stopped`).
    pub only_if_running: bool,
    /// Deploys only: rebuild against updated base images (no cached
    /// layers; recorded in the snapshot as `refresh_base`). Image sources
    /// resolve their tag again on every deploy anyway.
    pub refresh_base: bool,
    /// Deploys only, an image update's: the digests it checked. The
    /// deployment is the current release's snapshot (nothing rebuilt,
    /// nothing saved since picked up) with only these services re-pinned;
    /// it pulls exactly these digests (also after an approval delay) and
    /// is skipped (`configuration_changed`) when the release it was made
    /// from is no longer current or no longer runs the checked tags.
    pub image_pins: Vec<super::image_updates::ImagePin>,
    /// An image update's watch key (the digest set its watch deploys
    /// once): kept in the snapshot, released when the update is skipped
    /// before it ran, so the same digests can start it again.
    pub image_update_key: Option<String>,
    /// `kubeify build` (n88): build from this uploaded context (triggers
    /// `deploy` and `build` only). The context is claimed by the
    /// deployment in its transaction.
    pub upload: Option<super::cli_build::CliBuild>,
}

/// A database exposure change (see [`Request::exposure`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Exposure {
    /// Publish the engine port on the server's public address.
    pub public: bool,
    /// Requested host port.
    pub host_port: Option<u16>,
    /// The switch of a database published before public databases served
    /// TLS to TLS on the same host port, made by its next deploy (audited
    /// as `database.tls_enable` instead of an exposure change).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_upgrade: bool,
}

impl Request {
    /// A request with defaults for everything but the trigger.
    #[must_use]
    pub fn new(trigger: Trigger) -> Self {
        Self {
            trigger,
            idempotency_key: None,
            rollback_to: None,
            replicas: None,
            origin: None,
            reason: None,
            override_freeze: false,
            emergency: false,
            exposure: None,
            only_if_running: false,
            refresh_base: false,
            image_pins: Vec::new(),
            image_update_key: None,
            upload: None,
        }
    }
}

/// What [`start`] did. Refusals are errors (problem+json with a stable
/// `reason`: `frozen`, `source_not_allowed`, `policy_violation`,
/// `quota_exceeded`; see [`ApiError::reason`]).
#[derive(Debug, Clone)]
pub enum Outcome {
    /// A deployment was queued (or, `created = false`, the one the
    /// idempotency key made earlier).
    Queued {
        /// The deployment.
        deployment: Box<Deployment>,
        /// Whether this call created it.
        created: bool,
    },
    /// The environment is protected: a deployment request waits for
    /// approval (or, `created = false`, the one the key made earlier).
    AwaitingApproval {
        /// The request (its `secrets_ciphertext` is sealed; never expose).
        request: Box<DeploymentRequest>,
        /// Whether this call created it.
        created: bool,
    },
}

impl Outcome {
    /// Whether this call wrote anything.
    #[must_use]
    pub fn created(&self) -> bool {
        match self {
            Self::Queued { created, .. } | Self::AwaitingApproval { created, .. } => *created,
        }
    }

    /// The deployment, when one was queued.
    #[must_use]
    pub fn deployment(&self) -> Option<&Deployment> {
        match self {
            Self::Queued { deployment, .. } => Some(deployment),
            Self::AwaitingApproval { .. } => None,
        }
    }
}

pub(crate) fn conflict(msg: impl Into<String>) -> ApiError {
    CoreError::Conflict(msg.into()).into()
}

/// A restart of a stopped resource would run it without the checks a
/// start makes (quotas count only running workloads).
fn stopped_restart() -> ApiError {
    conflict("This resource is stopped. Start it first. Restart only affects running copies.")
        .with_extension("reason", json!("resource_stopped"))
}

/// A deploy that must not start a stopped resource
/// ([`Request::only_if_running`]) found it stopped.
pub(crate) fn stopped_since() -> ApiError {
    conflict("This resource was stopped and will stay stopped.")
        .with_extension("reason", json!("resource_stopped"))
}

/// Whether the TLS switch `e` ([`Exposure::tls_upgrade`]) is still to be
/// applied to the locked database `r`: `false` when another deploy made it
/// already; refused (`exposure_changed`) when the database was made private
/// or published on another port since the deploy was prepared.
pub(crate) async fn tls_upgrade_applies(
    conn: &mut PgConnection,
    r: &Resource,
    e: Exposure,
) -> Result<bool, ApiError> {
    use crate::ops::databases::{TLS_UPGRADE_STALE, TlsUpgrade, recheck_tls_upgrade};
    match recheck_tls_upgrade(conn, r, e).await? {
        TlsUpgrade::Apply => Ok(true),
        TlsUpgrade::Done => Ok(false),
        TlsUpgrade::Stale => {
            Err(conflict(TLS_UPGRADE_STALE).with_extension("reason", json!("exposure_changed")))
        }
    }
}

/// The audit target of a resource.
#[must_use]
pub fn resource_audit(r: &Resource) -> AuditTarget {
    AuditTarget::org(r.org_id, "resource", r.id, &r.slug)
        .in_project(r.project_id)
        .in_environment(r.environment_id)
}

/// Where a new deployment's snapshot comes from (also what a deployment
/// request stores).
#[derive(Debug, Clone)]
pub(crate) struct Source {
    pub(crate) config: Value,
    pub(crate) config_hash: String,
    pub(crate) secrets: Vec<u8>,
    pub(crate) image: Option<String>,
    pub(crate) image_digest: Option<String>,
    pub(crate) source_deployment_id: Option<DeploymentId>,
    pub(crate) release_id: Option<DeploymentId>,
    pub(crate) replicas: i32,
}

fn from_release(d: &Deployment, replicas: i32, own_release: bool) -> Result<Source, ApiError> {
    let secrets = d
        .secrets_ciphertext
        .clone()
        .ok_or_else(|| conflict("This version has no saved settings to reuse."))?;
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

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

/// An image update's deployment: the current release `release` again
/// (as deployed), only the checked services re-pinned; refused
/// (`configuration_changed`) when a deploy or a saved image change
/// replaced a watched tag since the check.
async fn image_update_source(
    state: &AppState,
    resource: &Resource,
    release: &Deployment,
    replicas: i32,
    req: &Request,
) -> Result<Source, ApiError> {
    use super::image_updates::{CONFIGURATION_CHANGED, check_current, repin_snapshot};
    let changed = |m: String| conflict(m).with_extension("reason", json!(CONFIGURATION_CHANGED));
    check_current(state, resource, &req.image_pins)
        .await?
        .map_err(changed)?;
    // A new release from the current one's snapshot.
    let mut s = from_release(release, replicas, true)?;
    repin_snapshot(
        &mut s.config,
        release.id,
        &req.image_pins,
        req.image_update_key.as_deref(),
    )
    .map_err(changed)?;
    if let Some(o) = &req.origin {
        s.config["origin"] =
            serde_json::to_value(o).map_err(|e| ApiError::from(CoreError::internal(e)))?;
    }
    s.image_digest = None;
    s.config_hash = snapshot::hash_config(&s.config);
    Ok(s)
}

/// Checks the request's own fields (reason, override permissions).
fn check_request(caller: &Caller, resource: &Resource, req: &Request) -> Result<(), ApiError> {
    let reason = req.reason.as_deref().map(str::trim).unwrap_or_default();
    if reason.len() > MAX_REASON_LEN || reason.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ApiError::invalid_field(
            "reason",
            "invalid_length",
            format!("Use up to {MAX_REASON_LEN} characters without control characters."),
        ));
    }
    let target = crate::api::resources::resource_target(resource);
    if (req.upload.is_some() && !matches!(req.trigger, Trigger::Deploy | Trigger::Build))
        || (req.trigger == Trigger::Build && req.upload.is_none())
    {
        return Err(ApiError::from(CoreError::internal(std::io::Error::other(
            "a build-only deployment needs an uploaded context",
        ))));
    }
    if req.override_freeze {
        caller.authorize(Permission::DeployOverrideFreeze, &target)?;
        if reason.is_empty() {
            return Err(ApiError::invalid_field(
                "reason",
                "reason_required",
                "Explain why you need to deploy during the freeze. Kubeify records the reason in the audit log.",
            ));
        }
    }
    if req.emergency {
        if req.trigger != Trigger::Rollback {
            return Err(ApiError::invalid_field(
                "emergency",
                "not_a_rollback",
                "Only rollbacks can use the emergency option.",
            ));
        }
        caller.authorize(Permission::DeployEmergencyRollback, &target)?;
        if reason.is_empty() {
            return Err(ApiError::invalid_field(
                "reason",
                "reason_required",
                "Explain why this rollback can’t wait for approval. Kubeify records the reason in the audit log.",
            ));
        }
    }
    Ok(())
}

/// Starts `req` for `resource`: applies the deploy controls, then either
/// queues a deployment (audited) or, in a protected environment, records a
/// deployment request waiting for approval. With a known idempotency key
/// the earlier outcome is returned (`created = false`; nothing is written).
pub async fn start(
    state: &AppState,
    caller: &Caller,
    resource: &Resource,
    project: &Project,
    env: &Environment,
    req: Request,
) -> Result<Outcome, ApiError> {
    let Some(key) = req.idempotency_key.clone() else {
        return start_fresh(state, caller, resource, project, env, req).await;
    };
    if let Some(earlier) = replay(state, resource, &key, true).await? {
        return Ok(earlier);
    }
    match start_fresh(state, caller, resource, project, env, req).await {
        // Concurrent replays of the same key (e.g. of a request that
        // ended): one inserts, the others hit the key's unique index (a
        // conflict). They answer with the winner's outcome, as a replay
        // after it would.
        Err(e) if e.status() == http::StatusCode::CONFLICT => {
            match replay(state, resource, &key, false).await? {
                Some(earlier) => Ok(earlier),
                None => Err(e),
            }
        }
        r => r,
    }
}

/// The earlier outcome of an idempotency key: its deployment, or its live
/// request (a dispatched one replays as its deployment). A rejected,
/// expired, superseded, cancelled or failed request is not "awaiting
/// approval": with `release`, its key is released so this is a fresh
/// attempt.
async fn replay(
    state: &AppState,
    resource: &Resource,
    key: &str,
    release: bool,
) -> Result<Option<Outcome>, ApiError> {
    if let Some(existing) = db::deployment_by_key(&state.pool, resource.id, key).await? {
        return Ok(Some(Outcome::Queued {
            deployment: Box::new(existing),
            created: false,
        }));
    }
    if let Some(id) =
        kubeify_db::deploy_controls::request_by_key(&state.pool, resource.id, key).await?
        && let Some(existing) = kubeify_db::deploy_controls::get_request(&state.pool, id).await?
    {
        if matches!(existing.state.as_str(), "pending" | "approved") {
            return Ok(Some(Outcome::AwaitingApproval {
                request: Box::new(existing),
                created: false,
            }));
        }
        if existing.state == "dispatched"
            && let Some(d) = existing.deployment_id
            && let Some(deployment) = db::get_deployment(&state.pool, d).await?
        {
            return Ok(Some(Outcome::Queued {
                deployment: Box::new(deployment),
                created: false,
            }));
        }
        if release {
            kubeify_db::deploy_controls::release_request_key(&state.pool, id).await?;
        }
    }
    Ok(None)
}

/// [`start`] without the idempotency replay.
async fn start_fresh(
    state: &AppState,
    caller: &Caller,
    resource: &Resource,
    project: &Project,
    env: &Environment,
    mut req: Request,
) -> Result<Outcome, ApiError> {
    check_request(caller, resource, &req)?;
    if env.deleted_at.is_some() || resource.deleted_at.is_some() {
        return Err(conflict(
            "The environment or resource was deleted. You can’t deploy here.",
        ));
    }
    let kind = resource.kind()?;
    if req.trigger == Trigger::Restart && resource.desired_state == "stopped" {
        return Err(stopped_restart());
    }
    if !kind.runs_containers() {
        return Err(conflict(format!(
            "You can’t deploy resources of this type ({}).",
            kind.as_str()
        )));
    }
    // One-click databases run exactly one server (one data directory).
    if kind == ResourceKind::Database
        && req.trigger == Trigger::Scale
        && req.replicas.is_some_and(|n| n > 1)
    {
        return Err(conflict("Databases run one copy."));
    }
    // Freeze windows: new releases only (restart, stop, start and scale
    // operate the release that already runs, e.g. during an incident).
    if req.trigger.creates_release() && !req.override_freeze && !req.emergency {
        controls::freeze::enforce(state, env).await?;
    }
    // Dedication (final council round 2, Sol #1): nothing of this org
    // starts on a server or cluster dedicated to another org (a resource
    // restored there, or placed before the dedication held on the hosts).
    // Stopping stays possible.
    if req.trigger != Trigger::Stop {
        super::dedication::admit(
            &state.pool,
            resource.org_id,
            resource.environment_id,
            resource.server_id,
        )
        .await?;
        // A CSI restore recreating a claim of the environment from its
        // snapshot (final council round 2, Sol #3): a deploy would render
        // an empty claim under that name.
        if kubeify_db::backups::restore_recovering_in_environment(
            &state.pool,
            resource.environment_id.as_uuid(),
        )
        .await?
        {
            return Err(crate::auth::with_reason(
                CoreError::Conflict(
                    "A restore is recreating storage from a snapshot. Wait for it to finish or abandon recovery before deploying."
                        .to_owned(),
                ),
                "restore_recovering",
            ));
        }
    }
    // A public database's deploy carries a current TLS certificate. A
    // database published before TLS is switched to it on the same host
    // port: an exposure change applied with the deployment below (or with
    // the deployment request), so a refused deploy leaves it as it was.
    let prepared;
    let resource = if req.trigger == Trigger::Deploy && kind == ResourceKind::Database {
        let (upgraded, upgrade) = crate::ops::databases::prepare_deploy(state, resource).await?;
        if req.exposure.is_none() {
            req.exposure = upgrade;
        }
        match upgraded {
            Some(r) => {
                prepared = r;
                &prepared
            }
            None => resource,
        }
    } else {
        resource
    };
    let spec: ResourceSpec = serde_json::from_value(resource.spec.clone())
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
    let server_id = match resource.server_id {
        Some(s) => s,
        None => crate::k8s::deploy::anchor_server(state, resource, &spec).await?,
    };
    let current = match resource.current_deployment_id {
        Some(id) => db::get_deployment(&state.pool, id).await?,
        None => None,
    };
    let need_release = || {
        current
            .clone()
            .ok_or_else(|| conflict("Deploy this resource once before continuing."))
    };
    let desired_replicas = i32::try_from(spec.replicas).unwrap_or(1);
    let image_update = req.trigger == Trigger::Deploy && !req.image_pins.is_empty();
    let mut source = match req.trigger {
        Trigger::Deploy if image_update => {
            let release = need_release()?;
            // The replicas running now (the release's, or a completed
            // scale's), never a saved count still waiting for a deploy
            // (Sol R3 B3).
            let applied = db::applied_replicas(&state.pool, resource.id)
                .await?
                .unwrap_or(release.replicas);
            let s = image_update_source(state, resource, &release, applied, &req).await?;
            let run = snapshot::spec_of(&s.config).unwrap_or_else(|_| spec.clone());
            crate::api::resources::check_registry_images(state, resource.org_id, resource.id, &run)
                .await?;
            s
        }
        Trigger::Deploy | Trigger::Build => {
            crate::api::resources::check_registry_images(
                state,
                resource.org_id,
                resource.id,
                &spec,
            )
            .await?;
            let snap = snapshot::build(state, resource, &spec, project, env, &caller.actor).await?;
            let mut config = snap.config;
            crate::k8s::deploy::snapshot_extras(state, resource, &mut config).await?;
            // GitHub deploys build exactly the commit the event named.
            if let Some(o) = &req.origin {
                config["origin"] =
                    serde_json::to_value(o).map_err(|e| ApiError::from(CoreError::internal(e)))?;
                if !o.commit.is_empty() {
                    config["commit"] = Value::String(o.commit.clone());
                }
            }
            if req.refresh_base {
                config["refresh_base"] = Value::Bool(true);
            }
            let mut secrets = snap.secrets;
            if let Some(cli) = &req.upload {
                super::cli_build::check_source(&spec)?;
                super::cli_build::check_environment(state, env).await?;
                // The resource's secret build variables reach a Dockerfile
                // the caller wrote only when the caller may read them.
                let may_read_secrets = caller
                    .authorize(
                        Permission::EnvReadSecret,
                        &crate::api::resources::resource_target(resource),
                    )
                    .is_ok();
                super::cli_build::add_to_snapshot(
                    state,
                    resource,
                    cli,
                    may_read_secrets,
                    req.trigger == Trigger::Deploy,
                    &mut config,
                    &mut secrets,
                )
                .await?;
                // Build only (n88): stored as `restart` with this marker, a
                // row every release decodes (`Trigger::stored`).
                if req.trigger == Trigger::Build {
                    config[kubeify_core::deploy::BUILD_ONLY_KEY] = Value::Bool(true);
                }
            }
            let config_hash = snapshot::hash_config(&config);
            Source {
                config,
                config_hash,
                secrets,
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
                .ok_or_else(|| not_found("deployment", target_id))?;
            let ok = target.state()? == DeploymentState::Succeeded
                && target.trigger()?.creates_release();
            if !ok {
                return Err(conflict(format!(
                    "Deploy #{} didn’t produce a working version. Choose another deploy.",
                    target.number
                )));
            }
            // Its images may be gone (outside the rollback window).
            if !super::retention::rollback_available(state, resource)
                .await?
                .contains(&target.id)
            {
                return Err(conflict(format!(
                    "You can’t roll back to deploy #{} because its image was removed from the server and image registry. Deploy that version again.",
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
                "Change deploy.replicas for each service in the Compose file, then deploy again.",
            ));
        }
        Trigger::Scale => {
            let n = req.replicas.unwrap_or(spec.replicas);
            from_release(&need_release()?, i32::try_from(n).unwrap_or(1), false)?
        }
    };
    // A database's reused release runs with its current exposure and TLS
    // material (checked again under the resource lock below).
    let rebase = req.trigger != Trigger::Deploy && kind == ResourceKind::Database;
    if rebase {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        crate::ops::databases::rebase_release(state, &mut conn, resource, &mut source).await?;
    }
    // The workload this deployment would run.
    let run_spec = if matches!(req.trigger, Trigger::Deploy | Trigger::Build) && !image_update {
        spec.clone()
    } else {
        snapshot::spec_of(&source.config).unwrap_or_else(|_| spec.clone())
    };
    if matches!(req.trigger, Trigger::Deploy | Trigger::Rollback) {
        let origin = req.origin.clone().or_else(|| {
            serde_json::from_value::<DeployOrigin>(source.config["origin"].clone()).ok()
        });
        controls::sources::enforce(
            state,
            env,
            &run_spec,
            source.image.as_deref(),
            origin.as_ref(),
        )
        .await?;
    }
    if req.trigger != Trigger::Stop {
        super::policy::enforce_resource(&state.pool, resource, &run_spec)
            .await
            .map_err(controls::policy_refusal)?;
    }
    // A Tailscale-only project (n94) runs nothing that opens it, an older
    // release that still published a port included. Told before an approval
    // is asked for; decided again where the deployment is stored.
    if !matches!(req.trigger, Trigger::Stop | Trigger::Build) {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        crate::tailscale::guard_config(&mut conn, resource.project_id, &source.config).await?;
    }
    let mut quota_spec = run_spec.clone();
    quota_spec.replicas = u32::try_from(source.replicas.max(0)).unwrap_or(0);
    let protection = controls::requests::protection(state, env).await?;
    let needs_approval = protection.is_some()
        && matches!(req.trigger, Trigger::Deploy | Trigger::Rollback)
        && !req.emergency;
    if needs_approval && req.upload.is_some() {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "{} requires approval. Files uploaded with `kubeify build` can’t wait for approval. Build without --deploy or deploy from the repository.",
                env.name
            )),
            "approval_required",
        ));
    }
    if let (true, Some(settings)) = (needs_approval, protection) {
        // Approvers see exactly what will run: pin the commit of Git builds.
        if req.trigger == Trigger::Deploy
            && !image_update
            && source.config["commit"].as_str().is_none_or(str::is_empty)
            && let Some(commit) = controls::requests::pin_commit(state, resource, &spec).await?
        {
            source.config["commit"] = Value::String(commit);
            source.config_hash = snapshot::hash_config(&source.config);
        }
        let request = controls::requests::create(
            state,
            caller,
            resource,
            &settings,
            controls::requests::NewRequest {
                trigger: req.trigger,
                origin: req.origin.as_ref(),
                rollback_to: req.rollback_to,
                source: &source,
                current: current.as_ref(),
                quota_spec: &quota_spec,
                override_freeze: req.override_freeze,
                reason: req.reason.as_deref().map(str::trim).unwrap_or_default(),
                idempotency_key: req.idempotency_key.as_deref(),
                exposure: req.exposure,
                only_if_running: req.only_if_running,
            },
        )
        .await?;
        return Ok(Outcome::AwaitingApproval {
            request: Box::new(request),
            created: true,
        });
    }
    let mut m = Mutation::begin(&state.pool, caller).await?;
    let locked = db::lock_resource(m.conn(), resource.id)
        .await?
        .filter(|r| r.deleted_at.is_none())
        .ok_or_else(|| not_found("resource", resource.id))?;
    if locked.desired_state == "stopped" && req.trigger == Trigger::Restart {
        return Err(stopped_restart());
    }
    if locked.desired_state == "stopped" && req.only_if_running {
        return Err(stopped_since());
    }
    super::image_updates::ensure_enabled_in(m.conn(), locked.id, req.trigger, &source.config)
        .await?;
    // Every trigger that runs containers counts against the quotas
    // (restart too: it never runs a stopped resource, but a quota may have
    // been lowered since it started).
    if !matches!(req.trigger, Trigger::Stop | Trigger::Build) {
        controls::quota::enforce(m.conn(), &locked, &quota_spec, true).await?;
    }
    if rebase {
        crate::ops::databases::rebase_release(state, m.conn(), &locked, &mut source).await?;
    }
    let mut entries = Vec::new();
    if let Some(e) = req.exposure {
        // The TLS switch of an old public database was decided before the
        // lock: the database may have been made private (or switched by
        // another deploy) since.
        let apply = !e.tls_upgrade || tls_upgrade_applies(m.conn(), &locked, e).await?;
        if apply {
            crate::api::databases::apply_exposure(state, m.conn(), &locked, e).await?;
        }
        // The host port was allocated just now: the snapshot publishes it.
        source.config["ports"] = snapshot::ports_of(m.conn(), locked.id).await?;
        source.config_hash = snapshot::hash_config(&source.config);
        // An exposure change the caller asked for is audited by it; the
        // TLS switch of an old public database here.
        if apply && e.tls_upgrade {
            entries.push(
                crate::ops::databases::tls_upgrade_audit(m.conn(), &locked, e, Value::Null).await?,
            );
        }
    }
    // An emergency rollback replaces whatever approved or pending requests
    // of the resource would have deployed next: they are superseded (and
    // must be requested again against the rolled-back release).
    if req.emergency {
        for old in kubeify_db::deploy_controls::open_requests(m.conn(), locked.id).await? {
            if kubeify_db::deploy_controls::decide_request(
                m.conn(),
                old,
                "superseded",
                Some((caller.user_id(), &caller.label)),
                Some("An emergency rollback took priority."),
                None,
            )
            .await?
                && let Some(o) = kubeify_db::deploy_controls::get_request(m.conn(), old).await?
            {
                entries.push(
                    AuditEntry::new(
                        "deployment_request.supersede",
                        controls::requests::audit_target(&o, &locked.slug),
                    )
                    .metadata(json!({"emergency_rollback": true})),
                );
            }
        }
    }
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
    let d = insert_and_enqueue(
        state,
        m.conn(),
        &Enqueue {
            resource: &locked,
            server_id,
            trigger: req.trigger,
            source: &source,
            idempotency_key: req.idempotency_key.as_deref(),
            requested_by: caller.user_id(),
            requested_label: &caller.label,
        },
    )
    .await?;
    super::image_updates::started_in(m.conn(), locked.id, req.trigger, &source.config, Some(d.id))
        .await?;
    if let Some(cli) = &req.upload
        && !kubeify_db::build_contexts::claim(m.conn(), cli.context_id, locked.id, d.id).await?
    {
        return Err(super::cli_build::context_unavailable());
    }
    let mut meta = json!({
        "deployment_id": d.id,
        "number": d.number,
        "config_hash": d.config_hash,
        "image": d.image,
        "replicas": d.replicas,
        "source_deployment_id": d.source_deployment_id,
    });
    if let Some(o) = &req.origin {
        meta["origin"] = serde_json::to_value(o).unwrap_or(Value::Null);
    }
    if let Some(u) = super::cli_build::of(&source.config) {
        meta["upload"] = json!({
            "context_id": u.context_id, "sha256": u.sha256, "size_bytes": u.size_bytes,
            "dockerfile": u.dockerfile, "secrets": u.secrets,
        });
    }
    if req.override_freeze {
        meta["override_freeze"] = Value::Bool(true);
    }
    if req.emergency {
        meta["emergency"] = Value::Bool(true);
    }
    if let Some(r) = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        meta["reason"] = Value::String(r.to_owned());
    }
    entries.push(
        AuditEntry::new(
            format!("deployment.{}", req.trigger.as_str()),
            resource_audit(&locked),
        )
        .metadata(meta),
    );
    m.commit_many(entries).await?;
    let d = db::get_deployment(&state.pool, d.id)
        .await?
        .ok_or_else(|| not_found("deployment", d.id))?;
    Ok(Outcome::Queued {
        deployment: Box::new(d),
        created: true,
    })
}

/// A deployment to insert and queue (the resource row is locked by the
/// caller's transaction).
pub(crate) struct Enqueue<'a> {
    pub(crate) resource: &'a Resource,
    pub(crate) server_id: ServerId,
    pub(crate) trigger: Trigger,
    pub(crate) source: &'a Source,
    pub(crate) idempotency_key: Option<&'a str>,
    pub(crate) requested_by: Option<UserId>,
    pub(crate) requested_label: &'a str,
}

/// Inserts the deployment row and queues its job in `conn`'s transaction
/// (refuses while another deployment of the resource is in flight).
pub(crate) async fn insert_and_enqueue(
    state: &AppState,
    conn: &mut PgConnection,
    e: &Enqueue<'_>,
) -> Result<Deployment, ApiError> {
    if let Some(active) = db::active_deployment(&mut *conn, e.resource.id).await? {
        return Err(conflict(format!(
            "Deploy #{} is still {}. Wait for it to finish or cancel it.",
            active.number, active.state
        )));
    }
    if !matches!(e.trigger, Trigger::Stop | Trigger::Build) {
        crate::tailscale::guard_config(&mut *conn, e.resource.project_id, &e.source.config).await?;
    }
    let id = DeploymentId::generate();
    // An image update reuses its release's built images.
    let builds = matches!(e.trigger, Trigger::Deploy | Trigger::Build)
        && super::image_updates::pins_of(&e.source.config).is_none()
        && snapshot::spec_of(&e.source.config).is_ok_and(|s| snapshot::needs_build(&s));
    let stages = initial_stages(builds);
    let source = e.source;
    let d = db::insert_deployment(
        &mut *conn,
        &NewDeployment {
            id,
            resource: e.resource,
            server_id: e.server_id,
            trigger: e.trigger,
            stages: &stages,
            release_id: source.release_id,
            source_deployment_id: source.source_deployment_id,
            image: source.image.as_deref(),
            image_digest: source.image_digest.as_deref(),
            config: &source.config,
            config_hash: &source.config_hash,
            secrets_ciphertext: Some(&source.secrets),
            replicas: source.replicas,
            idempotency_key: e.idempotency_key,
            requested_by: e.requested_by,
            requested_label: e.requested_label,
        },
    )
    .await
    .map_err(|err| {
        if err.unique_violation().is_some() {
            conflict("Another deploy just started for this resource.")
        } else {
            err.into()
        }
    })?;
    match e.trigger {
        Trigger::Stop => db::set_desired_state(&mut *conn, e.resource.id, "stopped").await?,
        Trigger::Start | Trigger::Deploy | Trigger::Redeploy | Trigger::Rollback => {
            db::set_desired_state(&mut *conn, e.resource.id, "running").await?;
        }
        Trigger::Restart | Trigger::Scale | Trigger::Build => {}
    }
    let options = EnqueueOptions::new()
        .idempotency_key(format!("deploy:{id}"))
        .fairness_key(crate::jobs::org_key(e.resource.org_id.as_uuid()));
    // An image update (also one approved after a delay) runs under a kind
    // older control planes do not claim: their `deploy.run` worker would
    // pull the tag, not the checked digest (Sol R3 B1).
    let image_update =
        e.trigger == Trigger::Deploy && super::image_updates::pins_of(&e.source.config).is_some();
    // A `kubeify build` (n88) likewise: an older worker would build the
    // repository's head instead of the uploaded context.
    let upload = matches!(e.trigger, Trigger::Deploy | Trigger::Build)
        && super::cli_build::of(&e.source.config).is_some();
    let job = if upload {
        state
            .queue
            .enqueue_in(&mut *conn, &UploadDeployJob { deployment_id: id }, options)
            .await?
    } else if image_update {
        state
            .queue
            .enqueue_in(
                &mut *conn,
                &ImageUpdateDeployJob { deployment_id: id },
                options,
            )
            .await?
    } else {
        state
            .queue
            .enqueue_in(&mut *conn, &DeployJob { deployment_id: id }, options)
            .await?
    }
    .id();
    db::set_deployment_job(&mut *conn, id, job).await?;
    if let Some(ev) = crate::notify::sources::deploy_started(&d, &e.resource.slug) {
        crate::notify::emit(&mut *conn, ev).await?;
    }
    Ok(d)
}

/// Whether a kind can be deployed (for API docs and early checks).
#[must_use]
pub fn deployable(kind: ResourceKind) -> bool {
    kind.runs_containers() && kind.is_available()
}
