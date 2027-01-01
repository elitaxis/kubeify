//! Deployment requests: deploys (and rollbacks) into protected
//! environments.
//!
//! ```text
//!  start() in a protected env ──▶ pending ──(N approvals)──▶ approved ──dispatch──▶ dispatched
//!                                    │  └─ reject (any approver) ─▶ rejected          │
//!                                    │  └─ cancel (requester, deploy:cancel) ─▶ cancelled
//!                                    │  └─ newer request (supersede) ─▶ superseded    │
//!                                    └──── past expires_at ─▶ expired ◀───────────────┘ (approved, never started)
//!  approved, dispatch blocked: frozen / another deployment running → waits (retried by
//!  housekeeping until it expires); policy or quota no longer satisfied → failed;
//!  the running release changed (`base_changed`), a rollback's target image was
//!  retired (`image_retired`) or a request that must not start a stopped resource
//!  finds it stopped (`resource_stopped`, an image update's: skipped) → stale
//! ```
//!
//! An image update's request is stored as `pending_guarded` /
//! `approved_guarded` (read as `pending` / `approved`, Sol R4 K1): states
//! the previous release's approval endpoint and dispatcher never match, so
//! during a rolling upgrade only upgraded instances approve or start it.
//!
//! A finished request (anything but pending or approved) keeps its metadata
//! for the audit trail; housekeeping drops its sealed secret bundle.
//!
//! The snapshot (configuration, sealed secrets, image, release, pinned
//! commit) is fixed when the request is made; approval starts exactly
//! that. Every transition is audited (`deployment_request.*`; the project
//! Activity feed and Phase 9 notifications read these).

use kubeify_core::authz::Permission;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{DeployOrigin, Trigger};
use kubeify_core::{DeploymentId, Error as CoreError, ErrorCode};
use kubeify_db::deploy::{self as db, Deployment, Resource};
use kubeify_db::deploy_controls::{
    self as dc, DeploymentRequest, EnvironmentControls, NewDeploymentRequest,
};
use kubeify_db::tenancy::{self, Environment};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::approvals::{self, Ineligible};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::deploy::ops::{self, Enqueue, Source, conflict};
use crate::deploy::snapshot;
use crate::error::ApiError;
use crate::state::AppState;

/// The audit target of a request.
#[must_use]
pub fn audit_target(r: &DeploymentRequest, slug: &str) -> AuditTarget {
    AuditTarget::org(
        r.org_id,
        "deployment_request",
        r.id,
        format!("{slug} request #{}", r.number),
    )
    .in_project(r.project_id)
    .in_environment(r.environment_id)
}

fn not_found(id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind: "deployment_request",
        id: id.to_string(),
    }
    .into()
}

fn refused(code: ErrorCode, reason: &str, detail: impl Into<String>) -> ApiError {
    ApiError::new(code, detail).with_extension("reason", json!(reason))
}

/// The approval settings when `env` is protected.
pub async fn protection(
    state: &AppState,
    env: &Environment,
) -> Result<Option<EnvironmentControls>, ApiError> {
    if !env.protected {
        return Ok(None);
    }
    Ok(Some(
        dc::environment_controls(&state.pool, env.id)
            .await?
            .unwrap_or_else(|| EnvironmentControls::defaults(env.org_id, env.id)),
    ))
}

/// Resolves the commit a Git build would use now, so approvers approve a
/// fixed commit (`None`: not a Git build; GitHub deploys carry their
/// commit in the origin).
pub async fn pin_commit(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
) -> Result<Option<String>, ApiError> {
    let (Some((url, git_ref)), Some(app)) = (
        crate::deploy::build::repository_of(spec),
        resource.server_id,
    ) else {
        return Ok(None);
    };
    let fail = |c: String, m: String| {
        refused(
            ErrorCode::Conflict,
            "commit_unresolved",
            format!(
                "Kubeify couldn’t find the commit for {git_ref}. Try again when the build server is connected. Details: {c}: {m}"
            ),
        )
    };
    let server = crate::deploy::build::choose_builder(state, resource, spec, Some(app))
        .await
        .map_err(|(c, m)| fail(c, m))?;
    let res =
        crate::deploy::build::resolve(state, resource, server, &url, &git_ref, Vec::new(), None)
            .await
            .map_err(|(c, m)| fail(c, m))?;
    Ok(Some(res.commit))
}

/// What [`create`] stores.
#[derive(Debug)]
pub struct NewRequest<'a> {
    pub(crate) trigger: Trigger,
    pub(crate) origin: Option<&'a DeployOrigin>,
    pub(crate) rollback_to: Option<DeploymentId>,
    pub(crate) source: &'a Source,
    pub(crate) current: Option<&'a Deployment>,
    pub(crate) quota_spec: &'a ResourceSpec,
    pub(crate) override_freeze: bool,
    pub(crate) reason: &'a str,
    pub(crate) idempotency_key: Option<&'a str>,
    pub(crate) exposure: Option<ops::Exposure>,
    /// Not dispatched when the resource is stopped by then
    /// ([`ops::Request::only_if_running`]).
    pub(crate) only_if_running: bool,
}

/// The configuration diff a request would apply against the current
/// release (digests and build results are resolved at deploy time:
/// compared like with like).
#[must_use]
pub fn request_diff(current: Option<&Deployment>, after: &Value) -> Value {
    let mut before = current.map_or(Value::Null, |d| d.config.clone());
    let mut after = after.clone();
    for v in [&mut before, &mut after] {
        if let Some(o) = v.as_object_mut() {
            o.insert("image_digest".into(), Value::Null);
            o.remove("build");
            o.remove("compose");
            o.remove("origin");
        }
    }
    snapshot::diff(&before, &after)
}

/// Records a deployment request (audited); older open requests of the
/// resource are superseded when the environment says so.
pub async fn create(
    state: &AppState,
    caller: &Caller,
    resource: &Resource,
    settings: &EnvironmentControls,
    n: NewRequest<'_>,
) -> Result<DeploymentRequest, ApiError> {
    let id = Uuid::now_v7();
    let diff = request_diff(n.current, &n.source.config);
    let origin = n
        .origin
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
    let exposure = n
        .exposure
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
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
    if n.only_if_running && locked.desired_state == "stopped" {
        return Err(ops::stopped_since());
    }
    crate::deploy::image_updates::ensure_enabled_in(
        m.conn(),
        locked.id,
        n.trigger,
        &n.source.config,
    )
    .await?;
    // Quotas are checked when the request is made (and again on dispatch).
    super::quota::enforce(m.conn(), &locked, n.quota_spec, true).await?;
    let superseded = if settings.supersede_pending {
        dc::open_requests(m.conn(), resource.id).await?
    } else {
        Vec::new()
    };
    dc::insert_request(
        m.conn(),
        &NewDeploymentRequest {
            id,
            org_id: resource.org_id,
            project_id: resource.project_id,
            environment_id: resource.environment_id,
            resource_id: resource.id,
            trigger: n.trigger.as_str(),
            required_approvals: settings.required_approvals,
            approver_role_id: settings.approver_role_id,
            origin: origin.as_ref(),
            rollback_to: n.rollback_to,
            release_id: n.source.release_id,
            source_deployment_id: n.source.source_deployment_id,
            image: n.source.image.as_deref(),
            image_digest: n.source.image_digest.as_deref(),
            config: &n.source.config,
            config_hash: &n.source.config_hash,
            secrets_ciphertext: Some(&n.source.secrets),
            replicas: n.source.replicas,
            base_deployment_id: n.current.map(|d| d.id),
            diff: &diff,
            override_freeze: n.override_freeze,
            reason: n.reason,
            idempotency_key: n.idempotency_key,
            requested_by: caller.user_id(),
            requested_label: &caller.label,
            ttl_seconds: settings.request_ttl_seconds,
            pending_exposure: exposure.as_ref(),
            only_if_running: n.only_if_running,
            // An image update's request (Sol R4 K1): the previous release
            // neither approves nor starts it (it would pull the tag as it is
            // by then, not the checked digest).
            guarded: crate::deploy::image_updates::pins_of(&n.source.config).is_some(),
        },
    )
    .await
    .map_err(|e| {
        if e.unique_violation().is_some() {
            conflict("Someone just requested another deploy for this resource. Refresh the page.")
        } else {
            e.into()
        }
    })?;
    crate::deploy::image_updates::started_in(
        m.conn(),
        resource.id,
        n.trigger,
        &n.source.config,
        None,
    )
    .await?;
    let mut entries = Vec::new();
    for old in &superseded {
        if dc::decide_request(m.conn(), *old, "superseded", None, None, Some(id)).await?
            && let Some(o) = dc::get_request(m.conn(), *old).await?
        {
            entries.push(
                AuditEntry::new(
                    "deployment_request.supersede",
                    audit_target(&o, &locked.slug),
                )
                .metadata(json!({"superseded_by": id})),
            );
        }
    }
    let request = dc::get_request(m.conn(), id)
        .await?
        .ok_or_else(|| not_found(id))?;
    entries.push(
        AuditEntry::new(
            "deployment_request.create",
            audit_target(&request, &locked.slug),
        )
        .metadata(json!({
            "resource_id": resource.id,
            "trigger": request.trigger,
            "required_approvals": request.required_approvals,
            "approver_role_id": request.approver_role_id,
            "config_hash": request.config_hash,
            "image": request.image,
            "commit": request.config["commit"],
            "origin": request.origin,
            "rollback_to": request.rollback_to,
            "override_freeze": request.override_freeze,
            "reason": request.reason,
            "expires_at": request.expires_at,
            "exposure": request.pending_exposure,
            "only_if_running": request.only_if_running,
        })),
    );
    crate::notify::emit(
        m.conn(),
        crate::notify::sources::approval_requested(&request, &locked.slug),
    )
    .await?;
    m.commit_many(entries).await?;
    Ok(request)
}

/// Loads a request the caller may see (`resource:read` on its resource);
/// otherwise 404.
pub async fn load_visible(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<(DeploymentRequest, Resource), ApiError> {
    let r = dc::get_request(&state.pool, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    let res = db::get_resource(&state.pool, r.resource_id)
        .await?
        .ok_or_else(|| not_found(id))?;
    caller.ensure_visible(
        Permission::ResourceRead,
        &crate::api::resources::resource_target(&res),
        "deployment_request",
        id,
    )?;
    Ok((r, res))
}

fn env_target(r: &DeploymentRequest) -> kubeify_core::authz::Target {
    kubeify_core::authz::Target::Environment {
        org_id: r.org_id,
        project_id: r.project_id,
        environment_id: r.environment_id,
    }
}

/// Whether `caller` could approve/reject `r` (for views).
pub fn can_decide(caller: &Caller, r: &DeploymentRequest) -> Result<(), Ineligible> {
    approvals::eligible(
        &caller.actor,
        &env_target(r),
        r.approver_role_id.map(kubeify_core::RoleId::from_uuid),
        r.requested_by,
    )
    .map(|_| ())
}

fn ineligible(e: Ineligible) -> ApiError {
    let detail = match e {
        Ineligible::SelfApproval => "Ask someone else to approve your deploy.",
        Ineligible::NotAUser => "Sign in with a user account to approve deploys.",
        Ineligible::NoPermission => {
            "You need the deploy:approve permission to approve deploys here."
        }
        Ineligible::RoleRequired => "You need the approver role for this environment.",
    };
    refused(ErrorCode::PermissionDenied, e.reason(), detail)
}

fn check_open(r: &DeploymentRequest) -> Result<(), ApiError> {
    if r.state != "pending" {
        return Err(refused(
            ErrorCode::Conflict,
            "request_not_pending",
            format!("This request is {}.", r.state),
        ));
    }
    if r.expires_at <= OffsetDateTime::now_utc() {
        return Err(refused(
            ErrorCode::Conflict,
            "request_expired",
            "This request expired. Request the deploy again.",
        ));
    }
    Ok(())
}

/// A decision on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Approve.
    Approve,
    /// Reject (ends the request).
    Reject,
}

/// Records `caller`'s approval or rejection (audited). The request is
/// approved when it has enough distinct approvals; an approved request is
/// started at once when nothing blocks it (else it waits).
pub async fn decide(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    decision: Decision,
    comment: &str,
) -> Result<DeploymentRequest, ApiError> {
    let comment = comment.trim();
    if comment.len() > ops::MAX_REASON_LEN || comment.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ApiError::invalid_field(
            "comment",
            "invalid_length",
            "Use up to 1000 characters without control characters.",
        ));
    }
    if decision == Decision::Reject && comment.is_empty() {
        return Err(ApiError::invalid_field(
            "comment",
            "reason_required",
            "Explain why you’re rejecting this deploy.",
        ));
    }
    let (r, res) = load_visible(state, caller, id).await?;
    let user = approvals::eligible(
        &caller.actor,
        &env_target(&r),
        r.approver_role_id.map(kubeify_core::RoleId::from_uuid),
        r.requested_by,
    )
    .map_err(ineligible)?;
    let mut m = Mutation::begin(&state.pool, caller).await?;
    dc::lock_request(m.conn(), id).await?;
    let r = dc::get_request(m.conn(), id)
        .await?
        .ok_or_else(|| not_found(id))?;
    check_open(&r)?;
    let word = match decision {
        Decision::Approve => "approve",
        Decision::Reject => "reject",
    };
    dc::insert_approval(m.conn(), id, user, &caller.label, word, comment)
        .await
        .map_err(|e| {
            if e.unique_violation().is_some() {
                refused(
                    ErrorCode::Conflict,
                    "already_decided",
                    "You’ve already reviewed this request.",
                )
            } else {
                e.into()
            }
        })?;
    let decisions = dc::approvals(m.conn(), id).await?;
    let count = approvals::approvals(decisions.iter().map(|a| (a.user_id, a.decision.as_str())));
    let target = audit_target(&r, &res.slug);
    let mut entries = Vec::new();
    let mut approved = false;
    match decision {
        Decision::Approve => {
            entries.push(
                AuditEntry::new("deployment_request.approve", target.clone()).metadata(json!({
                    "approvals": count, "required_approvals": r.required_approvals,
                    "comment": comment,
                })),
            );
            if count >= usize::try_from(r.required_approvals).unwrap_or(1) {
                dc::decide_request(
                    m.conn(),
                    id,
                    "approved",
                    Some((caller.user_id(), &caller.label)),
                    None,
                    None,
                )
                .await?;
                approved = true;
                entries.push(
                    AuditEntry::new("deployment_request.approved", target).metadata(json!({
                        "approvers": decisions.iter().filter(|a| a.decision == "approve")
                            .map(|a| &a.user_label).collect::<Vec<_>>(),
                    })),
                );
            }
        }
        Decision::Reject => {
            dc::decide_request(
                m.conn(),
                id,
                "rejected",
                Some((caller.user_id(), &caller.label)),
                Some(comment),
                None,
            )
            .await?;
            entries.push(
                AuditEntry::new("deployment_request.reject", target)
                    .metadata(json!({"reason": comment})),
            );
        }
    }
    m.commit_many(entries).await?;
    if approved && let Err(e) = dispatch(state, id, Some(caller)).await {
        tracing::warn!(request = %id, error = ?e, "cannot start an approved deployment request yet");
    }
    dc::get_request(&state.pool, id)
        .await?
        .ok_or_else(|| not_found(id))
}

/// Whether `caller` made the request and may take it back without
/// `deploy:cancel`. A token of theirs must be one that could have made it:
/// one that may only read must not change anything.
#[must_use]
pub fn is_own(caller: &Caller, r: &DeploymentRequest, res: &Resource) -> bool {
    r.requested_by.is_some()
        && r.requested_by == caller.user_id()
        && (caller.actor.token_id().is_none()
            || caller
                .authorize(
                    requesting_permission(&r.trigger),
                    &crate::api::resources::resource_target(res),
                )
                .is_ok())
}

/// The permission it takes to make a request with this trigger.
fn requesting_permission(trigger: &str) -> Permission {
    if trigger == Trigger::Rollback.as_str() {
        Permission::DeployRollback
    } else {
        Permission::DeployCreate
    }
}

/// Cancels an open request: its requester ([`is_own`]), or anyone holding
/// `deploy:cancel` on the resource.
pub async fn cancel(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    reason: &str,
) -> Result<DeploymentRequest, ApiError> {
    let (r, res) = load_visible(state, caller, id).await?;
    if !is_own(caller, &r, &res) {
        caller.authorize(
            Permission::DeployCancel,
            &crate::api::resources::resource_target(&res),
        )?;
    }
    let reason = reason.trim();
    if reason.len() > ops::MAX_REASON_LEN {
        return Err(ApiError::invalid_field(
            "reason",
            "invalid_length",
            "Use up to 1000 characters.",
        ));
    }
    let mut m = Mutation::begin(&state.pool, caller).await?;
    dc::lock_request(m.conn(), id).await?;
    if !dc::decide_request(
        m.conn(),
        id,
        "cancelled",
        Some((caller.user_id(), &caller.label)),
        (!reason.is_empty()).then_some(reason),
        None,
    )
    .await?
    {
        return Err(refused(
            ErrorCode::Conflict,
            "request_not_pending",
            format!("This request is {}.", r.state),
        ));
    }
    m.commit(
        AuditEntry::new("deployment_request.cancel", audit_target(&r, &res.slug))
            .metadata(json!({"reason": reason})),
    )
    .await?;
    dc::get_request(&state.pool, id)
        .await?
        .ok_or_else(|| not_found(id))
}

async fn record(
    conn: &mut sqlx::PgConnection,
    actor: Option<&Caller>,
    entry: AuditEntry,
) -> Result<(), kubeify_db::DbError> {
    match actor {
        Some(c) => crate::audit::record(conn, c.actor.principal(), &c.label, &c.meta, entry).await,
        None => crate::audit::record_system(conn, entry).await,
    }
}

/// Why an approved request did not start.
#[derive(Debug)]
enum Blocked {
    /// Retry later (freeze, active deployment).
    Wait(&'static str, String),
    /// Never (policy, quota, resource gone).
    Fail(String, String),
    /// It cannot run as approved (code, message): the release it was
    /// approved against is no longer current (`base_changed`), or a
    /// rollback's target image was removed meanwhile (`image_retired`). It
    /// has to be requested (and approved) again.
    Stale(&'static str, String),
    /// No longer approved (cancelled, superseded or expired meanwhile):
    /// nothing to do.
    Gone,
}

/// Starts an approved request through the normal pipeline (freeze,
/// runtime policy and quotas are checked again; the snapshot is the one
/// approved). Returns the deployment, or `None` while it has to wait.
/// `actor`: the approver whose approval completed it (audit), else Kubeify.
pub async fn dispatch(
    state: &AppState,
    id: Uuid,
    actor: Option<&Caller>,
) -> Result<Option<DeploymentId>, ApiError> {
    let Some(r) = dc::get_request(&state.pool, id).await? else {
        return Ok(None);
    };
    if r.state != "approved" || r.expires_at <= OffsetDateTime::now_utc() {
        return Ok(None);
    }
    let resource = db::get_resource(&state.pool, r.resource_id).await?;
    let env = tenancy::get_environment(&state.pool, r.environment_id).await?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let outcome = try_dispatch(state, &mut tx, &r, resource.as_ref(), env.as_ref(), actor).await;
    match outcome {
        Ok(d) => {
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            Ok(Some(d))
        }
        Err(blocked) => {
            drop(tx);
            let (code, message, fail) = match blocked {
                Blocked::Gone => return Ok(None),
                Blocked::Stale(code, m) => {
                    let mut tx = state
                        .pool
                        .begin()
                        .await
                        .map_err(kubeify_db::DbError::from)?;
                    dc::lock_request(&mut tx, id).await?;
                    if dc::mark_stale(&mut tx, id, code, &m).await? {
                        let slug = resource.as_ref().map_or("resource", |x| x.slug.as_str());
                        record(
                            &mut tx,
                            actor,
                            AuditEntry::new("deployment_request.stale", audit_target(&r, slug))
                                .metadata(json!({"code": code, "message": m})),
                        )
                        .await?;
                        // An image update that never ran: its watch may
                        // start the same digests again (Sol R3 F1), released
                        // with the request's end (Sol R4 L2).
                        if crate::deploy::image_updates::pins_of(&r.config).is_some() {
                            let key = crate::deploy::image_updates::key_of(&r.config);
                            crate::deploy::image_updates::skip_in(
                                &mut tx,
                                r.resource_id,
                                &m,
                                key.as_deref(),
                            )
                            .await?;
                        }
                    }
                    tx.commit().await.map_err(kubeify_db::DbError::from)?;
                    return Ok(None);
                }
                Blocked::Wait(c, m) => (c.to_owned(), m, false),
                Blocked::Fail(c, m) => (c, m, true),
            };
            let mut tx = state
                .pool
                .begin()
                .await
                .map_err(kubeify_db::DbError::from)?;
            let changed = r.error_code.as_deref() != Some(code.as_str());
            dc::note_dispatch(&mut tx, id, &code, &message, fail).await?;
            if fail || changed {
                let slug = resource.as_ref().map_or("resource", |x| x.slug.as_str());
                let action = if fail {
                    "deployment_request.fail"
                } else {
                    "deployment_request.wait"
                };
                record(
                    &mut tx,
                    actor,
                    AuditEntry::new(action, audit_target(&r, slug))
                        .metadata(json!({"code": code, "message": message})),
                )
                .await?;
            }
            // An image update whose sealed secrets are gone: during a
            // rolling upgrade the previous release's housekeeping prunes
            // them from a guarded request, which it takes for a finished
            // one (Sol R4 K1). Not the image's fault: the digest set is
            // released so the next check asks again.
            if fail
                && code == "invalid_snapshot"
                && crate::deploy::image_updates::pins_of(&r.config).is_some()
                && dc::get_request(&mut *tx, id)
                    .await?
                    .is_some_and(|x| x.state == "failed")
            {
                let key = crate::deploy::image_updates::key_of(&r.config);
                crate::deploy::image_updates::skip_in(
                    &mut tx,
                    r.resource_id,
                    &format!("Skipped. {message} Kubeify will ask again at the next check."),
                    key.as_deref(),
                )
                .await?;
            }
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            Ok(None)
        }
    }
}

async fn try_dispatch(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &DeploymentRequest,
    resource: Option<&Resource>,
    env: Option<&Environment>,
    actor: Option<&Caller>,
) -> Result<DeploymentId, Blocked> {
    let db_fail = |e: kubeify_db::DbError| Blocked::Wait("database", e.to_string());
    let api_fail = |e: ApiError| {
        let p = e.to_problem();
        Blocked::Fail(
            e.reason().unwrap_or("deploy_refused").to_owned(),
            p.detail.unwrap_or_default(),
        )
    };
    let (Some(resource), Some(env)) = (resource, env) else {
        return Err(Blocked::Fail(
            "resource_deleted".into(),
            "This resource no longer exists.".into(),
        ));
    };
    if env.deleted_at.is_some() {
        return Err(Blocked::Fail(
            "environment_deleted".into(),
            "This environment was deleted.".into(),
        ));
    }
    let locked = db::lock_resource(&mut *conn, resource.id)
        .await
        .map_err(db_fail)?
        .filter(|x| x.deleted_at.is_none())
        .ok_or_else(|| {
            Blocked::Fail(
                "resource_deleted".into(),
                "This resource was deleted.".into(),
            )
        })?;
    dc::lock_request(&mut *conn, r.id).await.map_err(db_fail)?;
    // Re-read under the lock: a cancel, reject, supersede or expiry that
    // won the race leaves nothing to start.
    let r = &dc::get_request(&mut *conn, r.id)
        .await
        .map_err(db_fail)?
        .filter(|x| x.state == "approved" && x.expires_at > OffsetDateTime::now_utc())
        .ok_or(Blocked::Gone)?;
    // Asked not to start a stopped resource (an image update): stopped
    // while the request waited, it is skipped, never started again.
    if r.only_if_running && locked.desired_state == "stopped" {
        return Err(Blocked::Stale(
            "resource_stopped",
            "Skipped because the resource was stopped after the request. It will stay stopped."
                .into(),
        ));
    }
    let server_id = locked.server_id.ok_or_else(|| {
        Blocked::Fail(
            "not_placed".into(),
            "Choose a server for this resource first.".into(),
        )
    })?;
    if !r.override_freeze
        && let Err(e) = super::freeze::enforce(state, env).await
    {
        return Err(Blocked::Wait(
            "frozen",
            e.to_problem().detail.unwrap_or_else(|| "frozen".into()),
        ));
    }
    if let Some(active) = db::active_deployment(&mut *conn, locked.id)
        .await
        .map_err(db_fail)?
    {
        return Err(Blocked::Wait(
            "deployment_in_progress",
            format!("Waiting for deploy #{} to finish.", active.number),
        ));
    }
    // An image update: the check its deploy job makes (Sol R3 F1), exactly
    // the release it was made from, still running the checked tags; a
    // redeploy of the same snapshot is another release.
    if let Some(pins) = crate::deploy::image_updates::pins_of(&r.config)
        && r.trigger == Trigger::Deploy.as_str()
    {
        if let Err(m) =
            crate::deploy::image_updates::still_current(state, &locked, &r.config, &pins)
                .await
                .map_err(db_fail)?
        {
            return Err(Blocked::Stale(
                crate::deploy::image_updates::CONFIGURATION_CHANGED,
                m,
            ));
        }
        // A scale completed while the request waited (it keeps the
        // release): starting the request would put the old count back (Sol
        // R4 L1). Stale; the watch's next check asks with the count running
        // then.
        let applied = db::applied_replicas(&mut *conn, locked.id)
            .await
            .map_err(db_fail)?
            .unwrap_or(r.replicas);
        if applied != r.replicas {
            return Err(Blocked::Stale(
                crate::deploy::image_updates::REPLICAS_CHANGED,
                format!(
                    "Skipped because the number of copies changed to {applied} after the image check requested {}. Kubeify will ask again at the next check.",
                    r.replicas
                ),
            ));
        }
    }
    // Approved against another release than the one running now (a deploy
    // or an emergency rollback happened since): approvers did not see this
    // diff.
    else if base_drifted(
        &mut *conn,
        r.base_deployment_id,
        locked.current_deployment_id,
    )
    .await
    .map_err(db_fail)?
    {
        return Err(Blocked::Stale(
            "base_changed",
            "The running version changed after approval. Request the deploy again.".into(),
        ));
    }
    let trigger = Trigger::parse(&r.trigger)
        .ok_or_else(|| Blocked::Fail("invalid_trigger".into(), r.trigger.clone()))?;
    // A rollback's target may have left the rollback window while the
    // request waited (its image removed from the server and the registry).
    if trigger == Trigger::Rollback
        && let Some(target) = r.rollback_to
        && !crate::deploy::retention::rollback_available(state, &locked)
            .await
            .map_err(db_fail)?
            .contains(&target)
    {
        return Err(Blocked::Stale(
            "image_retired",
            "The rollback image was removed from the server and image registry after approval. Deploy that version again."
                .into(),
        ));
    }
    let spec = snapshot::spec_of(&r.config)
        .map_err(|e| Blocked::Fail("invalid_snapshot".into(), e.to_string()))?;
    // Allowed sources may have been tightened since the request was made.
    if matches!(trigger, Trigger::Deploy | Trigger::Rollback) {
        let origin = serde_json::from_value::<DeployOrigin>(r.config["origin"].clone())
            .ok()
            .or_else(|| {
                r.origin
                    .clone()
                    .and_then(|o| serde_json::from_value::<DeployOrigin>(o).ok())
            });
        super::sources::enforce(state, env, &spec, r.image.as_deref(), origin.as_ref())
            .await
            .map_err(api_fail)?;
    }
    crate::deploy::policy::enforce_resource(&state.pool, &locked, &spec)
        .await
        .map_err(|e| api_fail(super::policy_refusal(e)))?;
    let mut quota_spec = spec.clone();
    quota_spec.replicas = u32::try_from(r.replicas.max(0)).unwrap_or(0);
    super::quota::enforce(&mut *conn, &locked, &quota_spec, true)
        .await
        .map_err(api_fail)?;
    let secrets = r.secrets_ciphertext.clone().ok_or_else(|| {
        Blocked::Fail(
            "invalid_snapshot".into(),
            "This request has no saved settings.".into(),
        )
    })?;
    let source = Source {
        config: r.config.clone(),
        config_hash: r.config_hash.clone(),
        secrets,
        image: r.image.clone(),
        image_digest: r.image_digest.clone(),
        source_deployment_id: r.source_deployment_id,
        release_id: r.release_id,
        replicas: r.replicas,
    };
    // A database exposure change waits with the request: applied now.
    let mut exposure = match &r.pending_exposure {
        Some(v) => Some(
            serde_json::from_value::<ops::Exposure>(v.clone())
                .map_err(|e| Blocked::Fail("invalid_snapshot".into(), e.to_string()))?,
        ),
        None => None,
    };
    let was_public = match exposure {
        Some(_) => kubeify_db::ops::get_database(&mut *conn, locked.id.as_uuid())
            .await
            .map_err(db_fail)?
            .is_some_and(|d| d.public),
        None => false,
    };
    let mut source = source;
    // A database rollback runs with the exposure and TLS material the
    // database has now (it may have changed while the request waited).
    if trigger != Trigger::Deploy {
        crate::ops::databases::rebase_release(state, &mut *conn, &locked, &mut source)
            .await
            .map_err(api_fail)?;
    }
    // The TLS switch of an old public database was decided when the request
    // was made: the database may have been made private (or switched by
    // another deploy) while it waited. Made private: refused
    // (`exposure_changed`), never published again; switched: nothing to
    // apply.
    if let Some(e) = exposure.filter(|e| e.tls_upgrade)
        && !ops::tls_upgrade_applies(&mut *conn, &locked, e)
            .await
            .map_err(api_fail)?
    {
        exposure = None;
        source.config["ports"] = snapshot::ports_of(&mut *conn, locked.id)
            .await
            .map_err(db_fail)?;
        source.config_hash = snapshot::hash_config(&source.config);
    }
    if let Some(e) = exposure {
        crate::api::databases::apply_exposure(state, &mut *conn, &locked, e)
            .await
            .map_err(api_fail)?;
        // The host port was allocated just now: the snapshot publishes it.
        source.config["ports"] = snapshot::ports_of(&mut *conn, locked.id)
            .await
            .map_err(db_fail)?;
        source.config_hash = snapshot::hash_config(&source.config);
    }
    let key = format!("request:{}", r.id);
    let d = ops::insert_and_enqueue(
        state,
        &mut *conn,
        &Enqueue {
            resource: &locked,
            server_id,
            trigger,
            source: &source,
            idempotency_key: Some(&key),
            requested_by: r.requested_by,
            requested_label: &r.requested_label,
        },
    )
    .await
    .map_err(|e| {
        if e.code() == Some(ErrorCode::Conflict) {
            Blocked::Wait(
                "deployment_in_progress",
                e.to_problem().detail.unwrap_or_default(),
            )
        } else {
            api_fail(e)
        }
    })?;
    if !dc::mark_dispatched(&mut *conn, r.id, d.id)
        .await
        .map_err(db_fail)?
    {
        // Lost a race with a cancel/supersede: roll everything back.
        return Err(Blocked::Gone);
    }
    if let Some(e) = exposure {
        let ids = json!({"deployment_request_id": r.id, "deployment_id": d.id});
        let entry = if e.tls_upgrade {
            crate::ops::databases::tls_upgrade_audit(&mut *conn, &locked, e, ids)
                .await
                .map_err(api_fail)?
        } else {
            crate::api::databases::exposure_audit(&locked, was_public, e).metadata(ids)
        };
        record(&mut *conn, actor, entry).await.map_err(db_fail)?;
    }
    let approvers = dc::approvals(&mut *conn, r.id)
        .await
        .map_err(db_fail)?
        .into_iter()
        .filter(|a| a.decision == "approve")
        .map(|a| a.user_label)
        .collect::<Vec<_>>();
    record(
        &mut *conn,
        actor,
        AuditEntry::new(
            format!("deployment.{}", trigger.as_str()),
            ops::resource_audit(&locked),
        )
        .metadata(json!({
            "deployment_id": d.id,
            "number": d.number,
            "config_hash": d.config_hash,
            "image": d.image,
            "replicas": d.replicas,
            "request_id": r.id,
            "requested_by": r.requested_label,
            "approvers": approvers,
            "origin": r.origin,
        })),
    )
    .await
    .map_err(db_fail)?;
    Ok(d.id)
}

/// Whether the running release differs from the one a request was approved
/// against (a redeploy of the same snapshot and image is no change).
async fn base_drifted(
    conn: &mut sqlx::PgConnection,
    base: Option<DeploymentId>,
    current: Option<DeploymentId>,
) -> Result<bool, kubeify_db::DbError> {
    if base == current {
        return Ok(false);
    }
    let (Some(base), Some(current)) = (base, current) else {
        return Ok(true);
    };
    let b = db::get_deployment(&mut *conn, base).await?;
    let c = db::get_deployment(&mut *conn, current).await?;
    Ok(match (b, c) {
        (Some(b), Some(c)) => b.config_hash != c.config_hash || b.image_digest != c.image_digest,
        _ => true,
    })
}

/// Expires open requests past their lifetime; starts approved requests
/// that can start now.
pub async fn housekeeping(state: &AppState) -> Result<(), kubeify_db::DbError> {
    for id in dc::due_expired(&state.pool, 200).await? {
        let mut tx = state.pool.begin().await?;
        dc::lock_request(&mut tx, id).await?;
        if dc::decide_request(&mut tx, id, "expired", None, None, None).await?
            && let Some(r) = dc::get_request(&mut *tx, id).await?
        {
            let slug = db::get_resource(&mut *tx, r.resource_id)
                .await?
                .map_or_else(|| "resource".to_owned(), |x| x.slug);
            crate::audit::record_system(
                &mut tx,
                AuditEntry::new("deployment_request.expire", audit_target(&r, &slug))
                    .metadata(json!({"expires_at": r.expires_at})),
            )
            .await?;
        }
        tx.commit().await?;
    }
    for id in dc::approved_waiting(&state.pool, 100).await? {
        if let Err(e) = dispatch(state, id, None).await {
            tracing::warn!(request = %id, error = ?e, "cannot start an approved deployment request");
        }
    }
    // Finished requests keep their metadata (audit), not their sealed
    // secret bundle.
    dc::prune_request_secrets(&state.pool).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_needs_what_the_request_took() {
        assert_eq!(
            requesting_permission(Trigger::Rollback.as_str()),
            Permission::DeployRollback
        );
        assert_eq!(
            requesting_permission(Trigger::Deploy.as_str()),
            Permission::DeployCreate
        );
    }
}
