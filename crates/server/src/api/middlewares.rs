//! Named routing middlewares (decision n61): an org's reusable, typed
//! middlewares (forward auth, basic auth, IP allowlist, headers, rate
//! limit, regex redirect) and their ordered attachment to domains.
//!
//! Permissions follow domains and certificates: members read an org's
//! middlewares (`org:read`); creating, changing and deleting them needs
//! `domain:manage` at the org; attaching them to a domain needs
//! `domain:manage` on the domain's resource. Every write is audited and
//! pushed in the background to the servers whose domains use it. Only
//! typed configuration exists (validated field by field); basic-auth
//! passwords are hashed and sealed with the org's key and never returned.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{Permission, Target};
use kubeify_core::routing::middleware::{
    MAX_PER_DOMAIN, MAX_PER_ORG, MiddlewareConfig, MiddlewareKind, valid_name,
};
use kubeify_core::{Error as CoreError, FieldError, OrgId, ServerId};
use kubeify_db::middlewares::{self as db, Middleware, MiddlewareWrite};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::load_org;
use super::routing::{domain_audit, load_domain};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::routing::domains::{self, AttachedMiddleware, BasicAuthUser, DomainView};
use crate::state::AppState;

fn not_found(id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind: "middleware",
        id: id.to_string(),
    }
    .into()
}

fn invalid(errors: Vec<FieldError>) -> ApiError {
    CoreError::InvalidInput(errors).into()
}

fn field(field: &str, code: &str, message: impl Into<String>) -> FieldError {
    FieldError {
        field: field.to_owned(),
        code: code.to_owned(),
        message: message.into(),
    }
}

fn org_target(org: OrgId) -> Target {
    Target::Org { org_id: org }
}

/// A middleware as the API shows it (basic auth: user names only).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MiddlewareView {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Name (unique in the org): lowercase letters, digits and `-`.
    pub name: String,
    /// Kind.
    pub kind: MiddlewareKind,
    /// Typed configuration.
    pub config: MiddlewareConfig,
    /// Free text.
    pub description: String,
    /// How many domains use it.
    pub domains: i64,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: time::OffsetDateTime,
}

fn view(m: &Middleware, domains: i64) -> Result<MiddlewareView, ApiError> {
    Ok(MiddlewareView {
        id: m.id,
        org_id: m.org_id.as_uuid(),
        name: m.name.clone(),
        kind: MiddlewareKind::parse(&m.kind)
            .ok_or_else(|| ApiError::internal(std::io::Error::other("unknown middleware kind")))?,
        config: serde_json::from_value(m.config.clone()).map_err(ApiError::internal)?,
        description: m.description.clone(),
        domains,
        created_at: m.created_at,
        updated_at: m.updated_at,
    })
}

/// An org's middlewares.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MiddlewareList {
    /// By name.
    pub middlewares: Vec<MiddlewareView>,
}

/// A domain using a middleware.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MiddlewareUsage {
    /// Domain.
    pub domain_id: Uuid,
    /// Host name.
    pub hostname: String,
    /// Path prefix.
    pub path_prefix: String,
    /// Resource.
    pub resource_id: Uuid,
}

/// One middleware and where it is used.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MiddlewareDetail {
    /// The middleware.
    #[serde(flatten)]
    pub middleware: MiddlewareView,
    /// The domains using it.
    pub used_by: Vec<MiddlewareUsage>,
}

/// Create or replace a middleware.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct MiddlewareRequest {
    /// Name (lowercase letters, digits, `-`; starts with a letter; unique
    /// in the org).
    pub name: String,
    /// Typed configuration. Its `type` cannot change on update. For
    /// `basic_auth` the `users` field is ignored: send `basic_auth`.
    pub config: MiddlewareConfig,
    /// Free text (at most 500 characters).
    #[serde(default)]
    pub description: String,
    /// `basic_auth` only: the users (replaces the list; a user without a
    /// password keeps the current one).
    #[serde(default)]
    pub basic_auth: Vec<BasicAuthUser>,
}

/// The ordered middleware list of a domain.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct DomainMiddlewares {
    /// Middleware IDs of the domain's org, in the order they run (at most
    /// 10).
    pub middlewares: Vec<Uuid>,
}

/// Attach one middleware.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AttachRequest {
    /// The org's middleware.
    pub middleware_id: Uuid,
    /// Where it runs in the domain's list (0 first; default last).
    #[serde(default)]
    pub position: Option<usize>,
}

/// Validates a request into a row (basic auth hashed and sealed for
/// middleware `id` of `org`; users without a password keep their hash from
/// `existing`).
async fn prepare(
    state: &AppState,
    org: OrgId,
    id: Uuid,
    existing: Option<&Middleware>,
    mut req: MiddlewareRequest,
) -> Result<MiddlewareWrite, ApiError> {
    let mut errors = Vec::new();
    req.name = req.name.trim().to_owned();
    if !valid_name(&req.name) {
        errors.push(field(
            "name",
            "name_invalid",
            "Start with a lowercase letter. Use up to 63 lowercase letters, numbers or hyphens.",
        ));
    }
    if req.description.chars().count() > 500 || !req.description.chars().all(|c| !c.is_control()) {
        errors.push(field(
            "description",
            "description_invalid",
            "Use up to 500 characters without control characters.",
        ));
    }
    if let Some(e) = existing
        && e.kind != req.config.kind().as_str()
    {
        errors.push(field(
            "config/type",
            "kind_immutable",
            format!(
                "You can’t change the type of this access rule ({}). Create a new rule instead.",
                e.kind
            ),
        ));
    }
    let is_basic = matches!(req.config, MiddlewareConfig::BasicAuth { .. });
    if !is_basic && !req.basic_auth.is_empty() {
        errors.push(field(
            "basic_auth",
            "not_allowed",
            "Only password prompts can have users.",
        ));
    }
    if let MiddlewareConfig::BasicAuth { users } = &mut req.config {
        *users = req.basic_auth.iter().map(|u| u.username.clone()).collect();
        if users.is_empty() {
            errors.push(field("basic_auth", "required", "Add at least one user."));
        }
    }
    errors.extend(req.config.normalize());
    if let MiddlewareConfig::RedirectRegex { regex, .. } = &req.config
        && regex::Regex::new(regex).is_err()
    {
        errors.push(field(
            "config/regex",
            "regex_invalid",
            "Enter a valid regular expression.",
        ));
    }
    let mut sealed = None;
    if is_basic {
        let old: BTreeMap<String, String> = match existing.filter(|e| e.kind == "basic_auth") {
            Some(e) => match crate::routing::document_middleware(state, e).await? {
                Some(MiddlewareConfig::BasicAuth { users }) => users
                    .into_iter()
                    .filter_map(|l| Some((l.split_once(':')?.0.to_owned(), l)))
                    .collect(),
                _ => BTreeMap::new(),
            },
            None => BTreeMap::new(),
        };
        let (_, lines, errs) = domains::hash_users(&req.basic_auth, &old, "basic_auth").await?;
        errors.extend(errs);
        if errors.is_empty() {
            sealed = Some(
                state
                    .keyring
                    .encrypt(
                        &crate::routing::middleware_auth_context(org, id),
                        lines.as_bytes(),
                    )
                    .await
                    .map_err(CoreError::internal)?,
            );
        }
    }
    if !errors.is_empty() {
        return Err(invalid(errors));
    }
    Ok(MiddlewareWrite {
        name: req.name,
        kind: req.config.kind().as_str().to_owned(),
        config: serde_json::to_value(&req.config).map_err(ApiError::internal)?,
        secret_sealed: sealed,
        description: req.description,
    })
}

fn name_taken(e: kubeify_db::DbError) -> ApiError {
    if e.unique_violation().is_some() {
        crate::auth::with_reason(
            CoreError::Conflict(
                "An access rule already uses this name. Choose another name.".into(),
            ),
            "name_taken",
        )
    } else {
        e.into()
    }
}

/// The servers whose routing uses middleware `id` (pushed after a change).
async fn kick_users(state: &AppState, id: Uuid) -> Result<(), ApiError> {
    let mut servers: Vec<ServerId> = db::usage(&state.pool, id)
        .await?
        .into_iter()
        .filter_map(|u| u.server_id)
        .collect();
    servers.sort();
    servers.dedup();
    for s in servers {
        crate::routing::kick(state, s);
    }
    Ok(())
}

async fn load(state: &AppState, caller: &Caller, id: Uuid) -> Result<Middleware, ApiError> {
    let m = db::get(&state.pool, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    load_org(state, caller, m.org_id)
        .await
        .map_err(|_| not_found(id))?;
    caller
        .authorize(Permission::OrgRead, &org_target(m.org_id))
        .map_err(|_| not_found(id))?;
    Ok(m)
}

#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/middlewares", tag = "routing", operation_id = "listMiddlewares",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "The org's named middlewares.", body = MiddlewareList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_middlewares(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<MiddlewareList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::OrgRead, &org_target(org.id))?;
    let counts: BTreeMap<Uuid, i64> = db::usage_counts(&state.pool, org.id)
        .await?
        .into_iter()
        .collect();
    let middlewares = db::list(&state.pool, org.id)
        .await?
        .iter()
        .map(|m| view(m, counts.get(&m.id).copied().unwrap_or(0)))
        .collect::<Result<_, _>>()?;
    Ok(Json(MiddlewareList { middlewares }))
}

#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/middlewares", tag = "routing", operation_id = "createMiddleware",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = MiddlewareRequest,
    responses(
        (status = 201, description = "Created.", body = MiddlewareView),
        (status = 403, description = "Missing domain:manage at the org.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The name is taken (`name_taken`), or the org has 200 middlewares (`too_many`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_middleware(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<MiddlewareRequest>,
) -> Result<(StatusCode, Json<MiddlewareView>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::DomainManage, &org_target(org.id))?;
    let id = Uuid::now_v7();
    let w = prepare(&state, org.id, id, None, req).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if db::count(&mut *m.conn(), org.id).await? >= i64::try_from(MAX_PER_ORG).unwrap_or(i64::MAX) {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "Each organization can have up to {MAX_PER_ORG} access rules."
            )),
            "too_many",
        ));
    }
    db::insert(m.conn(), id, org.id, &w, caller.user_id())
        .await
        .map_err(name_taken)?;
    let row = db::get(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| not_found(id))?;
    let v = view(&row, 0)?;
    m.commit(
        AuditEntry::new(
            "middleware.create",
            AuditTarget::org(org.id, "middleware", id, &row.name),
        )
        .diff(None::<&MiddlewareView>, Some(&v)),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(v)))
}

#[utoipa::path(
    get, path = "/api/v1/middlewares/{middleware_id}", tag = "routing", operation_id = "getMiddleware",
    params(("middleware_id" = Uuid, Path, description = "Middleware ID")),
    responses(
        (status = 200, description = "The middleware and the domains using it.", body = MiddlewareDetail),
        (status = 404, description = "No such middleware (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_middleware(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(middleware_id): ApiPath<Uuid>,
) -> Result<Json<MiddlewareDetail>, ApiError> {
    let m = load(&state, &caller, middleware_id).await?;
    let used = db::usage(&state.pool, m.id).await?;
    Ok(Json(MiddlewareDetail {
        middleware: view(&m, i64::try_from(used.len()).unwrap_or(0))?,
        used_by: used
            .into_iter()
            .map(|u| MiddlewareUsage {
                domain_id: u.domain_id,
                hostname: u.hostname,
                path_prefix: u.path_prefix,
                resource_id: u.resource_id.as_uuid(),
            })
            .collect(),
    }))
}

#[utoipa::path(
    put, path = "/api/v1/middlewares/{middleware_id}", tag = "routing", operation_id = "updateMiddleware",
    params(("middleware_id" = Uuid, Path, description = "Middleware ID")),
    request_body = MiddlewareRequest,
    responses(
        (status = 200, description = "Updated; the edges using it are updated in the background.", body = MiddlewareView),
        (status = 403, description = "Missing domain:manage at the org.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such middleware (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The name is taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (the type cannot change).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_middleware(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(middleware_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<MiddlewareRequest>,
) -> Result<Json<MiddlewareView>, ApiError> {
    let before = load(&state, &caller, middleware_id).await?;
    caller.authorize(Permission::DomainManage, &org_target(before.org_id))?;
    let w = prepare(&state, before.org_id, before.id, Some(&before), req).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::lock(m.conn(), before.id)
        .await?
        .ok_or_else(|| not_found(before.id))?;
    db::update(m.conn(), before.id, &w)
        .await
        .map_err(name_taken)?;
    let row = db::get(&mut *m.conn(), before.id)
        .await?
        .ok_or_else(|| not_found(before.id))?;
    let n = i64::try_from(db::usage(&mut *m.conn(), before.id).await?.len()).unwrap_or(0);
    let old = view(&before, n)?;
    let new = view(&row, n)?;
    let mut entry = AuditEntry::new(
        "middleware.update",
        AuditTarget::org(row.org_id, "middleware", row.id, &row.name),
    )
    .diff(Some(&old), Some(&new));
    if before.secret_sealed != row.secret_sealed {
        entry = entry.metadata(serde_json::json!({"basic_auth_changed": true}));
    }
    m.commit(entry).await?;
    kick_users(&state, row.id).await?;
    Ok(Json(new))
}

#[utoipa::path(
    delete, path = "/api/v1/middlewares/{middleware_id}", tag = "routing", operation_id = "deleteMiddleware",
    params(("middleware_id" = Uuid, Path, description = "Middleware ID")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, description = "Missing domain:manage at the org.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such middleware (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Still attached to a domain outside the trash (`middleware_in_use`): detach it first. Domains in the trash lose it (restored, they come back without it).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_middleware(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(middleware_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let before = load(&state, &caller, middleware_id).await?;
    caller.authorize(Permission::DomainManage, &org_target(before.org_id))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::lock(m.conn(), before.id)
        .await?
        .ok_or_else(|| not_found(before.id))?;
    let used = db::usage(&mut *m.conn(), before.id).await?;
    if let Some(u) = used.first() {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "Remove {} from the domains using it first (total: {}, including {}).",
                before.name,
                used.len(),
                u.hostname
            )),
            "middleware_in_use",
        ));
    }
    // Domains in the trash cannot be edited, so they would keep it
    // undeletable: detach it from them (they come back without it).
    let detached = db::detach_trashed(m.conn(), before.id).await?;
    db::delete(m.conn(), before.id).await.map_err(|e| {
        if e.foreign_key_violation().is_some() {
            crate::auth::with_reason(
                CoreError::Conflict(format!(
                    "Remove {} from the domain using it first.",
                    before.name
                )),
                "middleware_in_use",
            )
        } else {
            e.into()
        }
    })?;
    let mut entry = AuditEntry::new(
        "middleware.delete",
        AuditTarget::org(before.org_id, "middleware", before.id, &before.name),
    )
    .diff(Some(&view(&before, 0)?), None::<&MiddlewareView>);
    if !detached.is_empty() {
        entry = entry.metadata(serde_json::json!({"detached_from_trash": detached}));
    }
    m.commit(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get, path = "/api/v1/domains/{domain_id}/middlewares", tag = "routing", operation_id = "listDomainMiddlewares",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    responses(
        (status = 200, description = "The domain's middlewares, in order.", body = [AttachedMiddleware]),
        (status = 404, description = "No such domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_domain_middlewares(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
) -> Result<Json<Vec<AttachedMiddleware>>, ApiError> {
    let (d, _) = load_domain(&state, &caller, domain_id, Permission::ResourceRead).await?;
    let mut v = DomainView::from(&d);
    domains::with_middlewares(&state.pool, std::slice::from_mut(&mut v)).await?;
    Ok(Json(v.middlewares))
}

/// Replaces a domain's middleware list (the shared path of set, attach and
/// detach): checked, written, audited, pushed.
async fn set_list(
    state: &AppState,
    caller: &Caller,
    domain_id: Uuid,
    change: impl FnOnce(Vec<Uuid>) -> Result<Vec<Uuid>, ApiError>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse as _;
    let (d, r) = load_domain(state, caller, domain_id, Permission::DomainManage).await?;
    let mut m = Mutation::begin(&state.pool, caller).await?;
    // Serializes list changes of one domain.
    kubeify_db::routing::lock_hostname(m.conn(), &format!("middlewares:{}", d.id)).await?;
    let mut before = DomainView::from(&d);
    domains::with_middlewares(m.conn(), std::slice::from_mut(&mut before)).await?;
    let current: Vec<Uuid> = before.middlewares.iter().map(|a| a.id).collect();
    let next = change(current.clone())?;
    domains::check_middleware_list(m.conn(), r.org_id, r.kind == "database", &next).await?;
    kubeify_db::middlewares::set_for_domain(m.conn(), d.id, &next).await?;
    let mut after = DomainView::from(&d);
    domains::with_middlewares(m.conn(), std::slice::from_mut(&mut after)).await?;
    if next == current {
        // Nothing changed: not audited.
        drop(m);
        let mut res = Json(after.middlewares).into_response();
        res.extensions_mut().insert(crate::audit::AuditExempt);
        return Ok(res);
    }
    m.commit(
        AuditEntry::new("domain.middlewares.update", domain_audit(&d))
            .diff(Some(&before.middlewares), Some(&after.middlewares))
            .metadata(serde_json::json!({"resource_id": r.id})),
    )
    .await?;
    if let Some(s) = r.server_id {
        crate::routing::kick(state, s);
    }
    Ok(Json(after.middlewares).into_response())
}

#[utoipa::path(
    put, path = "/api/v1/domains/{domain_id}/middlewares", tag = "routing", operation_id = "setDomainMiddlewares",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    request_body = DomainMiddlewares,
    responses(
        (status = 200, description = "The new list; the edge is updated in the background.", body = [AttachedMiddleware]),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such domain (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown or duplicate middlewares, too many, or a database's domain.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_domain_middlewares(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DomainMiddlewares>,
) -> Result<axum::response::Response, ApiError> {
    let list = req.middlewares;
    set_list(&state, &caller, domain_id, move |_| Ok(list)).await
}

#[utoipa::path(
    post, path = "/api/v1/domains/{domain_id}/middlewares", tag = "routing", operation_id = "attachDomainMiddleware",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    request_body = AttachRequest,
    responses(
        (status = 200, description = "The new list (attaching one already attached moves it).", body = [AttachedMiddleware]),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such domain (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown middleware, too many, or a database's domain.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn attach_domain_middleware(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<AttachRequest>,
) -> Result<axum::response::Response, ApiError> {
    set_list(&state, &caller, domain_id, move |mut list| {
        list.retain(|m| *m != req.middleware_id);
        let at = req.position.unwrap_or(list.len()).min(list.len());
        list.insert(at, req.middleware_id);
        if list.len() > MAX_PER_DOMAIN {
            return Err(invalid(vec![field(
                "middleware_id",
                "too_many",
                format!("Use up to {MAX_PER_DOMAIN} access rules per domain."),
            )]));
        }
        Ok(list)
    })
    .await
}

#[utoipa::path(
    delete, path = "/api/v1/domains/{domain_id}/middlewares/{middleware_id}", tag = "routing", operation_id = "detachDomainMiddleware",
    params(
        ("domain_id" = Uuid, Path, description = "Domain ID"),
        ("middleware_id" = Uuid, Path, description = "Middleware ID"),
    ),
    responses(
        (status = 200, description = "The new list (detaching one that is not attached changes nothing).", body = [AttachedMiddleware]),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn detach_domain_middleware(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((domain_id, middleware_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<axum::response::Response, ApiError> {
    set_list(&state, &caller, domain_id, move |mut list| {
        list.retain(|m| *m != middleware_id);
        Ok(list)
    })
    .await
}
