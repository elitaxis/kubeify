//! Organizations.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{BuiltinRole, InstancePermission, Permission, Scope, Target};
use kubeify_core::{Error as CoreError, OrgId};
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::{
    ConfirmRequest, Fields, OrgView, check_confirm, conflict_on_unique, load_org, name_and_slug,
};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

/// Response of `GET /orgs`.
#[derive(Debug, Serialize, ToSchema)]
pub struct OrgList {
    /// Orgs the caller belongs to (instance admins: every org).
    pub items: Vec<OrgView>,
}

/// Lists the caller's organizations (instance admins see all).
#[utoipa::path(
    get, path = "/api/v1/orgs", tag = "orgs", operation_id = "listOrgs",
    responses(
        (status = 200, description = "Organizations.", body = OrgList),
        (status = 401, description = "Not signed in.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_orgs(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<OrgList>, ApiError> {
    let orgs = if caller.authorize_instance(InstancePermission::Orgs).is_ok() {
        tenancy::list_all_orgs(&state.pool).await?
    } else {
        match caller.user_id() {
            Some(u) => tenancy::list_orgs_for_user(&state.pool, u).await?,
            None => Vec::new(),
        }
    };
    Ok(Json(OrgList {
        items: orgs.into_iter().map(Into::into).collect(),
    }))
}

/// Create an organization.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateOrgRequest {
    /// Display name (1–100 characters).
    pub name: String,
    /// URL slug; derived from the name when omitted.
    #[serde(default)]
    pub slug: Option<String>,
}

/// Creates an organization; the caller becomes its Owner. Instance admins
/// only (`instance:orgs`).
#[utoipa::path(
    post, path = "/api/v1/orgs", tag = "orgs", operation_id = "createOrg",
    request_body = CreateOrgRequest,
    responses(
        (status = 201, description = "Created.", body = OrgView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<CreateOrgRequest>,
) -> Result<(StatusCode, Json<OrgView>), ApiError> {
    caller.authorize_instance(InstancePermission::Orgs)?;
    let user = caller
        .user_id()
        .ok_or(ApiError::from(CoreError::Unauthenticated))?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(&mut fields, &req.name, req.slug.as_deref());
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let org = tenancy::create_org(m.conn(), slug.as_str(), name.as_str(), false)
        .await
        .map_err(|e| conflict_on_unique(e, "organization", slug.as_str()))?;
    let membership = tenancy::create_membership(
        m.conn(),
        user,
        &Scope::Org { org_id: org.id },
        BuiltinRole::Owner.id(),
        Some(user),
    )
    .await?;
    let view = OrgView::from(org.clone());
    m.commit_many(vec![
        AuditEntry::new(
            "org.create",
            AuditTarget::org(org.id, "org", org.id, &org.slug),
        )
        .diff::<(), _>(None, Some(&view)),
        AuditEntry::new(
            "member.add",
            AuditTarget::org(org.id, "membership", membership, &caller.label),
        )
        .metadata(serde_json::json!({"user_id": user, "role": "owner", "scope": "org"})),
    ])
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Fetches an organization (any member of it).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}", tag = "orgs", operation_id = "getOrg",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "The org.", body = OrgView),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<OrgView>, ApiError> {
    Ok(Json(
        load_org(&state, &caller, OrgId::from_uuid(org_id))
            .await?
            .into(),
    ))
}

/// Update an organization (omitted fields are unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateOrgRequest {
    /// New display name.
    #[serde(default)]
    pub name: Option<String>,
    /// New slug.
    #[serde(default)]
    pub slug: Option<String>,
}

/// Renames an organization (`org:manage`).
#[utoipa::path(
    patch, path = "/api/v1/orgs/{org_id}", tag = "orgs", operation_id = "updateOrg",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = UpdateOrgRequest,
    responses(
        (status = 200, description = "Updated.", body = OrgView),
        (status = 403, description = "Missing org:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateOrgRequest>,
) -> Result<Json<OrgView>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::OrgManage, &Target::Org { org_id: org.id })?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(
        &mut fields,
        req.name.as_deref().unwrap_or(&org.name),
        Some(req.slug.as_deref().unwrap_or(&org.slug)),
    );
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let before = OrgView::from(org.clone());
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let updated = tenancy::update_org(m.conn(), org.id, slug.as_str(), name.as_str())
        .await
        .map_err(|e| conflict_on_unique(e, "organization", slug.as_str()))?
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "organization",
                id: org_id.to_string(),
            })
        })?;
    let after = OrgView::from(updated);
    m.commit(
        AuditEntry::new(
            "org.update",
            AuditTarget::org(org.id, "org", org.id, &after.slug),
        )
        .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

/// Deletes an organization and everything in it (`org:delete`, owners
/// only). Requires typing the org's slug. Refused while it still has live
/// projects and for the last remaining org.
#[utoipa::path(
    delete, path = "/api/v1/orgs/{org_id}", tag = "orgs", operation_id = "deleteOrg",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = ConfirmRequest,
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, description = "Not an owner.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Projects remain, or it is the only org.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<StatusCode, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::OrgDelete, &Target::Org { org_id: org.id })?;
    check_confirm(&req.confirm, &org.slug)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // One instance-wide lock: per-org row locks alone would let two
    // concurrent deletions of the last two orgs both see a count of 2.
    let lock = crate::auth::setup::ORG_COUNT_LOCK;
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(lock.namespace)
        .bind(lock.id)
        .execute(&mut *m.conn())
        .await
        .map_err(kubeify_db::DbError::from)?;
    tenancy::lock_org(m.conn(), org.id).await?;
    if tenancy::count_orgs(&mut *m.conn()).await? <= 1 {
        return Err(CoreError::Conflict(
            "the only organization of this instance cannot be deleted".to_owned(),
        )
        .into());
    }
    let live = tenancy::count_live_projects(&mut *m.conn(), org.id).await?;
    if live > 0 {
        return Err(CoreError::Conflict(format!(
            "the organization still has {live} project(s); delete them first"
        ))
        .into());
    }
    tenancy::delete_org(&mut *m.conn(), org.id).await?;
    let before = OrgView::from(org.clone());
    // Recorded in the instance log: the org's own log is no longer
    // reachable through the API once the org is gone (its rows stay in the
    // table until retention removes them).
    m.commit(
        AuditEntry::new(
            "org.delete",
            AuditTarget::instance("org", Some(org.id.to_string()), &org.slug),
        )
        .diff::<_, ()>(Some(&before), None),
    )
    .await?;
    // Its data keys are gone from the database; drop them from memory too.
    state
        .keyring
        .forget_owner(crate::secrets::KeyOwner::Org(org.id));
    Ok(StatusCode::NO_CONTENT)
}
