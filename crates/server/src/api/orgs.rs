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

use super::common::{Fields, OrgView, check_confirm, conflict_on_unique, load_org, name_and_slug};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::auth::oauth::{
    MappingState, ProviderKind, reconcile_managed_memberships, stored_settings,
};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;
use kubeify_db::auth as auth_db;

/// Response of `GET /orgs` and `GET /instance/orgs`.
#[derive(Debug, Serialize, ToSchema)]
pub struct OrgList {
    /// The organizations.
    pub items: Vec<OrgView>,
}

/// Lists the organizations the caller is a member of (at any scope).
/// Being an instance admin grants nothing inside orgs (decision D4), so
/// instance admins see only their own memberships here too; the instance
/// directory is `GET /instance/orgs`.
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
    let orgs = match caller.user_id() {
        Some(u) => tenancy::list_orgs_for_user(&state.pool, u).await?,
        None => Vec::new(),
    };
    Ok(Json(OrgList {
        items: orgs.into_iter().map(Into::into).collect(),
    }))
}

/// Lists every organization of the instance with its basic metadata
/// (`instance:orgs`). Grants no access to the orgs themselves.
#[utoipa::path(
    get, path = "/api/v1/instance/orgs", tag = "instance", operation_id = "listInstanceOrgs",
    responses(
        (status = 200, description = "Every organization.", body = OrgList),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_instance_orgs(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<OrgList>, ApiError> {
    caller.authorize_instance(InstancePermission::Orgs)?;
    Ok(Json(OrgList {
        items: tenancy::list_all_orgs(&state.pool)
            .await?
            .into_iter()
            .map(Into::into)
            .collect(),
    }))
}

/// Choose the default organization.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DefaultOrgRequest {
    /// The org that becomes the default.
    pub org_id: Uuid,
}

/// Re-applies every provider's group mapping after the default org (the
/// one mappings apply to) changed. The providers must already be locked
/// ([`auth_db::share_lock_all_providers`], before any org).
async fn reconcile_all_providers(
    conn: &mut sqlx::PgConnection,
) -> Result<Vec<AuditEntry>, ApiError> {
    let mut entries = Vec::new();
    for id in auth_db::providers_with_managed_memberships(&mut *conn).await? {
        let Some(row) = auth_db::get_provider(&mut *conn, id).await? else {
            continue;
        };
        let settings = stored_settings(&row)?;
        let mapping = match ProviderKind::parse(&row.kind) {
            Some(kind) if row.enabled => MappingState::Active(kind, &settings),
            _ => MappingState::Gone,
        };
        entries.extend(
            reconcile_managed_memberships(conn, id, &row.slug, mapping, "default_org_changed")
                .await?,
        );
    }
    Ok(entries)
}

/// Takes the transaction-scoped lock serializing default-org changes
/// ([`crate::auth::setup::DEFAULT_ORG_LOCK`]). Lock order: providers, this
/// lock, then org rows.
async fn lock_default_org_changes(conn: &mut sqlx::PgConnection) -> Result<(), ApiError> {
    let lock = crate::auth::setup::DEFAULT_ORG_LOCK;
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(lock.namespace)
        .bind(lock.id)
        .execute(&mut *conn)
        .await
        .map_err(kubeify_db::DbError::from)?;
    Ok(())
}

/// Moves the default org to `next` in the caller's transaction (the
/// providers must already be share-locked, and
/// [`lock_default_org_changes`] taken); returns the audit entries: the
/// change itself and the group-mapping reconciliation it causes.
async fn change_default_org(
    conn: &mut sqlx::PgConnection,
    next: OrgId,
) -> Result<Option<(tenancy::Org, Vec<AuditEntry>)>, ApiError> {
    let before = auth_db::default_org(&mut *conn).await?;
    let moved = tenancy::set_default_org(conn, next).await.map_err(|e| {
        // A concurrent change committed first.
        if e.unique_violation() == Some("orgs_default_key") {
            ApiError::from(CoreError::Conflict(
                "the default organization was changed at the same time; reload and try again"
                    .to_owned(),
            ))
        } else {
            e.into()
        }
    })?;
    match moved {
        tenancy::SetDefaultOrg::Changed => {}
        tenancy::SetDefaultOrg::NoSuchOrg => return Ok(None),
        tenancy::SetDefaultOrg::ChangedConcurrently => {
            return Err(CoreError::Conflict(
                "the default organization was changed at the same time; reload and try again"
                    .to_owned(),
            )
            .into());
        }
    }
    let org = tenancy::get_org(&mut *conn, next)
        .await?
        .ok_or_else(|| CoreError::internal(std::io::Error::other("org vanished")))?;
    let mut entries = vec![
        AuditEntry::new(
            "instance.default_org_change",
            AuditTarget::instance("org", Some(org.id.to_string()), &org.slug),
        )
        .diff(
            Some(&serde_json::json!({"default_org_id": before})),
            Some(&serde_json::json!({"default_org_id": org.id})),
        ),
    ];
    if before != Some(org.id) {
        entries.extend(reconcile_all_providers(conn).await?);
    }
    Ok(Some((org, entries)))
}

/// Makes an organization the default one (`instance:orgs`): the org that
/// OIDC group → role mappings apply to. Memberships a mapping created in
/// the previous default org are removed.
#[utoipa::path(
    put, path = "/api/v1/instance/default-org", tag = "instance", operation_id = "setDefaultOrg",
    request_body = DefaultOrgRequest,
    responses(
        (status = 200, description = "The new default org.", body = OrgView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Changed concurrently by someone else.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "No such org.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_default_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<DefaultOrgRequest>,
) -> Result<Json<OrgView>, ApiError> {
    caller.authorize_instance(InstancePermission::Orgs)?;
    let id = OrgId::from_uuid(req.org_id);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Providers before orgs, like sign-in's group mapping.
    auth_db::share_lock_all_providers(m.conn()).await?;
    lock_default_org_changes(m.conn()).await?;
    let Some((org, entries)) = change_default_org(m.conn(), id).await? else {
        return Err(ApiError::invalid_field(
            "org_id",
            "not_found",
            "no such organization",
        ));
    };
    m.commit_many(entries).await?;
    Ok(Json(org.into()))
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

/// Delete an organization.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteOrgRequest {
    /// Must equal the org's slug.
    pub confirm: String,
    /// Deleting the default org: the org that becomes the default instead
    /// (needs `instance:orgs`). Refused (`422`) for any other org.
    #[serde(default)]
    pub new_default_org_id: Option<Uuid>,
    /// Delete although Kubeify still keeps DNS records, SSL rules,
    /// origin-pull or Origin CA certificates at Cloudflare for the org
    /// (when their cleanup cannot finish: the token was revoked, the zone
    /// is gone): they stay at Cloudflare as they are, listed in the `409`
    /// before and in the audit entry, and Kubeify forgets them. Never
    /// covers customer domains.
    #[serde(default)]
    pub leave_at_cloudflare: bool,
}

/// Deletes an organization and everything in it (`org:delete`, owners
/// only). Requires typing the org's slug. Refused while it still has live
/// projects (`409`, `reason: projects_remain`), while servers or clusters
/// are dedicated to it (`reason: dedicated_targets_remain`: an instance
/// admin releases them first, which runs the release checks and asks for
/// the host-access acknowledgement), for the last remaining org
/// (`reason: only_org`), for the default org unless
/// `new_default_org_id` names its successor (`reason: default_org`), and
/// while Kubeify is still removing its objects at Cloudflare — DNS
/// records, SSL rules and certificates for its names, customer domains of
/// its deleted projects and their zones' setup (`reason:
/// cloudflare_cleanup`, the detail lists which; `leave_at_cloudflare`
/// leaves the DNS records, rules and certificates there when their removal
/// cannot finish, never customer domains).
#[utoipa::path(
    delete, path = "/api/v1/orgs/{org_id}", tag = "orgs", operation_id = "deleteOrg",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = DeleteOrgRequest,
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, description = "Not an owner.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Projects remain (`reason: projects_remain`), servers or clusters are dedicated to it (`reason: dedicated_targets_remain`), Kubeify is still removing its objects at Cloudflare: DNS records, SSL rules, certificates, customer domains or their zones' setup (`reason: cloudflare_cleanup`; the detail lists which), it is the only org (`reason: only_org`), or it is the default org (`reason: default_org`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match, or `new_default_org_id` given for an org that is not the default.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DeleteOrgRequest>,
) -> Result<StatusCode, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::OrgDelete, &Target::Org { org_id: org.id })?;
    check_confirm(&req.confirm, &org.slug)?;
    let successor = req.new_default_org_id.map(OrgId::from_uuid);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if successor.is_some() {
        // Providers before orgs (the default org may change below), then
        // the default-org change lock, before any org row.
        auth_db::share_lock_all_providers(m.conn()).await?;
        lock_default_org_changes(m.conn()).await?;
    }
    // One instance-wide lock: per-org row locks alone would let two
    // concurrent deletions of the last two orgs both see a count of 2.
    let lock = crate::auth::setup::ORG_COUNT_LOCK;
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(lock.namespace)
        .bind(lock.id)
        .execute(&mut *m.conn())
        .await
        .map_err(kubeify_db::DbError::from)?;
    let locked = tenancy::lock_org(m.conn(), org.id).await?.ok_or_else(|| {
        ApiError::from(CoreError::NotFound {
            kind: "organization",
            id: org.id.to_string(),
        })
    })?;
    // A successor only applies to the default org (checked on the locked
    // row: whether the org is the default decides what is required).
    if !locked.is_default && successor.is_some() {
        return Err(ApiError::invalid_field(
            "new_default_org_id",
            "not_default_org",
            "only the default organization needs a successor",
        ));
    }
    if tenancy::count_orgs(&mut *m.conn()).await? <= 1 {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(
                "the only organization of this instance cannot be deleted".to_owned(),
            ),
            "only_org",
        ));
    }
    // Group mappings apply to the default org: deleting it silently would
    // switch them off. Another org must take its place in this transaction.
    let mut entries = Vec::new();
    if locked.is_default {
        match successor {
            None => {
                return Err(crate::auth::with_reason(
                    CoreError::Conflict(
                        "this is the default organization (sign-in group mappings apply to it); \
                         choose another default organization first"
                            .to_owned(),
                    ),
                    "default_org",
                ));
            }
            Some(next) if next == org.id => {
                return Err(ApiError::invalid_field(
                    "new_default_org_id",
                    "same_org",
                    "choose a different organization",
                ));
            }
            Some(next) => {
                // Choosing the default org is an instance decision.
                caller.authorize_instance(InstancePermission::Orgs)?;
                let Some((_, changed)) = change_default_org(m.conn(), next).await? else {
                    return Err(ApiError::invalid_field(
                        "new_default_org_id",
                        "not_found",
                        "no such organization",
                    ));
                };
                entries.extend(changed);
            }
        }
    }
    let live = tenancy::count_live_projects(&mut *m.conn(), org.id).await?;
    if live > 0 {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "the organization still has {live} project(s); delete them first"
            )),
            "projects_remain",
        ));
    }
    // Dedicated hosts never return to the shared pool by deleting their
    // org (the foreign keys would clear the dedication): releasing them
    // runs the checks for host-level workloads and asks for the
    // host-access acknowledgement (final council round 2, Sol #2). A
    // database trigger refuses it on any other path too.
    let dedicated = kubeify_db::dedication::dedicated_targets(&mut *m.conn(), org.id).await?;
    if !dedicated.is_empty() {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "{} are dedicated to this organization; an instance admin must return them to \
                 the shared pool (or dedicate them to another org) first",
                dedicated.join(", ")
            )),
            "dedicated_targets_remain",
        ));
    }
    // Kubeify's objects at Cloudflare for the org (Opus L2): the records,
    // SSL rules, client and Origin CA certificates for its names, and the
    // customer domains (n79) of its deleted projects with the zones set up
    // through its connections. They are removed in the background with
    // the org's connections' tokens, which go with the org, and the rows
    // are the only record of what to remove: wait until the reconcilers
    // (woken now) removed them.
    let dns_objects = kubeify_db::cloudflare_dns::org_has_objects(m.conn(), org.id).await?;
    let (hostnames, zones) =
        kubeify_db::custom_hostnames::left_for_org(&mut *m.conn(), org.id).await?;
    // What would stay at Cloudflare, exactly (Opus M-c: the escape hatch
    // says what it leaves).
    let left = if dns_objects {
        kubeify_db::cloudflare_dns::org_objects(m.conn(), org.id).await?
    } else {
        kubeify_db::cloudflare_dns::ConnectionObjects::default()
    };
    if (dns_objects && !req.leave_at_cloudflare) || hostnames > 0 || zones > 0 {
        crate::cloudflare::dns::changed(&state);
        crate::cloudflare::saas::wake();
        let mut parts = Vec::new();
        if dns_objects {
            let mut what = Vec::new();
            if !left.names.is_empty() {
                what.push(format!("DNS records of {}", left.names.join(", ")));
            }
            if !left.zones.is_empty() {
                what.push(format!(
                    "SSL rules or origin-pull certificates in {}",
                    left.zones.join(", ")
                ));
            }
            if !left.certificates.is_empty() {
                what.push(format!(
                    "Origin CA certificates for {}",
                    left.certificates.join(", ")
                ));
            }
            if what.is_empty() {
                what.push("DNS records, SSL rules and certificates".to_owned());
            }
            parts.push(format!(
                "{} (if their removal cannot finish, delete with leave_at_cloudflare to leave them at Cloudflare as they are)",
                what.join("; ")
            ));
        }
        if hostnames > 0 {
            parts.push(format!("{hostnames} customer domain(s)"));
        }
        if zones > 0 {
            parts.push(format!("the customer domains setup of {zones} zone(s)"));
        }
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "Kubeify is still removing this organization's {} at Cloudflare; try again in a minute",
                parts.join(", ")
            )),
            "cloudflare_cleanup",
        ));
    }
    // Left at Cloudflare (explicit): Kubeify forgets them.
    if dns_objects {
        kubeify_db::cloudflare_dns::forget_org_objects(m.conn(), org.id).await?;
    }
    // Its secrets leave the agent command queue with it: pending commands
    // are cancelled, running ones lose their payload and are asked to
    // stop (finished ones keep no payload at all).
    let stopping = kubeify_db::servers::purge_org_commands(m.conn(), org.id).await?;
    tenancy::delete_org(&mut *m.conn(), org.id).await?;
    // Every other instance drops the org's cached data keys when this
    // commits (crypto-shredding across control-plane instances).
    crate::secrets::notify_eviction(m.conn(), crate::secrets::KeyOwner::Org(org.id)).await?;
    let before = OrgView::from(org.clone());
    // Recorded in the instance log: the org's own log is no longer
    // reachable through the API once the org is gone (its rows stay in the
    // table until retention removes them).
    entries.push(
        AuditEntry::new(
            "org.delete",
            AuditTarget::instance("org", Some(org.id.to_string()), &org.slug),
        )
        .diff::<_, ()>(Some(&before), None)
        .metadata(serde_json::json!({
            "left_at_cloudflare": {
                "dns_records": left.names,
                "released_names": left.released,
                "zones": left.zones,
                "origin_ca_certificates": left.certificates,
            }
        })),
    );
    m.commit_many(entries).await?;
    for id in stopping {
        let _ = crate::agents::commands::request_cancel(
            &state.pool,
            id,
            "the organization was deleted",
        )
        .await;
    }
    // Its data keys are gone from the database; drop them from memory too.
    state
        .keyring
        .forget_owner(crate::secrets::KeyOwner::Org(org.id));
    Ok(StatusCode::NO_CONTENT)
}
