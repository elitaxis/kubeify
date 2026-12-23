//! Environment variables (spec §5 "Configuration"): per environment, per
//! resource and in shared groups (org- or project-level) attached to
//! resources; references (`${{ ... }}`, see `kubeify_core::deploy::vars`),
//! build/runtime flags, secrets (encrypted with the org key, masked,
//! revealed only with `env:read_secret` and audited), `.env` import/export
//! and change history.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{Permission, Target};
use kubeify_core::deploy::{dotenv, vars};
use kubeify_core::validate::EnvVarName;
use kubeify_core::{
    EnvironmentId, Error as CoreError, OrgId, ProjectId, ResourceId, VariableGroupId, VariableId,
};
use kubeify_db::deploy::{
    self as db, NewVariableChange, StoredValue, VarOwner, Variable, VariableGroup, VariableWrite,
};
use kubeify_db::tenancy::{self, Environment};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::common::{
    Fields, check_description, conflict_on_unique, environment_target, load_environment, load_org,
    load_project, name_and_slug,
};
use super::resources::{load_resource, resource_target};
use crate::actor::Caller;
use crate::audit::{self, AuditEntry, AuditTarget, Mutation};
use crate::deploy::snapshot::{self, variable_context, variable_value};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

/// Longest variable value.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;
/// Most variables per owner.
pub const MAX_VARIABLES: usize = 1000;

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

/// A resolved owner: where variables live, what authorizes them and
/// which environments resolve them.
#[derive(Debug, Clone)]
struct Owner {
    owner: VarOwner,
    org: OrgId,
    target: Target,
    audit: AuditTarget,
    /// Environments whose resolution depends on this owner.
    environments: Vec<EnvironmentId>,
    label: String,
    /// The project `shared.GROUP` references are looked up in (`None`: an
    /// org-level group, whose references may meet any project's groups).
    project: Option<ProjectId>,
}

async fn env_owner(state: &AppState, caller: &Caller, id: Uuid) -> Result<Owner, ApiError> {
    let e = load_environment(state, caller, EnvironmentId::from_uuid(id), false).await?;
    Ok(Owner {
        owner: VarOwner::Environment(e.id),
        org: e.org_id,
        target: environment_target(&e),
        audit: AuditTarget::org(e.org_id, "environment", e.id, &e.slug)
            .in_project(e.project_id)
            .in_environment(e.id),
        environments: vec![e.id],
        label: format!("environment {}", e.slug),
        project: Some(e.project_id),
    })
}

async fn resource_owner(state: &AppState, caller: &Caller, id: Uuid) -> Result<Owner, ApiError> {
    let r = load_resource(state, caller, ResourceId::from_uuid(id), false).await?;
    Ok(Owner {
        owner: VarOwner::Resource(r.id),
        org: r.org_id,
        target: resource_target(&r),
        audit: crate::deploy::ops::resource_audit(&r),
        environments: vec![r.environment_id],
        label: format!("resource {}", r.slug),
        project: Some(r.project_id),
    })
}

fn group_target(g: &VariableGroup) -> Target {
    match g.project_id {
        Some(p) => Target::Project {
            org_id: g.org_id,
            project_id: p,
        },
        None => Target::Org { org_id: g.org_id },
    }
}

fn group_audit(g: &VariableGroup) -> AuditTarget {
    let t = AuditTarget::org(g.org_id, "variable_group", g.id, &g.slug);
    match g.project_id {
        Some(p) => t.in_project(p),
        None => t,
    }
}

async fn load_group(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<VariableGroup, ApiError> {
    let g = db::get_group(&state.pool, VariableGroupId::from_uuid(id))
        .await?
        .ok_or_else(|| not_found("variable group", id))?;
    if !kubeify_core::authz::visible(&caller.actor, &group_target(&g)) {
        return Err(not_found("variable group", id));
    }
    if let Some(p) = g.project_id {
        load_project(state, caller, p, false).await?;
    }
    Ok(g)
}

async fn group_owner(state: &AppState, caller: &Caller, id: Uuid) -> Result<Owner, ApiError> {
    let g = load_group(state, caller, id).await?;
    let mut environments = BTreeSet::new();
    for r in db::group_resources(&state.pool, g.id).await? {
        if let Some(res) = db::get_resource(&state.pool, r).await? {
            environments.insert(res.environment_id);
        }
    }
    Ok(Owner {
        owner: VarOwner::Group(g.id),
        org: g.org_id,
        target: group_target(&g),
        audit: group_audit(&g),
        environments: environments.into_iter().collect(),
        label: format!("group {}", g.slug),
        project: g.project_id,
    })
}

/// Where a variable is defined.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VariableOwnerView {
    /// `environment`, `resource` or `group`.
    pub kind: String,
    /// Its ID.
    pub id: Uuid,
}

/// A variable (secret values are always masked here; reveal them with
/// `POST /variables/{id}/reveal`).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Variable)]
pub struct VariableView {
    /// ID.
    pub id: Uuid,
    /// Owner.
    pub owner: VariableOwnerView,
    /// Name.
    pub name: String,
    /// Value (`null` for secrets).
    pub value: Option<String>,
    /// Secret: encrypted at rest, masked, revealed only with
    /// `env:read_secret` (audited).
    pub secret: bool,
    /// Available to builds.
    pub build: bool,
    /// Injected into running containers.
    pub runtime: bool,
    /// References made by the value (non-secrets only).
    pub references: Vec<String>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// Last writer.
    pub updated_by: Option<Uuid>,
}

fn view(v: &Variable) -> VariableView {
    let owner = match (v.environment_id, v.resource_id, v.group_id) {
        (Some(e), _, _) => VariableOwnerView {
            kind: "environment".into(),
            id: e.as_uuid(),
        },
        (_, Some(r), _) => VariableOwnerView {
            kind: "resource".into(),
            id: r.as_uuid(),
        },
        (_, _, Some(g)) => VariableOwnerView {
            kind: "group".into(),
            id: g.as_uuid(),
        },
        _ => VariableOwnerView {
            kind: "unknown".into(),
            id: Uuid::nil(),
        },
    };
    VariableView {
        id: v.id.as_uuid(),
        owner,
        name: v.name.clone(),
        value: if v.secret { None } else { v.value.clone() },
        secret: v.secret,
        build: v.build,
        runtime: v.runtime,
        references: v
            .value
            .as_deref()
            .and_then(|val| vars::references(val).ok())
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect(),
        created_at: v.created_at,
        updated_at: v.updated_at,
        updated_by: v.updated_by.map(|u| u.as_uuid()),
    }
}

/// Variables of an owner.
#[derive(Debug, Serialize, ToSchema)]
pub struct VariableList {
    /// By name.
    pub items: Vec<VariableView>,
}

/// A change with what resolution found wrong elsewhere (unknown
/// references are allowed until deploy time).
#[derive(Debug, Serialize, ToSchema)]
pub struct VariableWriteResult {
    /// The variable(s) written.
    pub items: Vec<VariableView>,
    /// Problems resolution reports now (e.g. references to variables that
    /// do not exist yet; a deploy fails until they are fixed), and secret
    /// values too short (under 4 bytes) to be masked in logs.
    pub warnings: Vec<String>,
}

/// Create a variable.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateVariableRequest {
    /// Name (`[A-Za-z_][A-Za-z0-9_]*`; `KUBEIFY_` is reserved).
    pub name: String,
    /// Value (may reference others: `${{ NAME }}`, `${{ environment.NAME }}`,
    /// `${{ shared.GROUP.NAME }}`, `${{ RESOURCE.NAME }}`; `$${{` is a literal).
    pub value: String,
    /// Secret.
    #[serde(default)]
    pub secret: bool,
    /// Available to builds (default false).
    #[serde(default)]
    pub build: bool,
    /// Injected at runtime (default true).
    #[serde(default = "yes")]
    pub runtime: bool,
}

const fn yes() -> bool {
    true
}

/// The warning for a secret value too short to be masked in logs.
fn short_secret_warning(name: &str, secret: bool, value: &str) -> Option<String> {
    use kubeify_core::deploy::build::MIN_SCRUB_LEN;
    (secret && !value.is_empty() && value.len() < MIN_SCRUB_LEN).then(|| {
        format!(
            "Kubeify can’t hide {name} in logs. Use a secret with at least {MIN_SCRUB_LEN} bytes."
        )
    })
}

fn check_value(fields: &mut Fields, field: &str, value: &str) {
    if value.len() > MAX_VALUE_BYTES {
        fields.push(field, "value_too_long", "Use up to 64 KiB.");
    }
    if value.contains('\0') {
        fields.push(field, "value_nul", "Remove null characters from the value.");
    }
    if let Err(e) = vars::parse_template(value) {
        fields.push(
            field,
            kubeify_core::error::ValidationFailure::code(&e),
            e.to_string(),
        );
    }
}

/// Refuses `${{ shared.GROUP.NAME }}` references (in `values`, as
/// `(field, value)`) to groups the caller cannot read, or to a secret
/// `NAME` in a group where the caller lacks `env:read_secret`
/// (`reference_group_forbidden`, 422). A reference only resolves through a
/// group attached to the consuming resource (and attaching checks the same
/// access), but refusing it at write time keeps a later attachment by
/// someone else from handing the author a group they were never allowed
/// to see.
async fn check_group_references(
    state: &AppState,
    caller: &Caller,
    o: &Owner,
    values: &[(String, &str)],
) -> Result<(), ApiError> {
    let mut wanted: Vec<(&str, String, String)> = Vec::new();
    for (field, v) in values {
        for r in vars::references(v).unwrap_or_default() {
            if let vars::Reference::Shared { group, name } = r {
                wanted.push((field.as_str(), group, name));
            }
        }
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let groups = db::list_groups(&state.pool, o.org).await?;
    let mut fields = Fields::default();
    let mut reported = BTreeSet::new();
    for (field, slug, name) in wanted {
        let same: Vec<&VariableGroup> = groups.iter().filter(|g| g.slug == slug).collect();
        // The groups the reference can meet: in a project, its own group
        // shadows the org one; an org-level group's variables are resolved
        // in every project, so any group with the slug.
        let candidates: Vec<&VariableGroup> = match o.project {
            Some(p) => {
                let own: Vec<&VariableGroup> = same
                    .iter()
                    .copied()
                    .filter(|g| g.project_id == Some(p))
                    .collect();
                if own.is_empty() {
                    same.into_iter()
                        .filter(|g| g.project_id.is_none())
                        .collect()
                } else {
                    own
                }
            }
            None => same,
        };
        let forbidden = candidates.iter().any(|g| {
            kubeify_core::authz::authorize(&caller.actor, Permission::EnvRead, &group_target(g))
                .is_err()
        });
        let message = if forbidden {
            Some(format!("You can’t view the shared group “{slug}”."))
        } else {
            let mut secret_forbidden = false;
            for g in &candidates {
                if kubeify_core::authz::authorize(
                    &caller.actor,
                    Permission::EnvReadSecret,
                    &group_target(g),
                )
                .is_ok()
                {
                    continue;
                }
                if db::list_variables(&state.pool, VarOwner::Group(g.id))
                    .await?
                    .iter()
                    .any(|v| v.secret && v.name == name)
                {
                    secret_forbidden = true;
                    break;
                }
            }
            secret_forbidden
                .then(|| format!("You can’t view secrets in shared group “{slug}” ({name})."))
        };
        if let Some(message) = message
            && reported.insert((field.to_owned(), slug.clone()))
        {
            fields.push(field, "reference_group_forbidden", message);
        }
    }
    fields.finish()
}

/// A warning for a secret written into a group that is already attached:
/// attachments are checked when made (`env:read_secret` on a group that
/// holds secrets), so a secret added later reaches whoever controls the
/// resources it is attached to.
async fn attached_secret_warning(
    state: &AppState,
    o: &Owner,
    secret: bool,
) -> Result<Option<String>, ApiError> {
    let VarOwner::Group(g) = o.owner else {
        return Ok(None);
    };
    if !secret {
        return Ok(None);
    }
    let n = db::group_resources(&state.pool, g).await?.len();
    Ok((n > 0).then(|| {
        format!(
            "{} is shared with {n} resource{}. Anyone who controls {} can read this secret.",
            o.label,
            if n == 1 { "" } else { "s" },
            if n == 1 { "it" } else { "them" },
        )
    }))
}

/// Refuses `${{ RESOURCE.NAME }}` references (in the `pending`
/// definitions, reported on `fields` in the same order) to another
/// resource whose variables the caller cannot read, or whose referenced
/// value is secret when the caller lacks `env:read_secret` there
/// (`reference_resource_forbidden`, 422). Deploys check again, with the
/// author's and the initiator's access at that time.
async fn check_resource_references(
    state: &AppState,
    caller: &Caller,
    o: &Owner,
    pending: &[(VariableId, Option<vars::VarDef>, String)],
    fields_of: &[String],
) -> Result<(), ApiError> {
    let mut wanted: Vec<(&str, String, String, String)> = Vec::new();
    for (i, (_, def, _)) in pending.iter().enumerate() {
        let Some(def) = def else { continue };
        let field = fields_of.get(i).map_or("value", String::as_str);
        for r in vars::references(&def.value).unwrap_or_default() {
            if let vars::Reference::Resource { resource, name } = &r {
                wanted.push((field, resource.clone(), name.clone(), r.to_string()));
            }
        }
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let own_slug = match o.owner {
        VarOwner::Resource(r) => db::get_resource(&state.pool, r).await?.map(|r| r.slug),
        _ => None,
    };
    let mut fields = Fields::default();
    let mut reported = BTreeSet::new();
    for env_id in &o.environments {
        let Some(env) = tenancy::get_environment(&state.pool, *env_id).await? else {
            continue;
        };
        let Some(project) = tenancy::get_project(&state.pool, env.project_id).await? else {
            continue;
        };
        let loaded = snapshot::load_scope(state, &project, &env).await?;
        let mut scope = loaded.scope;
        apply_pending(&mut scope, state, o, &env, pending).await?;
        for (field, slug, name, label) in &wanted {
            if own_slug.as_deref() == Some(slug.as_str()) {
                continue;
            }
            let Some(target) = loaded.resources.iter().find(|r| r.slug == *slug) else {
                continue; // unknown: a warning from check_resolution
            };
            let t = resource_target(target);
            let what = if kubeify_core::authz::authorize(&caller.actor, Permission::EnvRead, &t)
                .is_err()
            {
                Some("variables")
            } else {
                let (resolved, _) = vars::resolve_partial(&scope, slug);
                let secret = resolved
                    .iter()
                    .find(|v| v.name == *name)
                    .is_some_and(|v| v.secret && v.source != vars::VarSource::Builtin);
                (secret
                    && kubeify_core::authz::authorize(&caller.actor, Permission::EnvReadSecret, &t)
                        .is_err())
                .then_some("secrets")
            };
            let builtin = vars::builtins("", "", slug).iter().any(|b| b.name == *name);
            if let Some(what) = what
                && !builtin
                && reported.insert(((*field).to_owned(), label.clone()))
            {
                fields.push(
                    field,
                    "reference_resource_forbidden",
                    format!("{label}: You can’t view the {what} of “{slug}”."),
                );
            }
        }
    }
    fields.finish()
}

/// Checks that the environments affected by a change still resolve
/// without cycles or syntax errors, with the not-yet-written definitions in
/// `pending` applied on top of what is stored. Returns warnings (unknown
/// references, allowed until deploy time).
async fn check_resolution(
    state: &AppState,
    owner: &Owner,
    pending: &[(VariableId, Option<vars::VarDef>, String)],
) -> Result<Vec<String>, ApiError> {
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    for env_id in &owner.environments {
        let Some(env) = tenancy::get_environment(&state.pool, *env_id).await? else {
            continue;
        };
        let Some(project) = tenancy::get_project(&state.pool, env.project_id).await? else {
            continue;
        };
        let loaded = snapshot::load_scope(state, &project, &env).await?;
        let mut scope = loaded.scope;
        apply_pending(&mut scope, state, owner, &env, pending).await?;
        for (resource, e) in vars::check_scope(&scope) {
            match e {
                vars::ResolveError::Unknown { .. } | vars::ResolveError::NotAttached { .. } => {
                    warnings.push(format!("{resource}: {e}"));
                }
                other => errors.push(kubeify_core::FieldError {
                    field: format!("variables/{}", other.variable()),
                    code: other.code().to_owned(),
                    message: format!("in {resource}: {other}"),
                }),
            }
        }
    }
    if errors.is_empty() {
        warnings.sort();
        warnings.dedup();
        Ok(warnings)
    } else {
        errors.dedup_by(|a, b| a.message == b.message);
        Err(CoreError::InvalidInput(errors).into())
    }
}

/// Puts not-yet-committed definitions into a loaded scope (`None` =
/// deleted). `name` identifies the definition to replace.
async fn apply_pending(
    scope: &mut vars::Scope,
    state: &AppState,
    owner: &Owner,
    env: &Environment,
    pending: &[(VariableId, Option<vars::VarDef>, String)],
) -> Result<(), ApiError> {
    let list: &mut Vec<vars::VarDef> = match owner.owner {
        VarOwner::Environment(_) => &mut scope.environment,
        VarOwner::Resource(r) => {
            let Some(res) = db::get_resource(&state.pool, r).await? else {
                return Ok(());
            };
            if res.environment_id != env.id {
                return Ok(());
            }
            &mut scope.resources.entry(res.slug.clone()).or_default().own
        }
        VarOwner::Group(g) => {
            let Some(group) = db::get_group(&state.pool, g).await? else {
                return Ok(());
            };
            scope.groups.entry(group.slug.clone()).or_default()
        }
    };
    for (_, def, old_name) in pending {
        list.retain(|d| d.name != *old_name);
        if let Some(d) = def {
            list.retain(|x| x.name != d.name);
            list.push(d.clone());
        }
    }
    Ok(())
}

fn write_of<'a>(
    name: &'a str,
    value: StoredValue<'a>,
    build: bool,
    runtime: bool,
    caller: &Caller,
) -> VariableWrite<'a> {
    VariableWrite {
        name,
        value,
        build,
        runtime,
        by: caller.user_id(),
    }
}

async fn list_impl(
    state: &AppState,
    caller: &Caller,
    o: Owner,
) -> Result<Json<VariableList>, ApiError> {
    caller.authorize(Permission::EnvRead, &o.target)?;
    let items = db::list_variables(&state.pool, o.owner)
        .await?
        .iter()
        .map(view)
        .collect();
    Ok(Json(VariableList { items }))
}

async fn create_impl(
    state: &AppState,
    caller: &Caller,
    o: Owner,
    req: CreateVariableRequest,
) -> Result<(StatusCode, Json<VariableWriteResult>), ApiError> {
    caller.authorize(Permission::EnvWrite, &o.target)?;
    let mut fields = Fields::default();
    let name = fields.check("name", EnvVarName::parse_user(&req.name));
    check_value(&mut fields, "value", &req.value);
    fields.finish()?;
    let Some(name) = name else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    if db::list_variables(&state.pool, o.owner).await?.len() >= MAX_VARIABLES {
        return Err(CoreError::Conflict(format!(
            "Add up to {MAX_VARIABLES} variables per {}.",
            o.label
        ))
        .into());
    }
    check_group_references(
        state,
        caller,
        &o,
        &[("value".to_owned(), req.value.as_str())],
    )
    .await?;
    let id = VariableId::generate();
    let def = vars::VarDef {
        name: name.as_str().to_owned(),
        value: req.value.clone(),
        secret: req.secret,
        build: req.build,
        runtime: req.runtime,
        revision: Uuid::now_v7(),
        author: caller.user_id().map(|u| u.as_uuid()),
    };
    let pending = [(id, Some(def), name.as_str().to_owned())];
    check_resource_references(state, caller, &o, &pending, &["value".to_owned()]).await?;
    let mut warnings = check_resolution(state, &o, &pending).await?;
    warnings.extend(short_secret_warning(name.as_str(), req.secret, &req.value));
    warnings.extend(attached_secret_warning(state, &o, req.secret).await?);
    let sealed;
    let value = if req.secret {
        sealed = state
            .keyring
            .encrypt(&variable_context(o.org, id), req.value.as_bytes())
            .await
            .map_err(|e| ApiError::from(CoreError::from(e)))?;
        StoredValue::Sealed(&sealed)
    } else {
        StoredValue::Plain(&req.value)
    };
    let mut m = Mutation::begin(&state.pool, caller).await?;
    let v = db::insert_variable(
        m.conn(),
        id,
        o.org,
        o.owner,
        &write_of(name.as_str(), value, req.build, req.runtime, caller),
    )
    .await
    .map_err(|e| conflict_on_unique(e, "variable", name.as_str()))?;
    record_change(m.conn(), caller, &o, &v, "create", None, Some(&req.value)).await?;
    m.commit(variable_audit(
        "variable.create",
        &o,
        &v,
        None,
        Some(&req.value),
    ))
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(VariableWriteResult {
            items: vec![view(&v)],
            warnings,
        }),
    ))
}

async fn record_change(
    conn: &mut sqlx::PgConnection,
    caller: &Caller,
    o: &Owner,
    v: &Variable,
    action: &str,
    old: Option<&str>,
    new: Option<&str>,
) -> Result<(), ApiError> {
    db::insert_variable_change(
        conn,
        &NewVariableChange {
            org_id: o.org,
            owner: o.owner,
            name: &v.name,
            action,
            secret: v.secret,
            old_value: old,
            new_value: new,
            changes: &json!({"build": v.build, "runtime": v.runtime, "secret": v.secret}),
            actor_user_id: caller.user_id(),
            actor_label: &caller.label,
        },
    )
    .await?;
    Ok(())
}

fn variable_audit(
    action: &str,
    o: &Owner,
    v: &Variable,
    old: Option<&str>,
    new: Option<&str>,
) -> AuditEntry {
    let show = |x: Option<&str>| {
        if v.secret {
            x.map(|_| json!("[redacted]"))
        } else {
            x.map(|s| json!(s))
        }
    };
    AuditEntry::new(action, o.audit.clone()).metadata(json!({
        "variable_id": v.id,
        "variable": v.name,
        "owner": o.label,
        "secret": v.secret,
        "build": v.build,
        "runtime": v.runtime,
        "before": show(old),
        "after": show(new),
    }))
}

async fn import_impl(
    state: &AppState,
    caller: &Caller,
    o: Owner,
    req: ImportRequest,
) -> Result<Json<VariableWriteResult>, ApiError> {
    caller.authorize(Permission::EnvWrite, &o.target)?;
    let pairs = dotenv::parse(&req.dotenv)
        .map_err(|e| ApiError::invalid_field("dotenv", "dotenv_invalid", e.to_string()))?;
    let mut fields = Fields::default();
    for (i, (_, v)) in pairs.iter().enumerate() {
        check_value(&mut fields, &format!("dotenv/{i}"), v);
    }
    fields.finish()?;
    let refs: Vec<(String, &str)> = pairs
        .iter()
        .enumerate()
        .map(|(i, (_, v))| (format!("dotenv/{i}"), v.as_str()))
        .collect();
    check_group_references(state, caller, &o, &refs).await?;
    let existing = db::list_variables(&state.pool, o.owner).await?;
    if existing.len() + pairs.len() > MAX_VARIABLES + existing.len().min(pairs.len()) {
        return Err(CoreError::Conflict(format!(
            "Add up to {MAX_VARIABLES} variables per {}.",
            o.label
        ))
        .into());
    }
    let mut pending = Vec::new();
    let mut plan = Vec::new();
    for (name, value) in &pairs {
        let current = existing.iter().find(|v| v.name == *name);
        if current.is_some() && !req.overwrite {
            continue;
        }
        let id = current.map_or_else(VariableId::generate, |c| c.id);
        let secret = current.map_or(req.secret, |c| c.secret || req.secret);
        pending.push((
            id,
            Some(vars::VarDef {
                name: name.clone(),
                value: value.clone(),
                secret,
                build: req.build,
                runtime: req.runtime,
                revision: Uuid::now_v7(),
                author: caller.user_id().map(|u| u.as_uuid()),
            }),
            name.clone(),
        ));
        plan.push((id, current.cloned(), name.clone(), value.clone(), secret));
    }
    let pending_fields: Vec<String> = pending
        .iter()
        .map(|(_, _, n)| {
            pairs
                .iter()
                .position(|(k, _)| k == n)
                .map_or_else(|| "dotenv".to_owned(), |i| format!("dotenv/{i}"))
        })
        .collect();
    check_resource_references(state, caller, &o, &pending, &pending_fields).await?;
    let mut warnings = check_resolution(state, &o, &pending).await?;
    for (_, def, _) in &pending {
        if let Some(d) = def {
            warnings.extend(short_secret_warning(&d.name, d.secret, &d.value));
        }
    }
    let any_secret = pending
        .iter()
        .any(|(_, def, _)| def.as_ref().is_some_and(|d| d.secret));
    warnings.extend(attached_secret_warning(state, &o, any_secret).await?);
    let mut m = Mutation::begin(&state.pool, caller).await?;
    let mut written = Vec::new();
    let mut entries = Vec::new();
    for (id, current, name, value, secret) in plan {
        let sealed;
        let stored = if secret {
            sealed = state
                .keyring
                .encrypt(&variable_context(o.org, id), value.as_bytes())
                .await
                .map_err(|e| ApiError::from(CoreError::from(e)))?;
            StoredValue::Sealed(&sealed)
        } else {
            StoredValue::Plain(&value)
        };
        let w = write_of(&name, stored, req.build, req.runtime, caller);
        let (v, action, old) = match &current {
            Some(c) => {
                let old = if c.secret { None } else { c.value.clone() };
                (
                    db::update_variable(m.conn(), id, &w)
                        .await?
                        .ok_or_else(|| not_found("variable", id))?,
                    "update",
                    old,
                )
            }
            None => (
                db::insert_variable(m.conn(), id, o.org, o.owner, &w)
                    .await
                    .map_err(|e| conflict_on_unique(e, "variable", &name))?,
                "create",
                None,
            ),
        };
        record_change(
            m.conn(),
            caller,
            &o,
            &v,
            action,
            old.as_deref(),
            Some(&value),
        )
        .await?;
        if let Some(c) = current.as_ref().filter(|c| secret && !c.secret) {
            db::redact_variable_history(m.conn(), o.owner, &name).await?;
            redact_snapshots(
                m.conn(),
                &o,
                std::slice::from_ref(&name),
                c.value.as_deref(),
            )
            .await?;
        }
        entries.push(variable_audit(
            &format!("variable.{action}"),
            &o,
            &v,
            old.as_deref(),
            Some(&value),
        ));
        written.push(view(&v));
    }
    entries.push(
        AuditEntry::new("variable.import", o.audit.clone()).metadata(json!({
            "owner": o.label,
            "count": written.len(),
            "skipped": pairs.len() - written.len(),
        })),
    );
    m.commit_many(entries).await?;
    Ok(Json(VariableWriteResult {
        items: written,
        warnings,
    }))
}

/// Import a `.env` document.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    /// The document (`NAME=value` lines; quotes, `export` and comments
    /// accepted).
    pub dotenv: String,
    /// Store new variables as secrets (existing secrets stay secret).
    #[serde(default)]
    pub secret: bool,
    /// Build-time flag for the imported variables.
    #[serde(default)]
    pub build: bool,
    /// Runtime flag for the imported variables (default true).
    #[serde(default = "yes")]
    pub runtime: bool,
    /// Replace existing variables with the same name (default: skip them).
    #[serde(default)]
    pub overwrite: bool,
}

/// Export options.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportQuery {
    /// Include secret values (`env:read_secret`; audited). Otherwise
    /// secrets are exported as `NAME=` with a `# secret` comment.
    #[serde(default)]
    pub reveal: bool,
}

/// An exported `.env` document.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportResult {
    /// The document.
    pub dotenv: String,
    /// Whether secret values are included.
    pub secrets_included: bool,
}

async fn export_impl(
    state: &AppState,
    caller: &Caller,
    o: Owner,
    q: ExportQuery,
) -> Result<Json<ExportResult>, ApiError> {
    caller.authorize(Permission::EnvRead, &o.target)?;
    if q.reveal {
        caller.authorize(Permission::EnvReadSecret, &o.target)?;
    }
    let list = db::list_variables(&state.pool, o.owner).await?;
    let mut out = String::new();
    let mut revealed = Vec::new();
    for v in &list {
        if v.secret && !q.reveal {
            out.push_str(&format!(
                "# {} is secret (export with reveal=true)\n{}=\n",
                v.name, v.name
            ));
            continue;
        }
        let value = variable_value(&state.keyring, v).await?;
        if v.secret {
            revealed.push(v.name.clone());
        }
        out.push_str(&dotenv::format_line(&v.name, &value));
        out.push('\n');
    }
    if !revealed.is_empty() {
        audit::record_secret_read(
            &state.pool,
            caller,
            o.audit.clone(),
            &format!("export:{}", revealed.join(",")),
        )
        .await?;
    }
    Ok(Json(ExportResult {
        dotenv: out,
        secrets_included: q.reveal,
    }))
}

/// History paging.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HistoryQuery {
    /// Entries before this ID.
    #[serde(default)]
    pub before: Option<i64>,
    /// Page size (1–200, default 50).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// One change.
#[derive(Debug, Serialize, ToSchema)]
pub struct VariableChangeView {
    /// Sequence.
    pub id: i64,
    /// Variable name.
    pub name: String,
    /// `create`, `update`, `delete`.
    pub action: String,
    /// Secret (values then omitted).
    pub secret: bool,
    /// Value before (non-secrets).
    pub old_value: Option<String>,
    /// Value after (non-secrets).
    pub new_value: Option<String>,
    /// Flags after the change.
    pub flags: serde_json::Value,
    /// Who.
    pub actor_user_id: Option<Uuid>,
    /// Who (label).
    pub actor_label: String,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// A page of changes.
#[derive(Debug, Serialize, ToSchema)]
pub struct VariableHistory {
    /// Newest first.
    pub items: Vec<VariableChangeView>,
}

async fn history_impl(
    state: &AppState,
    caller: &Caller,
    o: Owner,
    q: HistoryQuery,
) -> Result<Json<VariableHistory>, ApiError> {
    caller.authorize(Permission::EnvRead, &o.target)?;
    let rows = db::variable_history(
        &state.pool,
        o.owner,
        q.before,
        q.limit.unwrap_or(50).clamp(1, 200),
    )
    .await?;
    Ok(Json(VariableHistory {
        items: rows
            .into_iter()
            .map(|c| VariableChangeView {
                id: c.id,
                name: c.name,
                action: c.action,
                secret: c.secret,
                old_value: c.old_value,
                new_value: c.new_value,
                flags: c.changes,
                actor_user_id: c.actor_user_id.map(|u| u.as_uuid()),
                actor_label: c.actor_label,
                at: c.at,
            })
            .collect(),
    }))
}

macro_rules! owner_endpoints {
    ($tag:literal, $owner_fn:ident, $path:literal, $param:tt, $desc:literal,
     $list:ident, $list_op:literal, $create:ident, $create_op:literal,
     $import:ident, $import_op:literal, $export:ident, $export_op:literal,
     $history:ident, $history_op:literal) => {
        #[doc = concat!("Lists the variables of ", $desc, " (`env:read`; secret values masked).")]
        #[utoipa::path(
            get, path = concat!($path, "/variables"), tag = $tag, operation_id = $list_op,
            params(($param = Uuid, Path, description = $desc)),
            responses(
                (status = 200, description = "Variables.", body = VariableList),
                (status = 403, description = "Missing env:read.", body = Problem, content_type = "application/problem+json"),
                (status = 404, description = "Not found (or no access).", body = Problem, content_type = "application/problem+json"),
            ),
        )]
        pub async fn $list(
            State(state): State<AppState>,
            caller: Caller,
            ApiPath(id): ApiPath<Uuid>,
        ) -> Result<Json<VariableList>, ApiError> {
            let o = $owner_fn(&state, &caller, id).await?;
            list_impl(&state, &caller, o).await
        }

        #[doc = concat!("Creates a variable of ", $desc, " (`env:write`). Reference cycles are refused; references to variables that do not exist yet are reported as warnings.")]
        #[utoipa::path(
            post, path = concat!($path, "/variables"), tag = $tag, operation_id = $create_op,
            params(($param = Uuid, Path, description = $desc)),
            request_body = CreateVariableRequest,
            responses(
                (status = 201, description = "Created.", body = VariableWriteResult),
                (status = 403, description = "Missing env:write.", body = Problem, content_type = "application/problem+json"),
                (status = 409, description = "The name exists.", body = Problem, content_type = "application/problem+json"),
                (status = 422, description = "Invalid input or a reference cycle.", body = Problem, content_type = "application/problem+json"),
            ),
        )]
        pub async fn $create(
            State(state): State<AppState>,
            caller: Caller,
            ApiPath(id): ApiPath<Uuid>,
            ApiJson(req): ApiJson<CreateVariableRequest>,
        ) -> Result<(StatusCode, Json<VariableWriteResult>), ApiError> {
            let o = $owner_fn(&state, &caller, id).await?;
            create_impl(&state, &caller, o, req).await
        }

        #[doc = concat!("Imports a `.env` document into ", $desc, " (`env:write`).")]
        #[utoipa::path(
            post, path = concat!($path, "/variables/import"), tag = $tag, operation_id = $import_op,
            params(($param = Uuid, Path, description = $desc)),
            request_body = ImportRequest,
            responses(
                (status = 200, description = "Imported.", body = VariableWriteResult),
                (status = 403, description = "Missing env:write.", body = Problem, content_type = "application/problem+json"),
                (status = 422, description = "Invalid document or a reference cycle.", body = Problem, content_type = "application/problem+json"),
            ),
        )]
        pub async fn $import(
            State(state): State<AppState>,
            caller: Caller,
            ApiPath(id): ApiPath<Uuid>,
            ApiJson(req): ApiJson<ImportRequest>,
        ) -> Result<Json<VariableWriteResult>, ApiError> {
            let o = $owner_fn(&state, &caller, id).await?;
            import_impl(&state, &caller, o, req).await
        }

        #[doc = concat!("Exports ", $desc, " as `.env` (`env:read`; secret values only with `reveal=true` and `env:read_secret`, audited).")]
        #[utoipa::path(
            get, path = concat!($path, "/variables/export"), tag = $tag, operation_id = $export_op,
            params(($param = Uuid, Path, description = $desc), ExportQuery),
            responses(
                (status = 200, description = "The document.", body = ExportResult),
                (status = 403, description = "Missing env:read (or env:read_secret with reveal).", body = Problem, content_type = "application/problem+json"),
            ),
        )]
        pub async fn $export(
            State(state): State<AppState>,
            caller: Caller,
            ApiPath(id): ApiPath<Uuid>,
            ApiQuery(q): ApiQuery<ExportQuery>,
        ) -> Result<Json<ExportResult>, ApiError> {
            let o = $owner_fn(&state, &caller, id).await?;
            export_impl(&state, &caller, o, q).await
        }

        #[doc = concat!("Change history of ", $desc, "'s variables (`env:read`; secret values never recorded).")]
        #[utoipa::path(
            get, path = concat!($path, "/variables/history"), tag = $tag, operation_id = $history_op,
            params(($param = Uuid, Path, description = $desc), HistoryQuery),
            responses(
                (status = 200, description = "Changes.", body = VariableHistory),
                (status = 403, description = "Missing env:read.", body = Problem, content_type = "application/problem+json"),
            ),
        )]
        pub async fn $history(
            State(state): State<AppState>,
            caller: Caller,
            ApiPath(id): ApiPath<Uuid>,
            ApiQuery(q): ApiQuery<HistoryQuery>,
        ) -> Result<Json<VariableHistory>, ApiError> {
            let o = $owner_fn(&state, &caller, id).await?;
            history_impl(&state, &caller, o, q).await
        }
    };
}

owner_endpoints!(
    "variables",
    env_owner,
    "/api/v1/environments/{environment_id}",
    "environment_id",
    "an environment",
    list_environment_variables,
    "listEnvironmentVariables",
    create_environment_variable,
    "createEnvironmentVariable",
    import_environment_variables,
    "importEnvironmentVariables",
    export_environment_variables,
    "exportEnvironmentVariables",
    environment_variable_history,
    "environmentVariableHistory"
);
owner_endpoints!(
    "variables",
    resource_owner,
    "/api/v1/resources/{resource_id}",
    "resource_id",
    "a resource",
    list_resource_variables,
    "listResourceVariables",
    create_resource_variable,
    "createResourceVariable",
    import_resource_variables,
    "importResourceVariables",
    export_resource_variables,
    "exportResourceVariables",
    resource_variable_history,
    "resourceVariableHistory"
);
owner_endpoints!(
    "variables",
    group_owner,
    "/api/v1/variable-groups/{group_id}",
    "group_id",
    "a shared variable group",
    list_group_variables,
    "listGroupVariables",
    create_group_variable,
    "createGroupVariable",
    import_group_variables,
    "importGroupVariables",
    export_group_variables,
    "exportGroupVariables",
    group_variable_history,
    "groupVariableHistory"
);

async fn owner_of(state: &AppState, caller: &Caller, v: &Variable) -> Result<Owner, ApiError> {
    match v.owner()? {
        VarOwner::Environment(e) => env_owner(state, caller, e.as_uuid()).await,
        VarOwner::Resource(r) => resource_owner(state, caller, r.as_uuid()).await,
        VarOwner::Group(g) => group_owner(state, caller, g.as_uuid()).await,
    }
}

async fn load_variable(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<(Variable, Owner), ApiError> {
    let v = db::get_variable(&state.pool, VariableId::from_uuid(id))
        .await?
        .ok_or_else(|| not_found("variable", id))?;
    let o = owner_of(state, caller, &v).await?;
    Ok((v, o))
}

/// Change a variable (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateVariableRequest {
    /// New name.
    #[serde(default)]
    pub name: Option<String>,
    /// New value (required when turning a secret into a non-secret).
    #[serde(default)]
    pub value: Option<String>,
    /// Secret flag.
    #[serde(default)]
    pub secret: Option<bool>,
    /// Build-time flag.
    #[serde(default)]
    pub build: Option<bool>,
    /// Runtime flag.
    #[serde(default)]
    pub runtime: Option<bool>,
}

/// Updates a variable (`env:write`; a new revision, recorded in history).
#[utoipa::path(
    patch, path = "/api/v1/variables/{variable_id}", tag = "variables", operation_id = "updateVariable",
    params(("variable_id" = Uuid, Path, description = "Variable ID")),
    request_body = UpdateVariableRequest,
    responses(
        (status = 200, description = "Updated.", body = VariableWriteResult),
        (status = 403, description = "Missing env:write.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The new name exists.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input or a reference cycle.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_variable(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(variable_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateVariableRequest>,
) -> Result<Json<VariableWriteResult>, ApiError> {
    let (v, o) = load_variable(&state, &caller, variable_id).await?;
    caller.authorize(Permission::EnvWrite, &o.target)?;
    let mut fields = Fields::default();
    let name = fields.check(
        "name",
        EnvVarName::parse_user(req.name.as_deref().unwrap_or(&v.name)),
    );
    let secret = req.secret.unwrap_or(v.secret);
    if v.secret && !secret && req.value.is_none() {
        fields.push(
            "value",
            "required",
            "Enter the value again to stop treating it as secret.",
        );
    }
    if let Some(val) = &req.value {
        check_value(&mut fields, "value", val);
    }
    fields.finish()?;
    if let Some(val) = &req.value {
        check_group_references(&state, &caller, &o, &[("value".to_owned(), val.as_str())]).await?;
    }
    let Some(name) = name else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let current = variable_value(&state.keyring, &v).await?;
    let value: Zeroizing<String> = match &req.value {
        Some(x) => Zeroizing::new(x.clone()),
        None => current.clone(),
    };
    let build = req.build.unwrap_or(v.build);
    let runtime = req.runtime.unwrap_or(v.runtime);
    // The writer becomes the definition's author (whose access deploys
    // resolve its references with), so check even when only flags change.
    let pending = [(
        v.id,
        Some(vars::VarDef {
            name: name.as_str().to_owned(),
            value: value.as_str().to_owned(),
            secret,
            build,
            runtime,
            revision: Uuid::now_v7(),
            author: caller.user_id().map(|u| u.as_uuid()),
        }),
        v.name.clone(),
    )];
    check_resource_references(&state, &caller, &o, &pending, &["value".to_owned()]).await?;
    let mut warnings = check_resolution(&state, &o, &pending).await?;
    warnings.extend(short_secret_warning(name.as_str(), secret, &value));
    warnings.extend(attached_secret_warning(&state, &o, secret && !v.secret).await?);
    let sealed;
    let stored = if secret {
        sealed = state
            .keyring
            .encrypt(&variable_context(o.org, v.id), value.as_bytes())
            .await
            .map_err(|e| ApiError::from(CoreError::from(e)))?;
        StoredValue::Sealed(&sealed)
    } else {
        StoredValue::Plain(&value)
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let updated = db::update_variable(
        m.conn(),
        v.id,
        &write_of(name.as_str(), stored, build, runtime, &caller),
    )
    .await
    .map_err(|e| conflict_on_unique(e, "variable", name.as_str()))?
    .ok_or_else(|| not_found("variable", v.id))?;
    let was_secret = v.secret || secret;
    let (old, new) = if was_secret {
        (None, None)
    } else {
        (Some(current.as_str()), Some(value.as_str()))
    };
    let marked = Variable {
        secret: was_secret,
        ..updated.clone()
    };
    record_change(m.conn(), &caller, &o, &marked, "update", old, new).await?;
    if secret && !v.secret {
        db::redact_variable_history(m.conn(), o.owner, &v.name).await?;
        db::redact_variable_history(m.conn(), o.owner, &updated.name).await?;
        redact_snapshots(
            m.conn(),
            &o,
            &[v.name.clone(), updated.name.clone()],
            Some(current.as_str()),
        )
        .await?;
    }
    m.commit(variable_audit(
        "variable.update",
        &o,
        &marked,
        old.or(Some("")),
        new.or(Some("")),
    ))
    .await?;
    Ok(Json(VariableWriteResult {
        items: vec![view(&updated)],
        warnings,
    }))
}

/// A variable became secret: its old plaintext value leaves the stored
/// deployment snapshots of every resource it resolves for (and of
/// variables that embedded it), like it leaves the variable history.
async fn redact_snapshots(
    conn: &mut sqlx::PgConnection,
    o: &Owner,
    names: &[String],
    old_value: Option<&str>,
) -> Result<(), ApiError> {
    let environments: Vec<Uuid> = o.environments.iter().map(|e| e.as_uuid()).collect();
    db::redact_snapshot_values(conn, &environments, names, old_value).await?;
    Ok(())
}

/// Deletes a variable (`env:write`).
#[utoipa::path(
    delete, path = "/api/v1/variables/{variable_id}", tag = "variables", operation_id = "deleteVariable",
    params(("variable_id" = Uuid, Path, description = "Variable ID")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, description = "Missing env:write.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Other variables would form a reference cycle.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_variable(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(variable_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (v, o) = load_variable(&state, &caller, variable_id).await?;
    caller.authorize(Permission::EnvWrite, &o.target)?;
    let old = if v.secret { None } else { v.value.clone() };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::delete_variable(m.conn(), v.id).await?;
    record_change(m.conn(), &caller, &o, &v, "delete", old.as_deref(), None).await?;
    m.commit(variable_audit(
        "variable.delete",
        &o,
        &v,
        old.as_deref().or(Some("")),
        None,
    ))
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A revealed secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct RevealedVariable {
    /// ID.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// Value.
    pub value: String,
}

/// Reveals a variable's value (`env:read_secret` for secrets; every reveal
/// is recorded in the audit log).
#[utoipa::path(
    post, path = "/api/v1/variables/{variable_id}/reveal", tag = "variables", operation_id = "revealVariable",
    params(("variable_id" = Uuid, Path, description = "Variable ID")),
    responses(
        (status = 200, description = "The value.", body = RevealedVariable),
        (status = 403, description = "Missing env:read_secret.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reveal_variable(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(variable_id): ApiPath<Uuid>,
) -> Result<Json<RevealedVariable>, ApiError> {
    let (v, o) = load_variable(&state, &caller, variable_id).await?;
    caller.authorize(Permission::EnvRead, &o.target)?;
    if v.secret {
        caller.authorize(Permission::EnvReadSecret, &o.target)?;
    }
    let value = variable_value(&state.keyring, &v).await?;
    if v.secret {
        audit::record_secret_read(
            &state.pool,
            &caller,
            o.audit.clone(),
            &format!("variable:{}", v.name),
        )
        .await?;
    } else {
        Mutation::begin(&state.pool, &caller)
            .await?
            .commit(
                AuditEntry::new("variable.reveal", o.audit.clone())
                    .metadata(json!({"variable": v.name})),
            )
            .await?;
    }
    Ok(Json(RevealedVariable {
        id: v.id.as_uuid(),
        name: v.name.clone(),
        value: value.as_str().to_owned(),
    }))
}

/// An effective variable of a resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResolvedVariableView {
    /// Name.
    pub name: String,
    /// Final value (`null` for secrets and for values derived from secrets).
    pub value: Option<String>,
    /// Secret (itself or through a reference).
    pub secret: bool,
    /// Build-time.
    pub build: bool,
    /// Runtime.
    pub runtime: bool,
    /// Where the winning definition lives.
    pub source: vars::VarSource,
}

/// The effective variables of a resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResolvedVariables {
    /// Variables that resolve.
    pub items: Vec<ResolvedVariableView>,
    /// Problems (cycles, unknown references) that would fail a deploy.
    pub errors: Vec<ResolveProblem>,
}

/// A variable that does not resolve.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResolveProblem {
    /// `variables/<NAME>`.
    pub field: String,
    /// `reference_cycle`, `reference_unknown`, `reference_invalid`,
    /// `reference_too_large`.
    pub code: String,
    /// What is wrong (names the chain for cycles).
    pub message: String,
}

/// The variables a deploy would inject into a resource, with their source
/// (`env:read`; secrets masked).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/variables/resolved", tag = "variables", operation_id = "resolvedResourceVariables",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Effective variables.", body = ResolvedVariables),
        (status = 403, description = "Missing env:read.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn resolved_variables(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<ResolvedVariables>, ApiError> {
    let r = load_resource(&state, &caller, ResourceId::from_uuid(resource_id), false).await?;
    caller.authorize(Permission::EnvRead, &resource_target(&r))?;
    let project = tenancy::get_project(&state.pool, r.project_id)
        .await?
        .ok_or_else(|| not_found("project", r.project_id))?;
    let env = tenancy::get_environment(&state.pool, r.environment_id)
        .await?
        .ok_or_else(|| not_found("environment", r.environment_id))?;
    let mut loaded = snapshot::load_scope(&state, &project, &env).await?;
    snapshot::apply_ref_policy(&state, &mut loaded, Some(&caller.actor)).await?;
    let (list, errs) = vars::resolve_partial(&loaded.scope, &r.slug);
    Ok(Json(ResolvedVariables {
        items: list
            .into_iter()
            .map(|v| ResolvedVariableView {
                value: (!v.secret).then_some(v.value.clone()),
                name: v.name.clone(),
                secret: v.secret,
                build: v.build,
                runtime: v.runtime,
                source: v.source.clone(),
            })
            .collect(),
        errors: snapshot::resolve_errors(&errs)
            .into_iter()
            .map(|e| ResolveProblem {
                field: e.field,
                code: e.code,
                message: e.message,
            })
            .collect(),
    }))
}

// ------------------------------------------------------------------ groups

/// A shared variable group.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = VariableGroup)]
pub struct GroupView {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Project (`null`: org-level).
    pub project_id: Option<Uuid>,
    /// Slug (`${{ shared.<slug>.NAME }}`; a project group shadows an org
    /// group with the same slug).
    pub slug: String,
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

fn group_view(g: &VariableGroup) -> GroupView {
    GroupView {
        id: g.id.as_uuid(),
        org_id: g.org_id.as_uuid(),
        project_id: g.project_id.map(|p| p.as_uuid()),
        slug: g.slug.clone(),
        name: g.name.clone(),
        description: g.description.clone(),
        created_at: g.created_at,
        updated_at: g.updated_at,
    }
}

/// Groups.
#[derive(Debug, Serialize, ToSchema)]
pub struct GroupList {
    /// Org-level first, then by project.
    pub items: Vec<GroupView>,
}

/// Lists the org's variable groups the caller can see (`env:read` at the
/// group's level).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/variable-groups", tag = "variables", operation_id = "listVariableGroups",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Groups.", body = GroupList),
        (status = 404, description = "No such org.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_groups(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<GroupList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let items = db::list_groups(&state.pool, org.id)
        .await?
        .iter()
        .filter(|g| {
            kubeify_core::authz::authorize(&caller.actor, Permission::EnvRead, &group_target(g))
                .is_ok()
        })
        .map(group_view)
        .collect();
    Ok(Json(GroupList { items }))
}

/// Create a group.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateGroupRequest {
    /// Name.
    pub name: String,
    /// Slug (derived from the name when omitted).
    #[serde(default)]
    pub slug: Option<String>,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Project for a project-level group (omit for org-level).
    #[serde(default)]
    pub project_id: Option<Uuid>,
}

/// Creates a shared group (`env:write` at the org, or at the project for a
/// project-level group).
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/variable-groups", tag = "variables", operation_id = "createVariableGroup",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = CreateGroupRequest,
    responses(
        (status = 201, description = "Created.", body = GroupView),
        (status = 403, description = "Missing env:write.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken at that level.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_group(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateGroupRequest>,
) -> Result<(StatusCode, Json<GroupView>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let project = match req.project_id {
        Some(p) => {
            let p = load_project(&state, &caller, ProjectId::from_uuid(p), false).await?;
            if p.org_id != org.id {
                return Err(not_found("project", p.id));
            }
            Some(p)
        }
        None => None,
    };
    let target = match &project {
        Some(p) => Target::Project {
            org_id: org.id,
            project_id: p.id,
        },
        None => Target::Org { org_id: org.id },
    };
    caller.authorize(Permission::EnvWrite, &target)?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(&mut fields, &req.name, req.slug.as_deref());
    let description = check_description(&mut fields, "description", &req.description);
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let g = db::insert_group(
        m.conn(),
        VariableGroupId::generate(),
        org.id,
        project.as_ref().map(|p| p.id),
        slug.as_str(),
        name.as_str(),
        &description,
    )
    .await
    .map_err(|e| conflict_on_unique(e, "variable group", slug.as_str()))?;
    let v = group_view(&g);
    m.commit(
        AuditEntry::new("variable_group.create", group_audit(&g)).diff::<(), _>(None, Some(&v)),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(v)))
}

/// Fetches a group (`env:read`).
#[utoipa::path(
    get, path = "/api/v1/variable-groups/{group_id}", tag = "variables", operation_id = "getVariableGroup",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    responses(
        (status = 200, description = "The group.", body = GroupView),
        (status = 404, description = "No such group (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_group(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(group_id): ApiPath<Uuid>,
) -> Result<Json<GroupView>, ApiError> {
    let g = load_group(&state, &caller, group_id).await?;
    caller.authorize(Permission::EnvRead, &group_target(&g))?;
    Ok(Json(group_view(&g)))
}

/// Change a group.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroupRequest {
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// Slug (references `${{ shared.<old>.X }}` must be updated by hand).
    #[serde(default)]
    pub slug: Option<String>,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
}

/// Updates a group (`env:write`).
#[utoipa::path(
    patch, path = "/api/v1/variable-groups/{group_id}", tag = "variables", operation_id = "updateVariableGroup",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    request_body = UpdateGroupRequest,
    responses(
        (status = 200, description = "Updated.", body = GroupView),
        (status = 403, description = "Missing env:write.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_group(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(group_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateGroupRequest>,
) -> Result<Json<GroupView>, ApiError> {
    let g = load_group(&state, &caller, group_id).await?;
    caller.authorize(Permission::EnvWrite, &group_target(&g))?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(
        &mut fields,
        req.name.as_deref().unwrap_or(&g.name),
        Some(req.slug.as_deref().unwrap_or(&g.slug)),
    );
    let description = check_description(
        &mut fields,
        "description",
        req.description.as_deref().unwrap_or(&g.description),
    );
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let before = group_view(&g);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let u = db::update_group(m.conn(), g.id, slug.as_str(), name.as_str(), &description)
        .await
        .map_err(|e| conflict_on_unique(e, "variable group", slug.as_str()))?
        .ok_or_else(|| not_found("variable group", g.id))?;
    let after = group_view(&u);
    m.commit(
        AuditEntry::new("variable_group.update", group_audit(&u)).diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

/// Deletes a group, its variables and its attachments (`env:write`; type
/// its slug).
#[utoipa::path(
    delete, path = "/api/v1/variable-groups/{group_id}", tag = "variables", operation_id = "deleteVariableGroup",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    request_body = super::common::ConfirmRequest,
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, description = "Missing env:write.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_group(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(group_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<super::common::ConfirmRequest>,
) -> Result<StatusCode, ApiError> {
    let g = load_group(&state, &caller, group_id).await?;
    caller.authorize(Permission::EnvWrite, &group_target(&g))?;
    super::common::check_confirm(&req.confirm, &g.slug)?;
    let attached = db::group_resources(&state.pool, g.id).await?.len();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::delete_group(m.conn(), g.id).await?;
    m.commit(
        AuditEntry::new("variable_group.delete", group_audit(&g))
            .metadata(json!({"detached_from_resources": attached})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The groups attached to a resource.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachGroupsRequest {
    /// Groups in order (later ones win on name clashes; the resource's own
    /// variables win over all).
    pub group_ids: Vec<Uuid>,
}

/// Attached groups.
#[derive(Debug, Serialize, ToSchema)]
pub struct AttachedGroups {
    /// In order.
    pub items: Vec<GroupView>,
}

/// Groups attached to a resource (`env:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/variable-groups", tag = "variables", operation_id = "listAttachedGroups",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Attached groups.", body = AttachedGroups),
        (status = 403, description = "Missing env:read.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn attached_groups(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<AttachedGroups>, ApiError> {
    let r = load_resource(&state, &caller, ResourceId::from_uuid(resource_id), false).await?;
    caller.authorize(Permission::EnvRead, &resource_target(&r))?;
    let items = db::resource_groups(&state.pool, r.id)
        .await?
        .iter()
        .map(group_view)
        .collect();
    Ok(Json(AttachedGroups { items }))
}

/// Sets the groups attached to a resource (`env:write` on the resource and
/// `env:read` on each group). Groups must be org-level or belong to the
/// resource's project and must not be shadowed by a project group with the
/// same slug.
#[utoipa::path(
    put, path = "/api/v1/resources/{resource_id}/variable-groups", tag = "variables", operation_id = "setAttachedGroups",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = AttachGroupsRequest,
    responses(
        (status = 200, description = "Attached.", body = AttachedGroups),
        (status = 403, description = "Missing env:write.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "A group cannot be attached here, or a reference cycle.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_attached_groups(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<AttachGroupsRequest>,
) -> Result<Json<AttachedGroups>, ApiError> {
    let r = load_resource(&state, &caller, ResourceId::from_uuid(resource_id), false).await?;
    caller.authorize(Permission::EnvWrite, &resource_target(&r))?;
    let all = db::list_groups(&state.pool, r.org_id).await?;
    let attached: BTreeSet<VariableGroupId> = db::resource_groups(&state.pool, r.id)
        .await?
        .iter()
        .map(|g| g.id)
        .collect();
    let mut fields = Fields::default();
    let mut chosen = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, id) in req.group_ids.iter().enumerate() {
        let field = format!("group_ids/{i}");
        let Some(g) = all.iter().find(|g| g.id.as_uuid() == *id) else {
            fields.push(
                &field,
                "group_unknown",
                "Choose a group in this organization.",
            );
            continue;
        };
        if !seen.insert(g.id) {
            fields.push(&field, "duplicate", "Remove the duplicate entry.");
        }
        if g.project_id.is_some_and(|p| p != r.project_id) {
            fields.push(
                &field,
                "group_other_project",
                "Choose a group in this project.",
            );
        }
        if g.project_id.is_none()
            && all
                .iter()
                .any(|o| o.project_id == Some(r.project_id) && o.slug == g.slug)
        {
            fields.push(
                &field,
                "group_shadowed",
                format!(
                    "A project group already uses the short name “{}” and takes priority over this organization group.",
                    g.slug
                ),
            );
        }
        if kubeify_core::authz::authorize(&caller.actor, Permission::EnvRead, &group_target(g))
            .is_err()
        {
            fields.push(&field, "group_forbidden", "You can’t view this group.");
        } else if !attached.contains(&g.id)
            && kubeify_core::authz::authorize(
                &caller.actor,
                Permission::EnvReadSecret,
                &group_target(g),
            )
            .is_err()
            && db::list_variables(&state.pool, VarOwner::Group(g.id))
                .await?
                .iter()
                .any(|v| v.secret)
        {
            // Attaching hands every variable of the group to the resource
            // (and to whoever controls it): a group with secrets needs
            // `env:read_secret` on it. Groups already attached stay.
            fields.push(
                &field,
                "group_forbidden",
                "This group contains secrets you can’t view.",
            );
        }
        chosen.push(g.clone());
    }
    if req.group_ids.len() > 32 {
        fields.push("group_ids", "too_many", "Choose up to 32 groups.");
    }
    fields.finish()?;
    // Cycle check with the new attachments.
    let project = tenancy::get_project(&state.pool, r.project_id)
        .await?
        .ok_or_else(|| not_found("project", r.project_id))?;
    let env = tenancy::get_environment(&state.pool, r.environment_id)
        .await?
        .ok_or_else(|| not_found("environment", r.environment_id))?;
    let mut loaded = snapshot::load_scope(&state, &project, &env).await?;
    if let Some(rv) = loaded.scope.resources.get_mut(&r.slug) {
        rv.groups = chosen.iter().map(|g| g.slug.clone()).collect();
    }
    let errors: Vec<kubeify_core::FieldError> = vars::check_scope(&loaded.scope)
        .into_iter()
        .filter(|(_, e)| {
            !matches!(
                e,
                vars::ResolveError::Unknown { .. } | vars::ResolveError::NotAttached { .. }
            )
        })
        .map(|(res, e)| kubeify_core::FieldError {
            field: format!("variables/{}", e.variable()),
            code: e.code().to_owned(),
            message: format!("in {res}: {e}"),
        })
        .collect();
    if !errors.is_empty() {
        return Err(CoreError::InvalidInput(errors).into());
    }
    let before: Vec<String> = db::resource_groups(&state.pool, r.id)
        .await?
        .iter()
        .map(|g| g.slug.clone())
        .collect();
    let ids: Vec<VariableGroupId> = chosen.iter().map(|g| g.id).collect();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_resource_groups(m.conn(), r.id, &ids).await?;
    let after: Vec<String> = chosen.iter().map(|g| g.slug.clone()).collect();
    m.commit(
        AuditEntry::new(
            "resource.variable_groups",
            crate::deploy::ops::resource_audit(&r),
        )
        .diff(
            Some(&json!({"groups": before})),
            Some(&json!({"groups": after})),
        ),
    )
    .await?;
    Ok(Json(AttachedGroups {
        items: chosen.iter().map(group_view).collect(),
    }))
}
