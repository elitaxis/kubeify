//! Read-only projections for the assistant. Each tool calls the dashboard's
//! own API handler (or the authorization helper it uses) with the caller's
//! live grants, then keeps an allow-list of fields: never variable values,
//! file contents, commands, labels of containers, request headers,
//! credentials, keys or tokens. Tool arguments are untrusted, including IDs,
//! names, limits and any proposed operation.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use kubeify_core::authz::{self, Actor, Permission, Target};
use kubeify_core::ops::logs::{Secrets, scrub_all};
use kubeify_core::{OrgId, ProjectId, ResourceId, ServerId};
use kubeify_db::{attention as attention_db, deploy as deploy_db, tenancy};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{ChatAction, ChatOperation};
use crate::actor::Caller;
use crate::api::attention::{AttentionKind, AttentionSection};
use crate::api::{
    attention, backups, certs, deployments, hostmaint, logs, projects, resources, routing, servers,
};
use crate::error::{ApiError, ApiPath, ApiQuery};
use crate::state::AppState;

/// Most log lines a log tool returns.
const MAX_LOG_LINES: usize = 200;
/// Most bytes of log text a log tool returns.
const MAX_LOG_BYTES: usize = 14 * 1024;
/// Longest log line kept.
const MAX_LOG_LINE: usize = 500;
/// Most items of any list.
const MAX_ITEMS: usize = 100;

/// One permission at one target that some tool result needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Grant {
    target: Target,
    permission: Permission,
}

/// A scope as stored. Releases up to 1.4.4 know only `resources` and
/// `servers` (and write back only those), and their check cannot express a
/// log, backup or visibility requirement (even `servers` would let anyone
/// with `server:read` in *some* org through). So whenever a scope needs more
/// than resources and the pool, [`sealed`] is added to `resources`: a target
/// in no organization, which an older binary can never authorize, so it
/// refuses the thread to everyone (and so never writes it back). This
/// release removes it before checking. `pool` is the real pool requirement.
#[derive(Serialize, Deserialize)]
struct Stored {
    resources: HashSet<Target>,
    servers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pool: Option<bool>,
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    visible: HashSet<Target>,
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    grants: HashSet<Grant>,
}

/// The reserved target that keeps older binaries out (see [`Stored`]).
fn sealed() -> Target {
    Target::Resource {
        org_id: OrgId::from_uuid(Uuid::nil()),
        project_id: ProjectId::from_uuid(Uuid::nil()),
        environment_id: kubeify_core::EnvironmentId::from_uuid(Uuid::nil()),
        resource_id: ResourceId::from_uuid(Uuid::max()),
    }
}

/// What a reader needs to see the *whole* conversation, including results
/// no longer in the model's context window and the stored tool traces.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(from = "Stored", into = "Stored")]
pub(super) struct ReadScope {
    /// `resource:read` on each (and visibility).
    resources: HashSet<Target>,
    /// Server pool read (`instance:servers` or an org-wide `server:read`).
    pool: bool,
    /// Visible to the reader (`project:read` at, above or inside it).
    visible: HashSet<Target>,
    /// Any other permission at a target (`log:read`, `backup:read`, ...);
    /// resource targets must also be visible, as the dashboard requires.
    grants: HashSet<Grant>,
    /// Sealed but without this release's fields: its requirements are
    /// unknown, so nobody may read it. (Older binaries cannot read a sealed
    /// scope, so they cannot write one back; this is a safety net.)
    closed: bool,
}

impl From<Stored> for ReadScope {
    fn from(mut s: Stored) -> Self {
        let sealed = s.resources.remove(&sealed());
        Self {
            resources: s.resources,
            // A scope from before this release: its `servers` is exact.
            pool: s.pool.unwrap_or(s.servers),
            visible: s.visible,
            grants: s.grants,
            closed: sealed && s.pool.is_none(),
        }
    }
}

impl From<ReadScope> for Stored {
    fn from(s: ReadScope) -> Self {
        let mut resources = s.resources;
        if s.closed || !s.visible.is_empty() || !s.grants.is_empty() {
            resources.insert(sealed());
        }
        Self {
            resources,
            servers: s.pool,
            // A closed scope stays closed: sealed and without `pool`.
            pool: (!s.closed).then_some(s.pool),
            visible: s.visible,
            grants: s.grants,
        }
    }
}

impl ReadScope {
    pub(super) fn parse(value: &Value) -> Result<Self, ApiError> {
        Self::deserialize(value).map_err(ApiError::internal)
    }

    pub(super) fn allowed(&self, actor: &Actor, org: OrgId) -> bool {
        !self.closed
            && actor.is_member_of(org)
            && (!self.pool || authz::authorize_pool_read(actor).is_ok())
            && self.resources.iter().all(|target| {
                target.org_id() == org && Self::satisfied(actor, target, Permission::ResourceRead)
            })
            && self
                .visible
                .iter()
                .all(|target| target.org_id() == org && authz::visible(actor, target))
            && self.grants.iter().all(|g| {
                g.target.org_id() == org && Self::satisfied(actor, &g.target, g.permission)
            })
    }

    /// Whether `actor` holds one recorded requirement: `permission` at
    /// `target`, and for a resource also its visibility (as the dashboard's
    /// resource pages require).
    pub(super) fn satisfied(actor: &Actor, target: &Target, permission: Permission) -> bool {
        (!matches!(target, Target::Resource { .. }) || authz::visible(actor, target))
            && authz::authorize(actor, permission, target).is_ok()
    }

    /// Records a requirement only if the caller meets it now; a tool skips
    /// what it could not record, so a later recheck cannot fail on it.
    fn need_if(&mut self, actor: &Actor, target: Target, permission: Permission) -> bool {
        let ok = Self::satisfied(actor, &target, permission);
        if ok {
            self.need(target, permission);
        }
        ok
    }

    fn need(&mut self, target: Target, permission: Permission) {
        if permission == Permission::ResourceRead && matches!(target, Target::Resource { .. }) {
            self.resources.insert(target);
        } else {
            self.grants.insert(Grant { target, permission });
        }
    }

    #[cfg(test)]
    pub(super) fn needs(&self) -> usize {
        self.resources.len() + self.visible.len() + self.grants.len() + usize::from(self.pool)
    }
}

fn function(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({"type":"function","function":{
        "name": name, "description": description,
        "parameters": {"type":"object","properties":properties,"required":required,"additionalProperties":false}
    }})
}

fn id_param(what: &str) -> Value {
    json!({"type":"string","description":format!("{what} ID (UUID) from an earlier tool result.")})
}

/// The tools offered to this caller. Every tool still re-checks access.
pub(super) fn definitions(actor: &Actor) -> Value {
    let lines = json!({"type":"integer","minimum":1,"maximum":MAX_LOG_LINES,"description":"Newest lines to return (default 100)."});
    let mut tools = vec![
        function(
            "list_projects",
            "List visible projects with their environments. Use list_resources for what runs in them.",
            json!({}),
            &[],
        ),
        function(
            "list_resources",
            "List up to 100 visible resources (apps, databases, services, crons, volumes) with project, environment, live state, latest deploy state and the operations the user may request. Filters are case-insensitive substrings.",
            json!({
                "name":{"type":"string","description":"Resource name filter."},
                "project":{"type":"string","description":"Project name filter."},
                "environment":{"type":"string","description":"Environment name filter."}
            }),
            &[],
        ),
        function(
            "get_resource",
            "Show one resource: source (image or repository), builder, replicas and each container's state, health, restarts, CPU and memory, published ports, public address, health check and current release. Never includes variable values or secrets.",
            json!({"resource_id": id_param("Resource")}),
            &["resource_id"],
        ),
        function(
            "list_deployments",
            "Recent deployments of a resource, newest first: number, trigger, state, commit, image, stages with timing, and the failure reason of failed ones.",
            json!({"resource_id": id_param("Resource"), "limit":{"type":"integer","minimum":1,"maximum":10,"description":"How many (default 5)."}}),
            &["resource_id"],
        ),
        function(
            "get_deployment_log",
            "The last lines of a deployment's build and rollout log (secret values already redacted). Needs log access.",
            json!({"deployment_id": id_param("Deployment"), "lines": lines}),
            &["deployment_id"],
        ),
        function(
            "get_resource_logs",
            "Recent container log lines of a resource, oldest to newest (secret values already redacted). Needs log access.",
            json!({
                "resource_id": id_param("Resource"),
                "lines": lines,
                "search":{"type":"string","description":"Case-insensitive text to find."},
                "level":{"type":"string","enum":["debug","info","warn","error"],"description":"Minimum level."},
                "stream":{"type":"string","enum":["stdout","stderr"]},
                "deployment_id":{"type":"string","description":"Only lines of this release."}
            }),
            &["resource_id"],
        ),
        function(
            "list_domains",
            "List visible domains with their resource, generated or custom kind, who can reach them (public or only the tailnet), URL and certificate state. With resource_id, only that resource's domains, also checking where DNS points.",
            json!({"resource_id": id_param("Resource")}),
            &[],
        ),
        function(
            "list_backups",
            "Backup schedules and recent backup runs (status, timing, size, error) of visible resources.",
            json!({"resource_id": id_param("Resource")}),
            &[],
        ),
        function(
            "list_attention",
            "What needs attention: failed or degraded resources, failed deploys, failed backups, certificate problems and, with server access, offline servers and pending host updates.",
            json!({}),
            &[],
        ),
        function(
            "propose_action",
            "Propose one requested operation for the user's confirmation. Does not execute it. Use list_resources first to identify the right ID.",
            json!({
                "resource_id":{"type":"string"},
                "operation":{"type":"string","enum":["deploy","restart","stop","start"]}
            }),
            &["resource_id", "operation"],
        ),
    ];
    if authz::authorize_pool_read(actor).is_ok() {
        tools.push(function(
            "list_servers",
            "List servers with status, purpose, OS, last heartbeat, CPU, memory and disk usage, and pending package, security and reboot updates.",
            json!({}),
            &[],
        ));
        tools.push(function(
            "get_server",
            "Show one server: status, host facts, latest metrics and disk, pending updates and the visible resources placed on it.",
            json!({"server_id": id_param("Server")}),
            &["server_id"],
        ));
    }
    Value::Array(tools)
}

// Restarting a stopped release would bypass the checks performed by start.
fn lifecycle_operations(desired_state: &str) -> &'static [ChatOperation] {
    use ChatOperation::{Restart, Start, Stop};
    if desired_state == "stopped" {
        &[Start]
    } else {
        &[Restart, Start, Stop]
    }
}

/// A tool that could not answer.
pub(super) enum Fail {
    /// Not found, not permitted or invalid arguments: told to the model.
    Refused(String),
    /// Something broke on our side.
    Error(ApiError),
}

impl From<ApiError> for Fail {
    fn from(e: ApiError) -> Self {
        let status = e.status();
        if status.is_client_error() {
            let detail = match status.as_u16() {
                422 | 400 => format!(
                    "Invalid argument: {}",
                    e.to_problem().detail.unwrap_or_default()
                ),
                409 => "Not available right now.".into(),
                _ => "Unknown or unavailable resource, or not permitted.".into(),
            };
            Self::Refused(detail)
        } else {
            Self::Error(e)
        }
    }
}

impl From<kubeify_db::DbError> for Fail {
    fn from(e: kubeify_db::DbError) -> Self {
        Self::Error(e.into())
    }
}

type Answer = Result<Value, Fail>;

fn refuse<T>(why: &str) -> Result<T, Fail> {
    Err(Fail::Refused(why.into()))
}

fn parse<T: DeserializeOwned>(value: Value) -> Result<T, Fail> {
    serde_json::from_value(value).map_err(|_| {
        Fail::Refused("Invalid arguments: use only the documented fields and types.".into())
    })
}

fn as_value<T: Serialize>(v: &T) -> Result<Value, Fail> {
    serde_json::to_value(v).map_err(|e| Fail::Error(ApiError::internal(e)))
}

/// The listed fields of `v` that are present and not null.
fn pick(v: &Value, keys: &[&str]) -> Value {
    let mut out = Map::new();
    for key in keys {
        if let Some(x) = v.get(*key).filter(|x| !x.is_null()) {
            out.insert((*key).to_owned(), x.clone());
        }
    }
    Value::Object(out)
}

/// A repository or image URL without credentials, query or fragment.
fn clean_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut url) if url.has_host() => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        // scp-like `git@host:org/repo.git` or a plain image reference.
        _ => raw.split(['?', '#']).next().unwrap_or_default().to_owned(),
    }
}

fn clean_urls(v: &mut Value) {
    match v {
        Value::Object(o) => {
            for (k, x) in o.iter_mut() {
                if k == "url" {
                    if let Some(s) = x.as_str() {
                        *x = Value::String(clean_url(s));
                    }
                } else {
                    clean_urls(x);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(clean_urls),
        _ => {}
    }
}

fn resource_target(org: OrgId, r: &tenancy::ProjectResourceState) -> Target {
    Target::Resource {
        org_id: org,
        project_id: r.project_id,
        environment_id: r.environment_id,
        resource_id: r.resource_id,
    }
}

/// The resources a reader of the Projects pages sees, by ID.
async fn readable(
    state: &AppState,
    actor: &Actor,
    org: OrgId,
) -> Result<Vec<tenancy::ProjectResourceState>, Fail> {
    Ok(tenancy::project_resource_states(&state.pool, org)
        .await?
        .into_iter()
        .filter(|r| {
            let target = resource_target(org, r);
            authz::visible(actor, &target)
                && authz::authorize(actor, Permission::ResourceRead, &target).is_ok()
        })
        .collect())
}

/// A tool call with what it needs.
pub(super) struct Call<'a> {
    pub state: &'a AppState,
    pub caller: &'a Caller,
    pub org: OrgId,
    /// Bytes of serialized result the model will receive.
    pub budget: usize,
}

impl Call<'_> {
    fn st(&self) -> State<AppState> {
        State(self.state.clone())
    }

    fn who(&self) -> Caller {
        self.caller.clone()
    }

    fn actor(&self) -> &Actor {
        &self.caller.actor
    }

    /// Log text that keeps a log tool's whole result within the budget.
    fn log_bytes(&self) -> usize {
        self.budget.saturating_sub(1024).min(MAX_LOG_BYTES)
    }

    /// Loads a resource of this org with `permission` (404 otherwise).
    async fn resource(
        &self,
        id: Uuid,
        permission: Permission,
    ) -> Result<deploy_db::Resource, Fail> {
        let r = resources::load_authorized(
            self.state,
            self.caller,
            ResourceId::from_uuid(id),
            permission,
        )
        .await?;
        if r.org_id != self.org {
            return refuse("Unknown or unavailable resource, or not permitted.");
        }
        Ok(r)
    }
}

async fn list_projects(c: &Call<'_>, scope: &mut ReadScope) -> Answer {
    let Json(list) = projects::list_projects(
        c.st(),
        c.who(),
        ApiPath(c.org.as_uuid()),
        ApiQuery(projects::DeletedQuery { deleted: false }),
    )
    .await?;
    let mut items = Vec::new();
    for p in list.items.iter().take(50) {
        let project = Target::Project {
            org_id: c.org,
            project_id: ProjectId::from_uuid(p.id),
        };
        // Gone or hidden since the list was read: skip it. Anything else is a failure.
        let detail = match projects::get_project(c.st(), c.who(), ApiPath(p.id)).await {
            Ok(Json(detail)) => detail,
            Err(e) if e.status().is_client_error() => continue,
            Err(e) => return Err(Fail::Error(e)),
        };
        scope.visible.insert(project);
        let mut environments = Vec::new();
        for e in &detail.environments {
            scope.need(
                Target::Environment {
                    org_id: c.org,
                    project_id: ProjectId::from_uuid(p.id),
                    environment_id: kubeify_core::EnvironmentId::from_uuid(e.id),
                },
                Permission::ProjectRead,
            );
            environments.push(json!({
                "environment_id": e.id, "name": e.name, "protected": e.protected, "preview": e.preview
            }));
        }
        // No resource summary: it names resources and counts what this
        // caller may read, which the scope above would not cover.
        // `list_resources` answers that with each resource recorded.
        items.push(json!({
            "project_id": p.id, "name": p.name, "description": p.description,
            "environments": environments
        }));
    }
    Ok(json!({"projects": items, "truncated": list.items.len() > 50}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceFilter {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    environment: Option<String>,
}

fn contains(haystack: &str, needle: Option<&String>) -> bool {
    needle.is_none_or(|n| haystack.to_lowercase().contains(&n.trim().to_lowercase()))
}

async fn list_resources(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Answer {
    let f: ResourceFilter = parse::<ResourceFilter>(args)?;
    let actor = c.actor();
    let names: HashMap<_, _> = tenancy::list_projects(&c.state.pool, c.org, false)
        .await?
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    let mut items = Vec::new();
    let mut truncated = false;
    for r in readable(c.state, actor, c.org).await? {
        let project = names.get(&r.project_id).map_or("", String::as_str);
        if !contains(&r.resource_name, f.name.as_ref())
            || !contains(project, f.project.as_ref())
            || !contains(&r.environment_name, f.environment.as_ref())
        {
            continue;
        }
        if items.len() == MAX_ITEMS {
            truncated = true;
            break;
        }
        let target = resource_target(c.org, &r);
        let mut operations = Vec::new();
        if !matches!(r.kind.as_str(), "volume" | "cron") {
            if authz::authorize(actor, Permission::DeployCreate, &target).is_ok() {
                operations.push(ChatOperation::Deploy);
            }
            if r.deployed && authz::authorize(actor, Permission::ResourceOperate, &target).is_ok() {
                operations.extend_from_slice(lifecycle_operations(&r.desired_state));
            }
        }
        scope.need(target, Permission::ResourceRead);
        items.push(json!({
            "resource_id": r.resource_id, "name": r.resource_name, "kind": r.kind,
            "project": project, "project_id": r.project_id,
            "environment": r.environment_name, "environment_id": r.environment_id,
            "state": projects::summary_state(&r), "desired_state": r.desired_state,
            "latest_deploy_state": r.latest_state, "server_reachable": r.reachable,
            "operations": operations
        }));
    }
    Ok(json!({"resources": items, "truncated": truncated}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceArg {
    resource_id: Uuid,
}

fn source_summary(spec: &Value) -> Value {
    let Some(source) = spec.get("source") else {
        return Value::Null;
    };
    let mut out = pick(
        source,
        &[
            "type",
            "image",
            "url",
            "ref",
            "dockerfile",
            "context",
            "target",
            "builder",
            "path",
        ],
    );
    if let Some(repo) = source.get("repository") {
        out["repository"] = pick(
            repo,
            &[
                "type",
                "url",
                "ref",
                "owner",
                "name",
                "repo",
                "full_name",
                "branch",
            ],
        );
    }
    // An omitted builder of a repository build means the Dockerfile.
    if matches!(source["type"].as_str(), Some("dockerfile" | "git")) && out.get("builder").is_none()
    {
        out["builder"] = json!("dockerfile");
    }
    if let Some(services) = source.get("services").and_then(Value::as_object) {
        out["services"] = json!(services.keys().take(50).collect::<Vec<_>>());
    }
    clean_urls(&mut out);
    out
}

async fn get_resource(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Answer {
    let ResourceArg { resource_id } = parse::<ResourceArg>(args)?;
    let r = c.resource(resource_id, Permission::ResourceRead).await?;
    scope.need(resources::resource_target(&r), Permission::ResourceRead);
    let Json(view) = resources::get_resource(c.st(), c.who(), ApiPath(resource_id)).await?;
    let v = as_value(&view)?;
    let spec = &v["spec"];
    let status = v.get("status").filter(|s| !s.is_null()).map(|s| {
        let mut out = pick(
            s,
            &[
                "state", "summary", "desired", "running", "healthy", "draining", "starting",
            ],
        );
        out["containers"] = s["containers"]
            .as_array()
            .map(|cs| {
                cs.iter()
                    .take(50)
                    .map(|c| {
                        pick(
                            c,
                            &[
                                "name",
                                "replica",
                                "state",
                                "health",
                                "restart_count",
                                "started_at",
                                "cpu_percent",
                                "memory_bytes",
                                "memory_limit_bytes",
                                "image",
                                "exit_code",
                            ],
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .into();
        out
    });
    let health = spec.get("health_check").filter(|h| !h.is_null()).map(|h| {
        let mut out = pick(
            h,
            &[
                "interval_seconds",
                "timeout_seconds",
                "retries",
                "start_period_seconds",
            ],
        );
        out["probe"] = pick(&h["probe"], &["type", "path", "port", "scheme"]);
        // A probe path may carry a token in its query string.
        if let Some(path) = out["probe"].get("path").and_then(Value::as_str) {
            out["probe"]["path"] = json!(path.split(['?', '#']).next().unwrap_or_default());
        }
        out
    });
    let mut exposure = pick(&v["exposure"], &["kind", "ports", "services"]);
    if let Some(d) = v["exposure"].get("domain").filter(|d| !d.is_null()) {
        exposure["domain"] = pick(d, &["hostname", "path_prefix", "kind", "url"]);
    }
    let files: Vec<_> = v["files"]
        .as_array()
        .into_iter()
        .flatten()
        .take(50)
        .map(|f| pick(f, &["path", "secret"]))
        .collect();
    let volumes: Vec<_> = spec["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .take(50)
        .map(|m| pick(m, &["name", "path", "mount_path", "read_only"]))
        .collect();
    let ports: Vec<_> = spec["ports"]
        .as_array()
        .into_iter()
        .flatten()
        .take(50)
        .map(|p| {
            pick(
                p,
                &["container_port", "protocol", "publish", "host_port", "name"],
            )
        })
        .collect();
    Ok(json!({
        "resource_id": v["id"], "name": v["name"], "kind": v["kind"], "slug": v["slug"],
        "description": v["description"], "project_id": v["project_id"],
        "environment_id": v["environment_id"], "server_id": v["server_id"],
        // Placement labels are free text (never returned): only a pinned server.
        "placement": pick(&v["placement"], &["server_id"]), "desired_state": v["desired_state"],
        "source": source_summary(spec),
        // `BuildSettings` (the builder is the source's, above).
        "build": pick(&spec["build"], &["server_id", "cache_mb", "timeout_seconds", "platforms"]),
        "replicas": spec["replicas"], "limits": spec["limits"], "restart": spec["restart"],
        "health_check": health, "container_ports": ports, "published_ports": v["ports"],
        "exposure": exposure, "volumes": volumes, "files": files,
        "privileged": spec["privileged"], "host_network": spec["host_network"],
        "registry": v["registry"].get("server"),
        "release": v["release"], "status": status, "status_reported_at": v["status_at"],
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentsArg {
    resource_id: Uuid,
    #[serde(default)]
    limit: Option<i64>,
}

async fn list_deployments(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Answer {
    let a = parse::<DeploymentsArg>(args)?;
    let r = c.resource(a.resource_id, Permission::ResourceRead).await?;
    scope.need(resources::resource_target(&r), Permission::ResourceRead);
    let Json(list) = deployments::list_deployments(
        c.st(),
        c.who(),
        ApiPath(a.resource_id),
        ApiQuery(deployments::DeploymentListQuery {
            before: None,
            limit: Some(a.limit.unwrap_or(5).clamp(1, 10)),
        }),
    )
    .await?;
    let items: Vec<_> = as_value(&list.items)?
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| {
            let mut out = pick(
                d,
                &[
                    "id",
                    "number",
                    "trigger",
                    "state",
                    "commit",
                    "image",
                    "image_digest",
                    "source_type",
                    "builder",
                    "replicas",
                    "current",
                    "rollback_available",
                    "error_code",
                    "error_message",
                    "kept_previous",
                    "requested_label",
                    "created_at",
                    "started_at",
                    "finished_at",
                    "duration_seconds",
                ],
            );
            if let Some(o) = d.get("origin").filter(|o| !o.is_null()) {
                out["origin"] = o.clone();
                clean_urls(&mut out["origin"]);
            }
            out["stages"] = d["stages"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| {
                    pick(
                        s,
                        &["stage", "state", "started_at", "finished_at", "message"],
                    )
                })
                .collect::<Vec<_>>()
                .into();
            out
        })
        .collect();
    Ok(json!({"resource": r.name, "deployments": items}))
}

/// Joins the newest lines that fit, oldest first: at most `max` lines whose
/// JSON-escaped size stays within `bytes` (what the model receives).
/// Whether anything was left out.
fn tail(lines: Vec<String>, max: usize, bytes: usize) -> (String, bool) {
    let mut kept = Vec::new();
    let mut used = 0;
    let mut clipped = false;
    let total = lines.len();
    for line in lines.into_iter().rev().take(max) {
        let line: String = if line.chars().count() > MAX_LOG_LINE {
            clipped = true;
            line.chars().take(MAX_LOG_LINE).chain("…".chars()).collect()
        } else {
            line
        };
        // The escaped line (without its quotes) plus an escaped newline.
        let size = serde_json::to_string(&line).map_or(line.len() + 2, |s| s.len());
        if used + size > bytes {
            break;
        }
        used += size;
        kept.push(line);
    }
    let truncated = clipped || kept.len() < total;
    kept.reverse();
    (kept.join("\n"), truncated)
}

/// Most releases whose secrets one log call masks.
const MAX_MASKED_RELEASES: usize = 8;
/// Pages of 1000 lines a log search reads (on masked text) before it stops.
const MAX_SEARCH_PAGES: usize = 5;

/// A release's secrets, prepared and cached per sealed snapshot (built off
/// the async workers): `None` when they cannot be loaded.
async fn release_secrets(
    c: &Call<'_>,
    release: kubeify_core::DeploymentId,
) -> Option<Arc<Secrets>> {
    crate::ops::logs::release_secrets_checked(&c.state.pool, &c.state.keyring, release).await
}

/// The sets a line is masked with, scrubbed together.
type Mask = Arc<Vec<Arc<Secrets>>>;

/// Masks lines on a blocking thread, each with its own sets (`None`: it
/// cannot be masked and is left out), so a page of long lines never holds
/// an async worker.
async fn mask_lines(lines: Vec<(String, Option<Mask>)>) -> Result<Vec<Option<String>>, Fail> {
    tokio::task::spawn_blocking(move || {
        lines
            .into_iter()
            .map(|(line, mask)| {
                mask.map(|m| scrub_all(&line, m.iter().map(AsRef::as_ref)).into_owned())
            })
            .collect()
    })
    .await
    .map_err(|e| Fail::Error(ApiError::internal(e)))
}

const UNMASKABLE: &str =
    "This log can't be shown right now: the secrets needed to mask it could not be loaded.";

fn line_count(lines: Option<i64>) -> usize {
    usize::try_from(lines.unwrap_or(100).clamp(1, MAX_LOG_LINES as i64)).unwrap_or(100)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentLogArg {
    deployment_id: Uuid,
    #[serde(default)]
    lines: Option<i64>,
}

async fn get_deployment_log(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Answer {
    let a = parse::<DeploymentLogArg>(args)?;
    let max = line_count(a.lines);
    // A missing deployment and one the caller may not read look the same.
    const UNAVAILABLE: &str = "Unknown or unavailable deployment, or not permitted.";
    let Some(d) = deploy_db::get_deployment(
        &c.state.pool,
        kubeify_core::DeploymentId::from_uuid(a.deployment_id),
    )
    .await?
    else {
        return refuse(UNAVAILABLE);
    };
    let r = match c
        .resource(d.resource_id.as_uuid(), Permission::LogRead)
        .await
    {
        Ok(r) => r,
        Err(Fail::Refused(_)) => return refuse(UNAVAILABLE),
        Err(e) => return Err(e),
    };
    scope.need(resources::resource_target(&r), Permission::LogRead);
    let Some(secrets) = release_secrets(c, d.id).await else {
        return refuse(UNMASKABLE);
    };
    let mask: Mask = Arc::new(vec![secrets]);
    // The real tail: start `max` lines before the end, then page as the
    // dashboard does (the endpoint returns at most 5000 lines a page).
    let len = deploy_db::deployment_log_len(&c.state.pool, d.id).await?;
    let start = len
        .saturating_sub(i32::try_from(max).unwrap_or(i32::MAX))
        .max(0);
    let mut lines = Vec::new();
    let mut after = start;
    loop {
        let Json(page) = deployments::deployment_logs(
            c.st(),
            c.who(),
            ApiPath(a.deployment_id),
            ApiQuery(deployments::LogQuery {
                after: Some(after),
                limit: Some(5000),
            }),
        )
        .await?;
        let stalled = page.items.is_empty() || page.next_after == after;
        let (streams, raw): (Vec<_>, Vec<_>) = page
            .items
            .into_iter()
            .map(|l| (l.stream, (l.line, Some(Arc::clone(&mask)))))
            .unzip();
        let masked = mask_lines(raw).await?;
        lines.extend(
            streams
                .into_iter()
                .zip(masked)
                .map(|(stream, line)| format!("{stream} {}", line.unwrap_or_default())),
        );
        if stalled || page.next_after >= len || lines.len() >= max {
            break;
        }
        after = page.next_after;
    }
    // Only what the dashboard's log endpoint shows a log reader: the lines.
    let (log, cut) = tail(lines, max, c.log_bytes());
    Ok(json!({
        "deployment_id": a.deployment_id, "resource": r.name, "log": log,
        "truncated": cut || start > 0
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogsArg {
    resource_id: Uuid,
    #[serde(default)]
    lines: Option<i64>,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    deployment_id: Option<Uuid>,
}

async fn get_resource_logs(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Answer {
    use kubeify_core::DeploymentId;
    let a = parse::<LogsArg>(args)?;
    let max = line_count(a.lines);
    let r = c.resource(a.resource_id, Permission::LogRead).await?;
    // Recorded before anything else can answer differently for it.
    scope.need(resources::resource_target(&r), Permission::LogRead);
    let needle = a
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    if needle
        .as_ref()
        .is_some_and(|n| n.chars().count() > logs::MAX_PATTERN)
    {
        return refuse("Invalid argument: search is at most 256 characters.");
    }
    // The same filters as the Logs page, except the text search: matched in
    // SQL it would run on the stored text, so a guess could tell whether it
    // is part of a secret masked below. It runs on masked lines instead,
    // over a bounded number of pages.
    let (page_size, pages) = if needle.is_some() {
        (1000, MAX_SEARCH_PAGES)
    } else {
        (max, 1)
    };
    // Lines are masked again with their release's secrets plus the current
    // release's (as stored), loading a bounded number of releases, newest
    // first. A line whose release is unknown, past that bound or cannot be
    // loaded is left out.
    let current = match r.current_deployment_id {
        Some(cur) => match release_secrets(c, cur).await {
            Some(s) => Some(s),
            None => return refuse(UNMASKABLE),
        },
        None => None,
    };
    let mut masks: HashMap<DeploymentId, Option<Mask>> = HashMap::new();
    let mut kept: Vec<String> = Vec::new();
    let mut omitted = 0;
    let mut before: Option<String> = None;
    let mut more = false;
    let mut cut = false;
    for _ in 0..pages {
        let query: logs::LogQuery = serde_json::from_value(json!({
            "level": a.level, "stream": a.stream, "deployment_id": a.deployment_id,
            "limit": page_size, "before": before,
        }))
        .map_err(|_| Fail::Refused("Invalid level or stream.".into()))?;
        let Json(page) =
            logs::search_logs(c.st(), c.who(), ApiPath(a.resource_id), ApiQuery(query)).await?;
        // The sets this page needs, in line order, then the page masked off
        // the async workers.
        for l in &page.items {
            let Some(release) = l.deployment_id.map(DeploymentId::from_uuid) else {
                continue;
            };
            if masks.contains_key(&release) {
                continue;
            }
            let loaded = if Some(release) == r.current_deployment_id {
                Some(Arc::new(current.iter().cloned().collect()))
            } else if masks.len() < MAX_MASKED_RELEASES {
                release_secrets(c, release)
                    .await
                    .map(|own| Arc::new(std::iter::once(own).chain(current.clone()).collect()))
            } else {
                None
            };
            masks.insert(release, loaded);
        }
        let mut items = page.items;
        let raw = items
            .iter_mut()
            .map(|l| {
                let mask = l
                    .deployment_id
                    .and_then(|id| masks.get(&DeploymentId::from_uuid(id)).cloned().flatten());
                (std::mem::take(&mut l.line), mask)
            })
            .collect();
        let masked = mask_lines(raw).await?;
        for (l, line) in items.into_iter().zip(masked) {
            // Full with lines left unread in this page: the answer is cut.
            if kept.len() == max {
                cut = true;
                break;
            }
            let Some(line) = line else {
                omitted += 1;
                continue;
            };
            if needle
                .as_ref()
                .is_some_and(|n| !line.to_lowercase().contains(n))
            {
                continue;
            }
            let at =
                l.at.format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default();
            kept.push(format!(
                "{at} {}#{} {}: {line}",
                l.container, l.replica, l.stream
            ));
        }
        before = page.next_before;
        more = before.is_some();
        if kept.len() == max || !more {
            break;
        }
    }
    // Newest first from the pages; the tail wants oldest first.
    kept.reverse();
    let (log, truncated) = tail(kept, max, c.log_bytes());
    let mut out = json!({
        "resource": r.name, "log": log,
        "truncated": truncated || omitted > 0 || more || cut
    });
    if omitted > 0 {
        out["omitted_lines"] = json!(omitted);
        out["note"] = json!("Some lines were left out because they could not be masked.");
    }
    Ok(out)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OptionalResource {
    #[serde(default)]
    resource_id: Option<Uuid>,
}

async fn list_domains(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Answer {
    let a = parse::<OptionalResource>(args)?;
    let mut rows = readable(c.state, c.actor(), c.org).await?;
    if let Some(id) = a.resource_id {
        rows.retain(|r| r.resource_id.as_uuid() == id);
        let Some(r) = rows.first() else {
            return refuse("Unknown or unavailable resource, or not permitted.");
        };
        // Even "no domains" says the resource exists.
        scope.need(resource_target(c.org, r), Permission::ResourceRead);
    }
    let by_id: HashMap<ResourceId, &tenancy::ProjectResourceState> =
        rows.iter().map(|r| (r.resource_id, r)).collect();
    let ids: Vec<ResourceId> = by_id.keys().copied().collect();
    let domains = kubeify_db::routing::list_for_resources(&c.state.pool, &ids).await?;
    let truncated = domains.len() > MAX_ITEMS;
    let shown: Vec<_> = domains
        .iter()
        .take(MAX_ITEMS)
        .filter_map(|d| Some((by_id.get(&d.resource_id)?, d)))
        .collect();
    // The saved Cloudflare proxy choice, as the Domains tab loads it.
    let mut views: Vec<crate::routing::domains::DomainView> = shown
        .iter()
        .map(|(_, d)| crate::routing::domains::DomainView::from(*d))
        .collect();
    {
        let mut conn = c
            .state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        crate::routing::domains::with_cloudflare(&mut conn, &mut views).await?;
        crate::tailscale::with_problems(&mut conn, &mut views).await?;
    }
    let mut items = Vec::new();
    for ((r, _), view) in shown.iter().zip(&views) {
        scope.need(resource_target(c.org, r), Permission::ResourceRead);
        let view = as_value(view)?;
        let mut item = pick(
            &view,
            &[
                "id",
                "hostname",
                "path_prefix",
                "kind",
                "url",
                "component",
                "target_port",
                "https_redirect",
                "www_redirect",
                "www_alias",
                "cloudflare_proxy",
                "effective_access",
                "access_source",
                "access_problem",
            ],
        );
        item["resource"] = json!(r.resource_name);
        item["resource_id"] = json!(r.resource_id);
        item["environment"] = json!(r.environment_name);
        items.push(item);
    }
    // Certificate state, as the domain pages show it to org readers.
    let org_target = Target::Org { org_id: c.org };
    let names: Vec<String> = items
        .iter()
        .filter_map(|i| i["hostname"].as_str().map(str::to_owned))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if !names.is_empty()
        && authz::authorize(c.actor(), Permission::OrgRead, &org_target).is_ok()
        && let Ok(Json(status)) = certs::org_status(
            c.st(),
            c.who(),
            ApiPath(c.org.as_uuid()),
            ApiQuery(certs::StatusQuery {
                hostnames: names.join(","),
            }),
        )
        .await
    {
        scope.need(org_target, Permission::OrgRead);
        let by_name: HashMap<String, Value> = as_value(&status.items)?
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| {
                let mut v = pick(s, &["state", "reason", "next_attempt_at"]);
                if let Some(cert) = s.get("certificate").filter(|c| !c.is_null()) {
                    v["certificate"] =
                        pick(cert, &["name", "source", "issuer", "not_after", "kind"]);
                }
                Some((s["hostname"].as_str()?.to_owned(), v))
            })
            .collect();
        for item in &mut items {
            if let Some(s) = item["hostname"].as_str().and_then(|h| by_name.get(h)) {
                item["certificate"] = s.clone();
            }
        }
    }
    // One resource: also where DNS points (bounded lookups).
    if a.resource_id.is_some() {
        for item in items.iter_mut().take(10) {
            let Some(id) = item["id"].as_str().and_then(|s| s.parse().ok()) else {
                continue;
            };
            let check = tokio::time::timeout(
                Duration::from_secs(5),
                routing::check_domain_dns(c.st(), c.who(), ApiPath(id)),
            )
            .await;
            if let Ok(Ok(Json(dns))) = check {
                item["dns"] = pick(
                    &as_value(&dns)?,
                    &["status", "message", "resolved", "expected"],
                );
            }
        }
    }
    Ok(json!({"domains": items, "truncated": truncated}))
}

fn metrics_summary(m: &Value) -> Value {
    if m.is_null() {
        return Value::Null;
    }
    pick(
        m,
        &[
            "at",
            "cpu_percent",
            "load_1",
            "memory_total_bytes",
            "memory_available_bytes",
            "disk_total_bytes",
            "disk_available_bytes",
            "docker_disk_bytes",
            "docker_reclaimable_bytes",
        ],
    )
}

fn server_summary(s: &Value) -> Value {
    let mut out = pick(
        s,
        &[
            "id",
            "name",
            "status",
            "purpose",
            "is_control_plane",
            "hostname",
            "os_id",
            "os_version",
            "arch",
            "agent_version",
            "last_seen_at",
            "connected_since",
        ],
    );
    out["metrics"] = metrics_summary(&s["metrics"]);
    out["cluster"] = s["cluster"].get("name").cloned().unwrap_or(Value::Null);
    out["dedicated"] = json!(!s["dedicated_org_id"].is_null());
    out
}

async fn list_servers(c: &Call<'_>, scope: &mut ReadScope) -> Answer {
    let Json(list) = servers::list_servers(
        c.st(),
        c.who(),
        Query(servers::ListServersQuery {
            include_removed: false,
        }),
    )
    .await?;
    scope.pool = true;
    let scans: HashMap<_, _> = attention_db::host_update_summaries(&c.state.pool)
        .await?
        .into_iter()
        .map(|s| (s.server_id, s))
        .collect();
    let items: Vec<_> = as_value(&list)?
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_ITEMS)
        .map(|s| {
            let mut out = server_summary(s);
            let id = s["id"].as_str().and_then(|id| id.parse::<Uuid>().ok());
            out["updates"] = id.and_then(|id| scans.get(&id)).map_or(Value::Null, |u| {
                json!({
                    "scanned_at": u.scanned_at.to_string(), "packages": u.packages,
                    "security": u.security, "reboot_required": u.reboot_required
                })
            });
            out
        })
        .collect();
    Ok(json!({"servers": items, "truncated": list.len() > MAX_ITEMS}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerArg {
    server_id: Uuid,
}

async fn get_server(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Answer {
    let ServerArg { server_id } = parse::<ServerArg>(args)?;
    let Json(server) = servers::get_server(c.st(), c.who(), Path(server_id)).await?;
    scope.pool = true;
    let s = as_value(&server)?;
    let mut out = server_summary(&s);
    // `HostFactsView` (agents::facts), without listening ports.
    let facts = &s["facts"];
    if !facts.is_null() {
        let mut f = pick(
            facts,
            &[
                "cpu_model",
                "cpu_cores",
                "memory_total_bytes",
                "memory_available_bytes",
                "disk_total_bytes",
                "disk_available_bytes",
                "uptime_seconds",
                "time_sync",
            ],
        );
        f["os"] = pick(&facts["os"], &["pretty_name", "kernel", "arch"]);
        f["docker"] = pick(
            &facts["docker"],
            &[
                "state",
                "version",
                "containers_running",
                "containers_total",
                "images",
            ],
        );
        out["facts"] = f;
        out["facts_at"] = s["facts_at"].clone();
    }
    if let Ok(Json(updates)) = hostmaint::get_updates(c.st(), c.who(), Path(server_id)).await {
        let u = as_value(&updates)?;
        let mut summary = pick(
            &u,
            &[
                "scanned_at",
                "scan_error",
                "package_manager",
                "reboot_required",
                "reboot_reasons",
                "running_kernel",
                "newest_kernel",
                "security_updates",
            ],
        );
        // `UpdateItemView` (hostmaint::items): only what can be updated.
        let pending: Vec<Value> = u["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|i| i["update_available"] == true)
            .map(|i| {
                pick(
                    i,
                    &[
                        "component",
                        "label",
                        "current",
                        "latest",
                        "security_updates",
                        "affects_workloads",
                    ],
                )
            })
            .collect();
        summary["pending"] = json!(pending.len());
        summary["items"] = pending.into_iter().take(30).collect::<Vec<_>>().into();
        out["updates"] = summary;
    }
    // What the Projects pages show this caller (live parents, visible,
    // readable), checked before the limit.
    let shown: HashSet<ResourceId> = readable(c.state, c.actor(), c.org)
        .await?
        .iter()
        .map(|r| r.resource_id)
        .collect();
    let mut placed = Vec::new();
    let mut truncated = false;
    for r in deploy_db::list_server_resources(&c.state.pool, ServerId::from_uuid(server_id))
        .await?
        .into_iter()
        .filter(|r| r.org_id == c.org && shown.contains(&r.id))
        .take(MAX_ITEMS + 1)
    {
        // One past the limit only says the list is cut, but it is still
        // something this caller read.
        scope.need(resources::resource_target(&r), Permission::ResourceRead);
        if placed.len() == MAX_ITEMS {
            truncated = true;
            break;
        }
        let state = r
            .status
            .as_ref()
            .and_then(|s| s.get("summary"))
            .cloned()
            .unwrap_or(Value::Null);
        placed.push(json!({
            "resource_id": r.id, "name": r.name, "kind": r.kind,
            "desired_state": r.desired_state, "status": state
        }));
    }
    out["resources"] = json!(placed);
    out["resources_truncated"] = json!(truncated);
    Ok(out)
}

/// Recent backup runs a tool returns, and org pages it reads to find them.
const MAX_RECENT_BACKUPS: usize = 20;
const MAX_BACKUP_PAGES: usize = 10;

/// What reading a backup run needs, as the Backups pages check it: its
/// resource, or its environment once the resource is gone.
fn backup_target(org: OrgId, b: &Value) -> Option<Target> {
    let uuid = |k: &str| b[k].as_str().and_then(|s| s.parse::<Uuid>().ok());
    let project_id = ProjectId::from_uuid(uuid("project_id")?);
    let environment_id = kubeify_core::EnvironmentId::from_uuid(uuid("environment_id")?);
    Some(match uuid("resource_id") {
        Some(r) => Target::Resource {
            org_id: org,
            project_id,
            environment_id,
            resource_id: ResourceId::from_uuid(r),
        },
        None => Target::Environment {
            org_id: org,
            project_id,
            environment_id,
        },
    })
}

async fn list_backups(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Answer {
    let a = parse::<OptionalResource>(args)?;
    // One more than is returned: a run left out makes the answer truncated.
    let recent: backups::BackupsQuery =
        serde_json::from_value(json!({"limit": MAX_RECENT_BACKUPS + 1}))
            .map_err(|e| Fail::Error(ApiError::internal(e)))?;
    let mut runs_truncated = false;
    let (policies, runs) = if let Some(id) = a.resource_id {
        // One resource: its own pages (this org only), never a slice of the org's.
        let r = c.resource(id, Permission::BackupRead).await?;
        // Recorded before a kind check (a cron has no backups) can answer.
        scope.need(resources::resource_target(&r), Permission::BackupRead);
        let Json(policies) = backups::list_policies(c.st(), c.who(), ApiPath(id)).await?;
        let Json(runs) =
            backups::list_resource_backups(c.st(), c.who(), ApiPath(id), ApiQuery(recent)).await?;
        (policies, as_value(&runs.items)?)
    } else {
        let org_target = Target::Org { org_id: c.org };
        let Json(policies) =
            backups::list_org_policies(c.st(), c.who(), ApiPath(c.org.as_uuid())).await?;
        scope.need(org_target, Permission::OrgRead);
        // The org's pages are filtered after the limit: follow the cursor
        // until enough runs this caller may read turn up, or a bound.
        let mut items = Vec::new();
        let mut before: Option<String> = None;
        let mut readable_runs = 0;
        for _ in 0..MAX_BACKUP_PAGES {
            let query: backups::BackupsQuery =
                serde_json::from_value(json!({"limit": 50, "before": before}))
                    .map_err(|e| Fail::Error(ApiError::internal(e)))?;
            let Json(page) = backups::list_org_backups(
                c.st(),
                c.who(),
                ApiPath(c.org.as_uuid()),
                ApiQuery(query),
            )
            .await?;
            for b in as_value(&page.items)?.as_array().into_iter().flatten() {
                if backup_target(c.org, b)
                    .is_some_and(|t| ReadScope::satisfied(c.actor(), &t, Permission::BackupRead))
                {
                    readable_runs += 1;
                }
                items.push(b.clone());
            }
            before = page.next_before.and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            });
            if before.is_none() || readable_runs > MAX_RECENT_BACKUPS {
                break;
            }
        }
        // The scan stopped at its bound with pages left: more may exist.
        runs_truncated = before.is_some() && readable_runs <= MAX_RECENT_BACKUPS;
        (policies, Value::Array(items))
    };
    let targets: HashMap<Uuid, Target> = tenancy::project_resource_states(&c.state.pool, c.org)
        .await?
        .iter()
        .map(|r| (r.resource_id.as_uuid(), resource_target(c.org, r)))
        .collect();
    let wanted = |id: Option<Uuid>| a.resource_id.is_none() || id == a.resource_id;
    let mut schedules = Vec::new();
    for p in as_value(&policies.items)?.as_array().into_iter().flatten() {
        let id = p["resource_id"].as_str().and_then(|s| s.parse().ok());
        let Some(target) = id.and_then(|id| targets.get(&id)) else {
            continue;
        };
        if !wanted(id) || !scope.need_if(c.actor(), *target, Permission::BackupRead) {
            continue;
        }
        schedules.push(pick(
            p,
            &[
                "id",
                "resource_id",
                "resource_name",
                "name",
                "source",
                "volume",
                "method",
                "schedule",
                "timezone",
                "enabled",
                "retention",
                "next_run_at",
                "last_backup",
            ],
        ));
    }
    let mut recent = Vec::new();
    for b in runs.as_array().into_iter().flatten() {
        let resource = b["resource_id"]
            .as_str()
            .and_then(|s| s.parse::<Uuid>().ok());
        if !wanted(resource) {
            continue;
        }
        let Some(target) = backup_target(c.org, b) else {
            continue;
        };
        if recent.len() == MAX_RECENT_BACKUPS {
            // A readable run that is not returned.
            if ReadScope::satisfied(c.actor(), &target, Permission::BackupRead) {
                runs_truncated = true;
            }
            continue;
        }
        if !scope.need_if(c.actor(), target, Permission::BackupRead) {
            continue;
        }
        recent.push(pick(
            b,
            &[
                "id",
                "resource_id",
                "resource_name",
                "policy_name",
                "trigger",
                "source",
                "engine",
                "volume",
                "method",
                "status",
                "scheduled_for",
                "started_at",
                "finished_at",
                "duration_ms",
                "stored_size",
                "error",
                "restore_test_status",
                "restore_test_message",
            ],
        ));
    }
    Ok(json!({"schedules": schedules, "recent_backups": recent, "truncated": runs_truncated}))
}

async fn list_attention(c: &Call<'_>, scope: &mut ReadScope) -> Answer {
    let Json(list) = attention::list_attention(c.st(), c.who(), ApiPath(c.org.as_uuid())).await?;
    // Backup items name only their resource: find its project and environment.
    let resources: HashMap<Uuid, Target> = tenancy::project_resource_states(&c.state.pool, c.org)
        .await?
        .iter()
        .map(|r| (r.resource_id.as_uuid(), resource_target(c.org, r)))
        .collect();
    let mut items = Vec::new();
    for item in &list.items {
        let target = |item: &attention::AttentionItem| -> Option<Target> {
            Some(Target::Resource {
                org_id: c.org,
                project_id: ProjectId::from_uuid(item.project.as_ref()?.id),
                environment_id: kubeify_core::EnvironmentId::from_uuid(
                    item.environment.as_ref()?.id,
                ),
                resource_id: ResourceId::from_uuid(item.subject.as_ref()?.id),
            })
        };
        // Keep only items whose read requirement can be recorded exactly.
        let certificate = matches!(
            item.kind,
            AttentionKind::CertificateExpired
                | AttentionKind::CertificateFailed
                | AttentionKind::CertificateExpiring
                | AttentionKind::CertificateRenewalFailing
        );
        match item.section {
            AttentionSection::Servers => {
                if authz::authorize_pool_read(c.actor()).is_err() {
                    continue;
                }
                scope.pool = true;
            }
            _ if item.instance || item.kind == AttentionKind::ApprovalsWaiting => continue,
            AttentionSection::Projects => {
                let Some(t) = target(item) else { continue };
                if !scope.need_if(c.actor(), t, Permission::ResourceRead) {
                    continue;
                }
            }
            AttentionSection::Backups => {
                let Some(t) =
                    target(item).or_else(|| resources.get(&item.subject.as_ref()?.id).copied())
                else {
                    continue;
                };
                // What the Backups page checks, plus the resource's visibility.
                if !scope.need_if(c.actor(), t, Permission::BackupRead) {
                    continue;
                }
            }
            AttentionSection::Settings if certificate => {
                if !scope.need_if(
                    c.actor(),
                    Target::Org { org_id: c.org },
                    Permission::OrgRead,
                ) {
                    continue;
                }
            }
            AttentionSection::Settings => continue,
        }
        items.push(as_value(item)?);
    }
    Ok(json!({"items": items}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    resource_id: Uuid,
    operation: ChatOperation,
}

pub(super) enum Outcome {
    Data(Value),
    Proposal(ChatAction),
}

async fn propose(c: &Call<'_>, scope: &mut ReadScope, args: Value) -> Result<Outcome, Fail> {
    let unavailable = || Fail::Refused("Unknown or unavailable resource or operation.".into());
    let Proposal {
        resource_id,
        operation,
    } = serde_json::from_value(args).map_err(|_| unavailable())?;
    let r = c
        .resource(resource_id, Permission::ResourceRead)
        .await
        .map_err(|_| unavailable())?;
    let target = resources::resource_target(&r);
    let required = match operation {
        ChatOperation::Deploy => Permission::DeployCreate,
        _ if r.current_deployment_id.is_some()
            && lifecycle_operations(&r.desired_state).contains(&operation) =>
        {
            Permission::ResourceOperate
        }
        _ => return Err(unavailable()),
    };
    if matches!(r.kind.as_str(), "volume" | "cron")
        || c.caller.authorize(required, &target).is_err()
    {
        return Err(unavailable());
    }
    scope.need(target, Permission::ResourceRead);
    Ok(Outcome::Proposal(ChatAction {
        resource_id,
        operation,
        resource_name: r.name,
    }))
}

/// The arguments of a tool that takes none: an invented filter is refused,
/// not silently ignored.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

/// Every tool name, for traces: anything else is stored as `unknown_tool`.
const NAMES: [&str; 12] = [
    "list_projects",
    "list_resources",
    "get_resource",
    "list_deployments",
    "get_deployment_log",
    "get_resource_logs",
    "list_domains",
    "list_backups",
    "list_attention",
    "list_servers",
    "get_server",
    "propose_action",
];

/// The name to store for a requested tool (never the model's free text).
pub(super) fn trace_name(name: &str) -> &'static str {
    NAMES
        .iter()
        .find(|known| **known == name)
        .copied()
        .unwrap_or("unknown_tool")
}

/// Runs one tool. A refusal is an answer for the model, not an error.
pub(super) async fn run(
    c: &Call<'_>,
    scope: &mut ReadScope,
    name: &str,
    args: Value,
) -> Result<Outcome, Fail> {
    let pool = authz::authorize_pool_read(c.actor()).is_ok();
    let data = match name {
        "list_projects" => match parse::<NoArgs>(args) {
            Ok(NoArgs {}) => list_projects(c, scope).await,
            Err(e) => Err(e),
        },
        "list_resources" => list_resources(c, scope, args).await,
        "get_resource" => get_resource(c, scope, args).await,
        "list_deployments" => list_deployments(c, scope, args).await,
        "get_deployment_log" => get_deployment_log(c, scope, args).await,
        "get_resource_logs" => get_resource_logs(c, scope, args).await,
        "list_domains" => list_domains(c, scope, args).await,
        "list_backups" => list_backups(c, scope, args).await,
        "list_attention" => match parse::<NoArgs>(args) {
            Ok(NoArgs {}) => list_attention(c, scope).await,
            Err(e) => Err(e),
        },
        "list_servers" if pool => match parse::<NoArgs>(args) {
            Ok(NoArgs {}) => list_servers(c, scope).await,
            Err(e) => Err(e),
        },
        "get_server" if pool => get_server(c, scope, args).await,
        "propose_action" => return propose(c, scope, args).await,
        _ => refuse("Unknown or unavailable tool."),
    };
    data.map(Outcome::Data)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use kubeify_core::authz::{Permission, Target};
    use kubeify_core::{OrgId, ProjectId, ResourceId};
    use serde_json::json;
    use uuid::Uuid;

    use super::{ChatOperation, ReadScope, clean_url, lifecycle_operations, tail};

    #[test]
    fn stopped_releases_can_start_but_cannot_restart() {
        assert_eq!(lifecycle_operations("stopped"), &[ChatOperation::Start]);
        assert!(lifecycle_operations("running").contains(&ChatOperation::Restart));
    }

    #[test]
    fn repository_urls_lose_credentials() {
        assert_eq!(
            clean_url("https://user:token@github.com/acme/api.git?x=1#y"),
            "https://github.com/acme/api.git"
        );
        assert_eq!(
            clean_url("git@github.com:acme/api.git"),
            "git@github.com:acme/api.git"
        );
    }

    #[test]
    fn log_tails_are_bounded() {
        let lines: Vec<String> = (0..1000)
            .map(|i| format!("{i} {}", "x".repeat(900)))
            .collect();
        let (log, truncated) = tail(lines, 200, super::MAX_LOG_BYTES);
        assert!(truncated);
        assert!(serde_json::to_string(&log).unwrap().len() <= super::MAX_LOG_BYTES);
        assert!(log.ends_with('…'));
        assert!(log.lines().last().unwrap().starts_with("999 "));
        // Escaping counts: quotes in structured logs double in size.
        let quoted: Vec<String> = (0..400)
            .map(|i| format!("{{\"n\":{i},\"msg\":\"{}\"}}", "\"".repeat(40)))
            .collect();
        let (log, truncated) = tail(quoted, 400, 4096);
        assert!(truncated && serde_json::to_string(&log).unwrap().len() <= 4096);
        assert!(log.lines().last().unwrap().starts_with("{\"n\":399"));
        let (_, truncated) = tail(vec!["a".into(), "b".into()], 5, 4096);
        assert!(!truncated);
        // One line, cut to its maximum length, is a truncated log too.
        let (log, truncated) = tail(vec!["y".repeat(2000)], 5, 16 * 1024);
        assert!(truncated && log.ends_with('…'));
    }

    #[test]
    fn older_scopes_still_parse() {
        let old = json!({"resources": [], "servers": true});
        let scope = ReadScope::parse(&old).unwrap();
        assert_eq!(scope.needs(), 1);
        assert_eq!(
            serde_json::to_value(&scope).unwrap(),
            json!({"resources": [], "servers": true, "pool": true})
        );
    }

    /// The shape releases up to 1.4.4 read and write back.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Old {
        resources: HashSet<Target>,
        servers: bool,
    }

    fn resource() -> Target {
        Target::Resource {
            org_id: OrgId::from_uuid(Uuid::now_v7()),
            project_id: ProjectId::from_uuid(Uuid::now_v7()),
            environment_id: kubeify_core::EnvironmentId::from_uuid(Uuid::now_v7()),
            resource_id: ResourceId::from_uuid(Uuid::now_v7()),
        }
    }

    #[test]
    fn older_binaries_cannot_read_sealed_scopes() {
        // A transcript that used logs: an older binary sees the reserved
        // target in `resources`, which belongs to no organization.
        let mut scope = ReadScope::default();
        scope.need(resource(), Permission::LogRead);
        let stored = serde_json::to_value(&scope).unwrap();
        let old: Old = serde_json::from_value(stored.clone()).unwrap();
        assert!(old.resources.contains(&super::sealed()), "{stored}");
        assert!(old.resources.iter().any(|t| t.org_id().as_uuid().is_nil()));
        let back = ReadScope::parse(&stored).unwrap();
        assert!(!back.closed && !back.resources.contains(&super::sealed()));
        assert_eq!(back.grants.len(), 1);

        // Written back by an older binary anyway: nobody may read it, and
        // it stays that way when this release writes it again.
        let rewritten = serde_json::to_value(&old).unwrap();
        let closed = ReadScope::parse(&rewritten).unwrap();
        assert!(closed.closed);
        let again = ReadScope::parse(&serde_json::to_value(&closed).unwrap()).unwrap();
        assert!(again.closed);

        // Resources and pool only: not sealed, exact for older binaries,
        // and their write-back keeps `servers` as it was.
        let mut plain = ReadScope::default();
        plain.need(resource(), Permission::ResourceRead);
        let stored = serde_json::to_value(&plain).unwrap();
        let old: Old = serde_json::from_value(stored).unwrap();
        assert!(!old.servers && !old.resources.contains(&super::sealed()));
        let back = ReadScope::parse(&serde_json::to_value(&old).unwrap()).unwrap();
        assert!(!back.closed && !back.pool && back.resources.len() == 1);
    }

    #[test]
    fn unknown_tool_names_are_not_stored() {
        assert_eq!(super::trace_name("get_resource"), "get_resource");
        assert_eq!(super::trace_name("<img src=x>"), "unknown_tool");
    }
}
