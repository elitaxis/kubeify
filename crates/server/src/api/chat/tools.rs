//! Narrow, read-only projections. Tool arguments are untrusted, including
//! IDs, organization claims, labels and any proposed operation.

use std::collections::{HashMap, HashSet};

use kubeify_core::authz::{self, Actor, Permission, Target};
use kubeify_core::{OrgId, ResourceId};
use kubeify_db::{attention, servers, tenancy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{ChatAction, ChatOperation};
use crate::actor::Caller;
use crate::api::{projects, resources};
use crate::error::ApiError;
use crate::state::AppState;

/// Keep the grants needed to read the *whole* conversation, including
/// results no longer present in the model's context window.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct ReadScope {
    resources: HashSet<Target>,
    servers: bool,
}

impl ReadScope {
    pub(super) fn parse(value: &Value) -> Result<Self, ApiError> {
        Self::deserialize(value).map_err(ApiError::internal)
    }

    pub(super) fn allowed(&self, actor: &Actor, org: OrgId) -> bool {
        actor.is_member_of(org)
            && (!self.servers || authz::authorize_pool_read(actor).is_ok())
            && self.resources.iter().all(|target| {
                target.org_id() == org
                    && authz::visible(actor, target)
                    && authz::authorize(actor, Permission::ResourceRead, target).is_ok()
            })
    }
}

pub(super) fn definitions(actor: &Actor) -> Value {
    let mut tools = vec![
        json!({"type":"function","function":{
            "name":"list_resources",
            "description":"List up to 100 visible resources in this organization, with project, environment, live status and available operations. Filter by name when needed.",
            "parameters":{"type":"object","properties":{"name":{"type":"string"}},"additionalProperties":false}
        }}),
        json!({"type":"function","function":{
            "name":"propose_action",
            "description":"Propose one requested operation for the user's confirmation. Does not execute it. Use list_resources first to identify the right ID.",
            "parameters":{"type":"object","properties":{
                "resource_id":{"type":"string"},
                "operation":{"type":"string","enum":["deploy","restart","stop","start"]}
            },"required":["resource_id","operation"],"additionalProperties":false}
        }}),
    ];
    if authz::authorize_pool_read(actor).is_ok() {
        tools.push(json!({"type":"function","function":{
            "name":"list_servers",
            "description":"Show server availability and last detected package, security and reboot updates.",
            "parameters":{"type":"object","properties":{},"additionalProperties":false}
        }}));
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

async fn list_resources(
    state: &AppState,
    actor: &Actor,
    org: OrgId,
    scope: &mut ReadScope,
    query: &str,
) -> Result<Value, ApiError> {
    let names: HashMap<_, _> = tenancy::list_projects(&state.pool, org, false)
        .await?
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    let filter = query.to_lowercase();
    let mut items = Vec::new();
    for r in tenancy::project_resource_states(&state.pool, org).await? {
        let target = Target::Resource {
            org_id: org,
            project_id: r.project_id,
            environment_id: r.environment_id,
            resource_id: r.resource_id,
        };
        if !authz::visible(actor, &target)
            || authz::authorize(actor, Permission::ResourceRead, &target).is_err()
            || !r.resource_name.to_lowercase().contains(&filter)
        {
            continue;
        }
        if items.len() == 100 {
            return Ok(json!({"resources":items,"truncated":true}));
        }
        let mut operations = Vec::new();
        if !matches!(r.kind.as_str(), "volume" | "cron") {
            if authz::authorize(actor, Permission::DeployCreate, &target).is_ok() {
                operations.push(ChatOperation::Deploy);
            }
            if r.deployed && authz::authorize(actor, Permission::ResourceOperate, &target).is_ok() {
                operations.extend_from_slice(lifecycle_operations(&r.desired_state));
            }
        }
        scope.resources.insert(target);
        items.push(json!({
            "resource_id":r.resource_id, "name":r.resource_name, "kind":r.kind,
            "project":names.get(&r.project_id), "environment":r.environment_name,
            "state":projects::summary_state(&r), "operations":operations
        }));
    }
    Ok(json!({"resources":items,"truncated":false}))
}

async fn list_servers(state: &AppState) -> Result<Value, ApiError> {
    let scans: HashMap<_, _> = attention::host_update_summaries(&state.pool)
        .await?
        .into_iter()
        .map(|s| (s.server_id, s))
        .collect();
    let servers = servers::list_servers(&state.pool, false).await?;
    let items: Vec<_> = servers
        .iter()
        .take(100)
        .map(|s| {
            let updates = scans.get(&s.id.as_uuid()).map(|scan| {
                json!({
                    "scanned_at": scan.scanned_at.to_string(), "packages": scan.packages,
                    "security": scan.security, "reboot_required":scan.reboot_required
                })
            });
            json!({"name":s.name,"status":s.status.as_str(),"updates":updates})
        })
        .collect();
    Ok(json!({"servers":items,"truncated":servers.len()>100}))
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

pub(super) async fn run(
    state: &AppState,
    caller: &Caller,
    org: OrgId,
    scope: &mut ReadScope,
    name: &str,
    args: Value,
) -> Result<Outcome, ApiError> {
    let refused =
        || Outcome::Data(json!({"error":"Unknown or unavailable tool, resource or operation."}));
    match name {
        "list_resources" => {
            let query = args["name"].as_str().unwrap_or_default();
            Ok(Outcome::Data(
                list_resources(state, &caller.actor, org, scope, query).await?,
            ))
        }
        "list_servers" if authz::authorize_pool_read(&caller.actor).is_ok() => {
            scope.servers = true;
            Ok(Outcome::Data(list_servers(state).await?))
        }
        "propose_action" => {
            let Ok(Proposal {
                resource_id,
                operation,
            }) = serde_json::from_value(args)
            else {
                return Ok(refused());
            };
            let id = ResourceId::from_uuid(resource_id);
            let Ok(r) =
                resources::load_authorized(state, caller, id, Permission::ResourceRead).await
            else {
                return Ok(refused());
            };
            let target = resources::resource_target(&r);
            let required = match operation {
                ChatOperation::Deploy => Permission::DeployCreate,
                _ if r.current_deployment_id.is_some()
                    && lifecycle_operations(&r.desired_state).contains(&operation) =>
                {
                    Permission::ResourceOperate
                }
                _ => return Ok(refused()),
            };
            if r.org_id != org
                || matches!(r.kind.as_str(), "volume" | "cron")
                || caller.authorize(required, &target).is_err()
            {
                return Ok(refused());
            }
            scope.resources.insert(target);
            Ok(Outcome::Proposal(ChatAction {
                resource_id,
                operation,
                resource_name: r.name,
            }))
        }
        _ => Ok(refused()),
    }
}

#[cfg(test)]
mod tests {
    use super::{ChatOperation, lifecycle_operations};

    #[test]
    fn stopped_releases_can_start_but_cannot_restart() {
        assert_eq!(lifecycle_operations("stopped"), &[ChatOperation::Start]);
        assert!(lifecycle_operations("running").contains(&ChatOperation::Restart));
    }
}
