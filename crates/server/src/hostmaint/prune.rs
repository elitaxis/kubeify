//! Docker prune: an exact plan first, then only a confirmed subset of it.
//!
//! The plan is computed here from the agent's inventory and what the
//! control plane knows must stay ([`kubeify_core::hostmaint::prune`]):
//! images of retained releases and rollback targets (every deployment on
//! the server whose images were not retired, including in-flight ones),
//! Kubeify's pinned system images, and the volumes of live resources. The
//! execution sends the protected references again and the agent
//! re-checks every object right before removing it.

use std::collections::BTreeSet;
use std::time::Duration;

use kubeify_core::hostmaint::prune::{
    self as core_prune, Candidate, Inventory, Keep, ObjectKind, Protected,
};
use kubeify_core::{Error as CoreError, FieldError};
use kubeify_db::hostmaint as db;
use kubeify_db::servers::{CommandState, Server};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::hub;
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::state::AppState;

/// How long a plan can be executed.
pub const PLAN_TTL: time::Duration = time::Duration::minutes(30);

/// Docker disk usage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = DockerDiskUsage)]
pub struct DockerUsage {
    /// Images.
    pub images_bytes: u64,
    /// Containers' writable layers.
    pub containers_bytes: u64,
    /// Volumes.
    pub volumes_bytes: u64,
    /// Build cache.
    pub build_cache_bytes: u64,
    /// What the Engine reports as reclaimable.
    pub reclaimable_bytes: u64,
}

/// A prune plan (exactly what can be removed, and what never is).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = DockerPrunePlan)]
pub struct PrunePlanView {
    /// Plan ID (needed to execute it; valid 30 minutes).
    pub id: Uuid,
    /// Server.
    pub server_id: Uuid,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Expires.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Removable objects (`default_selected`: Kubeify's own leftovers).
    pub candidates: Vec<Candidate>,
    /// Unused objects that stay, with the reason.
    pub protected: Vec<Protected>,
    /// Docker disk usage now.
    pub usage: DockerUsage,
    /// Bytes the pre-selected candidates free.
    pub default_bytes: u64,
}

/// Stored plan contents.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    candidates: Vec<Candidate>,
    protected: Vec<Protected>,
    usage: DockerUsage,
}

/// What was removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = DockerPruneItem)]
pub struct PruneItemResult {
    /// `image`, `container`, `volume`, `build_cache`.
    pub kind: String,
    /// ID or name.
    pub id: String,
    /// Bytes.
    pub size: u64,
    /// Why it was skipped (empty: removed).
    pub reason: String,
}

/// Result of an executed prune.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = DockerPruneResult)]
pub struct PruneResultView {
    /// Removed objects.
    pub removed: Vec<PruneItemResult>,
    /// Objects skipped at the last check (now in use, protected, gone).
    pub skipped: Vec<PruneItemResult>,
    /// Bytes freed.
    pub reclaimed_bytes: u64,
}

fn invalid(field: &str, code: &str, message: String) -> CoreError {
    CoreError::InvalidInput(vec![FieldError {
        field: field.into(),
        code: code.into(),
        message,
    }])
}

fn inventory(inv: &pb::DockerInventory) -> Inventory {
    Inventory {
        images: inv
            .images
            .iter()
            .map(|i| core_prune::ImageInfo {
                id: i.id.clone(),
                repo_tags: i.repo_tags.clone(),
                repo_digests: i.repo_digests.clone(),
                size: i.size,
                created: i.created,
                labels: i.labels.clone().into_iter().collect(),
                containers: i.containers,
            })
            .collect(),
        containers: inv
            .containers
            .iter()
            .map(|c| core_prune::ContainerInfo {
                id: c.id.clone(),
                name: c.name.clone(),
                image: c.image.clone(),
                image_id: c.image_id.clone(),
                state: c.state.clone(),
                labels: c.labels.clone().into_iter().collect(),
                size: c.size,
                created: c.created,
            })
            .collect(),
        volumes: inv
            .volumes
            .iter()
            .map(|v| core_prune::VolumeInfo {
                name: v.name.clone(),
                labels: v.labels.clone().into_iter().collect(),
                containers: v.containers,
                size: v.size,
            })
            .collect(),
        build_cache_unused_entries: inv.build_cache_unused_entries,
        build_cache_unused_bytes: inv.build_cache_unused_bytes,
    }
}

/// Images a deployment runs (compose releases run several).
fn deployment_images(image: Option<&str>, digest: Option<&str>, config: &Value) -> Vec<String> {
    let mut v: Vec<String> = image.into_iter().chain(digest).map(str::to_owned).collect();
    for s in config["compose"]["services"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(i) = s["image"].as_str() {
            v.push(i.to_owned());
        }
    }
    v
}

/// What must stay on `server`.
async fn keep(state: &AppState, server: Uuid) -> Result<Keep, CoreError> {
    let mut k = Keep::default();
    for (image, digest, config, retained) in db::deployment_images(&state.pool, server).await? {
        let refs = deployment_images(image.as_deref(), digest.as_deref(), &config);
        if retained {
            k.retained_images.extend(refs.iter().cloned());
        }
        k.kubeify_images.extend(refs);
    }
    let d = &state.config.deploy;
    k.system_images.extend([
        d.edge_image.clone(),
        d.probe_image.clone(),
        d.buildkit_image.clone(),
        d.registry_image.clone(),
        crate::backup::HELPER_IMAGE.to_owned(),
        crate::k8s::files::HELPER_IMAGE.to_owned(),
        kubeify_core::vulnscan::TRIVY_IMAGE.to_owned(),
    ]);
    k.managed_registry = kubeify_db::builds::managed_registry(&state.pool)
        .await
        .ok()
        .and_then(|r| r.address);
    k.live_resources = db::live_resource_ids(&state.pool)
        .await?
        .into_iter()
        .map(|u| u.to_string())
        .collect();
    Ok(k)
}

fn usage_of(u: Option<&pb::DockerDiskUsage>) -> DockerUsage {
    u.map(|u| DockerUsage {
        images_bytes: u.images_bytes,
        containers_bytes: u.containers_bytes,
        volumes_bytes: u.volumes_bytes,
        build_cache_bytes: u.build_cache_bytes,
        reclaimable_bytes: u.reclaimable_bytes,
    })
    .unwrap_or_default()
}

/// Computes and stores a plan.
///
/// # Errors
///
/// Agent unreachable, database errors.
pub async fn plan(
    state: &AppState,
    server: &Server,
    by: Option<Uuid>,
) -> Result<PrunePlanView, CoreError> {
    let hub = hub(state)?;
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(30),
        timeout: Some(Duration::from_secs(180)),
        idempotency_key: None,
        requested_by: by.map_or_else(|| "system".into(), |u| format!("user:{u}")),
    };
    let o = hub
        .run(server.id, &AgentCommand::DockerInventory, &opts)
        .await
        .map_err(|e| {
            CoreError::Unavailable(format!(
                "Kubeify couldn’t reach the server. Check its connection. Details: {e}"
            ))
        })?;
    let inv = match (o.state, o.output) {
        (CommandState::Succeeded, Some(CommandOutput::DockerInventory(i))) => i,
        (s, _) => {
            return Err(CoreError::Unavailable(o.error_message.unwrap_or_else(
                || {
                    format!(
                        "Docker couldn’t list what’s on disk. Result: {}",
                        s.as_str()
                    )
                },
            )));
        }
    };
    let k = keep(state, server.id.as_uuid()).await?;
    let p = core_prune::plan(&inventory(&inv), &k);
    let usage = usage_of(inv.usage.as_ref());
    let protected_images: Vec<String> = k
        .retained_images
        .iter()
        .chain(&k.system_images)
        .cloned()
        .collect();
    let id = Uuid::now_v7();
    let now = OffsetDateTime::now_utc();
    let stored = Stored {
        candidates: p.candidates.clone(),
        protected: p.protected.clone(),
        usage: usage.clone(),
    };
    let value = serde_json::to_value(&stored).map_err(|e| {
        CoreError::Internal(format!("Kubeify couldn’t save the cleanup plan. Details: {e}").into())
    })?;
    db::insert_prune_plan(
        &state.pool,
        id,
        server.id.as_uuid(),
        &value,
        &protected_images,
        by,
        now + PLAN_TTL,
    )
    .await?;
    let default_bytes = p
        .candidates
        .iter()
        .filter(|c| c.default_selected)
        .map(|c| c.size)
        .sum();
    Ok(PrunePlanView {
        id,
        server_id: server.id.as_uuid(),
        created_at: now,
        expires_at: now + PLAN_TTL,
        candidates: p.candidates,
        protected: p.protected,
        usage,
        default_bytes,
    })
}

/// The selection to execute (`None`: the plan's pre-selected objects).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = DockerPruneSelection)]
pub struct Selection {
    /// IDs of the candidates to remove (images, containers, `build-cache`).
    pub ids: Option<Vec<String>>,
    /// Volumes to remove (each must be listed by name; never implied).
    #[serde(default)]
    pub volumes: Vec<String>,
}

/// The checked selection: candidates that will be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The command.
    pub command: pb::DockerPruneExecute,
    /// What it covers.
    pub items: Vec<Candidate>,
}

/// Checks a selection against a stored plan.
///
/// # Errors
///
/// `422`: unknown IDs, volumes through `ids`, expired or executed plan.
pub fn check(plan: &db::PrunePlan, sel: &Selection) -> Result<Checked, CoreError> {
    let stored: Stored = serde_json::from_value(plan.plan.clone()).map_err(|e| {
        CoreError::Internal(format!("Kubeify couldn’t read the cleanup plan. Details: {e}").into())
    })?;
    let by_id = |kind: ObjectKind, id: &str| {
        stored
            .candidates
            .iter()
            .find(|c| c.kind == kind && c.id == id)
            .cloned()
    };
    let mut items: Vec<Candidate> = Vec::new();
    match &sel.ids {
        None => items.extend(
            stored
                .candidates
                .iter()
                .filter(|c| c.default_selected && c.kind != ObjectKind::Volume)
                .cloned(),
        ),
        Some(ids) => {
            for id in ids {
                let found = stored
                    .candidates
                    .iter()
                    .find(|c| &c.id == id && c.kind != ObjectKind::Volume)
                    .cloned();
                match found {
                    Some(c) => items.push(c),
                    None if stored.candidates.iter().any(|c| &c.id == id) => {
                        return Err(invalid(
                            "ids",
                            "volume_needs_explicit_listing",
                            format!("Select {id} under storage volumes."),
                        ));
                    }
                    None => {
                        return Err(invalid(
                            "ids",
                            "not_in_plan",
                            format!(
                                "You can’t remove {id} with this plan. It may be protected or in use."
                            ),
                        ));
                    }
                }
            }
        }
    }
    for v in &sel.volumes {
        match by_id(ObjectKind::Volume, v) {
            Some(c) => items.push(c),
            None => {
                return Err(invalid(
                    "volumes",
                    "not_in_plan",
                    format!(
                        "You can’t remove storage volume {v}. It’s in use, protected or already gone."
                    ),
                ));
            }
        }
    }
    let mut seen = BTreeSet::new();
    items.retain(|c| seen.insert((c.kind, c.id.clone())));
    if items.is_empty() {
        return Err(invalid(
            "ids",
            "nothing_selected",
            "Select something to remove first.".into(),
        ));
    }
    let pick = |kind: ObjectKind| -> Vec<String> {
        items
            .iter()
            .filter(|c| c.kind == kind)
            .map(|c| c.id.clone())
            .collect()
    };
    let command = pb::DockerPruneExecute {
        image_ids: pick(ObjectKind::Image),
        container_ids: pick(ObjectKind::Container),
        volume_names: pick(ObjectKind::Volume),
        build_cache: items.iter().any(|c| c.kind == ObjectKind::BuildCache),
        protected_images: plan.protected_images.clone(),
        live_resources: Vec::new(),
    };
    Ok(Checked { command, items })
}

/// The command with the plan's protected images plus what must stay now
/// (`fresh`): retained/system images and the live resources whose volumes
/// are kept.
#[must_use]
pub fn with_fresh_protection(cmd: &pb::DockerPruneExecute, fresh: &Keep) -> pb::DockerPruneExecute {
    let mut images: BTreeSet<String> = cmd.protected_images.iter().cloned().collect();
    images.extend(fresh.retained_images.iter().cloned());
    images.extend(fresh.system_images.iter().cloned());
    let mut live: BTreeSet<String> = cmd.live_resources.iter().cloned().collect();
    live.extend(fresh.live_resources.iter().cloned());
    pb::DockerPruneExecute {
        protected_images: images.into_iter().collect(),
        live_resources: live.into_iter().collect(),
        ..cmd.clone()
    }
}

/// Executes a checked selection on the agent.
///
/// # Errors
///
/// Agent errors.
pub async fn execute(
    state: &AppState,
    server: &Server,
    plan: Uuid,
    checked: &Checked,
    by: Option<Uuid>,
) -> Result<PruneResultView, CoreError> {
    let hub = hub(state)?;
    // What must stay is recomputed now (a deployment or resource may have
    // appeared since the plan); the agent re-checks against its inventory.
    let fresh = keep(state, server.id.as_uuid()).await?;
    let command = with_fresh_protection(&checked.command, &fresh);
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(30),
        timeout: Some(Duration::from_secs(1800)),
        idempotency_key: Some(format!("prune:{plan}")),
        requested_by: by.map_or_else(|| "system".into(), |u| format!("user:{u}")),
    };
    let o = hub
        .run(
            server.id,
            &AgentCommand::DockerPruneExecute(Box::new(command)),
            &opts,
        )
        .await
        .map_err(|e| {
            CoreError::Unavailable(format!(
                "Kubeify couldn’t reach the server. Check its connection. Details: {e}"
            ))
        })?;
    let r = match (o.state, o.output) {
        (CommandState::Succeeded, Some(CommandOutput::DockerPrune(r))) => r,
        (s, _) => {
            return Err(CoreError::Unavailable(o.error_message.unwrap_or_else(
                || format!("Disk cleanup ended with this result: {}", s.as_str()),
            )));
        }
    };
    let conv = |v: &[pb::docker_prune_result::Item]| -> Vec<PruneItemResult> {
        v.iter()
            .map(|i| PruneItemResult {
                kind: i.kind.clone(),
                id: i.id.clone(),
                size: i.size,
                reason: i.reason.clone(),
            })
            .collect()
    };
    let view = PruneResultView {
        removed: conv(&r.removed),
        skipped: conv(&r.skipped),
        reclaimed_bytes: r.reclaimed_bytes,
    };
    if let Ok(v) = serde_json::to_value(&view) {
        let _ = db::set_prune_result(&state.pool, plan, &v).await;
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_plan() -> db::PrunePlan {
        let c = |kind, id: &str, sel| Candidate {
            kind,
            id: id.into(),
            name: id.into(),
            size: 10,
            kubeify: sel,
            default_selected: sel,
            reason: String::new(),
        };
        let stored = Stored {
            candidates: vec![
                c(ObjectKind::Image, "sha256:old", true),
                c(ObjectKind::Image, "sha256:theirs", false),
                c(ObjectKind::Container, "c1", true),
                c(ObjectKind::Volume, "vol", false),
                c(ObjectKind::BuildCache, "build-cache", true),
            ],
            protected: Vec::new(),
            usage: DockerUsage::default(),
        };
        db::PrunePlan {
            id: Uuid::nil(),
            server_id: Uuid::nil(),
            plan: serde_json::to_value(stored).unwrap(),
            protected_images: vec!["app@sha256:keep".into()],
            created_by: None,
            created_at: OffsetDateTime::now_utc(),
            expires_at: OffsetDateTime::now_utc(),
            executed_at: None,
            result: None,
        }
    }

    #[test]
    fn default_selection_never_includes_volumes_or_foreign_objects() {
        let p = stored_plan();
        let c = check(&p, &Selection::default()).unwrap();
        assert_eq!(c.command.image_ids, ["sha256:old"]);
        assert_eq!(c.command.container_ids, ["c1"]);
        assert!(c.command.volume_names.is_empty());
        assert!(c.command.build_cache);
        assert_eq!(c.command.protected_images, ["app@sha256:keep"]);
    }

    /// L3: protection is recomputed at execution, not frozen at planning.
    #[test]
    fn execution_adds_what_must_stay_now() {
        let p = stored_plan();
        let c = check(&p, &Selection::default()).unwrap();
        let fresh = Keep {
            retained_images: ["app@sha256:new-release".to_owned()].into(),
            system_images: ["edge:1".to_owned()].into(),
            live_resources: ["res-created-after-the-plan".to_owned()].into(),
            ..Keep::default()
        };
        let cmd = with_fresh_protection(&c.command, &fresh);
        for img in ["app@sha256:keep", "app@sha256:new-release", "edge:1"] {
            assert!(cmd.protected_images.iter().any(|i| i == img), "{img}");
        }
        assert_eq!(cmd.live_resources, ["res-created-after-the-plan"]);
        assert_eq!(cmd.image_ids, c.command.image_ids);
    }

    #[test]
    fn explicit_selection() {
        let p = stored_plan();
        let c = check(
            &p,
            &Selection {
                ids: Some(vec!["sha256:theirs".into()]),
                volumes: vec!["vol".into()],
            },
        )
        .unwrap();
        assert_eq!(c.command.image_ids, ["sha256:theirs"]);
        assert_eq!(c.command.volume_names, ["vol"]);
        assert!(!c.command.build_cache);
        // A volume through `ids` is refused; unknown IDs too.
        assert!(
            check(
                &p,
                &Selection {
                    ids: Some(vec!["vol".into()]),
                    volumes: vec![]
                }
            )
            .is_err()
        );
        assert!(
            check(
                &p,
                &Selection {
                    ids: Some(vec!["sha256:keep".into()]),
                    volumes: vec![]
                }
            )
            .is_err()
        );
        assert!(
            check(
                &p,
                &Selection {
                    ids: Some(vec![]),
                    volumes: vec!["nope".into()]
                }
            )
            .is_err()
        );
        assert!(
            check(
                &p,
                &Selection {
                    ids: Some(vec![]),
                    volumes: vec![]
                }
            )
            .is_err()
        );
    }
}
