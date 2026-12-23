//! Planning a run: which items, exactly which packages and versions, and
//! what happens to the server's workloads.
//!
//! **Docker mode has nowhere to migrate to** (D11: an app lives on exactly
//! one server), so for Docker/containerd updates and reboots "drain" is a
//! planned outage: the server's running resources stop in order (apps
//! first, databases last), the change is applied, and they start again in
//! reverse (databases first) with a health check each. The plan lists
//! every affected resource and needs the server's name typed to confirm.
//! In a k3s cluster, nodes drain through the Eviction API (pods move to
//! other nodes; PodDisruptionBudgets hold) — that is the migration.

use std::collections::BTreeSet;

use kubeify_core::hostmaint::Component;
use kubeify_core::hostmaint::plan::{DrainResource, start_order, stop_order};
use kubeify_core::{Error as CoreError, FieldError};
use kubeify_db::servers::Server;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Membership;
use super::items::{ItemAction, UpdateItemView};
use crate::state::AppState;

/// An item's label after another word: "Update web router", but "Update
/// Docker".
pub(super) fn in_sentence(label: &str) -> String {
    const COMMON: [&str; 4] = ["Operating system", "Kernel", "Web router", "Main Kubeify"];
    if COMMON.iter().any(|c| label.starts_with(c)) {
        label[..1].to_ascii_lowercase() + &label[1..]
    } else {
        label.to_owned()
    }
}

/// A package with the versions confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = UpdatePackageTarget)]
pub struct PackageTarget {
    /// Name.
    pub name: String,
    /// Installed version when planned.
    pub from: String,
    /// Version to install.
    pub to: String,
}

/// One item of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = HostUpdateItem)]
pub struct RunItem {
    /// Component (`os`, `docker`, ..., or `reboot`).
    pub component: String,
    /// Display name.
    pub label: String,
    /// Packages (package items).
    pub packages: Vec<PackageTarget>,
    /// Version before (non-package items).
    pub from: Option<String>,
    /// Target version (k3s) or image (Traefik).
    pub to: Option<String>,
}

/// A workload affected by a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = AffectedResource)]
pub struct AffectedResource {
    /// Resource ID.
    pub id: uuid::Uuid,
    /// Slug.
    pub slug: String,
    /// Kind (`app`, `database`, ...).
    pub kind: String,
    /// `Project / Environment`.
    pub location: String,
}

/// What a run will do to workloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = HostUpdatePlan)]
pub struct DrainPlan {
    /// Resources stopped, in this order (apps first, databases last);
    /// they start again in reverse order.
    pub stop_order: Vec<AffectedResource>,
    /// The Docker Engine restarts (Docker or containerd item).
    pub restarts_docker: bool,
    /// A k3s cluster upgrade runs (every node, one at a time).
    pub cluster_upgrade: Option<String>,
    /// The kernel is staged: a reboot (confirmed separately) is needed.
    pub reboot_after: bool,
    /// The server reboots (reboot runs).
    pub reboots: bool,
    /// Typing the server's name is required.
    pub confirm_required: bool,
    /// Plain-language notes (control-plane host, outage, …).
    pub notes: Vec<String>,
    /// Started by the automatic security updates policy (security
    /// packages only; never a reboot).
    #[serde(default)]
    pub automatic: bool,
}

fn invalid(field: &str, code: &str, message: String) -> CoreError {
    CoreError::InvalidInput(vec![FieldError {
        field: field.into(),
        code: code.into(),
        message,
    }])
}

/// Running resources on `server`, in stop order.
///
/// # Errors
///
/// Database errors.
pub async fn affected(
    state: &AppState,
    server: uuid::Uuid,
) -> Result<Vec<AffectedResource>, CoreError> {
    let placed = kubeify_db::hostmaint::placed_resources(&state.pool, server).await?;
    let resources: Vec<DrainResource> = placed
        .iter()
        .map(|r| DrainResource {
            id: r.id.to_string(),
            slug: r.slug.clone(),
            kind: r.kind.clone(),
            desired_state: r.desired_state.clone(),
            location: format!("{} / {}", r.project, r.environment),
        })
        .collect();
    Ok(stop_order(&resources)
        .into_iter()
        .filter_map(|r| {
            Some(AffectedResource {
                id: r.id.parse().ok()?,
                slug: r.slug,
                kind: r.kind,
                location: r.location,
            })
        })
        .collect())
}

/// The start order of a confirmed plan.
#[must_use]
pub fn starts(plan: &DrainPlan) -> Vec<String> {
    let as_drain: Vec<DrainResource> = plan
        .stop_order
        .iter()
        .map(|r| DrainResource {
            id: r.id.to_string(),
            slug: r.slug.clone(),
            kind: r.kind.clone(),
            desired_state: "running".into(),
            location: r.location.clone(),
        })
        .collect();
    start_order(&as_drain).into_iter().map(|r| r.id).collect()
}

/// Plans an update run of `components` (`all` = every updatable item),
/// limiting the OS item to `os_packages` when given.
///
/// # Errors
///
/// `422` for unknown, up-to-date or not-updatable-here items.
pub async fn update(
    state: &AppState,
    server: &Server,
    m: &Membership,
    list: &[UpdateItemView],
    components: &[String],
    os_packages: Option<&[String]>,
) -> Result<(Vec<RunItem>, DrainPlan), CoreError> {
    let all = components.iter().any(|c| c == "all");
    let mut wanted: Vec<&UpdateItemView> = Vec::new();
    for item in list {
        let named = components.iter().any(|c| c == &item.component);
        if all && item.action == ItemAction::Update || named {
            wanted.push(item);
        }
    }
    for c in components {
        if c == "all" {
            continue;
        }
        let Some(item) = list.iter().find(|i| &i.component == c) else {
            return Err(invalid(
                "items",
                "unknown_item",
                format!("This server can’t update “{c}”. Choose an item from its list of updates."),
            ));
        };
        match item.action {
            ItemAction::Update => {}
            ItemAction::SelfUpdate => {
                return Err(invalid(
                    "items",
                    "self_update_item",
                    format!(
                        "Update {} with Kubeify in Settings → Updates.",
                        in_sentence(&item.label)
                    ),
                ));
            }
            ItemAction::None => {
                return Err(invalid(
                    "items",
                    "nothing_to_update",
                    format!(
                        "No update is available for {}.{}",
                        item.label,
                        item.note
                            .as_deref()
                            .map(|n| format!(" {n}"))
                            .unwrap_or_default()
                    ),
                ));
            }
        }
    }
    if wanted.is_empty() {
        return Err(invalid(
            "items",
            "nothing_to_update",
            "There are no updates to install.".into(),
        ));
    }
    wanted.sort_by_key(|i| Component::parse(&i.component).map_or(99, Component::order));
    if let Some(only) = os_packages
        && let Some(os) = wanted
            .iter()
            .find(|i| i.component == Component::Os.as_str())
        && let Some(bad) = only
            .iter()
            .find(|n| !os.packages.iter().any(|p| &p.name == *n))
    {
        return Err(invalid(
            "os_packages",
            "unknown_package",
            format!("No update is available for {bad} on this server."),
        ));
    }
    let picks: Vec<Pick<'_>> = wanted
        .into_iter()
        .map(|item| Pick {
            item,
            only: (item.component == Component::Os.as_str())
                .then(|| os_packages.map(|o| o.iter().cloned().collect()))
                .flatten(),
        })
        .collect();
    build(state, server, m, &picks).await
}

/// An item of a run, limited to some of its packages (`None`: all).
#[derive(Debug, Clone)]
pub struct Pick<'a> {
    /// The item.
    pub item: &'a UpdateItemView,
    /// Only these packages.
    pub only: Option<BTreeSet<String>>,
}

/// The run items and drain plan of `picks` (sorted by component order).
///
/// # Errors
///
/// Database errors.
pub async fn build(
    state: &AppState,
    server: &Server,
    m: &Membership,
    picks: &[Pick<'_>],
) -> Result<(Vec<RunItem>, DrainPlan), CoreError> {
    let mut items = Vec::new();
    let mut plan = DrainPlan::default();
    for pick in picks {
        let item = pick.item;
        let component = Component::parse(&item.component).unwrap_or(Component::Os);
        let mut packages: Vec<PackageTarget> = item
            .packages
            .iter()
            .map(|p| PackageTarget {
                name: p.name.clone(),
                from: p.current.clone(),
                to: p.latest.clone(),
            })
            .collect();
        if let Some(only) = &pick.only {
            packages.retain(|p| only.contains(&p.name));
        }
        match component {
            Component::Docker | Component::Containerd => plan.restarts_docker = true,
            Component::Kernel => plan.reboot_after = true,
            Component::K3s => {
                plan.cluster_upgrade = Some(format!(
                    "cluster {} to {}",
                    m.cluster_name.as_deref().unwrap_or("?"),
                    item.target.as_deref().unwrap_or("?")
                ));
            }
            _ => {}
        }
        items.push(RunItem {
            component: item.component.clone(),
            label: item.label.clone(),
            packages,
            from: item.current.clone(),
            to: match component {
                Component::K3s => item.target.clone(),
                Component::Traefik => Some(state.config.deploy.edge_image.clone()),
                // OS updates are many packages: their versions are in
                // `packages`; `latest` is only a display summary.
                Component::Os => None,
                _ => item.latest.clone(),
            },
        });
    }
    if plan.restarts_docker {
        plan.stop_order = affected(state, server.id.as_uuid()).await?;
        plan.notes.push(if plan.stop_order.is_empty() {
            "Docker restarts. No Kubeify apps or databases run on this server.".into()
        } else {
            format!(
                "Planned outage during the Docker update. Resources that will stop: {}. There’s nowhere to move them in Docker mode. Kubeify restarts databases first and checks that everything works.",
                plan.stop_order.len()
            )
        });
        if server.is_control_plane {
            plan.notes.push(
                "This server runs Kubeify. The dashboard and API will be unavailable while Docker restarts."
                    .into(),
            );
        }
    }
    if let Some(c) = &plan.cluster_upgrade {
        plan.notes.push(format!(
            "Kubeify upgrades {c} one server at a time, managers first. It moves apps within their availability limits, checks each server after upgrading and allows new apps again. If a server fails, Kubeify restores its previous k3s version."
        ));
    }
    if plan.reboot_after {
        plan.notes.push(
            "The new kernel takes effect after you restart the server. You start and confirm the restart separately."
                .into(),
        );
    }
    // An agent before guarded updates (Sol R2 #1) installs what the package
    // manager resolves at that moment: it neither stops workloads for a
    // runtime pulled in as a dependency nor stops at the window's end.
    let packages = items
        .iter()
        .any(|i| !matches!(i.component.as_str(), "k3s" | "traefik") && !i.packages.is_empty());
    if packages
        && !super::auto::guarded_agents(state)
            .await?
            .contains(&server.id.as_uuid())
    {
        plan.notes.push(
            "Update the Kubeify agent first. This older version doesn’t check what else an update installs. It can update Docker or the software that runs apps without stopping them first, and can start changes after the maintenance window ends."
                .into(),
        );
    }
    plan.confirm_required = plan.restarts_docker || plan.cluster_upgrade.is_some();
    Ok((items, plan))
}

/// Plans a reboot.
///
/// # Errors
///
/// Database errors.
pub async fn reboot(
    state: &AppState,
    server: &Server,
    m: &Membership,
) -> Result<DrainPlan, CoreError> {
    let mut plan = DrainPlan {
        stop_order: affected(state, server.id.as_uuid()).await?,
        reboots: true,
        confirm_required: true,
        ..DrainPlan::default()
    };
    if !plan.stop_order.is_empty() {
        plan.notes.push(format!(
            "Planned outage during the restart. Resources that will stop: {}. Apps stop first and databases last. Databases start again before apps.",
            plan.stop_order.len()
        ));
    }
    if let Some(node) = &m.node_name {
        plan.notes.push(format!(
            "Kubeify moves apps off {node} in cluster {} before the restart. The server can take new apps again afterwards.",
            m.cluster_name.as_deref().unwrap_or("?")
        ));
    }
    if server.is_control_plane {
        plan.notes.push(
            "This server runs Kubeify. The dashboard and API will be unavailable until it starts again."
                .into(),
        );
    }
    Ok(plan)
}
