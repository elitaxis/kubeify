//! Dedication on the physical host (final council, Sol #1).
//!
//! A server or cluster dedicated to an org lets that org loosen the
//! host-escape rules there ([`super::policy::HOST_ESCAPE_RULES`]), so
//! whatever else runs on those hosts is exposed to it. Three rules keep the
//! boundary on the hosts themselves rather than on one view of them:
//!
//! - **A cluster's dedication is its nodes'.** The servers that are nodes
//!   of a cluster carry the cluster's dedication (their own
//!   `dedicated_org_id`, which Docker placement, builds and the policy
//!   ceiling read). A node's dedication changes only with its cluster's; a
//!   server dedicated to another org cannot join, and a server that hosts
//!   other orgs' resources or builds cannot join a dedicated cluster.
//! - **No change under relaxed workloads.** Changing or removing a
//!   dedication is refused while workloads of the dedicated org that use
//!   host-level access (privileged, host network, host paths, runtime
//!   sockets) run on the target or are being deployed there, and while its
//!   builds run there: stop or move them first.
//! - **Every placement counts, every start is checked.** Deleted
//!   resources and environments count as present until they are purged (a
//!   restore keeps their server or cluster); restoring one onto a target
//!   dedicated to another org is refused, and so is every deploy, start,
//!   restart, scale and cron run there ([`admit`]); the agents leader
//!   reports older placements that contradict a dedication
//!   ([`audit_conflicts`]).
//! - **Host access is remembered.** The first deploy checked against a
//!   dedication that lets the org loosen those rules records it on the
//!   target (`host_access_*`). Changing that target's dedication then
//!   needs `acknowledge_host_access: true` (audited): the org could have
//!   changed the host itself, which should be reprovisioned before it is
//!   shared.

use std::collections::BTreeSet;

use kubeify_core::cluster::ClusterId;
use kubeify_core::deploy::policy::{self as core_policy, RuntimePolicy};
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::{ErrorCode, OrgId, ServerId};
use kubeify_db::dedication::{self as db, Workload};
use serde_json::Value;
use sqlx::PgConnection;

use super::policy::{HOST_ESCAPE_RULES, cap};
use crate::error::ApiError;

fn refusal(message: impl Into<String>, reason: &str) -> ApiError {
    ApiError::new(ErrorCode::Conflict, message)
        .with_extension("reason", Value::String(reason.into()))
}

/// The policy that blocks exactly the host-escape rules.
fn escape_only() -> RuntimePolicy {
    let mut p = RuntimePolicy {
        block_privileged: false,
        block_host_network: false,
        block_host_path_mounts: false,
        block_docker_socket_mounts: false,
        block_root_user: false,
        require_pinned_digest: false,
    };
    let _ = cap(&mut p);
    p
}

/// Whether a spec uses host-level access (any host-escape rule would
/// refuse it).
#[must_use]
pub fn spec_uses_host_access(spec: &ResourceSpec) -> bool {
    core_policy::check(&escape_only(), spec)
        .iter()
        .any(|v| HOST_ESCAPE_RULES.contains(&v.rule.as_str()))
}

/// Whether a workload uses host-level access: its saved spec, its
/// release's spec or any of its release's compose services. Unreadable
/// specs do not count (nothing could have deployed them).
#[must_use]
pub fn uses_host_access(w: &Workload) -> bool {
    let mut specs: Vec<&Value> = vec![&w.spec];
    if let Some(c) = &w.config {
        specs.push(&c["spec"]);
        specs.extend(
            c["compose"]["services"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| &s["spec"]),
        );
    }
    specs.into_iter().any(|v| {
        serde_json::from_value::<ResourceSpec>(v.clone()).is_ok_and(|s| spec_uses_host_access(&s))
    })
}

fn slugs(ws: &[Workload]) -> String {
    let set: BTreeSet<&str> = ws
        .iter()
        .filter(|w| uses_host_access(w))
        .map(|w| w.slug.as_str())
        .collect();
    set.into_iter().collect::<Vec<_>>().join(", ")
}

/// The target of a dedication change.
#[derive(Debug, Clone)]
pub enum Target {
    /// A server outside any cluster.
    Server {
        /// The server.
        id: ServerId,
        /// Its name.
        name: String,
    },
    /// A cluster and its node servers.
    Cluster {
        /// The cluster.
        id: ClusterId,
        /// Its name.
        name: String,
    },
}

impl Target {
    fn name(&self) -> &str {
        match self {
            Self::Server { name, .. } | Self::Cluster { name, .. } => name,
        }
    }
}

/// What a permitted change must also do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Change {
    /// The target had recorded host access, acknowledged by the caller:
    /// the record is cleared with the change (and audited).
    pub acknowledged_host_access: bool,
}

/// Checks a change of `target`'s dedication from `current` to `new` (the
/// caller holds the target's row lock). Refusals are `409` with a
/// `reason`: `relaxed_workloads_present`, `builds_running`,
/// `host_access_acknowledgement_required`, `other_orgs_present`,
/// `server_dedicated_elsewhere`.
pub async fn check_change(
    conn: &mut PgConnection,
    target: &Target,
    current: Option<OrgId>,
    new: Option<OrgId>,
    acknowledge_host_access: bool,
) -> Result<Change, ApiError> {
    let mut out = Change::default();
    if current == new {
        return Ok(out);
    }
    let servers: Vec<(ServerId, String, Option<OrgId>)> = match target {
        Target::Server { id, name } => vec![(*id, name.clone(), current)],
        Target::Cluster { id, .. } => db::member_servers(&mut *conn, *id).await?,
    };
    if let Some(org) = current {
        // Workloads of the dedicated org that use host-level access.
        let mut ws = Vec::new();
        if let Target::Cluster { id, .. } = target {
            ws.extend(db::workloads_on_cluster(&mut *conn, *id, org).await?);
        }
        for (s, _, _) in &servers {
            ws.extend(db::workloads_on_server(&mut *conn, *s, org).await?);
        }
        let relaxed = slugs(&ws);
        if !relaxed.is_empty() {
            return Err(refusal(
                format!(
                    "workloads of the dedicated org that use host-level access (privileged, host \
                     network, host paths or runtime sockets) run on {}: {relaxed}; stop or move \
                     them first",
                    target.name()
                ),
                "relaxed_workloads_present",
            ));
        }
        for (s, name, _) in &servers {
            if db::orgs_building_on_server(&mut *conn, *s)
                .await?
                .contains(&org)
            {
                return Err(refusal(
                    format!(
                        "builds of the dedicated org run on {name}; wait for them to finish first"
                    ),
                    "builds_running",
                ));
            }
        }
        // Host access ever possible there (the cluster or any node).
        let mut since = match target {
            Target::Cluster { id, .. } => db::cluster_host_access(&mut *conn, *id).await?,
            Target::Server { .. } => None,
        };
        for (s, _, _) in &servers {
            if let Some(h) = db::server_host_access(&mut *conn, *s).await?
                && since.is_none_or(|x| h.at < x.at)
            {
                since = Some(h);
            }
        }
        if let Some(h) = since {
            if !acknowledge_host_access {
                let date =
                    h.at.format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default();
                return Err(refusal(
                    format!(
                        "the dedicated org's workloads could use host-level access on {} (since \
                         {date}): they may have changed the host itself. Reprovision the host \
                         before sharing it, then confirm with acknowledge_host_access",
                        target.name()
                    ),
                    "host_access_acknowledgement_required",
                ));
            }
            out.acknowledged_host_access = true;
        }
    }
    if let Some(org) = new {
        // Nobody else on the target's hosts.
        let mut others: BTreeSet<OrgId> = BTreeSet::new();
        if let Target::Cluster { id, .. } = target {
            others.extend(kubeify_db::clusters::orgs_on_cluster(&mut *conn, *id).await?);
        }
        for (s, name, dedicated) in &servers {
            if let Some(d) = dedicated
                && *d != org
                && Some(*d) != current
            {
                return Err(refusal(
                    format!(
                        "{name} is dedicated to another org; return it to the shared pool first"
                    ),
                    "server_dedicated_elsewhere",
                ));
            }
            others.extend(kubeify_db::servers::orgs_on_server(&mut *conn, *s).await?);
            others.extend(db::orgs_building_on_server(&mut *conn, *s).await?);
        }
        others.remove(&org);
        if !others.is_empty() {
            return Err(refusal(
                format!(
                    "resources or builds of {} other org(s) are on {} or its servers (deleted \
                     resources count until they are purged: a restore would bring them back \
                     there); move them, or wait for the purge, first",
                    others.len(),
                    target.name()
                ),
                "other_orgs_present",
            ));
        }
    }
    Ok(out)
}

/// Checks that a server may become a node of a cluster dedicated to
/// `cluster_org` (`None`: shared): its own dedication must match, and a
/// shared server joining a dedicated cluster must host nothing of other
/// orgs. Returns the field error message when it may not.
pub async fn check_join(
    conn: &mut PgConnection,
    server: ServerId,
    server_name: &str,
    server_org: Option<OrgId>,
    cluster_org: Option<OrgId>,
) -> Result<Option<(&'static str, String)>, ApiError> {
    match (server_org, cluster_org) {
        (Some(s), Some(c)) if s != c => Ok(Some((
            "server_dedicated_elsewhere",
            format!("{server_name} is dedicated to another org than the cluster"),
        ))),
        (Some(_), None) => Ok(Some((
            "server_dedicated",
            format!(
                "{server_name} is dedicated to an org but the cluster is shared: its pods would \
                 run next to that org's workloads; dedicate the cluster, or return the server to \
                 the shared pool first"
            ),
        ))),
        (None, Some(c)) => {
            let mut others: BTreeSet<OrgId> =
                kubeify_db::servers::orgs_on_server(&mut *conn, server)
                    .await?
                    .into_iter()
                    .collect();
            others.extend(db::orgs_building_on_server(&mut *conn, server).await?);
            others.remove(&c);
            Ok((!others.is_empty()).then(|| {
                (
                    "other_orgs_present",
                    format!(
                        "{server_name} holds resources or builds of {} other org(s) (deleted \
                         resources count until they are purged); the cluster is dedicated, so \
                         move them first",
                        others.len()
                    ),
                )
            }))
        }
        _ => Ok(None),
    }
}

/// Why `org`'s workloads may not run on their target: the environment's
/// cluster (Kubernetes mode) or `server` (Docker mode) is dedicated to
/// another org (`None`: they may). Placements from before the dedication
/// held on the hosts, and resources restored onto a host dedicated
/// meanwhile, end here (final council round 2, Sol #1).
pub async fn foreign_dedication(
    pool: &sqlx::PgPool,
    org: OrgId,
    environment: kubeify_core::EnvironmentId,
    server: Option<ServerId>,
) -> Result<Option<String>, kubeify_db::DbError> {
    if let Some((cluster, _)) = kubeify_db::clusters::environment_cluster(pool, environment).await?
    {
        let Some(c) = kubeify_db::clusters::get_cluster(pool, cluster).await? else {
            return Ok(None);
        };
        return Ok(c.dedicated_org_id.filter(|o| *o != org).map(|_| {
            format!(
                "the environment's cluster {} is dedicated to another org: its workloads no \
                longer run there; bind the environment to another cluster (or ask an instance \
                admin to change the dedication)",
                c.name
            )
        }));
    }
    let Some(id) = server else {
        return Ok(None);
    };
    let Some(s) = kubeify_db::servers::get_server(pool, id).await? else {
        return Ok(None);
    };
    Ok(s.dedicated_org_id.filter(|o| *o != org).map(|_| {
        format!(
            "server {} is dedicated to another org: this resource no longer runs there; move it \
                to another server (change its placement) and deploy it again",
            s.name
        )
    }))
}

/// Why a Kubernetes-mode release of `org` may not use `server`, the
/// server that builds or resolves its image (`deployments.server_id`, which
/// receives the org's registry credentials): it is dedicated to another
/// org (`None`: it may). [`foreign_dedication`] checks only the cluster in
/// Kubernetes mode; the server may have been dedicated elsewhere since the
/// release was queued.
pub async fn anchor_dedicated_elsewhere(
    pool: &sqlx::PgPool,
    org: OrgId,
    server: ServerId,
) -> Result<Option<String>, kubeify_db::DbError> {
    let Some(s) = kubeify_db::servers::get_server(pool, server).await? else {
        return Ok(None);
    };
    Ok(s.dedicated_org_id.filter(|o| *o != org).map(|_| {
        format!(
            "server {}, which was to resolve this release's image for the cluster, is now \
             dedicated to another org; deploy again to use another server",
            s.name
        )
    }))
}

/// The `409` for [`foreign_dedication`].
#[must_use]
pub fn dedicated_elsewhere(message: String) -> ApiError {
    refusal(message, "target_dedicated_elsewhere")
}

/// Refuses work of `org` on a target dedicated to another org
/// ([`foreign_dedication`]), and on a dedicated build server, which runs
/// builds only (`409`, `reason: server_builds_only`; a resource restored
/// onto one, n54).
pub async fn admit(
    pool: &sqlx::PgPool,
    org: OrgId,
    environment: kubeify_core::EnvironmentId,
    server: Option<ServerId>,
) -> Result<(), ApiError> {
    if let Some(id) = server
        && let Some(s) = kubeify_db::servers::get_server(pool, id).await?
        && s.purpose == kubeify_core::deploy::build::ServerPurpose::Builds
    {
        return Err(refusal(
            format!(
                "server {} is a dedicated build server and runs builds only: move this resource \
                 to another server (its Settings, Server) and deploy it again, or change the \
                 server's purpose in Servers",
                s.name
            ),
            "server_builds_only",
        ));
    }
    match foreign_dedication(pool, org, environment, server).await? {
        Some(m) => Err(dedicated_elsewhere(m)),
        None => Ok(()),
    }
}

/// Reports servers and clusters dedicated to one org that other orgs
/// still use (resources or environments, deleted but restorable ones
/// included): a `dedication_conflict` server event or a cluster warning,
/// at most once a day per message. Deploys of those workloads there are
/// refused ([`admit`]); moving or deleting them is up to their org. Run
/// by the agents leader when it takes the role and every hour. Returns how
/// many targets conflict.
pub async fn audit_conflicts(
    pool: &sqlx::PgPool,
    instance: Option<kubeify_core::InstanceId>,
) -> Result<usize, kubeify_db::DbError> {
    let mut n = 0;
    for c in db::server_conflicts(pool).await? {
        n += 1;
        let msg = format!(
            "dedicated to one org, but resources of other orgs are placed here (from before the \
                dedication held on the hosts): {}. Their deploys here are refused; move or delete \
                them",
            c.slugs.join(", ")
        );
        let id = ServerId::from_uuid(c.id);
        if !kubeify_db::servers::recent_event_with_message(pool, id, "dedication_conflict", &msg, 1)
            .await?
        {
            tracing::warn!(server = %c.id, name = %c.name, resources = %c.slugs.join(","),
                "server dedicated to one org holds other orgs' resources");
            kubeify_db::servers::insert_event(pool, id, "dedication_conflict", &msg, instance)
                .await?;
        }
    }
    for c in db::cluster_conflicts(pool).await? {
        n += 1;
        let msg = format!(
            "dedicated to one org, but environments of other orgs are bound here: {}. Their \
                deploys here are refused; bind them to another cluster",
            c.slugs.join(", ")
        );
        let id = ClusterId::from_uuid(c.id);
        if !kubeify_db::clusters::recent_warning(pool, id, &msg).await? {
            tracing::warn!(cluster = %c.id, name = %c.name, environments = %c.slugs.join(","),
                "cluster dedicated to one org has other orgs' environments");
            kubeify_db::clusters::insert_event(pool, id, None, "warning", &msg).await?;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn w(spec: Value, config: Option<Value>) -> Workload {
        Workload {
            slug: "web".into(),
            spec,
            config,
        }
    }

    #[test]
    fn host_access_is_found_in_specs_releases_and_services() {
        let plain = json!({"source": {"type": "image", "image": "nginx:alpine"}});
        let privileged =
            json!({"source": {"type": "image", "image": "nginx:alpine"}, "privileged": true});
        let host_path = json!({"source": {"type": "image", "image": "nginx:alpine"},
                               "host_mounts": [{"host_path": "/srv", "path": "/srv"}]});
        let root = json!({"source": {"type": "image", "image": "nginx:alpine"}, "user": "0"});
        assert!(!uses_host_access(&w(plain.clone(), None)));
        // Running as root or unpinned images are not host access.
        assert!(!uses_host_access(&w(root, None)));
        assert!(uses_host_access(&w(privileged.clone(), None)));
        // The release that runs counts even when the saved spec changed.
        assert!(uses_host_access(&w(
            plain.clone(),
            Some(json!({"spec": host_path}))
        )));
        assert!(uses_host_access(&w(
            plain.clone(),
            Some(
                json!({"compose": {"services": [{"name": "a", "spec": plain.clone()},
                                                  {"name": "b", "spec": privileged}]}})
            )
        )));
        assert!(!uses_host_access(&w(
            json!({"not": "a spec"}),
            Some(json!({"compose": {"services": [{"name": "a", "spec": plain}]}}))
        )));
    }
}
