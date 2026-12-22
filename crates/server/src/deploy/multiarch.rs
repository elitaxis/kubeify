//! Native multi-arch builds and build server capacity (decision n86): the
//! placement, queue and fan-out of the build stage
//! ([`super::build::run`]).
//!
//! ```text
//!  plan          target platforms (build.platforms, else the deploy servers'
//!                arch) → native groups (kubeify_core::deploy::multiarch)
//!  per group     wait for a slot on a server that builds it natively
//!                (race-free: build_slots under an advisory lock, first come
//!                first served per group), else emulation, else fail
//!                (no_builder_for_platform); waiting longer than
//!                deploy.build_queue_timeout fails (build_queue_timeout)
//!  build         one BuildImage per group, in parallel; logs prefixed with
//!                the group's platforms; one failure or a cancellation stops
//!                the others
//!  index         several groups: each pushed `<tag>-<platform>` (by digest),
//!                then PushImageIndex puts one image index under `<tag>`;
//!                its digest is what deploys
//! ```

use std::collections::BTreeMap;
use std::time::Duration;

use kubeify_core::deploy::multiarch::{
    self as ma, BuildCandidate, Placement, PlacementError, PlatformGroup, Pool,
};
use kubeify_core::deploy::spec::{Builder, ResourceSpec};
use kubeify_core::deploy::{DeploymentState, Stage, StageState};
use kubeify_core::{AgentCommandId, ServerId};
use kubeify_db::build_capacity as cap;
use kubeify_db::builds as bdb;
use kubeify_db::deploy::{self as db, Deployment, Resource};
use kubeify_db::queue::{CancelReason, JobContext, JobError};
use kubeify_db::servers::{self as servers_db, CommandState, Server, ServerStatus};
use kubeify_proto::agent::v1 as pb;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use utoipa::ToSchema;

use super::build_cache::{self, CachePlan};
use super::job::{End, Relay, log, relay, scrubber};
use super::{registry, set_stage};
use crate::agents::AgentHub;
use crate::agents::commands::{AgentCommand, CommandOutcome, CommandOutput, DispatchOptions};
use crate::state::AppState;

type Failure = (String, String);

fn db_fail(e: impl std::fmt::Display) -> Failure {
    ("deploy_failed".to_owned(), e.to_string())
}

/// Where and what a build builds.
#[derive(Debug, Clone)]
pub struct BuildPlan {
    /// Target platforms (empty: the build server's own).
    pub platforms: Vec<String>,
    /// From `build.platforms` (else derived from the deploy servers).
    pub explicit: bool,
    /// One build per group.
    pub groups: Vec<PlatformGroup>,
    /// Where Git lookups before the build run (the first group's server,
    /// regardless of capacity).
    pub primary: ServerId,
    /// The resource's chosen build server.
    pub chosen: Option<uuid::Uuid>,
    /// Which servers may build.
    pub pool: Pool,
    /// Agent capabilities every build server needs.
    pub caps: Vec<&'static str>,
    /// Inferred platforms no server may build (left out, with a warning).
    pub dropped: Vec<String>,
}

impl BuildPlan {
    /// Several groups: per-platform images and an index.
    #[must_use]
    pub fn fans_out(&self) -> bool {
        self.groups.len() > 1
    }
}

/// The servers as placement sees them.
struct Pools {
    /// Ready only with every capability the build needs.
    preferred: Vec<BuildCandidate>,
    /// Ready regardless of capabilities (to name an outdated agent).
    all: Vec<BuildCandidate>,
    servers: BTreeMap<ServerId, Server>,
    settings: BTreeMap<ServerId, cap::ServerBuildSettings>,
}

/// Most builds a server runs at once: its setting, else automatic from its
/// CPU cores ([`ma::auto_build_concurrency`]).
#[must_use]
pub fn concurrency_of(server: &Server, settings: &cap::ServerBuildSettings) -> u32 {
    settings
        .concurrency
        .and_then(|c| u32::try_from(c).ok())
        .filter(|c| *c > 0)
        .unwrap_or_else(|| {
            ma::auto_build_concurrency(
                server
                    .facts
                    .as_ref()
                    .and_then(|f| f["cpu_cores"].as_u64())
                    .and_then(|c| u32::try_from(c).ok()),
            )
        })
}

fn emulates(server: &Server) -> Vec<String> {
    server
        .facts
        .as_ref()
        .and_then(|f| f["build_emulation"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

/// Loads every server, its settings and running builds (`conn`: inside the
/// placement transaction, so the counts cannot change under it).
async fn pools(
    conn: &mut sqlx::PgConnection,
    org: kubeify_core::OrgId,
    caps: &[&'static str],
) -> Result<Pools, kubeify_db::DbError> {
    let servers = servers_db::list_servers(&mut *conn, false).await?;
    let settings: BTreeMap<ServerId, cap::ServerBuildSettings> =
        cap::all_settings(&mut *conn).await?.into_iter().collect();
    let mut busy: BTreeMap<ServerId, i64> =
        cap::running_builds(&mut *conn).await?.into_iter().collect();
    for (s, n) in bdb::running_detections(&mut *conn).await? {
        *busy.entry(s).or_default() += n;
    }
    let mut capable: std::collections::BTreeSet<ServerId> = servers.iter().map(|s| s.id).collect();
    for c in caps {
        let with: std::collections::BTreeSet<ServerId> = servers_db::with_capability(&mut *conn, c)
            .await?
            .into_iter()
            .collect();
        capable.retain(|s| with.contains(s));
    }
    let mut all = Vec::new();
    let mut preferred = Vec::new();
    for s in &servers {
        let facts = s.facts.clone().unwrap_or_default();
        let st = settings.get(&s.id).copied().unwrap_or_default();
        let c = BuildCandidate {
            id: s.id.as_uuid(),
            // A server dedicated to another org builds only for it.
            ready: s.status == ServerStatus::Online
                && facts["docker"]["state"] == "running"
                && s.dedicated_org_id.is_none_or(|o| o == org),
            build_server: s.purpose == kubeify_core::deploy::build::ServerPurpose::Builds,
            platform: ma::server_platform(&s.arch).map(str::to_owned),
            emulates: emulates(s),
            running: u32::try_from(busy.get(&s.id).copied().unwrap_or(0)).unwrap_or(u32::MAX),
            limit: concurrency_of(s, &st),
        };
        preferred.push(BuildCandidate {
            ready: c.ready && capable.contains(&s.id),
            ..c.clone()
        });
        all.push(c);
    }
    Ok(Pools {
        preferred,
        all,
        servers: servers.into_iter().map(|s| (s.id, s)).collect(),
        settings,
    })
}

/// The architectures of the servers a resource deploys to: the
/// deployment's server (Docker mode), or the schedulable nodes of its
/// environment's cluster (Kubernetes mode; a node's `kubernetes.io/arch`
/// label, else its server's).
async fn deploy_arches(
    state: &AppState,
    resource: &Resource,
    deploy_server: ServerId,
) -> Result<Vec<String>, Failure> {
    if resource.server_id.is_some() {
        return Ok(servers_db::get_server(&state.pool, deploy_server)
            .await
            .map_err(db_fail)?
            .map(|s| vec![s.arch])
            .unwrap_or_default());
    }
    let Some(target) = crate::k8s::deploy::target(state, resource.environment_id)
        .await
        .map_err(db_fail)?
    else {
        return Ok(Vec::new());
    };
    let nodes = kubeify_db::clusters::list_nodes(
        &state.pool,
        kubeify_core::cluster::ClusterId::from_uuid(target.cluster.cluster_id),
    )
    .await
    .map_err(db_fail)?;
    let mut out = Vec::new();
    for n in nodes.iter().filter(|n| !n.unschedulable) {
        let label = n.labels["kubernetes.io/arch"].as_str().map(str::to_owned);
        let arch = match (label, n.server_id) {
            (Some(a), _) => a,
            (None, Some(s)) => servers_db::get_server(&state.pool, s)
                .await
                .map_err(db_fail)?
                .map(|s| s.arch)
                .unwrap_or_default(),
            (None, None) => String::new(),
        };
        out.push(arch);
    }
    Ok(out)
}

fn placement_failure(e: &PlacementError) -> Failure {
    (e.code().to_owned(), e.to_string())
}

/// Inferred target platforms (no `build.platforms`) keep only what some
/// server may build (natively for Railpack): a mixed cluster whose build
/// servers are all amd64, without emulation, builds amd64 as before n86
/// rather than fail. Returns the platforms and those left out.
fn inferred_only_buildable(
    spec: &ResourceSpec,
    platforms: Vec<String>,
    all: &[BuildCandidate],
    chosen: Option<uuid::Uuid>,
    pool: Pool,
) -> (Vec<String>, Vec<String>) {
    if !spec.build.platforms.is_empty() || platforms.is_empty() {
        return (platforms, Vec::new());
    }
    let railpack = spec.builder() == Some(Builder::Railpack);
    let (kept, dropped) = ma::buildable_platforms(&platforms, all, chosen, pool, railpack);
    if dropped.is_empty() {
        (kept, dropped)
    } else if kept.is_empty() {
        // Nothing buildable: the build server's own platform, as before.
        (Vec::new(), platforms)
    } else {
        (kept, dropped)
    }
}

/// Plans a build: its target platforms, native groups and the server Git
/// lookups use. Fails early when a group has no server at all
/// (`no_builder_for_platform`, the n54 codes) or Railpack cannot build the
/// platforms natively. The groups are fixed the first time (`build_slots`,
/// `group_index`): a resumed build runs the plan it was given, never one
/// made from the servers of the moment.
pub async fn plan(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    d: &Deployment,
    untrusted: bool,
    upload: bool,
) -> Result<BuildPlan, Failure> {
    let deploy_server = d.server_id;
    let arches = deploy_arches(state, resource, deploy_server).await?;
    let arch_refs: Vec<&str> = arches.iter().map(String::as_str).collect();
    let platforms = ma::target_platforms(&spec.build.platforms, &arch_refs);
    let app_server = resource.server_id.map(|_| deploy_server.as_uuid());
    let require = !bdb::builds_on_app_servers(&state.pool, resource.environment_id)
        .await
        .map_err(db_fail)?;
    let pool = Pool {
        app_server,
        require_build_server: require,
    };
    let mut caps = super::build::required_capabilities(spec, untrusted);
    // A context uploaded with `kubeify build` (n88): every group's build
    // server fetches it.
    if upload {
        caps.push(kubeify_core::deploy::context::CAPABILITY);
        caps.push(kubeify_core::deploy::context::EPHEMERAL_CAPABILITY);
    }
    let mut conn = state.pool.acquire().await.map_err(db_fail)?;
    let mut p = pools(&mut conn, resource.org_id, &caps)
        .await
        .map_err(db_fail)?;
    let chosen = spec.build.server_id;
    let (platforms, dropped) = inferred_only_buildable(spec, platforms, &p.all, chosen, pool);
    // Grouped by the servers that exist (whatever their agents' version):
    // a capable-but-outdated server fails with `agent_outdated` below, not
    // with emulation elsewhere.
    let fresh = ma::plan_groups(&platforms, &p.all, chosen, pool);
    let planned: Vec<cap::PlannedGroup> = fresh
        .iter()
        .enumerate()
        .map(|(i, g)| cap::PlannedGroup {
            index: i32::try_from(i).unwrap_or(i32::MAX),
            key: g.key.clone(),
            platforms: g.platforms.clone(),
            native: g.native,
        })
        .collect();
    let fixed = cap::fix_plan(&mut conn, d.id, &planned)
        .await
        .map_err(db_fail)?;
    let resumed = fixed != planned;
    let groups: Vec<PlatformGroup> = fixed
        .into_iter()
        .map(|g| PlatformGroup {
            key: g.key,
            platforms: g.platforms,
            native: g.native,
        })
        .collect();
    // A resumed build keeps its platforms (checked when first planned).
    let (platforms, dropped) = if resumed {
        (
            groups.iter().flat_map(|g| g.platforms.clone()).collect(),
            Vec::new(),
        )
    } else {
        (platforms, dropped)
    };
    if spec.builder() == Some(Builder::Railpack) && !resumed {
        ma::check_railpack(&groups).map_err(|e| placement_failure(&e))?;
    }
    if groups.len() > 1 {
        caps.push(ma::CAPABILITY);
        // The capable servers with every capability of the fan-out.
        p = pools(&mut conn, resource.org_id, &caps)
            .await
            .map_err(db_fail)?;
    }
    let first = &groups[0];
    let primary = match ma::place(&p.preferred, first, chosen, pool, false) {
        Ok(Placement::Build { server, .. }) => server,
        // Without capacity nothing waits.
        Ok(Placement::Wait) => {
            return Err(placement_failure(&PlacementError::Builder(
                kubeify_core::deploy::build::BuilderError::NoneAvailable,
            )));
        }
        Err(e) => match ma::place(&p.all, first, chosen, pool, false) {
            Ok(Placement::Build { server, .. }) => server,
            _ => return Err(placement_failure(&e)),
        },
    };
    Ok(BuildPlan {
        platforms,
        explicit: !spec.build.platforms.is_empty(),
        groups,
        primary: ServerId::from_uuid(primary),
        chosen,
        pool,
        caps,
        dropped,
    })
}

/// What the deployment log says about a plan (first attempt).
pub async fn log_plan(state: &AppState, d: &Deployment, plan: &BuildPlan) {
    if !plan.dropped.is_empty() {
        log(
            state,
            d.id,
            "system",
            &format!(
                "Warning: Some servers use {}, which no available build server supports. This image won’t run on {}. Add a matching build server, install QEMU on one or choose the build platforms in the resource settings.",
                plan.dropped.join(", "),
                if plan.dropped.len() == 1 { "it" } else { "them" },
            ),
        )
        .await;
    }
    if plan.platforms.is_empty() {
        return;
    }
    let why = if plan.explicit {
        "the resource's build platforms"
    } else {
        "the platform of the servers it deploys to"
    };
    let groups: Vec<String> = plan
        .groups
        .iter()
        .map(|g| {
            if g.native {
                format!("{} natively on a {} server", g.label(), g.key)
            } else {
                format!("{} by emulation (QEMU)", g.label())
            }
        })
        .collect();
    log(
        state,
        d.id,
        "system",
        &format!(
            "Building for {} ({why}). Details: {}",
            plan.platforms.join(", "),
            groups.join("; ")
        ),
    )
    .await;
}

/// What [`build`] produced.
#[derive(Debug, Default)]
pub struct Built {
    /// The images to deploy (an index per component when the build fanned
    /// out), the commit, host keys and step counts.
    pub result: pb::BuildImageResult,
    /// `built_images` rows of the per-platform images an index lists
    /// (`child_of` the index digest): kept and collected with it.
    pub children: Vec<Value>,
    /// Where each group built (`config.build.servers`).
    pub placements: Vec<Value>,
    /// Per group, in plan order: its build server, cache plan and result
    /// (each group's cache is recorded on its own, n87).
    pub groups: Vec<GroupBuilt>,
}

/// The cache backend a build used, for its `build_runs` row: the groups'
/// common backend, `local` when an outdated agent kept one group local
/// while others shared it, `none` without a cache.
#[must_use]
pub fn used_backend(groups: &[GroupBuilt]) -> &'static str {
    let mut used: Vec<&'static str> = groups.iter().map(|g| g.cache.backend_str()).collect();
    used.sort_unstable();
    used.dedup();
    match used.as_slice() {
        [] => "none",
        [one] => one,
        _ if used.contains(&"local") => "local",
        _ => used[0],
    }
}

/// One group's finished build.
#[derive(Debug)]
pub struct GroupBuilt {
    pub server: ServerId,
    pub cache: CachePlan,
    pub result: pb::BuildImageResult,
}

/// One group's progress through the build.
enum GroupRun {
    Waiting {
        ahead: i64,
    },
    Running {
        server: ServerId,
        cmd: AgentCommandId,
        seq: i32,
        partial: String,
        stage: String,
        detail: String,
    },
    Done {
        result: pb::BuildImageResult,
    },
    Failed,
    Stopped,
}

/// A group's stable identity for idempotency keys and build IDs: the
/// first group keeps the single-build names (a build resumed across an
/// upgrade finds its command).
fn group_name(i: usize, g: &PlatformGroup) -> String {
    if i == 0 {
        String::new()
    } else {
        format!(":{}", g.tag_suffix())
    }
}

fn group_build_id(d: &Deployment, i: usize, g: &PlatformGroup) -> String {
    let base = d.id.as_uuid().simple().to_string();
    if i == 0 {
        base
    } else {
        hex::encode(Sha256::digest(format!("{base}:{}", g.key).as_bytes()))[..32].to_owned()
    }
}

/// The per-group copy of the build command: its platforms, its push
/// references (`<tag>-<platform>` when the build fans out), its cache (the
/// group's own plan, n87: keys carry the architecture, so two groups on one
/// server never share a directory or a registry tag) and the build
/// server's daemon limits.
fn group_command(
    base: &pb::BuildImage,
    d: &Deployment,
    i: usize,
    g: &PlatformGroup,
    fans_out: bool,
    settings: &cap::ServerBuildSettings,
    cache: &CachePlan,
) -> pb::BuildImage {
    let mut c = base.clone();
    c.build_id = group_build_id(d, i, g);
    c.platforms.clone_from(&g.platforms);
    if fans_out {
        let suffix = g.tag_suffix();
        for img in &mut c.images {
            img.push_ref = format!("{}-{suffix}", img.push_ref);
        }
    }
    cache.apply(&mut c);
    c.builder_cpu_millis = settings
        .cpu_millis
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    c.builder_memory_bytes = settings
        .memory_mb
        .and_then(|v| u64::try_from(v).ok())
        .map_or(0, |mb| mb * 1024 * 1024);
    c
}

/// Places the waiting groups in one transaction under the placement lock.
/// Returns, per waiting group index: placed, still waiting (with how many
/// builds are ahead), or failed.
enum Tick {
    Placed {
        server: ServerId,
        emulated: bool,
        settings: cap::ServerBuildSettings,
        server_name: String,
    },
    Wait {
        ahead: i64,
        since: OffsetDateTime,
    },
    Fail(Failure),
}

async fn place_waiting(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    d: &Deployment,
    plan: &BuildPlan,
    waiting: &[usize],
    affinity: &[Option<uuid::Uuid>],
) -> Result<Vec<(usize, Tick)>, JobError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    cap::lock_placement(&mut tx).await?;
    let mut p = pools(&mut tx, resource.org_id, &plan.caps).await?;
    let mut out = Vec::new();
    for &i in waiting {
        let g = &plan.groups[i];
        let key = g.key.as_str();
        // From now on it waits (rows of the plan never competed), for the
        // servers that may build it.
        let eligible = ma::eligible_servers(&p.preferred, g, plan.chosen, plan.pool);
        cap::request_capacity(&mut tx, d.id, key, &g.platforms, &eligible).await?;
        let ahead = cap::waiting_ahead(&mut tx, d.id, key, &eligible).await?;
        // First come, first served per server: each server's slots held for
        // the older builds that may use that server.
        let held: Vec<(uuid::Uuid, u32)> = cap::ahead_per_server(&mut tx, d.id, key, &eligible)
            .await?
            .into_iter()
            .map(|(s, n)| (s, u32::try_from(n).unwrap_or(u32::MAX)))
            .collect();
        let claimable = ma::reserve_for_waiters(&p.preferred, &held);
        let since = cap::slots_of(&mut *tx, d.id)
            .await?
            .into_iter()
            .find(|s| s.group_key == key)
            .and_then(|s| s.waiting_since)
            .unwrap_or_else(OffsetDateTime::now_utc);
        let tick = match ma::place(&claimable, g, plan.chosen, plan.pool, true) {
            Ok(Placement::Build { server, emulated }) => {
                // Cache affinity (n87): the server with this group's
                // architecture's local cache, when it may take it now.
                let server = ma::prefer_cached(
                    &claimable,
                    g,
                    plan.chosen,
                    plan.pool,
                    affinity.get(i).copied().flatten(),
                )
                .unwrap_or(server);
                let id = ServerId::from_uuid(server);
                cap::claim_slot(&mut tx, d.id, key, id, emulated).await?;
                for list in [&mut p.preferred, &mut p.all] {
                    if let Some(c) = list.iter_mut().find(|c| c.id == server) {
                        c.running += 1;
                    }
                }
                Tick::Placed {
                    server: id,
                    emulated,
                    settings: p.settings.get(&id).copied().unwrap_or_default(),
                    server_name: p
                        .servers
                        .get(&id)
                        .map_or_else(|| id.to_string(), |s| s.name.clone()),
                }
            }
            Ok(Placement::Wait) => Tick::Wait { ahead, since },
            Err(e) => {
                // A server that could build it but runs an outdated agent:
                // say which and what to do.
                match ma::place(&p.all, g, plan.chosen, plan.pool, false) {
                    Ok(Placement::Build { server, .. }) => {
                        let id = ServerId::from_uuid(server);
                        match p.servers.get(&id) {
                            Some(row) => Tick::Fail(outdated(state, spec, plan, row).await?),
                            None => Tick::Fail(placement_failure(&e)),
                        }
                    }
                    _ => Tick::Fail(placement_failure(&e)),
                }
            }
        };
        out.push((i, tick));
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(out)
}

/// The `agent_outdated` failure of a server missing one of the plan's
/// capabilities.
async fn outdated(
    state: &AppState,
    spec: &ResourceSpec,
    plan: &BuildPlan,
    row: &Server,
) -> Result<Failure, JobError> {
    let untrusted = plan
        .caps
        .contains(&kubeify_core::deploy::build::UNTRUSTED_BUILDS_CAPABILITY);
    if let Some(f) = super::build::agent_outdated_for(state, spec, untrusted, row).await? {
        return Ok(f);
    }
    if plan
        .caps
        .contains(&kubeify_core::deploy::context::CAPABILITY)
        && let Some(f) = super::cli_build::agent_outdated(state, row).await?
    {
        return Ok(f);
    }
    let version = if row.agent_version.is_empty() {
        String::new()
    } else {
        format!(" (version {})", row.agent_version)
    };
    Ok((
        "agent_outdated".to_owned(),
        format!(
            "The Kubeify agent on {}{version} can’t combine builds for several platforms. Go to Servers → {} → Update agent, or choose platforms one server can build.",
            row.name, row.name
        ),
    ))
}

/// A server missing a capability of the plan (`None`: it has them all).
async fn missing_capability(
    state: &AppState,
    plan: &BuildPlan,
    server: ServerId,
) -> Result<bool, JobError> {
    for c in &plan.caps {
        if !servers_db::with_capability(&state.pool, c)
            .await?
            .contains(&server)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn dispatch_opts(d: &Deployment, what: &str, timeout: Duration) -> DispatchOptions {
    DispatchOptions {
        deliver_within: Duration::from_secs(120),
        timeout: Some(timeout),
        idempotency_key: Some(format!("deploy:{}:{what}", d.id)),
        requested_by: format!("deployment:{}", d.id),
    }
}

fn failure_of(o: &CommandOutcome) -> Failure {
    (
        o.error_code
            .clone()
            .unwrap_or_else(|| o.state.as_str().to_owned()),
        o.error_message.clone().unwrap_or_else(|| {
            format!(
                "The server finished the command with this result: {}",
                o.state.as_str()
            )
        }),
    )
}

/// The stage text of the groups' states.
fn stage_text(plan: &BuildPlan, runs: &[GroupRun], names: &BTreeMap<ServerId, String>) -> String {
    let single = !plan.fans_out();
    let parts: Vec<String> = plan
        .groups
        .iter()
        .zip(runs)
        .filter_map(|(g, r)| {
            let what = match r {
                GroupRun::Waiting { ahead } => {
                    format!("Waiting for a build server ({ahead} ahead)")
                }
                GroupRun::Running { server, detail, .. } => {
                    let name = names.get(server).cloned().unwrap_or_default();
                    if detail.is_empty() {
                        format!("Building on {name}")
                    } else if single {
                        detail.trim_end().trim_end_matches('.').to_owned()
                    } else {
                        format!("{} on {name}", detail.trim_end().trim_end_matches('.'))
                    }
                }
                GroupRun::Done { .. } => "Built".to_owned(),
                GroupRun::Failed | GroupRun::Stopped => return None,
            };
            Some(if single || g.platforms.is_empty() {
                what
            } else {
                format!("{}: {what}", g.label())
            })
        })
        .collect();
    parts.join("; ")
}

/// Copies new log chunks and progress of a running group's command into
/// the deployment (lines prefixed with `prefix`); returns its outcome once
/// terminal.
async fn relay_step(
    state: &AppState,
    hub: &AgentHub,
    d: &Deployment,
    scrub: &kubeify_core::deploy::build::Scrubber,
    run: &mut GroupRun,
    prefix: &str,
) -> Result<Option<CommandOutcome>, JobError> {
    let GroupRun::Running {
        cmd,
        seq,
        partial,
        stage,
        detail,
        ..
    } = run
    else {
        return Ok(None);
    };
    for chunk in hub
        .logs(*cmd, *seq)
        .await
        .map_err(|e| JobError::retryable(e.to_string()))?
    {
        *seq = chunk.seq;
        let text = String::from_utf8_lossy(&chunk.data);
        let clean = scrub.scrub(&text);
        if clean != text {
            let mut conn = state
                .pool
                .acquire()
                .await
                .map_err(kubeify_db::DbError::from)?;
            servers_db::replace_log_chunk(&mut conn, *cmd, chunk.seq, clean.as_bytes()).await?;
        }
        partial.push_str(&clean);
        let mut lines: Vec<(String, String)> = Vec::new();
        while let Some(i) = partial.find('\n') {
            let line: String = partial.drain(..=i).collect();
            lines.push((
                chunk.stream.clone(),
                format!("{prefix}{}", scrub.scrub(line.trim_end())),
            ));
        }
        if !lines.is_empty() {
            let refs: Vec<(&str, &str)> = lines
                .iter()
                .map(|(s, l)| (s.as_str(), l.as_str()))
                .collect();
            let mut conn = state
                .pool
                .acquire()
                .await
                .map_err(kubeify_db::DbError::from)?;
            db::append_logs(&mut conn, d.id, &refs).await?;
        }
    }
    let outcome = hub
        .get(*cmd)
        .await
        .map_err(|e| JobError::retryable(e.to_string()))?;
    if let Some(msg) = &outcome.progress_message {
        let parsed: Value = serde_json::from_str(msg).unwrap_or(json!({"detail": msg}));
        parsed["stage"]
            .as_str()
            .unwrap_or("build")
            .clone_into(stage);
        parsed["detail"]
            .as_str()
            .unwrap_or_default()
            .clone_into(detail);
    }
    if outcome.state.is_terminal() {
        if !partial.trim().is_empty() {
            log(
                state,
                d.id,
                "system",
                &format!("{prefix}{}", scrub.scrub(partial.trim_end())),
            )
            .await;
        }
        let mut outcome = outcome;
        outcome.error_message = outcome.error_message.map(|m| scrub.scrub(&m));
        return Ok(Some(outcome));
    }
    Ok(None)
}

/// Runs the build of every group (waiting for capacity, in parallel) and,
/// when it fans out, pushes the image index. `Ok(Err(end))` ends the
/// deployment.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub async fn build(
    state: &AppState,
    hub: &AgentHub,
    resource: &Resource,
    spec: &ResourceSpec,
    d: &Deployment,
    stages: &mut Value,
    ctx: &JobContext,
    plan: &BuildPlan,
    mut base: pb::BuildImage,
    target: &registry::Target,
    timeout: Duration,
    git: (&str, &str),
    cache: &build_cache::Request,
) -> Result<Result<Built, End>, JobError> {
    let fans_out = plan.fans_out();
    // Every group builds the same commit.
    if fans_out
        && let Some(src) = base.source.as_mut()
        && src.commit.is_empty()
        && kubeify_core::deploy::build::is_commit_sha(git.1)
    {
        git.1.clone_into(&mut src.commit);
    }
    // An earlier attempt's commit (R5): every attempt builds the same.
    if fans_out
        && let Some(src) = base.source.as_mut()
        && src.commit.is_empty()
        && let Some(pinned) = bdb::deployment_builds(&state.pool, &[d.id])
            .await?
            .into_iter()
            .next()
            .and_then(|b| b.commit_sha)
            .filter(|c| kubeify_core::deploy::build::is_commit_sha(c))
    {
        src.commit = pinned;
    }
    if fans_out
        && let Some(src) = base.source.as_mut()
        && src.commit.is_empty()
    {
        match super::build::resolve(
            state,
            resource,
            plan.primary,
            git.0,
            git.1,
            Vec::new(),
            Some(format!("deploy:{}:resolve-build", d.id)),
        )
        .await
        {
            Ok(r) => src.commit = r.commit,
            Err((c, m)) => return Ok(Err(End::failed(&c, m, true))),
        }
        // Recorded before any group dispatches: a resumed job reuses it.
        bdb::set_deployment_build(&state.pool, d.id, Some(&src.commit), None, None).await?;
    }
    let scrub = scrubber(state, d).await;
    let mut rx = hub.subscribe();
    let mut names: BTreeMap<ServerId, String> = BTreeMap::new();
    let mut runs: Vec<GroupRun> = plan
        .groups
        .iter()
        .map(|_| GroupRun::Waiting { ahead: 0 })
        .collect();
    let mut servers_of: Vec<Option<(ServerId, bool)>> = vec![None; plan.groups.len()];
    // n87: each group's cache plan (its build server and architecture),
    // and the server holding each architecture's local cache (affinity).
    let mut cache_of: Vec<CachePlan> = vec![CachePlan::default(); plan.groups.len()];
    let mut affinity: Vec<Option<uuid::Uuid>> = Vec::with_capacity(plan.groups.len());
    for g in &plan.groups {
        let arch = (!g.platforms.is_empty())
            .then(|| kubeify_core::deploy::build_cache::arch_key(&g.platforms, ""));
        affinity.push(
            build_cache::last_local_builder(
                state,
                resource,
                spec,
                cache.untrusted,
                arch.as_deref(),
            )
            .await,
        );
    }
    // Resumed: groups that hold a slot re-attach to their command.
    let slots = cap::slots_of(&state.pool, d.id).await?;
    let mut to_start: Vec<(usize, ServerId, bool, cap::ServerBuildSettings)> = Vec::new();
    for (i, g) in plan.groups.iter().enumerate() {
        if let Some(s) = slots.iter().find(|s| s.group_key == g.key)
            && let Some(server) = s.server_id
        {
            let settings = cap::settings(&state.pool, server).await?;
            to_start.push((i, server, s.emulated, settings));
        }
    }
    let prefix = |i: usize| -> String {
        if fans_out {
            format!("[{}] ", plan.groups[i].label())
        } else {
            String::new()
        }
    };
    let mut cancelled = false;
    // Every (repository, tag) the groups may push, recorded before any
    // dispatches (R8): a group that pushed one component and failed on the
    // next returns no result, so GC must know the tag beforehand. Pushed
    // groups replace their rows with what they reported.
    let tag = d.id.as_uuid().simple().to_string();
    let mut pushed: Vec<Value> = expected_rows(resource, target, plan, &base, &tag);
    bdb::set_deployment_build(
        &state.pool,
        d.id,
        None,
        None,
        Some(&Value::Array(pushed.clone())),
    )
    .await?;
    let mut wait_logged = vec![false; plan.groups.len()];
    let mut first_failure: Option<(usize, Failure)> = None;
    let mut last_text = String::new();
    loop {
        // Start the builds of groups that got a server.
        for (i, server, emulated, settings) in std::mem::take(&mut to_start) {
            let g = &plan.groups[i];
            let name = match names.get(&server) {
                Some(n) => n.clone(),
                None => {
                    let n = servers_db::get_server(&state.pool, server)
                        .await?
                        .map_or_else(|| server.to_string(), |s| s.name);
                    names.insert(server, n.clone());
                    n
                }
            };
            if missing_capability(state, plan, server).await? {
                let f = match servers_db::get_server(&state.pool, server).await? {
                    Some(row) => outdated(state, spec, plan, &row).await?,
                    None => (
                        "build_server_unavailable".to_owned(),
                        "The build server is no longer available.".to_owned(),
                    ),
                };
                cap::release_slot(&state.pool, d.id, &g.key).await?;
                runs[i] = GroupRun::Failed;
                first_failure.get_or_insert((i, f));
                continue;
            }
            // A single native build on the server the run already named
            // (`build::run` logs it before preparing the registry).
            let said = !fans_out && !emulated && server == plan.primary;
            if !said {
                let what = if g.platforms.is_empty() {
                    format!("Building on {name}")
                } else if emulated {
                    format!(
                        "Building {} on {name} with QEMU. No matching server is available, so this build may be much slower.",
                        g.label()
                    )
                } else {
                    format!("Building {} on {name}", g.label())
                };
                log(state, d.id, "system", &what).await;
            }
            servers_of[i] = Some((server, emulated));
            // The group's cache (n87): per build server and architecture.
            if let Some(row) = servers_db::get_server(&state.pool, server).await? {
                cache_of[i] =
                    build_cache::plan(state, resource, spec, cache, &g.platforms, &row, target)
                        .await?;
                for line in &cache_of[i].notes {
                    log(state, d.id, "system", &format!("{}{line}", prefix(i))).await;
                }
            }
            // An uploaded context (n88): this group's build server may
            // fetch it (every group's server holds a grant).
            if let Some(c) = &base.context
                && !super::cli_build::grant(state, c, d.id, server).await?
            {
                cap::release_slot(&state.pool, d.id, &g.key).await?;
                runs[i] = GroupRun::Failed;
                first_failure.get_or_insert((i, super::cli_build::gone()));
                continue;
            }
            let cmd = AgentCommand::BuildImage(Box::new(group_command(
                &base,
                d,
                i,
                g,
                fans_out,
                &settings,
                &cache_of[i],
            )));
            let rec = hub
                .dispatch(
                    server,
                    &cmd,
                    &dispatch_opts(
                        d,
                        &format!("build{}", group_name(i, g)),
                        timeout + Duration::from_secs(300),
                    ),
                )
                .await
                .map_err(|e| JobError::retryable(e.to_string()))?;
            if i == 0 {
                db::set_deployment_command(&state.pool, d.id, rec.id).await?;
            }
            runs[i] = GroupRun::Running {
                server,
                cmd: rec.id,
                seq: 0,
                partial: String::new(),
                stage: "build".to_owned(),
                detail: String::new(),
            };
        }
        // Place waiting groups.
        let waiting: Vec<usize> = runs
            .iter()
            .enumerate()
            .filter(|(_, r)| matches!(r, GroupRun::Waiting { .. }))
            .map(|(i, _)| i)
            .collect();
        if !waiting.is_empty() && first_failure.is_none() && !cancelled {
            for (i, tick) in
                place_waiting(state, resource, spec, d, plan, &waiting, &affinity).await?
            {
                match tick {
                    Tick::Placed {
                        server,
                        emulated,
                        settings,
                        server_name,
                    } => {
                        names.insert(server, server_name);
                        to_start.push((i, server, emulated, settings));
                    }
                    Tick::Wait { ahead, since } => {
                        let waited = OffsetDateTime::now_utc() - since;
                        if waited
                            > time::Duration::try_from(state.config.deploy.build_queue_timeout)
                                .unwrap_or(time::Duration::MAX)
                        {
                            let f = (
                                "build_queue_timeout".to_owned(),
                                format!(
                                    "All servers that can build {} have been busy for {} minutes ({ahead} builds ahead). Try again later, allow more simultaneous builds in Servers → Settings → Builds or add a build server.",
                                    plan.groups[i].label(),
                                    waited.whole_minutes()
                                ),
                            );
                            runs[i] = GroupRun::Failed;
                            first_failure.get_or_insert((i, f));
                        } else {
                            if !wait_logged[i] {
                                wait_logged[i] = true;
                                log(
                                    state,
                                    d.id,
                                    "system",
                                    &format!(
                                        "{}Waiting for a build server ({ahead} ahead). All suitable servers are at their build limit.",
                                        prefix(i)
                                    ),
                                )
                                .await;
                            }
                            runs[i] = GroupRun::Waiting { ahead };
                        }
                    }
                    Tick::Fail(f) => {
                        runs[i] = GroupRun::Failed;
                        first_failure.get_or_insert((i, f));
                    }
                }
            }
            if !to_start.is_empty() {
                continue;
            }
        }
        // Relay running groups.
        for i in 0..runs.len() {
            let p = prefix(i);
            if let Some(outcome) = relay_step(state, hub, d, &scrub, &mut runs[i], &p).await? {
                cap::release_slot(&state.pool, d.id, &plan.groups[i].key).await?;
                runs[i] = match (&outcome.state, &outcome.output) {
                    (CommandState::Succeeded, Some(CommandOutput::BuildImage(r))) => {
                        // The group's tags are recorded at once: a later
                        // failure, cancellation or index error leaves them
                        // to registry garbage collection.
                        if fans_out {
                            for row in child_rows(resource, target, &plan.groups[i], &tag, r, None)
                            {
                                pushed.retain(|p| {
                                    p["repository"] != row["repository"] || p["tag"] != row["tag"]
                                });
                                pushed.push(row);
                            }
                            bdb::set_deployment_build(
                                &state.pool,
                                d.id,
                                None,
                                None,
                                Some(&Value::Array(pushed.clone())),
                            )
                            .await?;
                        }
                        GroupRun::Done {
                            result: (**r).clone(),
                        }
                    }
                    // Stopped by us (cancellation, or another group failed).
                    (CommandState::Cancelled, _) if cancelled || first_failure.is_some() => {
                        GroupRun::Stopped
                    }
                    _ => {
                        let (c, m) = failure_of(&outcome);
                        let f = (
                            c,
                            if fans_out {
                                format!("{}: {m}", plan.groups[i].label())
                            } else {
                                m
                            },
                        );
                        // Cancelled from elsewhere (the deployment's
                        // cancellation reaching its command first).
                        if outcome.state == CommandState::Cancelled {
                            cancelled = true;
                        }
                        first_failure.get_or_insert((i, f));
                        GroupRun::Failed
                    }
                };
            }
        }
        // One failure or a cancellation stops the others.
        if first_failure.is_some() || cancelled {
            for r in &mut runs {
                match r {
                    GroupRun::Running { cmd, .. } => {
                        let _ = hub
                            .cancel(
                                *cmd,
                                if cancelled {
                                    "Deploy cancelled."
                                } else {
                                    "The build for another platform failed."
                                },
                            )
                            .await;
                    }
                    GroupRun::Waiting { .. } => *r = GroupRun::Stopped,
                    _ => {}
                }
            }
        }
        let running = runs.iter().any(|r| matches!(r, GroupRun::Running { .. }));
        let waiting_left = runs.iter().any(|r| matches!(r, GroupRun::Waiting { .. }));
        if !running && !waiting_left && to_start.is_empty() {
            break;
        }
        // Stage: waiting, building or (single build) pushing.
        let text = stage_text(plan, &runs, &names);
        let pushing = !fans_out
            && runs
                .iter()
                .all(|r| matches!(r, GroupRun::Running { stage, .. } if stage == "push"));
        if text != last_text && !text.is_empty() {
            last_text.clone_from(&text);
            let dstate = if pushing {
                set_stage(stages, Stage::Build, StageState::Succeeded, None);
                set_stage(stages, Stage::Push, StageState::Running, Some(&text));
                DeploymentState::Pushing
            } else {
                set_stage(stages, Stage::Build, StageState::Running, Some(&text));
                DeploymentState::Building
            };
            db::set_deployment_state(&state.pool, d.id, dstate, stages).await?;
            let _ = ctx.progress(None, &format!("build: {text}")).await;
        }
        tokio::select! {
            () = ctx.cancelled(), if !cancelled => {
                match ctx.cancel_reason() {
                    Some(CancelReason::Requested) => {
                        cancelled = true;
                        log(state, d.id, "system", "Cancellation requested.").await;
                    }
                    // Shutdown or lost lease: the job resumes elsewhere and
                    // re-attaches to the same commands and slots.
                    _ => return Err(JobError::Cancelled),
                }
            }
            n = rx.recv() => match n {
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => tokio::time::sleep(Duration::from_millis(500)).await,
            },
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
    cap::release_all(&state.pool, d.id).await?;
    if cancelled {
        let (c, m) = first_failure.map_or_else(
            || {
                (
                    "cancelled".to_owned(),
                    "Cancelled while waiting for a build server.".to_owned(),
                )
            },
            |(_, f)| f,
        );
        return Ok(Err(End::cancelled(&c, m)));
    }
    if let Some((_, (c, m))) = first_failure {
        return Ok(Err(End::failed(&c, m, true)));
    }
    let results: Vec<pb::BuildImageResult> = runs
        .into_iter()
        .filter_map(|r| match r {
            GroupRun::Done { result } => Some(result),
            _ => None,
        })
        .collect();
    let groups: Vec<GroupBuilt> = servers_of
        .iter()
        .zip(&mut cache_of)
        .zip(&results)
        .filter_map(|((s, c), r)| {
            s.map(|(server, _)| GroupBuilt {
                server,
                cache: std::mem::take(c),
                result: r.clone(),
            })
        })
        .collect();
    let placements: Vec<Value> = plan
        .groups
        .iter()
        .zip(&servers_of)
        .map(|(g, s)| {
            json!({
                "platforms": g.platforms,
                "server_id": s.map(|(id, _)| id.as_uuid()),
                "emulated": s.is_some_and(|(_, e)| e),
            })
        })
        .collect();
    if !fans_out {
        let result = results.into_iter().next().unwrap_or_default();
        return Ok(Ok(Built {
            result,
            children: Vec::new(),
            placements,
            groups,
        }));
    }
    // Same commit everywhere (pinned above; a mismatch means a build
    // fetched something else).
    let commit = results[0].commit.clone();
    if results.iter().any(|r| r.commit != commit) {
        return Ok(Err(End::failed(
            "build_failed",
            "The builds for different platforms used different commits.",
            true,
        )));
    }
    set_stage(stages, Stage::Build, StageState::Succeeded, None);
    set_stage(
        stages,
        Stage::Push,
        StageState::Running,
        Some("Uploading the list of image versions for each platform"),
    );
    db::set_deployment_state(&state.pool, d.id, DeploymentState::Pushing, stages).await?;
    // The index: per component, every group's image.
    let mut specs = Vec::new();
    for img in &base.images {
        let sources: Vec<String> = results
            .iter()
            .filter_map(|r| {
                r.images
                    .iter()
                    .find(|b| b.component == img.component)
                    .map(|b| b.pinned.clone())
            })
            .collect();
        if sources.len() != results.len() {
            return Ok(Err(End::failed(
                "build_failed",
                format!(
                    "A build didn’t upload an image{}.",
                    if img.component.is_empty() {
                        String::new()
                    } else {
                        format!(" for {}", img.component)
                    }
                ),
                true,
            )));
        }
        specs.push(pb::ImageIndexSpec {
            component: img.component.clone(),
            push_ref: img.push_ref.clone(),
            sources,
        });
    }
    // The build's SSRF guard (n88: also when the source is an upload).
    let index = AgentCommand::PushImageIndex(Box::new(pb::PushImageIndex {
        registry: base.registry.clone(),
        images: specs,
        internal_networks: base.internal_networks.clone(),
        allowed_hosts: base.allowed_hosts.clone(),
        org_id: resource.org_id.to_string(),
    }));
    let index_server = servers_of[0].map_or(plan.primary, |(s, _)| s);
    let rec = hub
        .dispatch(
            index_server,
            &index,
            &dispatch_opts(d, "index", Duration::from_secs(600)),
        )
        .await
        .map_err(|e| JobError::retryable(e.to_string()))?;
    let out = relay(state, hub, d, stages, rec.id, ctx, Relay::Build).await?;
    let pushed = match (&out.state, &out.output) {
        (CommandState::Succeeded, Some(CommandOutput::ImageIndexPushed(r))) => (**r).clone(),
        (CommandState::Cancelled, _) => {
            let (c, m) = failure_of(&out);
            return Ok(Err(End::cancelled(&c, m)));
        }
        _ => {
            let (c, m) = failure_of(&out);
            return Ok(Err(End::failed(
                &c,
                format!("Kubeify couldn’t upload the list of image versions. Details: {m}"),
                true,
            )));
        }
    };
    let mut result = pb::BuildImageResult {
        commit,
        host_keys: results[0].host_keys.clone(),
        host_keys_scanned: results[0].host_keys_scanned,
        cached_steps: results.iter().map(|r| r.cached_steps).sum(),
        total_steps: results.iter().map(|r| r.total_steps).sum(),
        // Build insights (n87): every group's steps (each carries its
        // platform) and cache reports, for one `build_runs` row.
        steps: results.iter().flat_map(|r| r.steps.clone()).collect(),
        steps_truncated: results.iter().any(|r| r.steps_truncated),
        cache: results.iter().flat_map(|r| r.cache.clone()).collect(),
        ..Default::default()
    };
    let mut children = Vec::new();
    for idx in &pushed.images {
        let first = results[0]
            .images
            .iter()
            .find(|b| b.component == idx.component)
            .cloned()
            .unwrap_or_default();
        result.images.push(pb::BuiltImage {
            component: idx.component.clone(),
            digest: idx.digest.clone(),
            pinned: idx.pinned.clone(),
            builder: first.builder,
            exposed_port: first.exposed_port,
        });
        for (g, r) in plan.groups.iter().zip(&results) {
            children.extend(
                child_rows(resource, target, g, &tag, r, Some(idx.digest.as_str()))
                    .into_iter()
                    .filter(|c| c["component"] == idx.component.as_str()),
            );
        }
    }
    Ok(Ok(Built {
        result,
        children,
        placements,
        groups,
    }))
}

/// The `built_images` rows of every image a build may push (each group's
/// copy of each component), pending (no digest) until it reports them.
fn expected_rows(
    resource: &Resource,
    target: &registry::Target,
    plan: &BuildPlan,
    base: &pb::BuildImage,
    tag: &str,
) -> Vec<Value> {
    let mut out = Vec::new();
    // A fan-out's index tags (`<tag>` per component, pushed one after
    // another by `PushImageIndex`) too: one published before a later
    // failure must be collectable.
    if plan.fans_out() {
        for img in &base.images {
            out.push(json!({
                "component": img.component, "registry": target.kind,
                "address": target.address,
                "repository": target.repository(resource.org_id, resource.id, &img.component),
                "tag": tag, "digest": "", "pinned": "", "pending": true,
            }));
        }
    }
    for g in &plan.groups {
        let t = if plan.fans_out() {
            format!("{tag}-{}", g.tag_suffix())
        } else {
            tag.to_owned()
        };
        for img in &base.images {
            out.push(json!({
                "component": img.component, "registry": target.kind,
                "address": target.address,
                "repository": target.repository(resource.org_id, resource.id, &img.component),
                "tag": t, "digest": "", "pinned": "", "platforms": g.platforms,
                "pending": true,
            }));
        }
    }
    out
}

/// `built_images` rows of one group's per-platform images (`<tag>-<group>`):
/// `child_of` the index digest once the index is pushed, without it while
/// the build goes on (GC then collects them with a failed deployment).
fn child_rows(
    resource: &Resource,
    target: &registry::Target,
    g: &PlatformGroup,
    tag: &str,
    r: &pb::BuildImageResult,
    index: Option<&str>,
) -> Vec<Value> {
    r.images
        .iter()
        .map(|b| {
            let mut row = json!({
                "component": b.component, "registry": target.kind,
                "address": target.address,
                "repository": target.repository(resource.org_id, resource.id, &b.component),
                "tag": format!("{tag}-{}", g.tag_suffix()), "digest": b.digest,
                "pinned": b.pinned, "platforms": g.platforms,
            });
            if let Some(i) = index {
                row["child_of"] = json!(i);
            }
            row
        })
        .collect()
}

/// A resource's build plan as the API shows it (decision n86).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = BuildPlan)]
pub struct BuildPlanView {
    /// Target platforms (empty: the build server's own).
    pub platforms: Vec<String>,
    /// Where they come from: `build_platforms` (the resource's setting),
    /// `deploy_servers` (the platform of the servers it deploys to) or
    /// `build_server` (unknown: the build server's own).
    pub source: String,
    /// One build per group.
    pub groups: Vec<BuildGroupView>,
}

/// Where one group of platforms would build now.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = BuildPlanGroup)]
pub struct BuildGroupView {
    /// Platforms built together.
    pub platforms: Vec<String>,
    /// Built natively (`false`: by QEMU emulation).
    pub native: bool,
    /// The server it would build on now (`null`: none, see `error_code`).
    pub server_id: Option<uuid::Uuid>,
    /// That server's name.
    pub server_name: Option<String>,
    /// That server runs as many builds as it may: the build would wait.
    pub busy: bool,
    /// Why no server would build it (`no_builder_for_platform`, ...).
    pub error_code: Option<String>,
    /// Message for `error_code`.
    pub message: Option<String>,
}

/// Where a deploy of `resource` would build its platforms now (nothing is
/// claimed).
pub async fn preview(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    deploy_server: Option<ServerId>,
) -> Result<BuildPlanView, kubeify_core::Error> {
    let internal = |e: Failure| kubeify_core::Error::internal(std::io::Error::other(e.1));
    let arches = match deploy_server {
        Some(s) => deploy_arches(state, resource, s).await.map_err(internal)?,
        None if resource.server_id.is_none() => {
            deploy_arches(state, resource, ServerId::from_uuid(uuid::Uuid::nil()))
                .await
                .map_err(internal)?
        }
        None => Vec::new(),
    };
    let arch_refs: Vec<&str> = arches.iter().map(String::as_str).collect();
    let platforms = ma::target_platforms(&spec.build.platforms, &arch_refs);
    let pool = Pool {
        app_server: resource.server_id.and(deploy_server).map(|s| s.as_uuid()),
        require_build_server: !bdb::builds_on_app_servers(&state.pool, resource.environment_id)
            .await?,
    };
    let mut caps = super::build::required_capabilities(spec, false);
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let mut p = pools(&mut conn, resource.org_id, &caps).await?;
    let chosen = spec.build.server_id;
    // As a deploy would (`plan`): inferred platforms no server builds are
    // left out, and a fan-out needs `multiarch_builds` on every server.
    let (platforms, _) = inferred_only_buildable(spec, platforms, &p.all, chosen, pool);
    let source = if !spec.build.platforms.is_empty() {
        "build_platforms"
    } else if platforms.is_empty() {
        "build_server"
    } else {
        "deploy_servers"
    };
    let groups = ma::plan_groups(&platforms, &p.all, chosen, pool);
    if groups.len() > 1 {
        caps.push(ma::CAPABILITY);
        p = pools(&mut conn, resource.org_id, &caps).await?;
    }
    let railpack = if spec.builder() == Some(Builder::Railpack) {
        ma::check_railpack(&groups).err()
    } else {
        None
    };
    let views = groups
        .iter()
        .map(|g| {
            let (server, busy, err) =
                match (&railpack, ma::place(&p.preferred, g, chosen, pool, false)) {
                    (Some(e), _) => (None, false, Some(e.clone())),
                    (None, Ok(Placement::Build { server, .. })) => {
                        let free = ma::place(&p.preferred, g, chosen, pool, true)
                            .is_ok_and(|x| matches!(x, Placement::Build { .. }));
                        (Some(server), !free, None)
                    }
                    (None, Ok(Placement::Wait)) => (None, true, None),
                    (None, Err(e)) => (None, false, Some(e)),
                };
            let id = server.map(ServerId::from_uuid);
            BuildGroupView {
                platforms: g.platforms.clone(),
                native: g.native,
                server_id: server,
                server_name: id.and_then(|i| p.servers.get(&i).map(|s| s.name.clone())),
                busy,
                error_code: err.as_ref().map(|e| e.code().to_owned()),
                message: err.as_ref().map(ToString::to_string),
            }
        })
        .collect();
    Ok(BuildPlanView {
        platforms,
        source: source.to_owned(),
        groups: views,
    })
}
