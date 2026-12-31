//! The server pool: servers, their health, join tokens.
//!
//! Reads need `instance:servers` or an org-level `server:read`
//! ([`kubeify_core::authz::authorize_pool_read`]); changes need
//! `instance:servers`.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, authorize_pool_read};
use kubeify_core::deploy::build::ServerPurpose;
use kubeify_core::join_token::JoinToken;
use kubeify_core::{Error as CoreError, JoinTokenId, SecretBytes, ServerId};
use kubeify_db::servers::{self as db, JoinTokenRow, Server, ServerStatus};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{ConfirmRequest, Fields, check_confirm};
use crate::actor::Caller;
use crate::agents::AgentHub;
use crate::agents::commands::{AgentCommand, DispatchOptions};
use crate::agents::facts::{HostFactsView, MetricsView};
use crate::audit::{AuditEntry, AuditExempt, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, Problem};
use crate::state::AppState;

fn hub(state: &AppState) -> Result<&AgentHub, ApiError> {
    state.agents.as_ref().ok_or_else(|| {
        CoreError::Unavailable(
            "Server connections are off. Ask a Kubeify admin to check agent.enabled and the master key for secrets."
                .into(),
        )
        .into()
    })
}

fn pool_read(caller: &Caller) -> Result<(), ApiError> {
    authorize_pool_read(&caller.actor).map_err(crate::actor::refusal)
}

fn not_found(id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind: "server",
        id: id.to_string(),
    }
    .into()
}

/// Server state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerState {
    /// Enrolled, never connected.
    Pending,
    /// The agent is connected.
    Online,
    /// The agent is not connected.
    Offline,
    /// Removed from the pool.
    Removed,
}

impl ServerState {
    fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Removed => "removed",
        }
    }
}

impl From<ServerStatus> for ServerState {
    fn from(s: ServerStatus) -> Self {
        match s {
            ServerStatus::Pending => Self::Pending,
            ServerStatus::Online => Self::Online,
            ServerStatus::Offline => Self::Offline,
            ServerStatus::Removed => Self::Removed,
        }
    }
}

/// A managed server.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Server)]
pub struct ServerView {
    /// ID.
    pub id: Uuid,
    /// Display name (unique in the pool).
    pub name: String,
    /// State.
    pub status: ServerState,
    /// Whether the control plane runs on this server.
    pub is_control_plane: bool,
    /// Labels (`zone=ams`), matched by placement labels.
    pub labels: BTreeMap<String, String>,
    /// What the server is for: `apps` (runs workloads and builds them when
    /// no build server takes the build) or `builds` (a dedicated build
    /// server: takes builds first, runs nothing else).
    pub purpose: ServerPurpose,
    /// Host name reported by the agent.
    pub hostname: String,
    /// Agent version.
    pub agent_version: String,
    /// OS ID (os-release).
    pub os_id: String,
    /// OS version.
    pub os_version: String,
    /// CPU architecture.
    pub arch: String,
    /// Latest host facts.
    pub facts: Option<HostFactsView>,
    /// When the facts were collected.
    #[serde(with = "time::serde::rfc3339::option")]
    pub facts_at: Option<OffsetDateTime>,
    /// Latest health sample (last 24 hours).
    pub metrics: Option<MetricsView>,
    /// Expiry of the agent's current certificate.
    #[serde(with = "time::serde::rfc3339::option")]
    pub cert_not_after: Option<OffsetDateTime>,
    /// Last heartbeat.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    /// Since when the current connection is open.
    #[serde(with = "time::serde::rfc3339::option")]
    pub connected_since: Option<OffsetDateTime>,
    /// Control-plane instance holding the connection.
    pub connected_to: Option<Uuid>,
    /// Address it enrolled from.
    pub enrolled_from: String,
    /// Enrollment time.
    #[serde(with = "time::serde::rfc3339")]
    pub enrolled_at: OffsetDateTime,
    /// Removal time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub removed_at: Option<OffsetDateTime>,
    /// Org the server is dedicated to (`None`: shared by every org). Only
    /// that org places resources and builds on it, and only its workloads
    /// may loosen host-escape rules (privileged, host paths, host network).
    pub dedicated_org_id: Option<Uuid>,
    /// The cluster the server is a node of: its dedication is the
    /// cluster's and changes only there (`409 server_in_cluster`).
    pub cluster: Option<ServerClusterView>,
    /// Build capacity and platforms (decision n86).
    pub build: ServerBuildView,
    /// Tailscale on the server: whether it can answer Tailscale-only
    /// domains (decision n94).
    pub tailscale: crate::tailscale::ServerTailscaleView,
    /// A main server declared gone for good (null: not, or its agent has
    /// reported in since).
    pub gone: Option<ServerGoneView>,
}

/// A main server's declaration as gone for good.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ServerGone)]
pub struct ServerGoneView {
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub declared_at: OffsetDateTime,
    /// Why, as the admin gave it.
    pub reason: String,
}

/// A server's build capacity and the platforms it builds (decision n86).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ServerBuild)]
pub struct ServerBuildView {
    /// Most builds it runs at once, as set (`null`: automatic).
    pub concurrency: Option<u32>,
    /// What applies now: the setting, else automatic: half its CPU cores,
    /// at least 1 and at most 8 (1 when the cores are unknown).
    pub effective_concurrency: u32,
    /// Builds (and source detections) running there now; more wait for a
    /// free slot.
    pub running: u32,
    /// CPU limit of each of its BuildKit daemons, in CPUs (`null`: none).
    pub cpus: Option<f64>,
    /// Memory limit of each of its BuildKit daemons, MiB (`null`: none).
    pub memory_mb: Option<u32>,
    /// The platform it builds natively (`linux/amd64`; `null`: unknown
    /// architecture).
    pub platform: Option<String>,
    /// Platforms it builds by QEMU emulation (from its host facts).
    pub emulated_platforms: Vec<String>,
}

impl ServerBuildView {
    /// From the stored facts as placement reads them (raw JSON: the
    /// CPU cores and emulated platforms), without settings.
    fn of_server(s: &Server) -> Self {
        let facts = s.facts.as_ref();
        let cores = facts
            .and_then(|f| f["cpu_cores"].as_u64())
            .and_then(|c| u32::try_from(c).ok());
        Self {
            concurrency: None,
            effective_concurrency: kubeify_core::deploy::multiarch::auto_build_concurrency(cores),
            running: 0,
            cpus: None,
            memory_mb: None,
            platform: kubeify_core::deploy::multiarch::server_platform(&s.arch).map(str::to_owned),
            emulated_platforms: facts
                .and_then(|f| f["build_emulation"].as_array())
                .into_iter()
                .flatten()
                .filter_map(|p| p.as_str())
                .filter(|p| kubeify_core::deploy::build::PLATFORMS.contains(p))
                .map(str::to_owned)
                .collect(),
        }
    }

    /// Applies the server's settings and running builds.
    fn apply(&mut self, settings: kubeify_db::build_capacity::ServerBuildSettings, running: i64) {
        self.concurrency = settings.concurrency.and_then(|c| u32::try_from(c).ok());
        if let Some(c) = self.concurrency.filter(|c| *c > 0) {
            self.effective_concurrency = c;
        }
        self.running = u32::try_from(running).unwrap_or(u32::MAX);
        self.cpus = settings.cpu_millis.map(|m| f64::from(m) / 1000.0);
        self.memory_mb = settings.memory_mb.and_then(|m| u32::try_from(m).ok());
    }
}

/// Fills in the build capacity of `views` (settings and running builds) and
/// what their agents say about Tailscale.
async fn fill_details(pool: &sqlx::PgPool, views: &mut [ServerView]) -> Result<(), ApiError> {
    use kubeify_db::build_capacity as cap;
    let settings: BTreeMap<ServerId, cap::ServerBuildSettings> =
        cap::all_settings(pool).await?.into_iter().collect();
    let mut running: BTreeMap<ServerId, i64> =
        cap::running_builds(pool).await?.into_iter().collect();
    let ids: Vec<ServerId> = views.iter().map(|v| ServerId::from_uuid(v.id)).collect();
    let tailscale = kubeify_db::tailscale::statuses(pool, Some(&ids)).await?;
    for (s, n) in kubeify_db::builds::running_detections(pool).await? {
        *running.entry(s).or_default() += n;
    }
    for v in views {
        let id = ServerId::from_uuid(v.id);
        v.build.apply(
            settings.get(&id).copied().unwrap_or_default(),
            running.get(&id).copied().unwrap_or(0),
        );
        v.tailscale = tailscale.iter().find(|t| t.server_id == id).into();
    }
    Ok(())
}

/// The cluster a server is a node of.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerClusterView {
    /// Cluster ID.
    pub id: Uuid,
    /// Cluster name.
    pub name: String,
}

/// The clusters of the servers that are nodes, by server.
async fn node_clusters(
    pool: &sqlx::PgPool,
) -> Result<BTreeMap<ServerId, ServerClusterView>, ApiError> {
    Ok(kubeify_db::dedication::node_clusters(pool)
        .await?
        .into_iter()
        .map(|(s, c, name)| {
            (
                s,
                ServerClusterView {
                    id: c.as_uuid(),
                    name,
                },
            )
        })
        .collect())
}

/// [`ServerView::new`] with the cluster the server is a node of.
async fn view_of(
    pool: &sqlx::PgPool,
    s: Server,
    metrics: Option<MetricsView>,
) -> Result<ServerView, ApiError> {
    let mut clusters = node_clusters(pool).await?;
    let cluster = clusters.remove(&s.id);
    let mut v = [ServerView {
        cluster,
        ..ServerView::new(s, metrics)
    }];
    fill_details(pool, &mut v).await?;
    let [v] = v;
    Ok(v)
}

fn labels_of(v: &serde_json::Value) -> BTreeMap<String, String> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

impl ServerView {
    fn new(s: Server, metrics: Option<MetricsView>) -> Self {
        let facts = s
            .facts
            .as_ref()
            .and_then(|f| serde_json::from_value::<HostFactsView>(f.clone()).ok());
        let build = ServerBuildView::of_server(&s);
        Self {
            id: s.id.as_uuid(),
            labels: labels_of(&s.labels),
            name: s.name,
            status: s.status.into(),
            is_control_plane: s.is_control_plane,
            dedicated_org_id: s.dedicated_org_id.map(|o| o.as_uuid()),
            purpose: s.purpose,
            hostname: s.hostname,
            agent_version: s.agent_version,
            os_id: s.os_id,
            os_version: s.os_version,
            arch: s.arch,
            facts,
            facts_at: s.facts_at,
            metrics,
            cert_not_after: s.cert_not_after,
            last_seen_at: s.last_seen_at,
            connected_since: s.session_started_at,
            connected_to: s.session_instance.map(|i| i.as_uuid()),
            enrolled_from: s.enrolled_from,
            enrolled_at: s.enrolled_at,
            removed_at: s.removed_at,
            cluster: None,
            build,
            tailscale: None.into(),
            gone: s
                .declared_gone_at
                .filter(|_| s.gone)
                .map(|declared_at| ServerGoneView {
                    declared_at,
                    reason: s.declared_gone_reason,
                }),
        }
    }
}

/// Listing filter.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListServersQuery {
    /// Include removed servers.
    #[serde(default)]
    pub include_removed: bool,
}

/// Lists the server pool (control-plane hosts first).
#[utoipa::path(
    get, path = "/api/v1/servers", tag = "servers", operation_id = "listServers",
    params(ListServersQuery),
    responses(
        (status = 200, description = "Servers.", body = [ServerView]),
        (status = 403, description = "Missing `server:read` / `instance:servers`.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_servers(
    State(state): State<AppState>,
    caller: Caller,
    Query(q): Query<ListServersQuery>,
) -> Result<Json<Vec<ServerView>>, ApiError> {
    pool_read(&caller)?;
    let servers = db::list_servers(&state.pool, q.include_removed).await?;
    let mut latest: BTreeMap<ServerId, MetricsView> = db::latest_metrics(&state.pool)
        .await?
        .iter()
        .map(|m| (m.server_id, m.into()))
        .collect();
    let mut clusters = node_clusters(&state.pool).await?;
    let mut views: Vec<ServerView> = servers
        .into_iter()
        .map(|s| {
            let m = latest.remove(&s.id);
            let cluster = clusters.remove(&s.id);
            ServerView {
                cluster,
                ..ServerView::new(s, m)
            }
        })
        .collect();
    fill_details(&state.pool, &mut views).await?;
    Ok(Json(views))
}

async fn load(state: &AppState, id: Uuid) -> Result<Server, ApiError> {
    db::get_server(&state.pool, ServerId::from_uuid(id))
        .await?
        .ok_or_else(|| not_found(id))
}

/// Reads one server.
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}", tag = "servers", operation_id = "getServer",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "Server.", body = ServerView),
        (status = 404, description = "Unknown server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_server(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<ServerView>, ApiError> {
    pool_read(&caller)?;
    let s = load(&state, server_id).await?;
    let m = db::metrics_since(
        &state.pool,
        s.id,
        OffsetDateTime::now_utc() - time::Duration::DAY,
        1,
    )
    .await?
    .first()
    .map(MetricsView::from);
    Ok(Json(view_of(&state.pool, s, m).await?))
}

/// Change a server's name, labels or purpose (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateServerRequest {
    /// New name (1–63 letters, digits, `.`, `-`, `_`; unique in the pool).
    #[serde(default)]
    pub name: Option<String>,
    /// Replaces all labels.
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
    /// What the server is for. `builds` makes it a dedicated build server:
    /// refused (409) while resources are placed there (`reason:
    /// workloads_present`), while it is a cluster node (`reason:
    /// server_in_cluster`) or when some org would be left with no other
    /// server or cluster to run its apps (`reason: last_app_server`; ones
    /// dedicated to an org count only for that org).
    #[serde(default)]
    pub purpose: Option<ServerPurpose>,
    /// Build capacity (decision n86); replaces all three settings (an
    /// omitted or `null` one goes back to its default).
    #[serde(default)]
    pub build: Option<ServerBuildSettingsRequest>,
}

/// A server's build settings.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerBuildSettingsRequest {
    /// Most builds at once, 1–64 (`null`: automatic, half the CPU cores,
    /// 1–8). Builds beyond it wait for a free slot.
    #[serde(default)]
    pub concurrency: Option<u32>,
    /// CPU limit of each BuildKit daemon, 0.1–1024 CPUs (`null`: none).
    #[serde(default)]
    pub cpus: Option<f64>,
    /// Memory limit of each BuildKit daemon, 512–4194304 MiB (`null`:
    /// none). A build that needs more fails out of memory.
    #[serde(default)]
    pub memory_mb: Option<u32>,
}

/// Checks build settings (errors under `build/...`).
fn check_build_settings(
    fields: &mut Fields,
    b: &ServerBuildSettingsRequest,
) -> kubeify_db::build_capacity::ServerBuildSettings {
    use kubeify_core::deploy::multiarch as m;
    if let Some(c) = b.concurrency
        && !(1..=m::MAX_BUILD_CONCURRENCY).contains(&c)
    {
        fields.push(
            "build/concurrency",
            "out_of_range",
            format!("Enter a number from 1 to {}.", m::MAX_BUILD_CONCURRENCY),
        );
    }
    let cpu_millis = b.cpus.map(|c| (c * 1000.0).round());
    if let Some(c) = cpu_millis
        && !(c.is_finite()
            && (f64::from(m::MIN_BUILDER_CPU_MILLIS)..=f64::from(m::MAX_BUILDER_CPU_MILLIS))
                .contains(&c))
    {
        fields.push(
            "build/cpus",
            "out_of_range",
            "Enter a number from 0.1 to 1024.",
        );
    }
    if let Some(mb) = b.memory_mb
        && !(m::MIN_BUILDER_MEMORY_MB..=m::MAX_BUILDER_MEMORY_MB).contains(&mb)
    {
        fields.push(
            "build/memory_mb",
            "out_of_range",
            format!(
                "Enter a number from {} to {}.",
                m::MIN_BUILDER_MEMORY_MB,
                m::MAX_BUILDER_MEMORY_MB
            ),
        );
    }
    #[allow(clippy::cast_possible_truncation)]
    kubeify_db::build_capacity::ServerBuildSettings {
        concurrency: b.concurrency.and_then(|c| i32::try_from(c).ok()),
        cpu_millis: cpu_millis
            .filter(|c| c.is_finite() && c.abs() < 1e9)
            .map(|c| c as i32),
        memory_mb: b.memory_mb.and_then(|c| i32::try_from(c).ok()),
    }
}

fn check_server_name(fields: &mut Fields, name: &str) -> String {
    let n = name.trim();
    let ok = !n.is_empty()
        && n.len() <= 63
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
    if !ok {
        fields.push(
            "name",
            "invalid_server_name",
            "Use 1 to 63 letters, numbers, dots, hyphens or underscores.",
        );
    }
    n.to_owned()
}

fn check_labels(fields: &mut Fields, labels: &BTreeMap<String, String>) {
    if let Err(e) = kubeify_core::node::validate_labels(labels) {
        fields.push("labels", "invalid_label", e.to_string());
    }
}

#[derive(Serialize)]
struct ServerSnapshot<'a> {
    name: &'a str,
    labels: BTreeMap<String, String>,
    purpose: ServerPurpose,
    build_concurrency: Option<i32>,
    build_cpu_millis: Option<i32>,
    build_memory_mb: Option<i32>,
}

fn purpose_refusal(message: String, reason: &str) -> ApiError {
    ApiError::new(kubeify_core::ErrorCode::Conflict, message)
        .with_extension("reason", serde_json::Value::String(reason.into()))
}

/// Checks that `server` may become a dedicated build server (the caller
/// holds its row lock): not a cluster node (its pods would run there), not
/// the install's last place to run apps, and no live resource placed there
/// or deployment in flight.
async fn check_builds_only(conn: &mut sqlx::PgConnection, server: &Server) -> Result<(), ApiError> {
    if let Some((_, cluster, _)) =
        kubeify_db::dedication::cluster_of_server(&mut *conn, server.id).await?
    {
        return Err(purpose_refusal(
            format!(
                "{} runs apps in cluster {cluster}. Remove it from the cluster before reserving it for builds.",
                server.name
            ),
            "server_in_cluster",
        ));
    }
    match db::apps_remain_without(&mut *conn, server.id).await? {
        db::AppsRemain::Yes => {}
        db::AppsRemain::Nowhere => {
            return Err(purpose_refusal(
                format!(
                    "{} is the last server that runs apps. Add another server or cluster before reserving it for builds. You can also leave it as it is. It already builds its own apps.",
                    server.name
                ),
                "last_app_server",
            ));
        }
        db::AppsRemain::NotFor(orgs) => {
            let shown: Vec<&str> = orgs.iter().take(10).map(String::as_str).collect();
            let more = orgs.len().saturating_sub(shown.len());
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            return Err(purpose_refusal(
                format!(
                    "{} is the last server that can run apps for {}{more}. The others are reserved for different organizations. Add a shared server or reserve one for them first. You can also leave this server as it is. It already builds its own apps.",
                    server.name,
                    shown.join(", ")
                ),
                "last_app_server",
            ));
        }
    }
    let slugs = db::workloads_placed_on(&mut *conn, server.id).await?;
    if !slugs.is_empty() {
        let shown: Vec<&str> = slugs.iter().take(10).map(String::as_str).collect();
        let more = slugs.len().saturating_sub(shown.len());
        let more = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        return Err(purpose_refusal(
            format!(
                "Before reserving {} for builds, move or delete these resources: {}{more}. To move one, choose a different server in its settings.",
                server.name,
                shown.join(", ")
            ),
            "workloads_present",
        ));
    }
    Ok(())
}

/// Renames a server, replaces its labels, changes its purpose or its
/// build settings (`instance:servers`; `build`: concurrency and the CPU and
/// memory limits of its build daemons, decision n86). A dedicated build server (`purpose: builds`)
/// takes builds first and runs nothing else: making a server one is
/// refused (409 with a `reason`) while resources of any org are placed
/// there or deploying there (`workloads_present`; deleted resources do not
/// count, and a restored one cannot deploy there), while it is a cluster
/// node (`server_in_cluster`) and when it is the last server or cluster
/// that runs apps for some org (`last_app_server`: servers and clusters
/// dedicated to one org count only for that org).
#[utoipa::path(
    patch, path = "/api/v1/servers/{server_id}", tag = "servers", operation_id = "updateServer",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = UpdateServerRequest,
    responses(
        (status = 200, description = "Updated.", body = ServerView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name taken, or the server cannot become a dedicated build server (`reason`: `workloads_present`, `server_in_cluster`, `last_app_server`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_server(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<UpdateServerRequest>,
) -> Result<Json<ServerView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let mut fields = Fields::default();
    let name = req
        .name
        .as_deref()
        .map(|n| check_server_name(&mut fields, n));
    if let Some(l) = &req.labels {
        check_labels(&mut fields, l);
    }
    let build = req
        .build
        .as_ref()
        .map(|b| check_build_settings(&mut fields, b));
    fields.finish()?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let current = db::lock_server(m.conn(), ServerId::from_uuid(server_id))
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| not_found(server_id))?;
    let new_name = name.unwrap_or_else(|| current.name.clone());
    if !new_name.eq_ignore_ascii_case(&current.name)
        && db::name_taken(&mut *m.conn(), &new_name).await?
    {
        return Err(CoreError::AlreadyExists {
            kind: "server",
            key: new_name,
        }
        .into());
    }
    let purpose = req.purpose.unwrap_or(current.purpose);
    if purpose == ServerPurpose::Builds && current.purpose != ServerPurpose::Builds {
        check_builds_only(m.conn(), &current).await?;
    }
    let labels = req.labels.unwrap_or_else(|| labels_of(&current.labels));
    let labels_json = serde_json::to_value(&labels).map_err(ApiError::internal)?;
    // A concurrent rename to the same name loses the race at the unique
    // index: that is a conflict, not an internal error.
    match db::update_server_meta(m.conn(), current.id, &new_name, &labels_json).await {
        Ok(()) => {}
        Err(e) if e.unique_violation().is_some() => {
            return Err(CoreError::AlreadyExists {
                kind: "server",
                key: new_name,
            }
            .into());
        }
        Err(e) => return Err(e.into()),
    }
    if purpose != current.purpose {
        db::set_purpose(m.conn(), current.id, purpose).await?;
    }
    let build_before = kubeify_db::build_capacity::settings(&mut *m.conn(), current.id).await?;
    let build_after = build.unwrap_or(build_before);
    if build_after != build_before {
        kubeify_db::build_capacity::set_settings(m.conn(), current.id, build_after).await?;
    }
    let before = ServerSnapshot {
        name: &current.name,
        labels: labels_of(&current.labels),
        purpose: current.purpose,
        build_concurrency: build_before.concurrency,
        build_cpu_millis: build_before.cpu_millis,
        build_memory_mb: build_before.memory_mb,
    };
    let after = ServerSnapshot {
        name: &new_name,
        labels: labels.clone(),
        purpose,
        build_concurrency: build_after.concurrency,
        build_cpu_millis: build_after.cpu_millis,
        build_memory_mb: build_after.memory_mb,
    };
    m.commit(
        AuditEntry::new(
            "server.update",
            AuditTarget::instance("server", Some(current.id.to_string()), new_name.clone()),
        )
        .diff(Some(&before), Some(&after)),
    )
    .await?;
    let s = load(&state, server_id).await?;
    Ok(Json(view_of(&state.pool, s, None).await?))
}

/// Dedicates a server or cluster to an org, or returns it to the shared
/// pool.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DedicationRequest {
    /// The org (`null`: shared by every org).
    pub org_id: Option<Uuid>,
    /// Confirms changing the dedication of a target where the dedicated
    /// org's workloads could use host-level access (privileged, host
    /// network, host paths, runtime sockets): they may have changed the
    /// host itself, which should be reprovisioned before it is shared.
    /// Audited. Without it such a change is refused (409, `reason:
    /// host_access_acknowledgement_required`).
    #[serde(default)]
    pub acknowledge_host_access: bool,
}

/// Checks a dedication target org (live).
pub(crate) async fn dedication_org(
    state: &AppState,
    org: Option<Uuid>,
) -> Result<Option<kubeify_core::OrgId>, ApiError> {
    let Some(id) = org.map(kubeify_core::OrgId::from_uuid) else {
        return Ok(None);
    };
    match kubeify_db::tenancy::get_org(&state.pool, id).await? {
        Some(_) => Ok(Some(id)),
        None => Err(ApiError::invalid_field(
            "org_id",
            "org_unknown",
            "Choose an existing organization.",
        )),
    }
}

/// Dedicates a server to one org, or returns it to the shared pool
/// (`instance:servers`). On a dedicated server only that org's resources
/// are placed and built, and its runtime policy may loosen the host-escape
/// rules (privileged, host paths, host network, runtime sockets); on a
/// shared server those rules always apply. Refused (409) with a `reason`:
/// `other_orgs_present` while resources or builds of another org are on
/// it; `server_in_cluster` for a node of a cluster (its dedication is the
/// cluster's); `relaxed_workloads_present` while workloads of the
/// dedicated org that use host-level access run or are being deployed
/// there, `builds_running` while its builds run there (stop or move them
/// first); `host_access_acknowledgement_required` when the dedicated
/// org's workloads could use host-level access there at any time (confirm
/// with `acknowledge_host_access` after reprovisioning the host).
/// Dedicating a control-plane host gives that org's admins the means to
/// take over the instance (they could run privileged containers next to
/// the control plane): do it only for an org whose admins are instance
/// admins.
#[utoipa::path(
    put, path = "/api/v1/servers/{server_id}/dedication", tag = "servers", operation_id = "setServerDedication",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = DedicationRequest,
    responses(
        (status = 200, description = "Updated.", body = ServerView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another org uses the server, it is a cluster node, workloads or builds of the dedicated org run there, or host access needs acknowledging (`reason`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown org.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_server_dedication(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<DedicationRequest>,
) -> Result<Json<ServerView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let org = dedication_org(&state, req.org_id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let current = db::lock_server(m.conn(), ServerId::from_uuid(server_id))
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| not_found(server_id))?;
    // A cluster node carries its cluster's dedication (the hosts are
    // shared by the cluster's pods): change the cluster's instead.
    if let Some((_, cluster, _)) =
        kubeify_db::dedication::cluster_of_server(&mut *m.conn(), current.id).await?
        && org != current.dedicated_org_id
    {
        return Err(ApiError::new(
            kubeify_core::ErrorCode::Conflict,
            format!(
                "{} belongs to cluster {cluster}. Change which organization the whole cluster is reserved for.",
                current.name
            ),
        )
        .with_extension(
            "reason",
            serde_json::Value::String("server_in_cluster".into()),
        ));
    }
    let change = crate::deploy::dedication::check_change(
        m.conn(),
        &crate::deploy::dedication::Target::Server {
            id: current.id,
            name: current.name.clone(),
        },
        current.dedicated_org_id,
        org,
        req.acknowledge_host_access,
    )
    .await?;
    db::set_dedicated_org(&mut *m.conn(), current.id, org).await?;
    if change.acknowledged_host_access {
        kubeify_db::dedication::clear_server_host_access(&mut *m.conn(), current.id).await?;
    }
    let mut after = serde_json::json!({"dedicated_org_id": org});
    if change.acknowledged_host_access {
        after["acknowledged_host_access"] = serde_json::Value::Bool(true);
    }
    m.commit(
        AuditEntry::new(
            "server.dedicate",
            AuditTarget::instance("server", Some(current.id.to_string()), current.name.clone()),
        )
        .diff(
            Some(&serde_json::json!({"dedicated_org_id": current.dedicated_org_id})),
            Some(&after),
        ),
    )
    .await?;
    let s = load(&state, server_id).await?;
    Ok(Json(view_of(&state.pool, s, None).await?))
}

/// Declares a main server gone.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclareGoneRequest {
    /// The server's name, typed to confirm.
    pub confirm: String,
    /// Why it won't return (audited; 1–500 characters).
    pub reason: String,
}

/// Declares an offline main server gone for good (`instance:update`;
/// audited): Kubeify stops waiting for it. Updates finish without it, and
/// domains can become Tailscale only, which every main server's release has
/// to know (n94). It counts again as soon as its agent reports in. A main
/// server cannot be removed, so this is what to do about one that burned
/// down.
///
/// If it comes back on a release that does not know Tailscale-only domains,
/// the database refuses its web traffic settings while there are any, so it
/// publishes none of them. Its API and dashboard work, though, and could
/// open a port or a database of a Tailscale-only project: reinstall the
/// machine before starting it again.
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/declare-gone", tag = "servers", operation_id = "declareServerGone",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = DeclareGoneRequest,
    responses(
        (status = 200, description = "Recorded.", body = ServerView),
        (status = 403, description = "Missing instance:update.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or removed.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Not an offline main server.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Reason missing, or the confirmation does not match the name.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn declare_gone(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<DeclareGoneRequest>,
) -> Result<Json<ServerView>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    let s = load(&state, server_id).await?;
    check_confirm(&req.confirm, &s.name)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let meta = crate::selfupdate::run::declare_host_gone(
        m.conn(),
        s.id,
        &req.reason,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "server.declare_gone",
            AuditTarget::instance("server", Some(s.id.to_string()), s.name.clone()),
        )
        .metadata(meta),
    )
    .await?;
    let s = load(&state, server_id).await?;
    Ok(Json(view_of(&state.pool, s, None).await?))
}

/// Removes a server from the pool (`instance:servers`): its certificate is
/// revoked immediately (rejected at the next TLS handshake on every
/// control-plane instance), a connected agent is told to delete its
/// identity and stop. Type the server's name to confirm. Workloads on the
/// server are not touched. A control-plane host cannot be removed (409,
/// `reason: control_plane_server`): every agent reaches the control plane
/// through it; uninstall the control plane there instead, or declare one
/// that is gone for good (`POST /servers/{id}/declare-gone`).
#[utoipa::path(
    delete, path = "/api/v1/servers/{server_id}", tag = "servers", operation_id = "removeServer",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = ConfirmRequest,
    responses(
        (status = 204, description = "Removed."),
        (status = 404, description = "Unknown or already removed.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A control-plane host (`reason: control_plane_server`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match the name.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn remove_server(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<StatusCode, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let id = ServerId::from_uuid(server_id);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let s = db::lock_server(m.conn(), id)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| not_found(server_id))?;
    if s.is_control_plane {
        return Err(control_plane_refusal());
    }
    check_confirm(&req.confirm, &s.name)?;
    // Phase 6: a cluster node leaves its cluster first (drain, etcd).
    if let Some(n) = kubeify_db::clusters::node_of_server(&mut *m.conn(), id).await? {
        let cluster = kubeify_db::clusters::get_cluster(&mut *m.conn(), n.cluster_id)
            .await?
            .map_or_else(String::new, |c| c.name);
        return Err(ApiError::new(
            kubeify_core::ErrorCode::Conflict,
            format!("Remove server {} from cluster {cluster} first.", n.name),
        )
        .with_extension(
            "reason",
            serde_json::Value::String("server_in_cluster".into()),
        ));
    }
    db::mark_removed(m.conn(), id, caller.user_id()).await?;
    if let Some(hub) = &state.agents {
        hub.mesh()
            .on_remove(m.conn(), id)
            .await
            .map_err(ApiError::internal)?;
    }
    db::insert_event(
        &mut *m.conn(),
        id,
        "removed",
        "Kubeify removed this server and revoked its certificate.",
        state.agents.as_ref().map(AgentHub::instance_id),
    )
    .await?;
    db::notify(&mut *m.conn(), db::CHANNEL_SERVERS, &id.to_string()).await?;
    m.commit(
        AuditEntry::new(
            "server.remove",
            AuditTarget::instance("server", Some(id.to_string()), s.name.clone()),
        )
        .metadata(serde_json::json!({
            "hostname": s.hostname,
            "certificate_serial": s.cert_serial,
            "was_control_plane": s.is_control_plane,
        })),
    )
    .await?;
    if let Some(hub) = &state.agents {
        hub.revoke(id);
        // Mesh backup stores: new tokens for the namespaces it was handed,
        // and the removal pushed to every store (it refuses the server's
        // certificate from now on).
        let state = state.clone();
        tokio::spawn(async move {
            for store in crate::backup::destinations::rotate_after_removal(&state, id).await {
                if let Err(e) = crate::backup::destinations::sync_store(&state, store).await {
                    tracing::warn!(store = %store, error = %e, "cannot update a mesh backup store after a server removal");
                }
            }
        });
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Why a control-plane host cannot be removed.
fn control_plane_refusal() -> ApiError {
    ApiError::new(
        kubeify_core::ErrorCode::Conflict,
        "All servers connect through this main Kubeify server. Removing it would revoke its own connection and disconnect the others. Move Kubeify first or run `kubeify uninstall` on this server.",
    )
    .with_extension(
        "reason",
        serde_json::Value::String("control_plane_server".into()),
    )
}

/// Health history query.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MetricsQuery {
    /// Start (RFC 3339; default: 24 hours ago).
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[param(value_type = Option<String>, format = DateTime)]
    pub since: Option<OffsetDateTime>,
    /// Most samples (the latest ones; default 1440, max 10000).
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Health history of a server (oldest first).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/metrics", tag = "servers", operation_id = "getServerMetrics",
    params(("server_id" = Uuid, Path, description = "Server ID."), MetricsQuery),
    responses(
        (status = 200, description = "Samples.", body = [MetricsView]),
        (status = 404, description = "Unknown server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn server_metrics(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    Query(q): Query<MetricsQuery>,
) -> Result<Json<Vec<MetricsView>>, ApiError> {
    pool_read(&caller)?;
    let s = load(&state, server_id).await?;
    let since = q
        .since
        .unwrap_or_else(|| OffsetDateTime::now_utc() - time::Duration::DAY);
    let limit = i64::from(q.limit.unwrap_or(1440).clamp(1, 10_000));
    let rows = db::metrics_since(&state.pool, s.id, since, limit).await?;
    Ok(Json(rows.iter().map(MetricsView::from).collect()))
}

/// A server lifecycle event.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerEventView {
    /// Sequence ID.
    pub id: i64,
    /// `enrolled`, `online`, `offline`, `cert_renewed`, `cert_expiring`,
    /// `cert_renew_refused`, `cert_superseded`, `agent_warning`,
    /// `mesh_key_rejected`, `mesh_endpoint_rejected`,
    /// `mesh_address_rejected`, `pending_expired`, `removed`.
    pub kind: String,
    /// Plain-language detail.
    pub message: String,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// Events query.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventsQuery {
    /// Most events (newest first; default 50, max 500).
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Recent lifecycle events of a server (newest first).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/events", tag = "servers", operation_id = "listServerEvents",
    params(("server_id" = Uuid, Path, description = "Server ID."), EventsQuery),
    responses(
        (status = 200, description = "Events.", body = [ServerEventView]),
        (status = 404, description = "Unknown server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn server_events(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Vec<ServerEventView>>, ApiError> {
    pool_read(&caller)?;
    let s = load(&state, server_id).await?;
    let limit = i64::from(q.limit.unwrap_or(50).clamp(1, 500));
    let rows = db::list_events(&state.pool, s.id, limit).await?;
    Ok(Json(
        rows.into_iter()
            .map(|e| ServerEventView {
                id: e.id,
                kind: e.kind,
                message: e.message,
                at: e.at,
            })
            .collect(),
    ))
}

/// Result of a round trip to the agent.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PingResult {
    /// Round-trip time through the control plane in milliseconds.
    pub round_trip_ms: u64,
    /// Control-plane instance that relayed it.
    pub relayed_by: Option<Uuid>,
}

/// Round trip to the server's agent through whichever control-plane
/// instance holds its connection (pool readers; not audited: changes
/// nothing). Rate limited per caller (30 per minute, burst 10).
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/ping", tag = "servers", operation_id = "pingServer",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "The agent answered.", body = PingResult),
        (status = 404, description = "Unknown server.", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many pings from this caller.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The agent did not answer (offline).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn ping_server(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    pool_read(&caller)?;
    let hub = hub(&state)?;
    let caller_key = caller
        .user_id()
        .map_or_else(|| "anonymous".to_owned(), |u| u.to_string());
    if let Err(retry) = hub.check_ping(&caller_key) {
        return Err(CoreError::RateLimited {
            retry_after_secs: Some(retry),
        }
        .into());
    }
    let s = load(&state, server_id).await?;
    if s.removed_at.is_some() {
        return Err(not_found(server_id));
    }
    if s.status != ServerStatus::Online {
        return Err(CoreError::Unavailable(format!(
            "This server isn’t connected ({}).",
            ServerState::from(s.status).label()
        ))
        .into());
    }
    let started = std::time::Instant::now();
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(5),
        timeout: Some(Duration::from_secs(10)),
        idempotency_key: None,
        requested_by: format!(
            "user:{}",
            caller.user_id().map(|u| u.to_string()).unwrap_or_default()
        ),
    };
    let record = hub
        .dispatch(s.id, &AgentCommand::Ping, &opts)
        .await
        .map_err(CoreError::from)?;
    let outcome = match hub.wait(record.id, Duration::from_secs(15)).await {
        Ok(o) => o,
        Err(e) => {
            let _ = hub
                .cancel(record.id, "The server didn’t respond in time.")
                .await;
            return Err(CoreError::from(e).into());
        }
    };
    if outcome.state != db::CommandState::Succeeded {
        return Err(CoreError::Unavailable(format!(
            "The server didn’t respond. Details: {}",
            outcome
                .error_message
                .unwrap_or_else(|| outcome.state.as_str().to_owned())
        ))
        .into());
    }
    let record = db::get_command(&state.pool, outcome.id).await?;
    let mut resp = Json(PingResult {
        round_trip_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        relayed_by: record.and_then(|r| r.holder_instance).map(|i| i.as_uuid()),
    })
    .into_response();
    resp.extensions_mut().insert(AuditExempt);
    Ok(resp)
}

// ---------------------------------------------------------- join tokens

/// Where a join token stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum JoinTokenState {
    /// Usable.
    Active,
    /// A server enrolled with it.
    Used,
    /// Past its expiry.
    Expired,
    /// Revoked by an admin.
    Revoked,
}

/// A join token (never the secret).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = JoinToken)]
pub struct JoinTokenView {
    /// ID.
    pub id: Uuid,
    /// State.
    pub state: JoinTokenState,
    /// Name the server will get (else its host name).
    pub server_name: Option<String>,
    /// Labels the server will get.
    pub labels: BTreeMap<String, String>,
    /// What the server will be for.
    pub purpose: ServerPurpose,
    /// Join endpoint embedded in the token.
    pub join_address: String,
    /// CA fingerprint the agent pins (`AB:CD:...`).
    pub ca_fingerprint: String,
    /// Creator.
    pub created_by: Option<Uuid>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// When it was used.
    #[serde(with = "time::serde::rfc3339::option")]
    pub used_at: Option<OffsetDateTime>,
    /// The server it enrolled.
    pub used_by_server_id: Option<Uuid>,
    /// When it was revoked.
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

impl From<&JoinTokenRow> for JoinTokenView {
    fn from(t: &JoinTokenRow) -> Self {
        let now = OffsetDateTime::now_utc();
        let state = if t.used_at.is_some() {
            JoinTokenState::Used
        } else if t.revoked_at.is_some() {
            JoinTokenState::Revoked
        } else if t.expires_at <= now {
            JoinTokenState::Expired
        } else {
            JoinTokenState::Active
        };
        Self {
            id: t.id.as_uuid(),
            state,
            server_name: t.server_name.clone(),
            labels: labels_of(&t.labels),
            purpose: t.purpose,
            join_address: t.join_address.clone(),
            ca_fingerprint: kubeify_core::join_token::format_fingerprint(&t.ca_fingerprint),
            created_by: t.created_by.map(|u| u.as_uuid()),
            created_at: t.created_at,
            expires_at: t.expires_at,
            used_at: t.used_at,
            used_by_server_id: t.used_by_server_id.map(|s| s.as_uuid()),
            revoked_at: t.revoked_at,
        }
    }
}

/// Lists recent join tokens (newest first, at most 100; `instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/join-tokens", tag = "servers", operation_id = "listJoinTokens",
    responses(
        (status = 200, description = "Tokens (secrets are never returned).", body = [JoinTokenView]),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_join_tokens(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<Vec<JoinTokenView>>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let rows = db::list_join_tokens(&state.pool, 100).await?;
    Ok(Json(rows.iter().map(JoinTokenView::from).collect()))
}

/// A new join token.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateJoinTokenRequest {
    /// Name for the server (default: its host name).
    #[serde(default)]
    pub server_name: Option<String>,
    /// Labels for the server, e.g. `{"zone": "ams"}`.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// What the server will be for (default `apps`; `builds`: a dedicated
    /// build server).
    #[serde(default)]
    pub purpose: ServerPurpose,
    /// Lifetime in seconds (60–86400; default `agent.join_token_ttl`, 15 min).
    #[serde(default)]
    pub ttl_seconds: Option<u32>,
    /// Join endpoint the new server dials (`host[:port]`; default
    /// `agent.join_address`).
    #[serde(default)]
    pub join_address: Option<String>,
    /// Whether other orgs' apps or builds may run on the server. `true`
    /// puts `--shared` in the join command: the agent then turns off the
    /// dashboard's host shell and privileged workloads in `agent.toml`.
    /// Default: `true` when the instance has more than one org.
    #[serde(default)]
    pub shared: Option<bool>,
}

/// The created token. `token` and `command` contain the secret and are
/// shown only once.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CreatedJoinToken {
    /// The stored token.
    #[serde(flatten)]
    pub token: JoinTokenView,
    /// The token (`kbj1_...`). Shown once.
    pub secret: String,
    /// The one-line command to run on the new server as root.
    pub command: String,
    /// Whether the command joins the server as shared between orgs
    /// (`--shared`).
    pub shared: bool,
    /// Where the join address came from.
    pub join_address_source: JoinAddressSource,
    /// Why the join address was picked (shown with the command).
    pub join_address_reason: String,
}

/// Where a join token's address came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum JoinAddressSource {
    /// Passed with the request.
    Requested,
    /// The `agent.join_address` setting.
    Configured,
    /// The host of the panel's public URL.
    PanelDomain,
    /// A control-plane host's public address: the panel's domain goes
    /// through Cloudflare's proxy, which agents cannot join through.
    PublicAddress,
}

/// A join token's address and why it was picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinAddressChoice {
    /// The address (`None`: none known).
    pub address: Option<String>,
    /// Where it came from.
    pub source: JoinAddressSource,
    /// Why (one sentence for the dashboard).
    pub reason: String,
}

/// Why `host` counts as going through Cloudflare's proxy, if it does: its
/// record is one Kubeify manages as proxied (decision n78), the evidence
/// lookup found only Cloudflare addresses (n77), or it resolves only to
/// Cloudflare's addresses now. A failed lookup is not evidence.
async fn cloudflare_proxied(
    state: &AppState,
    host: &str,
) -> Result<Option<&'static str>, ApiError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let proxied = crate::cloudflare::proxied::Proxied::load_all(&mut conn).await?;
    drop(conn);
    if proxied.entry(host).is_some_and(|e| e.live || e.wanted) {
        return Ok(Some("Kubeify sends its traffic through Cloudflare"));
    }
    if proxied.counts_proxied(host) {
        return Ok(Some("it points only to Cloudflare addresses"));
    }
    let resolved = crate::routing::dns::resolve_checked(host).await;
    let cf = state.cloudflare_ranges.get();
    Ok(resolved
        .is_some_and(|r| crate::cloudflare::evidence::proxied_by(&cf, &r))
        .then_some("it points only to Cloudflare addresses"))
}

/// A control-plane host's public address (the first one known, public
/// addresses only; IPv4 first).
async fn control_plane_public_address(
    state: &AppState,
) -> Result<Option<std::net::IpAddr>, ApiError> {
    let mut found = Vec::new();
    for cp in kubeify_db::routing::control_plane_servers(&state.pool).await? {
        if let Some(ip) = crate::routing::public_address(state, cp)
            .await
            .filter(|ip| kubeify_core::routing::names::sslip_usable(*ip))
        {
            found.push(ip);
        }
    }
    Ok(found
        .iter()
        .find(|ip| ip.is_ipv4())
        .or(found.first())
        .copied())
}

/// The join address for a new token: the requested one, else
/// `agent.join_address`, else the panel's domain on the join port, unless
/// Cloudflare proxies that domain (agents speak mTLS to the join endpoint,
/// which Cloudflare's proxy cannot pass): then a control-plane host's
/// public address on the join port.
pub async fn choose_join_address(
    state: &AppState,
    hub: &AgentHub,
    requested: Option<&str>,
) -> Result<JoinAddressChoice, ApiError> {
    if let Some(a) = requested {
        return Ok(JoinAddressChoice {
            address: Some(a.to_owned()),
            source: JoinAddressSource::Requested,
            reason: "The address you entered for joining.".into(),
        });
    }
    if let Some(a) = &hub.config().join_address {
        return Ok(JoinAddressChoice {
            address: Some(a.clone()),
            source: JoinAddressSource::Configured,
            reason: "The address set for joining (agent.join_address).".into(),
        });
    }
    let domain = hub.default_join_address();
    let host = domain
        .as_deref()
        .and_then(|a| a.rsplit_once(':'))
        .map(|(h, _)| h.to_owned())
        .filter(|h| !h.starts_with('[') && h.parse::<std::net::IpAddr>().is_err());
    let Some(host) = host else {
        return Ok(JoinAddressChoice {
            address: domain,
            source: JoinAddressSource::PanelDomain,
            reason: "The public dashboard address.".into(),
        });
    };
    let Some(why) = cloudflare_proxied(state, &host).await? else {
        return Ok(JoinAddressChoice {
            address: domain,
            source: JoinAddressSource::PanelDomain,
            reason: format!("The dashboard domain {host}."),
        });
    };
    let port = kubeify_core::join_token::DEFAULT_JOIN_PORT;
    Ok(match control_plane_public_address(state).await? {
        Some(ip) => JoinAddressChoice {
            address: Some(std::net::SocketAddr::new(ip, port).to_string()),
            source: JoinAddressSource::PublicAddress,
            reason: format!(
                "Servers use the main Kubeify server’s public address because the dashboard domain {host} goes through Cloudflare ({why}). Servers can’t join through Cloudflare."
            ),
        },
        None => JoinAddressChoice {
            address: domain,
            source: JoinAddressSource::PanelDomain,
            reason: format!(
                "The dashboard domain {host} goes through Cloudflare ({why}), so servers can’t join there. Set the main Kubeify server’s public address in its traffic settings or change --server in the command to its address and port {port}."
            ),
        },
    })
}

/// The `install.sh` URL of this release.
#[must_use]
pub fn install_script_url(hub: &AgentHub) -> String {
    hub.config().install_script_url.clone().unwrap_or_else(|| {
        format!(
            "https://github.com/elitaxis/kubeify/releases/download/v{}/install.sh",
            crate::build_info::VERSION
        )
    })
}

/// The one-line join command. The token travels in the environment
/// (`KUBEIFY_JOIN_TOKEN`), never on a command line, so other users cannot
/// read it from the process list. It answers the shared-server question
/// (`--shared` / `--shared=false`).
#[must_use]
pub fn join_command(
    install_url: &str,
    version: &str,
    token: &str,
    address: &str,
    shared: bool,
) -> String {
    let shared = if shared { "--shared" } else { "--shared=false" };
    format!(
        "curl -fsSL '{install_url}' | KUBEIFY_JOIN_TOKEN='{token}' sh -s -- --version {version} join --server '{address}' {shared}"
    )
}

/// Options for [`issue_join_token`].
#[derive(Debug, Clone, Default)]
pub struct IssueOptions {
    /// Server name.
    pub server_name: Option<String>,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Lifetime.
    pub ttl: Option<Duration>,
    /// Join address.
    pub join_address: Option<String>,
    /// Marks a control-plane host.
    pub control_plane: bool,
    /// What the server will be for.
    pub purpose: ServerPurpose,
}

/// Defaults for new join tokens.
#[derive(Debug, Clone)]
pub struct TokenDefaults {
    /// Lifetime.
    pub ttl: Duration,
    /// Join address.
    pub join_address: Option<String>,
}

impl TokenDefaults {
    /// The hub's defaults.
    #[must_use]
    pub fn of(hub: &AgentHub) -> Self {
        Self {
            ttl: hub.config().join_token_ttl,
            join_address: hub.default_join_address(),
        }
    }
}

/// Creates a join token in `conn` (the caller audits). Returns the row and
/// the token text.
pub async fn issue_join_token(
    conn: &mut sqlx::PgConnection,
    ca: &crate::ca::Authority,
    defaults: &TokenDefaults,
    created_by: Option<kubeify_core::UserId>,
    opts: &IssueOptions,
) -> Result<(JoinTokenRow, kubeify_core::SecretString), ApiError> {
    let address = opts
        .join_address
        .clone()
        .or_else(|| defaults.join_address.clone())
        .ok_or_else(|| {
            CoreError::PreconditionFailed(
                "Enter a join address or run kubeify install again with --host and the dashboard domain."
                    .into(),
            )
        })?;
    let mut secret = vec![0_u8; kubeify_core::join_token::SECRET_LEN];
    getrandom::fill(&mut secret).map_err(ApiError::internal)?;
    let secret = SecretBytes::new(secret);
    let token = JoinToken::new(ca.root_fingerprint(), secret, &address).map_err(|e| {
        ApiError::invalid_field("join_address", "invalid_join_address", e.to_string())
    })?;
    let ttl = opts.ttl.unwrap_or(defaults.ttl);
    let expires_at =
        OffsetDateTime::now_utc() + time::Duration::try_from(ttl).map_err(ApiError::internal)?;
    let labels = serde_json::to_value(&opts.labels).map_err(ApiError::internal)?;
    let row = db::insert_join_token(
        conn,
        &db::NewJoinToken {
            id: JoinTokenId::generate(),
            secret_hash: &crate::agents::enroll::secret_hash(token.secret().expose()),
            ca_fingerprint: token.ca_fingerprint(),
            join_address: token.join_address(),
            server_name: opts.server_name.as_deref(),
            labels: &labels,
            is_control_plane: opts.control_plane,
            created_by,
            expires_at,
            purpose: opts.purpose,
        },
    )
    .await?;
    Ok((row, token.encode()))
}

/// Creates a single-use join token and returns it with the exact command to
/// run on the new server (`instance:servers`).
#[utoipa::path(
    post, path = "/api/v1/join-tokens", tag = "servers", operation_id = "createJoinToken",
    request_body = CreateJoinTokenRequest,
    responses(
        (status = 201, description = "Created. The secret is shown only now.", body = CreatedJoinToken),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Agent endpoints are disabled.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_join_token(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<CreateJoinTokenRequest>,
) -> Result<(StatusCode, Json<CreatedJoinToken>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let hub = hub(&state)?;
    let mut fields = Fields::default();
    let server_name = req
        .server_name
        .as_deref()
        .filter(|n| !n.trim().is_empty())
        .map(|n| check_server_name(&mut fields, n));
    check_labels(&mut fields, &req.labels);
    if let Some(t) = req.ttl_seconds
        && !(60..=86_400).contains(&t)
    {
        fields.push(
            "ttl_seconds",
            "out_of_range",
            "Choose a duration from 60 to 86400 seconds.",
        );
    }
    let join_address = match &req.join_address {
        Some(a) => match kubeify_core::join_token::validate_address(a) {
            Ok(a) => Some(a),
            Err(_) => {
                fields.push(
                    "join_address",
                    "invalid_join_address",
                    "Enter a server address and optional port without a protocol or path.",
                );
                None
            }
        },
        None => None,
    };
    fields.finish()?;
    // A second org makes "shared" the safe default (GLM final F1).
    let shared = match req.shared {
        Some(v) => v,
        None => kubeify_db::tenancy::count_orgs(&state.pool).await? > 1,
    };
    let opts = IssueOptions {
        server_name,
        labels: req.labels,
        ttl: req.ttl_seconds.map(|s| Duration::from_secs(u64::from(s))),
        join_address,
        control_plane: false,
        purpose: req.purpose,
    };
    // Decided before the transaction (it may look the panel's domain up).
    let choice = choose_join_address(&state, hub, opts.join_address.as_deref()).await?;
    let defaults = TokenDefaults {
        join_address: choice.address.clone(),
        ..TokenDefaults::of(hub)
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let (row, secret) =
        issue_join_token(m.conn(), hub.ca(), &defaults, caller.user_id(), &opts).await?;
    // The agent falls back to it when the join command has no `--shared`.
    db::set_token_shared(m.conn(), row.id, shared).await?;
    let view = JoinTokenView::from(&row);
    m.commit(
        AuditEntry::new(
            "server.join_token_create",
            AuditTarget::instance(
                "join_token",
                Some(row.id.to_string()),
                row.server_name
                    .clone()
                    .unwrap_or_else(|| "join token".into()),
            ),
        )
        .metadata(serde_json::json!({
            "expires_at": row.expires_at.unix_timestamp(),
            "labels": view.labels,
            "purpose": view.purpose,
            "join_address": row.join_address,
            "shared": shared,
        })),
    )
    .await?;
    let command = join_command(
        &install_script_url(hub),
        crate::build_info::VERSION,
        secret.expose(),
        &row.join_address,
        shared,
    );
    Ok((
        StatusCode::CREATED,
        Json(CreatedJoinToken {
            token: view,
            secret: secret.expose().to_owned(),
            shared,
            command,
            join_address_source: choice.source,
            join_address_reason: choice.reason,
        }),
    ))
}

/// Revokes an unused join token (`instance:servers`).
#[utoipa::path(
    delete, path = "/api/v1/join-tokens/{token_id}", tag = "servers", operation_id = "revokeJoinToken",
    params(("token_id" = Uuid, Path, description = "Join token ID.")),
    responses(
        (status = 204, description = "Revoked."),
        (status = 404, description = "Unknown token.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Already used or revoked.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn revoke_join_token(
    State(state): State<AppState>,
    caller: Caller,
    Path(token_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let id = JoinTokenId::from_uuid(token_id);
    let row = db::get_join_token(&state.pool, id)
        .await?
        .ok_or_else(|| -> ApiError {
            CoreError::NotFound {
                kind: "join token",
                id: token_id.to_string(),
            }
            .into()
        })?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::revoke_join_token(m.conn(), id, caller.user_id()).await? {
        return Err(CoreError::Conflict(
            "This join token was used or revoked. Create a new token.".into(),
        )
        .into());
    }
    m.commit(AuditEntry::new(
        "server.join_token_revoke",
        AuditTarget::instance(
            "join_token",
            Some(id.to_string()),
            row.server_name.unwrap_or_else(|| "join token".into()),
        ),
    ))
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_command_shape() {
        let c = join_command(
            "https://example/install.sh",
            "1.2.3",
            "kbj1_abc",
            "203.0.113.7:443",
            false,
        );
        assert_eq!(
            c,
            "curl -fsSL 'https://example/install.sh' | KUBEIFY_JOIN_TOKEN='kbj1_abc' sh -s -- --version 1.2.3 join --server '203.0.113.7:443' --shared=false"
        );
        assert!(
            join_command("u", "1", "kbj1_x", "a:443", true)
                .ends_with(" join --server 'a:443' --shared")
        );
        // The token is never an argument of any process.
        let argv_part = c.split(" sh -s -- ").nth(1).unwrap();
        assert!(!argv_part.contains("kbj1_"));
    }

    #[test]
    fn server_names() {
        let mut f = Fields::default();
        assert_eq!(check_server_name(&mut f, " web-1 "), "web-1");
        assert!(f.finish().is_ok());
        for bad in ["", "a b", &"x".repeat(64), "ü"] {
            let mut f = Fields::default();
            check_server_name(&mut f, bad);
            assert!(f.finish().is_err(), "{bad}");
        }
    }
}
