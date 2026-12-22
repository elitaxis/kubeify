//! Host maintenance (Phase 8): the Updates list of a server, update and
//! reboot runs (now or in a maintenance window), maintenance windows, the
//! instance's maintenance policy, Docker disk usage and prune.
//!
//! Reads need `instance:servers` or an org-level `server:read` (the pool is
//! install-wide); everything that changes a server needs
//! `instance:servers`. Workload-affecting updates, reboots and prunes need
//! the server's name typed to confirm (and a second phrase for volumes).

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, authorize_pool_read};
use kubeify_core::cluster::ClusterId;
use kubeify_core::{Error as CoreError, ServerId};
use kubeify_db::hostmaint as db;
use kubeify_db::servers::Server;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::check_confirm;
use crate::actor::Caller;
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, AuditExempt, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, Problem};
use crate::hostmaint::items::UpdateItemView;
use crate::hostmaint::plan::{DrainPlan, RunItem};
use crate::hostmaint::prune::{DockerUsage, PrunePlanView, PruneResultView, Selection};
use crate::hostmaint::run::{Step, reboot_steps, update_steps};
use crate::hostmaint::{self, effective_windows, membership, scan, weekly, window};
use crate::state::AppState;

fn pool_read(caller: &Caller) -> Result<(), ApiError> {
    authorize_pool_read(&caller.actor).map_err(|d| CoreError::from(d).into())
}

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

async fn live_server(state: &AppState, id: Uuid) -> Result<Server, ApiError> {
    kubeify_db::servers::get_server(&state.pool, ServerId::from_uuid(id))
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| not_found("server", id))
}

/// A dry-run answer to a POST (plans): nothing changed, nothing to audit.
fn dry_run<T: Serialize>(v: T) -> Response {
    let mut r = Json(v).into_response();
    r.extensions_mut().insert(AuditExempt);
    r
}

fn target(s: &Server) -> AuditTarget {
    AuditTarget::instance("server", Some(s.id.to_string()), s.name.clone())
}

// ---------------------------------------------------------------- views

/// A maintenance window.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = MaintenanceWindow)]
pub struct WindowView {
    /// ID.
    pub id: Uuid,
    /// Server it belongs to.
    pub server_id: Option<Uuid>,
    /// Cluster it belongs to.
    pub cluster_id: Option<Uuid>,
    /// ISO weekdays (1 = Monday .. 7 = Sunday).
    pub weekdays: Vec<i16>,
    /// Local start `HH:MM`.
    pub start_time: String,
    /// Length in minutes.
    pub duration_minutes: i32,
    /// IANA time zone.
    pub timezone: String,
    /// Next (or current) occurrence start.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_start: Option<OffsetDateTime>,
    /// Its end.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_end: Option<OffsetDateTime>,
}

impl WindowView {
    fn new(w: &db::Window, now: OffsetDateTime) -> Self {
        let slot =
            window::WeeklyWindow::new(&w.weekdays, &w.start_time, w.duration_minutes, &w.timezone)
                .and_then(|ww| window::current_or_next(&[ww], now));
        Self {
            id: w.id,
            server_id: w.server_id,
            cluster_id: w.cluster_id,
            weekdays: w.weekdays.clone(),
            start_time: w.start_time.clone(),
            duration_minutes: w.duration_minutes,
            timezone: w.timezone.clone(),
            next_start: slot.map(|s| s.0),
            next_end: slot.map(|s| s.1),
        }
    }
}

/// An update or reboot run.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = HostUpdateRun)]
pub struct RunView {
    /// ID.
    pub id: Uuid,
    /// Server.
    pub server_id: Uuid,
    /// `update` or `reboot`.
    pub kind: String,
    /// `now` or `window`.
    pub timing: String,
    /// `scheduled` (waiting for its window), `queued` (waiting for a slot:
    /// one server at a time per cluster or pool by default), `running`,
    /// `succeeded`, `failed`, `rolled_back`, `cancelled`.
    pub state: String,
    /// Items with the confirmed versions.
    pub items: Vec<RunItem>,
    /// What happens to workloads.
    pub plan: DrainPlan,
    /// Steps.
    pub steps: Vec<Step>,
    /// The window it may start in.
    #[serde(with = "time::serde::rfc3339::option")]
    pub window_start: Option<OffsetDateTime>,
    /// End of that window.
    #[serde(with = "time::serde::rfc3339::option")]
    pub window_end: Option<OffsetDateTime>,
    /// Error code.
    pub error_code: Option<String>,
    /// Error message.
    pub error_message: Option<String>,
    /// A reboot is pending after it.
    pub reboot_required: bool,
    /// The k3s upgrade operation it started.
    pub cluster_operation_id: Option<Uuid>,
    /// Who asked.
    pub requested_by: Option<Uuid>,
    /// Cancellation requested.
    #[serde(with = "time::serde::rfc3339::option")]
    pub cancel_requested_at: Option<OffsetDateTime>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Log (only on `GET .../runs/{run_id}`).
    pub log: Option<String>,
}

impl RunView {
    fn new(r: db::Run, with_log: bool) -> Self {
        Self {
            id: r.id,
            server_id: r.server_id,
            kind: r.kind,
            timing: r.timing,
            state: hostmaint::auto::shown_state(r.state),
            items: serde_json::from_value(r.items).unwrap_or_default(),
            plan: serde_json::from_value(r.plan).unwrap_or_default(),
            steps: serde_json::from_value(r.steps).unwrap_or_default(),
            window_start: r.window_start,
            window_end: r.window_end,
            error_code: r.error_code,
            error_message: r.error_message,
            reboot_required: r.reboot_required,
            cluster_operation_id: r.cluster_operation_id,
            requested_by: r.requested_by,
            cancel_requested_at: r.cancel_requested_at,
            created_at: r.created_at,
            started_at: r.started_at,
            finished_at: r.finished_at,
            log: with_log.then_some(r.log),
        }
    }
}

/// The Updates section of a server.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ServerUpdates)]
pub struct UpdatesView {
    /// Server.
    pub server_id: Uuid,
    /// Last detection (none yet: `null`).
    #[serde(with = "time::serde::rfc3339::option")]
    pub scanned_at: Option<OffsetDateTime>,
    /// Why the last detection failed (the list is then the previous one).
    pub scan_error: Option<String>,
    /// `apt`, `dnf` or empty.
    pub package_manager: String,
    /// The items: current vs latest, security counts, changelog links.
    pub items: Vec<UpdateItemView>,
    /// A reboot is pending (new kernel or libraries).
    pub reboot_required: bool,
    /// Why.
    pub reboot_reasons: Vec<String>,
    /// Running kernel.
    pub running_kernel: String,
    /// Newest installed kernel.
    pub newest_kernel: String,
    /// Detection problems.
    pub warnings: Vec<String>,
    /// The maintenance windows that apply.
    pub windows: Vec<WindowView>,
    /// Where they come from: `server`, `cluster` or `none`.
    pub window_source: String,
    /// The cluster this server is a node of (its windows apply when the
    /// server has none).
    pub cluster_id: Option<Uuid>,
    /// The unfinished run, if any.
    pub active_run: Option<RunView>,
    /// Security updates listed (all items).
    pub security_updates: u32,
    /// Automatic security updates for this server.
    pub automatic: AutomaticView,
}

/// Automatic security updates on a server.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = AutomaticSecurityUpdates)]
pub struct AutomaticView {
    /// What applies (and where it comes from).
    #[serde(flatten)]
    pub effective: hostmaint::auto::Effective,
    /// A maintenance window applies (automatic runs only start in one).
    pub has_window: bool,
    /// The server's agent runs guarded updates (capability
    /// `host_update_guarded`). Without it automatic security updates do
    /// not start on this server: update the agent.
    pub agent_supported: bool,
    /// The last automatic run.
    pub last_run_id: Option<Uuid>,
    /// Its state.
    pub last_run_state: Option<String>,
}

async fn updates_view(state: &AppState, s: &Server) -> Result<UpdatesView, ApiError> {
    let stored = scan::stored(state, s.id).await?;
    let m = membership(state, s.id).await?;
    let (ws, source) = effective_windows(state, s.id.as_uuid(), m.cluster_id).await?;
    let now = OffsetDateTime::now_utc();
    let active = db::active_run(&state.pool, s.id.as_uuid()).await?;
    let last_auto = match db::auto_update(&state.pool, s.id.as_uuid()).await? {
        Some((_, run)) => db::run(&state.pool, run).await?,
        None => None,
    };
    let (scan_row, report) = match stored {
        Some((row, report)) => (Some(row), report),
        None => (None, hostmaint::items::ScanReport::default()),
    };
    let items = if scan_row
        .as_ref()
        .is_some_and(|r| r.report.as_object().is_some_and(|o| !o.is_empty()))
    {
        scan::items_for(state, s, &report).await?
    } else {
        Vec::new()
    };
    let security_updates = items.iter().map(|i| i.security_updates).sum();
    let effective = hostmaint::auto::effective_for(state, s.id.as_uuid(), m.cluster_id).await?;
    let agent_supported = hostmaint::auto::guarded_agents(state)
        .await?
        .contains(&s.id.as_uuid());
    Ok(UpdatesView {
        server_id: s.id.as_uuid(),
        scanned_at: scan_row.as_ref().map(|r| r.scanned_at),
        scan_error: scan_row.and_then(|r| r.error),
        package_manager: report.package_manager.clone(),
        items,
        reboot_required: report.reboot_required,
        reboot_reasons: report.reboot_reasons.clone(),
        running_kernel: report.running_kernel.clone(),
        newest_kernel: report.newest_kernel.clone(),
        warnings: report.warnings.clone(),
        windows: ws.iter().map(|w| WindowView::new(w, now)).collect(),
        window_source: source.to_owned(),
        cluster_id: m.cluster_id,
        active_run: active.map(|r| RunView::new(r, false)),
        security_updates,
        automatic: AutomaticView {
            effective,
            has_window: !ws.is_empty(),
            agent_supported,
            last_run_id: last_auto.as_ref().map(|r| r.id),
            last_run_state: last_auto.map(|r| hostmaint::auto::shown_state(r.state)),
        },
    })
}

// -------------------------------------------------------------- updates

/// The Updates section of a server: OS packages (security updates
/// flagged), Docker Engine, containerd, k3s, Traefik, WireGuard/Tailscale
/// and the Kubeify agent, each current vs latest with a changelog link;
/// pending reboot; the windows that apply; the unfinished run.
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/updates", tag = "maintenance", operation_id = "getServerUpdates",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "The Updates section.", body = UpdatesView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_updates(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<UpdatesView>, ApiError> {
    pool_read(&caller)?;
    let s = live_server(&state, server_id).await?;
    Ok(Json(updates_view(&state, &s).await?))
}

/// Detects updates now (refreshing the package lists) and returns the
/// Updates section (`instance:servers`). Detection also runs on its own
/// every `detect_interval_minutes`.
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/updates/detect", tag = "maintenance", operation_id = "detectServerUpdates",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "Detected.", body = UpdatesView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The agent is unreachable or the detection failed.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn detect_updates(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<UpdatesView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    let by = caller
        .user_id()
        .map_or_else(|| "api".to_owned(), |u| format!("user:{u}"));
    scan::detect(&state, &s, true, &by).await?;
    let view = updates_view(&state, &s).await?;
    let mu = Mutation::begin(&state.pool, &caller).await?;
    mu.commit(AuditEntry::new("host_update.detect", target(&s)).metadata(json!({
        "updates": view.items.iter().filter(|i| i.update_available).map(|i| &i.component).collect::<Vec<_>>(),
    })))
    .await?;
    Ok(Json(view))
}

/// Items to update.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[schema(as = HostUpdateRequest)]
pub struct RunRequest {
    /// Components (`os`, `kernel`, `docker`, `containerd`, `k3s`,
    /// `traefik`, `wireguard`, `tailscale`), or `["all"]` for every item
    /// with an update.
    pub items: Vec<String>,
    /// Only these OS packages (default: all of the `os` item's).
    #[serde(default)]
    pub os_packages: Option<Vec<String>>,
    /// `now` (default) or `window` (the next maintenance window).
    #[serde(default)]
    pub when: Option<String>,
    /// The server's name, typed, when the plan says `confirm_required`.
    #[serde(default)]
    pub confirm: Option<String>,
}

/// A planned run (dry run).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = HostUpdatePlanView)]
pub struct RunPlanView {
    /// Items with the exact packages and versions.
    pub items: Vec<RunItem>,
    /// What happens to workloads.
    pub plan: DrainPlan,
    /// Type this to confirm (when `plan.confirm_required`).
    pub confirm_text: String,
}

fn timing(when: Option<&str>) -> Result<&'static str, ApiError> {
    match when.unwrap_or("now") {
        "now" => Ok("now"),
        "window" => Ok("window"),
        _ => Err(ApiError::invalid_field(
            "when",
            "invalid_choice",
            "Choose now or the maintenance window.",
        )),
    }
}

async fn plan_update(
    state: &AppState,
    s: &Server,
    req: &RunRequest,
) -> Result<(Vec<RunItem>, DrainPlan, hostmaint::Membership), ApiError> {
    if req.items.is_empty() || req.items.len() > 16 {
        return Err(ApiError::invalid_field(
            "items",
            "invalid_items",
            "Choose 1 to 16 items or select all.",
        ));
    }
    let Some((row, report)) = scan::stored(state, s.id).await? else {
        return Err(CoreError::PreconditionFailed(
            "Check for updates on this server first.".into(),
        )
        .into());
    };
    if row.report.as_object().is_none_or(serde_json::Map::is_empty) {
        return Err(CoreError::PreconditionFailed(
            "The last check failed. Check for updates again.".into(),
        )
        .into());
    }
    let list = scan::items_for(state, s, &report).await?;
    let m = membership(state, s.id).await?;
    let (items, plan) =
        hostmaint::plan::update(state, s, &m, &list, &req.items, req.os_packages.as_deref())
            .await?;
    Ok((items, plan, m))
}

/// Plans an update run (dry run, `instance:servers`): the exact packages
/// and versions, the workloads that stop and in which order, whether a
/// reboot will be needed, and whether the server's name must be typed.
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/updates/plan", tag = "maintenance", operation_id = "planServerUpdate",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = RunRequest,
    responses(
        (status = 200, description = "The plan.", body = RunPlanView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "No detection yet.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown, up-to-date or self-updated items.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn plan_updates(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<RunRequest>,
) -> Result<Response, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    let (items, plan, _) = plan_update(&state, &s, &req).await?;
    Ok(dry_run(RunPlanView {
        items,
        plan,
        confirm_text: s.name.clone(),
    }))
}

fn conflict_active() -> ApiError {
    ApiError::new(
        kubeify_core::ErrorCode::Conflict,
        "An update or restart is already running or scheduled. Wait for it to finish or cancel it.",
    )
    .with_extension("reason", serde_json::Value::String("run_active".into()))
}

async fn window_bounds(
    state: &AppState,
    server: Uuid,
    cluster: Option<Uuid>,
) -> Result<(Option<OffsetDateTime>, Option<OffsetDateTime>), ApiError> {
    let (stored, _) = effective_windows(state, server, cluster).await?;
    let ws = weekly(&stored);
    if ws.is_empty() {
        return Err(ApiError::invalid_field(
            "when",
            "no_maintenance_window",
            "Add a maintenance window to this server or its cluster first.",
        ));
    }
    let slot = window::current_or_next(&ws, OffsetDateTime::now_utc());
    Ok((slot.map(|s| s.0), slot.map(|s| s.1)))
}

/// Starts or schedules an update run (`instance:servers`). Workload-
/// affecting items (Docker, containerd, k3s) need the server's name in
/// `confirm`. Runs execute one server at a time per cluster (or for the
/// Docker-mode pool) unless the policy allows more. The kernel is only
/// staged: a reboot is a separate, explicitly confirmed run.
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/updates/runs", tag = "maintenance", operation_id = "createServerUpdateRun",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = RunRequest,
    responses(
        (status = 201, description = "Queued or scheduled.", body = RunView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another run is active (`reason: run_active`).", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "No detection yet.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid items, missing confirmation or no maintenance window.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_run(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<RunRequest>,
) -> Result<(StatusCode, Json<RunView>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    let timing = timing(req.when.as_deref())?;
    let (items, plan, m) = plan_update(&state, &s, &req).await?;
    if plan.confirm_required {
        check_confirm(req.confirm.as_deref().unwrap_or_default(), &s.name)?;
    }
    let (ws, we) = if timing == "window" {
        window_bounds(&state, s.id.as_uuid(), m.cluster_id).await?
    } else {
        (None, None)
    };
    let steps = update_steps(&items);
    insert_run(
        &state, &caller, &s, &m, "update", timing, &items, &plan, &steps, ws, we,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn insert_run(
    state: &AppState,
    caller: &Caller,
    s: &Server,
    m: &hostmaint::Membership,
    kind: &str,
    timing: &str,
    items: &[RunItem],
    plan: &DrainPlan,
    steps: &[Step],
    window_start: Option<OffsetDateTime>,
    window_end: Option<OffsetDateTime>,
) -> Result<(StatusCode, Json<RunView>), ApiError> {
    let id = Uuid::now_v7();
    let items_v = serde_json::to_value(items).map_err(ApiError::internal)?;
    let plan_v = serde_json::to_value(plan).map_err(ApiError::internal)?;
    let steps_v = serde_json::to_value(steps).map_err(ApiError::internal)?;
    let mut mu = Mutation::begin(&state.pool, caller).await?;
    let inserted = db::insert_run(
        mu.conn(),
        &db::NewRun {
            id,
            server_id: s.id.as_uuid(),
            group_key: &m.group_key,
            kind,
            items: &items_v,
            plan: &plan_v,
            timing,
            state: if timing == "window" {
                "scheduled"
            } else {
                "queued"
            },
            window_start,
            window_end,
            steps: &steps_v,
            requested_by: caller.user_id().map(|u| u.as_uuid()),
        },
    )
    .await?;
    if !inserted {
        return Err(conflict_active());
    }
    let action = if kind == "reboot" {
        "server.reboot.request"
    } else {
        "host_update.request"
    };
    mu.commit(AuditEntry::new(action, target(s)).metadata(json!({
        "run_id": id,
        "timing": timing,
        "items": items.iter().map(|i| json!({
            "component": i.component,
            "packages": i.packages.iter().map(|p| format!("{} {} → {}", p.name, p.from, p.to)).collect::<Vec<_>>(),
            "from": i.from,
            "to": i.to,
        })).collect::<Vec<_>>(),
        "affected_resources": plan.stop_order.iter().map(|r| &r.slug).collect::<Vec<_>>(),
        "window_start": window_start.map(|t| t.unix_timestamp()),
    })))
    .await?;
    crate::wake::changed(state, crate::wake::Scheduler::HostMaint);
    let run = db::run(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("update run", id))?;
    Ok((StatusCode::CREATED, Json(RunView::new(run, false))))
}

/// History query.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RunsQuery {
    /// Most runs (default 20, max 100).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Update and reboot history of a server (newest first, without logs).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/updates/runs", tag = "maintenance", operation_id = "listServerUpdateRuns",
    params(("server_id" = Uuid, Path, description = "Server ID."), RunsQuery),
    responses(
        (status = 200, description = "Runs.", body = Vec<RunView>),
        (status = 404, description = "Unknown server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_runs(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    Query(q): Query<RunsQuery>,
) -> Result<Json<Vec<RunView>>, ApiError> {
    pool_read(&caller)?;
    let s = live_server(&state, server_id).await?;
    let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let runs = db::runs(&state.pool, s.id.as_uuid(), limit).await?;
    Ok(Json(
        runs.into_iter().map(|r| RunView::new(r, false)).collect(),
    ))
}

async fn load_run(state: &AppState, server_id: Uuid, run_id: Uuid) -> Result<db::Run, ApiError> {
    db::run(&state.pool, run_id)
        .await?
        .filter(|r| r.server_id == server_id)
        .ok_or_else(|| not_found("update run", run_id))
}

/// One run with its steps and log.
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/updates/runs/{run_id}", tag = "maintenance", operation_id = "getServerUpdateRun",
    params(("server_id" = Uuid, Path, description = "Server ID."), ("run_id" = Uuid, Path, description = "Run ID.")),
    responses(
        (status = 200, description = "The run.", body = RunView),
        (status = 404, description = "Unknown run.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_run(
    State(state): State<AppState>,
    caller: Caller,
    Path((server_id, run_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RunView>, ApiError> {
    pool_read(&caller)?;
    let r = load_run(&state, server_id, run_id).await?;
    Ok(Json(RunView::new(r, true)))
}

/// Cancels a run (`instance:servers`): a scheduled or queued run is
/// cancelled at once; a running one stops before its next item (a package
/// operation that started always finishes; a reboot cannot be cancelled
/// once sent).
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/updates/runs/{run_id}/cancel", tag = "maintenance", operation_id = "cancelServerUpdateRun",
    params(("server_id" = Uuid, Path, description = "Server ID."), ("run_id" = Uuid, Path, description = "Run ID.")),
    responses(
        (status = 200, description = "Cancelled or cancelling.", body = RunView),
        (status = 404, description = "Unknown run.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Already finished.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cancel_run(
    State(state): State<AppState>,
    caller: Caller,
    Path((server_id, run_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RunView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    load_run(&state, server_id, run_id).await?;
    let mut mu = Mutation::begin(&state.pool, &caller).await?;
    let Some(new_state) = db::request_cancel(mu.conn(), run_id).await? else {
        return Err(CoreError::Conflict("This update has already finished.".into()).into());
    };
    mu.commit(
        AuditEntry::new("host_update.cancel", target(&s))
            .metadata(json!({ "run_id": run_id, "state": new_state })),
    )
    .await?;
    let r = load_run(&state, server_id, run_id).await?;
    Ok(Json(RunView::new(r, false)))
}

// --------------------------------------------------------------- reboot

/// What a reboot would do (read: `server:read` in any organization, like
/// every other read of the shared server pool).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/reboot/plan", tag = "maintenance", operation_id = "planServerReboot",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "The plan.", body = RunPlanView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reboot_plan(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<RunPlanView>, ApiError> {
    pool_read(&caller)?;
    let s = live_server(&state, server_id).await?;
    let m = membership(&state, s.id).await?;
    let plan = hostmaint::plan::reboot(&state, &s, &m).await?;
    Ok(Json(RunPlanView {
        items: Vec::new(),
        plan,
        confirm_text: s.name.clone(),
    }))
}

/// Reboot request.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[schema(as = RebootRequest)]
pub struct RebootRequest {
    /// The server's name, typed.
    pub confirm: String,
    /// `now` (default) or `window`.
    #[serde(default)]
    pub when: Option<String>,
}

/// Reboots a server (`instance:servers`), only with its name typed:
/// Kubeify never reboots on its own. Workloads stop first (apps, then
/// databases; a cluster node is drained), the server reboots, and after it
/// is back with a new boot ID they start again (databases first), the node
/// is uncordoned and health is verified.
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/reboot", tag = "maintenance", operation_id = "rebootServer",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = RebootRequest,
    responses(
        (status = 201, description = "Queued or scheduled.", body = RunView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another run is active.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match, or no maintenance window.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reboot_server(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<RebootRequest>,
) -> Result<(StatusCode, Json<RunView>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    check_confirm(&req.confirm, &s.name)?;
    let timing = timing(req.when.as_deref())?;
    let m = membership(&state, s.id).await?;
    let plan = hostmaint::plan::reboot(&state, &s, &m).await?;
    let (ws, we) = if timing == "window" {
        window_bounds(&state, s.id.as_uuid(), m.cluster_id).await?
    } else {
        (None, None)
    };
    let items = vec![RunItem {
        component: "reboot".into(),
        label: "Reboot".into(),
        packages: Vec::new(),
        from: None,
        to: None,
    }];
    let steps = reboot_steps(&m);
    insert_run(
        &state, &caller, &s, &m, "reboot", timing, &items, &plan, &steps, ws, we,
    )
    .await
}

// -------------------------------------------------------------- windows

/// A window's schedule.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[schema(as = MaintenanceWindowRequest)]
pub struct WindowRequest {
    /// ISO weekdays (1 = Monday .. 7 = Sunday).
    pub weekdays: Vec<i16>,
    /// Local start `HH:MM`.
    pub start_time: String,
    /// Length in minutes (30–1440).
    pub duration_minutes: i32,
    /// IANA time zone (e.g. `Europe/Berlin`).
    pub timezone: String,
}

fn check_window(req: &WindowRequest) -> Result<Vec<i16>, ApiError> {
    let mut days = req.weekdays.clone();
    days.sort_unstable();
    days.dedup();
    if days.is_empty() || days.iter().any(|d| !(1..=7).contains(d)) {
        return Err(ApiError::invalid_field(
            "weekdays",
            "invalid_weekdays",
            "Choose at least one day, from 1 (Monday) to 7 (Sunday).",
        ));
    }
    if window::parse_start(&req.start_time).is_none() {
        return Err(ApiError::invalid_field(
            "start_time",
            "invalid_time",
            "Enter a local time in hours and minutes, like 03:00.",
        ));
    }
    if !(30..=1440).contains(&req.duration_minutes) {
        return Err(ApiError::invalid_field(
            "duration_minutes",
            "out_of_range",
            "Choose a duration between 30 minutes and 24 hours.",
        ));
    }
    if crate::ops::cron::time_zone(&req.timezone).is_none() {
        return Err(ApiError::invalid_field(
            "timezone",
            "invalid_timezone",
            "Enter a time zone such as Europe/Berlin.",
        ));
    }
    Ok(days)
}

/// Windows of a server (its own; when empty, its cluster's apply).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/maintenance-windows", tag = "maintenance", operation_id = "listServerMaintenanceWindows",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses((status = 200, description = "Windows.", body = Vec<WindowView>)),
)]
pub async fn list_server_windows(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<Vec<WindowView>>, ApiError> {
    pool_read(&caller)?;
    let s = live_server(&state, server_id).await?;
    let now = OffsetDateTime::now_utc();
    let ws = db::windows(&state.pool, Some(s.id.as_uuid()), None).await?;
    Ok(Json(ws.iter().map(|w| WindowView::new(w, now)).collect()))
}

/// Adds a weekly window to a server (`instance:servers`).
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/maintenance-windows", tag = "maintenance", operation_id = "createServerMaintenanceWindow",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = WindowRequest,
    responses(
        (status = 201, description = "Created.", body = WindowView),
        (status = 422, description = "Invalid schedule.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_server_window(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<WindowRequest>,
) -> Result<(StatusCode, Json<WindowView>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    let t = target(&s);
    create_window(&state, &caller, Some(s.id.as_uuid()), None, t, &req).await
}

/// Windows of a cluster (they apply to its nodes without own windows).
#[utoipa::path(
    get, path = "/api/v1/clusters/{cluster_id}/maintenance-windows", tag = "maintenance", operation_id = "listClusterMaintenanceWindows",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    responses((status = 200, description = "Windows.", body = Vec<WindowView>)),
)]
pub async fn list_cluster_windows(
    State(state): State<AppState>,
    caller: Caller,
    Path(cluster_id): Path<Uuid>,
) -> Result<Json<Vec<WindowView>>, ApiError> {
    pool_read(&caller)?;
    cluster(&state, cluster_id).await?;
    let now = OffsetDateTime::now_utc();
    let ws = db::windows(&state.pool, None, Some(cluster_id)).await?;
    Ok(Json(ws.iter().map(|w| WindowView::new(w, now)).collect()))
}

async fn cluster(state: &AppState, id: Uuid) -> Result<String, ApiError> {
    kubeify_db::clusters::get_cluster(&state.pool, ClusterId::from_uuid(id))
        .await?
        .filter(|c| c.deleted_at.is_none())
        .map(|c| c.name)
        .ok_or_else(|| not_found("cluster", id))
}

/// Adds a weekly window to a cluster (`instance:servers`).
#[utoipa::path(
    post, path = "/api/v1/clusters/{cluster_id}/maintenance-windows", tag = "maintenance", operation_id = "createClusterMaintenanceWindow",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    request_body = WindowRequest,
    responses(
        (status = 201, description = "Created.", body = WindowView),
        (status = 422, description = "Invalid schedule.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_cluster_window(
    State(state): State<AppState>,
    caller: Caller,
    Path(cluster_id): Path<Uuid>,
    ApiJson(req): ApiJson<WindowRequest>,
) -> Result<(StatusCode, Json<WindowView>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let name = cluster(&state, cluster_id).await?;
    let t = AuditTarget::instance("cluster", Some(cluster_id.to_string()), name);
    create_window(&state, &caller, None, Some(cluster_id), t, &req).await
}

async fn create_window(
    state: &AppState,
    caller: &Caller,
    server: Option<Uuid>,
    cluster: Option<Uuid>,
    t: AuditTarget,
    req: &WindowRequest,
) -> Result<(StatusCode, Json<WindowView>), ApiError> {
    let days = check_window(req)?;
    let id = Uuid::now_v7();
    let mut mu = Mutation::begin(&state.pool, caller).await?;
    db::insert_window(
        mu.conn(),
        &db::NewWindow {
            id,
            server_id: server,
            cluster_id: cluster,
            weekdays: &days,
            start_time: &req.start_time,
            duration_minutes: req.duration_minutes,
            timezone: &req.timezone,
            created_by: caller.user_id().map(|u| u.as_uuid()),
        },
    )
    .await?;
    mu.commit(
        AuditEntry::new("maintenance_window.create", t).metadata(json!({
            "window_id": id,
            "weekdays": days,
            "start_time": req.start_time,
            "duration_minutes": req.duration_minutes,
            "timezone": req.timezone,
        })),
    )
    .await?;
    let w = db::window(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("maintenance window", id))?;
    Ok((
        StatusCode::CREATED,
        Json(WindowView::new(&w, OffsetDateTime::now_utc())),
    ))
}

async fn window_target(state: &AppState, w: &db::Window) -> Result<AuditTarget, ApiError> {
    if let Some(s) = w.server_id {
        let srv = live_server(state, s).await?;
        return Ok(target(&srv));
    }
    let c = w.cluster_id.unwrap_or_default();
    let name = cluster(state, c).await?;
    Ok(AuditTarget::instance("cluster", Some(c.to_string()), name))
}

/// Changes a window (`instance:servers`).
#[utoipa::path(
    put, path = "/api/v1/maintenance-windows/{window_id}", tag = "maintenance", operation_id = "updateMaintenanceWindow",
    params(("window_id" = Uuid, Path, description = "Window ID.")),
    request_body = WindowRequest,
    responses(
        (status = 200, description = "Updated.", body = WindowView),
        (status = 404, description = "Unknown window.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid schedule.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_window(
    State(state): State<AppState>,
    caller: Caller,
    Path(window_id): Path<Uuid>,
    ApiJson(req): ApiJson<WindowRequest>,
) -> Result<Json<WindowView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let days = check_window(&req)?;
    let before = db::window(&state.pool, window_id)
        .await?
        .ok_or_else(|| not_found("maintenance window", window_id))?;
    let t = window_target(&state, &before).await?;
    let mut mu = Mutation::begin(&state.pool, &caller).await?;
    db::update_window(
        mu.conn(),
        window_id,
        &days,
        &req.start_time,
        req.duration_minutes,
        &req.timezone,
    )
    .await?;
    mu.commit(AuditEntry::new("maintenance_window.update", t).diff(
        Some(&json!({
            "weekdays": before.weekdays,
            "start_time": before.start_time,
            "duration_minutes": before.duration_minutes,
            "timezone": before.timezone,
        })),
        Some(&json!({
            "weekdays": days,
            "start_time": req.start_time,
            "duration_minutes": req.duration_minutes,
            "timezone": req.timezone,
        })),
    ))
    .await?;
    let w = db::window(&state.pool, window_id)
        .await?
        .ok_or_else(|| not_found("maintenance window", window_id))?;
    Ok(Json(WindowView::new(&w, OffsetDateTime::now_utc())))
}

/// Deletes a window (`instance:servers`). Runs waiting for a window keep
/// waiting until another window applies.
#[utoipa::path(
    delete, path = "/api/v1/maintenance-windows/{window_id}", tag = "maintenance", operation_id = "deleteMaintenanceWindow",
    params(("window_id" = Uuid, Path, description = "Window ID.")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 404, description = "Unknown window.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_window(
    State(state): State<AppState>,
    caller: Caller,
    Path(window_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let before = db::window(&state.pool, window_id)
        .await?
        .ok_or_else(|| not_found("maintenance window", window_id))?;
    let t = window_target(&state, &before).await?;
    let mut mu = Mutation::begin(&state.pool, &caller).await?;
    db::delete_window(mu.conn(), window_id).await?;
    mu.commit(
        AuditEntry::new("maintenance_window.delete", t).metadata(json!({ "window_id": window_id })),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// --------------------------------------------------------------- policy

/// The instance's host-maintenance policy.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = HostMaintenancePolicy)]
pub struct PolicyView {
    /// Servers of one cluster (or of the Docker-mode pool) updated at the
    /// same time (default 1).
    pub concurrency: i32,
    /// Detect updates on every online server this often (minutes).
    pub detect_interval_minutes: i32,
    /// `disk.low` below this share of free disk (percent).
    pub disk_low_percent: i32,
    /// Install security updates of host packages automatically inside each
    /// server's maintenance window (security packages only; nothing
    /// reboots automatically; servers without a window are left alone).
    /// Servers and clusters can override it.
    pub auto_security_updates: bool,
    /// Automatic security updates also update Docker and containerd: a
    /// planned outage of the server's workloads (stopped and started again
    /// in order) inside the window.
    pub auto_security_include_docker: bool,
}

/// Changes to the host-maintenance policy (omitted fields keep their
/// value).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[schema(as = HostMaintenancePolicyUpdate)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequest {
    /// Servers of one group updated at the same time (1–50).
    #[serde(default)]
    pub concurrency: Option<i32>,
    /// Detection interval, minutes (15 minutes to 7 days).
    #[serde(default)]
    pub detect_interval_minutes: Option<i32>,
    /// `disk.low` threshold, percent free (1–50).
    #[serde(default)]
    pub disk_low_percent: Option<i32>,
    /// Automatic security updates.
    #[serde(default)]
    pub auto_security_updates: Option<bool>,
    /// Automatic security updates include Docker and containerd.
    #[serde(default)]
    pub auto_security_include_docker: Option<bool>,
}

fn policy_view(p: &db::Policy) -> PolicyView {
    PolicyView {
        concurrency: p.concurrency,
        detect_interval_minutes: p.detect_interval_minutes,
        disk_low_percent: p.disk_low_percent,
        auto_security_updates: p.auto_security_updates,
        auto_security_include_docker: p.auto_security_include_docker,
    }
}

/// The host-maintenance policy.
#[utoipa::path(
    get, path = "/api/v1/host-maintenance/policy", tag = "maintenance", operation_id = "getHostMaintenancePolicy",
    responses((status = 200, description = "The policy.", body = PolicyView)),
)]
pub async fn get_policy(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<PolicyView>, ApiError> {
    pool_read(&caller)?;
    let p = db::policy(&state.pool).await?;
    Ok(Json(policy_view(&p)))
}

/// Changes the host-maintenance policy (`instance:servers`).
#[utoipa::path(
    put, path = "/api/v1/host-maintenance/policy", tag = "maintenance", operation_id = "setHostMaintenancePolicy",
    request_body = PolicyRequest,
    responses(
        (status = 200, description = "Updated.", body = PolicyView),
        (status = 422, description = "Out of range.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<PolicyRequest>,
) -> Result<Json<PolicyView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let before = db::policy(&state.pool).await?;
    let concurrency = req.concurrency.unwrap_or(before.concurrency);
    let detect = req
        .detect_interval_minutes
        .unwrap_or(before.detect_interval_minutes);
    let disk = req.disk_low_percent.unwrap_or(before.disk_low_percent);
    let auto = req
        .auto_security_updates
        .unwrap_or(before.auto_security_updates);
    let docker = req
        .auto_security_include_docker
        .unwrap_or(before.auto_security_include_docker);
    if !(1..=50).contains(&concurrency) {
        return Err(ApiError::invalid_field(
            "concurrency",
            "out_of_range",
            "Enter a number from 1 to 50.",
        ));
    }
    if !(15..=10080).contains(&detect) {
        return Err(ApiError::invalid_field(
            "detect_interval_minutes",
            "out_of_range",
            "Choose a duration between 15 minutes and 7 days.",
        ));
    }
    if !(1..=50).contains(&disk) {
        return Err(ApiError::invalid_field(
            "disk_low_percent",
            "out_of_range",
            "Enter a number from 1 to 50.",
        ));
    }
    let mut mu = Mutation::begin(&state.pool, &caller).await?;
    db::set_policy(
        mu.conn(),
        concurrency,
        detect,
        disk,
        auto,
        docker,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    let after = db::Policy {
        concurrency,
        detect_interval_minutes: detect,
        disk_low_percent: disk,
        auto_security_updates: auto,
        auto_security_include_docker: docker,
        updated_at: before.updated_at,
    };
    mu.commit(
        AuditEntry::new(
            "host_maintenance.policy.update",
            AuditTarget::instance("host_maintenance_policy", None, "Server maintenance"),
        )
        .diff(
            Some(&json!(policy_view(&before))),
            Some(&json!(policy_view(&after))),
        ),
    )
    .await?;
    Ok(Json(policy_view(&after)))
}

/// A server's or cluster's own automatic security updates setting.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[schema(as = MaintenancePolicyOverride)]
#[serde(deny_unknown_fields)]
pub struct OverrideView {
    /// `true`/`false`: this server's (cluster's) own setting; `null`:
    /// inherit (server → its cluster → the instance).
    #[serde(default)]
    pub auto_security_updates: Option<bool>,
    /// Include Docker and containerd; `null` inherits.
    #[serde(default)]
    pub auto_security_include_docker: Option<bool>,
}

/// A server's maintenance policy: its own settings and what applies.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ServerMaintenancePolicy)]
pub struct ServerPolicyView {
    /// The server's own settings.
    #[serde(flatten)]
    pub own: OverrideView,
    /// What applies after inheritance.
    pub effective: hostmaint::auto::Effective,
}

async fn server_policy_view(state: &AppState, s: &Server) -> Result<ServerPolicyView, ApiError> {
    let m = membership(state, s.id).await?;
    let own = db::policy_override(&state.pool, Some(s.id.as_uuid()), None).await?;
    let effective = hostmaint::auto::effective_for(state, s.id.as_uuid(), m.cluster_id).await?;
    Ok(ServerPolicyView {
        own: OverrideView {
            auto_security_updates: own.auto_security_updates,
            auto_security_include_docker: own.auto_security_include_docker,
        },
        effective,
    })
}

/// A server's automatic security updates setting.
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/maintenance-policy", tag = "maintenance", operation_id = "getServerMaintenancePolicy",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "The server's setting and what applies.", body = ServerPolicyView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_server_policy(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<ServerPolicyView>, ApiError> {
    pool_read(&caller)?;
    let s = live_server(&state, server_id).await?;
    Ok(Json(server_policy_view(&state, &s).await?))
}

/// Sets a server's own automatic security updates setting
/// (`instance:servers`); `null` fields inherit.
#[utoipa::path(
    put, path = "/api/v1/servers/{server_id}/maintenance-policy", tag = "maintenance", operation_id = "setServerMaintenancePolicy",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = OverrideView,
    responses(
        (status = 200, description = "Updated.", body = ServerPolicyView),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_server_policy(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<OverrideView>,
) -> Result<Json<ServerPolicyView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    let before = db::policy_override(&state.pool, Some(s.id.as_uuid()), None).await?;
    let mut mu = Mutation::begin(&state.pool, &caller).await?;
    db::set_policy_override(
        mu.conn(),
        Some(s.id.as_uuid()),
        None,
        db::Override {
            auto_security_updates: req.auto_security_updates,
            auto_security_include_docker: req.auto_security_include_docker,
        },
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    mu.commit(
        AuditEntry::new("host_maintenance.server_policy.update", target(&s)).diff(
            Some(&json!({
                "auto_security_updates": before.auto_security_updates,
                "auto_security_include_docker": before.auto_security_include_docker,
            })),
            Some(&json!(req)),
        ),
    )
    .await?;
    Ok(Json(server_policy_view(&state, &s).await?))
}

/// A cluster's own automatic security updates setting (its servers inherit
/// it unless they set their own).
#[utoipa::path(
    get, path = "/api/v1/clusters/{cluster_id}/maintenance-policy", tag = "maintenance", operation_id = "getClusterMaintenancePolicy",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    responses(
        (status = 200, description = "The cluster's setting.", body = OverrideView),
        (status = 404, description = "Unknown cluster.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_cluster_policy(
    State(state): State<AppState>,
    caller: Caller,
    Path(cluster_id): Path<Uuid>,
) -> Result<Json<OverrideView>, ApiError> {
    pool_read(&caller)?;
    kubeify_db::clusters::get_cluster(&state.pool, ClusterId::from_uuid(cluster_id))
        .await?
        .ok_or_else(|| not_found("cluster", cluster_id))?;
    let o = db::policy_override(&state.pool, None, Some(cluster_id)).await?;
    Ok(Json(OverrideView {
        auto_security_updates: o.auto_security_updates,
        auto_security_include_docker: o.auto_security_include_docker,
    }))
}

/// Sets a cluster's own automatic security updates setting
/// (`instance:servers`); `null` fields inherit from the instance.
#[utoipa::path(
    put, path = "/api/v1/clusters/{cluster_id}/maintenance-policy", tag = "maintenance", operation_id = "setClusterMaintenancePolicy",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    request_body = OverrideView,
    responses(
        (status = 200, description = "Updated.", body = OverrideView),
        (status = 404, description = "Unknown cluster.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_cluster_policy(
    State(state): State<AppState>,
    caller: Caller,
    Path(cluster_id): Path<Uuid>,
    ApiJson(req): ApiJson<OverrideView>,
) -> Result<Json<OverrideView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = kubeify_db::clusters::get_cluster(&state.pool, ClusterId::from_uuid(cluster_id))
        .await?
        .ok_or_else(|| not_found("cluster", cluster_id))?;
    let before = db::policy_override(&state.pool, None, Some(cluster_id)).await?;
    let mut mu = Mutation::begin(&state.pool, &caller).await?;
    db::set_policy_override(
        mu.conn(),
        None,
        Some(cluster_id),
        db::Override {
            auto_security_updates: req.auto_security_updates,
            auto_security_include_docker: req.auto_security_include_docker,
        },
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    mu.commit(
        AuditEntry::new(
            "host_maintenance.cluster_policy.update",
            AuditTarget::instance("cluster", Some(cluster_id.to_string()), c.name.clone()),
        )
        .diff(
            Some(&json!({
                "auto_security_updates": before.auto_security_updates,
                "auto_security_include_docker": before.auto_security_include_docker,
            })),
            Some(&json!(req)),
        ),
    )
    .await?;
    Ok(Json(req))
}

// ----------------------------------------------------------------- disk

/// Disk usage of a server.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ServerDisk)]
pub struct DiskView {
    /// Root filesystem size.
    pub disk_total_bytes: u64,
    /// Root filesystem free.
    pub disk_available_bytes: u64,
    /// Docker data by kind (`null` when Docker does not answer).
    pub docker: Option<DockerUsage>,
    /// `disk.low` threshold (percent free).
    pub disk_low_percent: i32,
    /// Below the threshold.
    pub low: bool,
}

/// Disk usage now: the root filesystem and Docker's images, containers,
/// volumes and build cache (`instance:servers`: it asks the agent to measure
/// Docker's data, which is not free; readers see the stored totals on the
/// server's metrics).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/disk", tag = "maintenance", operation_id = "getServerDisk",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "Usage.", body = DiskView),
        (status = 503, description = "The agent is unreachable.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_disk(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<DiskView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    let hub = hostmaint::hub(&state)?;
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(15),
        timeout: Some(Duration::from_secs(90)),
        idempotency_key: None,
        requested_by: "api".into(),
    };
    let o = hub
        .run(
            s.id,
            &AgentCommand::Metrics {
                include_docker_disk: true,
            },
            &opts,
        )
        .await
        .map_err(|e| {
            CoreError::Unavailable(format!(
                "Kubeify couldn’t reach the server. Check its connection. Details: {e}"
            ))
        })?;
    let Some(CommandOutput::Metrics(m)) = o.output else {
        return Err(CoreError::Unavailable(
            o.error_message
                .unwrap_or_else(|| "The server didn’t report how much disk space it uses.".into()),
        )
        .into());
    };
    let policy = db::policy(&state.pool).await?;
    #[allow(clippy::cast_precision_loss)]
    let low = m.disk_total_bytes > 0
        && (m.disk_available_bytes as f64 * 100.0 / m.disk_total_bytes as f64)
            < f64::from(policy.disk_low_percent);
    Ok(Json(DiskView {
        disk_total_bytes: m.disk_total_bytes,
        disk_available_bytes: m.disk_available_bytes,
        docker: m.docker_disk.map(|d| DockerUsage {
            images_bytes: d.images_bytes,
            containers_bytes: d.containers_bytes,
            volumes_bytes: d.volumes_bytes,
            build_cache_bytes: d.build_cache_bytes,
            reclaimable_bytes: d.reclaimable_bytes,
        }),
        disk_low_percent: policy.disk_low_percent,
        low,
    }))
}

// ---------------------------------------------------------------- prune

/// Plans a Docker prune (`instance:servers`): exactly what would be
/// removed, what is pre-selected (Kubeify's own leftovers) and what never
/// is (images of retained releases and rollback targets, Kubeify's system
/// images, data of live resources, anything in use). The agent lists the
/// whole daemon first, which a busy one takes tens of seconds for: this
/// request may take up to a few minutes (it is not cut at
/// `server.request_timeout`).
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/docker/prune/plan", tag = "maintenance", operation_id = "planDockerPrune",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "The plan (valid 30 minutes).", body = PrunePlanView),
        (status = 503, description = "The agent is unreachable.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn plan_prune(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    let p = hostmaint::prune::plan(&state, &s, caller.user_id().map(|u| u.as_uuid())).await?;
    Ok(dry_run(p))
}

/// A prune to execute.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[schema(as = DockerPruneRequest)]
pub struct PruneRequest {
    /// The plan shown.
    pub plan_id: Uuid,
    /// Candidate IDs to remove (default: the plan's pre-selected ones).
    #[serde(default)]
    pub ids: Option<Vec<String>>,
    /// Volumes to remove, each by name (never implied).
    #[serde(default)]
    pub volumes: Vec<String>,
    /// The server's name, typed.
    pub confirm: String,
    /// With volumes: `delete N volume(s)` typed (N = the number listed).
    #[serde(default)]
    pub confirm_volumes: Option<String>,
}

/// The phrase that confirms removing `n` volumes.
#[must_use]
pub fn volume_phrase(n: usize) -> String {
    if n == 1 {
        "delete 1 volume".into()
    } else {
        format!("delete {n} volumes")
    }
}

/// Removes exactly the confirmed part of a plan (`instance:servers`).
/// The agent re-checks each object first; objects that became used or
/// protected are skipped and reported.
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/docker/prune", tag = "maintenance", operation_id = "executeDockerPrune",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = PruneRequest,
    responses(
        (status = 200, description = "What was removed and skipped.", body = PruneResultView),
        (status = 404, description = "Unknown plan.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The plan expired or was already executed.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Selection outside the plan, or confirmation mismatch.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn execute_prune(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
    ApiJson(req): ApiJson<PruneRequest>,
) -> Result<Json<PruneResultView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = live_server(&state, server_id).await?;
    check_confirm(&req.confirm, &s.name)?;
    if !req.volumes.is_empty() {
        let want = volume_phrase(req.volumes.len());
        if req.confirm_volumes.as_deref().map(str::trim) != Some(want.as_str()) {
            return Err(ApiError::invalid_field(
                "confirm_volumes",
                "confirmation_mismatch",
                format!("Type “{want}” to delete the selected storage volumes and their data."),
            ));
        }
    }
    let plan = db::prune_plan(&state.pool, req.plan_id)
        .await?
        .filter(|p| p.server_id == server_id)
        .ok_or_else(|| not_found("prune plan", req.plan_id))?;
    let checked = hostmaint::prune::check(
        &plan,
        &Selection {
            ids: req.ids.clone(),
            volumes: req.volumes.clone(),
        },
    )?;
    let mut mu = Mutation::begin(&state.pool, &caller).await?;
    if !db::claim_prune_plan(mu.conn(), plan.id).await? {
        return Err(CoreError::Conflict(
            "This plan expired or has already run. Check what you can remove again.".into(),
        )
        .into());
    }
    mu.commit(AuditEntry::new("docker.prune", target(&s)).metadata(json!({
        "plan_id": plan.id,
        "objects": checked.items.iter().map(|c| json!({
            "kind": c.kind,
            "id": c.id,
            "name": c.name,
            "size": c.size,
            "kubeify": c.kubeify,
        })).collect::<Vec<_>>(),
    })))
    .await?;
    // The agent run and its records (plan result, `docker.prune.result` /
    // `.failed` audit) complete in their own task: the plan is claimed and
    // the agent keeps pruning even when this request is cut (request
    // limit, client gone), so the result is recorded regardless (DS 7–8
    // R5 note 3). The response still waits for it.
    let by = caller.user_id().map(|u| u.as_uuid());
    let run = tokio::spawn(async move {
        let r = hostmaint::prune::execute(&state, &s, plan.id, &checked, by).await;
        // The request entry above is committed before the agent runs; the
        // result (or the failure) is recorded too (GLM R1 low 10).
        let result = match &r {
            Ok(v) => AuditEntry::new("docker.prune.result", target(&s)).metadata(json!({
                "plan_id": plan.id,
                "removed": v.removed.len(),
                "skipped": v.skipped.len(),
                "reclaimed_bytes": v.reclaimed_bytes,
            })),
            Err(e) => AuditEntry::new("docker.prune.failed", target(&s)).metadata(json!({
                "plan_id": plan.id,
                "error": e.public_message(),
            })),
        };
        let recorded = match Mutation::begin(&state.pool, &caller).await {
            Ok(m) => m.commit(result).await,
            Err(e) => Err(e),
        };
        if let Err(e) = recorded {
            tracing::warn!(error = ?e, "cannot record the prune result");
        }
        r
    });
    let r = run.await.map_err(|e| {
        ApiError::internal(std::io::Error::other(format!("the prune task failed: {e}")))
    })?;
    Ok(Json(r?))
}
