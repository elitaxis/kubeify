//! Kubeify self-update (Phase 8, instance admins with `instance:update`):
//! the current release, channel and auto-update settings, available
//! releases (discovered or uploaded, signature-verified), the plan preview,
//! starting / cancelling / rolling back runs with per-step progress and
//! logs, and every server's agent version (also `GET/POST
//! /servers/{id}/agent-update` for a server's Updates tab). Guide:
//! `docs/api.md` (Settings → Updates).

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::InstancePermission;
use kubeify_core::{Error as CoreError, ServerId};
use kubeify_db::self_update as db;
use kubeify_release::manifest::Channel;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::Fields;
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::selfupdate::agents::AgentVersionView;
use crate::selfupdate::plan::UpdatePlan;
use crate::selfupdate::{self, discovery, run, window::Window};
use crate::state::AppState;

/// The weekly automatic-update window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpdateWindow {
    /// ISO weekdays (1 = Monday … 7 = Sunday); empty = every day.
    pub weekdays: Vec<i16>,
    /// Local start time `HH:MM`.
    pub start: String,
    /// Length in minutes (15–1440).
    pub minutes: i32,
    /// IANA time zone.
    pub timezone: String,
}

/// Update settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpdateSettingsView {
    /// `stable` or `beta` (beta also gets stable releases).
    pub channel: String,
    /// Install offered releases automatically inside the window.
    pub auto_update: bool,
    /// The window.
    pub window: UpdateWindow,
    /// Refuse to start without a recent self-backup (an administrator may
    /// override it with a reason; automatic updates take one first).
    pub require_backup: bool,
    /// How recent (hours, 1–720).
    pub backup_max_age_hours: i32,
    /// Agents per batch after the canary (1–100).
    pub agent_batch_size: i32,
    /// Seconds between agent batches (0–3600).
    pub agent_batch_pause_seconds: i32,
    /// Stop the agent rollout after more failures than this (0–1000).
    pub agent_failure_threshold: i32,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

fn settings_view(s: &db::Settings) -> UpdateSettingsView {
    UpdateSettingsView {
        channel: s.channel.clone(),
        auto_update: s.auto_update,
        window: UpdateWindow {
            weekdays: s.window_weekdays.clone(),
            start: s.window_start.clone(),
            minutes: s.window_minutes,
            timezone: s.timezone.clone(),
        },
        require_backup: s.require_backup,
        backup_max_age_hours: s.backup_max_age_hours,
        agent_batch_size: s.agent_batch_size,
        agent_batch_pause_seconds: s.agent_batch_pause_seconds,
        agent_failure_threshold: s.agent_failure_threshold,
        updated_at: s.updated_at,
    }
}

/// A live control-plane instance.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InstanceView {
    /// Instance ID.
    pub id: Uuid,
    /// Container host name.
    pub hostname: String,
    /// Kubeify version it runs.
    pub version: String,
    /// Started.
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
}

/// A release newer than what runs.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AvailableRelease {
    /// Version.
    pub version: String,
    /// `stable` / `beta`.
    pub channel: String,
    /// Release time.
    #[serde(with = "time::serde::rfc3339")]
    pub released_at: OffsetDateTime,
    /// Release notes.
    pub release_notes_url: String,
    /// `channel` (discovered) or `upload`.
    pub source: String,
    /// When Kubeify first saw it.
    #[serde(with = "time::serde::rfc3339")]
    pub discovered_at: OffsetDateTime,
}

/// A run in lists.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UpdateRunSummary {
    /// ID.
    pub id: Uuid,
    /// `update`, `rollback` or `agents`.
    pub kind: String,
    /// Version before.
    pub from_version: String,
    /// Version after.
    pub to_version: String,
    /// `queued`, `running`, `succeeded`, `failed`, `rolled_back`, `cancelled`.
    pub state: String,
    /// `manual`, `auto` or `cli`.
    pub trigger: String,
    /// Who started it.
    pub requested_by: Option<Uuid>,
    /// Step running now.
    pub current_step: Option<String>,
    /// Why it failed.
    pub error: Option<String>,
    /// Started although the self-backup was too old: the reason given.
    pub backup_override_reason: Option<String>,
    /// Cancel is no longer possible (a control-plane host is being
    /// replaced).
    pub cancellable: bool,
    /// Contract migrations ran (rollback impossible after).
    #[serde(with = "time::serde::rfc3339::option")]
    pub contract_applied_at: Option<OffsetDateTime>,
    /// Control-plane hosts declared permanently gone for the contract step.
    pub contract_ignored_hosts: Vec<IgnoredHostView>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

/// A control-plane host declared permanently gone for a run's contract
/// step.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct IgnoredHostView {
    /// Server ID.
    pub server_id: Uuid,
    /// Why.
    pub reason: String,
    /// Who.
    pub by: Option<Uuid>,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// Declares a host gone for the contract step.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IgnoreContractHostRequest {
    /// The control-plane server (must be offline).
    pub server_id: Uuid,
    /// Why it is gone for good (audited; 1–500 characters).
    pub reason: String,
}

fn summary(r: &db::Run) -> UpdateRunSummary {
    UpdateRunSummary {
        id: r.id,
        kind: r.kind.clone(),
        from_version: r.from_version.clone(),
        to_version: r.to_version.clone(),
        state: r.state.clone(),
        trigger: r.trigger.clone(),
        requested_by: r.requested_by,
        current_step: r.current_step.clone(),
        error: r.error.clone(),
        backup_override_reason: r.backup_override_reason.clone(),
        cancellable: matches!(r.state.as_str(), "queued" | "running")
            && r.point_of_no_return_at.is_none()
            && r.cancel_requested_at.is_none(),
        contract_applied_at: r.contract_applied_at,
        contract_ignored_hosts: run::ignored_hosts(r)
            .into_iter()
            .map(|h| IgnoredHostView {
                server_id: h.server_id,
                reason: h.reason,
                by: h.by,
                at: OffsetDateTime::from_unix_timestamp(h.at).unwrap_or(r.created_at),
            })
            .collect(),
        created_at: r.created_at,
        started_at: r.started_at,
        finished_at: r.finished_at,
    }
}

/// A step of a run.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UpdateStepView {
    /// Stable key (`preflight`, `control_plane:<server>`, `contract`,
    /// `agents`, `rollback:<server>`).
    pub key: String,
    /// Title.
    pub title: String,
    /// `pending`, `running`, `succeeded`, `failed`, `skipped`,
    /// `rolled_back`, `cancelled`.
    pub state: String,
    /// One-line status.
    pub detail: String,
    /// Output (the newest 64 KiB).
    pub log: String,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

/// A run with its steps.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UpdateRunView {
    /// Summary.
    #[serde(flatten)]
    pub run: UpdateRunSummary,
    /// The plan shown before starting (update runs).
    pub plan: Option<UpdatePlan>,
    /// Steps in order.
    pub steps: Vec<UpdateStepView>,
}

/// Rollback to the previous release.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RollbackView {
    /// A rollback can start now.
    pub available: bool,
    /// The release it returns to.
    pub target_version: Option<String>,
    /// Why not.
    pub reason: Option<String>,
}

/// Settings → Updates.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UpdatesOverview {
    /// The version of the instance answering.
    pub current_version: String,
    /// Commit it was built from.
    pub git_commit: String,
    /// `release` (verifies with the embedded release key) or `development`.
    pub build_kind: String,
    /// Live control-plane instances (several versions during a rolling
    /// update).
    pub instances: Vec<InstanceView>,
    /// Settings.
    pub settings: UpdateSettingsView,
    /// Release discovery is enabled (`updates.enabled`).
    pub discovery_enabled: bool,
    /// Where releases come from.
    pub source_url: String,
    /// Last check of the channel.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_checked_at: Option<OffsetDateTime>,
    /// Why the last check failed.
    pub last_check_error: Option<String>,
    /// The newest release offered (newer than what runs, on the channel).
    pub available: Option<AvailableRelease>,
    /// The run in progress.
    pub active_run: Option<UpdateRunSummary>,
    /// Recent runs, newest first.
    pub history: Vec<UpdateRunSummary>,
    /// Rollback to the previous release.
    pub rollback: RollbackView,
    /// The automatic-update window is open now.
    pub window_open: bool,
}

async fn overview(state: &AppState) -> Result<UpdatesOverview, ApiError> {
    let s = db::settings(&state.pool).await?;
    let since = OffsetDateTime::now_utc() - time::Duration::seconds(30);
    let instances = db::live_instances(&state.pool, since)
        .await?
        .into_iter()
        .map(|i| InstanceView {
            id: i.id,
            hostname: i.hostname,
            version: i.version,
            started_at: i.started_at,
        })
        .collect();
    let available = discovery::available(state)
        .await
        .ok()
        .flatten()
        .map(|(m, r)| AvailableRelease {
            version: m.version.to_string(),
            channel: m.channel.as_str().to_owned(),
            released_at: m.released_at,
            release_notes_url: m.notes_url(),
            source: r.source,
            discovered_at: r.discovered_at,
        });
    let history: Vec<UpdateRunSummary> = db::runs(&state.pool, 20)
        .await?
        .iter()
        .map(summary)
        .collect();
    let active_run = history
        .iter()
        .find(|r| matches!(r.state.as_str(), "queued" | "running"))
        .cloned();
    let rollback = match run::rollback_target(state).await? {
        Ok(v) => RollbackView {
            available: active_run.is_none(),
            target_version: Some(v),
            reason: active_run
                .as_ref()
                .map(|_| "An update is already running. Wait for it to finish.".to_owned()),
        },
        Err(why) => RollbackView {
            available: false,
            target_version: None,
            reason: Some(why),
        },
    };
    let window_open = Window::parse(
        &s.window_weekdays,
        &s.window_start,
        s.window_minutes,
        &s.timezone,
    )
    .is_some_and(|w| w.contains(OffsetDateTime::now_utc()));
    Ok(UpdatesOverview {
        current_version: crate::selfupdate::current_version().to_string(),
        git_commit: crate::build_info::GIT_COMMIT.to_owned(),
        build_kind: kubeify_release::trust::embedded().kind.as_str().to_owned(),
        instances,
        settings: settings_view(&s),
        discovery_enabled: state.config.updates.enabled,
        source_url: selfupdate::source_url(state).await,
        last_checked_at: s.last_checked_at,
        last_check_error: s.last_check_error,
        available,
        active_run,
        history,
        rollback,
        window_open,
    })
}

/// Settings → Updates (`instance:update`).
#[utoipa::path(
    get, path = "/api/v1/instance/updates", tag = "updates", operation_id = "getUpdates",
    responses(
        (status = 200, description = "Current release, settings, available release, runs.", body = UpdatesOverview),
        (status = 403, description = "Not allowed (`instance:update`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_updates(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<UpdatesOverview>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    Ok(Json(overview(&state).await?))
}

/// Checks the release channel now (`instance:update`).
#[utoipa::path(
    post, path = "/api/v1/instance/updates/check", tag = "updates", operation_id = "checkForUpdates",
    responses(
        (status = 200, description = "Checked (a failure is in `last_check_error`).", body = UpdatesOverview),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check_now(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<UpdatesOverview>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    let outcome = discovery::check(&state).await;
    if let Err(e) = &outcome {
        tracing::info!(error = %e, "manual release check failed");
    }
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new(
                "self_update.check",
                AuditTarget::instance("self_update_settings", None, "release check"),
            )
            .metadata(serde_json::json!({
                "available": outcome.as_ref().ok().and_then(|o| o.available.as_ref()).map(ToString::to_string),
                "error": outcome.as_ref().err().map(CoreError::public_message),
            })),
        )
        .await?;
    Ok(Json(overview(&state).await?))
}

/// Change update settings (every field; the dashboard sends the whole
/// form).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutUpdateSettings {
    /// `stable` or `beta`.
    pub channel: String,
    /// Automatic updates in the window.
    pub auto_update: bool,
    /// The window.
    pub window: UpdateWindow,
    /// Require a recent self-backup.
    pub require_backup: bool,
    /// Its maximum age (hours, 1–720).
    pub backup_max_age_hours: i32,
    /// Agents per batch (1–100).
    pub agent_batch_size: i32,
    /// Pause between batches (0–3600 s).
    pub agent_batch_pause_seconds: i32,
    /// Failure threshold (0–1000).
    pub agent_failure_threshold: i32,
}

/// Changes the channel, the auto-update window, the self-backup policy
/// and the agent batch policy (`instance:update`).
#[utoipa::path(
    put, path = "/api/v1/instance/updates/settings", tag = "updates", operation_id = "putUpdateSettings",
    request_body = PutUpdateSettings,
    responses(
        (status = 200, description = "Saved.", body = UpdateSettingsView),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn put_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<PutUpdateSettings>,
) -> Result<Json<UpdateSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    let mut f = Fields::default();
    if Channel::parse(&req.channel).is_none() {
        f.push("channel", "invalid", "Choose stable or beta updates.");
    }
    let mut weekdays = req.window.weekdays.clone();
    weekdays.sort_unstable();
    weekdays.dedup();
    if weekdays.iter().any(|d| !(1..=7).contains(d)) {
        f.push(
            "window/weekdays",
            "out_of_range",
            "Choose days from 1 (Monday) to 7 (Sunday).",
        );
    }
    let start = req.window.start.trim();
    let start_ok = start.len() == 5
        && start.split_once(':').is_some_and(|(h, m)| {
            h.parse::<u8>().is_ok_and(|h| h < 24) && m.parse::<u8>().is_ok_and(|m| m < 60)
        });
    if !start_ok {
        f.push("window/start", "invalid", "Enter a local time, like 03:00.");
    }
    if !(15..=1440).contains(&req.window.minutes) {
        f.push(
            "window/minutes",
            "out_of_range",
            "Choose a duration between 15 and 1440 minutes.",
        );
    }
    if crate::ops::cron::time_zone(req.window.timezone.trim()).is_none() {
        f.push(
            "window/timezone",
            "timezone_unknown",
            "Enter a time zone such as UTC or Europe/Berlin.",
        );
    }
    for (field, v, lo, hi) in [
        ("backup_max_age_hours", req.backup_max_age_hours, 1, 720),
        ("agent_batch_size", req.agent_batch_size, 1, 100),
        (
            "agent_batch_pause_seconds",
            req.agent_batch_pause_seconds,
            0,
            3600,
        ),
        (
            "agent_failure_threshold",
            req.agent_failure_threshold,
            0,
            1000,
        ),
    ] {
        if !(lo..=hi).contains(&v) {
            f.push(
                field,
                "out_of_range",
                format!("Enter a number from {lo} to {hi}."),
            );
        }
    }
    f.finish()?;
    let before = settings_view(&db::settings(&state.pool).await?);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_settings(
        &mut *m.conn(),
        &db::SettingsUpdate {
            channel: &req.channel,
            auto_update: req.auto_update,
            window_weekdays: &weekdays,
            window_start: start,
            window_minutes: req.window.minutes,
            timezone: req.window.timezone.trim(),
            require_backup: req.require_backup,
            backup_max_age_hours: req.backup_max_age_hours,
            agent_batch_size: req.agent_batch_size,
            agent_batch_pause_seconds: req.agent_batch_pause_seconds,
            agent_failure_threshold: req.agent_failure_threshold,
        },
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    let after = settings_view(&db::settings(&mut *m.conn()).await?);
    m.commit(
        AuditEntry::new(
            "self_update.settings_update",
            AuditTarget::instance("self_update_settings", None, "update settings"),
        )
        .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

/// An uploaded release manifest (air-gapped installs).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadRelease {
    /// The exact contents of `manifest.json`.
    pub manifest: String,
    /// The exact contents of `manifest.json.minisig`.
    pub signature: String,
}

/// Uploads a signed release manifest (`instance:update`). It is verified
/// with the trusted release key like a discovered one; binaries and images
/// still come from the configured mirror and registry.
#[utoipa::path(
    post, path = "/api/v1/instance/updates/releases", tag = "updates", operation_id = "uploadRelease",
    request_body = UploadRelease,
    responses(
        (status = 200, description = "Verified and stored.", body = UpdatesOverview),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "This build trusts no key (development build without a development key).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not a valid manifest, or its signature does not verify.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn upload_release(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<UploadRelease>,
) -> Result<Json<UpdatesOverview>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    if req.manifest.len() > 1024 * 1024 || req.signature.len() > 8192 {
        return Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: "manifest".into(),
            code: "too_large".into(),
            message: "Choose a version file no larger than 1 MiB.".into(),
        }])
        .into());
    }
    let by = caller.user_id().map(|u| u.as_uuid());
    let m = discovery::upload(&state, req.manifest.as_bytes(), &req.signature, by).await?;
    let tx = Mutation::begin(&state.pool, &caller).await?;
    tx.commit(
        AuditEntry::new(
            "self_update.release_uploaded",
            AuditTarget::instance(
                "kubeify_release",
                Some(m.version.to_string()),
                m.version.to_string(),
            ),
        )
        .metadata(
            serde_json::json!({ "version": m.version.to_string(), "channel": m.channel.as_str() }),
        ),
    )
    .await?;
    Ok(Json(overview(&state).await?))
}

/// `?version=`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PlanQuery {
    /// Target version (default: the newest offered release).
    pub version: Option<String>,
}

/// The plan of an update (`instance:update`): versions, images by digest,
/// expand and contract migrations, control-plane hosts in order, agent
/// batches, the self-backup pre-flight, blockers and warnings.
#[utoipa::path(
    get, path = "/api/v1/instance/updates/plan", tag = "updates", operation_id = "getUpdatePlan",
    params(PlanQuery),
    responses(
        (status = 200, description = "The plan.", body = UpdatePlan),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such release (or none offered).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_plan(
    State(state): State<AppState>,
    caller: Caller,
    ApiQuery(q): ApiQuery<PlanQuery>,
) -> Result<Json<UpdatePlan>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    let m = match q
        .version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(v) => discovery::verified_release(&state, v).await?.0,
        None => {
            discovery::available(&state)
                .await?
                .ok_or_else(|| CoreError::NotFound {
                    kind: "release",
                    id: "newer release".into(),
                })?
                .0
        }
    };
    Ok(Json(crate::selfupdate::plan::build(&state, &m).await?))
}

/// Start an update.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StartUpdate {
    /// Target version (a stored release).
    pub version: String,
    /// Start although the self-backup policy is not met; the reason is
    /// audited.
    #[serde(default)]
    pub backup_override_reason: Option<String>,
}

/// Runs, newest first (`instance:update`).
#[utoipa::path(
    get, path = "/api/v1/instance/updates/runs", tag = "updates", operation_id = "listUpdateRuns",
    responses(
        (status = 200, description = "Runs.", body = [UpdateRunSummary]),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_runs(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<Vec<UpdateRunSummary>>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    Ok(Json(
        db::runs(&state.pool, 100)
            .await?
            .iter()
            .map(summary)
            .collect(),
    ))
}

async fn run_view(state: &AppState, id: Uuid) -> Result<UpdateRunView, ApiError> {
    let r = db::run(&state.pool, id)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "update run",
            id: id.to_string(),
        })?;
    let steps = db::steps(&state.pool, id)
        .await?
        .into_iter()
        .map(|s| UpdateStepView {
            key: s.key,
            title: s.title,
            state: s.state,
            detail: s.detail,
            log: s.log,
            started_at: s.started_at,
            finished_at: s.finished_at,
        })
        .collect();
    Ok(UpdateRunView {
        plan: crate::selfupdate::plan::from_json(&r.plan),
        run: summary(&r),
        steps,
    })
}

/// Starts a rolling update to a stored release (`instance:update`).
#[utoipa::path(
    post, path = "/api/v1/instance/updates/runs", tag = "updates", operation_id = "startUpdate",
    request_body = StartUpdate,
    responses(
        (status = 202, description = "Started.", body = UpdateRunView),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown release.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another run is in progress.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Blocked (incompatible, agents offline, self-backup too old without a reason).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn start_update(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<StartUpdate>,
) -> Result<(StatusCode, Json<UpdateRunView>), ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    let id = run::start_update(
        &state,
        run::StartRequest {
            version: req.version.trim().to_owned(),
            trigger: "manual",
            requested_by: caller.user_id().map(|u| u.as_uuid()),
            backup_override_reason: req
                .backup_override_reason
                .map(|r| r.trim().chars().take(500).collect::<String>())
                .filter(|r| !r.is_empty()),
        },
    )
    .await?;
    let view = run_view(&state, id).await?;
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new(
                "self_update.start",
                AuditTarget::instance("self_update_run", Some(id.to_string()), id.to_string()),
            )
            .metadata(serde_json::json!({
                "from_version": view.run.from_version,
                "to_version": view.run.to_version,
                "backup_override_reason": view.run.backup_override_reason,
            })),
        )
        .await?;
    Ok((StatusCode::ACCEPTED, Json(view)))
}

/// A run with its steps and logs (`instance:update`).
#[utoipa::path(
    get, path = "/api/v1/instance/updates/runs/{id}", tag = "updates", operation_id = "getUpdateRun",
    params(("id" = Uuid, Path, description = "Run ID.")),
    responses(
        (status = 200, description = "The run.", body = UpdateRunView),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_run(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<UpdateRunView>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    Ok(Json(run_view(&state, id).await?))
}

/// Cancels a run before the point of no return (`instance:update`).
#[utoipa::path(
    post, path = "/api/v1/instance/updates/runs/{id}/cancel", tag = "updates", operation_id = "cancelUpdateRun",
    params(("id" = Uuid, Path, description = "Run ID.")),
    responses(
        (status = 200, description = "Cancellation requested.", body = UpdateRunView),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Already past the point of no return, or finished.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cancel_run(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<UpdateRunView>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    run::cancel(&state, id).await?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(AuditEntry::new(
        "self_update.cancel_requested",
        AuditTarget::instance("self_update_run", Some(id.to_string()), id.to_string()),
    ))
    .await?;
    Ok(Json(run_view(&state, id).await?))
}

/// Declares an offline control-plane host permanently gone for an active
/// update's contract step (`instance:update`; audited with the reason).
/// Contract migrations otherwise wait until every control-plane host runs
/// the new release; a declared host must not come back on the old release
/// (reinstall it first). The same declaration as `POST
/// /servers/{id}/declare-gone`, also recorded on the run.
#[utoipa::path(
    post, path = "/api/v1/instance/updates/runs/{id}/contract-ignore-host", tag = "updates", operation_id = "ignoreContractHost",
    params(("id" = Uuid, Path, description = "Run ID.")),
    request_body = IgnoreContractHostRequest,
    responses(
        (status = 200, description = "Recorded.", body = UpdateRunView),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The run is not waiting for its contract migrations.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Not an offline control-plane host.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Reason missing.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn ignore_contract_host(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<IgnoreContractHostRequest>,
) -> Result<Json<UpdateRunView>, ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let meta = run::ignore_contract_host(
        m.conn(),
        id,
        ServerId::from_uuid(req.server_id),
        &req.reason,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "self_update.contract_host_ignored",
            AuditTarget::instance("self_update_run", Some(id.to_string()), id.to_string()),
        )
        .metadata(meta),
    )
    .await?;
    Ok(Json(run_view(&state, id).await?))
}

/// Rolls the control plane back to the previous release (`instance:update`):
/// possible while the last update's contract migrations have not run.
#[utoipa::path(
    post, path = "/api/v1/instance/updates/rollback", tag = "updates", operation_id = "rollbackUpdate",
    responses(
        (status = 202, description = "Rollback started.", body = UpdateRunView),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another run is in progress.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "No rollback possible (see `rollback.reason` of the overview).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn rollback(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<(StatusCode, Json<UpdateRunView>), ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    let id = run::start_rollback(&state, caller.user_id().map(|u| u.as_uuid())).await?;
    let view = run_view(&state, id).await?;
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new(
                "self_update.rollback",
                AuditTarget::instance("self_update_run", Some(id.to_string()), id.to_string()),
            )
            .metadata(serde_json::json!({
                "from_version": view.run.from_version,
                "to_version": view.run.to_version,
            })),
        )
        .await?;
    Ok((StatusCode::ACCEPTED, Json(view)))
}

/// Every server's Kubeify agent: current vs target version
/// (`instance:update` or `instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/instance/updates/agents", tag = "updates", operation_id = "listAgentVersions",
    responses(
        (status = 200, description = "Agents.", body = [AgentVersionView]),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_agents(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<Vec<AgentVersionView>>, ApiError> {
    caller
        .authorize_instance(InstancePermission::Update)
        .or_else(|_| caller.authorize_instance(InstancePermission::Servers))?;
    Ok(Json(crate::selfupdate::agents::list(&state).await?))
}

/// A server's Kubeify agent: current vs target version, the last update
/// and whether "update this agent" is possible (`instance:update` or
/// `instance:servers`). For the server's Updates tab.
#[utoipa::path(
    get, path = "/api/v1/servers/{id}/agent-update", tag = "updates", operation_id = "getAgentUpdate",
    params(("id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "The agent.", body = AgentVersionView),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_agent(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<AgentVersionView>, ApiError> {
    caller
        .authorize_instance(InstancePermission::Update)
        .or_else(|_| caller.authorize_instance(InstancePermission::Servers))?;
    Ok(Json(
        crate::selfupdate::agents::get(&state, ServerId::from_uuid(id)).await?,
    ))
}

/// Updates this server's agent to the control plane's release
/// (`instance:update`): signed manifest + SHA-256 verified on the agent,
/// atomic swap, restart; the agent restores its previous binary when the
/// new one does not reconnect.
#[utoipa::path(
    post, path = "/api/v1/servers/{id}/agent-update", tag = "updates", operation_id = "updateAgent",
    params(("id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 202, description = "Update started (`last_update.state = updating`).", body = AgentVersionView),
        (status = 403, description = "Not allowed (`instance:update`).", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Not possible now (`blocked_reason`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_agent(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<AgentVersionView>), ApiError> {
    caller.authorize_instance(InstancePermission::Update)?;
    let server = ServerId::from_uuid(id);
    let before = crate::selfupdate::agents::get(&state, server).await?;
    let v = crate::selfupdate::agents::start_update(
        &state,
        server,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new(
            "agent.update",
            AuditTarget::instance("server", Some(id.to_string()), before.name.clone()),
        )
        .metadata(serde_json::json!({
            "from_version": before.current_version,
            "to_version": before.target_version,
        })),
    )
    .await?;
    Ok((StatusCode::ACCEPTED, Json(v)))
}
