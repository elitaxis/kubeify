//! Notifications (Phase 9): org channels, routing rules (org defaults and
//! per-project rules), personal settings, test sends and the delivery log.
//!
//! Permissions: channels and org rules are managed with
//! `notification:manage`; members (`org:read`) see channel names and kinds
//! (for project rules) but not where they send. Project rules need
//! `notification:manage` or `project:update` on the project. Everyone
//! manages their own personal settings. Credentials (webhook URLs, bot
//! tokens, signing secrets) are write-only; a generated signing secret is
//! returned once, when it is created or rotated.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{Permission, Target};
use kubeify_core::{Error as CoreError, ErrorCode, OrgId, ProjectId};
use kubeify_db::notify::{self as db, Channel, ChannelUpdate, DeliveryFilter, NewChannel};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{Fields, load_org, load_project, project_target};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::notify::channels::{self, ChannelKind, ChannelSettingsInput, Credentials};
use crate::notify::event::{self, CatalogueView, Severity};
use crate::notify::format::Message;
use crate::state::AppState;

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn org_target(org: Uuid) -> Target {
    Target::Org {
        org_id: OrgId::from_uuid(org),
    }
}

fn can_manage(caller: &Caller, org: Uuid) -> bool {
    caller
        .authorize(Permission::NotificationManage, &org_target(org))
        .is_ok()
}

fn invalid(field: &str, code: &str, message: impl Into<String>) -> ApiError {
    let mut f = Fields::default();
    f.push(field, code, message);
    f.finish()
        .err()
        .unwrap_or_else(|| ApiError::new(ErrorCode::InvalidInput, "invalid input"))
}

// ------------------------------------------------------------------ views

/// A notification channel. Where it sends (address, chat, host) and its
/// delivery health (failures, why it was turned off, last error) are shown
/// only to people with `notification:manage`; credentials never.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = NotificationChannel)]
pub struct ChannelView {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Kind.
    pub kind: ChannelKind,
    /// Name.
    pub name: String,
    /// Whether it sends.
    pub enabled: bool,
    /// Why Kubeify turned it off (`notification:manage` only).
    pub disabled_reason: Option<String>,
    /// Email: the address.
    pub address: Option<String>,
    /// Telegram: the chat ID.
    pub chat_id: Option<String>,
    /// Slack, Discord, webhook: the receiving host (the URL itself is a
    /// credential and never shown).
    pub host: Option<String>,
    /// Whether credentials are stored.
    pub credentials_set: bool,
    /// Most messages per minute.
    pub rate_limit_per_minute: i32,
    /// Failed deliveries in a row (`notification:manage` only).
    pub consecutive_failures: Option<i32>,
    /// Last successful delivery (RFC 3339; `notification:manage` only,
    /// like the rest of the delivery health).
    pub last_success_at: Option<String>,
    /// Last failed delivery (RFC 3339; `notification:manage` only).
    pub last_failure_at: Option<String>,
    /// Last error (no secrets).
    pub last_error: Option<String>,
    /// Created (RFC 3339).
    pub created_at: String,
    /// Last change (RFC 3339).
    pub updated_at: String,
}

fn config_str(c: &Channel, key: &str) -> Option<String> {
    c.config.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn channel_view(c: &Channel, detail: bool) -> ChannelView {
    ChannelView {
        id: c.id,
        org_id: c.org_id,
        kind: ChannelKind::parse(&c.kind).unwrap_or(ChannelKind::Webhook),
        name: c.name.clone(),
        enabled: c.enabled,
        disabled_reason: detail.then(|| c.disabled_reason.clone()).flatten(),
        address: detail.then(|| config_str(c, "address")).flatten(),
        chat_id: detail.then(|| config_str(c, "chat_id")).flatten(),
        host: detail.then(|| config_str(c, "host")).flatten(),
        credentials_set: c.secret.is_some(),
        rate_limit_per_minute: c.rate_limit_per_minute,
        consecutive_failures: detail.then_some(c.consecutive_failures),
        last_success_at: detail.then(|| c.last_success_at.map(rfc3339)).flatten(),
        last_failure_at: detail.then(|| c.last_failure_at.map(rfc3339)).flatten(),
        last_error: if detail { c.last_error.clone() } else { None },
        created_at: rfc3339(c.created_at),
        updated_at: rfc3339(c.updated_at),
    }
}

/// Channels of an org.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = NotificationChannelList)]
pub struct ChannelList {
    /// By name.
    pub channels: Vec<ChannelView>,
    /// Whether the caller may manage them (and sees where they send).
    pub can_manage: bool,
}

/// A created or changed channel. `signing_secret` is present only when one
/// was generated or rotated by this request: store it now, it is never
/// shown again.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = NotificationChannelSaved)]
pub struct ChannelSaved {
    /// The channel.
    pub channel: ChannelView,
    /// Generic webhooks: the new signing secret (shown once).
    pub signing_secret: Option<String>,
}

/// A new channel.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CreateNotificationChannel)]
pub struct CreateChannel {
    /// Kind.
    pub kind: ChannelKind,
    /// Name (unique in the org).
    pub name: String,
    /// Where and how it sends.
    #[serde(default)]
    pub settings: ChannelSettingsInput,
    /// Most messages per minute (1–600, default 30).
    #[serde(default)]
    pub rate_limit_per_minute: Option<i32>,
}

/// Changes to a channel (omitted fields stay). Turning a channel back on
/// clears its failure count.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = UpdateNotificationChannel)]
pub struct UpdateChannel {
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// On/off.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Most messages per minute (1–600).
    #[serde(default)]
    pub rate_limit_per_minute: Option<i32>,
    /// Settings to replace (credentials only when given).
    #[serde(default)]
    pub settings: Option<ChannelSettingsInput>,
    /// Generic webhooks: generate a new signing secret (returned once).
    #[serde(default)]
    pub rotate_signing_secret: bool,
}

/// What a test send did.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = NotificationTestResult)]
pub struct TestResult {
    /// Whether the receiver accepted the message.
    pub ok: bool,
    /// What happened (the receiver's answer on failure; never credentials).
    pub message: String,
}

fn clean_name(name: &str) -> Result<String, ApiError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 100 || n.chars().any(char::is_control) {
        return Err(invalid(
            "name",
            "invalid_name",
            "Use 1 to 100 characters without control characters.",
        ));
    }
    Ok(n.to_owned())
}

fn check_rate(rate: Option<i32>) -> Result<Option<i32>, ApiError> {
    match rate {
        Some(r) if !(1..=600).contains(&r) => Err(invalid(
            "rate_limit_per_minute",
            "out_of_range",
            "Enter a number from 1 to 600.",
        )),
        r => Ok(r),
    }
}

fn settings_problems(problems: Vec<channels::FieldProblem>) -> ApiError {
    let mut f = Fields::default();
    for p in problems {
        f.push(&format!("settings/{}", p.field), p.code, p.message);
    }
    f.finish()
        .err()
        .unwrap_or_else(|| ApiError::new(ErrorCode::InvalidInput, "invalid settings"))
}

async fn check_destination(
    state: &AppState,
    kind: ChannelKind,
    creds: &Credentials,
) -> Result<(), ApiError> {
    let Some(url) = creds.url.as_deref() else {
        return Ok(());
    };
    crate::notify::net::check_destination(state, url)
        .await
        .map_err(|m| {
            let field = if kind == ChannelKind::Webhook {
                "settings/url"
            } else {
                "settings/webhook_url"
            };
            invalid(field, "address_refused", m)
        })
}

fn channel_target(c: &Channel) -> AuditTarget {
    AuditTarget::org(
        OrgId::from_uuid(c.org_id),
        "notification_channel",
        c.id,
        c.name.clone(),
    )
}

// -------------------------------------------------------------- catalogue

/// The event catalogue: every kind Kubeify notifies about, its group,
/// usual severity, and whether people can choose it for personal email.
#[utoipa::path(
    get, path = "/api/v1/notifications/catalog", tag = "notifications", operation_id = "notificationCatalog",
    responses((status = 200, description = "The catalogue.", body = CatalogueView)),
)]
pub async fn catalog(_caller: Caller) -> Json<CatalogueView> {
    Json(event::catalogue_view())
}

// --------------------------------------------------------------- channels

/// Channels of an org (members; details need `notification:manage`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/notification-channels", tag = "notifications", operation_id = "listNotificationChannels",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Channels.", body = ChannelList),
        (status = 404, description = "No such org (or not a member).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_channels(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<ChannelList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let manage = can_manage(&caller, org.id.as_uuid());
    let rows = db::list_channels(&state.pool, org.id.as_uuid()).await?;
    Ok(Json(ChannelList {
        channels: rows.iter().map(|c| channel_view(c, manage)).collect(),
        can_manage: manage,
    }))
}

/// Adds a channel (`notification:manage`). Credentials are encrypted and
/// never returned; a generic webhook without a signing secret gets a
/// generated one, returned once.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/notification-channels", tag = "notifications", operation_id = "createNotificationChannel",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = CreateChannel,
    responses(
        (status = 201, description = "Created.", body = ChannelSaved),
        (status = 403, description = "Missing notification:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name in use.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid settings (`settings/<field>`), e.g. a URL that is not an official Slack/Discord webhook.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_channel(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateChannel>,
) -> Result<(StatusCode, Json<ChannelSaved>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let org_id = org.id.as_uuid();
    caller.authorize(Permission::NotificationManage, &org_target(org_id))?;
    let name = clean_name(&req.name)?;
    let rate = check_rate(req.rate_limit_per_minute)?.unwrap_or(30);
    let mut config = Map::new();
    let mut creds = Credentials::default();
    let generated = channels::apply(
        req.kind,
        &req.settings,
        &mut config,
        &mut creds,
        true,
        state.config.notifications.official_hosts_only,
    )
    .map_err(settings_problems)?;
    check_destination(&state, req.kind, &creds).await?;
    let id = Uuid::now_v7();
    let secret = channels::seal(&state, org_id, id, &creds)
        .await
        .map_err(CoreError::from)?;
    let config = Value::Object(config);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let c = db::insert_channel(
        m.conn(),
        &NewChannel {
            id,
            org_id,
            kind: req.kind.as_str(),
            name: &name,
            config: &config,
            secret: secret.as_deref(),
            rate_limit_per_minute: rate,
            created_by: caller.user_id().map(|u| u.as_uuid()),
        },
    )
    .await
    .map_err(|e| super::common::conflict_on_unique(e, "notification_channel", "name"))?;
    m.commit(
        AuditEntry::new("notification_channel.create", channel_target(&c)).metadata(
            json!({"kind": req.kind.as_str(), "config": config, "rate_limit_per_minute": rate}),
        ),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(ChannelSaved {
            channel: channel_view(&c, true),
            signing_secret: generated,
        }),
    ))
}

async fn load_channel(state: &AppState, caller: &Caller, id: Uuid) -> Result<Channel, ApiError> {
    let c = db::get_channel(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("notification_channel", id))?;
    if !caller.actor.is_member_of(OrgId::from_uuid(c.org_id)) {
        return Err(not_found("notification_channel", id));
    }
    Ok(c)
}

async fn load_managed(state: &AppState, caller: &Caller, id: Uuid) -> Result<Channel, ApiError> {
    let c = load_channel(state, caller, id).await?;
    caller.authorize(Permission::NotificationManage, &org_target(c.org_id))?;
    Ok(c)
}

/// A channel.
#[utoipa::path(
    get, path = "/api/v1/notification-channels/{id}", tag = "notifications", operation_id = "getNotificationChannel",
    params(("id" = Uuid, Path, description = "Channel ID")),
    responses(
        (status = 200, description = "The channel.", body = ChannelView),
        (status = 404, description = "No such channel (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_channel(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ChannelView>, ApiError> {
    let c = load_channel(&state, &caller, id).await?;
    Ok(Json(channel_view(&c, can_manage(&caller, c.org_id))))
}

/// Changes a channel (`notification:manage`).
#[utoipa::path(
    patch, path = "/api/v1/notification-channels/{id}", tag = "notifications", operation_id = "updateNotificationChannel",
    params(("id" = Uuid, Path, description = "Channel ID")),
    request_body = UpdateChannel,
    responses(
        (status = 200, description = "Changed.", body = ChannelSaved),
        (status = 403, description = "Missing notification:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such channel.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name in use.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_channel(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateChannel>,
) -> Result<Json<ChannelSaved>, ApiError> {
    let c = load_managed(&state, &caller, id).await?;
    let kind = ChannelKind::parse(&c.kind).ok_or_else(|| {
        ApiError::new(
            ErrorCode::Internal,
            "Choose a supported notification channel.",
        )
    })?;
    let name = match &req.name {
        Some(n) => clean_name(n)?,
        None => c.name.clone(),
    };
    let rate = check_rate(req.rate_limit_per_minute)?.unwrap_or(c.rate_limit_per_minute);
    if req.rotate_signing_secret && kind != ChannelKind::Webhook {
        return Err(invalid(
            "rotate_signing_secret",
            "not_applicable",
            "Only generic webhooks have a signing secret.",
        ));
    }
    let mut config = c.config.as_object().cloned().unwrap_or_default();
    let mut creds = channels::open(&state, &c).await.map_err(CoreError::from)?;
    let mut changed_settings = Vec::new();
    if let Some(s) = &req.settings {
        channels::apply(
            kind,
            s,
            &mut config,
            &mut creds,
            false,
            state.config.notifications.official_hosts_only,
        )
        .map_err(settings_problems)?;
        check_destination(&state, kind, &creds).await?;
        for (field, set) in [
            ("address", s.address.is_some()),
            ("webhook_url", s.webhook_url.is_some()),
            ("bot_token", s.bot_token.is_some()),
            ("chat_id", s.chat_id.is_some()),
            ("url", s.url.is_some()),
            ("signing_secret", s.signing_secret.is_some()),
        ] {
            if set {
                changed_settings.push(field);
            }
        }
    }
    let mut rotated = None;
    if req.rotate_signing_secret {
        let s = crate::notify::sign::generate_secret()
            .map_err(|e| ApiError::internal(std::io::Error::other(e.to_string())))?;
        creds.signing_secret = Some(s.clone());
        rotated = Some(s);
        changed_settings.push("signing_secret");
    }
    let secret = channels::seal(&state, c.org_id, c.id, &creds)
        .await
        .map_err(CoreError::from)?;
    let config = Value::Object(config);
    let enabled = req.enabled.unwrap_or(c.enabled);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let updated = db::update_channel(
        m.conn(),
        c.id,
        &ChannelUpdate {
            name: &name,
            config: &config,
            secret: secret.as_deref(),
            enabled,
            rate_limit_per_minute: rate,
        },
    )
    .await
    .map_err(|e| super::common::conflict_on_unique(e, "notification_channel", "name"))?
    .ok_or_else(|| not_found("notification_channel", id))?;
    m.commit(
        AuditEntry::new("notification_channel.update", channel_target(&updated))
            .diff(
                Some(&json!({"name": c.name, "enabled": c.enabled, "config": c.config, "rate_limit_per_minute": c.rate_limit_per_minute})),
                Some(&json!({"name": updated.name, "enabled": updated.enabled, "config": updated.config, "rate_limit_per_minute": updated.rate_limit_per_minute})),
            )
            .metadata(json!({"credentials_replaced": changed_settings})),
    )
    .await?;
    Ok(Json(ChannelSaved {
        channel: channel_view(&updated, true),
        signing_secret: rotated,
    }))
}

/// Deletes a channel (`notification:manage`); its rules and delivery log
/// go with it.
#[utoipa::path(
    delete, path = "/api/v1/notification-channels/{id}", tag = "notifications", operation_id = "deleteNotificationChannel",
    params(("id" = Uuid, Path, description = "Channel ID")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, description = "Missing notification:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such channel.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_channel(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let c = load_managed(&state, &caller, id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::delete_channel(m.conn(), c.id).await? {
        return Err(not_found("notification_channel", id));
    }
    m.commit(
        AuditEntry::new("notification_channel.delete", channel_target(&c))
            .metadata(json!({"kind": c.kind})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sends a test message right away (`notification:manage`) and reports the
/// receiver's answer. Works on a channel that is turned off (to check a
/// fix before turning it back on).
#[utoipa::path(
    post, path = "/api/v1/notification-channels/{id}/test", tag = "notifications", operation_id = "testNotificationChannel",
    params(("id" = Uuid, Path, description = "Channel ID")),
    responses(
        (status = 200, description = "What happened (`ok: false` with the receiver's answer when it failed).", body = TestResult),
        (status = 403, description = "Missing notification:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such channel.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn test_channel(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<TestResult>, ApiError> {
    let c = load_managed(&state, &caller, id).await?;
    let creds = channels::open(&state, &c).await.map_err(CoreError::from)?;
    let ev = channels::test_event(c.org_id, &caller.label);
    let delivery = format!("test-{}", Uuid::now_v7());
    let msg = Message::of(&ev, &delivery, 0, state.public_base_url().as_deref());
    let result = channels::send(&state, &c, &creds, &ev, &msg).await;
    let (ok, message) = match &result {
        Ok(()) => (true, "The receiver accepted the test message.".to_owned()),
        Err(e) => (false, e.to_string()),
    };
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new("notification_channel.test", channel_target(&c))
                .metadata(json!({"ok": ok, "error": if ok { None } else { Some(&message) }})),
        )
        .await?;
    Ok(Json(TestResult { ok, message }))
}

// ------------------------------------------------------------------ rules

/// A routing rule: which events go to a channel.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NotificationRuleInput)]
pub struct RuleInput {
    /// Channel (of the same org).
    pub channel_id: Uuid,
    /// Event kinds (`deploy.failed`), groups (`deploy.*`) or `*`. Empty: in
    /// a project, mutes the channel's org default for the project.
    pub events: Vec<String>,
    /// Lowest severity sent.
    #[serde(default = "default_severity")]
    pub min_severity: Severity,
}

const fn default_severity() -> Severity {
    Severity::Info
}

/// A stored rule.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = NotificationRule)]
pub struct RuleView {
    /// Channel.
    pub channel_id: Uuid,
    /// Channel name.
    pub channel_name: String,
    /// Channel kind.
    pub channel_kind: ChannelKind,
    /// Whether the channel is on.
    pub channel_enabled: bool,
    /// Event kinds or groups.
    pub events: Vec<String>,
    /// Lowest severity sent.
    pub min_severity: Severity,
}

/// Rules of the org (defaults) or of a project.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = NotificationRules)]
pub struct RulesView {
    /// The rules at this level.
    pub rules: Vec<RuleView>,
    /// Projects: the org defaults a project rule replaces (per channel).
    pub org_defaults: Vec<RuleView>,
    /// Whether the caller may change them.
    pub can_edit: bool,
}

/// New rules (replace every rule at this level).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NotificationRulesInput)]
pub struct RulesInput {
    /// One rule per channel.
    pub rules: Vec<RuleInput>,
}

async fn rule_views(
    state: &AppState,
    org: Uuid,
    project: Option<Uuid>,
) -> Result<Vec<RuleView>, ApiError> {
    let channels = db::list_channels(&state.pool, org).await?;
    let rules = db::list_rules(&state.pool, org, project).await?;
    Ok(rules
        .into_iter()
        .filter_map(|r| {
            let c = channels.iter().find(|c| c.id == r.channel_id)?;
            Some(RuleView {
                channel_id: c.id,
                channel_name: c.name.clone(),
                channel_kind: ChannelKind::parse(&c.kind).unwrap_or(ChannelKind::Webhook),
                channel_enabled: c.enabled,
                events: r.events,
                min_severity: Severity::parse(&r.min_severity).unwrap_or(Severity::Info),
            })
        })
        .collect())
}

async fn validate_rules(
    state: &AppState,
    org: Uuid,
    rules: &[RuleInput],
    project: bool,
) -> Result<Vec<db::NewRule>, ApiError> {
    let channels = db::list_channels(&state.pool, org).await?;
    let mut f = Fields::default();
    let mut seen = std::collections::HashSet::new();
    if rules.len() > 200 {
        f.push("rules", "too_many", "Add up to 200 rules.");
    }
    for (i, r) in rules.iter().enumerate() {
        if !channels.iter().any(|c| c.id == r.channel_id) {
            f.push(
                &format!("rules/{i}/channel_id"),
                "not_found",
                "Choose a channel from this organization.",
            );
        }
        if !seen.insert(r.channel_id) {
            f.push(
                &format!("rules/{i}/channel_id"),
                "duplicate",
                "Add only one rule per channel.",
            );
        }
        if r.events.is_empty() && !project {
            f.push(
                &format!("rules/{i}/events"),
                "required",
                "Choose at least one event.",
            );
        }
        if r.events.len() > 64 {
            f.push(
                &format!("rules/{i}/events"),
                "too_many",
                "Add up to 64 entries.",
            );
        }
        for (j, e) in r.events.iter().enumerate() {
            if !event::valid_selector(e) {
                f.push(
                    &format!("rules/{i}/events/{j}"),
                    "unknown_event",
                    format!("Choose an event or group from the list instead of “{e}”."),
                );
            }
        }
    }
    f.finish()?;
    Ok(rules
        .iter()
        .map(|r| {
            let mut events = r.events.clone();
            events.sort();
            events.dedup();
            db::NewRule {
                channel_id: r.channel_id,
                events,
                min_severity: r.min_severity.as_str().to_owned(),
            }
        })
        .collect())
}

/// The org's default rules (members; `org:read`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/notification-rules", tag = "notifications", operation_id = "getOrgNotificationRules",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Rules.", body = RulesView),
        (status = 404, description = "No such org.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_org_rules(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<RulesView>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let org_id = org.id.as_uuid();
    Ok(Json(RulesView {
        rules: rule_views(&state, org_id, None).await?,
        org_defaults: Vec::new(),
        can_edit: can_manage(&caller, org_id),
    }))
}

/// Replaces the org's default rules (`notification:manage`). They apply
/// to every project (unless a project rule replaces them for a channel)
/// and to events outside projects (servers, updates, certificates,
/// security).
#[utoipa::path(
    put, path = "/api/v1/orgs/{org_id}/notification-rules", tag = "notifications", operation_id = "setOrgNotificationRules",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = RulesInput,
    responses(
        (status = 200, description = "Stored.", body = RulesView),
        (status = 403, description = "Missing notification:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown channel or event.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_org_rules(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RulesInput>,
) -> Result<Json<RulesView>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let org_id = org.id.as_uuid();
    caller.authorize(Permission::NotificationManage, &org_target(org_id))?;
    let rules = validate_rules(&state, org_id, &req.rules, false).await?;
    let before = rule_views(&state, org_id, None).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::replace_rules(
        m.conn(),
        org_id,
        None,
        &rules,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "notification_rules.update",
            AuditTarget::org(org.id, "notification_rules", org_id, org.name.clone()),
        )
        .diff(
            Some(&json!({"rules": before})),
            Some(&json!({"rules": req.rules})),
        ),
    )
    .await?;
    Ok(Json(RulesView {
        rules: rule_views(&state, org_id, None).await?,
        org_defaults: Vec::new(),
        can_edit: true,
    }))
}

/// Whether a project rule (`events`, `severity`) delivers less than the
/// org default it replaces: an event the default sends that the rule does
/// not (an empty list mutes the channel), or a higher lowest severity.
fn narrows(
    default_events: &[String],
    default_severity: Severity,
    events: &[String],
    severity: Severity,
) -> bool {
    severity > default_severity
        || event::CATALOGUE
            .iter()
            .any(|k| event::selected(default_events, k.kind) && !event::selected(events, k.kind))
}

fn may_edit_project(caller: &Caller, target: &Target) -> bool {
    caller
        .authorize(Permission::NotificationManage, target)
        .is_ok()
        || caller.authorize(Permission::ProjectUpdate, target).is_ok()
}

/// A project's rules, with the org defaults they replace (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/notification-rules", tag = "notifications", operation_id = "getProjectNotificationRules",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    responses(
        (status = 200, description = "Rules.", body = RulesView),
        (status = 404, description = "No such project (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_project_rules(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<RulesView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    let target = project_target(&p);
    caller.authorize(Permission::ProjectRead, &target)?;
    let org = p.org_id.as_uuid();
    Ok(Json(RulesView {
        rules: rule_views(&state, org, Some(p.id.as_uuid())).await?,
        org_defaults: rule_views(&state, org, None).await?,
        can_edit: may_edit_project(&caller, &target),
    }))
}

/// Replaces a project's rules (`notification:manage` or `project:update`
/// on the project). For each channel listed, the project rule replaces
/// the org default for this project's events; an empty `events` list
/// mutes the channel for the project. Muting or narrowing an org default
/// (fewer events or a higher severity than the default) needs
/// `notification:manage`; a narrowing rule already stored may be kept
/// unchanged.
#[utoipa::path(
    put, path = "/api/v1/projects/{project_id}/notification-rules", tag = "notifications", operation_id = "setProjectNotificationRules",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    request_body = RulesInput,
    responses(
        (status = 200, description = "Stored.", body = RulesView),
        (status = 403, description = "Missing notification:manage / project:update, or notification:manage to mute or narrow an org default.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such project (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown channel or event.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_project_rules(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RulesInput>,
) -> Result<Json<RulesView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    let target = project_target(&p);
    if !may_edit_project(&caller, &target) {
        caller.authorize(Permission::ProjectUpdate, &target)?;
    }
    let org = p.org_id.as_uuid();
    let rules = validate_rules(&state, org, &req.rules, true).await?;
    // With `project:update` alone a project may add channels and widen
    // the org defaults, but muting or narrowing an org default (fewer
    // events, a higher severity) needs `notification:manage`: the org's
    // alerting is not the project's to switch off. A narrowing rule stored
    // earlier may be kept as it is.
    if caller
        .authorize(Permission::NotificationManage, &target)
        .is_err()
    {
        let defaults = db::list_rules(&state.pool, org, None).await?;
        let stored = db::list_rules(&state.pool, org, Some(p.id.as_uuid())).await?;
        for r in &req.rules {
            let Some(d) = defaults.iter().find(|d| d.channel_id == r.channel_id) else {
                continue;
            };
            let unchanged = stored.iter().any(|s| {
                s.channel_id == r.channel_id
                    && s.events == r.events
                    && Severity::parse(&s.min_severity) == Some(r.min_severity)
            });
            let default_severity = Severity::parse(&d.min_severity).unwrap_or(Severity::Info);
            if !unchanged && narrows(&d.events, default_severity, &r.events, r.min_severity) {
                caller.authorize(Permission::NotificationManage, &target)?;
            }
        }
    }
    let before = rule_views(&state, org, Some(p.id.as_uuid())).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::replace_rules(
        m.conn(),
        org,
        Some(p.id.as_uuid()),
        &rules,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "notification_rules.update",
            AuditTarget::org(p.org_id, "notification_rules", p.id, p.name.clone()).in_project(p.id),
        )
        .diff(
            Some(&json!({"rules": before})),
            Some(&json!({"rules": req.rules})),
        ),
    )
    .await?;
    Ok(Json(RulesView {
        rules: rule_views(&state, org, Some(p.id.as_uuid())).await?,
        org_defaults: rule_views(&state, org, None).await?,
        can_edit: true,
    }))
}

// --------------------------------------------------------------- personal

/// Your own notification settings: what is emailed to your address.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = PersonalNotificationSettings)]
pub struct PersonalSettingsView {
    /// Where email goes (your account's address).
    pub email: String,
    /// Event kinds or groups emailed to you.
    pub email_events: Vec<String>,
    /// Lowest severity emailed.
    pub min_severity: Severity,
    /// Projects you hear nothing about.
    pub muted_projects: Vec<Uuid>,
    /// True while you have not saved settings (these are the defaults).
    pub defaults: bool,
    /// Whether the instance can send email at all.
    pub mail_configured: bool,
}

/// New personal settings.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = PersonalNotificationSettingsInput)]
pub struct PersonalSettingsInput {
    /// Event kinds or groups to email (security kinds are always emailed
    /// and can't be chosen).
    pub email_events: Vec<String>,
    /// Lowest severity emailed.
    #[serde(default = "default_severity")]
    pub min_severity: Severity,
    /// Projects to hear nothing about.
    #[serde(default)]
    pub muted_projects: Vec<Uuid>,
}

async fn personal_view(
    state: &AppState,
    caller: &Caller,
) -> Result<PersonalSettingsView, ApiError> {
    let uid = caller.user_id().ok_or_else(|| {
        ApiError::new(
            ErrorCode::PermissionDenied,
            "Sign in as a user to change personal settings.",
        )
    })?;
    let user = kubeify_db::tenancy::get_user(&state.pool, uid)
        .await?
        .ok_or_else(|| not_found("user", uid))?;
    let stored = db::get_user_settings(&state.pool, uid.as_uuid()).await?;
    let defaults = stored.is_none();
    let p = crate::notify::resolve::Personal::from_stored(
        stored.as_ref().map(|s| s.email_events.clone()),
        stored.as_ref().map(|s| s.min_severity.clone()),
        stored.as_ref().map(|s| s.muted_projects.clone()),
    );
    Ok(PersonalSettingsView {
        email: user.email,
        email_events: p.events,
        min_severity: Severity::parse(&p.min_severity).unwrap_or(Severity::Info),
        muted_projects: p.muted,
        defaults,
        mail_configured: kubeify_db::mail::get(&state.pool).await?.is_some(),
    })
}

/// Your notification settings.
#[utoipa::path(
    get, path = "/api/v1/me/notifications", tag = "notifications", operation_id = "getMyNotificationSettings",
    responses(
        (status = 200, description = "Settings (defaults until saved).", body = PersonalSettingsView),
        (status = 403, description = "API tokens of no user.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_personal(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<PersonalSettingsView>, ApiError> {
    Ok(Json(personal_view(&state, &caller).await?))
}

/// Saves your notification settings. You only ever receive events about
/// things you can read; security alerts about your own account are always
/// emailed.
#[utoipa::path(
    put, path = "/api/v1/me/notifications", tag = "notifications", operation_id = "setMyNotificationSettings",
    request_body = PersonalSettingsInput,
    responses(
        (status = 200, description = "Saved.", body = PersonalSettingsView),
        (status = 422, description = "Unknown event.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_personal(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<PersonalSettingsInput>,
) -> Result<Json<PersonalSettingsView>, ApiError> {
    let uid = caller.user_id().ok_or_else(|| {
        ApiError::new(
            ErrorCode::PermissionDenied,
            "Sign in as a user to change personal settings.",
        )
    })?;
    let mut f = Fields::default();
    if req.email_events.len() > 64 {
        f.push("email_events", "too_many", "Add up to 64 entries.");
    }
    for (i, e) in req.email_events.iter().enumerate() {
        if !event::valid_selector(e) {
            f.push(
                &format!("email_events/{i}"),
                "unknown_event",
                format!("Choose an event or group from the list instead of “{e}”."),
            );
        } else if e == "security.*" || e.starts_with("security.") {
            f.push(
                &format!("email_events/{i}"),
                "always_on",
                "Kubeify always emails you about security alerts for your account.",
            );
        }
    }
    if req.muted_projects.len() > 500 {
        f.push("muted_projects", "too_many", "Choose up to 500 projects.");
    }
    f.finish()?;
    let mut events = req.email_events.clone();
    events.sort();
    events.dedup();
    let mut muted = req.muted_projects.clone();
    muted.sort();
    muted.dedup();
    let before = personal_view(&state, &caller).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::put_user_settings(
        m.conn(),
        &db::UserSettings {
            user_id: uid.as_uuid(),
            email_events: events,
            min_severity: req.min_severity.as_str().to_owned(),
            muted_projects: muted,
        },
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "notification_settings.update",
            AuditTarget::instance("user", Some(uid.to_string()), caller.label.clone()),
        )
        .diff(
            Some(&json!({"email_events": before.email_events, "min_severity": before.min_severity, "muted_projects": before.muted_projects})),
            Some(&json!({"email_events": req.email_events, "min_severity": req.min_severity, "muted_projects": req.muted_projects})),
        ),
    )
    .await?;
    Ok(Json(personal_view(&state, &caller).await?))
}

// -------------------------------------------------------------- deliveries

/// One message in the delivery log.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = NotificationDelivery)]
pub struct DeliveryView {
    /// Delivery ID (`X-Kubeify-Delivery` for webhooks).
    pub id: Uuid,
    /// Channel (`None`: a personal email).
    pub channel_id: Option<Uuid>,
    /// Channel name.
    pub channel_name: Option<String>,
    /// `pending` (being sent or waiting to retry), `sent`, `failed`,
    /// `suppressed` (a repeat held back) or `skipped` (channel off).
    pub status: String,
    /// Attempts made.
    pub attempts: i32,
    /// Last error (no secrets).
    pub last_error: Option<String>,
    /// Similar events held back before this one.
    pub coalesced: i32,
    /// Planned (RFC 3339).
    pub created_at: String,
    /// Delivered (RFC 3339).
    pub sent_at: Option<String>,
    /// Event ID.
    pub event_id: Uuid,
    /// Event kind.
    pub kind: String,
    /// Event severity.
    pub severity: Severity,
    /// Event title.
    pub title: String,
    /// Dashboard path.
    pub link: Option<String>,
    /// When the event happened (RFC 3339).
    pub occurred_at: String,
}

/// A page of the delivery log.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = NotificationDeliveryList)]
pub struct DeliveryList {
    /// Newest first.
    pub deliveries: Vec<DeliveryView>,
    /// Pass as `before` for the next page (an opaque cursor).
    pub next_before: Option<String>,
}

/// Paging and filters of the delivery log.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeliveryQuery {
    /// Page size (1–200, default 50).
    pub limit: Option<i64>,
    /// `next_before` of the previous page (an RFC 3339 time is accepted
    /// too: deliveries created strictly before it).
    pub before: Option<String>,
    /// Only this status.
    pub status: Option<String>,
}

async fn deliveries(
    state: &AppState,
    mut f: DeliveryFilter,
    q: &DeliveryQuery,
) -> Result<DeliveryList, ApiError> {
    let limit = q.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(invalid(
            "limit",
            "out_of_range",
            "Enter a number from 1 to 200.",
        ));
    }
    if let Some(b) = &q.before {
        let (at, id) = decode_delivery_cursor(b).ok_or_else(|| {
            invalid(
                "before",
                "invalid_cursor",
                "use next_before from the previous page",
            )
        })?;
        f.before = Some(at);
        f.before_id = id;
    }
    if let Some(s) = &q.status {
        if !["pending", "sent", "failed", "suppressed", "skipped"].contains(&s.as_str()) {
            return Err(invalid(
                "status",
                "invalid_status",
                "Choose pending, sent, failed, suppressed or skipped.",
            ));
        }
        f.status = Some(s.clone());
    }
    let rows = db::list_deliveries(&state.pool, &f, limit).await?;
    // `(created_at, id)`: one event's deliveries share their creation
    // time, so a time alone would skip the rest of them.
    let next_before = (rows.len() == usize::try_from(limit).unwrap_or(0))
        .then(|| {
            rows.last()
                .map(|r| encode_delivery_cursor(r.created_at, r.id))
        })
        .flatten();
    Ok(DeliveryList {
        deliveries: rows
            .into_iter()
            .map(|r| DeliveryView {
                id: r.id,
                channel_id: r.channel_id,
                channel_name: r.channel_name,
                status: r.status,
                attempts: r.attempts,
                last_error: r.last_error,
                coalesced: r.coalesced,
                created_at: rfc3339(r.created_at),
                sent_at: r.sent_at.map(rfc3339),
                event_id: r.event_id,
                kind: r.kind,
                severity: Severity::parse(&r.severity).unwrap_or(Severity::Info),
                title: r.title,
                link: r.link,
                occurred_at: rfc3339(r.occurred_at),
            })
            .collect(),
        next_before,
    })
}

fn encode_delivery_cursor(at: OffsetDateTime, id: Uuid) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(format!("{}:{id}", at.unix_timestamp_nanos()))
}

/// A `next_before` cursor, or a bare RFC 3339 time (no ID).
fn decode_delivery_cursor(s: &str) -> Option<(OffsetDateTime, Option<Uuid>)> {
    use base64::Engine as _;
    let s = s.trim();
    if let Ok(at) = OffsetDateTime::parse(s, &Rfc3339) {
        return Some((at, None));
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (nanos, id) = text.split_once(':')?;
    Some((
        OffsetDateTime::from_unix_timestamp_nanos(nanos.parse().ok()?).ok()?,
        Some(id.parse().ok()?),
    ))
}

/// The delivery log of an org's channels (`notification:manage`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/notification-deliveries", tag = "notifications", operation_id = "listOrgNotificationDeliveries",
    params(("org_id" = Uuid, Path, description = "Org ID"), DeliveryQuery),
    responses(
        (status = 200, description = "Deliveries, newest first.", body = DeliveryList),
        (status = 403, description = "Missing notification:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_org_deliveries(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<DeliveryQuery>,
) -> Result<Json<DeliveryList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(
        Permission::NotificationManage,
        &org_target(org.id.as_uuid()),
    )?;
    let f = DeliveryFilter {
        org_id: Some(org.id.as_uuid()),
        ..DeliveryFilter::default()
    };
    Ok(Json(deliveries(&state, f, &q).await?))
}

/// The delivery log of one channel (`notification:manage`).
#[utoipa::path(
    get, path = "/api/v1/notification-channels/{id}/deliveries", tag = "notifications", operation_id = "listNotificationChannelDeliveries",
    params(("id" = Uuid, Path, description = "Channel ID"), DeliveryQuery),
    responses(
        (status = 200, description = "Deliveries, newest first.", body = DeliveryList),
        (status = 403, description = "Missing notification:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such channel.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_channel_deliveries(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<DeliveryQuery>,
) -> Result<Json<DeliveryList>, ApiError> {
    let c = load_managed(&state, &caller, id).await?;
    let f = DeliveryFilter {
        channel_id: Some(c.id),
        ..DeliveryFilter::default()
    };
    Ok(Json(deliveries(&state, f, &q).await?))
}

/// Your personal emails (the delivery log of your own notifications).
#[utoipa::path(
    get, path = "/api/v1/me/notification-deliveries", tag = "notifications", operation_id = "listMyNotificationDeliveries",
    params(DeliveryQuery),
    responses((status = 200, description = "Deliveries, newest first.", body = DeliveryList)),
)]
pub async fn list_my_deliveries(
    State(state): State<AppState>,
    caller: Caller,
    ApiQuery(q): ApiQuery<DeliveryQuery>,
) -> Result<Json<DeliveryList>, ApiError> {
    let uid = caller.user_id().ok_or_else(|| {
        ApiError::new(
            ErrorCode::PermissionDenied,
            "Sign in as a user to view personal notifications.",
        )
    })?;
    let f = DeliveryFilter {
        user_id: Some(uid.as_uuid()),
        ..DeliveryFilter::default()
    };
    Ok(Json(deliveries(&state, f, &q).await?))
}

#[cfg(test)]
mod narrowing_tests {
    use super::*;

    fn ev(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn muting_and_narrowing_are_detected() {
        let all = ev(&["*"]);
        let deploys = ev(&["deploy.*"]);
        // Muting.
        assert!(narrows(&deploys, Severity::Info, &[], Severity::Info));
        // Fewer events.
        assert!(narrows(
            &deploys,
            Severity::Info,
            &ev(&["deploy.failed"]),
            Severity::Info
        ));
        assert!(narrows(&all, Severity::Info, &deploys, Severity::Info));
        // A higher severity.
        assert!(narrows(&deploys, Severity::Info, &deploys, Severity::Error));
        // The same or more.
        assert!(!narrows(&deploys, Severity::Info, &deploys, Severity::Info));
        assert!(!narrows(&deploys, Severity::Warning, &all, Severity::Info));
        assert!(!narrows(
            &ev(&["deploy.failed"]),
            Severity::Info,
            &deploys,
            Severity::Info
        ));
    }
}
