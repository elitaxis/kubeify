//! Personal AI providers and shared, owner-written organization chats.
//! The two speakers' text, validated proposals, the model's reasoning text
//! and a bounded trace of its tool calls are persisted. The permission
//! footprint of all tool results follows the thread forever.

mod provider;
mod tools;

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use kubeify_core::authz::{self, Actor, Identity, Permission, Target};
use kubeify_core::{Error as CoreError, ErrorCode, OrgId, SecretString, UserId};
use kubeify_db::{chat as db, tenancy};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::load_org;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::auth::session::SessionCaller;
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::http::rate_limit::KeyedLimiter;
use crate::secrets::SecretContext;
use crate::state::AppState;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatProvider {
    Openrouter,
    OpenaiCompatible,
}

/// How much the model reasons before answering. `off` sends no effort;
/// the others are sent as `reasoning.effort` (OpenRouter, `max` as
/// `xhigh`) or `reasoning_effort` (compatible endpoints). An endpoint that
/// rejects it gets the request again without it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatThinking {
    #[default]
    Off,
    Low,
    Medium,
    High,
    Max,
}

impl ChatThinking {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Max => "max",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "max" => Self::Max,
            _ => Self::Off,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChatSettings {
    provider: ChatProvider,
    base_url: Option<String>,
    model: String,
    has_api_key: bool,
    thinking: ChatThinking,
}

impl From<db::Settings> for ChatSettings {
    fn from(s: db::Settings) -> Self {
        Self {
            provider: if s.provider == "openrouter" {
                ChatProvider::Openrouter
            } else {
                ChatProvider::OpenaiCompatible
            },
            base_url: s.base_url,
            model: s.model,
            has_api_key: s.api_key.is_some(),
            thinking: ChatThinking::parse(&s.thinking),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatSettingsInput {
    provider: ChatProvider,
    /// Compatible provider's base URL including any /v1 prefix.
    base_url: Option<String>,
    model: String,
    /// Leave unset to preserve the key at the same endpoint.
    #[schema(value_type = Option<String>, format = Password)]
    api_key: Option<SecretString>,
    #[serde(default)]
    clear_api_key: bool,
    /// Omit to keep the current level (`off` for new settings).
    #[serde(default)]
    thinking: Option<ChatThinking>,
}

fn key_context(user: UserId, settings: &db::Settings) -> SecretContext {
    SecretContext::instance("ai.api_key").for_object(format!(
        "{user}:{}:{}",
        settings.provider,
        settings.base_url.as_deref().unwrap_or_default()
    ))
}

/// Personal settings. The API key is write-only.
#[utoipa::path(
    get, path = "/api/v1/account/ai", tag = "chat", operation_id = "getChatSettings",
    responses((status = 200, description = "Current settings, or defaults when unset.", body = ChatSettings)),
)]
pub async fn get_settings(
    State(state): State<AppState>,
    SessionCaller { session, .. }: SessionCaller,
) -> Result<Json<ChatSettings>, ApiError> {
    Ok(Json(
        db::settings(&state.pool, session.user_id).await?.map_or(
            ChatSettings {
                provider: ChatProvider::Openrouter,
                base_url: None,
                model: String::new(),
                has_api_key: false,
                thinking: ChatThinking::Off,
            },
            ChatSettings::from,
        ),
    ))
}

/// Set a provider and model. Changing destination discards the old key.
#[utoipa::path(
    put, path = "/api/v1/account/ai", tag = "chat", operation_id = "saveChatSettings",
    request_body = ChatSettingsInput,
    responses(
        (status = 200, description = "Saved settings.", body = ChatSettings),
        (status = 422, description = "Invalid provider, model or key.", body = Problem, content_type = "application/problem+json")
    ),
)]
pub async fn save_settings(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(input): ApiJson<ChatSettingsInput>,
) -> Result<Json<ChatSettings>, ApiError> {
    let model = input.model.trim();
    if model.is_empty() || model.chars().count() > 200 || model.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "model",
            "invalid_model",
            "Enter a model ID of 1–200 printable characters.",
        ));
    }
    let (provider, base_url) = match input.provider {
        ChatProvider::Openrouter => ("openrouter", None),
        ChatProvider::OpenaiCompatible => (
            "openai_compatible",
            Some(provider::base_url(
                input.base_url.as_deref().unwrap_or_default(),
                state.config.server.trusted_ai_base_url.as_deref(),
            )?),
        ),
    };
    let user = session.user_id;
    let mut settings = db::Settings {
        provider: provider.into(),
        base_url,
        model: model.to_owned(),
        api_key: None,
        thinking: String::new(),
    };
    if let Some(key) = input.api_key {
        if input.clear_api_key
            || key.expose().is_empty()
            || key.expose().len() > 4096
            || !key.expose().bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ApiError::invalid_field(
                "api_key",
                "invalid_key",
                "Provide a single API key without spaces or clear the saved key.",
            ));
        }
        settings.api_key = Some(
            state
                .keyring
                .encrypt_str(&key_context(user, &settings), &key)
                .await
                .map_err(CoreError::from)?,
        );
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let saved = db::save_settings(
        m.conn(),
        user,
        &settings,
        input.thinking.map(ChatThinking::as_str),
        input.clear_api_key,
    )
    .await?;
    m.commit(AuditEntry::new(
        "ai.settings",
        AuditTarget::instance("user", Some(user.to_string()), &caller.label),
    ))
    .await?;
    Ok(Json(saved.into()))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatThinkingInput {
    thinking: ChatThinking,
}

/// Change only the thinking level (the composer's quick switch), so it
/// never overwrites a provider, model or key saved elsewhere meanwhile.
#[utoipa::path(
    put, path = "/api/v1/account/ai/thinking", tag = "chat", operation_id = "saveChatThinking",
    request_body = ChatThinkingInput,
    responses(
        (status = 200, description = "Saved settings.", body = ChatSettings),
        (status = 422, description = "No provider and model saved yet.", body = Problem, content_type = "application/problem+json")
    ),
)]
pub async fn save_thinking(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiJson(input): ApiJson<ChatThinkingInput>,
) -> Result<Json<ChatSettings>, ApiError> {
    let user = session.user_id;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let saved = db::set_thinking(m.conn(), user, input.thinking.as_str())
        .await?
        .ok_or_else(|| {
            ApiError::invalid_field(
                "thinking",
                "required",
                "Configure an AI provider and model first.",
            )
        })?;
    m.commit(
        AuditEntry::new(
            "ai.settings",
            AuditTarget::instance("user", Some(user.to_string()), &caller.label),
        )
        .metadata(json!({"thinking": input.thinking})),
    )
    .await?;
    Ok(Json(saved.into()))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChatSummary {
    id: Uuid,
    owner_id: Uuid,
    owner_name: String,
    title: String,
    #[serde(with = "time::serde::rfc3339")]
    updated_at: OffsetDateTime,
    mine: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChatList {
    chats: Vec<ChatSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatOperation {
    Restart,
    Start,
    Stop,
    Deploy,
}

/// The dashboard asks for confirmation and uses the ordinary resource API,
/// which re-checks access, freezes, approvals and audit requirements.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ChatAction {
    operation: ChatOperation,
    resource_id: Uuid,
    resource_name: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    User,
    Assistant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatToolStatus {
    /// The tool answered.
    Ok,
    /// Not found, not permitted, invalid arguments or over a limit.
    Refused,
    /// The tool failed.
    Error,
}

/// One tool call the assistant made for a reply, as stored: read-only
/// projections that never contain secrets, capped (arguments 2 KiB, result
/// 8 KiB, 64 KiB and 32 calls per reply).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ChatToolCall {
    /// Tool name.
    name: String,
    /// Arguments as compact JSON (empty when over the cap).
    arguments: String,
    status: ChatToolStatus,
    /// Result as pretty-printed JSON, possibly cut short.
    result: String,
    /// Arguments or result were cut short.
    truncated: bool,
    duration_ms: u32,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ChatMessage {
    role: ChatRole,
    /// Markdown for the assistant, plain text for the user.
    content: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    action: Option<ChatAction>,
    /// The model's reasoning text, when the provider returned it (16 KiB at most).
    #[serde(default)]
    thinking: Option<String>,
    /// Tool calls made for this reply.
    #[serde(default)]
    tools: Vec<ChatToolCall>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChatThread {
    chat: ChatSummary,
    messages: Vec<ChatMessage>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendChatMessage {
    /// Omit to start a new thread.
    chat_id: Option<Uuid>,
    content: String,
}

fn missing(id: Uuid) -> ApiError {
    CoreError::NotFound {
        kind: "chat",
        id: id.to_string(),
    }
    .into()
}

fn summary(chat: db::Chat, user: UserId) -> ChatSummary {
    ChatSummary {
        id: chat.id,
        owner_id: chat.owner_id.as_uuid(),
        owner_name: chat.owner_name,
        title: chat.title,
        updated_at: chat.updated_at,
        mine: chat.owner_id == user,
    }
}

fn may_browse(actor: &Actor, org_id: OrgId) -> bool {
    authz::authorize(actor, Permission::MemberRead, &Target::Org { org_id }).is_ok()
}

/// Lists up to 100 recent personal and 100 recent team chats, subject to read access.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/chats", tag = "chat", operation_id = "listChats",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    responses((status = 200, description = "Chat summaries.", body = ChatList)),
)]
pub async fn list_chats(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<ChatList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let mut chats = Vec::new();
    for mine in [true, false] {
        if !mine && !may_browse(&caller.actor, org.id) {
            continue;
        }
        for row in db::chats(&state.pool, org.id, None, session.user_id, mine).await? {
            if tools::ReadScope::parse(&row.read_scope)?.allowed(&caller.actor, org.id) {
                chats.push(summary(row, session.user_id));
            }
        }
    }
    Ok(Json(ChatList { chats }))
}

async fn load_thread(
    state: &AppState,
    auth: &SessionCaller,
    org: OrgId,
    id: Uuid,
) -> Result<(ChatThread, tools::ReadScope), ApiError> {
    let user = auth.session.user_id;
    let mut row = db::chats(&state.pool, org, Some(id), user, true)
        .await?
        .pop()
        .ok_or_else(|| missing(id))?;
    let mut scope = tools::ReadScope::parse(&row.read_scope)?;
    let messages: Vec<ChatMessage> =
        serde_json::from_value(row.messages.take().ok_or_else(|| missing(id))?)
            .map_err(ApiError::internal)?;
    scope.check_transcript(messages.iter().any(|m| !m.tools.is_empty()));
    let actor = &auth.caller.actor;
    if (row.owner_id != user && !may_browse(actor, org)) || !scope.allowed(actor, org) {
        return Err(missing(id));
    }
    Ok((
        ChatThread {
            chat: summary(row, user),
            messages,
        },
        scope,
    ))
}

/// Reads a thread only if the caller can still read all data used to answer it.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/chats/{id}", tag = "chat", operation_id = "getChat",
    params(("org_id" = Uuid, Path, description = "Organization ID"), ("id" = Uuid, Path, description = "Chat ID")),
    responses(
        (status = 200, description = "Transcript.", body = ChatThread),
        (status = 404, description = "Unknown or inaccessible chat.", body = Problem, content_type = "application/problem+json")
    ),
)]
pub async fn get_chat(
    State(state): State<AppState>,
    auth: SessionCaller,
    ApiPath((org_id, id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<ChatThread>, ApiError> {
    let org = load_org(&state, &auth.caller, OrgId::from_uuid(org_id)).await?;
    Ok(Json(load_thread(&state, &auth, org.id, id).await?.0))
}

/// Messages per thread (50 turns).
const MAX_MESSAGES: usize = 100;
/// Longest new message, in characters.
const MAX_INPUT: usize = 8000;
/// A thread accepts no new message once its stored transcript is this
/// large; one reply adds at most ~130 KiB (reply, reasoning, trace).
const MAX_TRANSCRIPT: usize = 1536 * 1024;
/// Time for the whole reply: every model call and tool. Below the route's
/// request timeout (`http::CHAT_REQUEST_TIMEOUT`).
pub const REPLY_DEADLINE: Duration = Duration::from_secs(170);

/// Sends per user: 30 in a burst, then 10 a minute (per control-plane
/// instance; one reply at a time already bounds the load, and each send
/// costs the user provider credits).
fn send_limiter() -> &'static KeyedLimiter<UserId> {
    static LIMITER: OnceLock<KeyedLimiter<UserId>> = OnceLock::new();
    LIMITER.get_or_init(|| {
        KeyedLimiter::per_minute(
            NonZeroU32::new(10).unwrap_or(NonZeroU32::MIN),
            NonZeroU32::new(30).unwrap_or(NonZeroU32::MIN),
        )
    })
}

/// Users with a reply in progress on this instance: one at a time each.
fn in_flight() -> &'static Mutex<HashSet<UserId>> {
    static USERS: OnceLock<Mutex<HashSet<UserId>>> = OnceLock::new();
    USERS.get_or_init(Mutex::default)
}

/// Marks a user busy until dropped, including when the request is cancelled.
struct Busy(UserId);

impl Busy {
    fn take(user: UserId) -> Option<Self> {
        let added = in_flight()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(user);
        // Built only once the lock is released: dropping a `Busy` locks it again.
        added.then(|| Self(user))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        in_flight()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// The one answer for a reply that ran out of time, wherever it stopped.
fn too_slow() -> ApiError {
    CoreError::Unavailable(
        "The reply took too long. Try a narrower question or a lower thinking level.".into(),
    )
    .into()
}

/// Recheck this browser session after each potentially slow provider call.
async fn current_actor(state: &AppState, auth: &SessionCaller) -> Result<Actor, ApiError> {
    let user_id = auth.session.user_id;
    let (admin, grants) =
        tenancy::live_principal(&state.pool, user_id, Some(auth.session.id), None)
            .await?
            .ok_or(CoreError::Unauthenticated)?;
    Ok(Actor::new(Identity::User { user_id }, admin, grants))
}

/// Starts or continues the signed-in user's chat. Provider errors leave it unchanged.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/chats", tag = "chat", operation_id = "sendChatMessage",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    request_body = SendChatMessage,
    responses(
        (status = 200, description = "Updated thread.", body = ChatThread),
        (status = 403, description = "Another user's chat is read-only.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or inaccessible chat.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another reply in progress, concurrent modification or full transcript.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid message or missing configuration.", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many messages; retry later.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Provider unavailable or too slow.", body = Problem, content_type = "application/problem+json")
    ),
)]
pub async fn send_message(
    State(state): State<AppState>,
    auth: SessionCaller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<SendChatMessage>,
) -> Result<Json<ChatThread>, ApiError> {
    let org = load_org(&state, &auth.caller, OrgId::from_uuid(org_id)).await?;
    let content = input.content.trim();
    if content.is_empty() || content.chars().count() > MAX_INPUT || content.contains('\0') {
        return Err(ApiError::invalid_field(
            "content",
            "invalid_length",
            "Enter a message of 1–8000 characters.",
        ));
    }
    let user = auth.session.user_id;
    let _busy = Busy::take(user).ok_or_else(|| {
        CoreError::Conflict("Wait for the reply to your previous message.".into())
    })?;
    send_limiter()
        .check(&user)
        .map_err(|retry| CoreError::RateLimited {
            retry_after_secs: Some(retry),
        })?;
    let now = OffsetDateTime::now_utc();
    let (mut thread, mut scope) = if let Some(id) = input.chat_id {
        load_thread(&state, &auth, org.id, id).await?
    } else {
        let owner = tenancy::get_user(&state.pool, user)
            .await?
            .ok_or(CoreError::Unauthenticated)?;
        (
            ChatThread {
                chat: ChatSummary {
                    id: Uuid::now_v7(),
                    owner_id: user.as_uuid(),
                    owner_name: owner.display_name,
                    title: content.chars().take(80).collect(),
                    updated_at: now,
                    mine: true,
                },
                messages: vec![],
            },
            tools::ReadScope::default(),
        )
    };
    if !thread.chat.mine {
        return Err(ApiError::new(
            ErrorCode::PermissionDenied,
            "Other people's chats are read-only.",
        ));
    }
    let previous = thread.messages.len();
    let stored = serde_json::to_vec(&thread.messages)
        .map_err(ApiError::internal)?
        .len();
    if previous >= MAX_MESSAGES || stored > MAX_TRANSCRIPT {
        return Err(CoreError::Conflict(
            "This chat is full (50 turns or about 1.5 MB). Start a new chat.".into(),
        )
        .into());
    }
    thread.messages.push(ChatMessage {
        role: ChatRole::User,
        content: content.into(),
        created_at: now,
        action: None,
        thinking: None,
        tools: Vec::new(),
    });
    let deadline = tokio::time::Instant::now() + REPLY_DEADLINE;
    let reply = tokio::time::timeout_at(
        deadline,
        provider::reply(
            &state,
            &auth,
            org.id,
            &mut scope,
            &thread.messages,
            deadline,
        ),
    )
    .await
    .map_err(|_| too_slow())??;
    thread.messages.push(reply);
    let chat = &mut thread.chat;
    let mut m = Mutation::begin(&state.pool, &auth.caller).await?;
    chat.updated_at = db::append(
        m.conn(),
        &db::Turn {
            org: org.id,
            user,
            id: chat.id,
            title: &chat.title,
            scope: json!(scope),
            messages: json!(&thread.messages[previous..]),
            previous: previous as i32,
        },
    )
    .await?
    .ok_or_else(|| {
        CoreError::Conflict(
            "This chat changed while you were typing. Reload it and try again.".into(),
        )
    })?;
    m.commit(AuditEntry::new(
        "chat.send",
        AuditTarget::org(org.id, "chat", chat.id, "AI chat"),
    ))
    .await?;
    Ok(Json(thread))
}
