//! Per-account AI settings and organization chat transcripts.

use kubeify_core::{OrgId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// Provider settings. The key is envelope-encrypted for this user and endpoint.
#[derive(Debug)]
pub struct Settings {
    pub provider: String,
    pub base_url: Option<String>,
    pub model: String,
    pub api_key: Option<Vec<u8>>,
    /// Reasoning effort: `off`, `low`, `medium`, `high` or `max`.
    pub thinking: String,
}

pub async fn settings<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Option<Settings>, DbError> {
    Ok(sqlx::query_as!(
        Settings,
        "SELECT provider, base_url, model, api_key, thinking FROM ai_settings WHERE user_id = $1",
        user as UserId
    )
    .fetch_optional(e)
    .await?)
}

/// A missing replacement preserves the old key only for the same destination.
/// Do this in the upsert itself, including for concurrent settings edits.
/// `thinking: None` keeps the stored effort (`off` for a new row).
pub async fn save_settings(
    conn: &mut PgConnection,
    user: UserId,
    s: &Settings,
    thinking: Option<&str>,
    clear: bool,
) -> Result<Settings, DbError> {
    Ok(sqlx::query_as!(
        Settings,
        r#"INSERT INTO ai_settings (user_id, provider, base_url, model, api_key, thinking)
           VALUES ($1, $2, $3, $4, $5, COALESCE($7, 'off'))
           ON CONFLICT (user_id) DO UPDATE SET
               provider = EXCLUDED.provider, base_url = EXCLUDED.base_url, model = EXCLUDED.model,
               thinking = COALESCE($7, ai_settings.thinking),
               api_key = CASE WHEN $6 THEN NULL
                              WHEN ai_settings.provider = EXCLUDED.provider AND
                                   ai_settings.base_url IS NOT DISTINCT FROM EXCLUDED.base_url
                              THEN COALESCE(EXCLUDED.api_key, ai_settings.api_key)
                              ELSE EXCLUDED.api_key END
           RETURNING provider, base_url, model, api_key, thinking"#,
        user as UserId,
        s.provider,
        s.base_url,
        s.model,
        s.api_key,
        clear,
        thinking
    )
    .fetch_one(conn)
    .await?)
}

#[derive(Debug)]
pub struct Chat {
    pub id: Uuid,
    pub owner_id: UserId,
    pub owner_name: String,
    pub title: String,
    pub updated_at: OffsetDateTime,
    pub read_scope: Value,
    pub messages: Option<Value>,
}

/// A complete thread by ID, or recent summaries without loading transcripts.
/// Read access must be checked against the scope of this very same row.
pub async fn chats<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    id: Option<Uuid>,
    user: UserId,
    mine: bool,
) -> Result<Vec<Chat>, DbError> {
    Ok(sqlx::query_as!(
        Chat,
        r#"SELECT c.id, c.owner_id AS "owner_id: UserId", u.display_name AS owner_name,
                  c.title, c.updated_at, c.read_scope,
                  CASE WHEN $2::uuid IS NOT NULL THEN c.messages END AS "messages?"
           FROM ai_chats c JOIN users u ON u.id = c.owner_id
           WHERE c.org_id = $1 AND
             (CASE WHEN $2 IS NULL THEN (c.owner_id = $3) = $4 ELSE c.id = $2 END)
           ORDER BY c.updated_at DESC, c.id LIMIT 100"#,
        org as OrgId,
        id,
        user as UserId,
        mine
    )
    .fetch_all(e)
    .await?)
}

/// One successful exchange, with the version and visibility it belongs to.
#[derive(Debug)]
pub struct Turn<'a> {
    pub org: OrgId,
    pub user: UserId,
    pub id: Uuid,
    pub title: &'a str,
    pub scope: Value,
    pub messages: Value,
    pub previous: i32,
}

/// Compare-and-append after the remote call, without holding a transaction
/// over the network. The prior message count identifies the version read.
pub async fn append(
    conn: &mut PgConnection,
    turn: &Turn<'_>,
) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"INSERT INTO ai_chats (id, org_id, owner_id, title, read_scope, messages)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (id) DO UPDATE SET
               messages = ai_chats.messages || EXCLUDED.messages,
               read_scope = EXCLUDED.read_scope, updated_at = now()
           WHERE ai_chats.org_id = $2 AND ai_chats.owner_id = $3
             AND jsonb_array_length(ai_chats.messages) = $7
           RETURNING updated_at"#,
        turn.id,
        turn.org as OrgId,
        turn.user as UserId,
        turn.title,
        turn.scope,
        turn.messages,
        turn.previous
    )
    .fetch_optional(conn)
    .await?)
}

/// Changes only the reasoning effort of saved settings (`None`: nothing saved).
pub async fn set_thinking(
    conn: &mut PgConnection,
    user: UserId,
    thinking: &str,
) -> Result<Option<Settings>, DbError> {
    Ok(sqlx::query_as!(
        Settings,
        "UPDATE ai_settings SET thinking = $2 WHERE user_id = $1
         RETURNING provider, base_url, model, api_key, thinking",
        user as UserId,
        thinking
    )
    .fetch_optional(conn)
    .await?)
}
