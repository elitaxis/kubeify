//! Notifications (Phase 9): channels, routing rules, personal settings, the
//! event outbox and the delivery log. Channel credentials are ciphertext
//! produced by `kubeify-server`'s keyring; this module never sees
//! plaintext.

use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ---------------------------------------------------------------- channels

/// A stored channel.
#[derive(Debug, Clone, PartialEq)]
pub struct Channel {
    /// ID.
    pub id: Uuid,
    /// Owning org.
    pub org_id: Uuid,
    /// `email`, `slack`, `discord`, `telegram`, `webhook`.
    pub kind: String,
    /// Name (unique in the org).
    pub name: String,
    /// Non-secret settings.
    pub config: Value,
    /// Encrypted credentials.
    pub secret: Option<Vec<u8>>,
    /// On/off.
    pub enabled: bool,
    /// Why Kubeify turned it off.
    pub disabled_reason: Option<String>,
    /// Failed deliveries in a row.
    pub consecutive_failures: i32,
    /// Messages per minute.
    pub rate_limit_per_minute: i32,
    /// Last successful delivery.
    pub last_success_at: Option<OffsetDateTime>,
    /// Last failed delivery.
    pub last_failure_at: Option<OffsetDateTime>,
    /// Last error (no secrets).
    pub last_error: Option<String>,
    /// Creator.
    pub created_by: Option<Uuid>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// A channel to insert.
#[derive(Debug)]
pub struct NewChannel<'a> {
    /// ID (binds the ciphertext).
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Kind.
    pub kind: &'a str,
    /// Name.
    pub name: &'a str,
    /// Non-secret settings.
    pub config: &'a Value,
    /// Encrypted credentials.
    pub secret: Option<&'a [u8]>,
    /// Messages per minute.
    pub rate_limit_per_minute: i32,
    /// Creator.
    pub created_by: Option<Uuid>,
}

/// Inserts a channel.
pub async fn insert_channel<'e>(
    e: impl PgExecutor<'e>,
    c: &NewChannel<'_>,
) -> Result<Channel, DbError> {
    Ok(sqlx::query_as!(
        Channel,
        r#"INSERT INTO notification_channels
               (id, org_id, kind, name, config, secret, rate_limit_per_minute, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id, org_id, kind, name, config, secret, enabled, disabled_reason,
                     consecutive_failures, rate_limit_per_minute, last_success_at,
                     last_failure_at, last_error, created_by, created_at, updated_at"#,
        c.id,
        c.org_id,
        c.kind,
        c.name,
        c.config,
        c.secret,
        c.rate_limit_per_minute,
        c.created_by,
    )
    .fetch_one(e)
    .await?)
}

/// A channel by ID.
pub async fn get_channel<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Channel>, DbError> {
    Ok(sqlx::query_as!(
        Channel,
        r#"SELECT id, org_id, kind, name, config, secret, enabled, disabled_reason,
                  consecutive_failures, rate_limit_per_minute, last_success_at,
                  last_failure_at, last_error, created_by, created_at, updated_at
           FROM notification_channels WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// The channels of an org, by name.
pub async fn list_channels<'e>(e: impl PgExecutor<'e>, org: Uuid) -> Result<Vec<Channel>, DbError> {
    Ok(sqlx::query_as!(
        Channel,
        r#"SELECT id, org_id, kind, name, config, secret, enabled, disabled_reason,
                  consecutive_failures, rate_limit_per_minute, last_success_at,
                  last_failure_at, last_error, created_by, created_at, updated_at
           FROM notification_channels WHERE org_id = $1 ORDER BY lower(name), id"#,
        org,
    )
    .fetch_all(e)
    .await?)
}

/// New values for a channel (the caller merges unchanged fields).
#[derive(Debug)]
pub struct ChannelUpdate<'a> {
    /// Name.
    pub name: &'a str,
    /// Non-secret settings.
    pub config: &'a Value,
    /// Encrypted credentials.
    pub secret: Option<&'a [u8]>,
    /// On/off. Turning it on clears the failure count and reason.
    pub enabled: bool,
    /// Messages per minute.
    pub rate_limit_per_minute: i32,
}

/// Updates a channel. Returns the new row (`None`: gone).
pub async fn update_channel<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    u: &ChannelUpdate<'_>,
) -> Result<Option<Channel>, DbError> {
    Ok(sqlx::query_as!(
        Channel,
        r#"UPDATE notification_channels
           SET name = $2, config = $3, secret = $4, rate_limit_per_minute = $6,
               consecutive_failures = CASE WHEN $5 AND NOT enabled THEN 0 ELSE consecutive_failures END,
               disabled_reason = CASE WHEN $5 THEN NULL ELSE disabled_reason END,
               enabled = $5, updated_at = now()
           WHERE id = $1
           RETURNING id, org_id, kind, name, config, secret, enabled, disabled_reason,
                     consecutive_failures, rate_limit_per_minute, last_success_at,
                     last_failure_at, last_error, created_by, created_at, updated_at"#,
        id,
        u.name,
        u.config,
        u.secret,
        u.enabled,
        u.rate_limit_per_minute,
    )
    .fetch_optional(e)
    .await?)
}

/// Deletes a channel (its rules and deliveries go with it).
pub async fn delete_channel<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(
        sqlx::query!("DELETE FROM notification_channels WHERE id = $1", id)
            .execute(e)
            .await?
            .rows_affected()
            == 1,
    )
}

/// Records a successful delivery on a channel.
pub async fn channel_succeeded<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE notification_channels
         SET consecutive_failures = 0, last_success_at = now()
         WHERE id = $1",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records a failed delivery; turns the channel off when it reaches
/// `threshold` failures in a row. Returns true when this call turned it
/// off.
pub async fn channel_failed(
    conn: &mut PgConnection,
    id: Uuid,
    error: &str,
    threshold: i32,
) -> Result<bool, DbError> {
    let row = sqlx::query!(
        r#"UPDATE notification_channels
           SET consecutive_failures = consecutive_failures + 1, last_failure_at = now(),
               last_error = $2
           WHERE id = $1
           RETURNING consecutive_failures, enabled"#,
        id,
        error,
    )
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else { return Ok(false) };
    if !row.enabled || row.consecutive_failures < threshold {
        return Ok(false);
    }
    let n = sqlx::query!(
        "UPDATE notification_channels
         SET enabled = FALSE, updated_at = now(),
             disabled_reason = 'turned off after repeated delivery failures'
         WHERE id = $1 AND enabled",
        id
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Reserves one of a channel's messages for the minute ending now: under
/// a per-channel lock, counts the deliveries that reserved a slot in the
/// last minute (sent, being sent or failed) and, when fewer than `limit`,
/// records this delivery's reservation. Concurrent workers therefore never
/// send more than `limit` per minute together. `force` reserves even over
/// the limit (a final attempt is sent rather than lost). Returns whether a
/// slot was reserved.
pub async fn reserve_channel_slot(
    conn: &mut PgConnection,
    channel: Uuid,
    delivery: Uuid,
    limit: i64,
    force: bool,
) -> Result<bool, DbError> {
    let mut tx = sqlx::Acquire::begin(&mut *conn).await?;
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify-notify-channel:' || $1::uuid::text, 0))",
        channel,
    )
    .execute(&mut *tx)
    .await?;
    let used = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM notification_deliveries
           WHERE channel_id = $1 AND id <> $2 AND reserved_at >= now() - interval '1 minute'"#,
        channel,
        delivery,
    )
    .fetch_one(&mut *tx)
    .await?;
    let ok = force || used < limit;
    if ok {
        sqlx::query!(
            "UPDATE notification_deliveries SET reserved_at = now() WHERE id = $1",
            delivery
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(ok)
}

/// The outcome of [`reserve_email_slot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailSlot {
    /// Send it.
    Reserved,
    /// This person got `per_recipient` emails in the last minute.
    RecipientLimited,
    /// The instance sent `global` personal emails in the last minute.
    GlobalLimited,
}

/// Reserves a personal email for the minute ending now (one lock for all
/// personal emails, so neither limit is exceeded by concurrent workers).
pub async fn reserve_email_slot(
    conn: &mut PgConnection,
    user: Uuid,
    delivery: Uuid,
    per_recipient: i64,
    global: i64,
) -> Result<EmailSlot, DbError> {
    let mut tx = sqlx::Acquire::begin(&mut *conn).await?;
    sqlx::query!("SELECT pg_advisory_xact_lock(hashtextextended('kubeify-notify-email', 0))")
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query!(
        r#"SELECT count(*) FILTER (WHERE user_id = $1) AS "mine!", count(*) AS "all!"
           FROM notification_deliveries
           WHERE user_id IS NOT NULL AND id <> $2
             AND reserved_at >= now() - interval '1 minute'"#,
        user,
        delivery,
    )
    .fetch_one(&mut *tx)
    .await?;
    let slot = if row.mine >= per_recipient {
        EmailSlot::RecipientLimited
    } else if row.all >= global {
        EmailSlot::GlobalLimited
    } else {
        sqlx::query!(
            "UPDATE notification_deliveries SET reserved_at = now() WHERE id = $1",
            delivery
        )
        .execute(&mut *tx)
        .await?;
        EmailSlot::Reserved
    };
    tx.commit().await?;
    Ok(slot)
}

/// Note on personal emails held back by the email rate limits (the next
/// email to that person mentions how many).
pub const EMAIL_HELD_NOTE: &str = "held back: too many emails in a minute";

/// Holds a pending personal email back (rate limited).
pub async fn hold_back_email<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "UPDATE notification_deliveries
         SET status = 'suppressed', last_error = $2, updated_at = now()
         WHERE id = $1 AND status = 'pending'",
        id,
        EMAIL_HELD_NOTE,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Personal emails to `user` held back by the rate limits since their last
/// sent email.
pub async fn emails_held_since_last<'e>(
    e: impl PgExecutor<'e>,
    user: Uuid,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM notification_deliveries d
           WHERE d.user_id = $1 AND d.status = 'suppressed' AND d.last_error = $2
             AND d.updated_at > COALESCE((
                 SELECT max(COALESCE(reserved_at, sent_at)) FROM notification_deliveries
                 WHERE user_id = $1 AND status = 'sent'
             ), '-infinity'::timestamptz)"#,
        user,
        EMAIL_HELD_NOTE,
    )
    .fetch_one(e)
    .await?)
}

// ------------------------------------------------------------------- rules

/// A routing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Project (`None`: org default).
    pub project_id: Option<Uuid>,
    /// Channel.
    pub channel_id: Uuid,
    /// Event kinds or groups.
    pub events: Vec<String>,
    /// Lowest severity delivered.
    pub min_severity: String,
}

/// A rule to store.
#[derive(Debug, Clone)]
pub struct NewRule {
    /// Channel.
    pub channel_id: Uuid,
    /// Event kinds or groups.
    pub events: Vec<String>,
    /// Lowest severity delivered.
    pub min_severity: String,
}

/// The rules of an org (`project`: `None` for the org defaults).
pub async fn list_rules<'e>(
    e: impl PgExecutor<'e>,
    org: Uuid,
    project: Option<Uuid>,
) -> Result<Vec<Rule>, DbError> {
    Ok(sqlx::query_as!(
        Rule,
        r#"SELECT r.id, r.org_id, r.project_id, r.channel_id, r.events, r.min_severity
           FROM notification_rules r
           JOIN notification_channels c ON c.id = r.channel_id
           WHERE r.org_id = $1 AND r.project_id IS NOT DISTINCT FROM $2
           ORDER BY lower(c.name), r.id"#,
        org,
        project,
    )
    .fetch_all(e)
    .await?)
}

/// Replaces the rules of an org (`project`: `None`) or a project.
pub async fn replace_rules(
    conn: &mut PgConnection,
    org: Uuid,
    project: Option<Uuid>,
    rules: &[NewRule],
    by: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM notification_rules WHERE org_id = $1 AND project_id IS NOT DISTINCT FROM $2",
        org,
        project,
    )
    .execute(&mut *conn)
    .await?;
    for r in rules {
        sqlx::query!(
            "INSERT INTO notification_rules
                 (id, org_id, project_id, channel_id, events, min_severity, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            Uuid::now_v7(),
            org,
            project,
            r.channel_id,
            &r.events,
            r.min_severity,
            by,
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// A rule that may apply to an event, with its channel's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRule {
    /// Org.
    pub org_id: Uuid,
    /// Project (`None`: org default).
    pub project_id: Option<Uuid>,
    /// Channel.
    pub channel_id: Uuid,
    /// Event kinds or groups.
    pub events: Vec<String>,
    /// Lowest severity delivered.
    pub min_severity: String,
    /// Whether the channel is on.
    pub channel_enabled: bool,
}

/// Org defaults and, with `project`, that project's rules, of the given
/// orgs (`None`: every org).
pub async fn candidate_rules<'e>(
    e: impl PgExecutor<'e>,
    orgs: Option<&[Uuid]>,
    project: Option<Uuid>,
) -> Result<Vec<CandidateRule>, DbError> {
    Ok(sqlx::query_as!(
        CandidateRule,
        r#"SELECT r.org_id, r.project_id, r.channel_id, r.events, r.min_severity,
                  c.enabled AS channel_enabled
           FROM notification_rules r
           JOIN notification_channels c ON c.id = r.channel_id
           WHERE ($1::uuid[] IS NULL OR r.org_id = ANY($1))
             AND (r.project_id IS NULL OR r.project_id = $2)"#,
        orgs,
        project,
    )
    .fetch_all(e)
    .await?)
}

// ---------------------------------------------------------- user settings

/// A person's notification settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSettings {
    /// User.
    pub user_id: Uuid,
    /// Event kinds or groups emailed to them.
    pub email_events: Vec<String>,
    /// Lowest severity emailed.
    pub min_severity: String,
    /// Projects they hear nothing about.
    pub muted_projects: Vec<Uuid>,
}

/// A person's settings (`None`: defaults).
pub async fn get_user_settings<'e>(
    e: impl PgExecutor<'e>,
    user: Uuid,
) -> Result<Option<UserSettings>, DbError> {
    Ok(sqlx::query_as!(
        UserSettings,
        r#"SELECT user_id, email_events, min_severity, muted_projects
           FROM notification_user_settings WHERE user_id = $1"#,
        user,
    )
    .fetch_optional(e)
    .await?)
}

/// Stores a person's settings.
pub async fn put_user_settings<'e>(
    e: impl PgExecutor<'e>,
    s: &UserSettings,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO notification_user_settings (user_id, email_events, min_severity, muted_projects)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (user_id) DO UPDATE
         SET email_events = EXCLUDED.email_events, min_severity = EXCLUDED.min_severity,
             muted_projects = EXCLUDED.muted_projects, updated_at = now()",
        s.user_id,
        &s.email_events,
        s.min_severity,
        &s.muted_projects,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Someone who may get a personal email about an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalCandidate {
    /// User.
    pub user_id: Uuid,
    /// Their stored settings (`None`: defaults).
    pub email_events: Option<Vec<String>>,
    /// Lowest severity.
    pub min_severity: Option<String>,
    /// Muted projects.
    pub muted_projects: Option<Vec<Uuid>>,
}

/// Whose personal settings to load for an event (a superset of who may
/// receive it: authorization is checked by the caller, per person).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonalReach {
    /// Members of this org.
    Members(Uuid),
    /// Instance admins (instance-owned objects, Kubeify updates).
    InstanceAdmins,
    /// Instance admins and members with an org-level grant (the only
    /// grants that can carry `server:read` on the pool).
    PoolReaders,
}

/// Active users who may hear about an event: see [`PersonalReach`].
pub async fn personal_candidates<'e>(
    e: impl PgExecutor<'e>,
    reach: PersonalReach,
) -> Result<Vec<PersonalCandidate>, DbError> {
    let (mode, org) = match reach {
        PersonalReach::Members(o) => ("members", Some(o)),
        PersonalReach::InstanceAdmins => ("admins", None),
        PersonalReach::PoolReaders => ("pool", None),
    };
    Ok(sqlx::query_as!(
        PersonalCandidate,
        r#"SELECT u.id AS user_id, s.email_events AS "email_events?",
                  s.min_severity AS "min_severity?", s.muted_projects AS "muted_projects?"
           FROM users u
           LEFT JOIN notification_user_settings s ON s.user_id = u.id
           WHERE u.status = 'active' AND u.deleted_at IS NULL
             AND CASE $2::text
                 WHEN 'members' THEN EXISTS (
                     SELECT 1 FROM memberships m WHERE m.user_id = u.id AND m.org_id = $1)
                 WHEN 'admins' THEN u.instance_admin
                 WHEN 'pool' THEN u.instance_admin OR EXISTS (
                     SELECT 1 FROM memberships m
                     WHERE m.user_id = u.id AND m.project_id IS NULL AND m.environment_id IS NULL)
                 ELSE FALSE END
           ORDER BY u.id"#,
        org,
        mode,
    )
    .fetch_all(e)
    .await?)
}

/// The orgs a user is a member of.
pub async fn orgs_of_user<'e>(e: impl PgExecutor<'e>, user: Uuid) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT org_id AS "org_id!" FROM memberships WHERE user_id = $1"#,
        user
    )
    .fetch_all(e)
    .await?)
}

// ------------------------------------------------------------------ events

/// An event as stored in the outbox.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvent {
    /// ID.
    pub id: Uuid,
    /// Schema version.
    pub version: i16,
    /// Kind (`deploy.failed`).
    pub kind: String,
    /// Severity.
    pub severity: String,
    /// Org (`None`: instance-wide).
    pub org_id: Option<Uuid>,
    /// Project.
    pub project_id: Option<Uuid>,
    /// Environment.
    pub environment_id: Option<Uuid>,
    /// Resource.
    pub resource_id: Option<Uuid>,
    /// Server.
    pub server_id: Option<Uuid>,
    /// Whose account (security events).
    pub subject_user_id: Option<Uuid>,
    /// Who caused it (label).
    pub actor: Option<String>,
    /// One-line summary.
    pub title: String,
    /// More detail.
    pub detail: Option<String>,
    /// Dashboard path.
    pub link: Option<String>,
    /// Safe metadata.
    pub metadata: Value,
    /// Coalescing key.
    pub coalesce_key: Option<String>,
    /// When it happened.
    pub occurred_at: OffsetDateTime,
    /// When deliveries were planned.
    pub dispatched_at: Option<OffsetDateTime>,
}

/// Writes an event to the outbox.
pub async fn insert_event<'e>(e: impl PgExecutor<'e>, ev: &StoredEvent) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO notification_events
             (id, version, kind, severity, org_id, project_id, environment_id, resource_id,
              server_id, subject_user_id, actor, title, detail, link, metadata, coalesce_key,
              occurred_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        ev.id,
        ev.version,
        ev.kind,
        ev.severity,
        ev.org_id,
        ev.project_id,
        ev.environment_id,
        ev.resource_id,
        ev.server_id,
        ev.subject_user_id,
        ev.actor,
        ev.title,
        ev.detail,
        ev.link,
        ev.metadata,
        ev.coalesce_key,
        ev.occurred_at,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// An event by ID.
pub async fn get_event<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<StoredEvent>, DbError> {
    Ok(sqlx::query_as!(
        StoredEvent,
        r#"SELECT id, version, kind, severity, org_id, project_id, environment_id, resource_id,
                  server_id, subject_user_id, actor, title, detail, link, metadata, coalesce_key,
                  occurred_at, dispatched_at
           FROM notification_events WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// Locks an undispatched event (`None`: gone or already dispatched).
pub async fn lock_undispatched(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<StoredEvent>, DbError> {
    Ok(sqlx::query_as!(
        StoredEvent,
        r#"SELECT id, version, kind, severity, org_id, project_id, environment_id, resource_id,
                  server_id, subject_user_id, actor, title, detail, link, metadata, coalesce_key,
                  occurred_at, dispatched_at
           FROM notification_events WHERE id = $1 AND dispatched_at IS NULL
           FOR UPDATE"#,
        id,
    )
    .fetch_optional(&mut *conn)
    .await?)
}

/// Marks an event dispatched.
pub async fn mark_dispatched<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE notification_events SET dispatched_at = now() WHERE id = $1",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Events still waiting for dispatch that occurred before `before`.
pub async fn undispatched<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
    limit: i64,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT id FROM notification_events
         WHERE dispatched_at IS NULL AND occurred_at < $1
         ORDER BY occurred_at LIMIT $2",
        before,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Deletes events (and their deliveries) older than `before`.
pub async fn prune_events<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM notification_events WHERE occurred_at < $1",
        before
    )
    .execute(e)
    .await?
    .rows_affected())
}

// -------------------------------------------------------------- deliveries

/// A delivery to plan.
#[derive(Debug, Clone)]
pub struct NewDelivery {
    /// ID.
    pub id: Uuid,
    /// Event.
    pub event_id: Uuid,
    /// The channel's org (or the person's event org).
    pub org_id: Option<Uuid>,
    /// Channel target.
    pub channel_id: Option<Uuid>,
    /// Personal email target.
    pub user_id: Option<Uuid>,
    /// `pending` or `suppressed`.
    pub status: &'static str,
    /// Coalescing key.
    pub coalesce_key: Option<String>,
    /// Similar events held back before this one.
    pub coalesced: i32,
    /// Why it was suppressed or skipped.
    pub note: Option<String>,
}

/// Inserts a delivery unless one exists for the event and target. Returns
/// whether it was inserted.
pub async fn insert_delivery<'e>(e: impl PgExecutor<'e>, d: &NewDelivery) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "INSERT INTO notification_deliveries
             (id, event_id, org_id, channel_id, user_id, status, coalesce_key, coalesced, last_error)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT DO NOTHING",
        d.id,
        d.event_id,
        d.org_id,
        d.channel_id,
        d.user_id,
        d.status,
        d.coalesce_key,
        d.coalesced,
        d.note,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// The latest delivery (not suppressed) of `key` to a target since
/// `since`, and how many were suppressed after it.
pub async fn recent_for_target<'e>(
    e: impl PgExecutor<'e>,
    channel: Option<Uuid>,
    user: Option<Uuid>,
    key: &str,
    since: OffsetDateTime,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM notification_deliveries
               WHERE coalesce_key = $3 AND created_at >= $4
                 AND status IN ('pending', 'sent')
                 AND channel_id IS NOT DISTINCT FROM $1 AND user_id IS NOT DISTINCT FROM $2
           ) AS "exists!""#,
        channel,
        user,
        key,
        since,
    )
    .fetch_one(e)
    .await?)
}

/// Deliveries of `key` to a target not delivered since its last message
/// (suppressed repeats, and failed messages: a failed one does not reset
/// the count, so the next message still reports what was missed).
/// Emails held back by the rate limits are not repeats: they have their
/// own count ([`emails_held_since_last`]).
pub async fn suppressed_since_last<'e>(
    e: impl PgExecutor<'e>,
    channel: Option<Uuid>,
    user: Option<Uuid>,
    key: &str,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM notification_deliveries d
           WHERE d.coalesce_key = $3 AND d.status IN ('suppressed', 'failed')
             AND d.last_error IS DISTINCT FROM $4
             AND d.channel_id IS NOT DISTINCT FROM $1 AND d.user_id IS NOT DISTINCT FROM $2
             AND d.created_at > COALESCE((
                 SELECT max(created_at) FROM notification_deliveries
                 WHERE coalesce_key = $3 AND status IN ('pending', 'sent')
                   AND channel_id IS NOT DISTINCT FROM $1 AND user_id IS NOT DISTINCT FROM $2
             ), '-infinity'::timestamptz)"#,
        channel,
        user,
        key,
        EMAIL_HELD_NOTE,
    )
    .fetch_one(e)
    .await?)
}

/// A delivery.
#[derive(Debug, Clone, PartialEq)]
pub struct Delivery {
    /// ID.
    pub id: Uuid,
    /// Event.
    pub event_id: Uuid,
    /// Org.
    pub org_id: Option<Uuid>,
    /// Channel target.
    pub channel_id: Option<Uuid>,
    /// Personal email target.
    pub user_id: Option<Uuid>,
    /// Status.
    pub status: String,
    /// Attempts made.
    pub attempts: i32,
    /// Last error (no secrets).
    pub last_error: Option<String>,
    /// Similar events folded in.
    pub coalesced: i32,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Sent.
    pub sent_at: Option<OffsetDateTime>,
}

/// A delivery by ID.
pub async fn get_delivery<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<Delivery>, DbError> {
    Ok(sqlx::query_as!(
        Delivery,
        r#"SELECT id, event_id, org_id, channel_id, user_id, status, attempts, last_error,
                  coalesced, created_at, sent_at
           FROM notification_deliveries WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// Records an attempt's outcome. `status`: `pending` (will retry), `sent`,
/// `failed` or `skipped`. Only a pending delivery changes.
pub async fn record_attempt<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    status: &str,
    error: Option<&str>,
    count_attempt: bool,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "UPDATE notification_deliveries
         SET status = $2, last_error = $3,
             attempts = attempts + CASE WHEN $4 THEN 1 ELSE 0 END,
             sent_at = CASE WHEN $2 = 'sent' THEN now() ELSE sent_at END,
             updated_at = now()
         WHERE id = $1 AND status = 'pending'",
        id,
        status,
        error,
        count_attempt,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// A delivery log row with its event.
#[derive(Debug, Clone, PartialEq)]
pub struct DeliveryRow {
    /// Delivery ID.
    pub id: Uuid,
    /// Channel.
    pub channel_id: Option<Uuid>,
    /// Channel name.
    pub channel_name: Option<String>,
    /// Personal target.
    pub user_id: Option<Uuid>,
    /// Status.
    pub status: String,
    /// Attempts.
    pub attempts: i32,
    /// Last error.
    pub last_error: Option<String>,
    /// Similar events folded in.
    pub coalesced: i32,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Sent.
    pub sent_at: Option<OffsetDateTime>,
    /// Event ID.
    pub event_id: Uuid,
    /// Event kind.
    pub kind: String,
    /// Event severity.
    pub severity: String,
    /// Event title.
    pub title: String,
    /// Event link.
    pub link: Option<String>,
    /// When the event happened.
    pub occurred_at: OffsetDateTime,
}

/// Filters for [`list_deliveries`].
#[derive(Debug, Clone, Default)]
pub struct DeliveryFilter {
    /// Org channels' deliveries.
    pub org_id: Option<Uuid>,
    /// One channel.
    pub channel_id: Option<Uuid>,
    /// One person's emails.
    pub user_id: Option<Uuid>,
    /// Status.
    pub status: Option<String>,
    /// Created before (cursor) ...
    pub before: Option<OffsetDateTime>,
    /// ... or at the same time with a smaller ID (`None`: strictly before;
    /// one event's deliveries share their creation time).
    pub before_id: Option<Uuid>,
}

/// The delivery log, newest first.
pub async fn list_deliveries<'e>(
    e: impl PgExecutor<'e>,
    f: &DeliveryFilter,
    limit: i64,
) -> Result<Vec<DeliveryRow>, DbError> {
    Ok(sqlx::query_as!(
        DeliveryRow,
        r#"SELECT d.id, d.channel_id, c.name AS "channel_name?", d.user_id, d.status, d.attempts,
                  d.last_error, d.coalesced, d.created_at, d.sent_at, d.event_id,
                  ev.kind, ev.severity, ev.title, ev.link, ev.occurred_at
           FROM notification_deliveries d
           JOIN notification_events ev ON ev.id = d.event_id
           LEFT JOIN notification_channels c ON c.id = d.channel_id
           WHERE ($1::uuid IS NULL OR (d.org_id = $1 AND d.channel_id IS NOT NULL))
             AND ($2::uuid IS NULL OR d.channel_id = $2)
             AND ($3::uuid IS NULL OR d.user_id = $3)
             AND ($4::text IS NULL OR d.status = $4)
             AND ($5::timestamptz IS NULL
                  OR (d.created_at, d.id) < ($5, COALESCE($7::uuid, '00000000-0000-0000-0000-000000000000'::uuid)))
           ORDER BY d.created_at DESC, d.id DESC
           LIMIT $6"#,
        f.org_id,
        f.channel_id,
        f.user_id,
        f.status,
        f.before,
        limit,
        f.before_id,
    )
    .fetch_all(e)
    .await?)
}

/// `LISTEN` channel announcing new events (payload: the event ID).
pub const NOTIFY_CHANNEL: &str = "kubeify_notify_events";

/// Announces an event to the dispatcher; delivered when the transaction
/// commits (and not at all if it rolls back).
pub async fn announce<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("SELECT pg_notify($1, $2)", NOTIFY_CHANNEL, id.to_string())
        .execute(e)
        .await?;
    Ok(())
}

// ---------------------------------------------------------- server offline

/// Servers offline since before `before` that were not announced yet;
/// records the announcement (`host_alerts` kind `server.offline`) in the
/// same statement, so each outage is announced once.
pub async fn claim_offline_servers<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<Vec<(Uuid, String)>, DbError> {
    let rows = sqlx::query!(
        r#"WITH due AS (
               SELECT s.id, s.name FROM servers s
               WHERE s.status = 'offline' AND s.removed_at IS NULL AND s.updated_at < $1
                 AND NOT EXISTS (SELECT 1 FROM host_alerts a
                                 WHERE a.server_id = s.id AND a.kind = 'server.offline')
               LIMIT 100
           ), claimed AS (
               INSERT INTO host_alerts (server_id, kind, raised_at)
               SELECT id, 'server.offline', now() FROM due
               ON CONFLICT (server_id, kind) DO NOTHING
               RETURNING server_id
           )
           SELECT due.id AS "id!", due.name AS "name!" FROM due
           JOIN claimed ON claimed.server_id = due.id"#,
        before,
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.name)).collect())
}

/// Forgets the offline announcement of servers that are online again.
pub async fn clear_online_servers<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM host_alerts a USING servers s
         WHERE a.server_id = s.id AND a.kind = 'server.offline' AND s.status = 'online'"
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Marks deliveries still `pending` since before `before` whose job is no
/// longer queued or running (it died on an unexpected error) as failed, so
/// the log never shows a message as "sending" forever. Returns how many.
pub async fn give_up_orphaned<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE notification_deliveries d
           SET status = 'failed', updated_at = now(),
               last_error = COALESCE(d.last_error || ' (gave up)', 'gave up: the delivery job stopped')
           WHERE d.status = 'pending' AND d.created_at < $1
             AND NOT EXISTS (SELECT 1 FROM jobs j
                             WHERE j.kind = 'notify.deliver'
                               AND j.idempotency_key = 'notify-delivery:' || d.id::text
                               AND j.state IN ('queued', 'running'))"#,
        before,
    )
    .execute(e)
    .await?
    .rows_affected())
}
