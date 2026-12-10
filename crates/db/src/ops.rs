//! Operations data access (Phase 3): container logs (day-partitioned),
//! terminal sessions and recordings, one-click database settings,
//! scheduled jobs (cron) and their runs, operations settings.
//!
//! Thin and typed like the rest of the crate: scrubbing, authorization,
//! encryption and auditing live in `kubeify-server`.

use serde_json::Value;
use sqlx::{PgConnection, PgExecutor, PgPool};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::DbError;

// ------------------------------------------------------------- settings

/// Instance-wide operations settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpsSettings {
    /// Host shells may be opened (by admins with `host_shell:open`).
    pub host_shell_enabled: bool,
    /// Terminal sessions are recorded (encrypted).
    pub terminal_recording: bool,
    /// Days recordings are kept.
    pub terminal_recording_retention_days: i32,
    /// Days container logs are kept (whole partitions are dropped after).
    pub log_retention_days: i32,
    /// Default size cap of a resource's stored logs.
    pub log_max_bytes_per_resource: i64,
}

/// Reads the operations settings.
pub async fn settings<'e>(e: impl PgExecutor<'e>) -> Result<OpsSettings, DbError> {
    Ok(sqlx::query_as!(
        OpsSettings,
        r#"SELECT host_shell_enabled, terminal_recording, terminal_recording_retention_days,
                  log_retention_days, log_max_bytes_per_resource
           FROM instance_settings"#
    )
    .fetch_one(e)
    .await?)
}

/// Stores the operations settings.
pub async fn set_settings<'e>(
    e: impl PgExecutor<'e>,
    s: &OpsSettings,
    by: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE instance_settings SET host_shell_enabled = $1, terminal_recording = $2,
               terminal_recording_retention_days = $3, log_retention_days = $4,
               log_max_bytes_per_resource = $5, updated_at = now(), updated_by = $6"#,
        s.host_shell_enabled,
        s.terminal_recording,
        s.terminal_recording_retention_days,
        s.log_retention_days,
        s.log_max_bytes_per_resource,
        by,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A resource's own log limits (`None`: instance default).
pub async fn resource_log_limits<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<(Option<i32>, Option<i64>), DbError> {
    let r = sqlx::query!(
        "SELECT log_retention_days, log_max_bytes FROM resources WHERE id = $1",
        resource
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map_or((None, None), |r| (r.log_retention_days, r.log_max_bytes)))
}

/// Sets a resource's own log limits.
pub async fn set_resource_log_limits<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    retention_days: Option<i32>,
    max_bytes: Option<i64>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE resources SET log_retention_days = $2, log_max_bytes = $3, updated_at = now() WHERE id = $1",
        resource,
        retention_days,
        max_bytes,
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ logs

/// The partition holding `day`.
#[must_use]
pub fn log_partition_name(day: Date) -> String {
    format!(
        "log_lines_p{:04}{:02}{:02}",
        day.year(),
        u8::from(day.month()),
        day.day()
    )
}

/// Parses a partition name back to its day.
#[must_use]
pub fn parse_log_partition(name: &str) -> Option<Date> {
    let digits = name.strip_prefix("log_lines_p")?;
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let y: i32 = digits[0..4].parse().ok()?;
    let m: u8 = digits[4..6].parse().ok()?;
    let d: u8 = digits[6..8].parse().ok()?;
    Date::from_calendar_date(y, time::Month::try_from(m).ok()?, d).ok()
}

/// Creates the partition of `day` if it does not exist (concurrent
/// creation by another instance is fine).
pub async fn ensure_log_partition(conn: &mut PgConnection, day: Date) -> Result<(), DbError> {
    let name = log_partition_name(day);
    let next = day
        .next_day()
        .ok_or_else(|| DbError::Decode("date overflow".into()))?;
    // Names and bounds come from `Date` values, never from input.
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {name} PARTITION OF log_lines \
         FOR VALUES FROM ('{day} 00:00:00+00') TO ('{next} 00:00:00+00')"
    );
    match sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&mut *conn)
        .await
    {
        Ok(_) => Ok(()),
        // Created concurrently (duplicate table / type).
        Err(sqlx::Error::Database(e))
            if matches!(e.code().as_deref(), Some("42P07" | "23505" | "42710")) =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Existing log partitions (days), oldest first.
pub async fn log_partitions<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Date>, DbError> {
    let names = sqlx::query_scalar!(
        r#"SELECT c.relname::TEXT AS "name!" FROM pg_inherits i
           JOIN pg_class c ON c.oid = i.inhrelid
           JOIN pg_class p ON p.oid = i.inhparent
           WHERE p.relname = 'log_lines'"#
    )
    .fetch_all(e)
    .await?;
    let mut days: Vec<Date> = names
        .iter()
        .filter_map(|n| parse_log_partition(n))
        .collect();
    days.sort();
    Ok(days)
}

/// Drops the partition of `day` (all logs of that day).
pub async fn drop_log_partition(conn: &mut PgConnection, day: Date) -> Result<(), DbError> {
    let sql = format!("DROP TABLE IF EXISTS {}", log_partition_name(day));
    sqlx::query(sqlx::AssertSqlSafe(sql)).execute(conn).await?;
    Ok(())
}

/// Log lines to store (columnar).
#[derive(Debug, Clone, Default)]
pub struct NewLogLines {
    /// Timestamps.
    pub at: Vec<OffsetDateTime>,
    /// Resources.
    pub resource_id: Vec<Uuid>,
    /// Containers.
    pub container: Vec<String>,
    /// Replica indexes.
    pub replica: Vec<i32>,
    /// Releases (nil UUID: unknown).
    pub deployment_id: Vec<Uuid>,
    /// Roles.
    pub role: Vec<String>,
    /// Streams (1, 2).
    pub stream: Vec<i16>,
    /// Levels.
    pub level: Vec<i16>,
    /// Lines (scrubbed).
    pub line: Vec<String>,
}

impl NewLogLines {
    /// Number of lines.
    #[must_use]
    pub fn len(&self) -> usize {
        self.line.len()
    }

    /// Whether empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.line.is_empty()
    }
}

/// Inserts lines of one server.
pub async fn insert_log_lines(
    conn: &mut PgConnection,
    server: Uuid,
    rows: &NewLogLines,
) -> Result<(), DbError> {
    if rows.is_empty() {
        return Ok(());
    }
    sqlx::query!(
        r#"INSERT INTO log_lines (at, resource_id, server_id, container, replica, deployment_id,
                                  role, stream, level, line)
           SELECT at, rid, $1, c, r, NULLIF(d, '00000000-0000-0000-0000-000000000000'::UUID), ro, s, l, li
           FROM UNNEST($2::TIMESTAMPTZ[], $3::UUID[], $4::TEXT[], $5::INTEGER[], $6::UUID[],
                       $7::TEXT[], $8::SMALLINT[], $9::SMALLINT[], $10::TEXT[])
                AS t(at, rid, c, r, d, ro, s, l, li)"#,
        server,
        &rows.at,
        &rows.resource_id,
        &rows.container,
        &rows.replica,
        &rows.deployment_id,
        &rows.role,
        &rows.stream,
        &rows.level,
        &rows.line,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Adds to a resource's daily usage.
pub async fn add_log_usage<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    day: Date,
    bytes: i64,
    lines: i64,
    dropped: i64,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO log_usage (resource_id, day, bytes, lines, dropped) VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (resource_id, day) DO UPDATE SET bytes = log_usage.bytes + EXCLUDED.bytes,
               lines = log_usage.lines + EXCLUDED.lines, dropped = log_usage.dropped + EXCLUDED.dropped"#,
        resource,
        day,
        bytes,
        lines,
        dropped,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A stored log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLogLine {
    /// Global sequence (ordering, cursors).
    pub seq: i64,
    /// Timestamp (Docker's).
    pub at: OffsetDateTime,
    /// Container name.
    pub container: String,
    /// Replica index.
    pub replica: i32,
    /// Release.
    pub deployment_id: Option<Uuid>,
    /// Role.
    pub role: String,
    /// 1 stdout, 2 stderr.
    pub stream: i16,
    /// Level heuristic.
    pub level: i16,
    /// Text.
    pub line: String,
}

/// Filters of a log query.
#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    /// From (inclusive).
    pub since: Option<OffsetDateTime>,
    /// Until (exclusive).
    pub until: Option<OffsetDateTime>,
    /// Stream (1, 2).
    pub stream: Option<i16>,
    /// Replica index.
    pub replica: Option<i32>,
    /// Container name.
    pub container: Option<String>,
    /// Minimum level.
    pub min_level: Option<i16>,
    /// Substring (case-insensitive), already escaped for `LIKE`.
    pub like: Option<String>,
    /// Release.
    pub deployment_id: Option<Uuid>,
}

/// Newest-first page of a resource's logs before the cursor `(at, seq)`.
pub async fn search_logs(
    conn: &mut PgConnection,
    resource: Uuid,
    f: &LogFilter,
    before: Option<(OffsetDateTime, i64)>,
    limit: i64,
) -> Result<Vec<StoredLogLine>, DbError> {
    let (b_at, b_seq) = before.map_or((None, None), |(a, s)| (Some(a), Some(s)));
    Ok(sqlx::query_as!(
        StoredLogLine,
        r#"SELECT seq, at, container, replica, deployment_id, role, stream, level, line
           FROM log_lines
           WHERE resource_id = $1
             AND ($2::TIMESTAMPTZ IS NULL OR at >= $2)
             AND ($3::TIMESTAMPTZ IS NULL OR at < $3)
             AND ($4::SMALLINT IS NULL OR stream = $4)
             AND ($5::INTEGER IS NULL OR replica = $5)
             AND ($6::TEXT IS NULL OR container = $6)
             AND ($7::SMALLINT IS NULL OR level >= $7)
             AND ($8::TEXT IS NULL OR line ILIKE '%' || $8 || '%' ESCAPE '\')
             AND ($9::UUID IS NULL OR deployment_id = $9)
             AND ($10::TIMESTAMPTZ IS NULL OR (at, seq) < ($10, $11::BIGINT))
           ORDER BY at DESC, seq DESC
           LIMIT $12"#,
        resource,
        f.since,
        f.until,
        f.stream,
        f.replica,
        f.container.as_deref(),
        f.min_level,
        f.like.as_deref(),
        f.deployment_id,
        b_at,
        b_seq,
        limit,
    )
    .fetch_all(conn)
    .await?)
}

/// Lines stored after `after_seq` (oldest first), for live tails.
pub async fn logs_after_seq<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    after_seq: i64,
    since: OffsetDateTime,
    limit: i64,
) -> Result<Vec<StoredLogLine>, DbError> {
    Ok(sqlx::query_as!(
        StoredLogLine,
        r#"SELECT seq, at, container, replica, deployment_id, role, stream, level, line
           FROM log_lines
           WHERE resource_id = $1 AND seq > $2 AND at >= $3
           ORDER BY seq LIMIT $4"#,
        resource,
        after_seq,
        since,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Daily usage of a resource, oldest first.
pub async fn log_usage<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<Vec<(Date, i64, i64, i64)>, DbError> {
    Ok(sqlx::query!(
        "SELECT day, bytes, lines, dropped FROM log_usage WHERE resource_id = $1 ORDER BY day",
        resource
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.day, r.bytes, r.lines, r.dropped))
    .collect())
}

/// Resources with stored logs and their limits (`(resource, bytes,
/// retention override, size override)`).
pub async fn log_resources<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<(Uuid, i64, Option<i32>, Option<i64>)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT u.resource_id, SUM(u.bytes)::BIGINT AS "bytes!", r.log_retention_days, r.log_max_bytes
           FROM log_usage u LEFT JOIN resources r ON r.id = u.resource_id
           GROUP BY u.resource_id, r.log_retention_days, r.log_max_bytes"#
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.resource_id, r.bytes, r.log_retention_days, r.log_max_bytes))
    .collect())
}

/// Deletes a resource's lines before `cutoff` and its usage rows of the
/// days before `cutoff_day`. Returns lines deleted.
pub async fn delete_resource_logs_before(
    conn: &mut PgConnection,
    resource: Uuid,
    cutoff: OffsetDateTime,
    cutoff_day: Date,
) -> Result<u64, DbError> {
    let n = sqlx::query!(
        "DELETE FROM log_lines WHERE resource_id = $1 AND at < $2",
        resource,
        cutoff
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query!(
        "DELETE FROM log_usage WHERE resource_id = $1 AND day < $2",
        resource,
        cutoff_day
    )
    .execute(&mut *conn)
    .await?;
    Ok(n)
}

/// Deletes every stored line of a resource (deleted resources).
pub async fn delete_resource_logs(conn: &mut PgConnection, resource: Uuid) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM log_lines WHERE resource_id = $1", resource)
        .execute(&mut *conn)
        .await?;
    sqlx::query!("DELETE FROM log_usage WHERE resource_id = $1", resource)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Usage rows before `day` (their partitions were dropped).
pub async fn delete_log_usage_before<'e>(e: impl PgExecutor<'e>, day: Date) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM log_usage WHERE day < $1", day)
        .execute(e)
        .await?;
    Ok(())
}

/// Resources with logs that no longer exist or are purged (their logs go).
pub async fn orphaned_log_resources<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT u.resource_id AS "id!" FROM log_usage u
           LEFT JOIN resources r ON r.id = u.resource_id
           WHERE r.id IS NULL"#
    )
    .fetch_all(e)
    .await?)
}

// ------------------------------------------------------------- terminals

/// A terminal session row.
#[derive(Debug, Clone, PartialEq)]
pub struct TerminalSession {
    /// ID.
    pub id: Uuid,
    /// `container` or `host_shell`.
    pub kind: String,
    /// Org (container terminals).
    pub org_id: Option<Uuid>,
    /// Project.
    pub project_id: Option<Uuid>,
    /// Environment.
    pub environment_id: Option<Uuid>,
    /// Resource.
    pub resource_id: Option<Uuid>,
    /// Server.
    pub server_id: Uuid,
    /// Container.
    pub container: Option<String>,
    /// Command.
    pub command: Vec<String>,
    /// User.
    pub user_id: Option<Uuid>,
    /// User label (email).
    pub user_label: String,
    /// Client IP.
    pub ip: Option<String>,
    /// `pending`, `open`, `closed`.
    pub state: String,
    /// Browser session the ticket belongs to.
    pub session_id: Option<Uuid>,
    /// Ticket expiry.
    pub ticket_expires_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Opened.
    pub started_at: Option<OffsetDateTime>,
    /// Last activity.
    pub last_seen_at: OffsetDateTime,
    /// Closed.
    pub ended_at: Option<OffsetDateTime>,
    /// Input bytes.
    pub bytes_in: i64,
    /// Output bytes.
    pub bytes_out: i64,
    /// Exit status.
    pub exit_code: Option<i64>,
    /// Why it closed.
    pub close_reason: Option<String>,
    /// Recorded.
    pub recorded: bool,
}

/// A new terminal session.
#[derive(Debug, Clone)]
pub struct NewTerminalSession<'a> {
    /// ID.
    pub id: Uuid,
    /// Kind.
    pub kind: &'a str,
    /// Org.
    pub org_id: Option<Uuid>,
    /// Project.
    pub project_id: Option<Uuid>,
    /// Environment.
    pub environment_id: Option<Uuid>,
    /// Resource.
    pub resource_id: Option<Uuid>,
    /// Server.
    pub server_id: Uuid,
    /// Container.
    pub container: Option<&'a str>,
    /// Command.
    pub command: &'a [String],
    /// User.
    pub user_id: Option<Uuid>,
    /// Label.
    pub user_label: &'a str,
    /// IP.
    pub ip: Option<std::net::IpAddr>,
    /// User agent.
    pub user_agent: Option<&'a str>,
    /// `pending` or `open`.
    pub state: &'a str,
    /// Ticket hash (host shells).
    pub ticket_hash: Option<&'a [u8]>,
    /// Ticket expiry.
    pub ticket_expires_at: Option<OffsetDateTime>,
    /// Browser session.
    pub session_id: Option<Uuid>,
    /// Recorded.
    pub recorded: bool,
}

/// Inserts a session.
pub async fn insert_terminal_session<'e>(
    e: impl PgExecutor<'e>,
    s: &NewTerminalSession<'_>,
) -> Result<(), DbError> {
    let ip = s.ip.map(|ip| ip.to_canonical().to_string());
    sqlx::query!(
        r#"INSERT INTO terminal_sessions (id, kind, org_id, project_id, environment_id, resource_id,
               server_id, container, command, user_id, user_label, ip, user_agent, state,
               ticket_hash, ticket_expires_at, session_id, recorded,
               started_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::TEXT::INET, $13, $14, $15, $16, $17, $18,
                   CASE WHEN $14 = 'open' THEN now() END)"#,
        s.id,
        s.kind,
        s.org_id,
        s.project_id,
        s.environment_id,
        s.resource_id,
        s.server_id,
        s.container,
        s.command,
        s.user_id,
        s.user_label,
        ip,
        s.user_agent,
        s.state,
        s.ticket_hash,
        s.ticket_expires_at,
        s.session_id,
        s.recorded,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Consumes a pending host-shell ticket: returns the session (now open).
pub async fn redeem_ticket(
    conn: &mut PgConnection,
    hash: &[u8],
    recorded: bool,
) -> Result<Option<TerminalSession>, DbError> {
    let id = sqlx::query_scalar!(
        r#"UPDATE terminal_sessions SET state = 'open', started_at = now(), last_seen_at = now(),
               ticket_hash = NULL, recorded = $2
           WHERE ticket_hash = $1 AND state = 'pending' AND ticket_expires_at > now()
           RETURNING id"#,
        hash,
        recorded,
    )
    .fetch_optional(&mut *conn)
    .await?;
    match id {
        Some(id) => get_terminal_session(conn, id).await,
        None => Ok(None),
    }
}

/// A session by ID.
pub async fn get_terminal_session<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<TerminalSession>, DbError> {
    Ok(sqlx::query_as!(
        TerminalSession,
        r#"SELECT id, kind, org_id, project_id, environment_id, resource_id, server_id, container,
                  command, user_id, user_label, host(ip) AS ip, state, session_id, ticket_expires_at,
                  created_at, started_at, last_seen_at, ended_at, bytes_in, bytes_out, exit_code,
                  close_reason, recorded
           FROM terminal_sessions WHERE id = $1"#,
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Serializes session opens of one user until the transaction ends (the
/// per-user limit is checked and the session inserted under it).
pub async fn lock_user_sessions(conn: &mut PgConnection, user: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify.terminal_sessions:' || $1::TEXT, 0))",
        user.to_string(),
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Open (or pending) sessions of a user, excluding stale ones.
pub async fn open_sessions_of<'e>(e: impl PgExecutor<'e>, user: Uuid) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT COUNT(*) AS "n!" FROM terminal_sessions
           WHERE user_id = $1 AND state <> 'closed' AND last_seen_at > now() - interval '2 minutes'
             AND (state = 'open' OR ticket_expires_at > now())"#,
        user
    )
    .fetch_one(e)
    .await?)
}

/// Records activity (and byte counters) of an open session.
pub async fn touch_terminal_session<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    bytes_in: i64,
    bytes_out: i64,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE terminal_sessions SET last_seen_at = now(), bytes_in = $2, bytes_out = $3
           WHERE id = $1 AND state = 'open'"#,
        id,
        bytes_in,
        bytes_out,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Closes a session. Returns false when it was already closed.
pub async fn close_terminal_session<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    bytes_in: i64,
    bytes_out: i64,
    exit_code: Option<i64>,
    reason: &str,
    recording_purge_after: Option<OffsetDateTime>,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE terminal_sessions SET state = 'closed', ended_at = now(), last_seen_at = now(),
               bytes_in = $2, bytes_out = $3, exit_code = $4, close_reason = $5,
               recording_purge_after = $6, ticket_hash = NULL
           WHERE id = $1 AND state <> 'closed'"#,
        id,
        bytes_in,
        bytes_out,
        exit_code,
        reason,
        recording_purge_after,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Closes sessions whose holder stopped reporting (crashed instance) and
/// expired tickets. Returns the sessions closed.
pub async fn close_stale_terminal_sessions<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<TerminalSession>, DbError> {
    Ok(sqlx::query_as!(
        TerminalSession,
        r#"UPDATE terminal_sessions SET state = 'closed', ended_at = now(),
               close_reason = CASE WHEN state = 'pending' THEN 'ticket expired' ELSE 'lost (no activity report)' END,
               ticket_hash = NULL
           WHERE (state = 'open' AND last_seen_at < now() - interval '3 minutes')
              OR (state = 'pending' AND ticket_expires_at < now())
           RETURNING id, kind, org_id, project_id, environment_id, resource_id, server_id, container,
                  command, user_id, user_label, host(ip) AS ip, state, session_id, ticket_expires_at,
                  created_at, started_at, last_seen_at, ended_at, bytes_in, bytes_out, exit_code,
                  close_reason, recorded"#
    )
    .fetch_all(e)
    .await?)
}

/// Sessions newest first: of an org (`Some`) or host shells (`None`).
pub async fn list_terminal_sessions<'e>(
    e: impl PgExecutor<'e>,
    org: Option<Uuid>,
    resource: Option<Uuid>,
    before: Option<OffsetDateTime>,
    limit: i64,
) -> Result<Vec<TerminalSession>, DbError> {
    Ok(sqlx::query_as!(
        TerminalSession,
        r#"SELECT id, kind, org_id, project_id, environment_id, resource_id, server_id, container,
                  command, user_id, user_label, host(ip) AS ip, state, session_id, ticket_expires_at,
                  created_at, started_at, last_seen_at, ended_at, bytes_in, bytes_out, exit_code,
                  close_reason, recorded
           FROM terminal_sessions
           WHERE state <> 'pending'
             AND (($1::UUID IS NULL AND kind = 'host_shell') OR org_id = $1)
             AND ($2::UUID IS NULL OR resource_id = $2)
             AND ($3::TIMESTAMPTZ IS NULL OR created_at < $3)
           ORDER BY created_at DESC LIMIT $4"#,
        org,
        resource,
        before,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Appends an encrypted recording chunk.
pub async fn append_recording<'e>(
    e: impl PgExecutor<'e>,
    session: Uuid,
    seq: i32,
    ciphertext: &[u8],
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO terminal_recordings (session_id, seq, ciphertext) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
        session,
        seq,
        ciphertext
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Recording chunks in order.
pub async fn recording_chunks<'e>(
    e: impl PgExecutor<'e>,
    session: Uuid,
) -> Result<Vec<(i32, Vec<u8>)>, DbError> {
    Ok(sqlx::query!(
        "SELECT seq, ciphertext FROM terminal_recordings WHERE session_id = $1 ORDER BY seq",
        session
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.seq, r.ciphertext))
    .collect())
}

/// Deletes recordings past their retention. Returns sessions affected.
pub async fn purge_recordings<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"WITH due AS (
               UPDATE terminal_sessions SET recorded = FALSE, recording_purge_after = NULL
               WHERE recorded AND recording_purge_after < now() RETURNING id)
           DELETE FROM terminal_recordings WHERE session_id IN (SELECT id FROM due)"#
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Deletes closed sessions older than `days` (audit entries stay).
pub async fn prune_terminal_sessions<'e>(
    e: impl PgExecutor<'e>,
    days: i32,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"DELETE FROM terminal_sessions WHERE state = 'closed' AND NOT recorded
             AND ended_at < now() - make_interval(days => $1)"#,
        days
    )
    .execute(e)
    .await?
    .rows_affected())
}

// ------------------------------------------------------------- databases

/// Database settings of a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseSettings {
    /// Resource.
    pub resource_id: Uuid,
    /// Engine.
    pub engine: String,
    /// Version (catalogue key).
    pub version: String,
    /// Published on the server's address.
    pub public: bool,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// Records a database's engine.
pub async fn insert_database<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    engine: &str,
    version: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO database_settings (resource_id, engine, version) VALUES ($1, $2, $3)",
        resource,
        engine,
        version
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A database's settings.
pub async fn get_database<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<Option<DatabaseSettings>, DbError> {
    Ok(sqlx::query_as!(
        DatabaseSettings,
        "SELECT resource_id, engine, version, public, created_at, updated_at
         FROM database_settings WHERE resource_id = $1",
        resource
    )
    .fetch_optional(e)
    .await?)
}

/// Databases of an environment.
pub async fn list_databases<'e>(
    e: impl PgExecutor<'e>,
    environment: Uuid,
) -> Result<Vec<DatabaseSettings>, DbError> {
    Ok(sqlx::query_as!(
        DatabaseSettings,
        r#"SELECT d.resource_id, d.engine, d.version, d.public, d.created_at, d.updated_at
           FROM database_settings d JOIN resources r ON r.id = d.resource_id
           WHERE r.environment_id = $1 AND r.deleted_at IS NULL ORDER BY r.slug"#,
        environment
    )
    .fetch_all(e)
    .await?)
}

/// Changes exposure / version.
pub async fn update_database<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    version: &str,
    public: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE database_settings SET version = $2, public = $3, updated_at = now() WHERE resource_id = $1",
        resource,
        version,
        public
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ cron

/// A scheduled job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronJob {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// The app it belongs to.
    pub resource_id: Uuid,
    /// Slug (unique per app).
    pub slug: String,
    /// Name.
    pub name: String,
    /// Cron expression (normalized).
    pub schedule: String,
    /// IANA time zone.
    pub timezone: String,
    /// Program and arguments.
    pub command: Vec<String>,
    /// `forbid`, `allow`, `replace`.
    pub concurrency: String,
    /// Timeout.
    pub timeout_seconds: i32,
    /// Missed-run deadline.
    pub starting_deadline_seconds: i32,
    /// Enabled.
    pub enabled: bool,
    /// Next scheduled slot.
    pub next_run_at: Option<OffsetDateTime>,
    /// Creator.
    pub created_by: Option<Uuid>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// Inserts or updates (by ID) a job.
pub async fn upsert_cron_job<'e>(e: impl PgExecutor<'e>, j: &CronJob) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO cron_jobs (id, org_id, resource_id, slug, name, schedule, timezone, command,
               concurrency, timeout_seconds, starting_deadline_seconds, enabled, next_run_at, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
           ON CONFLICT (id) DO UPDATE SET slug = EXCLUDED.slug, name = EXCLUDED.name,
               schedule = EXCLUDED.schedule, timezone = EXCLUDED.timezone, command = EXCLUDED.command,
               concurrency = EXCLUDED.concurrency, timeout_seconds = EXCLUDED.timeout_seconds,
               starting_deadline_seconds = EXCLUDED.starting_deadline_seconds,
               enabled = EXCLUDED.enabled, next_run_at = EXCLUDED.next_run_at, updated_at = now()"#,
        j.id,
        j.org_id,
        j.resource_id,
        j.slug,
        j.name,
        j.schedule,
        j.timezone,
        &j.command,
        j.concurrency,
        j.timeout_seconds,
        j.starting_deadline_seconds,
        j.enabled,
        j.next_run_at,
        j.created_by,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A job by ID.
pub async fn get_cron_job<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<CronJob>, DbError> {
    Ok(sqlx::query_as!(
        CronJob,
        r#"SELECT id, org_id, resource_id, slug, name, schedule, timezone, command, concurrency,
                  timeout_seconds, starting_deadline_seconds, enabled, next_run_at, created_by,
                  created_at, updated_at
           FROM cron_jobs WHERE id = $1"#,
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Jobs of an app.
pub async fn list_cron_jobs<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<Vec<CronJob>, DbError> {
    Ok(sqlx::query_as!(
        CronJob,
        r#"SELECT id, org_id, resource_id, slug, name, schedule, timezone, command, concurrency,
                  timeout_seconds, starting_deadline_seconds, enabled, next_run_at, created_by,
                  created_at, updated_at
           FROM cron_jobs WHERE resource_id = $1 ORDER BY slug"#,
        resource
    )
    .fetch_all(e)
    .await?)
}

/// Deletes a job (and its history).
pub async fn delete_cron_job<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!("DELETE FROM cron_jobs WHERE id = $1", id)
        .execute(e)
        .await?
        .rows_affected()
        == 1)
}

/// Locks due jobs of live, running apps (scheduler; skips rows locked by
/// another scheduler).
pub async fn lock_due_cron_jobs(
    conn: &mut PgConnection,
    now: OffsetDateTime,
    limit: i64,
) -> Result<Vec<CronJob>, DbError> {
    Ok(sqlx::query_as!(
        CronJob,
        r#"SELECT c.id, c.org_id, c.resource_id, c.slug, c.name, c.schedule, c.timezone, c.command,
                  c.concurrency, c.timeout_seconds, c.starting_deadline_seconds, c.enabled,
                  c.next_run_at, c.created_by, c.created_at, c.updated_at
           FROM cron_jobs c
           WHERE c.enabled AND c.next_run_at <= $1
           ORDER BY c.next_run_at
           LIMIT $2
           FOR UPDATE OF c SKIP LOCKED"#,
        now,
        limit,
    )
    .fetch_all(conn)
    .await?)
}

/// The earliest slot of any enabled job (the scheduler sleeps until then).
pub async fn next_cron_due<'e>(e: impl PgExecutor<'e>) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT min(next_run_at) FROM cron_jobs WHERE enabled")
            .fetch_one(e)
            .await?,
    )
}

/// Sets the next slot.
pub async fn set_next_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    next: Option<OffsetDateTime>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cron_jobs SET next_run_at = $2 WHERE id = $1",
        id,
        next
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A run of a scheduled job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronRun {
    /// ID.
    pub id: Uuid,
    /// Job.
    pub cron_job_id: Uuid,
    /// Slot.
    pub slot_at: OffsetDateTime,
    /// `schedule` or `manual`.
    pub trigger: String,
    /// State.
    pub state: String,
    /// Message.
    pub message: String,
    /// Slots skipped before it.
    pub missed: i32,
    /// Release it ran.
    pub deployment_id: Option<Uuid>,
    /// Image.
    pub image: Option<String>,
    /// Durable job.
    pub job_id: Option<Uuid>,
    /// Agent command (output).
    pub agent_command_id: Option<Uuid>,
    /// Exit status.
    pub exit_code: Option<i64>,
    /// Who asked (manual).
    pub requested_by: Option<Uuid>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
}

/// A new run. Returns false when the slot already has a run.
#[allow(clippy::too_many_arguments)]
pub async fn insert_cron_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    job: Uuid,
    slot: OffsetDateTime,
    trigger: &str,
    state: &str,
    message: &str,
    missed: i32,
    requested_by: Option<Uuid>,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"INSERT INTO cron_runs (id, cron_job_id, slot_at, trigger, state, message, missed, requested_by,
                                  finished_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $5 IN ('skipped') THEN now() END)
           ON CONFLICT (cron_job_id, slot_at) WHERE trigger = 'schedule' DO NOTHING"#,
        id,
        job,
        slot,
        trigger,
        state,
        message,
        missed,
        requested_by,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Records the durable job of a run.
pub async fn set_cron_run_job<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    job: Uuid,
) -> Result<(), DbError> {
    sqlx::query!("UPDATE cron_runs SET job_id = $2 WHERE id = $1", id, job)
        .execute(e)
        .await?;
    Ok(())
}

/// A run by ID.
pub async fn get_cron_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<CronRun>, DbError> {
    Ok(sqlx::query_as!(
        CronRun,
        r#"SELECT id, cron_job_id, slot_at, trigger, state, message, missed, deployment_id, image,
                  job_id, agent_command_id, exit_code, requested_by, created_at, started_at, finished_at
           FROM cron_runs WHERE id = $1"#,
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Runs of a job, newest first.
pub async fn list_cron_runs<'e>(
    e: impl PgExecutor<'e>,
    job: Uuid,
    limit: i64,
) -> Result<Vec<CronRun>, DbError> {
    Ok(sqlx::query_as!(
        CronRun,
        r#"SELECT id, cron_job_id, slot_at, trigger, state, message, missed, deployment_id, image,
                  job_id, agent_command_id, exit_code, requested_by, created_at, started_at, finished_at
           FROM cron_runs WHERE cron_job_id = $1 ORDER BY created_at DESC LIMIT $2"#,
        job,
        limit
    )
    .fetch_all(e)
    .await?)
}

/// Other runs of the job that are queued or running.
pub async fn active_cron_runs<'e>(
    e: impl PgExecutor<'e>,
    job: Uuid,
    except: Uuid,
) -> Result<Vec<CronRun>, DbError> {
    Ok(sqlx::query_as!(
        CronRun,
        r#"SELECT id, cron_job_id, slot_at, trigger, state, message, missed, deployment_id, image,
                  job_id, agent_command_id, exit_code, requested_by, created_at, started_at, finished_at
           FROM cron_runs WHERE cron_job_id = $1 AND id <> $2 AND state = 'running'"#,
        job,
        except
    )
    .fetch_all(e)
    .await?)
}

/// Marks a run started (only from `queued`).
pub async fn start_cron_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    deployment: Uuid,
    image: &str,
    command: Option<Uuid>,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE cron_runs SET state = 'running', started_at = now(), deployment_id = $2, image = $3,
               agent_command_id = $4
           WHERE id = $1 AND state = 'queued'"#,
        id,
        deployment,
        image,
        command,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Records the agent command of a running run.
pub async fn set_cron_run_command<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    command: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cron_runs SET agent_command_id = $2 WHERE id = $1",
        id,
        command
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Finishes a run (only if not finished yet).
pub async fn finish_cron_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    state: &str,
    exit_code: Option<i64>,
    message: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE cron_runs SET state = $2, exit_code = $3, message = $4, finished_at = now(),
               started_at = COALESCE(started_at, now())
           WHERE id = $1 AND state IN ('queued', 'running')"#,
        id,
        state,
        exit_code,
        message,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Keeps the newest `keep` runs of a job.
pub async fn prune_cron_runs<'e>(
    e: impl PgExecutor<'e>,
    job: Uuid,
    keep: i64,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"DELETE FROM cron_runs WHERE cron_job_id = $1 AND state NOT IN ('queued', 'running')
             AND id NOT IN (SELECT id FROM cron_runs WHERE cron_job_id = $1 ORDER BY created_at DESC LIMIT $2)"#,
        job,
        keep,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Runs stuck in `queued`/`running` whose durable job ended (crash
/// recovery).
pub async fn stuck_cron_runs<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT r.id FROM cron_runs r LEFT JOIN jobs j ON j.id = r.job_id
           WHERE r.state IN ('queued', 'running') AND r.created_at < now() - interval '2 minutes'
             AND (j.id IS NULL OR j.state IN ('succeeded', 'failed', 'cancelled', 'dead'))"#
    )
    .fetch_all(e)
    .await?)
}

/// A pool helper used by tests: the JSON of a value column (sanity).
pub async fn ping(pool: &PgPool) -> Result<Value, DbError> {
    Ok(sqlx::query_scalar!(r#"SELECT '{}'::JSONB AS "v!""#)
        .fetch_one(pool)
        .await?)
}

/// Newest sequence number of a resource's stored lines (0 when none).
pub async fn max_log_seq<'e>(e: impl PgExecutor<'e>, resource: Uuid) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT COALESCE(MAX(seq), 0) AS "n!" FROM log_lines WHERE resource_id = $1"#,
        resource
    )
    .fetch_one(e)
    .await?)
}

/// Forgets the payload and result of every volume file command that
/// finished over five minutes ago and still has them (a crash or a dropped
/// request between the command finishing and [`forget_command_data`]).
/// The grace period keeps the sweep from taking a result its API request
/// has not read yet (a request waits at most about 2.5 minutes). Returns
/// how many were cleared.
pub async fn forget_finished_file_commands<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE agent_commands SET payload = ''::BYTEA, result = NULL
           WHERE kind = 'docker_volume_files'
             AND state NOT IN ('pending', 'running')
             AND COALESCE(finished_at, created_at) < now() - interval '5 minutes'
             AND (octet_length(payload) > 0 OR result IS NOT NULL)"#
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Forgets the payload and result of a finished agent command (volume file
/// contents must not linger in `agent_commands`).
pub async fn forget_command_data<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE agent_commands SET payload = ''::BYTEA, result = NULL WHERE id = $1 AND state <> 'pending' AND state <> 'running'",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------- database TLS

/// TLS state of a public database (`database_tls`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseTls {
    /// Resource.
    pub resource_id: Uuid,
    /// `internal` (Kubeify's CA) or `public` (certificate of the linked
    /// domain).
    pub issuer: String,
    /// The public certificate installed.
    pub certificate_id: Option<Uuid>,
    /// Its fingerprint when installed.
    pub certificate_fingerprint: Option<String>,
    /// Material the container serves (snapshot-style fingerprints).
    pub delivered_print: Option<String>,
    /// The deployment that ran when a live reload delivered it.
    pub delivered_deployment_id: Option<Uuid>,
    /// Last time a certificate was stored.
    pub renewed_at: Option<OffsetDateTime>,
    /// `reload`, `redeploy` or `approval`.
    pub last_delivery: Option<String>,
    /// Last delivery attempt.
    pub attempted_at: Option<OffsetDateTime>,
    /// No attempt before (backoff after failures).
    pub next_attempt_at: Option<OffsetDateTime>,
    /// Failures in a row.
    pub failures: i32,
    /// Last failure (no secrets).
    pub last_error: Option<String>,
    /// Why the linked domain's public certificate is not installed yet.
    pub public_pending: Option<String>,
    /// Expiry the last alert was for.
    pub alerted_not_after: Option<OffsetDateTime>,
    /// Threshold (days) of the last alert.
    pub alerted_threshold: Option<i32>,
}

/// A database's TLS state.
pub async fn get_database_tls<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<Option<DatabaseTls>, DbError> {
    Ok(sqlx::query_as!(
        DatabaseTls,
        "SELECT resource_id, issuer, certificate_id, certificate_fingerprint, delivered_print,
                delivered_deployment_id, renewed_at, last_delivery, attempted_at, next_attempt_at,
                failures, last_error, public_pending, alerted_not_after, alerted_threshold
         FROM database_tls WHERE resource_id = $1",
        resource
    )
    .fetch_optional(e)
    .await?)
}

/// A public database (a live resource in a live environment and project)
/// and its domain, if it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicDatabase {
    /// Resource.
    pub resource_id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Its domain's host name.
    pub domain: Option<String>,
}

/// Every public database, oldest first.
pub async fn public_databases<'e>(e: impl PgExecutor<'e>) -> Result<Vec<PublicDatabase>, DbError> {
    Ok(sqlx::query_as!(
        PublicDatabase,
        r#"SELECT d.resource_id AS "resource_id!", r.org_id AS "org_id!",
                  (SELECT dm.hostname FROM domains dm WHERE dm.resource_id = r.id
                   ORDER BY dm.created_at, dm.id LIMIT 1) AS domain
           FROM database_settings d
           JOIN resources r ON r.id = d.resource_id
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           WHERE d.public AND r.deleted_at IS NULL AND en.deleted_at IS NULL
             AND p.deleted_at IS NULL
           ORDER BY d.created_at, d.resource_id"#
    )
    .fetch_all(e)
    .await?)
}

/// Records the certificate a database now stores (`issuer` with the public
/// certificate's ID and fingerprint, or internal).
pub async fn set_database_tls_installed<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    issuer: &str,
    certificate: Option<(Uuid, &str)>,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO database_tls (resource_id, issuer, certificate_id, certificate_fingerprint,
                                   renewed_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (resource_id) DO UPDATE SET issuer = $2, certificate_id = $3,
             certificate_fingerprint = $4, renewed_at = now(), updated_at = now()",
        resource,
        issuer,
        certificate.map(|c| c.0),
        certificate.map(|c| c.1),
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The running container serves `print` (`deployment`: the deployment that
/// ran when a live reload delivered it).
pub async fn set_database_tls_delivered<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    print: &str,
    deployment: Option<Uuid>,
    delivery: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO database_tls (resource_id, delivered_print, delivered_deployment_id,
                                   last_delivery, attempted_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (resource_id) DO UPDATE SET delivered_print = $2,
             delivered_deployment_id = $3, last_delivery = $4, attempted_at = now(),
             next_attempt_at = NULL, failures = 0, last_error = NULL, updated_at = now()",
        resource,
        print,
        deployment,
        delivery,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A delivery was started but completes later (a redeploy, a deployment
/// request awaiting approval): no attempt before `next_attempt_at`.
pub async fn set_database_tls_attempt<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    delivery: &str,
    next_attempt_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO database_tls (resource_id, last_delivery, attempted_at, next_attempt_at)
         VALUES ($1, $2, now(), $3)
         ON CONFLICT (resource_id) DO UPDATE SET last_delivery = $2, attempted_at = now(),
             next_attempt_at = $3, updated_at = now()",
        resource,
        delivery,
        next_attempt_at,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A renewal or delivery failed: counts it and backs off. Returns the
/// failures in a row.
pub async fn set_database_tls_failure<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    error: &str,
    next_attempt_at: OffsetDateTime,
) -> Result<i32, DbError> {
    Ok(sqlx::query_scalar!(
        "INSERT INTO database_tls (resource_id, attempted_at, next_attempt_at, failures,
                                   last_error)
         VALUES ($1, now(), $3, 1, $2)
         ON CONFLICT (resource_id) DO UPDATE SET attempted_at = now(), next_attempt_at = $3,
             failures = database_tls.failures + 1, last_error = $2, updated_at = now()
         RETURNING failures",
        resource,
        error,
        next_attempt_at,
    )
    .fetch_one(e)
    .await?)
}

/// Why the linked domain's public certificate is not installed (`None`:
/// nothing pending). Returns whether it changed.
pub async fn set_database_tls_public_pending<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    pending: Option<&str>,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "INSERT INTO database_tls (resource_id, public_pending) VALUES ($1, $2)
         ON CONFLICT (resource_id) DO UPDATE SET public_pending = $2, updated_at = now()
         WHERE database_tls.public_pending IS DISTINCT FROM $2",
        resource,
        pending,
    )
    .execute(e)
    .await?
    .rows_affected()
        > 0)
}

/// Records an expiry alert once per (expiry, threshold); `false` when it
/// was already raised.
pub async fn record_database_tls_alert<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    not_after: OffsetDateTime,
    threshold: i32,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "INSERT INTO database_tls (resource_id, alerted_not_after, alerted_threshold)
         VALUES ($1, $2, $3)
         ON CONFLICT (resource_id) DO UPDATE SET alerted_not_after = $2,
             alerted_threshold = $3, updated_at = now()
         WHERE database_tls.alerted_not_after IS DISTINCT FROM $2
            OR database_tls.alerted_threshold IS DISTINCT FROM $3",
        resource,
        not_after,
        threshold,
    )
    .execute(e)
    .await?
    .rows_affected()
        > 0)
}

/// Forgets a database's TLS state (public access turned off).
pub async fn delete_database_tls<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM database_tls WHERE resource_id = $1", resource)
        .execute(e)
        .await?;
    Ok(())
}
