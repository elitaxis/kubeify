//! Leader election for singleton work (schedulers, reconcilers, cert
//! renewal, job pruning).
//!
//! Each role is a session-level `pg_try_advisory_lock`. All roles of one
//! instance (one `holder`) share a **single dedicated, non-pooled
//! connection**, the *leader session*: every lock the instance holds lives
//! exactly as long as that session, so an instance loses leadership as soon
//! as Postgres ends the session, and a healthy leader keeps it without
//! renewals. Roles are still independent: each is its own lock, so in HA
//! every instance may win a different subset of them, and one role steps
//! down (`pg_advisory_unlock`) without touching the others.
//!
//! The session runs one statement per tick: while some role is not held it
//! campaigns for all of them at once (`pg_try_advisory_lock` per role and
//! the fencing-term bump of every role won, in one statement), which also
//! proves the connection alive; otherwise it pings. Ticks come every
//! [`LeaderConfig::retry_interval`] while a role is unheld and every
//! [`LeaderConfig::check_interval`] while any is held (the shorter when
//! both).
//!
//! A campaign that Postgres *rejects* — it runs into the session's
//! `statement_timeout` (set below `op_timeout`, e.g. stuck behind a row lock
//! on `leader_terms`) or fails with any other server error — rolls back its
//! term bumps but not the session-level locks it already took, so the
//! session releases those (only locks of roles it does not hold) and keeps
//! going: roles it already held are unaffected. Only when the connection
//! itself is in doubt — a ping fails, an I/O or protocol error, a
//! client-side timeout (the server's state is then unknown), or the cleanup
//! after a rejected campaign fails — does **every** role the session held
//! step down at once (cancelling each current [`Leadership`] token); the
//! session reconnects and campaigns again.
//!
//! # Failover bound
//!
//! A cleanly stopped or crashed *process* closes its socket, so Postgres
//! releases the locks at once. A crashed or partitioned *host* sends
//! nothing, so the session sets server-side limits (see
//! [`session_settings`]): `idle_session_timeout` of
//! `3 × max(check_interval, retry_interval) + op_timeout` (a live session
//! is never idle longer than about one of those intervals — a pure follower
//! only runs a statement every `retry_interval`), plus TCP keepalives and
//! `tcp_user_timeout` for a session stuck mid-statement. Postgres therefore
//! ends a vanished leader's session — releasing its locks — within that
//! timeout, and a follower takes over at its next attempt: **at most
//! `3 × max(check_interval, retry_interval) + op_timeout + retry_interval`**
//! (25 s with the defaults) instead of the kernel's ~2 h TCP keepalive
//! default.
//!
//! A partitioned leader notices on its next tick (bounded by `op_timeout`),
//! so singleton work must tolerate a brief overlap: make it idempotent,
//! and/or use [`Leadership::term`] as a fencing token (it increases on every
//! acquisition and is recorded in `leader_terms`).
//!
//! ```ignore
//! let (handle, task) = LeaderElection::new(&pool, "scheduler", instance_id.to_string())
//!     .spawn(shutdown.clone());
//! kubeify_db::leader::run_singleton(handle, shutdown, |leadership| async move {
//!     scheduler_loop(leadership.token()).await
//! })
//! .await;
//! ```
//!
//! Elections are matched to a session by holder, database and
//! [`LeaderConfig`]: every [`LeaderElection`] of the process with the same
//! three shares one (started by the first, closed after the last stops).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};

use crate::{DbError, LockKey};

/// Election timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeaderConfig {
    /// How often a follower retries the lock.
    pub retry_interval: Duration,
    /// How often the leader verifies its connection.
    pub check_interval: Duration,
    /// Timeout for connecting, lock attempts and pings.
    pub op_timeout: Duration,
}

impl Default for LeaderConfig {
    fn default() -> Self {
        Self {
            retry_interval: Duration::from_secs(5),
            check_interval: Duration::from_secs(5),
            op_timeout: Duration::from_secs(5),
        }
    }
}

/// One continuous period of leadership.
#[derive(Debug, Clone)]
pub struct Leadership {
    term: i64,
    token: CancellationToken,
}

impl Leadership {
    /// Fencing term; strictly increases each time any instance acquires the role.
    #[must_use]
    pub fn term(&self) -> i64 {
        self.term
    }

    /// Token cancelled when this leadership ends. Pass to singleton tasks.
    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    /// Resolves when leadership is lost (or the elector stops).
    pub fn lost(&self) -> WaitForCancellationFuture<'_> {
        self.token.cancelled()
    }

    /// Whether leadership has ended.
    #[must_use]
    pub fn is_lost(&self) -> bool {
        self.token.is_cancelled()
    }
}

/// Observes an election. Cheap to clone.
#[derive(Debug, Clone)]
pub struct LeaderHandle {
    rx: watch::Receiver<Option<Leadership>>,
}

impl LeaderHandle {
    /// Current leadership, if this instance leads.
    #[must_use]
    pub fn current(&self) -> Option<Leadership> {
        self.rx.borrow().clone()
    }

    /// Whether this instance currently leads.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.rx.borrow().as_ref().is_some_and(|l| !l.is_lost())
    }

    /// Waits until this instance leads. Returns `None` once the elector has
    /// stopped.
    pub async fn acquired(&mut self) -> Option<Leadership> {
        loop {
            if let Some(l) = self.rx.borrow_and_update().as_ref()
                && !l.is_lost()
            {
                return Some(l.clone());
            }
            if self.rx.changed().await.is_err() {
                return None;
            }
        }
    }
}

/// Campaigns for one named role.
#[derive(Debug, Clone)]
pub struct LeaderElection {
    name: String,
    holder: String,
    key: LockKey,
    /// The pool's connect options (no leader settings yet).
    base: PgConnectOptions,
    config: LeaderConfig,
}

/// Postgres keeps at most 63 bytes of `application_name` and logs a notice
/// on every connect when it has to cut it (seen in the Phase 10 load test).
const MAX_APPLICATION_NAME: usize = 63;

/// `kubeify-leader:<holder>`, cut to what Postgres keeps.
fn application_name(holder: &str) -> String {
    let mut s = format!("kubeify-leader:{holder}");
    if s.len() > MAX_APPLICATION_NAME {
        let mut end = MAX_APPLICATION_NAME;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

impl LeaderElection {
    /// Elects a leader for `name` (e.g. `"scheduler"`). `holder` identifies
    /// this instance in `leader_terms` and `pg_stat_activity`. Connection
    /// settings are copied from `pool`, but the instance's leader session
    /// (shared by its roles) is a separate connection.
    #[must_use]
    pub fn new(pool: &PgPool, name: impl Into<String>, holder: impl Into<String>) -> Self {
        let name = name.into();
        let key = LockKey::named(&format!("kubeify.leader.{name}"));
        Self {
            name,
            holder: holder.into(),
            key,
            base: (*pool.connect_options()).clone(),
            config: LeaderConfig::default(),
        }
    }

    /// Overrides timing.
    #[must_use]
    pub fn with_config(mut self, config: LeaderConfig) -> Self {
        self.config = config;
        self
    }

    /// The advisory lock key used for this role.
    #[must_use]
    pub fn lock_key(&self) -> LockKey {
        self.key
    }

    /// Connect options of the leader session, including the session limits
    /// from [`session_settings`].
    #[must_use]
    pub fn connect_options(&self) -> PgConnectOptions {
        self.base
            .clone()
            .application_name(&application_name(&self.holder))
            .options(session_settings(&self.config))
    }

    /// Starts campaigning. The task ends (stepping down cleanly and
    /// unlocking) when `shutdown` is cancelled.
    pub fn spawn(self, shutdown: CancellationToken) -> (LeaderHandle, JoinHandle<()>) {
        let (tx, rx) = watch::channel(None);
        let task = tokio::spawn(self.run(Arc::new(tx), shutdown));
        (LeaderHandle { rx }, task)
    }

    async fn run(self, tx: Arc<watch::Sender<Option<Leadership>>>, shutdown: CancellationToken) {
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            let session = Session::of(&self);
            let registration = session.register(&self, tx.clone());
            tokio::select! {
                () = shutdown.cancelled() => {
                    registration.step_down().await;
                    break;
                }
                // The session task ended under us (its runtime shut down):
                // campaign on a fresh one.
                () = session.ended() => {
                    drop(registration);
                    tokio::select! {
                        () = shutdown.cancelled() => break,
                        () = tokio::time::sleep(self.config.retry_interval) => {}
                    }
                }
            }
        }
        tx.send_replace(None);
    }
}

/// Server-side settings of the leader session, so Postgres ends the session
/// (releasing the locks) soon after the leader's host vanishes. See the
/// module docs for the resulting failover bound.
#[must_use]
pub fn session_settings(config: &LeaderConfig) -> Vec<(&'static str, String)> {
    let idle = idle_session_timeout(config);
    let keepalive_secs = config.check_interval.as_secs().clamp(1, 60);
    vec![
        // PG 14+. A live session runs a statement every `check_interval`
        // (leading) or `retry_interval` (campaigning).
        ("idle_session_timeout", format!("{}ms", idle.as_millis())),
        // A slow statement errors on the server before the client gives up
        // on it, so the session stays usable (see the module docs).
        (
            "statement_timeout",
            format!("{}ms", statement_timeout(config).as_millis()),
        ),
        // Dead-peer detection while a statement is in flight.
        ("tcp_keepalives_idle", keepalive_secs.to_string()),
        ("tcp_keepalives_interval", keepalive_secs.to_string()),
        ("tcp_keepalives_count", "3".to_owned()),
        ("tcp_user_timeout", format!("{}", idle.as_millis())),
    ]
}

/// `3 × max(check_interval, retry_interval) + op_timeout`, at least one
/// second.
fn idle_session_timeout(config: &LeaderConfig) -> Duration {
    config
        .check_interval
        .max(config.retry_interval)
        .saturating_mul(3)
        .saturating_add(config.op_timeout)
        .max(Duration::from_secs(1))
}

/// `¾ × op_timeout` (at least 1 ms): server-side limit per statement, so a
/// slow campaign fails cleanly before the client-side `op_timeout` would
/// leave the session in an unknown state.
fn statement_timeout(config: &LeaderConfig) -> Duration {
    (config.op_timeout.saturating_mul(3) / 4).max(Duration::from_millis(1))
}

/// Why a campaign failed.
#[derive(Debug, thiserror::Error)]
enum CampaignError {
    /// Postgres rejected the statement (e.g. `statement_timeout`); the
    /// session is still usable.
    #[error("campaign rejected: {0}")]
    Rejected(sqlx::Error),
    /// The connection is in doubt.
    #[error("{0}")]
    Session(DbError),
}

async fn close(conn: PgConnection) {
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.close()).await;
}

// ---------------------------------------------------------------------------
// The shared leader session.

/// Which elections share a session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    holder: String,
    host: String,
    port: u16,
    socket: Option<std::path::PathBuf>,
    database: Option<String>,
    username: String,
    config: LeaderConfig,
}

impl SessionKey {
    fn of(e: &LeaderElection) -> Self {
        Self {
            holder: e.holder.clone(),
            host: e.base.get_host().to_owned(),
            port: e.base.get_port(),
            socket: e.base.get_socket().cloned(),
            database: e.base.get_database().map(str::to_owned),
            username: e.base.get_username().to_owned(),
            config: e.config,
        }
    }
}

static SESSIONS: LazyLock<Mutex<HashMap<SessionKey, Weak<Session>>>> =
    LazyLock::new(Mutex::default);
static NEXT_ROLE: AtomicU64 = AtomicU64::new(1);

enum Cmd {
    Register(Role),
    /// Step down (if leading), forget the role, then ack.
    StepDown {
        id: u64,
        ack: oneshot::Sender<()>,
    },
}

/// Handle on a session task; role tasks hold it, the registry a `Weak`.
#[derive(Debug)]
struct Session {
    cmds: mpsc::UnboundedSender<Cmd>,
    /// Cancelled when the session task ends.
    ended: CancellationToken,
}

impl Session {
    /// The running session for `e`'s holder, database and timing; started
    /// on the current runtime if there is none.
    fn of(e: &LeaderElection) -> Arc<Self> {
        let key = SessionKey::of(e);
        let mut sessions = SESSIONS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(s) = sessions.get(&key).and_then(Weak::upgrade)
            && !s.ended.is_cancelled()
        {
            return s;
        }
        sessions.retain(|_, w| w.strong_count() > 0);
        let (tx, rx) = mpsc::unbounded_channel();
        let ended = CancellationToken::new();
        let session = Arc::new(Self {
            cmds: tx,
            ended: ended.clone(),
        });
        let actor = Actor {
            holder: e.holder.clone(),
            options: e.connect_options(),
            config: e.config,
            conn: None,
            roles: Vec::new(),
            ended,
        };
        tokio::spawn(actor.run(rx));
        sessions.insert(key, Arc::downgrade(&session));
        session
    }

    fn register(
        self: &Arc<Self>,
        e: &LeaderElection,
        tx: Arc<watch::Sender<Option<Leadership>>>,
    ) -> Registration {
        let id = NEXT_ROLE.fetch_add(1, Ordering::Relaxed);
        let _ = self.cmds.send(Cmd::Register(Role {
            id,
            name: e.name.clone(),
            key: e.key,
            tx,
            held: None,
        }));
        Registration {
            id,
            session: Some(self.clone()),
        }
    }

    fn ended(&self) -> WaitForCancellationFuture<'_> {
        self.ended.cancelled()
    }
}

/// A role registered with a session. Dropping it (e.g. the role task was
/// aborted) steps the role down too, without waiting.
struct Registration {
    id: u64,
    session: Option<Arc<Session>>,
}

impl Registration {
    /// Steps down and waits until the lock is released.
    async fn step_down(mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        let (ack, done) = oneshot::channel();
        if session
            .cmds
            .send(Cmd::StepDown { id: self.id, ack })
            .is_ok()
        {
            let _ = done.await;
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            let (ack, _) = oneshot::channel();
            let _ = session.cmds.send(Cmd::StepDown { id: self.id, ack });
        }
    }
}

struct Role {
    id: u64,
    name: String,
    key: LockKey,
    tx: Arc<watch::Sender<Option<Leadership>>>,
    held: Option<Leadership>,
}

impl Role {
    /// Ends the current leadership, if any; `true` if there was one.
    fn lose(&mut self) -> Option<Leadership> {
        let l = self.held.take()?;
        l.token.cancel();
        self.tx.send_replace(None);
        Some(l)
    }
}

/// Owns the leader session connection and every role's state.
struct Actor {
    holder: String,
    options: PgConnectOptions,
    config: LeaderConfig,
    conn: Option<PgConnection>,
    roles: Vec<Role>,
    ended: CancellationToken,
}

impl Actor {
    async fn run(mut self, mut cmds: mpsc::UnboundedReceiver<Cmd>) {
        let mut due = Instant::now();
        loop {
            tokio::select! {
                biased;
                cmd = cmds.recv() => match cmd {
                    // Every role task is gone.
                    None => break,
                    Some(Cmd::Register(role)) => {
                        self.roles.push(role);
                        // Campaign for it right away.
                        due = Instant::now();
                    }
                    Some(Cmd::StepDown { id, ack }) => {
                        self.step_down(id).await;
                        let _ = ack.send(());
                    }
                },
                () = tokio::time::sleep_until(due) => due = self.tick().await,
            }
        }
        if let Some(conn) = self.conn.take() {
            close(conn).await;
        }
    }

    /// One campaign or ping. Returns when the next is due.
    async fn tick(&mut self) -> Instant {
        let now = Instant::now();
        if self.roles.is_empty() {
            if let Some(conn) = self.conn.take() {
                close(conn).await;
            }
            return now + self.config.retry_interval;
        }
        if self.conn.is_none() {
            match self.connect().await {
                Ok(c) => self.conn = Some(c),
                Err(e) => {
                    tracing::warn!(holder = %self.holder, error = %e, "leader election: connect failed");
                    return now + self.config.retry_interval;
                }
            }
        }
        let candidates = self.candidates();
        let Some(conn) = self.conn.as_mut() else {
            return now + self.config.retry_interval;
        };
        if candidates.is_empty() {
            let ping = tokio::time::timeout(self.config.op_timeout, conn.ping()).await;
            if !matches!(ping, Ok(Ok(()))) {
                self.lose_all("connection check failed");
                // Reconnect and campaign right away.
                return Instant::now();
            }
            return now + self.config.check_interval;
        }
        match self.campaign(&candidates).await {
            Ok(won) => {
                for (idx, term) in won {
                    let role = &mut self.roles[idx];
                    let leadership = Leadership {
                        term,
                        token: CancellationToken::new(),
                    };
                    tracing::info!(role = %role.name, term, holder = %self.holder, "acquired leadership");
                    role.held = Some(leadership.clone());
                    role.tx.send_replace(Some(leadership));
                }
            }
            Err(CampaignError::Rejected(e)) => {
                // Roles already held are unaffected; only locks this failed
                // statement may have taken (for candidates) are released.
                tracing::warn!(holder = %self.holder, error = %e, "leader election: campaign rejected");
                if let Err(e) = self.release_candidates(&candidates).await {
                    tracing::warn!(holder = %self.holder, error = %e, "leader election: releasing unwon locks failed");
                    self.lose_all("campaign cleanup failed");
                }
                return now + self.config.retry_interval;
            }
            Err(CampaignError::Session(e)) => {
                tracing::warn!(holder = %self.holder, error = %e, "leader election: campaign failed");
                self.lose_all("campaign failed");
                return now + self.config.retry_interval;
            }
        }
        let leading = self.roles.iter().any(|r| r.held.is_some());
        let campaigning = !self.candidates().is_empty();
        now + match (leading, campaigning) {
            (true, true) => self.config.check_interval.min(self.config.retry_interval),
            (true, false) => self.config.check_interval,
            (false, _) => self.config.retry_interval,
        }
    }

    /// Indexes of the roles to campaign for: unheld, one per lock, and not
    /// a lock this session already holds for another registration (advisory
    /// locks are re-entrant within a session).
    fn candidates(&self) -> Vec<usize> {
        let held: HashSet<LockKey> = self
            .roles
            .iter()
            .filter(|r| r.held.is_some())
            .map(|r| r.key)
            .collect();
        let mut seen = HashSet::new();
        self.roles
            .iter()
            .enumerate()
            .filter(|(_, r)| r.held.is_none() && !held.contains(&r.key) && seen.insert(r.key))
            .map(|(i, _)| i)
            .collect()
    }

    /// Tries every candidate's lock and bumps the term of each one won, in
    /// one statement. Returns `(role index, term)` of the roles won.
    async fn campaign(&mut self, candidates: &[usize]) -> Result<Vec<(usize, i64)>, CampaignError> {
        let conn = self
            .conn
            .as_mut()
            .ok_or(CampaignError::Session(DbError::Sqlx(
                sqlx::Error::PoolTimedOut,
            )))?;
        let names: Vec<String> = candidates
            .iter()
            .map(|&i| self.roles[i].name.clone())
            .collect();
        let namespaces: Vec<i32> = candidates
            .iter()
            .map(|&i| self.roles[i].key.namespace)
            .collect();
        let ids: Vec<i32> = candidates.iter().map(|&i| self.roles[i].key.id).collect();
        // A role's term only moves when its lock was won in this statement.
        // Should the statement fail after taking a lock, the caller releases
        // it (`release_candidates`) or drops the connection.
        let attempt = sqlx::query!(
            r#"WITH won AS (
                   SELECT c.name FROM unnest($1::text[], $2::int4[], $3::int4[]) AS c(name, namespace, id)
                   WHERE pg_try_advisory_lock(c.namespace, c.id)
               )
               INSERT INTO leader_terms (name, term, holder)
               SELECT name, 1, $4 FROM won
               ON CONFLICT (name) DO UPDATE
               SET term = leader_terms.term + 1, holder = EXCLUDED.holder, acquired_at = now()
               RETURNING name AS "name!", term AS "term!""#,
            &names,
            &namespaces,
            &ids,
            self.holder,
        )
        .fetch_all(&mut *conn);
        let rows = match tokio::time::timeout(self.config.op_timeout, attempt).await {
            Ok(Ok(rows)) => rows,
            // The server ended the statement (and its transaction) cleanly.
            Ok(Err(e @ sqlx::Error::Database(_))) => return Err(CampaignError::Rejected(e)),
            Ok(Err(e)) => return Err(CampaignError::Session(e.into())),
            Err(_) => {
                return Err(CampaignError::Session(DbError::Sqlx(
                    sqlx::Error::PoolTimedOut,
                )));
            }
        };
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let pos = names.iter().position(|n| *n == row.name)?;
                Some((candidates[pos], row.term))
            })
            .collect())
    }

    /// After a rejected campaign: unlocks every candidate's lock this
    /// session holds. No role holds a candidate's lock (see
    /// [`Self::candidates`]), so any such lock was taken by the failed
    /// statement, whose term bump rolled back; releasing it keeps "lock
    /// held ⇔ term bumped" and the lock's re-entrancy count at zero.
    async fn release_candidates(&mut self, candidates: &[usize]) -> Result<(), DbError> {
        let conn = self
            .conn
            .as_mut()
            .ok_or(DbError::Sqlx(sqlx::Error::PoolTimedOut))?;
        let namespaces: Vec<i32> = candidates
            .iter()
            .map(|&i| self.roles[i].key.namespace)
            .collect();
        let ids: Vec<i32> = candidates.iter().map(|&i| self.roles[i].key.id).collect();
        // A two-int4 advisory key shows in pg_locks as classid/objid with
        // objsubid 2. Only locks actually held are unlocked (no warnings).
        // Repeated in case a lock was somehow taken more than once.
        for _ in 0..4 {
            let release = sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FILTER (WHERE pg_advisory_unlock(c.namespace, c.id))
                 FROM unnest($1::int4[], $2::int4[]) AS c(namespace, id)
                 WHERE EXISTS (
                     SELECT 1 FROM pg_locks l
                     WHERE l.locktype = 'advisory' AND l.pid = pg_backend_pid()
                       AND l.granted AND l.objsubid = 2
                       AND l.classid = c.namespace::oid AND l.objid = c.id::oid
                 )",
            )
            .bind(&namespaces)
            .bind(&ids)
            .fetch_one(&mut *conn);
            let released = match tokio::time::timeout(self.config.op_timeout, release).await {
                Ok(r) => r?,
                Err(_) => return Err(DbError::Sqlx(sqlx::Error::PoolTimedOut)),
            };
            if released == 0 {
                return Ok(());
            }
            tracing::info!(holder = %self.holder, released, "released locks of a rejected campaign");
        }
        Err(DbError::Config(
            "advisory locks of a rejected campaign kept re-appearing".to_owned(),
        ))
    }

    /// The session is gone (or suspect): every role it held steps down, and
    /// the connection is dropped (releasing anything still locked).
    fn lose_all(&mut self, why: &str) {
        self.conn = None;
        for role in &mut self.roles {
            if let Some(l) = role.lose() {
                tracing::warn!(role = %role.name, term = l.term, "lost leadership: {why}");
            }
        }
    }

    async fn step_down(&mut self, id: u64) {
        let Some(pos) = self.roles.iter().position(|r| r.id == id) else {
            return;
        };
        let mut role = self.roles.remove(pos);
        let Some(l) = role.lose() else {
            return;
        };
        let unlocked = match self.conn.as_mut() {
            Some(conn) => matches!(
                tokio::time::timeout(
                    self.config.op_timeout,
                    sqlx::query_scalar!(
                        r#"SELECT pg_advisory_unlock($1, $2) AS "unlocked!""#,
                        role.key.namespace,
                        role.key.id
                    )
                    .fetch_one(&mut *conn),
                )
                .await,
                Ok(Ok(true))
            ),
            None => true,
        };
        if !unlocked {
            // Unsure whether the lock is still held: drop the session.
            self.lose_all("unlock failed");
        }
        tracing::info!(role = %role.name, term = l.term, "stepped down (shutdown)");
    }

    async fn connect(&self) -> Result<PgConnection, DbError> {
        match tokio::time::timeout(
            self.config.op_timeout,
            PgConnection::connect_with(&self.options),
        )
        .await
        {
            Ok(r) => Ok(r?),
            Err(_) => Err(DbError::Sqlx(sqlx::Error::PoolTimedOut)),
        }
    }
}

impl Drop for Actor {
    fn drop(&mut self) {
        // However the task ends (also when its runtime shuts down), nobody
        // may keep believing they lead.
        for role in &mut self.roles {
            role.lose();
        }
        self.ended.cancel();
    }
}

/// Runs `task` whenever this instance leads, until `shutdown`.
///
/// `task` receives the [`Leadership`] and must stop promptly once
/// [`Leadership::lost`] resolves; it is also dropped at that point. If it
/// returns early while still leading, it is not restarted until leadership is
/// lost and re-acquired.
pub async fn run_singleton<F, Fut>(
    mut handle: LeaderHandle,
    shutdown: CancellationToken,
    mut task: F,
) where
    F: FnMut(Leadership) -> Fut,
    Fut: Future<Output = ()>,
{
    loop {
        let leadership = tokio::select! {
            () = shutdown.cancelled() => return,
            l = handle.acquired() => match l {
                Some(l) => l,
                None => return,
            },
        };
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = leadership.lost() => {}
            () = task(leadership.clone()) => {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = leadership.lost() => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_name_fits_postgres() {
        let n = application_name("01a23f70-c7f5-71a8-987d-0591ac434998-and-a-long-suffix");
        assert_eq!(n.len(), MAX_APPLICATION_NAME);
        assert!(n.starts_with("kubeify-leader:01a23f70"));
        assert_eq!(application_name("x"), "kubeify-leader:x");
    }

    #[test]
    fn session_limits_track_the_ping_interval() {
        let s = session_settings(&LeaderConfig::default());
        let get = |k: &str| s.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        // 3 × 5 s + 5 s.
        assert_eq!(get("idle_session_timeout"), Some("20000ms"));
        // ¾ × 5 s.
        assert_eq!(get("statement_timeout"), Some("3750ms"));
        assert_eq!(get("tcp_user_timeout"), Some("20000"));
        assert_eq!(get("tcp_keepalives_idle"), Some("5"));
        assert_eq!(get("tcp_keepalives_count"), Some("3"));

        let fast = LeaderConfig {
            retry_interval: Duration::from_millis(10),
            check_interval: Duration::from_millis(10),
            op_timeout: Duration::from_millis(10),
        };
        let s = session_settings(&fast);
        let get = |k: &str| s.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone());
        assert_eq!(get("idle_session_timeout").as_deref(), Some("1000ms"));
        assert_eq!(get("tcp_keepalives_idle").as_deref(), Some("1"));
        assert_eq!(get("statement_timeout").as_deref(), Some("7ms"));

        // A pure follower only runs a statement every `retry_interval`: the
        // idle limit must cover that too.
        let slow_retry = LeaderConfig {
            retry_interval: Duration::from_secs(30),
            check_interval: Duration::from_secs(5),
            op_timeout: Duration::from_secs(5),
        };
        let s = session_settings(&slow_retry);
        let get = |k: &str| s.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone());
        assert_eq!(get("idle_session_timeout").as_deref(), Some("95000ms"));
    }
}
