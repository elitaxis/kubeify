//! Leader election for singleton work (schedulers, reconcilers, cert
//! renewal, job pruning).
//!
//! Each role is a session-level `pg_try_advisory_lock` held on a **dedicated,
//! non-pooled** connection: the lock lives exactly as long as that session,
//! so an instance loses leadership as soon as Postgres ends the session, and
//! a healthy leader keeps it without renewals.
//!
//! The elector pings its connection every [`LeaderConfig::check_interval`].
//! If a ping fails or times out it steps down immediately (cancelling the
//! current [`Leadership`] token), reconnects and campaigns again.
//!
//! # Failover bound
//!
//! A cleanly stopped or crashed *process* closes its socket, so Postgres
//! releases the lock at once. A crashed or partitioned *host* sends nothing,
//! so the election connection sets server-side session limits (see
//! [`session_settings`]): `idle_session_timeout` of
//! `3 × check_interval + op_timeout` (a live leader is never idle longer
//! than about one `check_interval`), plus TCP keepalives and
//! `tcp_user_timeout` for a session stuck mid-statement. Postgres therefore
//! ends a vanished leader's session — releasing the lock — within that
//! timeout, and a follower takes over at its next attempt: **at most
//! `3 × check_interval + op_timeout + retry_interval`** (25 s with the
//! defaults) instead of the kernel's ~2 h TCP keepalive default.
//!
//! A partitioned leader notices on its next ping (bounded by `op_timeout`),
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

use std::future::Future;
use std::time::Duration;

use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};

use crate::{DbError, LockKey};

/// Election timing.
#[derive(Debug, Clone, Copy)]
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
    options: PgConnectOptions,
    config: LeaderConfig,
}

/// Postgres keeps at most 63 bytes of `application_name` and logs a notice
/// on every connect when it has to cut it (seen in the Phase 10 load test:
/// role names like `host_maintenance` plus a UUID holder are longer).
const MAX_APPLICATION_NAME: usize = 63;

/// `kubeify-leader:<name>:<holder>`, cut to what Postgres keeps.
fn application_name(name: &str, holder: &str) -> String {
    let mut s = format!("kubeify-leader:{name}:{holder}");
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
    /// settings are copied from `pool`, but a separate connection is used.
    #[must_use]
    pub fn new(pool: &PgPool, name: impl Into<String>, holder: impl Into<String>) -> Self {
        let name = name.into();
        let holder = holder.into();
        let key = LockKey::named(&format!("kubeify.leader.{name}"));
        let options = (*pool.connect_options())
            .clone()
            .application_name(&application_name(&name, &holder));
        Self {
            name,
            holder,
            key,
            options,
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

    /// Connect options of the election connection, including the session
    /// limits from [`session_settings`].
    #[must_use]
    pub fn connect_options(&self) -> PgConnectOptions {
        self.options.clone().options(session_settings(&self.config))
    }

    /// Starts campaigning. The task ends (stepping down cleanly and
    /// unlocking) when `shutdown` is cancelled.
    pub fn spawn(self, shutdown: CancellationToken) -> (LeaderHandle, JoinHandle<()>) {
        let (tx, rx) = watch::channel(None);
        let task = tokio::spawn(self.run(tx, shutdown));
        (LeaderHandle { rx }, task)
    }

    async fn run(self, tx: watch::Sender<Option<Leadership>>, shutdown: CancellationToken) {
        let role = self.name.as_str();
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            let mut conn = match self.connect().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(role, error = %e, "leader election: connect failed");
                    if self.pause(&shutdown, self.config.retry_interval).await {
                        break;
                    }
                    continue;
                }
            };

            // Campaign.
            let term = loop {
                match self.try_acquire(&mut conn).await {
                    Ok(Some(term)) => break Some(term),
                    Ok(None) => {
                        if self.pause(&shutdown, self.config.retry_interval).await {
                            close(conn).await;
                            let _ = tx.send(None);
                            return;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(role, error = %e, "leader election: campaign failed");
                        break None;
                    }
                }
            };
            let Some(term) = term else {
                drop(conn);
                if self.pause(&shutdown, self.config.retry_interval).await {
                    break;
                }
                continue;
            };

            let leadership = Leadership {
                term,
                token: CancellationToken::new(),
            };
            tracing::info!(role, term, holder = %self.holder, "acquired leadership");
            let _ = tx.send(Some(leadership.clone()));

            // Hold.
            loop {
                if self.pause(&shutdown, self.config.check_interval).await {
                    leadership.token.cancel();
                    let _ = tx.send(None);
                    let _ = tokio::time::timeout(
                        self.config.op_timeout,
                        sqlx::query_scalar!(
                            r#"SELECT pg_advisory_unlock($1, $2) AS "unlocked!""#,
                            self.key.namespace,
                            self.key.id
                        )
                        .fetch_one(&mut conn),
                    )
                    .await;
                    close(conn).await;
                    tracing::info!(role, term, "stepped down (shutdown)");
                    return;
                }
                let ping = tokio::time::timeout(self.config.op_timeout, conn.ping()).await;
                if !matches!(ping, Ok(Ok(()))) {
                    leadership.token.cancel();
                    let _ = tx.send(None);
                    tracing::warn!(role, term, "lost leadership: connection check failed");
                    break;
                }
            }
            drop(conn);
        }
        let _ = tx.send(None);
    }

    /// Sleeps; returns `true` if shutdown was requested.
    async fn pause(&self, shutdown: &CancellationToken, d: Duration) -> bool {
        tokio::select! {
            () = shutdown.cancelled() => true,
            () = tokio::time::sleep(d) => false,
        }
    }

    async fn connect(&self) -> Result<PgConnection, DbError> {
        match tokio::time::timeout(
            self.config.op_timeout,
            PgConnection::connect_with(&self.connect_options()),
        )
        .await
        {
            Ok(r) => Ok(r?),
            Err(_) => Err(DbError::Sqlx(sqlx::Error::PoolTimedOut)),
        }
    }

    /// Tries the lock once; on success bumps and returns the fencing term.
    async fn try_acquire(&self, conn: &mut PgConnection) -> Result<Option<i64>, DbError> {
        let attempt = async {
            let got = sqlx::query_scalar!(
                r#"SELECT pg_try_advisory_lock($1, $2) AS "locked!""#,
                self.key.namespace,
                self.key.id
            )
            .fetch_one(&mut *conn)
            .await?;
            if !got {
                return Ok::<_, DbError>(None);
            }
            let term = sqlx::query_scalar!(
                r#"INSERT INTO leader_terms (name, term, holder) VALUES ($1, 1, $2)
                   ON CONFLICT (name) DO UPDATE
                   SET term = leader_terms.term + 1, holder = EXCLUDED.holder, acquired_at = now()
                   RETURNING term"#,
                self.name,
                self.holder,
            )
            .fetch_one(&mut *conn)
            .await?;
            Ok(Some(term))
        };
        match tokio::time::timeout(self.config.op_timeout, attempt).await {
            Ok(r) => r,
            Err(_) => Err(DbError::Sqlx(sqlx::Error::PoolTimedOut)),
        }
    }
}

/// Server-side settings of the election connection, so Postgres ends the
/// session (releasing the lock) soon after the leader's host vanishes. See
/// the module docs for the resulting failover bound.
#[must_use]
pub fn session_settings(config: &LeaderConfig) -> Vec<(&'static str, String)> {
    let idle = idle_session_timeout(config);
    let keepalive_secs = config.check_interval.as_secs().clamp(1, 60);
    vec![
        // PG 14+. A live leader pings every `check_interval`.
        ("idle_session_timeout", format!("{}ms", idle.as_millis())),
        // Dead-peer detection while a statement is in flight.
        ("tcp_keepalives_idle", keepalive_secs.to_string()),
        ("tcp_keepalives_interval", keepalive_secs.to_string()),
        ("tcp_keepalives_count", "3".to_owned()),
        ("tcp_user_timeout", format!("{}", idle.as_millis())),
    ]
}

/// `3 × check_interval + op_timeout`, at least one second.
fn idle_session_timeout(config: &LeaderConfig) -> Duration {
    (config.check_interval.saturating_mul(3))
        .saturating_add(config.op_timeout)
        .max(Duration::from_secs(1))
}

async fn close(conn: PgConnection) {
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.close()).await;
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
        let n = application_name("host_maintenance", "01a23f70-c7f5-71a8-987d-0591ac434998");
        assert_eq!(n.len(), MAX_APPLICATION_NAME);
        assert!(n.starts_with("kubeify-leader:host_maintenance:01a23f70"));
        assert_eq!(application_name("agents", "x"), "kubeify-leader:agents:x");
    }

    #[test]
    fn session_limits_track_the_ping_interval() {
        let s = session_settings(&LeaderConfig::default());
        let get = |k: &str| s.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        // 3 × 5 s + 5 s.
        assert_eq!(get("idle_session_timeout"), Some("20000ms"));
        assert_eq!(get("tcp_user_timeout"), Some("20000"));
        assert_eq!(get("tcp_keepalives_idle"), Some("5"));
        assert_eq!(get("tcp_keepalives_count"), Some("3"));

        let fast = LeaderConfig {
            retry_interval: Duration::from_millis(10),
            check_interval: Duration::from_millis(10),
            op_timeout: Duration::from_millis(10),
        };
        let s = session_settings(&fast);
        assert_eq!(s[0], ("idle_session_timeout", "1000ms".to_owned()));
        assert_eq!(s[1], ("tcp_keepalives_idle", "1".to_owned()));
    }
}
