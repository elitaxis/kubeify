//! Connection pool construction.
//!
//! Configuration is passed in explicitly; this crate never reads environment
//! variables or config files.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::DbError;

/// Pool settings.
#[derive(Clone)]
pub struct DbConfig {
    /// `postgres://user:pass@host:port/db?sslmode=...` (treated as a secret).
    pub url: String,
    /// Upper bound of pooled connections.
    pub max_connections: u32,
    /// Connections kept open while idle.
    pub min_connections: u32,
    /// How long `acquire` waits for a free connection.
    pub acquire_timeout: Duration,
    /// Close connections idle for longer than this.
    pub idle_timeout: Option<Duration>,
    /// Recycle connections older than this.
    pub max_lifetime: Option<Duration>,
    /// Server-side `statement_timeout` for every pooled connection.
    pub statement_timeout: Option<Duration>,
    /// Reported in `pg_stat_activity.application_name`.
    pub application_name: String,
}

impl DbConfig {
    /// Config with sensible defaults for the given URL.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            max_connections: 20,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(10),
            // Idle connections beyond `min_connections` close after ten
            // minutes; long-lived ones are recycled every four hours (not
            // every half hour: each reconnect costs a backend start-up).
            idle_timeout: Some(Duration::from_secs(600)),
            max_lifetime: Some(Duration::from_secs(4 * 3600)),
            statement_timeout: None,
            application_name: "kubeify".to_owned(),
        }
    }

    /// Parses the URL into connect options with the configured extras.
    pub fn connect_options(&self) -> Result<PgConnectOptions, DbError> {
        let mut opts = PgConnectOptions::from_str(&self.url)
            .map_err(|e| DbError::Config(format!("invalid database URL: {e}")))?
            .application_name(&self.application_name);
        if let Some(t) = self.statement_timeout {
            opts = opts.options([("statement_timeout", format!("{}ms", t.as_millis()))]);
        }
        Ok(opts)
    }

    fn pool_options(&self) -> Result<PgPoolOptions, DbError> {
        if self.max_connections == 0 || self.min_connections > self.max_connections {
            return Err(DbError::Config(
                "max_connections must be >= 1 and >= min_connections".to_owned(),
            ));
        }
        Ok(PgPoolOptions::new()
            .max_connections(self.max_connections)
            .min_connections(self.min_connections)
            .acquire_timeout(self.acquire_timeout)
            .idle_timeout(self.idle_timeout)
            .max_lifetime(self.max_lifetime))
    }
}

impl fmt::Debug for DbConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbConfig")
            .field("url", &redact_url(&self.url))
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_lifetime", &self.max_lifetime)
            .field("statement_timeout", &self.statement_timeout)
            .field("application_name", &self.application_name)
            .finish()
    }
}

/// Replaces the password in a connection URL with `***` (and drops the query
/// string, which may carry `password=`).
#[must_use]
pub fn redact_url(url: &str) -> String {
    let without_query = url.split('?').next().unwrap_or(url);
    let Some((scheme, rest)) = without_query.split_once("://") else {
        return "***".to_owned();
    };
    match rest.rsplit_once('@') {
        Some((userinfo, host)) => {
            let user = userinfo.split(':').next().unwrap_or("");
            format!("{scheme}://{user}:***@{host}")
        }
        None => format!("{scheme}://{rest}"),
    }
}

/// Opens a pool and verifies connectivity.
pub async fn connect(config: &DbConfig) -> Result<PgPool, DbError> {
    let pool = config
        .pool_options()?
        .connect_with(config.connect_options()?)
        .await?;
    Ok(pool)
}

/// Builds a pool without connecting (connections open on first use).
pub fn connect_lazy(config: &DbConfig) -> Result<PgPool, DbError> {
    Ok(config
        .pool_options()?
        .connect_lazy_with(config.connect_options()?))
}

/// A `LISTEN` connection that does not take capacity from `pool`.
///
/// `PgListener::connect_with(pool)` keeps one of the pool's connections
/// checked out for as long as the listener lives (it reconnects through
/// that pool too). Kubeify runs several listeners per instance (jobs,
/// agents, logs, channels, certificates, notifications, data keys); taken
/// from the main pool they left a small pool (tests run with 10) with one
/// or two connections for every request and job, which then timed out
/// waiting for one (final council round 2). Each listener gets a
/// single-connection pool of its own, with the main pool's connect
/// options; it is not closed with the main pool, so callers stop it with
/// their own cancellation.
///
/// # Errors
///
/// Connecting failed.
// The one place a listener is built on a pool: its own.
#[allow(clippy::disallowed_methods)]
pub async fn listener(pool: &PgPool) -> Result<sqlx::postgres::PgListener, sqlx::Error> {
    let own = PgPoolOptions::new()
        .max_connections(1)
        .min_connections(0)
        .acquire_timeout(pool.options().get_acquire_timeout())
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_lazy_with((*pool.connect_options()).clone());
    sqlx::postgres::PgListener::connect_with(&own).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction() {
        let cases = [
            (
                "postgres://kube:s3cret@db:5432/kubeify",
                "postgres://kube:***@db:5432/kubeify",
            ),
            (
                "postgres://kube:p@ss@db/k?sslmode=require",
                "postgres://kube:***@db/k",
            ),
            ("postgres://db/k?password=x", "postgres://db/k"),
            ("garbage", "***"),
        ];
        for (input, want) in cases {
            assert_eq!(redact_url(input), want);
        }
        let dbg = format!("{:?}", DbConfig::new("postgres://u:hunter2@h/d"));
        assert!(!dbg.contains("hunter2"));
    }

    #[test]
    fn rejects_bad_pool_sizes() {
        let mut c = DbConfig::new("postgres://h/d");
        c.max_connections = 0;
        assert!(c.pool_options().is_err());
        c.max_connections = 2;
        c.min_connections = 3;
        assert!(c.pool_options().is_err());
        assert!(DbConfig::new("not a url").connect_options().is_err());
    }
}
