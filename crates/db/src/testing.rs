//! Throwaway Postgres databases for integration tests.
//!
//! By default each [`TestDatabase`] starts its own Postgres container with
//! `testcontainers` (Docker required). If `KUBEIFY_TEST_DATABASE_URL` is set
//! (e.g. a CI service container), a fresh database is created on that server
//! instead. The Postgres image tag defaults to [`DEFAULT_PG_TAG`] and can be
//! overridden with `KUBEIFY_TEST_PG_TAG`.

use std::time::Duration;

use sqlx::{AssertSqlSafe, Connection, Executor, PgConnection, PgPool};
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::postgres::Postgres;

use crate::{DbConfig, DbError};

/// Oldest supported Postgres major (spec: 16+), so tests catch use of newer
/// features.
pub const DEFAULT_PG_TAG: &str = "16-alpine";

/// Errors setting up a test database.
#[derive(Debug, thiserror::Error)]
pub enum TestDbError {
    /// Docker/testcontainers failure.
    #[error("starting Postgres container failed: {0}")]
    Container(String),
    /// Database failure.
    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<sqlx::Error> for TestDbError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(DbError::Sqlx(e))
    }
}

/// A fresh, isolated database. The container (if any) is removed on drop.
#[derive(Debug)]
pub struct TestDatabase {
    /// Pool connected to the database.
    pub pool: PgPool,
    /// Connection URL (contains test credentials only).
    pub url: String,
    container: Option<ContainerAsync<Postgres>>,
}

impl TestDatabase {
    /// Starts an empty database (no migrations).
    pub async fn start() -> Result<Self, TestDbError> {
        if let Ok(admin_url) = std::env::var("KUBEIFY_TEST_DATABASE_URL")
            && !admin_url.is_empty()
        {
            let url = create_database(&admin_url).await?;
            let pool = crate::connect(&test_config(&url)).await?;
            return Ok(Self {
                pool,
                url,
                container: None,
            });
        }
        // Under heavy parallel container start-up a container occasionally
        // reports ready but never accepts connections; retry with a new one.
        let mut last_err = None;
        for _ in 0..3 {
            match start_container().await {
                Ok(db) => return Ok(db),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| TestDbError::Container("unknown error".to_owned())))
    }

    /// Starts a database with all migrations applied.
    pub async fn migrated() -> Result<Self, TestDbError> {
        let db = Self::start().await?;
        crate::run_migrations(&db.pool, Duration::from_secs(60)).await?;
        Ok(db)
    }

    /// A [`DbConfig`] pointing at this database (for building extra pools).
    #[must_use]
    pub fn config(&self) -> DbConfig {
        DbConfig::new(self.url.clone())
    }

    /// Whether this database runs in a container owned by this value.
    #[must_use]
    pub fn is_containerized(&self) -> bool {
        self.container.is_some()
    }
}

fn test_config(url: &str) -> DbConfig {
    let mut config = DbConfig::new(url);
    config.max_connections = 30;
    config.acquire_timeout = Duration::from_secs(30);
    config.application_name = "kubeify-test".to_owned();
    config
}

async fn start_container() -> Result<TestDatabase, TestDbError> {
    let tag = std::env::var("KUBEIFY_TEST_PG_TAG").unwrap_or_else(|_| DEFAULT_PG_TAG.to_owned());
    let container = Postgres::default()
        .with_tag(tag)
        .start()
        .await
        .map_err(|e| TestDbError::Container(e.to_string()))?;
    let host = container
        .get_host()
        .await
        .map_err(|e| TestDbError::Container(e.to_string()))?;
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .map_err(|e| TestDbError::Container(e.to_string()))?;
    let url = format!("postgres://postgres:postgres@{host}:{port}/postgres");

    // Wait until the server really accepts connections.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        match PgConnection::connect(&url).await {
            Ok(conn) => {
                let _ = conn.close().await;
                break;
            }
            Err(e) if tokio::time::Instant::now() >= deadline => return Err(e.into()),
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
    let pool = crate::connect(&test_config(&url)).await?;
    Ok(TestDatabase {
        pool,
        url,
        container: Some(container),
    })
}

async fn create_database(admin_url: &str) -> Result<String, TestDbError> {
    let name = format!("kubeify_test_{}", uuid::Uuid::now_v7().simple());
    let mut conn = PgConnection::connect(admin_url).await?;
    // `name` is generated above (hex only), so this is not injectable.
    conn.execute(AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
        .await?;
    let _ = conn.close().await;
    let base = admin_url.split('?').next().unwrap_or(admin_url);
    let query = admin_url
        .split_once('?')
        .map(|(_, q)| format!("?{q}"))
        .unwrap_or_default();
    let prefix = base.rsplit_once('/').map_or(base, |(p, _)| p);
    Ok(format!("{prefix}/{name}{query}"))
}
