//! Throwaway Postgres databases for integration tests.
//!
//! By default each [`TestDatabase`] starts its own Postgres container with
//! `testcontainers` (Docker required). If `KUBEIFY_TEST_DATABASE_URL` is set
//! (e.g. a CI service container), a fresh database is created on that server
//! instead. The Postgres image tag defaults to [`DEFAULT_PG_TAG`] and can be
//! overridden with `KUBEIFY_TEST_PG_TAG`.
//!
//! On a shared server, [`TestDatabase::migrated`] does not run the
//! migrations for every test: the first caller applies them to a template
//! database named after their checksums, and every test gets a copy of it
//! (`CREATE DATABASE ... TEMPLATE`). A changed, added or removed migration
//! changes the name, so a template never serves another set of migrations.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::Duration;

use sqlx::{AssertSqlSafe, Connection, Executor, PgConnection, PgPool};
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::postgres::Postgres;

use crate::lock::LockKey;
use crate::migrate::{MigrationScope, migrator_for};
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
        if let Some(admin_url) = admin_url() {
            return Self::on_server(create_database(&admin_url, None).await?).await;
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
        if let Some(admin_url) = admin_url() {
            let template = migrated_template(&admin_url).await?;
            return Self::on_server(create_database(&admin_url, Some(&template)).await?).await;
        }
        let db = Self::start().await?;
        crate::run_migrations(&db.pool, Duration::from_secs(60)).await?;
        Ok(db)
    }

    async fn on_server(url: String) -> Result<Self, TestDbError> {
        let pool = crate::connect(&test_config(&url)).await?;
        Ok(Self {
            pool,
            url,
            container: None,
        })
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

/// The shared Postgres server to create databases on, if one is configured.
fn admin_url() -> Option<String> {
    std::env::var("KUBEIFY_TEST_DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty())
}

/// Creates a database on the shared server: empty, or a copy of `template`.
async fn create_database(admin_url: &str, template: Option<&str>) -> Result<String, TestDbError> {
    let name = format!("kubeify_test_{}", uuid::Uuid::now_v7().simple());
    let mut conn = PgConnection::connect(admin_url).await?;
    // Both names are generated in this file, so this is not injectable.
    let from = template.map_or_else(String::new, |t| format!(" TEMPLATE \"{t}\""));
    conn.execute(AssertSqlSafe(format!("CREATE DATABASE \"{name}\"{from}")))
        .await?;
    let _ = conn.close().await;
    Ok(database_url(admin_url, &name))
}

/// `admin_url` with its database replaced by `name`.
fn database_url(admin_url: &str, name: &str) -> String {
    let base = admin_url.split('?').next().unwrap_or(admin_url);
    let query = admin_url
        .split_once('?')
        .map(|(_, q)| format!("?{q}"))
        .unwrap_or_default();
    let prefix = base.rsplit_once('/').map_or(base, |(p, _)| p);
    format!("{prefix}/{name}{query}")
}

/// Serializes creating the template between test processes.
const TEMPLATE_LOCK: LockKey = LockKey::named("kubeify.test_template");

/// The template's name: one per exact set of migrations (versions and
/// checksums).
fn template_name() -> String {
    let mut hash = DefaultHasher::new();
    for m in migrator_for(MigrationScope::All).iter() {
        (m.version, m.checksum.as_ref()).hash(&mut hash);
    }
    format!("kubeify_template_{:016x}", hash.finish())
}

/// The name of a database with all migrations applied, created by the first
/// caller. It counts as finished once it is marked as a template: a run that
/// died half way leaves an unmarked one, which the next caller replaces.
async fn migrated_template(admin_url: &str) -> Result<String, TestDbError> {
    let name = template_name();
    let mut conn = PgConnection::connect(admin_url).await?;
    if !is_template(&mut conn, &name).await? {
        sqlx::query("SELECT pg_advisory_lock($1, $2)")
            .bind(TEMPLATE_LOCK.namespace)
            .bind(TEMPLATE_LOCK.id)
            .execute(&mut conn)
            .await?;
        // Someone else may have finished it while this waited for the lock.
        if !is_template(&mut conn, &name).await? {
            conn.execute(AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
            )))
            .await?;
            conn.execute(AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
                .await?;
            let pool = crate::connect(&test_config(&database_url(admin_url, &name))).await?;
            let migrated = crate::run_migrations(&pool, Duration::from_secs(60)).await;
            pool.close().await;
            migrated?;
            // Copying a database fails while anyone is connected to it.
            conn.execute(AssertSqlSafe(format!(
                "ALTER DATABASE \"{name}\" WITH ALLOW_CONNECTIONS false IS_TEMPLATE true"
            )))
            .await?;
        }
    }
    // Closing the connection releases the lock.
    let _ = conn.close().await;
    Ok(name)
}

async fn is_template(conn: &mut PgConnection, name: &str) -> Result<bool, TestDbError> {
    let marked: Option<bool> =
        sqlx::query_scalar("SELECT datistemplate FROM pg_database WHERE datname = $1")
            .bind(name)
            .fetch_optional(conn)
            .await?;
    Ok(marked == Some(true))
}
