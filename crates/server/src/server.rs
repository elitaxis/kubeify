//! Process lifecycle: start-up, background tasks and graceful shutdown.
//!
//! [`Server::start`] connects to Postgres (retrying while it comes up),
//! applies migrations under the advisory lock, binds the listener, and
//! spawns the HTTP server, the job worker, the job-event listener and the
//! leader-elected maintenance singleton. [`RunningServer::shutdown`] stops
//! them in dependency order:
//!
//! 1. readiness starts failing and open WebSockets are closed (1001);
//! 2. the HTTP server stops accepting and drains in-flight requests
//!    (bounded by `server.shutdown_timeout`);
//! 3. the worker stops claiming, lets running jobs finish within
//!    `jobs.shutdown_grace`, then releases the rest back to the queue;
//! 4. leadership is released, the event listener stops, the pool closes.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kubeify_core::InstanceId;
use kubeify_db::queue::{JobQueue, Worker, WorkerConfig, WorkerHandle};
use kubeify_db::{DbError, LeaderConfig, LeaderElection, LeaderHandle, PgPool};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, DatabaseConfig, ServerConfig};
use crate::events::EventHub;
use crate::mail::MailService;
use crate::maintenance::{self, Maintenance};
use crate::metrics::Metrics;
use crate::secrets::Keyring;
use crate::state::AppState;

/// Start-up errors.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// Postgres could not be reached in time.
    #[error("cannot connect to the database: {0}")]
    Connect(#[source] DbError),
    /// Migrations failed.
    #[error("database migration failed: {0}")]
    Migrate(#[source] DbError),
    /// The worker could not be configured.
    #[error("cannot start the job worker: {0}")]
    Worker(#[source] DbError),
    /// The encryption keyring is unusable (wrong or missing master key).
    #[error("secrets encryption: {0}")]
    Keyring(#[source] crate::secrets::CryptoError),
    /// The HTTP server stopped on its own (not because of a shutdown
    /// request); the process should exit non-zero so a supervisor notices.
    #[error("the HTTP server stopped unexpectedly: {0}")]
    HttpStopped(String),
    /// The agent subsystem (CA, agent endpoints) could not start.
    #[error("agents: {0}")]
    Agents(#[source] crate::agents::HubError),
    /// The listen address could not be bound.
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        /// Address.
        addr: SocketAddr,
        /// Cause.
        #[source]
        source: std::io::Error,
    },
}

/// Entry point for starting a server.
#[derive(Debug)]
pub struct Server;

/// A started server.
#[derive(Debug)]
pub struct RunningServer {
    state: AppState,
    local_addr: SocketAddr,
    http: JoinHandle<std::io::Result<()>>,
    worker: Option<WorkerHandle>,
    background: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    leader: LeaderHandle,
    shutdown_timeout: Duration,
}

impl Server {
    /// Connects, migrates (if enabled), binds and starts everything.
    pub async fn start(
        config: Config,
        instance_id: InstanceId,
    ) -> Result<RunningServer, ServerError> {
        let config = Arc::new(config);
        let app_name = format!("kubeify-server:{instance_id}");
        let pool = connect_with_retry(&config.database, &app_name).await?;
        if config.database.run_migrations {
            migrate(&pool, &config.database).await?;
        }

        let listener = TcpListener::bind(config.server.listen)
            .await
            .map_err(|source| ServerError::Bind {
                addr: config.server.listen,
                source,
            })?;
        let local_addr = listener.local_addr().map_err(|source| ServerError::Bind {
            addr: config.server.listen,
            source,
        })?;

        let metrics = Metrics::new();
        let shutdown = CancellationToken::new();
        let background = CancellationToken::new();
        let mut tasks = Vec::new();

        // Every instance unwraps the master key itself (vault_transit: one
        // Transit decrypt); fails closed when the KMS cannot be used.
        let keyring = Keyring::load(pool.clone(), &config.secrets)
            .await
            .map_err(ServerError::Keyring)?;
        let report = keyring
            .verify_and_rewrap()
            .await
            .map_err(ServerError::Keyring)?;
        if !keyring.is_configured() {
            tracing::warn!(
                "no master key configured (secrets.master_key_file): features that store secrets \
                 (mail provider, sign-in providers) are unavailable"
            );
        } else {
            tracing::info!(
                master_key = keyring.master_key_id().unwrap_or_default(),
                provider = config
                    .secrets
                    .provider
                    .map_or("none", crate::config::MasterKeyProviderKind::as_str),
                data_keys = report.data_keys,
                "secrets encryption ready"
            );
        }
        let mail = MailService::new(pool.clone(), keyring.clone());

        let (events, hub_task) = EventHub::spawn(pool.clone(), background.clone());
        tasks.push(hub_task);
        // Invalid or missing concurrent indexes are built again in the
        // background, outside the migration lock (Sol R4 L4): never holds
        // up this start or another instance's migrations. Only where this
        // instance may change the schema (Sol R5).
        if repairs_indexes(&config.database) {
            tasks.push(tokio::spawn(repair_indexes(
                pool.clone(),
                background.clone(),
            )));
        }

        let agents = if !config.agent.enabled {
            tracing::info!("agent endpoints disabled (agent.enabled=false)");
            None
        } else if !keyring.is_configured() {
            tracing::warn!(
                "agent endpoints and the internal CA are disabled: they need a master key \
                 (secrets.master_key_file) to encrypt the CA keys"
            );
            None
        } else {
            let mesh = crate::agents::mesh::from_config(
                &pool,
                &config,
                &keyring,
                crate::agents::default_join_address(&config),
            )
            .await
            .map_err(|e| ServerError::Agents(e.into()))?;
            let (hub, hub_tasks) = crate::agents::AgentHub::start(
                pool.clone(),
                &config,
                keyring.clone(),
                instance_id,
                metrics.clone(),
                mesh,
                background.clone(),
            )
            .await
            .map_err(ServerError::Agents)?;
            tasks.extend(hub_tasks.tasks);
            Some(hub)
        };

        let state = AppState::new(
            config.clone(),
            pool.clone(),
            metrics.clone(),
            events.clone(),
            instance_id,
            shutdown.clone(),
            keyring,
            mail.clone(),
            agents,
        );
        // Cloudflare's ranges before the first routing document is built
        // (the listener keeps them current from here on).
        crate::cloudflare::ranges::load(&state).await;
        // Absolute links use the panel domain once one is set (then kept
        // current by `public_url::listen`).
        if let Err(e) = crate::public_url::refresh(&state).await {
            tracing::warn!(error = %e, "cannot read the panel domain");
        }

        let worker = if config.jobs.enabled {
            let mut registry =
                crate::jobs::registry(&metrics, &mail).map_err(ServerError::Worker)?;
            crate::deploy::register(&mut registry, &state, &metrics)
                .map_err(ServerError::Worker)?;
            crate::ops::register(&mut registry, &state, &metrics).map_err(ServerError::Worker)?;
            crate::backup::register(&mut registry, &state, &metrics)
                .map_err(ServerError::Worker)?;
            crate::github::register(&mut registry, &state, &metrics)
                .map_err(ServerError::Worker)?;
            crate::certs::register(&mut registry, &state, &metrics).map_err(ServerError::Worker)?;
            crate::k8s::register(&mut registry, &state, &metrics).map_err(ServerError::Worker)?;
            crate::selfbackup::register(&mut registry, &state, &metrics)
                .map_err(ServerError::Worker)?;
            crate::selfupdate::register(&mut registry, &state, &metrics)
                .map_err(ServerError::Worker)?;
            crate::clusters::register(&mut registry, &state, &metrics)
                .map_err(ServerError::Worker)?;
            crate::hostmaint::register(&mut registry, &state, &metrics)
                .map_err(ServerError::Worker)?;
            crate::notify::register(&mut registry, &state, &metrics)
                .map_err(ServerError::Worker)?;
            crate::auth::register(&mut registry, &state, &metrics).map_err(ServerError::Worker)?;
            let mut wc = WorkerConfig::new(format!("{}/{instance_id}", hostname()));
            wc.concurrency = config.jobs.concurrency;
            wc.classes = config.jobs.classes.clone();
            wc.shutdown_grace = config.jobs.shutdown_grace;
            let worker = Worker::new(JobQueue::new(pool.clone()), registry, wc)
                .map_err(ServerError::Worker)?;
            Some(worker.spawn())
        } else {
            None
        };

        let (leader, election_task) =
            LeaderElection::new(&pool, maintenance::ROLE, instance_id.to_string())
                .with_config(LeaderConfig {
                    retry_interval: config.leader.retry_interval,
                    check_interval: config.leader.check_interval,
                    op_timeout: Duration::from_secs(5),
                })
                .spawn(background.clone());
        tasks.push(election_task);
        metrics.set_leader(maintenance::ROLE, false);
        let job = Maintenance {
            pool: pool.clone(),
            queue: JobQueue::new(pool.clone()),
            metrics: metrics.clone(),
            interval: config.jobs.maintenance_interval,
            prune_interval: config
                .jobs
                .prune_interval
                .max(config.jobs.maintenance_interval),
            retention: config.jobs.retention,
            state: state.clone(),
        };
        tasks.push(tokio::spawn(kubeify_db::leader::run_singleton(
            leader.clone(),
            background.clone(),
            move |leadership| job.clone().run(leadership),
        )));

        tasks.push(tokio::spawn(crate::deploy::status::run(
            state.clone(),
            background.clone(),
        )));
        tasks.push(tokio::spawn(crate::github::runners::run(
            state.clone(),
            background.clone(),
        )));
        tasks.push(tokio::spawn(crate::github::report::run(
            state.clone(),
            background.clone(),
        )));
        tasks.push(crate::github::hook::start(&state, &background));
        tasks.extend(crate::ops::start(&state, &background));
        tasks.push(tokio::spawn(crate::wake::listen(
            state.clone(),
            background.clone(),
        )));
        tasks.push(tokio::spawn(crate::public_url::listen(
            state.clone(),
            background.clone(),
        )));
        tasks.extend(crate::backup::start(&state, &background));
        tasks.extend(crate::routing::start(&state, &background));
        tasks.extend(crate::certs::start(&state, &background));
        tasks.extend(crate::cloudflare::start(&state, &background));
        tasks.extend(crate::k8s::reconcile::start(&state, &background));
        tasks.extend(crate::clusters::start(&state, &background));
        tasks.extend(crate::hostmaint::start(&state, &background));
        tasks.extend(crate::vulnscan::start(&state, &background));
        tasks.extend(crate::selfbackup::start(&state, &background));
        tasks.extend(crate::selfupdate::start(&state, &background));
        tasks.extend(crate::notify::start(&state, &background));
        // Cached data keys of orgs deleted or keys rotated on any instance.
        tasks.push(tokio::spawn(
            state
                .keyring
                .clone()
                .run_eviction_listener(background.clone()),
        ));

        let app = crate::http::router(state.clone());
        let http = tokio::spawn(
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown.clone().cancelled_owned())
            .into_future(),
        );

        if !events.wait_connected(Duration::from_secs(5)).await {
            tracing::warn!("job event listener not connected yet; event streams may lag");
        }

        tracing::info!(
            addr = %local_addr,
            instance_id = %instance_id,
            version = crate::build_info::VERSION,
            commit = crate::build_info::GIT_COMMIT,
            dev_endpoints = config.server.dev_endpoints,
            jobs = config.jobs.enabled,
            "kubeify-server started"
        );
        if config.server.dev_endpoints {
            tracing::warn!(
                "server.dev_endpoints is enabled: unauthenticated job endpoints are exposed. \
                 Never enable this in production."
            );
        }

        Ok(RunningServer {
            state,
            local_addr,
            http,
            worker,
            background,
            tasks,
            leader,
            shutdown_timeout: config.server.shutdown_timeout,
        })
    }
}

impl RunningServer {
    /// The bound address (useful with port 0).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The shared state.
    #[must_use]
    pub fn state(&self) -> &AppState {
        &self.state
    }

    /// Whether this instance currently leads the maintenance role.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.leader.is_leader()
    }

    /// Cancelling this token triggers [`Self::run_until`]'s shutdown.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.state.shutdown.clone()
    }

    /// Runs until `signal` resolves (or the shutdown token is cancelled,
    /// or the HTTP server stops on its own), then shuts down gracefully.
    ///
    /// Returns [`ServerError::HttpStopped`] when the HTTP server stopped on
    /// its own (it still shuts everything else down gracefully first), so
    /// the process can exit non-zero.
    pub async fn run_until(mut self, signal: impl Future<Output = ()>) -> Result<(), ServerError> {
        let token = self.state.shutdown.clone();
        let mut failure = None;
        tokio::select! {
            () = signal => {}
            () = token.cancelled() => {}
            res = &mut self.http => {
                let why = match res {
                    Ok(Ok(())) => "it exited without a shutdown request".to_owned(),
                    Ok(Err(e)) => e.to_string(),
                    Err(e) => format!("its task failed: {e}"),
                };
                tracing::error!(error = %why, "HTTP server stopped unexpectedly");
                failure = Some(ServerError::HttpStopped(why));
                self.http = tokio::spawn(async { Ok(()) });
            }
        }
        self.shutdown().await;
        failure.map_or(Ok(()), Err)
    }

    /// Test hook: kills the HTTP server task as if it had failed.
    #[doc(hidden)]
    pub fn simulate_http_failure(&self) {
        self.http.abort();
    }

    /// Gracefully stops everything (see module docs).
    pub async fn shutdown(self) {
        let started = Instant::now();
        tracing::info!("shutting down");
        self.state.shutdown.cancel();

        let mut http = self.http;
        match tokio::time::timeout(self.shutdown_timeout, &mut http).await {
            Ok(Ok(Ok(()))) => tracing::debug!("HTTP server drained"),
            Ok(Ok(Err(e))) => tracing::warn!(error = %e, "HTTP server error during shutdown"),
            Ok(Err(e)) => tracing::warn!(error = %e, "HTTP server task failed"),
            Err(_) => {
                tracing::warn!(
                    timeout = ?self.shutdown_timeout,
                    "HTTP drain timed out; closing remaining connections"
                );
                http.abort();
            }
        }

        if let Some(worker) = self.worker {
            worker.shutdown().await;
            tracing::debug!("job worker stopped");
        }
        if let Some(agents) = &self.state.agents {
            agents.shutdown().await;
            tracing::debug!("agent sessions closed");
        }

        self.background.cancel();
        for task in self.tasks {
            if let Err(e) = task.await {
                tracing::warn!(error = %e, "background task failed");
            }
        }
        self.state.pool.close().await;
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis(),
            "shutdown complete"
        );
    }
}

/// Opens the pool, retrying until `database.connect_timeout` elapses.
pub async fn connect_with_retry(
    cfg: &DatabaseConfig,
    app_name: &str,
) -> Result<PgPool, ServerError> {
    let db = cfg.db_config(app_name);
    let deadline = Instant::now() + cfg.connect_timeout;
    let mut delay = Duration::from_millis(250);
    loop {
        match kubeify_db::connect(&db).await {
            Ok(pool) => return Ok(pool),
            Err(e) if Instant::now() + delay < deadline => {
                tracing::warn!(error = %e, retry_in = ?delay, "database not reachable yet");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5));
            }
            Err(e) => return Err(ServerError::Connect(e)),
        }
    }
}

/// Applies pending migrations under the advisory lock: the *expand*
/// migrations only — contract migrations wait until every control-plane
/// instance runs this release (the self-updater, `kubeify update`, or
/// `kubeify-server migrate --phase contract` apply them) — except on a
/// fresh database, which gets the complete schema.
pub async fn migrate(pool: &PgPool, cfg: &DatabaseConfig) -> Result<(), ServerError> {
    let scope = kubeify_db::migrate::startup_scope(pool)
        .await
        .map_err(ServerError::Migrate)?;
    migrate_scoped(pool, cfg, scope).await
}

/// Applies the pending migrations of `scope` under the advisory lock.
pub async fn migrate_scoped(
    pool: &PgPool,
    cfg: &DatabaseConfig,
    scope: kubeify_db::MigrationScope,
) -> Result<(), ServerError> {
    let report = kubeify_db::run_migrations_scoped(pool, cfg.migration_lock_timeout, scope)
        .await
        .map_err(ServerError::Migrate)?;
    // `kubeify_db` already logs applied migrations.
    if report.applied.is_empty() {
        tracing::info!("database schema is up to date");
    }
    Ok(())
}

/// Whether this instance checks the concurrent indexes after startup: a
/// rebuild is a schema change, so only when it runs migrations
/// (`database.run_migrations`; an instance whose operator migrates by
/// hand leaves the indexes alone too).
fn repairs_indexes(cfg: &DatabaseConfig) -> bool {
    cfg.run_migrations
}

/// Checks the concurrent indexes once, shortly after startup (see
/// [`kubeify_db::migrate::repair_concurrent_indexes`]); stops with the
/// server.
async fn repair_indexes(pool: PgPool, stop: CancellationToken) {
    let run = async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        match kubeify_db::migrate::repair_concurrent_indexes(
            &pool,
            kubeify_db::migrate::INDEX_REPAIR_LOCK_TIMEOUT,
            kubeify_db::migrate::INDEX_REPAIR_STATEMENT_TIMEOUT,
        )
        .await
        {
            Ok(r) if !r.failed.is_empty() => tracing::error!(
                failed = ?r.failed,
                "some concurrent indexes could not be built again (see docs/migrations.md)"
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "cannot check the concurrent indexes"),
        }
    };
    tokio::select! {
        () = run => {}
        () = stop.cancelled() => {}
    }
}

/// Resolves this instance's stable ID: `server.instance_id` if set, else
/// the UUID stored in `<data_dir>/instance-id`, else a new one persisted
/// there. If the directory isn't writable, an ephemeral ID is used and a
/// warning returned.
#[must_use]
pub fn resolve_instance_id(cfg: &ServerConfig) -> (InstanceId, Option<String>) {
    if let Some(id) = cfg.instance_id {
        return (id, None);
    }
    let path = cfg.data_dir.join("instance-id");
    match std::fs::read_to_string(&path) {
        Ok(s) => match s.trim().parse() {
            Ok(id) => return (id, None),
            Err(_) => {
                return (
                    InstanceId::generate(),
                    Some(format!(
                        "{} does not contain a valid UUID; using an ephemeral instance ID",
                        path.display()
                    )),
                );
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return (
                InstanceId::generate(),
                Some(format!(
                    "cannot read {}: {e}; using an ephemeral instance ID",
                    path.display()
                )),
            );
        }
    }
    let id = InstanceId::generate();
    match persist(&cfg.data_dir, &path, &id) {
        Ok(()) => (id, None),
        Err(e) => (
            id,
            Some(format!(
                "cannot persist the instance ID to {}: {e}; using an ephemeral one \
                 (set server.instance_id or make server.data_dir writable)",
                path.display()
            )),
        ),
    }
}

fn persist(dir: &Path, path: &Path, id: &InstanceId) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(".instance-id.tmp");
    std::fs::write(&tmp, format!("{id}\n"))?;
    std::fs::rename(&tmp, path)
}

pub(crate) fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|h| h.trim().to_owned())
                .filter(|h| !h.is_empty())
        })
        .unwrap_or_else(|| "kubeify".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn server_cfg(dir: &Path) -> ServerConfig {
        let env: BTreeMap<String, String> = [
            (
                "KUBEIFY_DATABASE_URL".to_owned(),
                "postgres://h/d".to_owned(),
            ),
            (
                "KUBEIFY_SERVER_DATA_DIR".to_owned(),
                dir.display().to_string(),
            ),
        ]
        .into();
        crate::config::load_from(None, &env).unwrap().config.server
    }

    #[test]
    fn instance_id_is_generated_once_and_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = server_cfg(&dir.path().join("state"));
        let (a, warn) = resolve_instance_id(&cfg);
        assert!(warn.is_none());
        let (b, _) = resolve_instance_id(&cfg);
        assert_eq!(a, b);

        let mut explicit = cfg.clone();
        let fixed = InstanceId::generate();
        explicit.instance_id = Some(fixed);
        assert_eq!(resolve_instance_id(&explicit).0, fixed);
    }

    #[test]
    fn unwritable_data_dir_falls_back_to_ephemeral() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, "x").unwrap();
        let cfg = server_cfg(&file.join("sub"));
        let (_, warn) = resolve_instance_id(&cfg);
        assert!(warn.unwrap().contains("ephemeral"));
    }

    /// Sol R5: the background index repair changes the schema, so an
    /// instance told not to migrate (`database.run_migrations = false`)
    /// never starts it.
    #[test]
    fn index_repair_follows_the_migration_opt_out() {
        let cfg = |run_migrations| DatabaseConfig {
            url: crate::config::Secret::new("postgres://localhost/kubeify"),
            max_connections: 1,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(1),
            statement_timeout: None,
            connect_timeout: Duration::from_secs(1),
            run_migrations,
            migration_lock_timeout: Duration::from_secs(1),
        };
        assert!(repairs_indexes(&cfg(true)));
        assert!(!repairs_indexes(&cfg(false)));
    }
}
