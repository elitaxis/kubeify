//! Health, readiness, version, metrics and the OpenAPI document.

use std::collections::HashSet;
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use http::header;
use kubeify_core::ErrorCode;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::build_info;
use crate::error::{ApiError, Problem};
use crate::state::AppState;

const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// Liveness response.
#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    /// Always `ok`.
    #[schema(example = "ok")]
    pub status: String,
}

/// Outcome of one readiness check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Passing.
    Ok,
    /// Failing.
    Failing,
    /// Not evaluated (a prerequisite failed).
    Skipped,
}

/// Readiness checks.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ReadyChecks {
    /// Postgres answers queries.
    pub database: CheckStatus,
    /// Every migration known to this binary is applied.
    pub migrations: CheckStatus,
}

/// Readiness response.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReadyResponse {
    /// Always `ready` on success.
    #[schema(example = "ready")]
    pub status: String,
    /// Individual checks.
    pub checks: ReadyChecks,
    /// The answer to `probe` when this instance issued it (the panel domain
    /// check proves the name reaches this installation, not merely some
    /// server with a valid certificate).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
}

/// Readiness query.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ReadyQuery {
    /// A panel-check nonce (hex) issued by this installation.
    pub probe: Option<String>,
}

/// Build information.
#[derive(Debug, Serialize, ToSchema)]
pub struct VersionResponse {
    /// Semantic version of the server.
    #[schema(example = "0.1.0")]
    pub version: String,
    /// Git commit the binary was built from, or `unknown`.
    pub git_commit: String,
    /// Build date (RFC 3339; the commit date for reproducible builds), or `unknown`.
    pub build_date: String,
    /// API major version.
    #[schema(example = "v1")]
    pub api_version: String,
}

/// Liveness: the process is up and serving HTTP. Cheap; no dependencies.
#[utoipa::path(
    get,
    path = "/api/v1/health",
    tag = "system",
    operation_id = "health",
    responses((status = 200, description = "The process is alive.", body = HealthResponse)),
)]
pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
    })
}

/// Readiness: the database is reachable and migrated (every expand
/// migration of this release; contract migrations may still be pending
/// during a rolling update), and the
/// instance is not shutting down. Use for load-balancer health checks.
#[utoipa::path(
    get,
    path = "/api/v1/ready",
    tag = "system",
    operation_id = "ready",
    params(ReadyQuery),
    responses(
        (status = 200, description = "Ready to serve traffic.", body = ReadyResponse),
        (status = 503, description = "Not ready. The `checks` extension member lists each check.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn ready(
    State(state): State<AppState>,
    Query(q): Query<ReadyQuery>,
) -> Result<Json<ReadyResponse>, ApiError> {
    if state.is_draining() {
        return Err(not_ready(
            "The server is shutting down.",
            &ReadyChecks {
                database: CheckStatus::Skipped,
                migrations: CheckStatus::Skipped,
            },
        ));
    }
    let db_ok = matches!(
        tokio::time::timeout(
            CHECK_TIMEOUT,
            sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.pool)
        )
        .await,
        Ok(Ok(1))
    );
    let migrations = if state.migrations_verified() {
        CheckStatus::Ok
    } else if !db_ok {
        CheckStatus::Skipped
    } else {
        match tokio::time::timeout(CHECK_TIMEOUT, migrations_applied(&state.pool)).await {
            Ok(Ok(true)) => {
                state.set_migrations_verified();
                CheckStatus::Ok
            }
            Ok(Ok(false)) => CheckStatus::Failing,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "readiness: migration check failed");
                CheckStatus::Failing
            }
            Err(_) => CheckStatus::Failing,
        }
    };
    let checks = ReadyChecks {
        database: if db_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Failing
        },
        migrations,
    };
    if checks.database == CheckStatus::Ok && checks.migrations == CheckStatus::Ok {
        let probe = match q.probe.as_deref() {
            Some(n) if (16..=64).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_hexdigit()) => {
                tokio::time::timeout(
                    CHECK_TIMEOUT,
                    kubeify_db::routing::panel_probe_answer(&state.pool, n),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
            }
            _ => None,
        };
        Ok(Json(ReadyResponse {
            status: "ready".to_owned(),
            checks,
            probe,
        }))
    } else {
        Err(not_ready(
            "Kubeify isn’t ready yet. Try again shortly.",
            &checks,
        ))
    }
}

fn not_ready(detail: &str, checks: &ReadyChecks) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, detail).with_extension(
        "checks",
        serde_json::to_value(checks).unwrap_or(serde_json::Value::Null),
    )
}

async fn migrations_applied(pool: &sqlx::PgPool) -> Result<bool, sqlx::Error> {
    // `_sqlx_migrations` is sqlx's bookkeeping table (absent before the first
    // run), so these queries can't be compile-time checked.
    let exists: Option<String> = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations')::text")
        .fetch_one(pool)
        .await?;
    if exists.is_none() {
        return Ok(false);
    }
    let applied: HashSet<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect();
    // Expand migrations only: contract migrations stay pending until every
    // instance runs this release (rolling self-update, Phase 8).
    Ok(
        kubeify_db::migrate::migrator_for(kubeify_db::MigrationScope::Expand)
            .iter()
            .all(|m| applied.contains(&m.version)),
    )
}

/// Version and build information.
#[utoipa::path(
    get,
    path = "/api/v1/version",
    tag = "system",
    operation_id = "version",
    responses((status = 200, description = "Build information.", body = VersionResponse)),
)]
pub async fn version() -> Json<VersionResponse> {
    Json(VersionResponse {
        version: build_info::VERSION.to_owned(),
        git_commit: build_info::GIT_COMMIT.to_owned(),
        build_date: build_info::BUILD_DATE.to_owned(),
        api_version: "v1".to_owned(),
    })
}

/// This OpenAPI document.
#[utoipa::path(
    get,
    path = "/api/v1/openapi.json",
    tag = "system",
    operation_id = "openapi",
    responses((status = 200, description = "The OpenAPI 3.1 document of this API.", body = Object, content_type = "application/json")),
)]
pub async fn openapi_json() -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        super::spec_json_cached(),
    )
        .into_response()
}

/// Prometheus metrics (served at `/metrics`, outside `/api/v1`; not part of
/// the public API).
pub async fn metrics(State(state): State<AppState>) -> Response {
    match tokio::time::timeout(CHECK_TIMEOUT, job_counts(&state.pool)).await {
        Ok(Ok(counts)) => state.metrics.set_job_counts(&counts),
        Ok(Err(e)) => tracing::warn!(error = %e, "metrics: sampling job counts failed"),
        Err(_) => tracing::warn!("metrics: sampling job counts timed out"),
    }
    match state.metrics.encode() {
        Ok(text) => (
            [(
                header::CONTENT_TYPE,
                prometheus_client::encoding::prometheus_text::CONTENT_TYPE,
            )],
            text,
        )
            .into_response(),
        Err(e) => ApiError::internal(e).into_response(),
    }
}

async fn job_counts(pool: &sqlx::PgPool) -> Result<Vec<(String, i64)>, sqlx::Error> {
    let rows = sqlx::query!(r#"SELECT state, count(*) AS "count!" FROM jobs GROUP BY state"#)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| (r.state, r.count)).collect())
}
