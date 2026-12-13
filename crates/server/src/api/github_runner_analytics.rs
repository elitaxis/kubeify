//! Organization-scoped analytics for GitHub Actions jobs on Kubeify.

use axum::Json;
use axum::extract::State;
use kubeify_core::OrgId;
use kubeify_core::authz::{Permission, Target};
use kubeify_core::deploy::spec::valid_github_repository;
use kubeify_db::github_runner_analytics as db;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::load_org;
use crate::actor::Caller;
use crate::error::{ApiError, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

/// Reporting window.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AnalyticsQuery {
    /// UTC calendar days including today. Either 7 (default) or 30.
    pub days: Option<i32>,
}

/// Jobs grouped by their creation date. All times are in seconds.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct GithubRunnerStats {
    pub total: i64,
    pub queued: i64,
    pub running: i64,
    pub completed: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub cancelled: i64,
    /// Distinct servers confirmed by GitHub runner assignments.
    pub active_servers: i64,
    /// Percentage of successes among successes and failures.
    pub success_rate: Option<f64>,
    /// Mean time from creation to start among jobs with both timestamps.
    pub avg_queue_seconds: Option<f64>,
    /// Mean execution time among jobs with both start and completion times.
    pub avg_duration_seconds: Option<f64>,
}

impl From<&db::Group> for GithubRunnerStats {
    fn from(group: &db::Group) -> Self {
        Self {
            total: group.total,
            queued: group.queued,
            running: group.running,
            completed: group.completed,
            succeeded: group.succeeded,
            failed: group.failed,
            cancelled: group.cancelled,
            active_servers: group.active_servers,
            success_rate: group.success_rate,
            avg_queue_seconds: group.avg_queue_seconds,
            avg_duration_seconds: group.avg_duration_seconds,
        }
    }
}

/// A UTC calendar day, including days with no activity.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubRunnerDay {
    pub date: String,
    pub stats: GithubRunnerStats,
}

/// Job totals for a repository.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubRunnerRepositoryStats {
    pub repository: String,
    /// Canonical GitHub web origin. Repository IDs are scoped to this host.
    pub github_host: String,
    pub repository_id: i64,
    pub stats: GithubRunnerStats,
}

/// A workflow job, with a link back to the configured GitHub host.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubRunnerRecentJob {
    pub job_id: i64,
    pub name: String,
    pub repository: String,
    /// Canonical GitHub web origin. Repository IDs are scoped to this host.
    pub github_host: String,
    pub repository_id: i64,
    pub label: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub queued_at: String,
    pub queue_seconds: Option<f64>,
    pub duration_seconds: Option<f64>,
    pub url: Option<String>,
}

impl From<db::RecentJob> for GithubRunnerRecentJob {
    fn from(job: db::RecentJob) -> Self {
        // Never use a link supplied by a workflow or webhook.
        let url = job
            .run_id
            .filter(|&id| id > 0 && valid_github_repository(&job.repository))
            .map(|id| {
                format!(
                    "{}/{}/actions/runs/{id}/job/{}",
                    job.github_host, job.repository, job.job_id
                )
            });
        Self {
            job_id: job.job_id,
            name: job.name.unwrap_or_else(|| format!("Job #{}", job.job_id)),
            repository: job.repository,
            github_host: job.github_host,
            repository_id: job.repository_id,
            label: job.label,
            status: job.status,
            conclusion: job.conclusion,
            queued_at: job.queued_at.format(&Rfc3339).unwrap_or_default(),
            queue_seconds: job.queue_seconds,
            duration_seconds: job.duration_seconds,
            url,
        }
    }
}

/// Activity for this organization's tracked self-hosted workflow jobs.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubRunnerAnalytics {
    pub days: i32,
    pub summary: GithubRunnerStats,
    /// Oldest first.
    pub daily: Vec<GithubRunnerDay>,
    /// Ten busiest repositories by job count.
    pub repositories: Vec<GithubRunnerRepositoryStats>,
    /// Up to 25 jobs sorted by creation time, newest first.
    pub recent: Vec<GithubRunnerRecentJob>,
}

/// Read CI analytics for an organization's GitHub Actions runners (members).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/github/runners/analytics", tag = "github", operation_id = "getGithubRunnerAnalytics",
    params(("org_id" = Uuid, Path, description = "Org ID"), AnalyticsQuery),
    responses(
        (status = 200, description = "Runner activity.", body = GithubRunnerAnalytics),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unsupported reporting window.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<AnalyticsQuery>,
) -> Result<Json<GithubRunnerAnalytics>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::OrgRead, &Target::Org { org_id: org.id })?;
    let days = query.days.unwrap_or(7);
    if !matches!(days, 7 | 30) {
        return Err(ApiError::invalid_field(
            "days",
            "invalid_window",
            "Choose 7 or 30 days.",
        ));
    }
    let first = OffsetDateTime::now_utc().date() - Duration::days(i64::from(days - 1));
    let (groups, jobs) = db::report(&state.pool, org.id, first.midnight().assume_utc()).await?;
    let mut daily: Vec<_> = (0..days)
        .map(|i| GithubRunnerDay {
            date: (first + Duration::days(i64::from(i))).to_string(),
            stats: GithubRunnerStats::default(),
        })
        .collect();
    let mut summary = GithubRunnerStats::default();
    let mut repositories = Vec::new();
    for group in groups {
        let stats = GithubRunnerStats::from(&group);
        if let Some(day) = group.day {
            if let Ok(index) = usize::try_from((day - first).whole_days())
                && let Some(bucket) = daily.get_mut(index)
            {
                bucket.stats = stats;
            }
        } else if let (Some(repository), Some(github_host), Some(repository_id)) =
            (group.repository, group.github_host, group.repository_id)
        {
            repositories.push(GithubRunnerRepositoryStats {
                repository,
                github_host,
                repository_id,
                stats,
            });
        } else {
            summary = stats;
        }
    }
    Ok(Json(GithubRunnerAnalytics {
        days,
        summary,
        daily,
        repositories,
        recent: jobs.into_iter().map(GithubRunnerRecentJob::from).collect(),
    }))
}
