//! Small aggregate reads for the "needs attention" list
//! (`GET /orgs/{id}/attention`): one cheap query per signal, no agent
//! round trips. Authorization is the caller's (`kubeify-server`).

use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

use kubeify_core::OrgId;

use crate::DbError;

/// A server's last update detection, summarized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostUpdateSummary {
    /// Server.
    pub server_id: Uuid,
    /// When it was detected.
    pub scanned_at: OffsetDateTime,
    /// Upgradable OS packages.
    pub packages: i64,
    /// Of those, security updates.
    pub security: i64,
    /// A reboot is pending (kernel or libraries updated).
    pub reboot_required: bool,
}

/// The last detection of every server that has one.
pub async fn host_update_summaries<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<HostUpdateSummary>, DbError> {
    Ok(sqlx::query_as!(
        HostUpdateSummary,
        r#"SELECT s.server_id, s.scanned_at,
                  COALESCE(jsonb_array_length(
                      CASE WHEN jsonb_typeof(s.report -> 'packages') = 'array'
                           THEN s.report -> 'packages' END), 0)::BIGINT AS "packages!",
                  (SELECT count(*) FROM jsonb_array_elements(
                       CASE WHEN jsonb_typeof(s.report -> 'packages') = 'array'
                            THEN s.report -> 'packages' ELSE '[]'::jsonb END) p
                    WHERE p ->> 'security' = 'true') AS "security!",
                  COALESCE(s.report ->> 'reboot_required' = 'true', false) AS "reboot_required!"
           FROM host_update_scans s
           JOIN servers sv ON sv.id = s.server_id AND sv.removed_at IS NULL
           ORDER BY s.server_id"#
    )
    .fetch_all(e)
    .await?)
}

/// A server's newest update or reboot run that failed (none newer finished).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedHostRun {
    /// Server.
    pub server_id: Uuid,
    /// The run.
    pub run_id: Uuid,
    /// `update` or `reboot`.
    pub kind: String,
    /// `failed` or `rolled_back`.
    pub state: String,
    /// The automatic security updates policy started it (`plan.automatic`).
    pub automatic: bool,
    /// When it finished (or was created).
    pub at: OffsetDateTime,
}

/// Per server, its newest finished run when that one failed or was rolled
/// back.
pub async fn failed_host_runs<'e>(e: impl PgExecutor<'e>) -> Result<Vec<FailedHostRun>, DbError> {
    Ok(sqlx::query_as!(
        FailedHostRun,
        r#"SELECT server_id AS "server_id!", run_id AS "run_id!", kind AS "kind!",
                  state AS "state!", automatic AS "automatic!", at AS "at!"
           FROM (SELECT DISTINCT ON (r.server_id)
                        r.server_id, r.id AS run_id, r.kind, r.state,
                        COALESCE(r.plan ->> 'automatic' = 'true', false) AS automatic,
                        COALESCE(r.finished_at, r.created_at) AS at
                 FROM host_update_runs r
                 JOIN servers sv ON sv.id = r.server_id AND sv.removed_at IS NULL
                 WHERE r.state IN ('succeeded', 'failed', 'rolled_back')
                 ORDER BY r.server_id, r.created_at DESC) last
           WHERE state IN ('failed', 'rolled_back')"#
    )
    .fetch_all(e)
    .await?)
}

/// A resource's newest finished backup, when it did not fully succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnhealthyBackup {
    /// The backup.
    pub backup_id: Uuid,
    /// Its resource (live).
    pub resource_id: Uuid,
    /// The resource's name.
    pub resource_name: String,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// `failed` or `partial` (stored on some destinations only).
    pub status: String,
    /// When it finished (or was created).
    pub at: OffsetDateTime,
}

/// Per live resource of `org`, its newest finished backup when that one
/// failed or is partial.
pub async fn unhealthy_backups<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<UnhealthyBackup>, DbError> {
    Ok(sqlx::query_as!(
        UnhealthyBackup,
        r#"SELECT backup_id AS "backup_id!", resource_id AS "resource_id!",
                  resource_name AS "resource_name!", project_id AS "project_id!",
                  environment_id AS "environment_id!", status AS "status!", at AS "at!"
           FROM (SELECT DISTINCT ON (b.resource_id)
                        b.id AS backup_id, b.resource_id, r.name AS resource_name,
                        r.project_id, r.environment_id, b.status,
                        COALESCE(b.finished_at, b.created_at) AS at
                 FROM backups b
                 JOIN resources r ON r.id = b.resource_id AND r.deleted_at IS NULL
                 WHERE b.org_id = $1 AND b.status IN ('succeeded', 'partial', 'failed')
                   AND b.trigger <> 'pre_restore'
                 ORDER BY b.resource_id, b.created_at DESC) last
           WHERE status IN ('failed', 'partial')"#,
        org as OrgId
    )
    .fetch_all(e)
    .await?)
}

/// A resource whose image update watch is on and whose last check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedImageUpdate {
    /// Resource (live).
    pub resource_id: Uuid,
    /// The resource's name.
    pub resource_name: String,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// When the check ran.
    pub at: Option<OffsetDateTime>,
}

/// Live resources of `org` whose enabled image update watch last ended in
/// `error` (decision n68).
pub async fn failed_image_updates<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<FailedImageUpdate>, DbError> {
    Ok(sqlx::query_as!(
        FailedImageUpdate,
        r#"SELECT r.id AS resource_id, r.name AS resource_name, r.project_id,
                  r.environment_id, w.last_checked_at AS at
           FROM image_update_watches w
           JOIN resources r ON r.id = w.resource_id AND r.deleted_at IS NULL
           WHERE w.org_id = $1 AND w.enabled AND w.last_result = 'error'
           ORDER BY r.id"#,
        org as OrgId
    )
    .fetch_all(e)
    .await?)
}
