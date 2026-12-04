//! What a background job belongs to, for authorizing reads of its state
//! (`GET /jobs/{id}`): the deployment, backup, restore, cron run,
//! self-backup, update run or cluster operation that recorded the job's ID
//! (or, from the job's payload: the backup of a restore test, the backup
//! policy of a retention run, the certificate of an ACME order, the
//! resource of a teardown).

use kubeify_core::JobId;
use uuid::Uuid;

use crate::DbError;

/// The object a job belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobOwner {
    /// `deployment`, `backup` (also restore tests and retention runs),
    /// `restore`, `cron_run`, `teardown`, `certificate`, `self_backup`, `self_update`,
    /// `host_update`, `cluster_operation`, `registry_gc`.
    pub kind: String,
    /// Org (org-owned objects).
    pub org_id: Option<Uuid>,
    /// Project.
    pub project_id: Option<Uuid>,
    /// Environment.
    pub environment_id: Option<Uuid>,
    /// Resource (null for a backup whose resource was deleted).
    pub resource_id: Option<Uuid>,
}

/// The owner of `job`, if Kubeify knows one.
pub async fn job_owner<'e>(
    e: impl sqlx::PgExecutor<'e>,
    job: JobId,
) -> Result<Option<JobOwner>, DbError> {
    let r = sqlx::query!(
        r#"SELECT o.kind AS "kind!", o.org_id, o.project_id, o.environment_id, o.resource_id
           FROM (
             SELECT 'deployment' AS kind, d.org_id, d.project_id, d.environment_id,
                    d.resource_id
               FROM deployments d WHERE d.job_id = $1
             UNION ALL
             SELECT 'backup', b.org_id, b.project_id, b.environment_id, b.resource_id
               FROM backups b WHERE b.job_id = $1
             UNION ALL
             SELECT 'backup', b.org_id, b.project_id, b.environment_id, b.resource_id
               FROM jobs j JOIN backups b ON j.payload ->> 'backup_id' = b.id::text
              WHERE j.id = $1 AND j.kind = 'backup.restore_test'
             UNION ALL
             SELECT 'backup', res.org_id, res.project_id, res.environment_id, res.id
               FROM jobs j
               JOIN backup_policies p ON j.payload ->> 'policy_id' = p.id::text
               JOIN resources res ON res.id = p.resource_id
              WHERE j.id = $1 AND j.kind = 'backup.prune'
             UNION ALL
             SELECT 'teardown', res.org_id, res.project_id, res.environment_id, res.id
               FROM jobs j JOIN resources res ON j.payload ->> 'resource_id' = res.id::text
              WHERE j.id = $1 AND j.kind IN ('resource.teardown', 'k8s.teardown')
             UNION ALL
             SELECT 'certificate', c.org_id, NULL::uuid, NULL::uuid, NULL::uuid
               FROM jobs j JOIN certificates c ON j.payload ->> 'certificate_id' = c.id::text
              WHERE j.id = $1 AND j.kind = 'cert.issue'
             UNION ALL
             SELECT 'restore', b.org_id, b.project_id, b.environment_id, b.resource_id
               FROM backup_restores r JOIN backups b ON b.id = r.backup_id
              WHERE r.job_id = $1
             UNION ALL
             SELECT 'cron_run', res.org_id, res.project_id, res.environment_id, res.id
               FROM cron_runs cr
               JOIN cron_jobs cj ON cj.id = cr.cron_job_id
               JOIN resources res ON res.id = cj.resource_id
              WHERE cr.job_id = $1
             UNION ALL
             SELECT 'self_backup', NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid
               FROM self_backups WHERE job_id = $1
             UNION ALL
             SELECT 'self_update', NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid
               FROM self_update_runs WHERE job_id = $1
             UNION ALL
             SELECT 'host_update', NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid
               FROM host_update_runs WHERE job_id = $1
             UNION ALL
             SELECT 'cluster_operation', NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid
               FROM cluster_operations WHERE job_id = $1
             UNION ALL
             SELECT 'registry_gc', NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid
               FROM jobs WHERE id = $1 AND kind = 'registry.gc'
           ) o
           LIMIT 1"#,
        job.as_uuid(),
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| JobOwner {
        kind: r.kind,
        org_id: r.org_id,
        project_id: r.project_id,
        environment_id: r.environment_id,
        resource_id: r.resource_id,
    }))
}
