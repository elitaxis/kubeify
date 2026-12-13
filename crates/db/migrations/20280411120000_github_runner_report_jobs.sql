-- A GitHub App handoff can deliver a job to two installations. Keep the
-- underlying histories independent for revocation, but report one job per
-- host and repository within an organization. The old installation may be
-- the only one that knows the server, the new one the only one with a result.
CREATE VIEW github_runner_report_jobs AS
SELECT i.org_id, rtrim(g.web_url, '/') AS github_host,
       a.repository_id, a.job_id, min(r.full_name) AS repository,
       min(a.run_id) AS run_id, min(a.name) AS name, min(a.label) AS label,
       CASE WHEN bool_or(a.status = 'completed') THEN 'completed'
            WHEN bool_or(a.status = 'in_progress') THEN 'in_progress'
            ELSE 'queued' END AS status,
       min(a.conclusion) FILTER (WHERE a.status = 'completed') AS conclusion,
       min(a.queued_at) AS queued_at, min(a.started_at) AS started_at,
       max(a.completed_at) AS completed_at, min(a.server_id::text) AS server_id
FROM github_runner_analytics a
JOIN github_installations i ON i.id = a.installation_ref
JOIN github_apps g ON g.id = i.app_ref AND g.org_id = i.org_id
JOIN github_repositories r USING (installation_ref, repository_id)
GROUP BY i.org_id, rtrim(g.web_url, '/'), a.repository_id, a.job_id;
