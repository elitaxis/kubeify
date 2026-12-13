-- A workflow_job event describes demand. GitHub, not the caller of
-- generate-jitconfig, chooses which compatible job a runner picks up.
CREATE TABLE github_runner_jobs (
    installation_ref UUID NOT NULL,
    repository_id BIGINT NOT NULL,
    job_id BIGINT NOT NULL,
    queued BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    retry_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (installation_ref, repository_id, job_id),
    FOREIGN KEY (installation_ref, repository_id)
        REFERENCES github_repositories (installation_ref, repository_id) ON DELETE CASCADE
);
CREATE INDEX github_runner_jobs_pending ON github_runner_jobs (created_at) WHERE queued;

-- Leases outlive changes to grants or installation membership. Disabled
-- servers drain and the slot cannot be reused until its command ends.
CREATE TABLE github_runner_leases (
    id UUID PRIMARY KEY,
    server_id UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    slot INTEGER NOT NULL CHECK (slot BETWEEN 1 AND 8),
    org_id UUID NOT NULL,
    installation_ref UUID NOT NULL,
    repository_id BIGINT NOT NULL,
    job_id BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    command_id UUID UNIQUE REFERENCES agent_commands (id) ON DELETE CASCADE,
    runner_id BIGINT,
    picked_up BOOLEAN NOT NULL DEFAULT FALSE,
    -- A lost launch can stop counting against demand without freeing its
    -- slot or weakening the server's organization dedication guard.
    demand_expired BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (server_id, slot)
);
CREATE UNIQUE INDEX github_runner_starting ON github_runner_leases
    (installation_ref, repository_id, job_id) WHERE NOT picked_up AND NOT demand_expired;

-- Reuse these gates at reservation and after the GitHub API round trip.
CREATE VIEW github_runner_targets AS
SELECT s.id AS server_id, c.slots, c.allow_public, c.cache_enabled AND r.private AS cache_enabled,
       c.last_assigned_at,
       i.org_id, i.app_ref, i.installation_id, i.id AS installation_ref,
       r.repository_id, r.full_name
FROM github_runner_servers c
JOIN servers s ON s.id = c.server_id
JOIN github_runner_repositories p ON p.server_id = c.server_id
JOIN github_repositories r USING (installation_ref, repository_id)
JOIN github_installations i ON i.id = r.installation_ref
JOIN github_apps a ON a.id = i.app_ref AND a.org_id = i.org_id
WHERE c.enabled AND s.status = 'online' AND s.session_id IS NOT NULL
  AND 'github_runner' = ANY(s.agent_capabilities)
  AND (s.dedicated_org_id IS NULL OR s.dedicated_org_id = i.org_id)
  AND (r.private OR c.allow_public)
  AND a.state = 'active' AND NOT i.suspended AND NOT r.archived
  AND NOT EXISTS (SELECT 1 FROM host_update_runs u WHERE u.server_id = s.id
                  AND u.state IN ('queued', 'queued_guarded', 'running'));
