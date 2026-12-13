-- Docker jobs need a private repository, an explicit server opt-in and
-- an agent that knows how to launch its own rootless builder.
ALTER TABLE github_runner_servers ADD COLUMN docker_cache_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE github_runner_jobs ADD COLUMN docker_build BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE github_runner_leases ADD COLUMN docker_build BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE github_runner_servers
    ADD COLUMN services_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN shared_cache_enabled BOOLEAN NOT NULL DEFAULT FALSE;
-- kubeify:expand-safe: Older writers omit services, whose false default always satisfies this check.
ALTER TABLE github_runner_jobs ADD COLUMN services BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CHECK (NOT (docker_build AND services));
-- kubeify:expand-safe: Older writers omit services, whose false default always satisfies this check.
ALTER TABLE github_runner_leases ADD COLUMN services BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CHECK (NOT (docker_build AND services));

-- A placement hint, never a requirement. Deleting a grant clears the hint.
ALTER TABLE github_runner_repositories
    ADD COLUMN last_docker_slot INTEGER,
    ADD COLUMN last_docker_at TIMESTAMPTZ;

-- Keep the previous view available to older control planes during a rolling update.
CREATE VIEW github_runner_targets_v2 AS
SELECT s.id AS server_id, c.slots, c.allow_public, c.cache_enabled AND r.private AS cache_enabled,
       c.last_assigned_at,
       i.org_id, i.app_ref, i.installation_id, i.id AS installation_ref,
       r.repository_id, r.full_name,
       c.docker_cache_enabled AND r.private AND 'github_runner_buildkit' = ANY(s.agent_capabilities)
           AS docker_cache_enabled,
       c.services_enabled AND r.private AND 'github_runner_services' = ANY(s.agent_capabilities)
           AS services_enabled,
       c.shared_cache_enabled AND r.private AND 'github_runner_shared_cache' = ANY(s.agent_capabilities)
           AS shared_cache_enabled,
       p.last_docker_slot, p.last_docker_at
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
