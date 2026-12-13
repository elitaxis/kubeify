-- Keep the registration until the runner is used or GitHub confirms deletion.
-- A lease shields a registration from cleanup even during an uncertain COMMIT.
CREATE TABLE github_runner_registrations (
    lease_id UUID PRIMARY KEY,
    app_ref UUID NOT NULL REFERENCES github_apps(id) ON DELETE CASCADE,
    installation_id BIGINT NOT NULL,
    repository_id BIGINT NOT NULL,
    full_name TEXT NOT NULL,
    runner_id BIGINT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    retry_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX github_runner_registrations_due ON github_runner_registrations (retry_at);

ALTER TABLE github_runner_servers ADD COLUMN startup_failed_until TIMESTAMPTZ;
ALTER TABLE github_runner_leases
    ADD COLUMN package_cache BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN shared_cache BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN public_job BOOLEAN NOT NULL DEFAULT FALSE;

-- Recheck policy at claim, since the sealed command may wait for delivery.
-- A worker can consume any queued job in its repository and label pool.
CREATE VIEW github_runner_deliverable AS
SELECT l.command_id
FROM github_runner_leases l
JOIN github_runner_targets_v2 t USING (server_id, installation_ref, repository_id, org_id)
WHERE l.command_id IS NOT NULL AND l.slot <= t.slots
  AND (NOT l.docker_build OR t.docker_cache_enabled)
  AND (NOT l.services OR t.services_enabled)
  AND (NOT l.shared_cache OR t.shared_cache_enabled)
  AND (NOT l.package_cache OR t.cache_enabled)
  AND (NOT l.public_job OR t.allow_public)
  AND EXISTS (SELECT 1 FROM github_runner_jobs j WHERE j.installation_ref = l.installation_ref
              AND j.repository_id = l.repository_id AND j.docker_build = l.docker_build
              AND j.services = l.services AND j.queued AND j.created_at > now() - interval '24 hours');
