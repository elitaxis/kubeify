-- A failed rootless capability check backs off without draining ordinary jobs.
ALTER TABLE github_runner_servers ADD COLUMN probe_failures INTEGER NOT NULL DEFAULT 0;

ALTER TABLE github_runner_servers
    ADD COLUMN maintenance_services BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN services_after TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN services_failures INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN services_error TEXT;
