-- A cache reconciliation runs only after the server drains. An edit
-- while it runs queues a fresh reconciliation with the new grants.
ALTER TABLE github_runner_servers
    ADD COLUMN cleanup_requested BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN purge_requested BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN maintenance_command UUID REFERENCES agent_commands(id) ON DELETE SET NULL,
    ADD COLUMN maintenance_session UUID,
    ADD COLUMN maintenance_probe BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN maintenance_purge BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN maintenance_after TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN maintenance_error TEXT;
ALTER TABLE github_runner_repositories
    ADD COLUMN last_package_slot INTEGER,
    ADD COLUMN last_package_at TIMESTAMPTZ;

-- Also covers removal by an installation sync or cascading deletion.
CREATE FUNCTION github_runner_grant_removed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE github_runner_servers SET cleanup_requested = true, maintenance_after = now()
    WHERE server_id = OLD.server_id;
    RETURN OLD;
END
$$;
CREATE TRIGGER github_runner_grant_removed AFTER DELETE ON github_runner_repositories
    FOR EACH ROW EXECUTE FUNCTION github_runner_grant_removed();
