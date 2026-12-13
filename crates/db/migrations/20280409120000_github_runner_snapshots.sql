-- One replaceable, compressed dependency snapshot per installation,
-- repository and architecture. The agent never chooses the namespace.
CREATE TABLE github_runner_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_ref UUID NOT NULL,
    repository_id BIGINT NOT NULL,
    arch TEXT NOT NULL,
    archive BYTEA CHECK (octet_length(archive) BETWEEN 1 AND 67108864),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (installation_ref, repository_id, arch),
    FOREIGN KEY (installation_ref, repository_id)
        REFERENCES github_repositories (installation_ref, repository_id) ON DELETE CASCADE
);
CREATE INDEX github_runner_snapshots_age ON github_runner_snapshots(updated_at);
ALTER TABLE github_runner_leases ADD COLUMN snapshot_id UUID
    REFERENCES github_runner_snapshots(id) ON DELETE SET NULL;
CREATE INDEX github_runner_snapshot_leases ON github_runner_leases(snapshot_id)
    WHERE snapshot_id IS NOT NULL;

-- Withdrawing a grant must also revoke an already delivered command's
-- ability to edit the shared snapshot, even after immediate re-enrollment.
CREATE FUNCTION github_runner_snapshot_revoke() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE github_runner_leases SET snapshot_id = NULL
    WHERE server_id = OLD.server_id AND installation_ref = OLD.installation_ref
      AND repository_id = OLD.repository_id AND snapshot_id IS NOT NULL;
    DELETE FROM github_runner_snapshots d
    WHERE d.installation_ref=OLD.installation_ref AND d.repository_id=OLD.repository_id
      AND NOT EXISTS (
        SELECT 1 FROM github_runner_repositories p JOIN github_runner_servers g USING (server_id)
        WHERE p.installation_ref=d.installation_ref AND p.repository_id=d.repository_id
          AND g.enabled AND g.shared_cache_enabled);
    RETURN OLD;
END
$$;
CREATE TRIGGER github_runner_snapshot_revoke AFTER DELETE ON github_runner_repositories
    FOR EACH ROW EXECUTE FUNCTION github_runner_snapshot_revoke();

-- An online, currently authorised agent can exchange bytes only for its
-- own running command. Clearing snapshots severs all outstanding grants.
CREATE VIEW github_runner_snapshot_access AS
SELECT l.server_id, l.command_id, l.snapshot_id
FROM github_runner_leases l
JOIN github_runner_targets_v2 t USING (server_id, installation_ref, repository_id, org_id)
JOIN agent_commands c ON c.id=l.command_id AND c.server_id=l.server_id
WHERE l.shared_cache AND l.snapshot_id IS NOT NULL AND NOT l.public_job AND t.shared_cache_enabled
  AND c.kind='github_runner' AND c.state='running';
