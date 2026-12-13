-- Last transfer outcome for this server's current repository grant.
-- Retiring either the grant or the shared generation clears its report.
CREATE TABLE github_runner_cache_reports (
    server_id UUID NOT NULL,
    installation_ref UUID NOT NULL,
    repository_id BIGINT NOT NULL,
    snapshot_id UUID NOT NULL REFERENCES github_runner_snapshots(id) ON DELETE CASCADE,
    outcome TEXT NOT NULL,
    reported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, installation_ref, repository_id),
    FOREIGN KEY (server_id, installation_ref, repository_id)
        REFERENCES github_runner_repositories(server_id, installation_ref, repository_id) ON DELETE CASCADE
);
CREATE INDEX github_runner_cache_reports_snapshot ON github_runner_cache_reports(snapshot_id);
