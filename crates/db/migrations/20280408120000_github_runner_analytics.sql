-- One row per tracked GitHub workflow job, independent of short-lived
-- scheduler demand and leases. Removing GitHub access erases the history.
CREATE TABLE github_runner_analytics (
    installation_ref UUID NOT NULL,
    repository_id BIGINT NOT NULL,
    job_id BIGINT NOT NULL,
    run_id BIGINT,
    name TEXT,
    label TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'in_progress', 'completed')),
    conclusion TEXT,
    queued_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    -- This is the server GitHub actually assigned, when identifiable.
    server_id UUID REFERENCES servers (id) ON DELETE SET NULL,
    PRIMARY KEY (installation_ref, repository_id, job_id),
    FOREIGN KEY (installation_ref, repository_id)
        REFERENCES github_repositories (installation_ref, repository_id) ON DELETE CASCADE
);

CREATE INDEX github_runner_analytics_history
    ON github_runner_analytics (installation_ref, queued_at DESC, job_id DESC);
CREATE INDEX github_runner_analytics_expiry ON github_runner_analytics (queued_at);
