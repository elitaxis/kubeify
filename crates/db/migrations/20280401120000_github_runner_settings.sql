-- Servers opt into GitHub Actions individually. A missing settings row
-- means no runners, including on new and upgraded installations.
CREATE TABLE github_runner_servers (
    server_id        UUID PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    slots            INTEGER NOT NULL DEFAULT 1 CHECK (slots BETWEEN 1 AND 8),
    cache_enabled    BOOLEAN NOT NULL DEFAULT FALSE,
    allow_public     BOOLEAN NOT NULL DEFAULT FALSE,
    last_error       TEXT,
    last_assigned_at TIMESTAMPTZ
);

-- A repository removed from the installation also loses its grant.
-- Re-adding it to the installation requires an explicit new opt-in.
CREATE TABLE github_runner_repositories (
    server_id        UUID NOT NULL REFERENCES github_runner_servers (server_id) ON DELETE CASCADE,
    installation_ref UUID NOT NULL,
    repository_id    BIGINT NOT NULL,
    PRIMARY KEY (server_id, installation_ref, repository_id),
    FOREIGN KEY (installation_ref, repository_id)
        REFERENCES github_repositories (installation_ref, repository_id) ON DELETE CASCADE
);
CREATE INDEX github_runner_repositories_by_repository
    ON github_runner_repositories (installation_ref, repository_id, server_id);
