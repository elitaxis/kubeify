-- Invalidating a cache retires its identity transactionally, even while
-- a host is offline or a previous worker still holds the volume.
CREATE TABLE github_runner_caches (
    server_id UUID NOT NULL,
    installation_ref UUID NOT NULL,
    repository_id BIGINT NOT NULL,
    slot INTEGER NOT NULL CHECK (slot BETWEEN 1 AND 8),
    kind TEXT NOT NULL CHECK (kind IN ('package', 'layers')),
    id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    PRIMARY KEY (server_id, installation_ref, repository_id, slot, kind),
    FOREIGN KEY (server_id, installation_ref, repository_id)
        REFERENCES github_runner_repositories (server_id, installation_ref, repository_id)
        ON DELETE CASCADE
);

-- Prefer another server on retry, or rotate from the actual failed slot.
ALTER TABLE github_runner_jobs
    ADD COLUMN failed_server UUID,
    ADD COLUMN failed_slot INTEGER;
