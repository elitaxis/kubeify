-- Pull requests and issues Kubeify opened on GitHub for the high and
-- critical image findings of repositories an administrator opted in
-- (`deploy.vulnerability_remediation`). One row per repository and set of
-- findings: the claim (a lease), its retries, and what was opened. Kept as
-- long as the installation, so a set is never reported twice.
-- Expand-only: a new table.
CREATE TABLE github_remediations (
    installation_ref UUID        NOT NULL REFERENCES github_installations (id) ON DELETE CASCADE,
    repository_id    BIGINT      NOT NULL,
    -- SHA-256 of the sorted `findings`.
    key              TEXT        NOT NULL CHECK (key ~ '^[0-9a-f]{64}$'),
    -- SHA-256 of each finding: a set covered by a delivered one is not
    -- reported again.
    findings         TEXT[]      NOT NULL,
    attempts         INTEGER     NOT NULL DEFAULT 0,
    -- While an attempt runs: when its lease ends.
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error       TEXT,
    -- What was opened, once it was.
    kind             TEXT        CHECK (kind IN ('pull_request', 'issue')),
    number           BIGINT,
    delivered_at     TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (installation_ref, repository_id, key),
    CHECK (delivered_at IS NULL OR (kind IS NOT NULL AND number IS NOT NULL))
);
COMMENT ON TABLE github_remediations IS 'GitHub pull requests and issues opened for image vulnerabilities (deduplicated per repository).';
