-- When each synced GitHub repository was last pushed to (GitHub's
-- `pushed_at`), so the create flow can list recently active repositories
-- first. Expand-only: a nullable column the previous release ignores.
ALTER TABLE github_repositories ADD COLUMN pushed_at TIMESTAMPTZ;
CREATE INDEX github_repositories_pushed_idx
    ON github_repositories (installation_ref, pushed_at DESC NULLS LAST);
