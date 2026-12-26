-- Which repositories of a GitHub installation get pull requests and issues
-- for image vulnerabilities, as saved in the dashboard or API. No row:
-- the repositories in `deploy.vulnerability_remediation`; a row replaces
-- them for its installation.
-- Expand-only: a new table.
CREATE TABLE github_remediation_policies (
    installation_ref UUID     PRIMARY KEY REFERENCES github_installations (id) ON DELETE CASCADE,
    -- Repositories in neither list, new ones too.
    default_enabled  BOOLEAN  NOT NULL,
    -- GitHub repository IDs. Not foreign keys: a choice outlives a
    -- repository missing from one listing.
    included         BIGINT[] NOT NULL,
    excluded         BIGINT[] NOT NULL
);
COMMENT ON TABLE github_remediation_policies IS 'Per-installation choice of repositories that get vulnerability pull requests and issues.';
