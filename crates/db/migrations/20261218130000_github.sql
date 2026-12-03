-- Phase 4: the GitHub App integration. GitHub Apps registered by an org
-- (manifest flow or import), their installations and repositories,
-- webhook deliveries, pull request preview environments and the commit
-- statuses Kubeify reports.
--
-- Expand-only: new tables. Secrets (the app's private key, webhook secret
-- and OAuth client secret) are stored only as one envelope-encrypted BYTEA
-- per app (org data key). Installation access tokens are never stored.

-- A GitHub App an org registered. `pending` while the manifest flow runs
-- (the one-time `state` is stored hashed and expires); `active` once
-- GitHub returned the app's credentials.
CREATE TABLE github_apps (
    id                  UUID        PRIMARY KEY,
    org_id              UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    state               TEXT        NOT NULL CHECK (state IN ('pending', 'active')),
    name                TEXT        NOT NULL,
    -- https://github.com or a GitHub Enterprise Server URL, and its REST API.
    web_url             TEXT        NOT NULL,
    api_url             TEXT        NOT NULL,
    -- The GitHub organization the manifest flow creates the app under
    -- (NULL: the signed-in GitHub user's account).
    owner_login         TEXT,
    app_id              BIGINT,
    slug                TEXT,
    client_id           TEXT,
    html_url            TEXT,
    -- Encrypted JSON {"pem", "webhook_secret", "client_secret"}.
    credentials         BYTEA,
    manifest_state_hash TEXT,
    manifest_expires_at TIMESTAMPTZ,
    created_by          UUID        REFERENCES users (id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT github_apps_active_shape CHECK (
        state = 'pending'
        OR (app_id IS NOT NULL AND slug IS NOT NULL AND credentials IS NOT NULL))
);
CREATE UNIQUE INDEX github_apps_app_key ON github_apps (web_url, app_id) WHERE app_id IS NOT NULL;
CREATE INDEX github_apps_org_idx ON github_apps (org_id);

-- Installations of an app (from `installation` webhooks and listings).
CREATE TABLE github_installations (
    id                     UUID        PRIMARY KEY,
    app_ref                UUID        NOT NULL REFERENCES github_apps (id) ON DELETE CASCADE,
    org_id                 UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    installation_id        BIGINT      NOT NULL,
    account_login          TEXT        NOT NULL,
    account_type           TEXT        NOT NULL,
    repository_selection   TEXT        NOT NULL DEFAULT 'selected',
    suspended              BOOLEAN     NOT NULL DEFAULT FALSE,
    repositories_synced_at TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT github_installations_key UNIQUE (app_ref, installation_id)
);
CREATE INDEX github_installations_org_idx ON github_installations (org_id);

-- Repositories an installation can access (cache; refreshed from
-- `installation_repositories` webhooks and listings).
CREATE TABLE github_repositories (
    installation_ref UUID        NOT NULL REFERENCES github_installations (id) ON DELETE CASCADE,
    repository_id    BIGINT      NOT NULL,
    full_name        TEXT        NOT NULL,
    private          BOOLEAN     NOT NULL DEFAULT TRUE,
    default_branch   TEXT        NOT NULL DEFAULT 'main',
    clone_url        TEXT        NOT NULL,
    html_url         TEXT        NOT NULL DEFAULT '',
    archived         BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (installation_ref, repository_id)
);
CREATE INDEX github_repositories_name_idx ON github_repositories (installation_ref, lower(full_name));

-- Webhook deliveries (bounded retention). Deduplicated by GitHub's
-- delivery ID per app; processed by the `github.webhook` job.
CREATE TABLE github_deliveries (
    id              UUID        PRIMARY KEY,
    app_ref         UUID        NOT NULL REFERENCES github_apps (id) ON DELETE CASCADE,
    org_id          UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    delivery_id     TEXT        NOT NULL,
    event           TEXT        NOT NULL,
    action          TEXT,
    installation_id BIGINT,
    repository      TEXT,
    payload         JSONB       NOT NULL,
    state           TEXT        NOT NULL DEFAULT 'queued'
                    CHECK (state IN ('queued', 'processed', 'ignored', 'failed')),
    result          TEXT        NOT NULL DEFAULT '',
    attempts        INTEGER     NOT NULL DEFAULT 0,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at    TIMESTAMPTZ,
    CONSTRAINT github_deliveries_key UNIQUE (app_ref, delivery_id)
);
CREATE INDEX github_deliveries_app_idx ON github_deliveries (app_ref, received_at DESC);
CREATE INDEX github_deliveries_received_idx ON github_deliveries (received_at);

-- Pull request previews of an environment (the template).
CREATE TABLE github_preview_settings (
    environment_id  UUID        PRIMARY KEY REFERENCES environments (id) ON DELETE CASCADE,
    org_id          UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    enabled         BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Copy secret values into previews of pull requests from the same
    -- repository. Previews of forks never get secrets.
    include_secrets BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Build and run pull requests from forks at all.
    fork_previews   BOOLEAN     NOT NULL DEFAULT FALSE,
    max_previews    INTEGER     NOT NULL DEFAULT 5 CHECK (max_previews BETWEEN 1 AND 50),
    ttl_hours       INTEGER     NOT NULL DEFAULT 72 CHECK (ttl_hours BETWEEN 1 AND 720),
    updated_by      UUID        REFERENCES users (id) ON DELETE SET NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One preview per template environment, repository and pull request.
CREATE TABLE github_previews (
    id                      UUID        PRIMARY KEY,
    org_id                  UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    project_id              UUID        NOT NULL,
    template_environment_id UUID        NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    -- The ephemeral environment (NULL once it is gone).
    environment_id          UUID        REFERENCES environments (id) ON DELETE SET NULL,
    installation_ref        UUID        NOT NULL REFERENCES github_installations (id) ON DELETE CASCADE,
    repository_id           BIGINT      NOT NULL,
    repository              TEXT        NOT NULL,
    pull_request            INTEGER     NOT NULL,
    head_sha                TEXT        NOT NULL,
    head_ref                TEXT        NOT NULL DEFAULT '',
    fork                    BOOLEAN     NOT NULL DEFAULT FALSE,
    secrets_included        BOOLEAN     NOT NULL DEFAULT FALSE,
    state                   TEXT        NOT NULL
                            CHECK (state IN ('active', 'closed', 'expired', 'skipped')),
    note                    TEXT        NOT NULL DEFAULT '',
    comment_id              BIGINT,
    comment_hash            TEXT,
    -- Reserved: the preview domain (Phase 5 wildcard preview domains).
    url                     TEXT,
    last_event_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at               TIMESTAMPTZ,
    CONSTRAINT github_previews_key UNIQUE (template_environment_id, repository_id, pull_request)
);
CREATE INDEX github_previews_active_idx ON github_previews (template_environment_id) WHERE state = 'active';
CREATE INDEX github_previews_env_idx ON github_previews (environment_id);

-- Commit statuses Kubeify reports for deployments of GitHub repositories
-- (one context per resource). `desired_*` follows the deployment;
-- `reported_*` is what GitHub last accepted.
CREATE TABLE github_commit_statuses (
    id                   UUID        PRIMARY KEY,
    org_id               UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    installation_ref     UUID        NOT NULL REFERENCES github_installations (id) ON DELETE CASCADE,
    repository           TEXT        NOT NULL,
    sha                  TEXT        NOT NULL,
    context              TEXT        NOT NULL,
    resource_id          UUID        REFERENCES resources (id) ON DELETE CASCADE,
    deployment_id        UUID        REFERENCES deployments (id) ON DELETE SET NULL,
    desired_state        TEXT        NOT NULL CHECK (desired_state IN ('pending', 'success', 'failure', 'error')),
    desired_description  TEXT        NOT NULL DEFAULT '',
    target_url           TEXT,
    reported_state       TEXT,
    reported_description TEXT,
    reported_at          TIMESTAMPTZ,
    attempts             INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error           TEXT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT github_commit_statuses_key UNIQUE (installation_ref, repository, sha, context)
);
CREATE INDEX github_commit_statuses_deployment_idx ON github_commit_statuses (deployment_id);
CREATE INDEX github_commit_statuses_due_idx ON github_commit_statuses (next_attempt_at)
    WHERE reported_state IS DISTINCT FROM desired_state
       OR reported_description IS DISTINCT FROM desired_description;

COMMENT ON TABLE github_apps IS 'GitHub Apps registered by an org (credentials encrypted).';
COMMENT ON TABLE github_deliveries IS 'GitHub webhook deliveries (deduplicated, bounded retention).';
COMMENT ON TABLE github_previews IS 'Pull request preview environments.';
COMMENT ON TABLE github_commit_statuses IS 'Commit statuses reported to GitHub for deployments.';
