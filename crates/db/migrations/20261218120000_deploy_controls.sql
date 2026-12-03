-- Phase 4: deploy controls (spec §4 "Controlling what gets deployed").
--
-- Expand-only: new tables and one new nullable column on deployments.
-- Protected environments keep using `environments.protected` as the switch;
-- the approval settings, allowed sources and the environment quota live in
-- `environment_controls` (one optional row per environment, defaults when
-- absent).

-- Per-environment deploy controls.
CREATE TABLE environment_controls (
    environment_id        UUID        PRIMARY KEY REFERENCES environments (id) ON DELETE CASCADE,
    org_id                UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    -- Approvals (only when environments.protected).
    required_approvals    SMALLINT    NOT NULL DEFAULT 1 CHECK (required_approvals BETWEEN 1 AND 10),
    -- NULL: anyone holding deploy:approve at the environment. Not a foreign
    -- key: deleting a custom role must not loosen protection, so a missing
    -- role qualifies nobody until the setting is changed.
    approver_role_id      UUID,
    request_ttl_seconds   INTEGER     NOT NULL DEFAULT 86400
                                      CHECK (request_ttl_seconds BETWEEN 300 AND 2592000),
    supersede_pending     BOOLEAN     NOT NULL DEFAULT TRUE,
    -- Allowed sources. Patterns are validated by the API.
    restrict_repositories BOOLEAN     NOT NULL DEFAULT FALSE,
    repositories          JSONB       NOT NULL DEFAULT '[]',
    allow_fork_pull_requests BOOLEAN  NOT NULL DEFAULT FALSE,
    restrict_images       BOOLEAN     NOT NULL DEFAULT FALSE,
    images                JSONB       NOT NULL DEFAULT '[]',
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT environment_controls_repositories_array CHECK (jsonb_typeof(repositories) = 'array'),
    CONSTRAINT environment_controls_images_array CHECK (jsonb_typeof(images) = 'array')
);

COMMENT ON TABLE environment_controls IS 'Approval settings and allowed sources of an environment (defaults when no row).';

-- Deploy freeze windows (one-off or recurring) of an environment.
CREATE TABLE freeze_windows (
    id             UUID        PRIMARY KEY,
    org_id         UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    project_id     UUID        NOT NULL,
    environment_id UUID        NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    name           TEXT        NOT NULL CHECK (name <> '' AND length(name) <= 100),
    reason         TEXT        NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
    enabled        BOOLEAN     NOT NULL DEFAULT TRUE,
    -- {"kind": "one_off", ...} or {"kind": "recurring", ...} (validated by the API).
    schedule       JSONB       NOT NULL,
    created_by     UUID,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX freeze_windows_environment_idx ON freeze_windows (environment_id);

COMMENT ON TABLE freeze_windows IS 'Deploy freeze windows; deploys into the environment are refused while one is active.';

-- Runtime policy toggles of an org (defaults = the built-in policy when no row).
CREATE TABLE org_runtime_policies (
    org_id                     UUID        PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    block_privileged           BOOLEAN     NOT NULL DEFAULT TRUE,
    block_host_network         BOOLEAN     NOT NULL DEFAULT TRUE,
    block_host_path_mounts     BOOLEAN     NOT NULL DEFAULT TRUE,
    block_docker_socket_mounts BOOLEAN     NOT NULL DEFAULT TRUE,
    block_root_user            BOOLEAN     NOT NULL DEFAULT FALSE,
    require_pinned_digest      BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Per-project overrides (NULL = inherit the org's toggle).
CREATE TABLE project_runtime_policies (
    project_id                 UUID        PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    org_id                     UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    block_privileged           BOOLEAN,
    block_host_network         BOOLEAN,
    block_host_path_mounts     BOOLEAN,
    block_docker_socket_mounts BOOLEAN,
    block_root_user            BOOLEAN,
    require_pinned_digest      BOOLEAN,
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Resource quotas of a project (environment_id NULL) or an environment.
-- NULL limits are unlimited.
CREATE TABLE resource_quotas (
    id                  UUID        PRIMARY KEY,
    org_id              UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    project_id          UUID        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id      UUID        REFERENCES environments (id) ON DELETE CASCADE,
    max_resources       INTEGER     CHECK (max_resources >= 0),
    max_replicas        INTEGER     CHECK (max_replicas >= 0),
    max_cpu_millicores  BIGINT      CHECK (max_cpu_millicores >= 0),
    max_memory_mb       BIGINT      CHECK (max_memory_mb >= 0),
    max_storage_mb      BIGINT      CHECK (max_storage_mb >= 0),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX resource_quotas_scope_key ON resource_quotas (project_id, environment_id) NULLS NOT DISTINCT;

-- Deployment requests: deploys into protected environments wait here for
-- approval. The snapshot (configuration, sealed secrets, image, release)
-- is fixed when the request is made; approval enqueues exactly that.
CREATE TABLE deployment_requests (
    id                   UUID        PRIMARY KEY,
    org_id               UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    project_id           UUID        NOT NULL,
    environment_id       UUID        NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    resource_id          UUID        NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    number               INTEGER     NOT NULL,
    trigger              TEXT        NOT NULL,
    -- pending → approved → dispatched | rejected | expired | superseded | cancelled | failed
    state                TEXT        NOT NULL DEFAULT 'pending'
                                     CHECK (state IN ('pending', 'approved', 'dispatched', 'rejected',
                                                      'expired', 'superseded', 'cancelled', 'failed')),
    required_approvals   SMALLINT    NOT NULL,
    approver_role_id     UUID,
    origin               JSONB,
    rollback_to          UUID,
    release_id           UUID,
    source_deployment_id UUID,
    image                TEXT,
    image_digest         TEXT,
    config               JSONB       NOT NULL,
    config_hash          TEXT        NOT NULL,
    secrets_ciphertext   BYTEA,
    replicas             INTEGER     NOT NULL,
    -- The current release when the request was made, and the diff against it.
    base_deployment_id   UUID,
    diff                 JSONB       NOT NULL DEFAULT '{}',
    override_freeze      BOOLEAN     NOT NULL DEFAULT FALSE,
    reason               TEXT        NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
    idempotency_key      TEXT,
    requested_by         UUID,
    requested_label      TEXT        NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at           TIMESTAMPTZ NOT NULL,
    decided_at           TIMESTAMPTZ,
    decided_by           UUID,
    decided_label        TEXT,
    decision_reason      TEXT,
    deployment_id        UUID,
    superseded_by        UUID,
    error_code           TEXT,
    error_message        TEXT
);
CREATE UNIQUE INDEX deployment_requests_number_key ON deployment_requests (resource_id, number);
CREATE UNIQUE INDEX deployment_requests_idempotency_key ON deployment_requests (resource_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX deployment_requests_open_idx ON deployment_requests (expires_at)
    WHERE state IN ('pending', 'approved');
CREATE INDEX deployment_requests_org_idx ON deployment_requests (org_id, created_at DESC);
CREATE INDEX deployment_requests_resource_idx ON deployment_requests (resource_id, created_at DESC);

COMMENT ON TABLE deployment_requests IS 'Deploys into protected environments waiting for (or decided by) approvers.';

-- One decision per user and request.
CREATE TABLE deployment_approvals (
    request_id  UUID        NOT NULL REFERENCES deployment_requests (id) ON DELETE CASCADE,
    user_id     UUID        NOT NULL,
    user_label  TEXT        NOT NULL,
    decision    TEXT        NOT NULL CHECK (decision IN ('approve', 'reject')),
    comment     TEXT        NOT NULL DEFAULT '' CHECK (length(comment) <= 1000),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (request_id, user_id)
);

-- The request a deployment was approved through.
ALTER TABLE deployments ADD COLUMN request_id UUID;
