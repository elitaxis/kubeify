-- Phase 3: resources, environment variables, deployments, host ports.
--
-- Expand-only: new tables, new nullable/defaulted columns. Secrets (registry
-- credentials, secret variable values, secret file contents, resolved
-- deployment environments) are stored as envelope-encrypted BYTEA with the
-- org's data key; they never appear in plaintext columns.

-- Host port range per server for assigned published ports.
ALTER TABLE servers ADD COLUMN port_range_start INTEGER NOT NULL DEFAULT 20000;
ALTER TABLE servers ADD COLUMN port_range_end   INTEGER NOT NULL DEFAULT 29999;

-- Commands that carry secrets (deploys) store their payload encrypted with
-- the instance data key; the holding instance decrypts it right before
-- sending it over the agent's mTLS stream.
ALTER TABLE agent_commands ADD COLUMN payload_sealed BOOLEAN NOT NULL DEFAULT FALSE;

-- Apps, databases, services, cron jobs and volumes (spec §4). Docker mode:
-- every resource is placed on exactly one server (D11).
CREATE TABLE resources (
    id                    UUID        PRIMARY KEY,
    org_id                UUID        NOT NULL,
    project_id            UUID        NOT NULL,
    environment_id        UUID        NOT NULL,
    kind                  TEXT        NOT NULL
                              CHECK (kind IN ('app', 'database', 'service', 'cron', 'volume')),
    slug                  TEXT        NOT NULL,
    name                  TEXT        NOT NULL,
    description           TEXT        NOT NULL DEFAULT '',
    server_id             UUID        REFERENCES servers (id),
    -- What was asked for: {"server_id": ..., "labels": {...}} (auto when no server_id).
    placement             JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- The validated `ResourceSpec` (no secrets).
    spec                  JSONB       NOT NULL,
    -- Encrypted {"server", "username", "password"} for private registries.
    registry_auth         BYTEA,
    registry_username     TEXT,
    registry_server       TEXT,
    -- `running` or `stopped` (stop/start).
    desired_state         TEXT        NOT NULL DEFAULT 'running'
                              CHECK (desired_state IN ('running', 'stopped')),
    current_deployment_id UUID,
    -- Last container status reported by the agent.
    status                JSONB,
    status_at             TIMESTAMPTZ,
    created_by            UUID        REFERENCES users (id) ON DELETE SET NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at            TIMESTAMPTZ,
    deleted_by            UUID        REFERENCES users (id) ON DELETE SET NULL,
    purge_after           TIMESTAMPTZ,
    CONSTRAINT resources_environment_fk FOREIGN KEY (project_id, environment_id)
        REFERENCES environments (project_id, id) ON DELETE CASCADE,
    CONSTRAINT resources_project_fk FOREIGN KEY (org_id, project_id)
        REFERENCES projects (org_id, id) ON DELETE CASCADE,
    CONSTRAINT resources_environment_id_key UNIQUE (environment_id, id),
    CONSTRAINT resources_soft_delete CHECK ((deleted_at IS NULL) = (purge_after IS NULL)),
    CONSTRAINT resources_spec_object CHECK (jsonb_typeof(spec) = 'object')
);
CREATE UNIQUE INDEX resources_slug_key ON resources (environment_id, slug) WHERE deleted_at IS NULL;
CREATE INDEX resources_server_idx ON resources (server_id) WHERE deleted_at IS NULL;
CREATE INDEX resources_purge_idx ON resources (purge_after) WHERE deleted_at IS NOT NULL;

-- File mounts: content per path (encrypted when secret).
CREATE TABLE resource_files (
    resource_id UUID        NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    path        TEXT        NOT NULL,
    secret      BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Plaintext for non-secret files, ciphertext for secret ones.
    content     BYTEA       NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (resource_id, path)
);

-- Shared variable groups (org-level when project_id is NULL).
CREATE TABLE variable_groups (
    id          UUID        PRIMARY KEY,
    org_id      UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    project_id  UUID,
    slug        TEXT        NOT NULL,
    name        TEXT        NOT NULL,
    description TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT variable_groups_project_fk FOREIGN KEY (org_id, project_id)
        REFERENCES projects (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX variable_groups_slug_key
    ON variable_groups (org_id, project_id, slug) NULLS NOT DISTINCT;

-- Groups attached to resources, in order (later groups win).
CREATE TABLE resource_variable_groups (
    resource_id UUID    NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    group_id    UUID    NOT NULL REFERENCES variable_groups (id) ON DELETE CASCADE,
    position    INTEGER NOT NULL,
    PRIMARY KEY (resource_id, group_id)
);
CREATE INDEX resource_variable_groups_group_idx ON resource_variable_groups (group_id);

-- Variables of an environment, a resource or a group (exactly one owner).
CREATE TABLE variables (
    id             UUID        PRIMARY KEY,
    org_id         UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    environment_id UUID        REFERENCES environments (id) ON DELETE CASCADE,
    resource_id    UUID        REFERENCES resources (id) ON DELETE CASCADE,
    group_id       UUID        REFERENCES variable_groups (id) ON DELETE CASCADE,
    name           TEXT        NOT NULL,
    -- Non-secret values in plaintext; secret values only as ciphertext.
    value          TEXT,
    ciphertext     BYTEA,
    secret         BOOLEAN     NOT NULL DEFAULT FALSE,
    build          BOOLEAN     NOT NULL DEFAULT FALSE,
    runtime        BOOLEAN     NOT NULL DEFAULT TRUE,
    -- New on every change (config hashes reference revisions, never values).
    revision       UUID        NOT NULL,
    created_by     UUID        REFERENCES users (id) ON DELETE SET NULL,
    updated_by     UUID        REFERENCES users (id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT variables_one_owner CHECK (num_nonnulls(environment_id, resource_id, group_id) = 1),
    CONSTRAINT variables_value_storage CHECK (
        (secret AND ciphertext IS NOT NULL AND value IS NULL)
        OR (NOT secret AND value IS NOT NULL AND ciphertext IS NULL))
);
CREATE UNIQUE INDEX variables_name_key
    ON variables (environment_id, resource_id, group_id, name) NULLS NOT DISTINCT;
CREATE INDEX variables_environment_idx ON variables (environment_id) WHERE environment_id IS NOT NULL;
CREATE INDEX variables_resource_idx ON variables (resource_id) WHERE resource_id IS NOT NULL;
CREATE INDEX variables_group_idx ON variables (group_id) WHERE group_id IS NOT NULL;

-- Change history of variables (values only for non-secrets).
CREATE TABLE variable_history (
    id             BIGSERIAL   PRIMARY KEY,
    org_id         UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    environment_id UUID        REFERENCES environments (id) ON DELETE CASCADE,
    resource_id    UUID        REFERENCES resources (id) ON DELETE CASCADE,
    group_id       UUID        REFERENCES variable_groups (id) ON DELETE CASCADE,
    name           TEXT        NOT NULL,
    action         TEXT        NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    secret         BOOLEAN     NOT NULL,
    old_value      TEXT,
    new_value      TEXT,
    -- Which flags changed: {"secret": [false, true], ...}.
    changes        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    actor_user_id  UUID        REFERENCES users (id) ON DELETE SET NULL,
    actor_label    TEXT        NOT NULL,
    at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT variable_history_one_owner CHECK (num_nonnulls(environment_id, resource_id, group_id) = 1)
);
CREATE INDEX variable_history_owner_idx
    ON variable_history (environment_id, resource_id, group_id, id DESC);

-- Deployments: immutable snapshot + state machine + timing per stage.
CREATE TABLE deployments (
    id               UUID        PRIMARY KEY,
    org_id           UUID        NOT NULL,
    project_id       UUID        NOT NULL,
    environment_id   UUID        NOT NULL,
    resource_id      UUID        NOT NULL,
    server_id        UUID        NOT NULL REFERENCES servers (id),
    -- Per resource, 1, 2, 3, ...
    number           INTEGER     NOT NULL,
    trigger          TEXT        NOT NULL
                         CHECK (trigger IN ('deploy', 'redeploy', 'rollback', 'restart', 'stop', 'start', 'scale')),
    state            TEXT        NOT NULL DEFAULT 'queued'
                         CHECK (state IN ('queued', 'building', 'pushing', 'deploying', 'succeeded', 'failed', 'cancelled')),
    -- [{"stage", "state", "started_at", "finished_at", "message"}].
    stages           JSONB       NOT NULL DEFAULT '[]'::jsonb,
    -- The release this deployment runs (itself for deploy/redeploy/rollback;
    -- the current release for restart/scale/start/stop).
    release_id       UUID,
    -- For rollbacks/redeploys: the deployment whose snapshot was reused.
    source_deployment_id UUID,
    -- Image as configured, and pinned by digest once resolved.
    image            TEXT,
    image_digest     TEXT,
    -- Non-secret snapshot (spec, placement, variable names/flags/revisions,
    -- non-secret values) and its hash.
    config           JSONB       NOT NULL DEFAULT '{}'::jsonb,
    config_hash      TEXT        NOT NULL DEFAULT '',
    -- Encrypted resolved runtime environment and file contents.
    secrets_ciphertext BYTEA,
    replicas         INTEGER     NOT NULL DEFAULT 1,
    job_id           UUID,
    agent_command_id UUID,
    idempotency_key  TEXT,
    error_code       TEXT,
    error_message    TEXT,
    -- The previous release kept serving after a failure.
    kept_previous    BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Containers the rollout left running: [{"name", "id"}].
    result           JSONB,
    requested_by     UUID        REFERENCES users (id) ON DELETE SET NULL,
    requested_label  TEXT        NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    CONSTRAINT deployments_resource_fk FOREIGN KEY (environment_id, resource_id)
        REFERENCES resources (environment_id, id) ON DELETE CASCADE,
    CONSTRAINT deployments_number_key UNIQUE (resource_id, number)
);
CREATE INDEX deployments_resource_idx ON deployments (resource_id, number DESC);
-- One deployment in flight per resource.
CREATE UNIQUE INDEX deployments_active_key ON deployments (resource_id)
    WHERE state IN ('queued', 'building', 'pushing', 'deploying');
CREATE UNIQUE INDEX deployments_idempotency_key ON deployments (resource_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

ALTER TABLE resources ADD CONSTRAINT resources_current_deployment_fk
    FOREIGN KEY (current_deployment_id) REFERENCES deployments (id) ON DELETE SET NULL;

-- Deployment logs (capped per deployment by the writer).
CREATE TABLE deployment_logs (
    deployment_id UUID        NOT NULL REFERENCES deployments (id) ON DELETE CASCADE,
    seq           INTEGER     NOT NULL,
    stream        TEXT        NOT NULL CHECK (stream IN ('system', 'stdout', 'stderr')),
    line          TEXT        NOT NULL,
    at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (deployment_id, seq)
);

-- Every host port Kubeify assigned, per server ("what owns each port").
CREATE TABLE port_allocations (
    server_id      UUID        NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    protocol       TEXT        NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    host_port      INTEGER     NOT NULL CHECK (host_port BETWEEN 1 AND 65535),
    resource_id    UUID        NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    container_port INTEGER     NOT NULL CHECK (container_port BETWEEN 1 AND 65535),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, protocol, host_port),
    CONSTRAINT port_allocations_container_key UNIQUE (resource_id, protocol, container_port)
);
CREATE INDEX port_allocations_resource_idx ON port_allocations (resource_id);

COMMENT ON TABLE resources IS 'Resources (spec §4); soft-deleted rows are purged after purge_after.';
COMMENT ON TABLE deployments IS 'Deployment history: immutable snapshots (secrets only encrypted).';
COMMENT ON TABLE port_allocations IS 'Host ports assigned per server; the primary key prevents conflicts.';
