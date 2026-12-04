-- Kubeify self-update (Phase 8): release discovery, the instance's update
-- settings, rolling update runs with per-step progress, and per-server
-- agent update state. Expand-only (new tables).

-- Singleton: channel, auto-update window, pre-flight and agent batch policy.
CREATE TABLE self_update_settings (
    id                        SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    channel                   TEXT NOT NULL DEFAULT 'stable'
                                  CHECK (channel IN ('stable', 'beta')),
    auto_update               BOOLEAN NOT NULL DEFAULT false,
    -- Weekly window: ISO weekdays (1 = Monday .. 7 = Sunday; empty = every
    -- day), local start time `HH:MM` in `timezone`, length in minutes.
    window_weekdays           SMALLINT[] NOT NULL DEFAULT '{}',
    window_start              TEXT NOT NULL DEFAULT '03:00'
                                  CHECK (window_start ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    window_minutes            INTEGER NOT NULL DEFAULT 120
                                  CHECK (window_minutes BETWEEN 15 AND 1440),
    timezone                  TEXT NOT NULL DEFAULT 'UTC',
    -- Refuse to start without a self-backup younger than this (unless an
    -- administrator overrides it with a reason).
    require_backup            BOOLEAN NOT NULL DEFAULT true,
    backup_max_age_hours      INTEGER NOT NULL DEFAULT 24
                                  CHECK (backup_max_age_hours BETWEEN 1 AND 720),
    agent_batch_size          INTEGER NOT NULL DEFAULT 5
                                  CHECK (agent_batch_size BETWEEN 1 AND 100),
    agent_batch_pause_seconds INTEGER NOT NULL DEFAULT 30
                                  CHECK (agent_batch_pause_seconds BETWEEN 0 AND 3600),
    agent_failure_threshold   INTEGER NOT NULL DEFAULT 0
                                  CHECK (agent_failure_threshold BETWEEN 0 AND 1000),
    last_checked_at           TIMESTAMPTZ,
    last_check_error          TEXT,
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by                UUID REFERENCES users (id) ON DELETE SET NULL
);
INSERT INTO self_update_settings (id) VALUES (1);

-- Signed release manifests the control plane verified (discovered on the
-- channel or uploaded by an administrator for air-gapped installs). The
-- signature is verified again before every use.
CREATE TABLE self_update_releases (
    version       TEXT PRIMARY KEY,
    channel       TEXT NOT NULL CHECK (channel IN ('stable', 'beta')),
    manifest      BYTEA NOT NULL,
    signature     TEXT NOT NULL,
    released_at   TIMESTAMPTZ NOT NULL,
    source        TEXT NOT NULL CHECK (source IN ('channel', 'upload')),
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    uploaded_by   UUID REFERENCES users (id) ON DELETE SET NULL,
    -- The "update available" event was recorded.
    announced_at  TIMESTAMPTZ
);

-- One rolling update (or rollback, or agent-only rollout).
CREATE TABLE self_update_runs (
    id                     UUID PRIMARY KEY,
    kind                   TEXT NOT NULL CHECK (kind IN ('update', 'rollback', 'agents')),
    from_version           TEXT NOT NULL,
    to_version             TEXT NOT NULL,
    state                  TEXT NOT NULL DEFAULT 'queued'
                               CHECK (state IN ('queued', 'running', 'succeeded', 'failed',
                                                'rolled_back', 'cancelled')),
    trigger                TEXT NOT NULL CHECK (trigger IN ('manual', 'auto', 'cli')),
    requested_by           UUID REFERENCES users (id) ON DELETE SET NULL,
    -- Started although the last self-backup was too old (audited).
    backup_override_reason TEXT,
    -- The plan shown before starting (versions, digests, migrations,
    -- control-plane hosts, agent batches).
    plan                   JSONB NOT NULL DEFAULT '{}'::jsonb,
    current_step           TEXT,
    error                  TEXT,
    -- The first control-plane host started its swap: cancel is no longer
    -- possible (a rollback still is, until contract migrations ran).
    point_of_no_return_at  TIMESTAMPTZ,
    contract_applied_at    TIMESTAMPTZ,
    cancel_requested_at    TIMESTAMPTZ,
    job_id                 UUID,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at             TIMESTAMPTZ,
    finished_at            TIMESTAMPTZ
);
-- At most one run at a time.
CREATE UNIQUE INDEX self_update_runs_one_active ON self_update_runs ((true))
    WHERE state IN ('queued', 'running');
CREATE INDEX self_update_runs_created ON self_update_runs (created_at DESC);

-- Per-step progress and logs of a run.
CREATE TABLE self_update_steps (
    run_id      UUID NOT NULL REFERENCES self_update_runs (id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,
    key         TEXT NOT NULL,
    title       TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'running', 'succeeded', 'failed', 'skipped',
                                     'rolled_back', 'cancelled')),
    detail      TEXT NOT NULL DEFAULT '',
    log         TEXT NOT NULL DEFAULT '',
    started_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    PRIMARY KEY (run_id, seq),
    UNIQUE (run_id, key)
);

-- The last agent update per server (a run's batch, or "update this agent").
CREATE TABLE agent_updates (
    server_id    UUID PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    run_id       UUID REFERENCES self_update_runs (id) ON DELETE SET NULL,
    from_version TEXT NOT NULL,
    to_version   TEXT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('queued', 'updating', 'succeeded', 'failed',
                                                'rolled_back')),
    error        TEXT,
    requested_by UUID REFERENCES users (id) ON DELETE SET NULL,
    started_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ
);
