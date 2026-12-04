-- Host maintenance (Phase 8): update detection per server, update and
-- reboot runs (durable, one active per server), maintenance windows,
-- instance-wide maintenance policy, Docker prune plans and alert
-- bookkeeping. Expand-only (new tables).

-- Singleton policy.
CREATE TABLE host_maintenance_policy (
    id                      SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    -- Servers of one group (a cluster, or the Docker-mode pool) updated at
    -- the same time.
    concurrency             INTEGER NOT NULL DEFAULT 1 CHECK (concurrency BETWEEN 1 AND 50),
    -- Detect updates on every online server this often.
    detect_interval_minutes INTEGER NOT NULL DEFAULT 360
                                CHECK (detect_interval_minutes BETWEEN 15 AND 10080),
    -- `disk.low` when the root filesystem has less than this share free.
    disk_low_percent        INTEGER NOT NULL DEFAULT 10 CHECK (disk_low_percent BETWEEN 1 AND 50),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by              UUID REFERENCES users (id) ON DELETE SET NULL
);
INSERT INTO host_maintenance_policy (id) VALUES (1);

-- The latest detection per server (the agent's report, normalized).
CREATE TABLE host_update_scans (
    server_id   UUID PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    scanned_at  TIMESTAMPTZ NOT NULL,
    report      JSONB NOT NULL,
    error       TEXT,
    -- Fingerprint of the updates last announced (`update.available`).
    announced   TEXT
);

-- Weekly maintenance windows of a server or a cluster (a server without
-- its own windows uses its cluster's).
CREATE TABLE maintenance_windows (
    id         UUID PRIMARY KEY,
    server_id  UUID REFERENCES servers (id) ON DELETE CASCADE,
    cluster_id UUID REFERENCES clusters (id) ON DELETE CASCADE,
    -- ISO weekdays (1 = Monday .. 7 = Sunday), at least one.
    weekdays   SMALLINT[] NOT NULL CHECK (cardinality(weekdays) BETWEEN 1 AND 7),
    -- Local start `HH:MM` in `timezone`.
    start_time TEXT NOT NULL CHECK (start_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    duration_minutes INTEGER NOT NULL CHECK (duration_minutes BETWEEN 30 AND 1440),
    timezone   TEXT NOT NULL,
    created_by UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((server_id IS NULL) <> (cluster_id IS NULL))
);
CREATE INDEX maintenance_windows_server ON maintenance_windows (server_id);
CREATE INDEX maintenance_windows_cluster ON maintenance_windows (cluster_id);

-- One update or reboot of one server.
CREATE TABLE host_update_runs (
    id                   UUID PRIMARY KEY,
    server_id            UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    -- Concurrency group: `cluster:<id>` or `pool`.
    group_key            TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('update', 'reboot')),
    -- Items with the versions shown when it was requested.
    items                JSONB NOT NULL,
    -- The drain plan (affected resources in stop order) that was confirmed.
    plan                 JSONB NOT NULL DEFAULT '{}'::jsonb,
    timing               TEXT NOT NULL CHECK (timing IN ('now', 'window')),
    state                TEXT NOT NULL DEFAULT 'queued'
                             CHECK (state IN ('scheduled', 'queued', 'running', 'succeeded',
                                              'failed', 'rolled_back', 'cancelled')),
    -- Window runs: the window it may start in.
    window_start         TIMESTAMPTZ,
    window_end           TIMESTAMPTZ,
    -- Per-item steps with state and detail.
    steps                JSONB NOT NULL DEFAULT '[]'::jsonb,
    log                  TEXT NOT NULL DEFAULT '',
    error_code           TEXT,
    error_message        TEXT,
    reboot_required      BOOLEAN NOT NULL DEFAULT false,
    cluster_operation_id UUID,
    job_id               UUID,
    requested_by         UUID REFERENCES users (id) ON DELETE SET NULL,
    cancel_requested_at  TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at           TIMESTAMPTZ,
    finished_at          TIMESTAMPTZ
);
-- At most one unfinished run per server.
CREATE UNIQUE INDEX host_update_runs_one_active ON host_update_runs (server_id)
    WHERE state IN ('scheduled', 'queued', 'running');
CREATE INDEX host_update_runs_server ON host_update_runs (server_id, created_at DESC);
CREATE INDEX host_update_runs_pending ON host_update_runs (state, created_at)
    WHERE state IN ('scheduled', 'queued');

-- Prune plans shown to an admin (executing one needs the plan's ID, so
-- what runs is a subset of what was shown).
CREATE TABLE docker_prune_plans (
    id          UUID PRIMARY KEY,
    server_id   UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    plan        JSONB NOT NULL,
    -- Images that must never be removed (sent again with the execution).
    protected_images TEXT[] NOT NULL DEFAULT '{}',
    created_by  UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    executed_at TIMESTAMPTZ,
    result      JSONB
);
CREATE INDEX docker_prune_plans_server ON docker_prune_plans (server_id, created_at DESC);

-- When an alert was last raised (`disk.low`), to raise it at most daily.
CREATE TABLE host_alerts (
    server_id UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    kind      TEXT NOT NULL,
    raised_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (server_id, kind)
);
