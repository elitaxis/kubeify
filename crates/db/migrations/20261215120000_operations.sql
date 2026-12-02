-- Phase 3 operations: container logs, terminal sessions (and optional
-- recordings), one-click databases, scheduled jobs (cron) per app.
--
-- Expand-only: new tables, new defaulted columns.

-- Instance-wide operations settings (one row, see instance_settings).
ALTER TABLE instance_settings
    ADD COLUMN host_shell_enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN terminal_recording           BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN terminal_recording_retention_days INTEGER NOT NULL DEFAULT 30
        CHECK (terminal_recording_retention_days BETWEEN 1 AND 3650),
    ADD COLUMN log_retention_days           INTEGER NOT NULL DEFAULT 7
        CHECK (log_retention_days BETWEEN 1 AND 90),
    ADD COLUMN log_max_bytes_per_resource   BIGINT  NOT NULL DEFAULT 268435456
        CHECK (log_max_bytes_per_resource BETWEEN 1048576 AND 1099511627776);

-- Per-resource log limits (NULL: the instance default; never longer than
-- the instance retention, which decides when whole partitions are dropped).
ALTER TABLE resources
    ADD COLUMN log_retention_days INTEGER CHECK (log_retention_days BETWEEN 1 AND 90),
    ADD COLUMN log_max_bytes      BIGINT  CHECK (log_max_bytes BETWEEN 1048576 AND 1099511627776);

-- Container log lines shipped by agents. Range-partitioned by day on `at`;
-- partitions (`log_lines_pYYYYMMDD`) are created ahead of time by the
-- control plane and dropped whole once older than the instance retention.
-- No foreign keys (rows outlive nothing: partitions are dropped, resource
-- deletion removes its rows in the background).
CREATE SEQUENCE log_lines_seq AS BIGINT;
CREATE TABLE log_lines (
    seq           BIGINT      NOT NULL DEFAULT nextval('log_lines_seq'),
    at            TIMESTAMPTZ NOT NULL,
    resource_id   UUID        NOT NULL,
    server_id     UUID        NOT NULL,
    container     TEXT        NOT NULL,
    replica       INTEGER     NOT NULL DEFAULT 0,
    deployment_id UUID,
    -- replica, hook, job.
    role          TEXT        NOT NULL DEFAULT 'replica',
    -- 1 stdout, 2 stderr.
    stream        SMALLINT    NOT NULL CHECK (stream IN (1, 2)),
    -- Heuristic: 0 unknown, 1 debug, 2 info, 3 warn, 4 error.
    level         SMALLINT    NOT NULL DEFAULT 0,
    -- Secret values already scrubbed.
    line          TEXT        NOT NULL,
    received_at   TIMESTAMPTZ NOT NULL DEFAULT now()
) PARTITION BY RANGE (at);
CREATE INDEX log_lines_resource_at_idx ON log_lines (resource_id, at DESC, seq DESC);
CREATE INDEX log_lines_resource_seq_idx ON log_lines (resource_id, seq);

-- Bytes and lines stored per resource and day (size caps, usage views).
CREATE TABLE log_usage (
    resource_id UUID   NOT NULL,
    day         DATE   NOT NULL,
    bytes       BIGINT NOT NULL DEFAULT 0,
    lines       BIGINT NOT NULL DEFAULT 0,
    dropped     BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (resource_id, day)
);

-- Interactive terminals: container exec and host shells. Every session is
-- recorded here (who, when, target, duration, bytes) and in the audit log.
CREATE TABLE terminal_sessions (
    id             UUID        PRIMARY KEY,
    kind           TEXT        NOT NULL CHECK (kind IN ('container', 'host_shell')),
    -- NULL for host shells.
    org_id         UUID        REFERENCES orgs (id) ON DELETE CASCADE,
    project_id     UUID,
    environment_id UUID,
    resource_id    UUID,
    server_id      UUID        NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    container      TEXT,
    command        TEXT[]      NOT NULL DEFAULT '{}',
    user_id        UUID        REFERENCES users (id) ON DELETE SET NULL,
    user_label     TEXT        NOT NULL,
    ip             INET,
    user_agent     TEXT,
    -- pending (host-shell ticket issued), open, closed.
    state          TEXT        NOT NULL DEFAULT 'open' CHECK (state IN ('pending', 'open', 'closed')),
    -- SHA-256 of a host-shell ticket (single use, short-lived).
    ticket_hash    BYTEA,
    ticket_expires_at TIMESTAMPTZ,
    session_id     UUID,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at     TIMESTAMPTZ,
    last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at       TIMESTAMPTZ,
    bytes_in       BIGINT      NOT NULL DEFAULT 0,
    bytes_out      BIGINT      NOT NULL DEFAULT 0,
    exit_code      BIGINT,
    close_reason   TEXT,
    recorded       BOOLEAN     NOT NULL DEFAULT FALSE,
    recording_purge_after TIMESTAMPTZ
);
CREATE INDEX terminal_sessions_org_idx ON terminal_sessions (org_id, created_at DESC);
CREATE INDEX terminal_sessions_user_open_idx ON terminal_sessions (user_id) WHERE state <> 'closed';
CREATE UNIQUE INDEX terminal_sessions_ticket_key ON terminal_sessions (ticket_hash) WHERE ticket_hash IS NOT NULL;

-- Optional full session recordings (asciicast v2 events), encrypted with
-- the org data key (container terminals) or the instance key (host
-- shells), in chunks.
CREATE TABLE terminal_recordings (
    session_id UUID    NOT NULL REFERENCES terminal_sessions (id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL,
    ciphertext BYTEA   NOT NULL,
    PRIMARY KEY (session_id, seq)
);

-- One-click databases: resources of kind `database` with their engine.
-- Credentials are secret variables of the resource (encrypted).
CREATE TABLE database_settings (
    resource_id   UUID        PRIMARY KEY REFERENCES resources (id) ON DELETE CASCADE,
    engine        TEXT        NOT NULL CHECK (engine IN ('postgres', 'mysql', 'mariadb', 'mongodb', 'redis', 'valkey')),
    version       TEXT        NOT NULL,
    -- Published on the server's address (off by default).
    public        BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Scheduled jobs of an app: a command run in a one-off container from the
-- app's current release.
CREATE TABLE cron_jobs (
    id                UUID        PRIMARY KEY,
    org_id            UUID        NOT NULL,
    resource_id       UUID        NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    slug              TEXT        NOT NULL,
    name              TEXT        NOT NULL,
    schedule          TEXT        NOT NULL,
    timezone          TEXT        NOT NULL DEFAULT 'UTC',
    command           TEXT[]      NOT NULL,
    concurrency       TEXT        NOT NULL DEFAULT 'forbid' CHECK (concurrency IN ('forbid', 'allow', 'replace')),
    timeout_seconds   INTEGER     NOT NULL DEFAULT 600 CHECK (timeout_seconds BETWEEN 1 AND 3600),
    -- A slot more than this late is skipped (missed-run policy).
    starting_deadline_seconds INTEGER NOT NULL DEFAULT 300 CHECK (starting_deadline_seconds BETWEEN 0 AND 86400),
    enabled           BOOLEAN     NOT NULL DEFAULT TRUE,
    next_run_at       TIMESTAMPTZ,
    created_by        UUID        REFERENCES users (id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX cron_jobs_slug_key ON cron_jobs (resource_id, slug);
CREATE INDEX cron_jobs_due_idx ON cron_jobs (next_run_at) WHERE enabled;

CREATE TABLE cron_runs (
    id               UUID        PRIMARY KEY,
    cron_job_id      UUID        NOT NULL REFERENCES cron_jobs (id) ON DELETE CASCADE,
    -- The scheduled slot (manual runs: the request time).
    slot_at          TIMESTAMPTZ NOT NULL,
    trigger          TEXT        NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    state            TEXT        NOT NULL DEFAULT 'queued'
                         CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'timed_out', 'skipped', 'cancelled')),
    -- Why it was skipped or failed.
    message          TEXT        NOT NULL DEFAULT '',
    -- Slots skipped before this one (missed-run policy).
    missed           INTEGER     NOT NULL DEFAULT 0,
    deployment_id    UUID,
    image            TEXT,
    job_id           UUID,
    agent_command_id UUID,
    exit_code        BIGINT,
    requested_by     UUID        REFERENCES users (id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ
);
CREATE INDEX cron_runs_job_idx ON cron_runs (cron_job_id, created_at DESC);
CREATE UNIQUE INDEX cron_runs_slot_key ON cron_runs (cron_job_id, slot_at) WHERE trigger = 'schedule';
CREATE INDEX cron_runs_active_idx ON cron_runs (cron_job_id) WHERE state IN ('queued', 'running');

COMMENT ON TABLE log_lines IS 'Container logs (scrubbed), partitioned by day; see docs/architecture.md "Logs".';
COMMENT ON TABLE terminal_sessions IS 'Every terminal session (container exec, host shell): who, when, target, duration, bytes.';
COMMENT ON TABLE cron_jobs IS 'Scheduled jobs of an app (run in one-off containers from its current release).';
