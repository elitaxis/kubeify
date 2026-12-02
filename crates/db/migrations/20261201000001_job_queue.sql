-- Durable job queue.
--
-- States are TEXT + CHECK rather than a Postgres ENUM so that adding a state
-- later is a plain expand/contract change (see docs/migrations.md).
--
--   queued ──claim──> running ──ok──────────> succeeded
--     ^                 │ ──permanent error─> failed   (dead letter)
--     │                 │ ──cancel──────────> cancelled
--     └──retry/backoff──┘
--   queued ──cancel──> cancelled

CREATE TABLE jobs (
    id                  UUID        PRIMARY KEY,
    kind                TEXT        NOT NULL CHECK (kind <> '' AND length(kind) <= 128),
    payload             JSONB       NOT NULL DEFAULT '{}'::jsonb,
    state               TEXT        NOT NULL DEFAULT 'queued'
                        CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    -- Higher runs first.
    priority            SMALLINT    NOT NULL DEFAULT 0,
    -- Not claimable before this time (delayed jobs and retry backoff).
    run_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Number of times the job has been claimed (incremented on claim).
    attempts            INTEGER     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts        INTEGER     NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
    -- Dedupe key, unique per kind while set. Cleared once the job has been
    -- finished for longer than the queue's idempotency retention window.
    idempotency_key     TEXT        CHECK (idempotency_key IS NULL OR (idempotency_key <> '' AND length(idempotency_key) <= 256)),
    -- Lease: a fresh random token per claim so a stale worker can never
    -- complete a job that was reclaimed after its lease expired.
    lease_id            UUID,
    locked_by           TEXT,
    lease_expires_at    TIMESTAMPTZ,
    heartbeat_at        TIMESTAMPTZ,
    -- Cooperative cancellation request for a running job.
    cancel_requested_at TIMESTAMPTZ,
    cancel_reason       TEXT,
    progress_percent    SMALLINT    CHECK (progress_percent BETWEEN 0 AND 100),
    progress_message    TEXT,
    last_error          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,

    CONSTRAINT jobs_running_has_lease CHECK (
        state <> 'running' OR (lease_id IS NOT NULL AND lease_expires_at IS NOT NULL)
    ),
    CONSTRAINT jobs_terminal_has_finished_at CHECK (
        state NOT IN ('succeeded', 'failed', 'cancelled') OR finished_at IS NOT NULL
    )
);

COMMENT ON TABLE jobs IS 'Durable background jobs (deploys, backups, updates, ...). Claimed with FOR UPDATE SKIP LOCKED.';

-- Claim path: next queued job by priority, then due time.
CREATE INDEX jobs_claim_idx ON jobs (priority DESC, run_at, id) WHERE state = 'queued';
-- Reaper path: running jobs whose lease expired.
CREATE INDEX jobs_lease_idx ON jobs (lease_expires_at) WHERE state = 'running';
-- Idempotency: one job per (kind, key) while the key is retained.
CREATE UNIQUE INDEX jobs_idempotency_idx ON jobs (kind, idempotency_key) WHERE idempotency_key IS NOT NULL;
-- Retention pruning and listing.
CREATE INDEX jobs_finished_idx ON jobs (finished_at) WHERE finished_at IS NOT NULL;
CREATE INDEX jobs_kind_created_idx ON jobs (kind, created_at DESC);
