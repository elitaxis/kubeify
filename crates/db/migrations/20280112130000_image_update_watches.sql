-- Image updates (decision n68): an opt-in, per resource watch of the image
-- tags it runs (a single image, or a compose stack's pulled services) for a
-- new digest, rolled out through the normal deploy pipeline. Expand-only:
-- a new table and a new column with a default; older servers ignore them.
CREATE TABLE image_update_watches (
    resource_id        UUID        PRIMARY KEY REFERENCES resources (id) ON DELETE CASCADE,
    org_id             UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    enabled            BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Between checks (jittered by up to a tenth either way).
    interval_seconds   INTEGER     NOT NULL DEFAULT 3600
        CHECK (interval_seconds BETWEEN 300 AND 604800),
    next_check_at      TIMESTAMPTZ,
    last_checked_at    TIMESTAMPTZ,
    -- `up_to_date`, `update_found` (a deployment or request was started),
    -- `waiting` (found, but it could not start yet: freeze window, another
    -- deployment in flight), `skipped` (its deployment did not run: the
    -- configuration changed after the check), `not_eligible` or `error`.
    last_result        TEXT
        CHECK (last_result IN ('up_to_date', 'update_found', 'waiting', 'skipped',
                               'not_eligible', 'error')),
    last_message       TEXT        CHECK (length(last_message) <= 2000),
    -- What the registry answered at the last check:
    -- [{"service": null|"name", "image": "nginx:1.29", "digest": "sha256:…"}].
    latest             JSONB       NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(latest) = 'array'),
    -- The set of digests the last started deployment was for: the same set
    -- is not deployed twice (a failed rollout waits for the next digest).
    last_triggered     TEXT,
    last_deployment_id UUID        REFERENCES deployments (id) ON DELETE SET NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX image_update_watches_due ON image_update_watches (next_check_at) WHERE enabled;

-- A deployment request that must not start a stopped resource (an image
-- update's): checked again against the locked resource when it is
-- dispatched after approval.
ALTER TABLE deployment_requests
    ADD COLUMN only_if_running BOOLEAN NOT NULL DEFAULT false;
