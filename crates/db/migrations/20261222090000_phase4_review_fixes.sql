-- Phase 4 review fixes (expand-only: new columns, tables and a widened
-- CHECK).

-- Deployment requests: `stale` — approved against a release that is no
-- longer current (another deploy or an emergency rollback happened since);
-- it never starts and has to be requested again.
ALTER TABLE deployment_requests DROP CONSTRAINT IF EXISTS deployment_requests_state_check;
ALTER TABLE deployment_requests ADD CONSTRAINT deployment_requests_state_check
    CHECK (state IN ('pending', 'approved', 'dispatched', 'rejected', 'expired', 'superseded',
                     'cancelled', 'failed', 'stale'));
-- A one-click database's exposure change waiting with the request: applied
-- (port published or withdrawn) only when the request is dispatched.
ALTER TABLE deployment_requests ADD COLUMN pending_exposure JSONB;

-- When a release's images were removed from its server (or its pushed
-- images from the managed registry). A retired release stays unavailable for
-- rollback even when `keep_images` is raised later.
ALTER TABLE deployments ADD COLUMN images_retired_at TIMESTAMPTZ;

-- Project runtime policy loosenings approved at the org level: rule name ->
-- {"by": user id, "label": who, "at": RFC 3339}. A project override that
-- turns off a rule the org turns on applies only with an approval here;
-- otherwise the org's toggle wins.
ALTER TABLE project_runtime_policies
    ADD COLUMN loosening_approvals JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(loosening_approvals) = 'object');

-- Environments Kubeify created as pull request previews. Survives the
-- preview row (which goes with its app, installation or template), so the
-- leader can find and remove previews nothing tracks any more.
CREATE TABLE github_preview_environments (
    environment_id UUID        PRIMARY KEY REFERENCES environments (id) ON DELETE CASCADE,
    org_id         UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO github_preview_environments (environment_id, org_id)
    SELECT environment_id, org_id FROM github_previews WHERE environment_id IS NOT NULL
    ON CONFLICT DO NOTHING;

-- GitHub deploys waiting for a running deployment of the resource: one row
-- per resource and branch (or pull request) holding the latest event only,
-- so an older push never lands after a newer one.
CREATE TABLE github_pending_deploys (
    resource_id      UUID        NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    key              TEXT        NOT NULL,
    -- Changes when the row is (re)created: the job waiting for it.
    generation       UUID        NOT NULL,
    version          INTEGER     NOT NULL DEFAULT 1,
    org_id           UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    installation_ref UUID        NOT NULL,
    delivery_id      TEXT        NOT NULL,
    received_at      TIMESTAMPTZ NOT NULL,
    origin           JSONB       NOT NULL,
    state            TEXT        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'done')),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (resource_id, key)
);

-- Signed webhook bodies seen (replay protection: the signature covers only
-- the body, not the delivery ID header). Kept 90 days.
CREATE TABLE github_delivery_hashes (
    app_ref     UUID        NOT NULL REFERENCES github_apps (id) ON DELETE CASCADE,
    body_sha256 TEXT        NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_ref, body_sha256)
);
CREATE INDEX github_delivery_hashes_received_idx ON github_delivery_hashes (received_at);

COMMENT ON TABLE github_preview_environments IS 'Environments created as pull request previews.';
COMMENT ON TABLE github_pending_deploys IS 'Latest GitHub deploy waiting per resource and branch.';
COMMENT ON TABLE github_delivery_hashes IS 'SHA-256 of signed webhook bodies (replay protection).';
