-- Build contexts uploaded by `kubeify build` (decision n88), stored in
-- Postgres so any control-plane instance can serve them to the build
-- server's agent (whichever instance its control stream is on). One row
-- per upload, its bytes in ordered chunks of at most 1 MiB; deleted once
-- the build that used it ended, or after `expires_at` when no build
-- claimed it (housekeeping).
CREATE TABLE build_contexts (
    id              UUID        PRIMARY KEY,
    org_id          UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    resource_id     UUID        NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    -- Who uploaded it (NULL once the user is deleted) and how they were
    -- shown at the time (user name, or "token <prefix> of <user>").
    uploaded_by     UUID        REFERENCES users (id) ON DELETE SET NULL,
    uploaded_label  TEXT        NOT NULL,
    -- `uploading` until every byte arrived and the archive checked out.
    state           TEXT        NOT NULL DEFAULT 'uploading'
                        CHECK (state IN ('uploading', 'ready')),
    compression     TEXT        CHECK (compression IN ('none', 'gzip', 'zstd')),
    size_bytes      BIGINT      NOT NULL DEFAULT 0,
    sha256          TEXT,
    files           BIGINT      NOT NULL DEFAULT 0,
    unpacked_bytes  BIGINT      NOT NULL DEFAULT 0,
    -- The build (deployment) that uses it: at most one, set once.
    deployment_id   UUID        UNIQUE REFERENCES deployments (id) ON DELETE CASCADE,
    -- The build servers allowed to fetch it: each platform group's (n86),
    -- added as its build dispatches.
    server_ids      UUID[]      NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL
);
CREATE INDEX build_contexts_expiry_idx ON build_contexts (expires_at);
CREATE INDEX build_contexts_resource_idx ON build_contexts (resource_id);

CREATE TABLE build_context_chunks (
    context_id  UUID    NOT NULL REFERENCES build_contexts (id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL CHECK (seq >= 0),
    data        BYTEA   NOT NULL CHECK (octet_length(data) BETWEEN 1 AND 1048576),
    PRIMARY KEY (context_id, seq)
);

-- Build-only deployments (`kubeify build` without `--deploy`): trigger
-- `build`. The swap is NOT VALID under a short lock timeout (no scan);
-- `…120001` validates it.
SET LOCAL lock_timeout = '5s';
-- kubeify:expand-safe: only widens the allowed triggers; every trigger the previous release writes stays allowed
ALTER TABLE deployments DROP CONSTRAINT deployments_trigger_check;
-- kubeify:expand-safe: the widened list accepts every trigger the previous release writes; NOT VALID skips the scan
ALTER TABLE deployments ADD CONSTRAINT deployments_trigger_check
    CHECK (trigger IN ('deploy', 'redeploy', 'rollback', 'restart', 'stop', 'start', 'scale', 'build'))
    NOT VALID;
