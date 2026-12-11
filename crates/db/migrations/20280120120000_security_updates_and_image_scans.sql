-- Security updates (decisions n70-n72): automatic security-only host
-- updates inside maintenance windows, and vulnerability scans of deployed
-- images. Expand-only (new columns with defaults, new tables).

-- Instance-wide: install security updates of host packages automatically
-- inside maintenance windows (never reboots), optionally also Docker and
-- containerd (a planned outage of the server's workloads).
ALTER TABLE host_maintenance_policy
    ADD COLUMN auto_security_updates BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN auto_security_include_docker BOOLEAN NOT NULL DEFAULT false;

-- Per server or per cluster: NULL inherits (server → its cluster → the
-- instance).
CREATE TABLE host_maintenance_overrides (
    id                           UUID PRIMARY KEY,
    server_id                    UUID UNIQUE REFERENCES servers (id) ON DELETE CASCADE,
    cluster_id                   UUID UNIQUE REFERENCES clusters (id) ON DELETE CASCADE,
    auto_security_updates        BOOLEAN,
    auto_security_include_docker BOOLEAN,
    updated_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by                   UUID REFERENCES users (id) ON DELETE SET NULL,
    CHECK ((server_id IS NULL) <> (cluster_id IS NULL))
);

-- The last automatic security run of a server and the set of packages it
-- was for: a failed set is not tried again automatically.
CREATE TABLE host_auto_updates (
    server_id   UUID PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    run_id      UUID NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Image vulnerability scanning (singleton).
CREATE TABLE vuln_scan_policy (
    id             SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled        BOOLEAN NOT NULL DEFAULT true,
    -- Scan every running image again this often (new CVEs against
    -- unchanged images).
    interval_hours INTEGER NOT NULL DEFAULT 24 CHECK (interval_hours BETWEEN 6 AND 720),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by     UUID REFERENCES users (id) ON DELETE SET NULL
);
INSERT INTO vuln_scan_policy (id) VALUES (1);

-- Image scans: results per platform image. A reference digest can name a
-- multi-platform index, of which a server runs one platform image (and two
-- servers of one architecture can run different variants, arm/v6 and
-- arm/v7): results are keyed by what the agent scanned, the platform
-- manifest digest the server's containers use (containerd image store) or
-- the image ID (classic store, one platform per image). A rescan replaces
-- the row; rows no target points at are deleted with their targets.
CREATE TABLE image_vuln_scans (
    scan_key         TEXT PRIMARY KEY CHECK (scan_key ~ '^sha256:[0-9a-f]{64}$'),
    -- `manifest` (platform manifest digest) or `image_id`.
    key_kind         TEXT NOT NULL CHECK (key_kind IN ('manifest', 'image_id')),
    -- `linux/arm64/v8` (display).
    platform         TEXT NOT NULL DEFAULT '',
    -- The local image ID scanned.
    image_id         TEXT,
    scanned_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    scanner_version  TEXT,
    db_updated_at    TIMESTAMPTZ,
    critical         INTEGER NOT NULL DEFAULT 0,
    high             INTEGER NOT NULL DEFAULT 0,
    fixable_critical INTEGER NOT NULL DEFAULT 0,
    fixable_high     INTEGER NOT NULL DEFAULT 0,
    -- kubeify_core::vulnscan::Summary (all counts, top findings).
    summary          JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Fixable critical/high IDs last announced (`vulnerability.found`).
    announced        TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- What a server runs: a pinned reference's digest on one server, its scan
-- requests and the outcome of its latest scan. Images no current release
-- runs are deleted 30 days after their last scan.
CREATE TABLE image_scan_targets (
    image_digest  TEXT NOT NULL CHECK (image_digest ~ '^sha256:[0-9a-f]{64}$'),
    server_id     UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    -- The pinned reference to scan (`repo@sha256:…`).
    image_ref     TEXT NOT NULL,
    -- `servers.arch` when it was requested (display).
    arch          TEXT NOT NULL DEFAULT '',
    -- The latest scan's outcome.
    state         TEXT NOT NULL DEFAULT 'pending'
                      CHECK (state IN ('pending', 'ok', 'unavailable', 'failed')),
    -- Why not `ok`, as a code (`agent_outdated`, `server_offline`, ...).
    reason        TEXT,
    error         TEXT,
    attempted_at  TIMESTAMPTZ,
    -- The platform image the latest successful scan found (results).
    scan_key      TEXT REFERENCES image_vuln_scans (scan_key) ON DELETE SET NULL,
    -- A scan is wanted (after a deploy, on schedule, on request).
    requested_at  TIMESTAMPTZ,
    -- Bumped by every new request (or a request under another reference):
    -- a batch's outcome only clears the request generation it claimed.
    generation    BIGINT NOT NULL DEFAULT 0,
    -- The batch (one agent command) that claimed the request.
    batch_id      UUID,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (image_digest, server_id)
);
CREATE INDEX image_scan_targets_requested ON image_scan_targets (server_id, requested_at)
    WHERE requested_at IS NOT NULL;
CREATE INDEX image_scan_targets_scan_key ON image_scan_targets (scan_key)
    WHERE scan_key IS NOT NULL;

-- A claimed batch: one agent command's members as claimed (immutable),
-- `[{image_digest, image_ref, generation}]`. Kept until its outcomes are
-- stored: a new leader resumes the same command (its ID is the command's
-- key) with the same members.
CREATE TABLE image_scan_batches (
    id         UUID PRIMARY KEY,
    server_id  UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    members    JSONB NOT NULL CHECK (jsonb_typeof(members) = 'array'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX image_scan_batches_server ON image_scan_batches (server_id, created_at);
