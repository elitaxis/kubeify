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

-- The latest scan of an image, per digest and platform: an index
-- (multi-platform) digest names a different image on an amd64 and on an
-- arm64 server, so results are kept per CPU architecture of the servers
-- that run it (`servers.arch`). A rescan replaces the row; images no
-- deployment references any more are deleted.
CREATE TABLE image_vuln_scans (
    image_digest     TEXT NOT NULL CHECK (image_digest ~ '^sha256:[0-9a-f]{64}$'),
    -- `servers.arch` of the servers that run it ('' = not reported).
    arch             TEXT NOT NULL DEFAULT '',
    -- The pinned reference scanned (`repo@sha256:…`).
    image_ref        TEXT NOT NULL,
    -- The server that has it (where the next scan runs).
    server_id        UUID REFERENCES servers (id) ON DELETE SET NULL,
    state            TEXT NOT NULL DEFAULT 'pending'
                         CHECK (state IN ('pending', 'ok', 'unavailable', 'failed')),
    -- A scan is wanted (after a deploy, on schedule, on request).
    requested_at     TIMESTAMPTZ,
    -- The batch (one agent command) a wanted scan was claimed for: kept
    -- until its outcome is stored, so a new leader resumes the same
    -- command instead of starting another.
    batch_id         UUID,
    scanned_at       TIMESTAMPTZ,
    -- What the agent actually scanned: the local image ID (platform
    -- specific) and its platform (`linux/arm64`).
    image_id         TEXT,
    platform         TEXT,
    error            TEXT,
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
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (image_digest, arch)
);
CREATE INDEX image_vuln_scans_requested ON image_vuln_scans (server_id, requested_at)
    WHERE requested_at IS NOT NULL;

-- The attention list and the environment's vulnerability list read the
-- current releases of one org.
CREATE INDEX IF NOT EXISTS resources_org_live_idx ON resources (org_id)
    WHERE deleted_at IS NULL;
-- ...and its approvers' pending deployment requests.
CREATE INDEX IF NOT EXISTS deployment_requests_org_pending_idx
    ON deployment_requests (org_id, created_at DESC) WHERE state = 'pending';
