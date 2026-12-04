-- Phase 7: workload backups — destinations, schedules (policies) with
-- retention, backup history with per-destination copies, restores and
-- restore tests. Self-backups (control plane) reuse `backup_destinations`
-- with `org_id IS NULL` (instance scope).
--
-- Expand-only: new tables and a settings row.

-- Instance-wide backup settings (single row).
CREATE TABLE backup_settings (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    -- Let S3 endpoints and SFTP hosts resolve to loopback/private/ULA
    -- addresses (metadata and link-local addresses stay refused).
    allow_private_endpoints BOOLEAN NOT NULL DEFAULT FALSE,
    -- TCP port of the mesh backup store on storing servers.
    mesh_store_port INTEGER NOT NULL DEFAULT 8447 CHECK (mesh_store_port BETWEEN 1 AND 65535),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by UUID REFERENCES users (id) ON DELETE SET NULL
);
INSERT INTO backup_settings DEFAULT VALUES;
COMMENT ON TABLE backup_settings IS 'Instance-wide backup settings (single row).';

CREATE TABLE backup_destinations (
    id UUID PRIMARY KEY,
    -- NULL: instance scope (Kubeify self-backups).
    org_id UUID REFERENCES orgs (id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    kind TEXT NOT NULL CHECK (kind IN ('s3', 'sftp', 'local', 'mesh')),
    -- local: the server whose disk holds the backups; mesh: the server
    -- whose agent stores them.
    server_id UUID REFERENCES servers (id) ON DELETE RESTRICT,
    -- kubeify_backup::DestinationConfig as JSON, encrypted with the org
    -- (or instance) data key; credentials never leave it.
    config_ciphertext BYTEA NOT NULL,
    -- The configuration without secrets (what the API shows).
    public_config JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_test_at TIMESTAMPTZ,
    last_test_ok BOOLEAN,
    last_test_message TEXT,
    created_by UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((kind IN ('local', 'mesh')) = (server_id IS NOT NULL))
);
CREATE UNIQUE INDEX backup_destinations_name_key
    ON backup_destinations (COALESCE(org_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(name));
CREATE INDEX backup_destinations_server_idx ON backup_destinations (server_id) WHERE server_id IS NOT NULL;

-- A backup schedule of one resource (database or volume), its
-- destinations and retention.
CREATE TABLE backup_policies (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    resource_id UUID NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    -- database: logical dump of a one-click database; volume: tar archive
    -- of `volume` (a mount name of the resource; a `volume` resource's own
    -- slug).
    source_kind TEXT NOT NULL DEFAULT 'database' CHECK (source_kind IN ('database', 'volume')),
    volume TEXT,
    -- Cron expression (NULL: on demand only) and its IANA time zone.
    schedule TEXT,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    -- Retention (grandfather-father-son): the union of the newest N, the
    -- newest per day for D days, per ISO week for W weeks, per month for
    -- M months is kept; the rest is pruned from every destination.
    keep_last INTEGER NOT NULL DEFAULT 7 CHECK (keep_last BETWEEN 0 AND 1000),
    keep_daily INTEGER NOT NULL DEFAULT 7 CHECK (keep_daily BETWEEN 0 AND 1000),
    keep_weekly INTEGER NOT NULL DEFAULT 4 CHECK (keep_weekly BETWEEN 0 AND 1000),
    keep_monthly INTEGER NOT NULL DEFAULT 6 CHECK (keep_monthly BETWEEN 0 AND 1000),
    -- Restore every successful backup into a throwaway container and verify.
    restore_test BOOLEAN NOT NULL DEFAULT FALSE,
    -- A slot not started within this many seconds is reported missed.
    missed_after_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (missed_after_seconds BETWEEN 60 AND 86400),
    next_run_at TIMESTAMPTZ,
    created_by UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (keep_last + keep_daily + keep_weekly + keep_monthly > 0),
    CHECK ((source_kind = 'volume') = (volume IS NOT NULL)),
    UNIQUE (resource_id, name)
);
CREATE INDEX backup_policies_due_idx ON backup_policies (next_run_at)
    WHERE enabled AND schedule IS NOT NULL;

CREATE TABLE backup_policy_destinations (
    policy_id UUID NOT NULL REFERENCES backup_policies (id) ON DELETE CASCADE,
    destination_id UUID NOT NULL REFERENCES backup_destinations (id) ON DELETE CASCADE,
    PRIMARY KEY (policy_id, destination_id)
);
CREATE INDEX backup_policy_destinations_dest_idx ON backup_policy_destinations (destination_id);

-- One backup (run). Rows outlive the resource (restore to a new one).
CREATE TABLE backups (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    project_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    resource_id UUID REFERENCES resources (id) ON DELETE SET NULL,
    resource_name TEXT NOT NULL,
    policy_id UUID REFERENCES backup_policies (id) ON DELETE SET NULL,
    server_id UUID REFERENCES servers (id) ON DELETE SET NULL,
    trigger TEXT NOT NULL CHECK (trigger IN ('schedule', 'manual', 'pre_restore')),
    -- database: logical dump; volume: tar archive of a named volume.
    source_kind TEXT NOT NULL CHECK (source_kind IN ('database', 'volume')),
    engine TEXT,
    volume TEXT,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'partial', 'failed', 'cancelled')),
    -- Directory on the destinations (workloads/<resource>/<backup>).
    dir TEXT NOT NULL,
    scheduled_for TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    plaintext_size BIGINT,
    stored_size BIGINT,
    -- The manifest written (artifacts, checksums, wrapped keys, MAC).
    manifest JSONB,
    manifest_mac TEXT,
    error TEXT,
    job_id UUID,
    agent_command_id UUID,
    requested_by UUID REFERENCES users (id) ON DELETE SET NULL,
    restore_test_status TEXT CHECK (restore_test_status IN ('pending', 'running', 'passed', 'failed')),
    restore_test_message TEXT,
    restore_test_output TEXT,
    restore_test_at TIMESTAMPTZ,
    -- Retention removed it from every destination.
    pruned_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX backups_resource_idx ON backups (resource_id, created_at DESC);
CREATE INDEX backups_policy_idx ON backups (policy_id, created_at DESC);
CREATE INDEX backups_org_idx ON backups (org_id, created_at DESC);
CREATE INDEX backups_active_idx ON backups (status) WHERE status IN ('queued', 'running');

-- Where a backup is stored.
CREATE TABLE backup_copies (
    backup_id UUID NOT NULL REFERENCES backups (id) ON DELETE CASCADE,
    destination_id UUID NOT NULL REFERENCES backup_destinations (id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('pending', 'stored', 'failed', 'pruned')),
    stored_bytes BIGINT NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (backup_id, destination_id)
);
CREATE INDEX backup_copies_destination_idx ON backup_copies (destination_id);

CREATE TABLE backup_restores (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    backup_id UUID NOT NULL REFERENCES backups (id) ON DELETE CASCADE,
    target_resource_id UUID REFERENCES resources (id) ON DELETE SET NULL,
    target_resource_name TEXT NOT NULL,
    -- same: over the backed-up resource; new: into a resource created for
    -- the restore; other: into another existing resource (another server
    -- or environment).
    mode TEXT NOT NULL CHECK (mode IN ('same', 'new', 'other')),
    destination_id UUID REFERENCES backup_destinations (id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    -- Backup of the target taken right before restoring over it.
    safety_backup_id UUID REFERENCES backups (id) ON DELETE SET NULL,
    error TEXT,
    job_id UUID,
    agent_command_id UUID,
    requested_by UUID REFERENCES users (id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX backup_restores_backup_idx ON backup_restores (backup_id, created_at DESC);
CREATE INDEX backup_restores_target_idx ON backup_restores (target_resource_id, created_at DESC);
CREATE INDEX backup_restores_org_idx ON backup_restores (org_id, created_at DESC);
