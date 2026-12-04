-- Kubeify self-backups (Phase 7, control-plane half): backups of the
-- control plane itself — a pg_dump of this database, the secrets master
-- key sealed to the offline recovery key, and the install settings — and
-- what `kubeify restore --from <destination>` needs on a new machine.
--
-- Destinations are the shared `backup_destinations` rows with
-- `org_id IS NULL` (instance-scoped, credentials under the instance data
-- key); the workload half owns that table and its API.

-- Install-wide self-backup settings (exactly one row).
CREATE TABLE self_backup_settings (
    singleton            BOOLEAN     PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    -- Stable ID of this Kubeify installation. Written into every
    -- self-backup manifest and kept by a restore (it is part of the dump).
    installation_id      UUID        NOT NULL DEFAULT gen_random_uuid(),
    -- Scheduled self-backups on/off (on-demand backups work either way).
    enabled              BOOLEAN     NOT NULL DEFAULT FALSE,
    -- 5-field cron expression, evaluated in `timezone` (IANA).
    schedule             TEXT        NOT NULL DEFAULT '0 3 * * *'
                         CHECK (schedule <> '' AND length(schedule) <= 128),
    timezone             TEXT        NOT NULL DEFAULT 'UTC'
                         CHECK (timezone <> '' AND length(timezone) <= 64),
    -- Retention: a backup is kept when any rule keeps it (the newest
    -- `keep_last`, the newest of each of the last `keep_daily` days,
    -- `keep_weekly` ISO weeks, `keep_monthly` months).
    keep_last            INTEGER     NOT NULL DEFAULT 7 CHECK (keep_last BETWEEN 1 AND 1000),
    keep_daily           INTEGER     NOT NULL DEFAULT 0 CHECK (keep_daily BETWEEN 0 AND 1000),
    keep_weekly          INTEGER     NOT NULL DEFAULT 0 CHECK (keep_weekly BETWEEN 0 AND 1000),
    keep_monthly         INTEGER     NOT NULL DEFAULT 0 CHECK (keep_monthly BETWEEN 0 AND 1000),
    -- The offline recovery key's public half (`kubeify-rk1-…`). Every
    -- backup (self and workload) gets a `recovery` key wrap when it is
    -- set; self-backups refuse to run without it. The private half is
    -- never stored anywhere by Kubeify.
    recovery_public_key  TEXT        CHECK (recovery_public_key IS NULL OR length(recovery_public_key) <= 256),
    recovery_key_id      TEXT        CHECK (recovery_key_id IS NULL OR length(recovery_key_id) <= 64),
    recovery_key_set_at  TIMESTAMPTZ,
    recovery_key_set_by  UUID        REFERENCES users (id) ON DELETE SET NULL,
    -- Next scheduled slot (NULL while disabled).
    next_run_at          TIMESTAMPTZ,
    -- What the installer recorded about the control-plane host (prefix,
    -- ports, mode, mesh, panel domain, registry, ...): written into every
    -- self-backup so a restore can rebuild the host the same way.
    install_settings     JSONB       CHECK (install_settings IS NULL OR jsonb_typeof(install_settings) = 'object'),
    install_settings_at  TIMESTAMPTZ,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by           UUID        REFERENCES users (id) ON DELETE SET NULL,
    CHECK ((recovery_public_key IS NULL) = (recovery_key_id IS NULL))
);
INSERT INTO self_backup_settings DEFAULT VALUES;

COMMENT ON TABLE self_backup_settings IS
    'Kubeify self-backup schedule, retention, recovery key (public half) and recorded install settings (single row).';

-- Destinations every self-backup is written to (instance-scoped rows).
CREATE TABLE self_backup_destinations (
    destination_id UUID        PRIMARY KEY REFERENCES backup_destinations (id) ON DELETE CASCADE,
    added_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    added_by       UUID        REFERENCES users (id) ON DELETE SET NULL
);

-- One row per self-backup run (and per missed scheduled slot).
CREATE TABLE self_backups (
    id               UUID        PRIMARY KEY,
    -- partial: written to some destinations, not all; missed: a scheduled
    -- slot that did not run (control plane down past the deadline).
    status           TEXT        NOT NULL
                     CHECK (status IN ('queued', 'running', 'succeeded', 'partial', 'failed', 'cancelled', 'missed')),
    trigger          TEXT        NOT NULL CHECK (trigger IN ('schedule', 'manual', 'cli')),
    -- The scheduled slot (trigger = schedule): at most one run per slot.
    scheduled_for    TIMESTAMPTZ,
    job_id           UUID,
    -- The control-plane host whose agent ran the dump.
    server_id        UUID        REFERENCES servers (id) ON DELETE SET NULL,
    requested_by     UUID        REFERENCES users (id) ON DELETE SET NULL,
    kubeify_version  TEXT        NOT NULL DEFAULT '',
    -- Newest applied migration when the dump was taken.
    schema_version   BIGINT      NOT NULL DEFAULT 0,
    recovery_key_id  TEXT        NOT NULL DEFAULT '',
    plaintext_size   BIGINT      NOT NULL DEFAULT 0,
    stored_size      BIGINT      NOT NULL DEFAULT 0,
    -- [{destination_id, name, ok, error, stored_bytes}]
    destinations     JSONB       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(destinations) = 'array'),
    error            TEXT        NOT NULL DEFAULT '',
    -- missed: how many slots were skipped.
    missed_count     INTEGER     NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    -- Removed from its destinations (retention or by an admin); the row
    -- stays as history.
    pruned_at        TIMESTAMPTZ,
    -- A `kubeify restore` rebuilt the control plane from this backup.
    restored_at      TIMESTAMPTZ
);
CREATE UNIQUE INDEX self_backups_slot ON self_backups (scheduled_for) WHERE scheduled_for IS NOT NULL;
CREATE INDEX self_backups_created ON self_backups (created_at DESC);

COMMENT ON TABLE self_backups IS 'Kubeify self-backup runs, missed slots and their outcome per destination.';
