-- Phases 7–8 review fixes (backups, disaster recovery, self-update).
-- Expand-only: new nullable columns and columns with defaults.

-- Self-backup manifests are signed (Ed25519) by a key the control plane
-- keeps, encrypted with the instance data key (purpose
-- `self_backup.manifest_signing_key`); its verify half (`kubeify-sv1-…`)
-- is exported with the recovery key, so a restore checks the signature
-- with a key that did not come from the destination. Replaced together
-- with the recovery key.
ALTER TABLE self_backup_settings
    ADD COLUMN manifest_signing_key BYTEA,
    ADD COLUMN manifest_verify_key  TEXT
        CHECK (manifest_verify_key IS NULL OR length(manifest_verify_key) <= 256);

-- Retention takes a backup out of service before it deletes its copies,
-- under the backup row's lock; a restore or restore test starts only on a
-- backup that is not being pruned (checked under the same lock), and
-- pruning skips backups with a queued or running restore or test.
ALTER TABLE backups ADD COLUMN pruning_at TIMESTAMPTZ;

-- Control-plane hosts an admin declared permanently gone for an update
-- run's contract step (audited): `[{"server_id", "reason", "by", "at"}]`.
-- Contract migrations otherwise wait until every control-plane host and
-- instance runs the new release.
ALTER TABLE self_update_runs
    ADD COLUMN contract_ignored_hosts JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(contract_ignored_hosts) = 'array');
