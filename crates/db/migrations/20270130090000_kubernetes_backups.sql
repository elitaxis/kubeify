-- Phase 7: backups of Kubernetes-mode resources (StatefulSet databases,
-- PersistentVolumeClaims). Archives go through the same artifact pipeline
-- as Docker-mode backups (run by an agent with a per-run, short-lived
-- ServiceAccount token); `snapshot` is an optional CSI VolumeSnapshot of a
-- claim, kept in the cluster (not an off-site backup, no destinations).
--
-- Expand-only: new columns with defaults.

ALTER TABLE backup_policies
    ADD COLUMN method TEXT NOT NULL DEFAULT 'archive' CHECK (method IN ('archive', 'snapshot')),
    ADD CONSTRAINT backup_policies_snapshot_volume_check
        CHECK (method = 'archive' OR source_kind = 'volume');

ALTER TABLE backups
    ADD COLUMN method TEXT NOT NULL DEFAULT 'archive' CHECK (method IN ('archive', 'snapshot')),
    -- Kubernetes mode: cluster and namespace it ran in, the per-run access
    -- objects (ServiceAccount, helper pod) to clean up, and for snapshots
    -- the VolumeSnapshot, its class and size.
    ADD COLUMN kubernetes JSONB,
    ADD CONSTRAINT backups_snapshot_volume_check
        CHECK (method = 'archive' OR source_kind = 'volume');

COMMENT ON COLUMN backups.method IS 'archive: dump/tar through the artifact pipeline; snapshot: CSI VolumeSnapshot in the cluster.';
COMMENT ON COLUMN backups.kubernetes IS 'Kubernetes mode: cluster_id, namespace, claim, grant, helper, snapshot details.';
