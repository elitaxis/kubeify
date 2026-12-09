-- The backup scheduler reads whether anything is in flight on every wake
-- (`backups::scheduler_outlook`). Only `backups.status` had a partial
-- index; these cover its other predicates so an idle install answers from
-- empty indexes instead of scanning `backups` and `backup_restores`.
-- Pruned backups keep `pruning_at`, so the planner overestimates the
-- pruning predicate; the outlook asks for `min(created_at)` of it, which
-- this index answers without a scan.
CREATE INDEX IF NOT EXISTS backups_pruning_idx ON backups (created_at)
    WHERE pruning_at IS NOT NULL AND pruned_at IS NULL;
CREATE INDEX IF NOT EXISTS backups_restore_test_active_idx ON backups (id)
    WHERE restore_test_status IN ('pending', 'running');
CREATE INDEX IF NOT EXISTS backup_restores_active_idx ON backup_restores (status)
    WHERE status IN ('queued', 'running');
