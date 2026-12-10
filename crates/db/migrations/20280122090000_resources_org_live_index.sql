-- no-transaction
-- The attention list and the environment's vulnerability list read the
-- current releases of one org. Built concurrently: `resources` is written
-- by every deploy.
CREATE INDEX CONCURRENTLY IF NOT EXISTS resources_org_live_idx ON resources (org_id)
    WHERE deleted_at IS NULL;
