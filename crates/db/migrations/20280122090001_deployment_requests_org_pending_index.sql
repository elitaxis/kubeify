-- no-transaction
-- The attention list counts an org's pending deployment requests its
-- approvers have not decided. Built concurrently: requests are written by
-- every deploy to a protected environment.
CREATE INDEX CONCURRENTLY IF NOT EXISTS deployment_requests_org_pending_idx
    ON deployment_requests (org_id, created_at DESC) WHERE state = 'pending';
