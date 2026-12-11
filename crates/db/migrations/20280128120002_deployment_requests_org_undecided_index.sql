-- no-transaction
-- The attention list's undecided requests of an org, guarded ones included
-- (`deployment_requests_org_pending_idx` covers `pending` only). Built
-- concurrently: requests are written by every deploy to a protected
-- environment.
CREATE INDEX CONCURRENTLY IF NOT EXISTS deployment_requests_org_undecided_idx
    ON deployment_requests (org_id, created_at DESC)
    WHERE state IN ('pending', 'pending_guarded');
