-- no-transaction
-- Expiry and dispatch of open requests, guarded ones included (the older
-- `deployment_requests_open_idx` covers `pending` / `approved` only and
-- stays for the previous release). Built concurrently: requests are written
-- by every deploy to a protected environment.
CREATE INDEX CONCURRENTLY IF NOT EXISTS deployment_requests_open_all_idx
    ON deployment_requests (expires_at)
    WHERE state IN ('pending', 'approved', 'pending_guarded', 'approved_guarded');
