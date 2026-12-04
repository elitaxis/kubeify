-- no-transaction
-- Counting a class's running jobs per fairness key on every fair claim
-- (Phase 10). Built concurrently: `jobs` is a hot table.
CREATE INDEX CONCURRENTLY IF NOT EXISTS jobs_running_fairness_idx ON jobs (kind, fairness_key)
    WHERE state = 'running' AND fairness_key IS NOT NULL;
