-- Validates the widened state constraint of `…120000`. Takes SHARE UPDATE
-- EXCLUSIVE only: the host maintenance leader's reads and writes go on
-- while it scans. Every existing row passed the narrower constraint
-- before, so none fails.
ALTER TABLE host_update_runs VALIDATE CONSTRAINT host_update_runs_state_check;
