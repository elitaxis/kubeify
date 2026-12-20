-- Validates the widened trigger constraint of `…120000`. Takes SHARE
-- UPDATE EXCLUSIVE only: deployments go on while it scans. Every existing
-- row passed the narrower constraint before, so none fails.
ALTER TABLE deployments VALIDATE CONSTRAINT deployments_trigger_check;
