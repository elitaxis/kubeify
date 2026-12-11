-- Validates the widened state constraint of `…120000`. Takes SHARE UPDATE
-- EXCLUSIVE only: approvals, dispatches and new requests go on while it
-- scans. Every existing row passed the narrower constraint before, so none
-- fails.
ALTER TABLE deployment_requests VALIDATE CONSTRAINT deployment_requests_state_check;
