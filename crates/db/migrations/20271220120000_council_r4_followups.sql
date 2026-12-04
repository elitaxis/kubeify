-- Council round 4 follow-ups.

-- What another control-plane instance needs to take over a restore whose
-- job died or was released while the agent may still be writing (DS 7–8
-- N12): the server its command went to and, in Kubernetes mode, the
-- cluster objects to remove and the workloads to scale back once the
-- agent answered. Written before the command is dispatched; older
-- releases never set it.
ALTER TABLE backup_restores ADD COLUMN run_state JSONB;
