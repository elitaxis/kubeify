-- Council round 2 follow-ups.

-- A self-backup counts as a restorable pre-update point only once the
-- control plane checked its manifest signature (DS 7–8 N1). Rows recorded
-- before this column existed (possibly by an agent that did not sign) are
-- unverified and no longer satisfy the update preflight.
ALTER TABLE self_backups ADD COLUMN verified BOOLEAN NOT NULL DEFAULT false;

-- The agents' mesh backup store moves to its own port (8449): the managed
-- registry listens on 8447 on the mesh address too, and the registry host
-- is often a mesh backup destination. No data is rewritten here (the
-- previous release still reads the row): `kubeify_db::backups::get_settings`
-- reads the old default 8447 as 8449 while the registry is on 8447 too, and
-- changing the registry's port pins that value first (decision n41).
