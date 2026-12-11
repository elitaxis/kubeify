-- Automatic host updates wait as `queued_guarded` (Sol R3 B4): a state the
-- previous release's host-maintenance leader never reads (it starts runs in
-- `scheduled` / `queued` as `host_update.run` jobs, which older workers
-- run without the guarded-update safeguards). Only upgraded leaders start
-- them, as `host_update.guarded` jobs. Unlike the usual "widen in N, write
-- in N+1" rule (docs/migrations.md), this release writes the value at
-- once: the point is that the previous release does not match it. It sees
-- such a run only in listings (an unknown state shown as is), and cannot
-- cancel one; an upgraded instance can.
--
-- Under a short `lock_timeout` (Sol R5, docs/migrations.md "Locks during an
-- upgrade"): the constraint swap takes an ACCESS EXCLUSIVE lock and the
-- index builds a SHARE lock; behind an open transaction they wait at most
-- 5 s (the runner then tries again) instead of queueing the host
-- maintenance leader's writes behind them. The widened constraint is added
-- `NOT VALID` (no scan) and validated by `…120001`.
SET LOCAL lock_timeout = '5s';
-- kubeify:expand-safe: only widens the allowed states; every state the previous release writes stays allowed
ALTER TABLE host_update_runs DROP CONSTRAINT host_update_runs_state_check;
-- kubeify:expand-safe: the widened list accepts every state the previous release writes; NOT VALID skips the scan
ALTER TABLE host_update_runs ADD CONSTRAINT host_update_runs_state_check
    CHECK (state IN ('scheduled', 'queued', 'queued_guarded', 'running', 'succeeded',
                     'failed', 'rolled_back', 'cancelled'))
    NOT VALID;
-- At most one unfinished run per server, `queued_guarded` included. Built in
-- this transaction: `host_update_runs` holds one row per update or reboot
-- (small), and the existing index already allows at most one row per server
-- in the other unfinished states, so no row can violate it. The previous
-- release's inserts use `ON CONFLICT DO NOTHING` without a target, so a
-- conflict with this index is its "a run is active" answer.
-- kubeify:expand-safe: no existing row can conflict (one unfinished run per server is already enforced) and the previous release inserts with ON CONFLICT DO NOTHING
CREATE UNIQUE INDEX IF NOT EXISTS host_update_runs_one_unfinished ON host_update_runs (server_id)
    WHERE state IN ('scheduled', 'queued', 'queued_guarded', 'running');
-- Runs waiting to start, including the guarded ones.
CREATE INDEX IF NOT EXISTS host_update_runs_waiting ON host_update_runs (state, created_at)
    WHERE state IN ('scheduled', 'queued', 'queued_guarded');
