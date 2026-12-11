-- Image-update requests wait as `pending_guarded` / `approved_guarded`
-- (Sol R4 K1): states the previous release's approval endpoint and
-- dispatcher never match. Its approve endpoint only decides `pending`
-- requests and its housekeeping only starts `approved` ones, through its
-- `deploy.run` path, which pulls the tag as it is then instead of the digest
-- the update checked. Only upgraded instances decide, start, expire or
-- cancel a guarded request (as `deploy.image_update` jobs); the API shows
-- them as `pending` / `approved`. Like `queued_guarded` (host updates),
-- this release writes the values at once: the point is that the previous
-- release does not match them. What the previous release still does to a
-- guarded request: it lists it under its stored state, and its housekeeping
-- treats it as finished, so it drops the sealed secret bundle (the
-- request then fails at dispatch, `invalid_snapshot`, and the next check
-- asks again) and may free its idempotency key. Neither starts anything.
--
-- Three steps, so ordinary approval traffic never queues behind a long
-- lock (Sol R5, docs/migrations.md "Locks during an upgrade"): this one
-- swaps the constraint for the widened one `NOT VALID` (no scan; checked on
-- every write from now on) under a short `lock_timeout`, so its brief
-- ACCESS EXCLUSIVE lock waits at most 5 s behind an open transaction
-- (the runner then tries again, see `kubeify_db::migrate`);
-- `…120001` validates it (SHARE UPDATE EXCLUSIVE: reads and writes go on);
-- `…120002` moves older open requests to the guarded states.
SET LOCAL lock_timeout = '5s';
-- kubeify:expand-safe: only widens the allowed states; every state the previous release writes stays allowed
ALTER TABLE deployment_requests DROP CONSTRAINT deployment_requests_state_check;
-- kubeify:expand-safe: the widened list accepts every state the previous release writes; NOT VALID skips the scan
ALTER TABLE deployment_requests ADD CONSTRAINT deployment_requests_state_check
    CHECK (state IN ('pending', 'approved', 'pending_guarded', 'approved_guarded', 'dispatched',
                     'rejected', 'expired', 'superseded', 'cancelled', 'failed', 'stale'))
    NOT VALID;
