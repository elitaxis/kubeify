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
-- kubeify:expand-safe: only widens the allowed states; every state the previous release writes stays allowed
ALTER TABLE deployment_requests DROP CONSTRAINT deployment_requests_state_check;
-- kubeify:expand-safe: the widened list accepts every state the previous release writes
ALTER TABLE deployment_requests ADD CONSTRAINT deployment_requests_state_check
    CHECK (state IN ('pending', 'approved', 'pending_guarded', 'approved_guarded', 'dispatched',
                     'rejected', 'expired', 'superseded', 'cancelled', 'failed', 'stale'));
-- Open image-update requests made before this migration (by builds of this
-- release before the guarded states) wait guarded too.
-- kubeify:expand-safe: moves only open image-update requests, which the previous release never made, into states it does not match
UPDATE deployment_requests SET state = state || '_guarded'
 WHERE state IN ('pending', 'approved') AND config ? 'image_update';
