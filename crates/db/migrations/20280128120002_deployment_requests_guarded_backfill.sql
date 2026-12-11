-- Open image-update requests made before the guarded states (by builds of
-- this release before `…120000`) wait guarded too. Row locks only; a short
-- `lock_timeout` so a request being decided right now makes this wait at
-- most 5 s (the runner then tries again) and nothing waits long behind it.
SET LOCAL lock_timeout = '5s';
-- kubeify:expand-safe: moves only open image-update requests, which the previous release never made, into states it does not match
UPDATE deployment_requests SET state = state || '_guarded'
 WHERE state IN ('pending', 'approved') AND config ? 'image_update';
