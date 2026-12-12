-- Cloudflare integration, review round 4 (decision n79). Expand only:
-- the table changed here is new in this release (the previous release
-- never reads it).
SET LOCAL lock_timeout = '5s';

-- Per customer domains zone: the fallback origin Kubeify is about to set
-- (`fallback_attempt`, the record name) and when it started
-- (`fallback_attempt_at`), stored before the PUT and kept apart from
-- ownership (`fallback_set`, recorded only from Cloudflare's answer). A
-- PUT whose answer was lost may still have taken effect: while an attempt
-- is unresolved the zone row and its fallback record stay, and cleanup
-- first reads Cloudflare's current fallback origin (the attempt's own
-- setting is removed; someone else's is kept; unreadable: tried again).
-- kubeify:expand-safe: cloudflare_saas_zones is new in this release; the previous release never reads it
ALTER TABLE cloudflare_saas_zones
    ADD COLUMN fallback_attempt TEXT,
    ADD COLUMN fallback_attempt_at TIMESTAMPTZ;
