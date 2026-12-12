-- Cloudflare integration, review round 3 (decisions n76–n79). Expand
-- only: every table changed here is new in this release (the previous
-- release never reads it).
SET LOCAL lock_timeout = '5s';

-- Per zone and connection: `overrides_checked_at`, when Kubeify last read
-- the zone's configuration rules (with Config Rules Edit or Read) and
-- found what `ssl_overrides` says. The zone's own Full (strict) counts
-- for a name only on a fresh read that found no other rule setting the
-- SSL mode (an unread or stale `none` is not verified).
-- `ssl_overrides` gains `unreadable`: the token can read no
-- Configuration Rules (neither Edit nor Read), so nothing can be verified.
-- kubeify:expand-safe: cloudflare_zone_state is new in this release; the previous release never reads it
ALTER TABLE cloudflare_zone_state ADD COLUMN overrides_checked_at TIMESTAMPTZ;
-- kubeify:expand-safe: cloudflare_zone_state is new in this release; the previous release never reads it
ALTER TABLE cloudflare_zone_state DROP CONSTRAINT cloudflare_zone_state_ssl_overrides_check;
-- kubeify:expand-safe: cloudflare_zone_state is new in this release; the previous release never reads it
ALTER TABLE cloudflare_zone_state ADD CONSTRAINT cloudflare_zone_state_ssl_overrides_check
    CHECK (ssl_overrides IN ('none', 'some', 'unknown', 'unreadable'));

-- Per managed name: `aop_take_over`, the ID of another client
-- certificate's per-hostname origin-pull association an admin approved
-- replacing with Kubeify's (explicit, audited; one-shot). Until then a
-- foreign association is left alone and the edges require no client
-- certificate for the name (the foreign certificate keeps working).
-- kubeify:expand-safe: cloudflare_dns_names is new in this release; the previous release never reads it
ALTER TABLE cloudflare_dns_names ADD COLUMN aop_take_over TEXT;

-- Per customer domain: `conflict_candidate`, what Cloudflare reported of
-- the custom hostname a conflict found (ID, custom origin, SNI, validation
-- method, minimum TLS version, created), shown to the owner who decides
-- whether it is the app's. Kubeify owns a custom hostname only by the ID
-- Cloudflare returned to its own create.
-- `cleanup_blocked` gains `unproven`: a customer domain being removed
-- without Cloudflare's ID whose name Cloudflare has a custom hostname of;
-- Kubeify cannot tell it is its own, so it is left alone and shown to the
-- owner (its candidate) instead of being removed.
-- kubeify:expand-safe: custom_hostnames is new in this release; the previous release never reads it
ALTER TABLE custom_hostnames ADD COLUMN conflict_candidate JSONB;
-- kubeify:expand-safe: custom_hostnames is new in this release; the previous release never reads it
ALTER TABLE custom_hostnames DROP CONSTRAINT custom_hostnames_cleanup_blocked_check;
-- kubeify:expand-safe: custom_hostnames is new in this release; the previous release never reads it
ALTER TABLE custom_hostnames ADD CONSTRAINT custom_hostnames_cleanup_blocked_check
    CHECK (cleanup_blocked IN ('auth', 'zone_gone', 'unproven'));

-- Per customer domains zone: the fallback origin setting's identity as
-- Cloudflare returned it to Kubeify's own successful PUT (its timestamps,
-- when Cloudflare sends them). Cleanup removes the setting only while it
-- still has that identity; without one it is left and shown for review.
-- kubeify:expand-safe: cloudflare_saas_zones is new in this release; the previous release never reads it
ALTER TABLE cloudflare_saas_zones
    ADD COLUMN fallback_created_at TIMESTAMPTZ,
    ADD COLUMN fallback_updated_at TIMESTAMPTZ;
