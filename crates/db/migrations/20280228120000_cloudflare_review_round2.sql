-- Cloudflare integration, review round 2 (decisions n76–n78). Expand
-- only: every table changed here is new in this release (the previous
-- release never reads it).
SET LOCAL lock_timeout = '5s';

-- Per managed name:
-- `authority`: Kubeify's last look at the name's records found nothing it
--   does not own (owned, adopted, taken over, or no record at all). Its
--   SSL rule and its origin-pull association are written only then: a
--   live site someone else runs at the name never inherits them.
-- `adopted_grey`: Kubeify adopted DNS-only records there; under `auto`
--   they stay DNS only until the owner switches the proxy on (adopting
--   never changes how a name behaves).
-- `proxied_off_at`: when Cloudflare stopped proxying it (its records
--   turned DNS only); its SSL rule and origin-pull association stay a
--   while longer, for resolvers still holding Cloudflare's addresses.
-- `wildcard_overlap` / `wildcard_approved`: names under an explicit
--   wildcard route's base that Kubeify does not manage (Cloudflare's
--   wildcard operator matches them too; JSON null: not looked at yet),
--   and the ones an admin accepted ("apply anyway").
-- kubeify:expand-safe: cloudflare_dns_names is new in this release; the previous release never reads it
ALTER TABLE cloudflare_dns_names
    ADD COLUMN authority BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN adopted_grey BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN proxied_off_at TIMESTAMPTZ,
    ADD COLUMN wildcard_overlap JSONB NOT NULL DEFAULT 'null',
    ADD COLUMN wildcard_approved JSONB NOT NULL DEFAULT '[]';
-- `blocked`: Kubeify cannot make Cloudflare check the origin's
-- certificate for the name (no Configuration Rules permission and the
-- zone is not Full (strict)), or the zone is not active yet: nothing is
-- published until that is fixed (the detail names the fix).
-- kubeify:expand-safe: cloudflare_dns_names is new in this release; the previous release never reads it
ALTER TABLE cloudflare_dns_names DROP CONSTRAINT cloudflare_dns_names_state_check;
-- kubeify:expand-safe: cloudflare_dns_names is new in this release; the previous release never reads it
ALTER TABLE cloudflare_dns_names ADD CONSTRAINT cloudflare_dns_names_state_check
    CHECK (state IN ('pending', 'ok', 'conflict', 'missing_permission', 'waiting', 'error',
                     'released', 'blocked'));
-- Names Kubeify had authority over when this migration ran keep it
-- (their records are Kubeify's).
-- kubeify:expand-safe: only sets authority, a column added just above that the previous release never reads
UPDATE cloudflare_dns_names SET authority = TRUE
WHERE state IN ('ok', 'waiting') AND jsonb_array_length(conflicts) = 0;

-- Per zone and connection:
-- `rules_verified_at`: the last time Kubeify read the zone's
--   configuration rules and found its SSL rules in place, after every
--   other rule that sets the SSL mode (a name turns proxied only on a
--   fresh one).
-- `ssl_overrides`: other rules set the SSL mode (`some`), none do
--   (`none`), or they could not be read (`unknown`, no permission).
-- `zone_status` / `zone_status_at`: the zone's status at Cloudflare
--   (`active`, `pending`, ...), read again while names wait for it.
-- `strict_blocked`: names wait because Kubeify cannot write SSL rules and
--   the zone is not Full (strict) (the owner was notified).
-- `inactive_blocked`: names wait because the zone is not active at
--   Cloudflare yet (the owner was notified).
-- kubeify:expand-safe: cloudflare_zone_state is new in this release; the previous release never reads it
ALTER TABLE cloudflare_zone_state
    ADD COLUMN rules_verified_at TIMESTAMPTZ,
    ADD COLUMN ssl_overrides TEXT NOT NULL DEFAULT 'unknown'
        CHECK (ssl_overrides IN ('none', 'some', 'unknown')),
    ADD COLUMN zone_status TEXT,
    ADD COLUMN zone_status_at TIMESTAMPTZ,
    ADD COLUMN strict_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN inactive_blocked BOOLEAN NOT NULL DEFAULT FALSE;

-- Evidence for names Kubeify does not manage: a lookup that failed is
-- unknown, never "not proxied" (the stored observation keeps its time,
-- and old observations no longer count).
-- kubeify:expand-safe: cloudflare_name_evidence is new in this release; the previous release never reads it
ALTER TABLE cloudflare_name_evidence ADD COLUMN failed_at TIMESTAMPTZ;

-- A connection made from a Cloudflare DNS provider never manages DNS
-- records on its own (Sol R2-12, Opus L-f): the contract migration
-- `20280201120001` copies a provider the previous release created late
-- without naming the column, so the column's default is what such a copy
-- gets. This release's API names it when it creates a connection.
-- kubeify:expand-safe: only the default changes; the previous release never writes cloudflare_connections
ALTER TABLE cloudflare_connections ALTER COLUMN manage_dns SET DEFAULT FALSE;
