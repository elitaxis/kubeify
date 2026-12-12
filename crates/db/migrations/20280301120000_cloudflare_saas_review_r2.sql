-- Customer domains (n79), review round 2: one serialized state machine
-- per customer domain, ownership proof by a pre-check and a time window,
-- the owner's choice on a conflict, stuck cleanups, the end-to-end check
-- per customer domain, and `ssl: full` exceptions per customer domain
-- written through the connection that serves it.
--
-- Every table touched here is new in this (unreleased) release: no earlier
-- release reads or writes them, so the drops below cannot break an older
-- server during a rolling upgrade.

ALTER TABLE custom_hostnames
    -- The lease of the one operation (create, poll, removal) running on
    -- the row: the API and the sync job never talk to Cloudflare about
    -- one customer domain at the same time. An operation never outlives
    -- its lease (a crash lets it expire).
    ADD COLUMN op_token UUID,
    ADD COLUMN op_until TIMESTAMPTZ,
    -- When the last create request answered, failed or timed out: with
    -- `create_requested_at` (now the moment of the pre-check that found
    -- no custom hostname of the name) it bounds the window in which a
    -- custom hostname found later can be Kubeify's.
    ADD COLUMN create_answer_at TIMESTAMPTZ,
    -- A conflict: `existing` (Cloudflare had the name before Kubeify asked)
    -- or `unproven` (found after an unclear create without proof), and
    -- the ID of the custom hostname found (what "This is ours" adopts).
    ADD COLUMN conflict_reason TEXT CHECK (conflict_reason IN ('existing', 'unproven')),
    ADD COLUMN conflict_cf_id TEXT,
    -- Removal at Cloudflare failing: since when, and whether it can never
    -- succeed as things stand (`auth`: the token is refused; `zone_gone`:
    -- the zone is not in the account any more). The owner may then forget
    -- the custom hostname explicitly (audited, listed).
    ADD COLUMN cleanup_failing_since TIMESTAMPTZ,
    ADD COLUMN cleanup_blocked TEXT CHECK (cleanup_blocked IN ('auth', 'zone_gone')),
    -- The end-to-end HTTPS check of this customer domain through
    -- Cloudflare: next check, last result (`reached`, `cloudflare_526`,
    -- `edge_error`, `not_through`), its detail, the last success, and the
    -- first Cloudflare 526 of the current run (two at least 10 minutes
    -- apart ask for the exception).
    ADD COLUMN probe_next_at TIMESTAMPTZ,
    ADD COLUMN probe_result TEXT CHECK (probe_result IN ('reached', 'cloudflare_526', 'edge_error', 'not_through')),
    ADD COLUMN probe_at TIMESTAMPTZ,
    ADD COLUMN probe_detail TEXT,
    ADD COLUMN tls_verified_at TIMESTAMPTZ,
    ADD COLUMN strict_526_at TIMESTAMPTZ,
    -- Kubeify's `ssl: full` exception for this customer domain only:
    -- `none`, `on` (Cloudflare refused Full (strict) twice), `declined`
    -- (the owner removed it; not added again by itself).
    ADD COLUMN ssl_exception TEXT NOT NULL DEFAULT 'none'
        CHECK (ssl_exception IN ('none', 'on', 'declined')),
    ADD COLUMN ssl_exception_at TIMESTAMPTZ;

CREATE INDEX custom_hostnames_probe_due ON custom_hostnames (probe_next_at)
    WHERE probe_next_at IS NOT NULL;

-- An instance admin switched customer domains on with an instance
-- connection: an explicit delegation, so the connection keeps serving the
-- resource when the instance gets a second organization (otherwise the
-- single-organization rule ends and new customer domains are refused).
ALTER TABLE customer_domain_settings
    ADD COLUMN delegated BOOLEAN NOT NULL DEFAULT FALSE;

-- Kubeify's `ssl: full` rules for customer domains, per zone and per
-- connection serving them (never one organization's token for another's
-- names): the host names the rules cover now and how the last write went.
-- The row is the record of what to remove, so its connection stays until
-- the rules are gone.
CREATE TABLE custom_hostname_full_rules (
    zone_id       TEXT NOT NULL CHECK (zone_id <> '' AND length(zone_id) <= 64),
    connection_id UUID NOT NULL REFERENCES cloudflare_connections (id) ON DELETE RESTRICT,
    zone_name     TEXT NOT NULL,
    hosts         TEXT[] NOT NULL DEFAULT '{}',
    state         TEXT NOT NULL DEFAULT 'none'
                      CHECK (state IN ('none', 'ok', 'missing_permission', 'error')),
    detail        TEXT,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (zone_id, connection_id)
);

COMMENT ON TABLE custom_hostname_full_rules IS 'Kubeify''s ssl: full configuration rules for customer domains Cloudflare refused under Full (strict), per zone and connection (n79).';

-- The zone-wide rule of review round 1 is replaced by the rules above.
ALTER TABLE cloudflare_saas_zones
    -- kubeify:expand-safe: the table is new in this release; no earlier release reads it
    DROP COLUMN ssl_full_rule,
    -- kubeify:expand-safe: the table is new in this release; no earlier release reads it
    DROP COLUMN ssl_full_hosts,
    -- kubeify:expand-safe: the table is new in this release; no earlier release reads it
    DROP COLUMN ssl_full_state,
    -- kubeify:expand-safe: the table is new in this release; no earlier release reads it
    DROP COLUMN ssl_full_detail;

-- The key of the end-to-end check's answers: an edge routes
-- `/.well-known/kubeify-origin-check/<nonce>` of a customer domain to the
-- control plane, which answers HMAC-SHA256(key, host + "\n" + nonce);
-- only a request that reached Kubeify's route for that name can carry it.
CREATE TABLE custom_hostname_probe_key (
    id  BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    key BYTEA NOT NULL CHECK (length(key) = 32)
);
INSERT INTO custom_hostname_probe_key (key)
VALUES (decode(replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', ''), 'hex'));

COMMENT ON TABLE custom_hostname_probe_key IS 'Key of the answers to the end-to-end check of customer domains (n79).';
