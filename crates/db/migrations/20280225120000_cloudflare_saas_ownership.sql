-- Customer domains (n79), review round 1: proof of what Kubeify created at
-- Cloudflare, cleanup records that outlive their connection's deletion
-- attempts, and the end-to-end HTTPS check of customer domains.
--
-- Every table touched here is new in this (unreleased) release: no earlier
-- release reads or writes them, so the constraint changes below cannot
-- break an older server during a rolling upgrade.

-- When Kubeify first asked Cloudflare to create the custom hostname (set
-- before the call). A custom hostname found at Cloudflare without an ID
-- recorded (a lost answer, a crash) is Kubeify's only when Cloudflare
-- created it after this moment with Kubeify's settings; otherwise the row
-- is a `conflict` and Cloudflare's object is never changed or removed.
-- `create_origin`: the custom origin that request named (part of the proof;
-- kept after customer domains are switched off, for the removal).
ALTER TABLE custom_hostnames
    ADD COLUMN create_requested_at TIMESTAMPTZ,
    ADD COLUMN create_origin       TEXT;

-- `conflict`: Cloudflare already has a custom hostname of this name that
-- Kubeify did not create.
ALTER TABLE custom_hostnames
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    DROP CONSTRAINT custom_hostnames_state_check;
ALTER TABLE custom_hostnames
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    ADD CONSTRAINT custom_hostnames_state_check
        CHECK (state IN ('pending', 'active', 'failed', 'deleting', 'conflict'));

-- A customer domain's row is Kubeify's only record of what to remove at
-- Cloudflare: neither its connection nor its organization may go while it
-- exists (the API refuses with a reason first).
ALTER TABLE custom_hostnames
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    DROP CONSTRAINT custom_hostnames_connection_id_fkey;
ALTER TABLE custom_hostnames
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    ADD CONSTRAINT custom_hostnames_connection_id_fkey
        FOREIGN KEY (connection_id) REFERENCES cloudflare_connections (id) ON DELETE RESTRICT;
ALTER TABLE custom_hostnames
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    DROP CONSTRAINT custom_hostnames_org_id_fkey;
ALTER TABLE custom_hostnames
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    ADD CONSTRAINT custom_hostnames_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES orgs (id) ON DELETE RESTRICT;

-- Likewise a zone's setup (the fallback origin and the SSL rule Kubeify
-- set) is removed through its connection before the row goes.
ALTER TABLE cloudflare_saas_zones
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    DROP CONSTRAINT cloudflare_saas_zones_connection_id_fkey;
ALTER TABLE cloudflare_saas_zones
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    ADD CONSTRAINT cloudflare_saas_zones_connection_id_fkey
        FOREIGN KEY (connection_id) REFERENCES cloudflare_connections (id) ON DELETE RESTRICT;

-- Kubeify's `ssl: full` configuration rule for this zone's customer
-- domains (added when an HTTPS request to an active customer domain got
-- Cloudflare's 526 under Full (strict); never the zone's own mode):
-- whether it is wanted, the host names it covers now, and how the last
-- write went (`none`, `ok`, `missing_permission`, `error`).
ALTER TABLE cloudflare_saas_zones
    ADD COLUMN ssl_full_rule   BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN ssl_full_hosts  TEXT[]  NOT NULL DEFAULT '{}',
    ADD COLUMN ssl_full_state  TEXT    NOT NULL DEFAULT 'none'
        CHECK (ssl_full_state IN ('none', 'ok', 'missing_permission', 'error')),
    ADD COLUMN ssl_full_detail TEXT;

-- The end-to-end check of a resource's customer domains: the last HTTPS
-- request through Cloudflare that reached the origin, and the last
-- attempt (`{host, status, at, detail}`). `unverified`: nothing blocks,
-- but no such request succeeded yet.
ALTER TABLE customer_domain_settings
    ADD COLUMN tls_verified_at TIMESTAMPTZ,
    ADD COLUMN tls_probe       JSONB;
ALTER TABLE customer_domain_settings
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    DROP CONSTRAINT customer_domain_settings_status_check;
ALTER TABLE customer_domain_settings
    -- kubeify:expand-safe: the table is new in this release; no earlier release writes it
    ADD CONSTRAINT customer_domain_settings_status_check
        CHECK (status IN ('ready', 'unverified', 'action_required', 'error'));
