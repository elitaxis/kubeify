-- Customer domains through Cloudflare for SaaS (decision n79). Expand-only:
-- new tables and a nullable column; older servers ignore them.

-- A zone Kubeify uses for customer domains: its fallback origin, and the
-- DNS record Kubeify created for it (only that record and only a fallback
-- origin Kubeify set are removed when no resource uses the zone any more).
CREATE TABLE cloudflare_saas_zones (
    zone_id            TEXT PRIMARY KEY CHECK (zone_id <> '' AND length(zone_id) <= 64),
    connection_id      UUID NOT NULL REFERENCES cloudflare_connections (id) ON DELETE CASCADE,
    zone_name          TEXT NOT NULL,
    -- The zone's fallback origin (a proxied name in the zone).
    fallback_origin    TEXT,
    -- Kubeify set the fallback origin (and may remove it again).
    fallback_set       BOOLEAN NOT NULL DEFAULT FALSE,
    -- The fallback origin's DNS record, when Kubeify created it.
    fallback_record_id TEXT,
    -- Cloudflare's status of the fallback origin (`active`, `pending_deployment`, ...).
    fallback_status    TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE cloudflare_saas_zones IS 'Zones used for customer domains (Cloudflare for SaaS) and what Kubeify set up there (n79).';

-- Customer domains switched on for a resource (app or compose service: the
-- origin domain names the service).
CREATE TABLE customer_domain_settings (
    resource_id     UUID PRIMARY KEY REFERENCES resources (id) ON DELETE CASCADE,
    org_id          UUID NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    -- The connection and zone (refused deletions keep the reference valid).
    connection_id   UUID NOT NULL REFERENCES cloudflare_connections (id),
    zone_id         TEXT NOT NULL,
    zone_name       TEXT NOT NULL,
    -- The resource's own domain in that zone: Cloudflare's custom origin
    -- (so the TLS name it sends) and the CNAME target customers use.
    origin_hostname TEXT NOT NULL CHECK (origin_hostname = lower(origin_hostname)
                                         AND length(origin_hostname) BETWEEN 3 AND 253),
    -- `ready`, `action_required` (something only the owner can do at
    -- Cloudflare), `error` (Cloudflare could not be asked).
    status          TEXT NOT NULL DEFAULT 'action_required'
                        CHECK (status IN ('ready', 'action_required', 'error')),
    -- [{"kind", "message", "action_url"}]: what is missing.
    problems        JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(problems) = 'array'),
    checked_at      TIMESTAMPTZ,
    created_by      UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX customer_domain_settings_org ON customer_domain_settings (org_id);
CREATE INDEX customer_domain_settings_connection ON customer_domain_settings (connection_id);

COMMENT ON TABLE customer_domain_settings IS 'Resources whose customers may bring their own domains through Cloudflare for SaaS (n79).';

-- One customer domain (a Cloudflare custom hostname). A row outlives its
-- resource (`resource_id` set to NULL) until the sync job removed the
-- custom hostname at Cloudflare.
CREATE TABLE custom_hostnames (
    id              UUID PRIMARY KEY,
    org_id          UUID NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    resource_id     UUID REFERENCES resources (id) ON DELETE SET NULL,
    connection_id   UUID REFERENCES cloudflare_connections (id) ON DELETE SET NULL,
    zone_id         TEXT NOT NULL,
    hostname        TEXT NOT NULL CHECK (hostname = lower(hostname) AND length(hostname) BETWEEN 3 AND 253),
    -- Cloudflare's ID (NULL until Cloudflare accepted it).
    cf_id           TEXT,
    -- Kubeify's summary: `pending` (validation or certificate under way),
    -- `active` (both active at Cloudflare), `failed` (Cloudflare gave up or
    -- blocked it), `deleting` (removal requested; the sync job removes it
    -- at Cloudflare, then the row).
    state           TEXT NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending', 'active', 'failed', 'deleting')),
    -- Cloudflare's own statuses.
    cf_status       TEXT,
    ssl_status      TEXT,
    -- Certificate validation: `http` (automatic once the CNAME is in
    -- place) or `txt` (a record before the switch).
    ssl_method      TEXT NOT NULL DEFAULT 'http' CHECK (ssl_method IN ('http', 'txt')),
    -- Ownership pre-validation: {"txt_name", "txt_value", "http_url", "http_body"}.
    ownership       JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(ownership) = 'object'),
    -- Certificate validation records: [{"txt_name", "txt_value", "http_url", "http_body", ...}].
    ssl_records     JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(ssl_records) = 'array'),
    -- Cloudflare's verification and validation errors.
    errors          TEXT[] NOT NULL DEFAULT '{}',
    ssl_expires_at  TIMESTAMPTZ,
    -- Status polling: attempts since the last change, next poll.
    checks          INTEGER NOT NULL DEFAULT 0,
    next_check_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_checked_at TIMESTAMPTZ,
    last_error      TEXT,
    -- Notification keys already sent (once per state).
    alerted         TEXT[] NOT NULL DEFAULT '{}',
    created_by      UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at    TIMESTAMPTZ
);
CREATE UNIQUE INDEX custom_hostnames_hostname ON custom_hostnames (hostname);
CREATE INDEX custom_hostnames_resource ON custom_hostnames (resource_id);
CREATE INDEX custom_hostnames_org ON custom_hostnames (org_id);
CREATE INDEX custom_hostnames_due ON custom_hostnames (next_check_at);

COMMENT ON TABLE custom_hostnames IS 'Customer domains (Cloudflare for SaaS custom hostnames) and their validation state (n79).';

-- An API token limited to one resource (an app's own token for its
-- customer domains): every other target grants it nothing.
ALTER TABLE api_tokens
    ADD COLUMN resource_id UUID REFERENCES resources (id) ON DELETE CASCADE;
