-- Phase 5 (routing): domains of resources, routing settings (panel
-- domain, bootstrap port, preview domains) and the per-server routing
-- state the control plane pushes to each edge. Expand-only (new tables).

-- A domain routes a host name (optionally under a path prefix) to one
-- container port of a resource (or of one compose service). Host names
-- are lowercase ASCII; (hostname, path_prefix) is unique across the
-- instance and a host name belongs to one org (checked by the API under
-- an advisory lock on the name).
CREATE TABLE domains (
    id                 UUID        PRIMARY KEY,
    org_id             UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    project_id         UUID        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id     UUID        NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    resource_id        UUID        NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    -- Compose service ('' for single-workload resources).
    component          TEXT        NOT NULL DEFAULT '',
    hostname           TEXT        NOT NULL
                                   CHECK (hostname = lower(hostname) AND length(hostname) BETWEEN 3 AND 253),
    path_prefix        TEXT        NOT NULL DEFAULT '/' CHECK (path_prefix LIKE '/%'),
    strip_prefix       BOOLEAN     NOT NULL DEFAULT FALSE,
    target_port        INTEGER     NOT NULL CHECK (target_port BETWEEN 1 AND 65535),
    https_redirect     BOOLEAN     NOT NULL DEFAULT TRUE,
    www_redirect       TEXT        NOT NULL DEFAULT 'none'
                                   CHECK (www_redirect IN ('none', 'www_to_apex', 'apex_to_www')),
    request_headers    JSONB       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(request_headers) = 'object'),
    response_headers   JSONB       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(response_headers) = 'object'),
    ip_allowlist       TEXT[]      NOT NULL DEFAULT '{}',
    rate_limit_average INTEGER,
    rate_limit_burst   INTEGER,
    -- Basic auth: user names in clear (shown), `user:bcrypt` lines sealed
    -- with the org's data key (never returned).
    basic_auth_users   TEXT[]      NOT NULL DEFAULT '{}',
    basic_auth_sealed  BYTEA,
    -- custom: added by a user; generated: auto domain of an environment;
    -- preview: a pull request preview.
    kind               TEXT        NOT NULL DEFAULT 'custom'
                                   CHECK (kind IN ('custom', 'generated', 'preview')),
    created_by         UUID        REFERENCES users (id) ON DELETE SET NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((rate_limit_average IS NULL) = (rate_limit_burst IS NULL)),
    CHECK ((cardinality(basic_auth_users) = 0) = (basic_auth_sealed IS NULL))
);
CREATE UNIQUE INDEX domains_host_path ON domains (hostname, path_prefix);
CREATE INDEX domains_resource ON domains (resource_id);
CREATE INDEX domains_org ON domains (org_id);

-- Instance routing settings (one row).
CREATE TABLE routing_settings (
    singleton           BOOLEAN     PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    -- Dashboard + API on 443 for this host (D8).
    panel_domain        TEXT        CHECK (panel_domain = lower(panel_domain)),
    -- The bootstrap port no longer serves the dashboard (D8).
    bootstrap_disabled  BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Wildcard base for generated names (`apps.example.com`).
    preview_base_domain TEXT        CHECK (preview_base_domain = lower(preview_base_domain)),
    -- Fallback: `<label>.<ip-dashed>.<sslip_suffix>` (off by default:
    -- the DNS service sees which names are looked up).
    sslip_enabled       BOOLEAN     NOT NULL DEFAULT FALSE,
    sslip_suffix        TEXT        NOT NULL DEFAULT 'sslip.io',
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by          UUID        REFERENCES users (id) ON DELETE SET NULL,
    CHECK (NOT bootstrap_disabled OR panel_domain IS NOT NULL)
);
INSERT INTO routing_settings DEFAULT VALUES;

-- Per-org override of the wildcard base.
CREATE TABLE org_routing_settings (
    org_id              UUID        PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    preview_base_domain TEXT        CHECK (preview_base_domain = lower(preview_base_domain)),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Environments whose apps get a generated domain.
CREATE TABLE environment_routing (
    environment_id UUID        PRIMARY KEY REFERENCES environments (id) ON DELETE CASCADE,
    auto_domains   BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- What the control plane pushed to each server's edge, and what the
-- agent reported back.
CREATE TABLE server_routing (
    server_id        UUID        PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    -- Public address used for DNS hints and sslip.io-style names
    -- (overrides what Kubeify observed).
    public_address   TEXT,
    revision         BIGINT      NOT NULL DEFAULT 0,
    -- SHA-256 of the last pushed document (revision bumps only on change).
    spec_hash        TEXT        NOT NULL DEFAULT '',
    applied_revision BIGINT      NOT NULL DEFAULT 0,
    applied_at       TIMESTAMPTZ,
    last_error       TEXT,
    front_door       BOOLEAN     NOT NULL DEFAULT FALSE,
    warnings         TEXT[]      NOT NULL DEFAULT '{}',
    published        TEXT[]      NOT NULL DEFAULT '{}',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
