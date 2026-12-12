-- Managed DNS records, origin certificates and per-host SSL behind
-- Cloudflare (decision n78). Expand-only: new tables, nullable or
-- defaulted columns, and a widened certificate source list (`…120001`
-- validates it); the previous release ignores all of it.
-- Short lock waits: the runner retries a migration that times out behind
-- an open transaction.
SET LOCAL lock_timeout = '5s';

-- Per domain: Cloudflare's proxy for its name when Kubeify manages the
-- record. NULL: automatic (proxied when Cloudflare's Universal SSL
-- certificate covers the name, i.e. the zone apex or one label under it),
-- TRUE: always proxied, FALSE: DNS only (grey cloud, Let's Encrypt).
ALTER TABLE domains ADD COLUMN cloudflare_proxied BOOLEAN;

-- Whether a connection manages DNS records (on for new connections).
-- Connections migrated from Cloudflare DNS providers (n76) start off, so
-- an upgrade never creates records nobody asked for; an admin turns it on.
ALTER TABLE cloudflare_connections ADD COLUMN manage_dns BOOLEAN NOT NULL DEFAULT TRUE;
-- kubeify:expand-safe: only sets manage_dns, a column added just above that the previous release never reads
UPDATE cloudflare_connections SET manage_dns = FALSE WHERE token_format = 'dns_provider';

-- The instance's own names: proxy preference (NULL: automatic; the
-- ingress host name's automatic choice is DNS only, it is a CNAME target
-- for names outside Cloudflare).
CREATE TABLE cloudflare_name_prefs (
    kind    TEXT PRIMARY KEY CHECK (kind IN ('panel', 'ingress', 'base')),
    proxied BOOLEAN
);

-- Every name whose record Kubeify manages through a connection: what it
-- wants, what it last found and did, and the records it owns there.
CREATE TABLE cloudflare_dns_names (
    hostname       TEXT PRIMARY KEY,
    -- `domain`, `alias` (www alias), `database`, `base` (wildcard of the
    -- generated names), `ingress`, `panel`, `panel_pending`, `fallback`.
    kind           TEXT NOT NULL,
    org_id         UUID REFERENCES orgs (id) ON DELETE CASCADE,
    domain_id      UUID,
    connection_id  UUID NOT NULL REFERENCES cloudflare_connections (id) ON DELETE CASCADE,
    zone_id        TEXT NOT NULL,
    zone_name      TEXT NOT NULL,
    -- Wanted: proxied or not, and the records ([{"type", "content"}]).
    proxied        BOOLEAN NOT NULL,
    desired        JSONB NOT NULL DEFAULT '[]',
    -- `pending`, `ok`, `conflict` (records Kubeify does not own),
    -- `missing_permission`, `waiting` (an ordering step pending), `error`.
    state          TEXT NOT NULL DEFAULT 'pending'
                       CHECK (state IN ('pending', 'ok', 'conflict', 'missing_permission', 'waiting', 'error')),
    detail         TEXT,
    -- Records Kubeify owns at Cloudflare: [{"id", "type", "content", "proxied"}].
    records        JSONB NOT NULL DEFAULT '[]',
    -- The records are proxied at Cloudflare right now (last sync).
    proxied_live   BOOLEAN NOT NULL DEFAULT FALSE,
    -- Conflicting records found at the last sync: [{"id", "type", "content", "proxied"}].
    conflicts      JSONB NOT NULL DEFAULT '[]',
    -- An admin chose to take over the conflicting records.
    take_over      BOOLEAN NOT NULL DEFAULT FALSE,
    -- The certificate the name gets: `origin_ca` or `acme`.
    cert_mode      TEXT NOT NULL DEFAULT 'acme' CHECK (cert_mode IN ('origin_ca', 'acme')),
    synced_at      TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX cloudflare_dns_names_zone_idx ON cloudflare_dns_names (zone_id);
CREATE INDEX cloudflare_dns_names_domain_idx ON cloudflare_dns_names (domain_id);

-- Per zone: Authenticated Origin Pulls and Kubeify's SSL rules.
CREATE TABLE cloudflare_zone_state (
    zone_id        TEXT PRIMARY KEY,
    connection_id  UUID NOT NULL REFERENCES cloudflare_connections (id) ON DELETE CASCADE,
    zone_name      TEXT NOT NULL,
    -- Global AOP (`tls_client_auth`): `on`, `off`, `denied`, `error`, `unknown`.
    aop            TEXT NOT NULL DEFAULT 'unknown',
    aop_detail     TEXT,
    -- The zone's own SSL mode as last read (`off`, `flexible`, `full`, `strict`; NULL unknown).
    ssl_mode       TEXT,
    -- Kubeify's rules in the `http_config_settings` entry point:
    -- [{"id", "ref", "hosts": [...]}], and the ruleset's ID.
    ruleset_id     TEXT,
    rules          JSONB NOT NULL DEFAULT '[]',
    rules_state    TEXT NOT NULL DEFAULT 'none'
                       CHECK (rules_state IN ('none', 'ok', 'missing_permission', 'error')),
    rules_detail   TEXT,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Origin CA certificates (`source = 'origin_ca'`) are issued by
-- Cloudflare for a locally generated key; `cloudflare_cert_id` is
-- Cloudflare's ID (to revoke it) and `dns_provider_id` names the
-- connection that issued it.
ALTER TABLE certificates ADD COLUMN cloudflare_cert_id TEXT;
-- kubeify:expand-safe: only widens the allowed sources; every source the previous release writes stays allowed
ALTER TABLE certificates DROP CONSTRAINT certificates_source_check;
-- kubeify:expand-safe: the widened list accepts every source the previous release writes; NOT VALID skips the scan
ALTER TABLE certificates ADD CONSTRAINT certificates_source_check
    CHECK (source IN ('acme', 'custom', 'origin_ca'))
    NOT VALID;
