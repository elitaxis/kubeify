-- Cloudflare connections (decision n76): one Cloudflare API token per
-- connection, owned by an org or the instance (org_id NULL), like DNS
-- providers. It replaces the "Cloudflare" DNS provider: existing Cloudflare
-- DNS providers become connections below (same ID, owner, name, sealed
-- token and zones), and DNS-01 for names in a connection's zones uses it.

CREATE TABLE cloudflare_connections (
    id               UUID PRIMARY KEY,
    org_id           UUID REFERENCES orgs (id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    -- The API token, encrypted with the owner's data key. `token_format`
    -- says how: `token` (the token itself, context
    -- `cloudflare_connection.token`) or `dns_provider` (a DNS provider's
    -- credentials JSON `{"api_token": ...}`, context
    -- `dns_provider.credentials`, kept as it was when migrated; resealed
    -- the next time the token is replaced).
    token            BYTEA NOT NULL,
    token_format     TEXT NOT NULL DEFAULT 'token'
                         CHECK (token_format IN ('token', 'dns_provider')),
    -- What Cloudflare reported at the last check.
    token_id         TEXT,
    token_kind       TEXT CHECK (token_kind IN ('user', 'account')),
    token_status     TEXT,
    token_expires_at TIMESTAMPTZ,
    -- Accounts the token sees: [{"id", "name"}].
    accounts         JSONB NOT NULL DEFAULT '[]',
    -- Zones the token sees, with per-capability check results:
    -- [{"id", "name", "status", "account_id", "account_name", "plan",
    --   "capabilities": {"dns_records": "granted" | "denied" | "unknown", ...}}].
    zones            JSONB NOT NULL DEFAULT '[]',
    -- `unchecked` (never checked), `ok` (every capability on every zone),
    -- `limited` (the token works, some capabilities or zones are missing),
    -- `failed` (Cloudflare refused the token: invalid, disabled, expired),
    -- `error` (the check could not complete: network, Cloudflare error).
    status           TEXT NOT NULL DEFAULT 'unchecked'
                         CHECK (status IN ('unchecked', 'ok', 'limited', 'failed', 'error')),
    last_check_at    TIMESTAMPTZ,
    last_check_error TEXT,
    last_ok_at       TIMESTAMPTZ,
    -- Notifications already sent for the current state (`failed`,
    -- `expiring:<unix time>`), so each is sent once.
    alerted          TEXT[] NOT NULL DEFAULT '{}',
    created_by       UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX cloudflare_connections_name_idx
    ON cloudflare_connections (COALESCE(org_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(name));
CREATE INDEX cloudflare_connections_check_idx ON cloudflare_connections (last_check_at NULLS FIRST);

-- Cloudflare's edge address ranges as last fetched from its `/ips` API
-- (one row; the built-in list in kubeify-core applies until it exists).
CREATE TABLE cloudflare_ip_ranges (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    ipv4            TEXT[] NOT NULL,
    ipv6            TEXT[] NOT NULL,
    etag            TEXT,
    fetched_at      TIMESTAMPTZ NOT NULL,
    changed_at      TIMESTAMPTZ NOT NULL,
    last_attempt_at TIMESTAMPTZ NOT NULL,
    last_error      TEXT
);

-- A certificate's `dns_provider_id` and a DNS-01 record's `provider_id`
-- now name a DNS provider or a Cloudflare connection (one ID space:
-- migrated connections keep their provider's ID, new ones get fresh
-- UUIDv7s), so the foreign keys to `dns_providers` go. Deleting a provider
-- or a connection clears the certificates' reference in the same
-- transaction; a reference to something gone falls back to the choice by
-- zone, and leftover DNS-01 records whose provider is gone are forgotten
-- by the sweep.
-- kubeify:expand-safe: the previous release never relies on these foreign keys being enforced; it only reads and writes the columns
ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_dns_provider_id_fkey;
-- kubeify:expand-safe: the previous release never relies on these foreign keys being enforced; it only reads and writes the columns
ALTER TABLE acme_dns_records DROP CONSTRAINT IF EXISTS acme_dns_records_provider_id_fkey;

-- Existing Cloudflare DNS providers become connections. Their
-- `dns_providers` rows stay until the contract migration
-- (20280201120001), so a previous release still running during an update
-- keeps issuing with them; this release ignores Cloudflare rows there.
INSERT INTO cloudflare_connections
    (id, org_id, name, token, token_format, zones, status, created_by, created_at, updated_at)
SELECT p.id, p.org_id, p.name, p.credentials, 'dns_provider',
       COALESCE((SELECT jsonb_agg(jsonb_build_object('name', z) ORDER BY z)
                 FROM unnest(p.zones) AS z), '[]'::jsonb),
       'unchecked', p.created_by, p.created_at, p.updated_at
FROM dns_providers p
WHERE p.kind = 'cloudflare';
