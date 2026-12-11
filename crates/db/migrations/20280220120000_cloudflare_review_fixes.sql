-- Cloudflare integration, review fixes (decisions n76, n77, n78). Expand
-- only: every table changed here is new in this release (the previous
-- release never reads it), and the triggers keep the previous release's
-- Cloudflare DNS providers and this release's connections in step while
-- both run (dropped by the contract migration `…120001`).
SET LOCAL lock_timeout = '5s';

-- This installation's marker on the objects it creates at Cloudflare (DNS
-- record comments, configuration rule refs, the custom hostnames'
-- fallback origin record): two Kubeify installations sharing a zone never
-- take each other's objects for their own.
CREATE TABLE cloudflare_instance (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    marker    TEXT NOT NULL CHECK (marker ~ '^[a-z0-9]{10}$')
);
INSERT INTO cloudflare_instance (marker)
VALUES (left(replace(gen_random_uuid()::text, '-', ''), 10));

-- Take-over is one-shot: the record IDs an admin approved (the records
-- shown then), consumed by the next sync. Records that appear later at the
-- name are a conflict again.
-- kubeify:expand-safe: cloudflare_dns_names is new in this release; the previous release never reads it
ALTER TABLE cloudflare_dns_names DROP COLUMN take_over;
ALTER TABLE cloudflare_dns_names ADD COLUMN take_over_ids JSONB NOT NULL DEFAULT '[]';
-- A record Kubeify adopted or took over was proxied (orange): `auto`
-- keeps it proxied (never orange to grey by adopting it).
ALTER TABLE cloudflare_dns_names ADD COLUMN keep_proxied BOOLEAN NOT NULL DEFAULT FALSE;
-- `released`: Kubeify no longer has write authority over the name (its
-- connection stopped managing DNS, was removed, or a second org appeared
-- while an instance connection held an org's name) but keeps observing
-- whether Cloudflare proxies it, so its Origin CA certificate stays in use
-- and HTTPS keeps working. The records stay at Cloudflare as they are.
-- kubeify:expand-safe: cloudflare_dns_names is new in this release; the previous release never reads it
ALTER TABLE cloudflare_dns_names DROP CONSTRAINT cloudflare_dns_names_state_check;
-- kubeify:expand-safe: cloudflare_dns_names is new in this release; the previous release never reads it
ALTER TABLE cloudflare_dns_names ADD CONSTRAINT cloudflare_dns_names_state_check
    CHECK (state IN ('pending', 'ok', 'conflict', 'missing_permission', 'waiting', 'error', 'released'));
-- A released name outlives its connection (the API refuses to remove a
-- connection that still manages names, unless the admin leaves them at
-- Cloudflare): its row keeps the connection's ID as a plain reference.
-- kubeify:expand-safe: cloudflare_dns_names is new in this release; the previous release never reads it
ALTER TABLE cloudflare_dns_names DROP CONSTRAINT cloudflare_dns_names_connection_id_fkey;
CREATE INDEX cloudflare_dns_names_connection_idx ON cloudflare_dns_names (connection_id);

-- Zone-wide state is kept per connection: each connection writes its own
-- configuration rules for its own names (never one owner's token for
-- another owner's names), and reads the zone's settings itself.
-- kubeify:expand-safe: cloudflare_zone_state is new in this release; the previous release never reads it
ALTER TABLE cloudflare_zone_state DROP CONSTRAINT cloudflare_zone_state_pkey;
-- kubeify:expand-safe: cloudflare_zone_state is new in this release; the previous release never reads it
ALTER TABLE cloudflare_zone_state ADD PRIMARY KEY (zone_id, connection_id);
-- Last time the zone's settings and rules were actually read at
-- Cloudflare (`updated_at` moves on every write).
ALTER TABLE cloudflare_zone_state ADD COLUMN refreshed_at TIMESTAMPTZ;
-- Authenticated Origin Pulls with Kubeify's own client certificate
-- (per-hostname AOP): the CA the edges trust for this zone's names, the
-- client certificates uploaded to Cloudflare ([{"id", "pem", "hosts"}]),
-- the hostnames' association state ({"host": "active" | "pending" | ...}),
-- and `aop_mode`: `own` (Kubeify's certificate), `shared` (Cloudflare's
-- shared certificate: the upload is not possible), `none`.
ALTER TABLE cloudflare_zone_state ADD COLUMN aop_mode TEXT NOT NULL DEFAULT 'none'
    CHECK (aop_mode IN ('own', 'shared', 'none'));
ALTER TABLE cloudflare_zone_state ADD COLUMN aop_ca TEXT;
ALTER TABLE cloudflare_zone_state ADD COLUMN aop_certs JSONB NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_zone_state ADD COLUMN aop_hosts JSONB NOT NULL DEFAULT '{}';

-- Evidence that a name Kubeify does not manage is proxied by Cloudflare:
-- it resolved only to Cloudflare's addresses at the last lookup. The
-- Cloudflare-only firewall's `auto` needs it for every such name.
CREATE TABLE cloudflare_name_evidence (
    hostname   TEXT PRIMARY KEY,
    proxied    BOOLEAN NOT NULL,
    resolved   TEXT[] NOT NULL DEFAULT '{}',
    checked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- While the previous release runs (until the contract migration), a
-- Cloudflare DNS provider it creates, rotates or deletes is mirrored into
-- the connection with the same ID, never turning DNS management on.
CREATE FUNCTION kubeify_cloudflare_provider_mirror() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.kind = 'cloudflare' THEN
            DELETE FROM cloudflare_connections c
            WHERE c.id = OLD.id
              AND NOT c.manage_dns
              AND NOT EXISTS (SELECT 1 FROM cloudflare_dns_names n WHERE n.connection_id = c.id)
              AND NOT EXISTS (SELECT 1 FROM cloudflare_zone_state z WHERE z.connection_id = c.id)
              AND NOT EXISTS (SELECT 1 FROM cloudflare_saas_zones s WHERE s.connection_id = c.id)
              AND NOT EXISTS (SELECT 1 FROM customer_domain_settings s WHERE s.connection_id = c.id)
              AND NOT EXISTS (SELECT 1 FROM custom_hostnames h WHERE h.connection_id = c.id);
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.kind <> 'cloudflare' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' THEN
        INSERT INTO cloudflare_connections
            (id, org_id, name, token, token_format, zones, status, manage_dns, created_by,
             created_at, updated_at)
        VALUES (NEW.id, NEW.org_id,
                CASE WHEN EXISTS (
                         SELECT 1 FROM cloudflare_connections c
                         WHERE c.org_id IS NOT DISTINCT FROM NEW.org_id
                           AND lower(c.name) = lower(NEW.name))
                     THEN left(NEW.name, 80) || ' (' || left(NEW.id::text, 8) || ')'
                     ELSE NEW.name END,
                NEW.credentials, 'dns_provider',
                COALESCE((SELECT jsonb_agg(jsonb_build_object('name', z) ORDER BY z)
                          FROM unnest(NEW.zones) AS z), '[]'::jsonb),
                'unchecked', FALSE, NEW.created_by, NEW.created_at, NEW.updated_at)
        ON CONFLICT (id) DO NOTHING;
    ELSIF NEW.credentials IS DISTINCT FROM OLD.credentials THEN
        -- A rotated token: the connection takes it (checked again soon).
        UPDATE cloudflare_connections
        SET token = NEW.credentials, token_format = 'dns_provider', status = 'unchecked',
            last_check_at = NULL, updated_at = now()
        WHERE id = NEW.id;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER kubeify_cloudflare_provider_mirror
    AFTER INSERT OR UPDATE OR DELETE ON dns_providers
    FOR EACH ROW EXECUTE FUNCTION kubeify_cloudflare_provider_mirror();
