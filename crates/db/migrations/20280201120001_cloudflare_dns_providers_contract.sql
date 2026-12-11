-- kubeify:phase=contract
-- Cloudflare connections (n76), second half: once no previous release
-- runs, the Cloudflare DNS providers they replaced go. A Cloudflare
-- provider a previous release created after the expand migration ran is
-- copied first (same ID, owner, name and sealed token), and the provider
-- kinds narrow to Route 53 and RFC 2136.

-- The mirror trigger of `20280220120000` (previous release's providers →
-- connections) must not see the deletion below: it would remove the
-- connections the providers became. Its own contract migration drops it
-- too; on a fresh database it does not exist yet.
DROP TRIGGER IF EXISTS kubeify_cloudflare_provider_mirror ON dns_providers;
INSERT INTO cloudflare_connections
    (id, org_id, name, token, token_format, zones, status, created_by, created_at, updated_at)
SELECT p.id, p.org_id,
       -- A connection created since may hold the name already.
       CASE WHEN EXISTS (
                SELECT 1 FROM cloudflare_connections c
                WHERE c.org_id IS NOT DISTINCT FROM p.org_id AND lower(c.name) = lower(p.name))
            THEN left(p.name, 80) || ' (' || left(p.id::text, 8) || ')'
            ELSE p.name END,
       p.credentials, 'dns_provider',
       COALESCE((SELECT jsonb_agg(jsonb_build_object('name', z) ORDER BY z)
                 FROM unnest(p.zones) AS z), '[]'::jsonb),
       'unchecked', p.created_by, p.created_at, p.updated_at
FROM dns_providers p
WHERE p.kind = 'cloudflare'
  AND NOT EXISTS (SELECT 1 FROM cloudflare_connections c WHERE c.id = p.id);

DELETE FROM dns_providers WHERE kind = 'cloudflare';

ALTER TABLE dns_providers DROP CONSTRAINT IF EXISTS dns_providers_kind_check;
ALTER TABLE dns_providers ADD CONSTRAINT dns_providers_kind_check
    CHECK (kind IN ('route53', 'rfc2136'));
