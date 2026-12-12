-- A local certificate keeps its UUID on renewal. Track which remote
-- Origin CA serial could still be served by each Traefik (n78).
SET LOCAL lock_timeout = '5s';

CREATE TABLE cloudflare_origin_deliveries (
    server_id       UUID NOT NULL,
    target          TEXT NOT NULL,
    cloudflare_id   TEXT NOT NULL,
    last_revision   BIGINT NOT NULL,
    PRIMARY KEY (server_id, target, cloudflare_id),
    FOREIGN KEY (server_id, target) REFERENCES cert_distributions (server_id, target) ON DELETE CASCADE
);

INSERT INTO cloudflare_origin_deliveries (server_id, target, cloudflare_id, last_revision)
SELECT d.server_id, d.target, c.cloudflare_cert_id, d.desired_revision
FROM cert_distributions d JOIN certificates c ON c.id = ANY(d.certificate_ids)
WHERE c.source = 'origin_ca' AND c.cloudflare_cert_id IS NOT NULL;

-- Renewal and explicit deletion replace or remove the only local copy
-- of the serial. Keep it for the certificate leader until Cloudflare
-- confirms revocation or the owner explicitly leaves the objects there.
CREATE TABLE cloudflare_origin_revocations (
    cloudflare_id   TEXT PRIMARY KEY,
    connection_id   UUID NOT NULL REFERENCES cloudflare_connections (id) ON DELETE CASCADE,
    org_id          UUID REFERENCES orgs (id) ON DELETE CASCADE,
    name            TEXT NOT NULL
);
