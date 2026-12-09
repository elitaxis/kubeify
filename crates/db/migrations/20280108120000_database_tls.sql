-- TLS of public one-click databases: renewal without a deploy, public
-- certificates for a linked domain.
--
-- One row per database that serves TLS: what its stored server certificate
-- is (`internal`: Kubeify's CA; `public`: the organization's certificate
-- for the database's linked domain, normally from Let's Encrypt), which
-- material its running container serves (delivered by a deploy or a live
-- reload), and the renewal's last outcome. Additive: the previous release
-- neither reads nor writes it (its deploys keep renewing internal
-- certificates as before).
CREATE TABLE database_tls (
    resource_id UUID PRIMARY KEY REFERENCES resources (id) ON DELETE CASCADE,
    issuer TEXT NOT NULL DEFAULT 'internal' CHECK (issuer IN ('internal', 'public')),
    -- The public certificate installed (`certificates.id` and its
    -- fingerprint); NULL while the internal one is.
    certificate_id UUID,
    certificate_fingerprint TEXT,
    -- Fingerprint of the material the container serves (as in a
    -- deployment's snapshot: SHA-256 prefixes of chain and CA files) and
    -- the deployment that ran when a live reload delivered it.
    delivered_print TEXT,
    delivered_deployment_id UUID,
    renewed_at TIMESTAMPTZ,
    -- The last delivery: `reload`, `redeploy`, `approval` (a deployment
    -- request waits in a protected environment).
    last_delivery TEXT,
    attempted_at TIMESTAMPTZ,
    next_attempt_at TIMESTAMPTZ,
    failures INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    -- Public certificate pending or failing for the linked domain (why the
    -- internal certificate still serves).
    public_pending TEXT,
    -- Expiry alerts raised (once per threshold and expiry).
    alerted_not_after TIMESTAMPTZ,
    alerted_threshold INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
