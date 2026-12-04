-- Phase 5 council round 1 fixes (certificates and routing).

-- ACME new-order budget per organization: a token bucket taken under an
-- advisory lock before every new order of a certificate without material
-- (first issuance) and every forced renewal. Scheduled renewals of issued
-- certificates do not take tokens (they come first).
CREATE TABLE acme_order_budget (
    -- `org:<uuid>`.
    bucket     TEXT             PRIMARY KEY,
    tokens     DOUBLE PRECISION NOT NULL,
    updated_at TIMESTAMPTZ      NOT NULL DEFAULT now()
);

-- "Renew now" / "retry now" requests (capped per certificate per day).
CREATE TABLE certificate_forced_renewals (
    certificate_id UUID        NOT NULL REFERENCES certificates (id) ON DELETE CASCADE,
    requested_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX certificate_forced_renewals_idx
    ON certificate_forced_renewals (certificate_id, requested_at);

-- DNS-01 TXT records put in place by an order, removed when the order
-- ends; rows left behind (the process died) are swept by the certificate
-- reconciler.
CREATE TABLE acme_dns_records (
    id             UUID        PRIMARY KEY,
    certificate_id UUID        REFERENCES certificates (id) ON DELETE SET NULL,
    provider_id    UUID        NOT NULL REFERENCES dns_providers (id) ON DELETE CASCADE,
    -- fqdn, value, zone, provider_ref (enough to remove exactly it).
    record         JSONB       NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A sweep working on it (another sweep skips it for 10 minutes).
    claimed_at     TIMESTAMPTZ
);
CREATE INDEX acme_dns_records_created_idx ON acme_dns_records (created_at);

-- First issuance failing again and again: one notification per
-- certificate until it is issued.
ALTER TABLE certificates ADD COLUMN issue_failure_alerted_at TIMESTAMPTZ;

-- Panel domain identity check: a probe answers only from this instance's
-- database (another host behind the name cannot know the answer).
CREATE TABLE panel_probes (
    nonce      TEXT        PRIMARY KEY,
    answer     TEXT        NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

-- Last mesh address of each control-plane host that worked (HTTP-01
-- upstream of other servers' edges while the mesh status is unknown).
CREATE TABLE acme_mesh_last_good (
    server_id  UUID        PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    url        TEXT        NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
