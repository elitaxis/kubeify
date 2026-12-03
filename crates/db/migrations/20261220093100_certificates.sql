-- Phase 5: public TLS certificates (D12). The control plane runs ACME
-- (HTTP-01, DNS-01), stores certificates (private keys encrypted with the
-- owner's data key) and distributes them to every Traefik that routes
-- their names. See docs/architecture.md "TLS certificates (Phase 5)".

-- Instance-wide ACME settings (one row). The ACME account itself is per
-- instance and per directory URL (acme_accounts).
CREATE TABLE acme_settings (
    id                BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    directory_url     TEXT NOT NULL,
    contact_email     TEXT,
    -- External account binding (ZeroSSL and other CAs that need it).
    eab_kid           TEXT,
    eab_hmac_key      BYTEA,                -- encrypted (instance)
    key_type          TEXT NOT NULL DEFAULT 'ecdsa_p256'
                          CHECK (key_type IN ('ecdsa_p256', 'ecdsa_p384', 'rsa2048', 'rsa3072', 'rsa4096')),
    renew_before_days INTEGER NOT NULL DEFAULT 30 CHECK (renew_before_days BETWEEN 1 AND 60),
    -- Issue certificates for routed names automatically.
    auto_issue        BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by        UUID REFERENCES users (id) ON DELETE SET NULL,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ACME accounts (one per directory URL). `credentials` is the encrypted
-- account key and account URL.
CREATE TABLE acme_accounts (
    id            UUID PRIMARY KEY,
    directory_url TEXT NOT NULL UNIQUE,
    contact_email TEXT,
    account_url   TEXT NOT NULL,
    credentials   BYTEA NOT NULL,           -- encrypted (instance)
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- DNS providers for DNS-01: per org, or instance-owned (org_id NULL; the
-- panel domain and instance-wide preview wildcards).
CREATE TABLE dns_providers (
    id              UUID PRIMARY KEY,
    org_id          UUID REFERENCES orgs (id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('cloudflare', 'route53', 'rfc2136')),
    -- Zones this provider answers for (suffix match; empty = ask the
    -- provider / any zone).
    zones           TEXT[] NOT NULL DEFAULT '{}',
    -- Non-secret settings (hosted zone ID, region, server, TSIG key name).
    config          JSONB NOT NULL DEFAULT '{}',
    credentials     BYTEA NOT NULL,         -- encrypted (org or instance)
    last_test_at    TIMESTAMPTZ,
    last_test_ok    BOOLEAN,
    last_test_error TEXT,
    created_by      UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX dns_providers_name_idx
    ON dns_providers (COALESCE(org_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(name));

-- Certificates: ACME-issued or uploaded. The row keeps the current
-- material; a renewal replaces it in place (the ID stays stable).
CREATE TABLE certificates (
    id                 UUID PRIMARY KEY,
    org_id             UUID REFERENCES orgs (id) ON DELETE CASCADE,
    source             TEXT NOT NULL CHECK (source IN ('acme', 'custom')),
    name               TEXT NOT NULL,
    -- Names the certificate is for (ACME identifiers / assigned names).
    domains            TEXT[] NOT NULL,
    -- Created by the reconciler for a routed name (deleted when unused).
    auto               BOOLEAN NOT NULL DEFAULT FALSE,
    challenge          TEXT CHECK (challenge IN ('http-01', 'dns-01')),
    dns_provider_id    UUID REFERENCES dns_providers (id) ON DELETE SET NULL,
    key_type           TEXT NOT NULL DEFAULT 'ecdsa_p256',
    -- Current material (NULL until first issued).
    chain_pem          TEXT,
    key_ciphertext     BYTEA,               -- encrypted (org or instance)
    sans               TEXT[] NOT NULL DEFAULT '{}',
    issuer             TEXT,
    serial             TEXT,
    fingerprint_sha256 TEXT,
    not_before         TIMESTAMPTZ,
    not_after          TIMESTAMPTZ,
    -- Issuance state: idle, issuing (an order is in flight), failed.
    issue_state        TEXT NOT NULL DEFAULT 'idle'
                           CHECK (issue_state IN ('idle', 'issuing', 'failed')),
    issue_started_at   TIMESTAMPTZ,
    last_error         TEXT,
    last_error_at      TIMESTAMPTZ,
    failures           INTEGER NOT NULL DEFAULT 0,
    next_attempt_at    TIMESTAMPTZ,
    -- Renewal is due after this (renew_before_days and jitter applied).
    renew_after        TIMESTAMPTZ,
    acme_account_id    UUID REFERENCES acme_accounts (id) ON DELETE SET NULL,
    acme_order_url     TEXT,
    created_by         UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX certificates_org_idx ON certificates (org_id);
CREATE INDEX certificates_domains_idx ON certificates USING GIN (domains);
CREATE INDEX certificates_renew_idx ON certificates (renew_after) WHERE source = 'acme';

-- HTTP-01 key authorizations, answered by any instance at
-- /.well-known/acme-challenge/{token}.
CREATE TABLE acme_http_challenges (
    token             TEXT PRIMARY KEY,
    key_authorization TEXT NOT NULL,
    certificate_id    UUID NOT NULL REFERENCES certificates (id) ON DELETE CASCADE,
    hostname          TEXT NOT NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX acme_http_challenges_expiry_idx ON acme_http_challenges (expires_at);

-- The names each Traefik serves over TLS, as routing reports them
-- (`certs::hosts::set_routed_hosts`). target: 'edge' (kubeify-edge) or
-- 'control_plane' (the installer's Traefik).
CREATE TABLE tls_routed_hosts (
    server_id  UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    target     TEXT NOT NULL CHECK (target IN ('edge', 'control_plane')),
    hostname   TEXT NOT NULL,
    org_id     UUID REFERENCES orgs (id) ON DELETE CASCADE,
    domain_id  UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, target, hostname)
);
CREATE INDEX tls_routed_hosts_hostname_idx ON tls_routed_hosts (hostname);

-- What each Traefik should hold and what it confirmed (convergence by
-- revision). `desired_set` is a digest of the certificate IDs and
-- fingerprints in the desired set.
CREATE TABLE cert_distributions (
    server_id         UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    target            TEXT NOT NULL CHECK (target IN ('edge', 'control_plane')),
    desired_revision  BIGINT NOT NULL DEFAULT 0,
    desired_set       TEXT NOT NULL DEFAULT '',
    certificate_ids   UUID[] NOT NULL DEFAULT '{}',
    applied_revision  BIGINT NOT NULL DEFAULT 0,
    applied_at        TIMESTAMPTZ,
    last_attempt_at   TIMESTAMPTZ,
    last_error        TEXT,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, target)
);

-- Expiry alerts already raised (once per certificate, expiry and
-- threshold).
CREATE TABLE cert_expiry_alerts (
    certificate_id UUID NOT NULL REFERENCES certificates (id) ON DELETE CASCADE,
    not_after      TIMESTAMPTZ NOT NULL,
    threshold_days INTEGER NOT NULL,
    raised_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (certificate_id, not_after, threshold_days)
);
