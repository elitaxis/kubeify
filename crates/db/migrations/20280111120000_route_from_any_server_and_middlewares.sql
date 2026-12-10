-- Route from any server (decision n60), named middlewares (n61) and
-- per-domain backend options (n62). Expand-only: new columns with
-- defaults and new tables; older servers ignore them.

-- Every edge forwards every routed domain to the server that owns it over
-- the mesh (on by default; off restores per-server routing), and the
-- ingress host name every app domain may CNAME to (DNS hints and setup
-- instructions only; Kubeify does not manage its records).
ALTER TABLE routing_settings
    ADD COLUMN route_from_any_server BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN ingress_hostname      TEXT
        CHECK (ingress_hostname = lower(ingress_hostname)
               AND length(ingress_hostname) BETWEEN 3 AND 253);

-- How the edge connects to a domain's backend: HTTP (default) or HTTPS,
-- optionally without verifying the backend's certificate (self-signed).
-- kubeify:expand-safe: both checks involve only the two columns added here; the previous release never writes them and their defaults ('http', false) satisfy both
ALTER TABLE domains
    ADD COLUMN upstream_scheme   TEXT    NOT NULL DEFAULT 'http'
        CHECK (upstream_scheme IN ('http', 'https')),
    ADD COLUMN upstream_insecure BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT domains_upstream_insecure_https
        CHECK (NOT upstream_insecure OR upstream_scheme = 'https');

-- Reusable, typed middlewares of an org. `config` is the validated typed
-- configuration (never raw Traefik options); a basic-auth middleware keeps
-- its user names there and its `user:bcrypt` lines sealed with the org's
-- data key in `secret_sealed` (never returned).
CREATE TABLE routing_middlewares (
    id            UUID        PRIMARY KEY,
    org_id        UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    name          TEXT        NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
    kind          TEXT        NOT NULL
        CHECK (kind IN ('forward_auth', 'basic_auth', 'ip_allow_list', 'headers',
                        'rate_limit', 'redirect_regex')),
    config        JSONB       NOT NULL CHECK (jsonb_typeof(config) = 'object'),
    secret_sealed BYTEA,
    description   TEXT        NOT NULL DEFAULT '' CHECK (length(description) <= 500),
    created_by    UUID        REFERENCES users (id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    CHECK ((kind = 'basic_auth') = (secret_sealed IS NOT NULL))
);

-- The ordered middlewares of a domain. A middleware still attached cannot
-- be deleted (detach it first; checked at the end of the statement, so an
-- org purge removing both in one cascade works); deleting a domain
-- detaches its own.
CREATE TABLE domain_middlewares (
    domain_id     UUID    NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    middleware_id UUID    NOT NULL REFERENCES routing_middlewares (id),
    position      INTEGER NOT NULL CHECK (position BETWEEN 0 AND 99),
    PRIMARY KEY (domain_id, middleware_id),
    UNIQUE (domain_id, position) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX domain_middlewares_middleware ON domain_middlewares (middleware_id);
