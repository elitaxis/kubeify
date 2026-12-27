-- Certificates for the "This site doesn't exist" page (n92): host names
-- nothing is linked to that still reach a server, so the page can be served
-- over HTTPS with a trusted certificate.
-- Expand-only: new tables and a column with a default.
CREATE TABLE tls_unlinked_hosts (
    server_id     UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    target        TEXT NOT NULL CHECK (target IN ('edge', 'control_plane')),
    hostname      TEXT NOT NULL,
    -- The server stopped routing the name: its former owner (NULL: the
    -- instance). The server keeps the automatic certificate it had for it.
    org_id        UUID REFERENCES orgs (id) ON DELETE CASCADE,
    unrouted_at   TIMESTAMPTZ,
    -- A visitor asked the server for the name (the agent's report).
    reported_at   TIMESTAMPTZ,
    -- The name's DNS was last seen pointing at this server. Only then may
    -- the server get a certificate it did not have.
    verified_at   TIMESTAMPTZ,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, target, hostname)
);
CREATE INDEX tls_unlinked_hosts_hostname_idx ON tls_unlinked_hosts (hostname);

-- Every first order for such a name, retries included (the limits count
-- these, whatever happens to the certificate). Kept for 8 days.
CREATE TABLE tls_unlinked_orders (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hostname   TEXT NOT NULL,
    domain     TEXT NOT NULL,
    ordered_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX tls_unlinked_orders_ordered_idx ON tls_unlinked_orders (ordered_at);

-- Certificates ordered for such names (instance-owned, automatic). They
-- are left out of lists, status and alerts.
ALTER TABLE certificates ADD COLUMN unlinked BOOLEAN NOT NULL DEFAULT FALSE;
