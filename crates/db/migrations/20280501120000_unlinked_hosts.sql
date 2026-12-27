-- Certificates for the "This site doesn't exist" page (n92): host names
-- nothing is linked to that still reach a server, so the page can be served
-- over HTTPS with a trusted certificate.
-- Expand-only: a new table and a column with a default.
CREATE TABLE tls_unlinked_hosts (
    server_id    UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    target       TEXT NOT NULL CHECK (target IN ('edge', 'control_plane')),
    hostname     TEXT NOT NULL,
    -- The server stopped routing the name: its former owner (NULL: the
    -- instance). The server keeps the name's own automatic certificate.
    org_id       UUID REFERENCES orgs (id) ON DELETE CASCADE,
    unrouted_at  TIMESTAMPTZ,
    -- A visitor asked the server for the name (the agent's report).
    reported_at  TIMESTAMPTZ,
    -- The name's DNS was seen pointing at Kubeify after a report. Only then
    -- may a certificate be ordered for it.
    verified_at  TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, target, hostname)
);
CREATE INDEX tls_unlinked_hosts_hostname_idx ON tls_unlinked_hosts (hostname);

-- Certificates ordered for such names (instance-owned, automatic). They
-- never serve a routed name and are left out of lists, status and alerts.
ALTER TABLE certificates ADD COLUMN unlinked BOOLEAN NOT NULL DEFAULT FALSE;
