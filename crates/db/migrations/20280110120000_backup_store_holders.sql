-- Mesh backup store access (security review, low): which servers were
-- handed a mesh destination's namespace token. The store only serves a
-- namespace to these servers (and itself), never to removed ones, and a
-- namespace's token is rotated when one of them is removed. Expand: the
-- previous release neither reads nor writes it (its stores keep serving
-- every node with the token).
CREATE TABLE backup_destination_holders (
    destination_id UUID        NOT NULL REFERENCES backup_destinations (id) ON DELETE CASCADE,
    server_id      UUID        NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    first_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (destination_id, server_id)
);
CREATE INDEX backup_destination_holders_server ON backup_destination_holders (server_id);
