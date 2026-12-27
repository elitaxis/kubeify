-- OAuth 2.1 authorization server for the MCP endpoint: apps a user connected
-- to their account. A grant is an api_tokens row (name, permissions, expiry,
-- revocation, last use) whose token hash belongs to a random value nobody
-- was given; these tables hold what only OAuth needs. Codes and tokens are
-- stored as SHA-256 hashes.
-- Expand-only: new tables.
CREATE TABLE oauth_grants (
    api_token_id    UUID        PRIMARY KEY REFERENCES api_tokens (id) ON DELETE CASCADE,
    -- What the app called itself: a metadata document URL, or a stateless
    -- registration (kbd_...).
    client_id       TEXT        NOT NULL CHECK (client_id <> '' AND length(client_id) <= 2048),
    client_name     TEXT        NOT NULL CHECK (client_name <> '' AND length(client_name) <= 100),
    -- The exact redirect URI of the authorization request.
    redirect_uri    TEXT        NOT NULL CHECK (redirect_uri <> '' AND length(redirect_uri) <= 1024),
    -- The MCP URL the tokens are for (their audience).
    resource        TEXT        NOT NULL CHECK (resource <> ''),
    -- The authorization code: single use, two minutes.
    code_hash       BYTEA       NOT NULL CHECK (length(code_hash) = 32),
    code_challenge  TEXT        NOT NULL CHECK (length(code_challenge) = 43),
    code_expires_at TIMESTAMPTZ NOT NULL,
    code_used_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX oauth_grants_code_key ON oauth_grants (code_hash);

CREATE TABLE oauth_tokens (
    id           UUID        PRIMARY KEY,
    api_token_id UUID        NOT NULL REFERENCES oauth_grants (api_token_id) ON DELETE CASCADE,
    kind         TEXT        NOT NULL CHECK (kind IN ('access', 'refresh')),
    token_hash   BYTEA       NOT NULL CHECK (length(token_hash) = 32),
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A refresh token's first use. Used ones stay until the grant ends: one
    -- that shows up again was copied.
    used_at      TIMESTAMPTZ
);
CREATE UNIQUE INDEX oauth_tokens_token_key ON oauth_tokens (token_hash);
CREATE INDEX oauth_tokens_grant_idx ON oauth_tokens (api_token_id);

COMMENT ON TABLE oauth_grants IS 'Apps connected through OAuth (one api_tokens row each) and their authorization codes (hashed).';
COMMENT ON TABLE oauth_tokens IS 'OAuth access and refresh tokens of connected apps (hashed).';
