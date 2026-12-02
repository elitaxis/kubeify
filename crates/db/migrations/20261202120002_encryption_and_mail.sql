-- Envelope encryption data keys and the instance mail provider.

-- Data encryption keys (DEKs), each wrapped (encrypted) by a master key.
-- org_id NULL = the instance key (SMTP passwords, OAuth client secrets, ...).
-- Deleting an org deletes its keys, which crypto-shreds its secrets.
CREATE TABLE data_keys (
    id            UUID        PRIMARY KEY,
    org_id        UUID        REFERENCES orgs (id) ON DELETE CASCADE,
    version       INTEGER     NOT NULL CHECK (version >= 1),
    -- Identifier of the master key that wrapped this DEK (rotation).
    master_key_id TEXT        NOT NULL CHECK (master_key_id <> '' AND length(master_key_id) <= 100),
    wrapped_key   BYTEA       NOT NULL CHECK (length(wrapped_key) BETWEEN 40 AND 512),
    -- New data is encrypted with the active key; retired keys only decrypt.
    active        BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at    TIMESTAMPTZ,
    rewrapped_at  TIMESTAMPTZ
);
CREATE UNIQUE INDEX data_keys_version_key ON data_keys (org_id, version) NULLS NOT DISTINCT;
CREATE UNIQUE INDEX data_keys_active_key ON data_keys (org_id) NULLS NOT DISTINCT WHERE active;

COMMENT ON TABLE data_keys IS 'Envelope-encryption data keys, wrapped by the master key. Never stored in plaintext.';

-- The instance mail provider (at most one row).
CREATE TABLE mail_settings (
    singleton    BOOLEAN     PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    provider     TEXT        NOT NULL CHECK (provider IN ('smtp', 'resend')),
    from_address TEXT        NOT NULL CHECK (from_address <> '' AND length(from_address) <= 254),
    from_name    TEXT        NOT NULL DEFAULT 'Kubeify' CHECK (length(from_name) <= 100),
    -- Non-secret provider settings (host, port, TLS mode, username).
    settings     JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- The provider secret (SMTP password or Resend API key), encrypted with
    -- the instance data key. NULL when the provider needs none.
    secret       BYTEA,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by   UUID
);

COMMENT ON TABLE mail_settings IS 'Instance mail provider; the secret column is envelope-encrypted.';
