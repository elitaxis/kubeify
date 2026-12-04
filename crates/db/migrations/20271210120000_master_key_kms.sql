-- G1: the secrets master key wrapped by an external KMS (HashiCorp Vault /
-- OpenBao Transit). With `secrets.master_key_provider = vault_transit` the
-- master key is never stored in plaintext: every control-plane instance
-- reads this row at start-up and asks the KMS to decrypt it. One row at
-- most (`id = 1`). Ignored by the `file` and `env` providers.
CREATE TABLE master_key_wraps (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    -- `vault_transit`.
    provider TEXT NOT NULL,
    -- Which KMS key wrapped it: `<mount>/<key>` for Transit.
    kms_key TEXT NOT NULL,
    -- ID of the wrapped master key (`mk-…`, as recorded on every data key).
    master_key_id TEXT NOT NULL,
    -- The KMS ciphertext (`vault:v<N>:…`). Useless without the KMS.
    ciphertext TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    rewrapped_at TIMESTAMPTZ
);
