-- Authentication (Phase 1): passwords, sessions, second factors (TOTP,
-- recovery codes, passkeys), sign-in providers and linked identities, API
-- tokens, single-use email tokens, sign-in throttling and the auth settings.
--
-- Every secret is stored hashed (SHA-256 of a 256-bit random token; argon2id
-- for passwords) or envelope-encrypted (TOTP secrets, provider client
-- secrets). Nothing here is readable as a credential.

-- Failed sign-ins are audited without a known actor.
ALTER TABLE audit_log DROP CONSTRAINT audit_log_actor_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_actor_type_check
    CHECK (actor_type IN ('user', 'api_token', 'system', 'anonymous'));
ALTER TABLE audit_log DROP CONSTRAINT audit_log_actor_shape;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_actor_shape CHECK (
    (actor_type IN ('system', 'anonymous') AND actor_user_id IS NULL AND actor_token_id IS NULL)
    OR (actor_type = 'user' AND actor_user_id IS NOT NULL AND actor_token_id IS NULL)
    OR (actor_type = 'api_token' AND actor_user_id IS NOT NULL AND actor_token_id IS NOT NULL)
);

-- Accounts created by self sign-up (no invite) must confirm their email
-- before they can sign in (when mail is configured).
ALTER TABLE users ADD COLUMN must_verify_email BOOLEAN NOT NULL DEFAULT FALSE;

-- Install-wide sign-in settings (exactly one row).
CREATE TABLE auth_settings (
    singleton          BOOLEAN     PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    password_enabled   BOOLEAN     NOT NULL DEFAULT TRUE,
    passkeys_enabled   BOOLEAN     NOT NULL DEFAULT TRUE,
    -- Every user must enroll TOTP or a passkey before using the API.
    require_two_factor BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by         UUID
);
INSERT INTO auth_settings DEFAULT VALUES;

COMMENT ON TABLE auth_settings IS 'Install-wide sign-in settings governed by instance admins (single row).';

-- argon2id password hashes (PHC string format).
CREATE TABLE user_passwords (
    user_id    UUID        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    hash       TEXT        NOT NULL CHECK (hash <> '' AND length(hash) <= 512),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE user_passwords IS 'argon2id password hashes (PHC strings).';

-- Server-side sessions. The cookie carries an opaque random token; only its
-- SHA-256 is stored.
CREATE TABLE sessions (
    id              UUID        PRIMARY KEY,
    user_id         UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash      BYTEA       NOT NULL CHECK (length(token_hash) = 32),
    -- How the user proved who they are (password, totp, passkey, recovery_code, oauth:<slug>, setup).
    auth_methods    TEXT[]      NOT NULL DEFAULT '{}',
    ip              INET,
    user_agent      TEXT        CHECK (length(user_agent) <= 512),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_expires_at TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    rotated_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    revoked_reason  TEXT        CHECK (length(revoked_reason) <= 100)
);
CREATE UNIQUE INDEX sessions_token_key ON sessions (token_hash);
CREATE INDEX sessions_user_idx ON sessions (user_id, created_at DESC) WHERE revoked_at IS NULL;
CREATE INDEX sessions_expiry_idx ON sessions (expires_at);

COMMENT ON TABLE sessions IS 'Sign-in sessions; token_hash is the SHA-256 of the cookie token.';

-- Short-lived state of multi-step ceremonies: password -> second factor,
-- passkey sign-in and registration, OAuth/OIDC redirects. Looked up by the
-- SHA-256 of a random token held by the client.
CREATE TABLE auth_challenges (
    id          UUID        PRIMARY KEY,
    kind        TEXT        NOT NULL CHECK (kind IN ('mfa', 'passkey_login', 'passkey_register', 'oauth')),
    token_hash  BYTEA       NOT NULL CHECK (length(token_hash) = 32),
    user_id     UUID        REFERENCES users (id) ON DELETE CASCADE,
    session_id  UUID        REFERENCES sessions (id) ON DELETE CASCADE,
    state       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    attempts    INTEGER     NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX auth_challenges_token_key ON auth_challenges (token_hash);
CREATE INDEX auth_challenges_expiry_idx ON auth_challenges (expires_at);

COMMENT ON TABLE auth_challenges IS 'Pending sign-in ceremonies (second factor, passkeys, OAuth state).';

-- TOTP (RFC 6238). The secret is envelope-encrypted with the instance data
-- key (purpose auth.totp_secret, bound to the user ID).
CREATE TABLE totp_credentials (
    user_id        UUID        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret         BYTEA       NOT NULL,
    -- NULL while enrollment is pending (not yet confirmed with a code).
    confirmed_at   TIMESTAMPTZ,
    -- Replay protection: the last accepted time step; only later steps are accepted.
    last_used_step BIGINT      NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE totp_credentials IS 'TOTP secrets (encrypted) and replay counters.';

CREATE TABLE recovery_codes (
    id         UUID        PRIMARY KEY,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- SHA-256 of the normalized code (80 random bits).
    code_hash  BYTEA       NOT NULL CHECK (length(code_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    used_at    TIMESTAMPTZ
);
CREATE UNIQUE INDEX recovery_codes_key ON recovery_codes (user_id, code_hash);

COMMENT ON TABLE recovery_codes IS 'Single-use second-factor recovery codes (hashed).';

CREATE TABLE passkeys (
    id            UUID        PRIMARY KEY,
    user_id       UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id BYTEA       NOT NULL CHECK (length(credential_id) BETWEEN 1 AND 1023),
    -- The serialized credential (public key, counter, flags). No secrets.
    credential    JSONB       NOT NULL,
    name          TEXT        NOT NULL CHECK (name <> '' AND length(name) <= 100),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ
);
CREATE UNIQUE INDEX passkeys_credential_key ON passkeys (credential_id);
CREATE INDEX passkeys_user_idx ON passkeys (user_id);

COMMENT ON TABLE passkeys IS 'WebAuthn credentials (public keys).';

-- Sign-in providers configured by instance admins.
CREATE TABLE auth_providers (
    id            UUID        PRIMARY KEY,
    kind          TEXT        NOT NULL CHECK (kind IN ('github', 'google', 'gitlab', 'microsoft', 'discord', 'oidc')),
    -- URL-safe key used in the redirect URI (/api/v1/auth/oauth/<slug>/callback).
    slug          TEXT        NOT NULL CHECK (slug <> '' AND length(slug) <= 40),
    name          TEXT        NOT NULL CHECK (name <> '' AND length(name) <= 100),
    enabled       BOOLEAN     NOT NULL DEFAULT TRUE,
    client_id     TEXT        NOT NULL CHECK (client_id <> '' AND length(client_id) <= 512),
    -- Envelope-encrypted (purpose auth.provider_client_secret, bound to the provider ID).
    client_secret BYTEA,
    -- Non-secret settings: issuer, scopes, claim mapping, group mapping, ...
    settings      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by    UUID
);
CREATE UNIQUE INDEX auth_providers_slug_key ON auth_providers (slug);

COMMENT ON TABLE auth_providers IS 'OAuth / OpenID Connect sign-in providers; client_secret is envelope-encrypted.';

-- External identities linked to users (one user, many identities).
CREATE TABLE user_identities (
    id             UUID        PRIMARY KEY,
    user_id        UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider_id    UUID        NOT NULL REFERENCES auth_providers (id) ON DELETE CASCADE,
    -- The provider's stable subject (OIDC sub, GitHub user ID, ...).
    subject        TEXT        NOT NULL CHECK (subject <> '' AND length(subject) <= 255),
    email          TEXT        CHECK (length(email) <= 254),
    email_verified BOOLEAN     NOT NULL DEFAULT FALSE,
    display_name   TEXT        CHECK (length(display_name) <= 200),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at  TIMESTAMPTZ
);
CREATE UNIQUE INDEX user_identities_subject_key ON user_identities (provider_id, subject);
CREATE UNIQUE INDEX user_identities_user_provider_key ON user_identities (user_id, provider_id);

COMMENT ON TABLE user_identities IS 'Linked OAuth/OIDC identities.';

-- Org-scope memberships created and maintained by an OIDC group->role
-- mapping (removed again when the user leaves the mapped groups).
ALTER TABLE memberships ADD COLUMN managed_by_provider UUID
    REFERENCES auth_providers (id) ON DELETE SET NULL;

CREATE TABLE api_tokens (
    id                   UUID        PRIMARY KEY,
    user_id              UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name                 TEXT        NOT NULL CHECK (name <> '' AND length(name) <= 100),
    -- Non-secret display prefix (kbt_ + first characters), shown in listings.
    prefix               TEXT        NOT NULL CHECK (length(prefix) <= 32),
    token_hash           BYTEA       NOT NULL CHECK (length(token_hash) = 32),
    -- Org permission strings the token may use (never more than its user holds).
    permissions          TEXT[]      NOT NULL DEFAULT '{}',
    instance_permissions TEXT[]      NOT NULL DEFAULT '{}',
    expires_at           TIMESTAMPTZ NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at         TIMESTAMPTZ,
    last_used_ip         INET,
    revoked_at           TIMESTAMPTZ
);
CREATE UNIQUE INDEX api_tokens_token_key ON api_tokens (token_hash);
CREATE INDEX api_tokens_user_idx ON api_tokens (user_id, created_at DESC);

COMMENT ON TABLE api_tokens IS 'Scoped, expiring API tokens; only the SHA-256 of the token is stored.';

-- Single-use links sent by email (verification, password reset) and issued
-- by `kubeify-server admin reset`.
CREATE TABLE user_tokens (
    id         UUID        PRIMARY KEY,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose    TEXT        NOT NULL CHECK (purpose IN ('email_verification', 'password_reset')),
    token_hash BYTEA       NOT NULL CHECK (length(token_hash) = 32),
    -- The address being verified (email_verification).
    email      TEXT        CHECK (length(email) <= 254),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ
);
CREATE UNIQUE INDEX user_tokens_token_key ON user_tokens (token_hash);
CREATE INDEX user_tokens_user_idx ON user_tokens (user_id, purpose);

COMMENT ON TABLE user_tokens IS 'Single-use emailed tokens (hashed).';

-- Sign-in failure counters for lockout with backoff, per account (keyed by
-- a hash of the normalized email, so unknown emails behave the same) and
-- per client network.
CREATE TABLE auth_throttle (
    key              TEXT        PRIMARY KEY CHECK (key <> '' AND length(key) <= 200),
    failures         INTEGER     NOT NULL DEFAULT 0,
    first_failure_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_failure_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_until     TIMESTAMPTZ
);
CREATE INDEX auth_throttle_last_idx ON auth_throttle (last_failure_at);

COMMENT ON TABLE auth_throttle IS 'Sign-in failure counters and lockouts.';
