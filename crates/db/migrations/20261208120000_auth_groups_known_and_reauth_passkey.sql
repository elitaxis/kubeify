-- Sign-in providers and re-authentication (Phase 1 review, round 2).

-- 1. Whether `user_identities.groups` is known. Rows written before this
-- migration carry the column default ('{}'), which cannot be told apart
-- from "the provider reported no groups": they stay unknown (NULL) until
-- the member's next sign-in through the provider records the groups.
-- Group mapping reconciliation never takes a membership away because of
-- groups it does not know (it is re-evaluated at the next sign-in).
-- Expand-only: older releases ignore the column.
ALTER TABLE user_identities ADD COLUMN groups_synced_at TIMESTAMPTZ;

COMMENT ON COLUMN user_identities.groups_synced_at IS
    'When `groups` was last recorded from the provider; NULL = groups unknown.';

-- 2. A membership created by a provider's group mapping never outlives the
-- provider. The API removes them explicitly first (to audit each one);
-- the cascade makes sure no other deletion turns them into manual grants.
ALTER TABLE memberships
    DROP CONSTRAINT memberships_managed_by_provider_fkey,
    ADD CONSTRAINT memberships_managed_by_provider_fkey
        FOREIGN KEY (managed_by_provider) REFERENCES auth_providers (id) ON DELETE CASCADE;

-- 3. Passkey step-up for sensitive account changes (bound to the session).
ALTER TABLE auth_challenges
    DROP CONSTRAINT auth_challenges_kind_check,
    ADD CONSTRAINT auth_challenges_kind_check
        CHECK (kind IN ('mfa', 'passkey_login', 'passkey_register', 'oauth', 'reauth_passkey'));
