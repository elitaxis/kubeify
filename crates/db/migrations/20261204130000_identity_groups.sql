-- The groups an OIDC provider reported at the user's last sign-in through
-- an identity. Group -> role mappings are reconciled against these when a
-- provider's mapping changes or the provider is disabled, without waiting
-- for the user's next sign-in (expand-only: older releases ignore it).
ALTER TABLE user_identities ADD COLUMN groups TEXT[] NOT NULL DEFAULT '{}';

COMMENT ON COLUMN user_identities.groups IS
    'Groups reported by the provider at the last sign-in (OIDC group->role mapping).';
