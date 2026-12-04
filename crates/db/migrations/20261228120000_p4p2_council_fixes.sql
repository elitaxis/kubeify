-- Phase 4 council R1 fixes.

-- Waiting GitHub deploys go with their installation (and with the app,
-- whose installations cascade): none outlives what would deploy it.
DELETE FROM github_pending_deploys p
WHERE NOT EXISTS (SELECT 1 FROM github_installations i WHERE i.id = p.installation_ref);
ALTER TABLE github_pending_deploys
    ADD CONSTRAINT github_pending_deploys_installation_fk
    FOREIGN KEY (installation_ref) REFERENCES github_installations (id) ON DELETE CASCADE;
CREATE INDEX github_pending_deploys_installation_idx ON github_pending_deploys (installation_ref);

-- Finished deployment requests keep their metadata for the audit trail,
-- not their sealed secret bundle (housekeeping prunes new ones).
UPDATE deployment_requests SET secrets_ciphertext = NULL
WHERE secrets_ciphertext IS NOT NULL AND state NOT IN ('pending', 'approved');
