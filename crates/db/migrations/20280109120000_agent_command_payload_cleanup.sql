-- Agent command payloads carry an org's resolved secrets (environment
-- values, secret files, build secrets, git and registry credentials,
-- backup keys), sealed with the instance data key, so deleting the org's
-- data key does not shred them. Nothing reads a payload once its command
-- finished (delivery claims only pending rows; results live in `result`),
-- so a finished command keeps none: a trigger empties it whenever a row
-- reaches a terminal state, whichever query gets it there. Commands also
-- record the org they were queued for, so deleting the org cancels its
-- pending commands and empties its running ones.
--
-- Expand: the previous release neither decodes finished payloads nor
-- reads `org_id`, so the trigger and the backfill of finished commands
-- below are safe while it still runs.
ALTER TABLE agent_commands ADD COLUMN org_id UUID;

CREATE INDEX agent_commands_org_open ON agent_commands (org_id)
    WHERE org_id IS NOT NULL AND state IN ('pending', 'running');

CREATE FUNCTION agent_commands_drop_finished_payload() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state NOT IN ('pending', 'running') AND octet_length(NEW.payload) > 0 THEN
        NEW.payload := ''::bytea;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER agent_commands_drop_finished_payload
    BEFORE INSERT OR UPDATE ON agent_commands
    FOR EACH ROW EXECUTE FUNCTION agent_commands_drop_finished_payload();

-- kubeify:expand-safe: the previous release reads a finished command's payload only as opaque bytes, never decodes or sends it, and already empties finished volume file commands' payloads itself
UPDATE agent_commands SET payload = ''::bytea
WHERE state NOT IN ('pending', 'running') AND octet_length(payload) > 0;
