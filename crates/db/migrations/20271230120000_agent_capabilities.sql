-- The optional features a server's agent announced in its last `Hello`
-- (e.g. `railpack`: Railpack builds and source detection). Agents of
-- earlier releases announce none of the newer ones, so the control plane
-- sends them only commands they understand. Expand: the previous release
-- neither reads nor writes it.
ALTER TABLE servers ADD COLUMN agent_capabilities TEXT[] NOT NULL DEFAULT '{}';
