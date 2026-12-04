-- Phases 7–8 council round 1 fixes. Expand-only: a new table.

-- One control-plane host replacement at a time (council R1, DS F3):
-- `kubeify update` on any control-plane host takes this lease before it
-- replaces its host, and the dashboard's update runs refuse to start while
-- it is held (both checked under the same transaction-level advisory
-- lock). A lease rather than a session lock: the CLI holds no database
-- connection across its stages. An expired lease (the CLI died) is free.
CREATE TABLE control_plane_replacement_lease (
    singleton   BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    holder      TEXT NOT NULL CHECK (length(holder) BETWEEN 1 AND 200),
    forced      BOOLEAN NOT NULL DEFAULT FALSE,
    reason      TEXT CHECK (reason IS NULL OR length(reason) <= 500),
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
