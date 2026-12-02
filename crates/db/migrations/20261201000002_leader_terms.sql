-- Leader election bookkeeping.
--
-- Mutual exclusion itself comes from a session-level advisory lock held on a
-- dedicated connection. This table only records who holds each role and a
-- monotonically increasing term number that singleton tasks can use as a
-- fencing token (e.g. stamp writes with it and reject stale terms).
CREATE TABLE leader_terms (
    name        TEXT        PRIMARY KEY CHECK (name <> '' AND length(name) <= 128),
    term        BIGINT      NOT NULL CHECK (term >= 1),
    holder      TEXT        NOT NULL,
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE leader_terms IS 'Current holder and fencing term of each advisory-lock leader role.';
