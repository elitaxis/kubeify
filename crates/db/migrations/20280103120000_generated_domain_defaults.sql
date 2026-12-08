-- Generated names by default (decision n55).
--
-- A resource whose generated name someone removed keeps it removed: the
-- routing leader no longer recreates it while its environment generates
-- names. Generating one on request (`POST /resources/{id}/domains/generate`)
-- clears the flag. Expand: the previous release neither reads nor writes
-- it (during a rolling update its routing leader may still recreate a
-- removed name once).
ALTER TABLE resources ADD COLUMN generated_domain_declined BOOLEAN NOT NULL DEFAULT FALSE;
