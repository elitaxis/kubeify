-- A name whose first lookup failed was stored with checked_at = '-infinity'
-- ("never observed"), which cannot be decoded into a timestamp: every read
-- of cloudflare_name_evidence failed, and with it routing sync,
-- certificate reconcile and the evidence refresh. Such names now get the
-- Unix epoch (just as stale); repair rows already stored.
-- First statement: the backfill must see rows committed while CREATE TRIGGER waited for its lock.
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SET LOCAL lock_timeout = '5s';

-- The previous release keeps running during the update and still inserts
-- '-infinity' for a name it has not seen before (and this release's
-- ON CONFLICT keeps that checked_at): turn infinite timestamps into the
-- epoch on every write. Created before the repair below so no such row
-- slips in after it. A later contract migration can drop the trigger and
-- function once no 1.4.0 server can be running.
CREATE FUNCTION kubeify_cloudflare_evidence_finite() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT isfinite(NEW.checked_at) THEN
        NEW.checked_at := 'epoch';
    END IF;
    IF NEW.failed_at IS NOT NULL AND NOT isfinite(NEW.failed_at) THEN
        NEW.failed_at := 'epoch';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER kubeify_cloudflare_evidence_finite
    BEFORE INSERT OR UPDATE ON cloudflare_name_evidence
    FOR EACH ROW EXECUTE FUNCTION kubeify_cloudflare_evidence_finite();

-- kubeify:expand-safe: replaces only timestamps the previous release cannot decode (every read of the table fails while one exists) with the epoch, which it reads as long stale
UPDATE cloudflare_name_evidence SET checked_at = 'epoch'
WHERE checked_at IN ('-infinity', 'infinity');
-- kubeify:expand-safe: same for failed_at, which is only ever now() but is decoded the same way
UPDATE cloudflare_name_evidence SET failed_at = 'epoch'
WHERE failed_at IN ('-infinity', 'infinity');
