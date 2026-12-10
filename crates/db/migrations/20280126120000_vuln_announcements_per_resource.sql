-- `vulnerability.found` is deduplicated per recipient resource and
-- platform image (Sol R3 F2): a fingerprint shared by every server running
-- a platform image (`image_vuln_scans.announced`, no longer written) kept
-- the resources of a server that started running it after the first
-- announcement from ever hearing of it. Expand-only: a new table; nothing
-- before this release reads or writes it.
CREATE TABLE image_vuln_announcements (
    resource_id  UUID NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    scan_key     TEXT NOT NULL REFERENCES image_vuln_scans (scan_key) ON DELETE CASCADE,
    -- The fixable critical/high findings last announced to the resource
    -- for this platform image ('' after a scan without any).
    fingerprint  TEXT NOT NULL,
    announced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (resource_id, scan_key)
);
CREATE INDEX image_vuln_announcements_scan_key ON image_vuln_announcements (scan_key);
