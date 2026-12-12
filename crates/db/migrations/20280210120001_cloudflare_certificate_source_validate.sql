-- Validates the widened certificate source constraint of `…120000`
-- (SHARE UPDATE EXCLUSIVE only: reads and writes go on while it scans;
-- every existing row passed the narrower constraint).
ALTER TABLE certificates VALIDATE CONSTRAINT certificates_source_check;
