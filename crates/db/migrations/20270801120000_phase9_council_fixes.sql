-- Phase 9 council round 1 fixes. Expand-only: a nullable column and two
-- partial indexes.

-- When a delivery reserved one of its target's per-minute slots (council
-- R1, GLM F2 / DS 7 and GLM F3). Channel and personal-email rate limits
-- count reservations under a lock instead of finished sends, so workers
-- delivering at the same time cannot exceed the limit together.
ALTER TABLE notification_deliveries ADD COLUMN reserved_at TIMESTAMPTZ;

CREATE INDEX notification_deliveries_channel_reserved
    ON notification_deliveries (channel_id, reserved_at)
    WHERE channel_id IS NOT NULL AND reserved_at IS NOT NULL;
CREATE INDEX notification_deliveries_user_reserved
    ON notification_deliveries (reserved_at, user_id)
    WHERE user_id IS NOT NULL AND reserved_at IS NOT NULL;
