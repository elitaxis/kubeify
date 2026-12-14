-- A personal reasoning effort for AI chat. The previous release neither
-- reads nor writes it: its inserts get 'off' and its updates keep the value.
ALTER TABLE ai_settings
    ADD COLUMN thinking TEXT NOT NULL DEFAULT 'off'
        CHECK (thinking IN ('off', 'low', 'medium', 'high', 'max'));
