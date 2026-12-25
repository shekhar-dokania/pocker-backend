-- Link scheduled club games to their launched live table so schedules show "Live Now · Join Table"
-- while running and auto-archive (once) or roll forward (weekly) when the table ends.

ALTER TABLE club_game_schedules
    ADD COLUMN IF NOT EXISTS launched_table_id BIGINT NULL,
    ADD COLUMN IF NOT EXISTS launched_at_ms BIGINT NULL;

CREATE INDEX IF NOT EXISTS idx_club_game_schedules_launched_table
    ON club_game_schedules (launched_table_id)
    WHERE cancelled_at_ms IS NULL AND launched_table_id IS NOT NULL;
