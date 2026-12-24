-- Shareable invite codes for Club Game Schedules (universal deep links + club RSVP queue).
ALTER TABLE club_game_schedules
    ADD COLUMN IF NOT EXISTS invite_code TEXT;

UPDATE club_game_schedules
SET invite_code = upper(translate(substr(md5(id::text || '-' || club_id::text || '-' || created_at_ms::text), 1, 8), '01OI', '89XY'))
WHERE invite_code IS NULL OR invite_code = '';

ALTER TABLE club_game_schedules
    ALTER COLUMN invite_code SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_club_game_schedules_invite_code
    ON club_game_schedules (invite_code);
