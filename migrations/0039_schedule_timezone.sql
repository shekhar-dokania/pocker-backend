-- Additive IANA timezone column on club_game_schedules for DST-safe weekly rollover,
-- explicit timezone display on invites/notifications, and N-1/N-2 client compatibility.

ALTER TABLE club_game_schedules
    ADD COLUMN IF NOT EXISTS timezone TEXT NOT NULL DEFAULT 'UTC';
