-- Club Game Schedules & RSVPs (UX Delight Wave 3)
-- Additive migration; safe for N-1 clients.

CREATE TABLE IF NOT EXISTS club_game_schedules (
    id BIGSERIAL PRIMARY KEY,
    club_id BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    created_by BIGINT NOT NULL,
    title TEXT NOT NULL,
    variant TEXT NOT NULL,
    small_blind BIGINT NOT NULL,
    big_blind BIGINT NOT NULL,
    max_seats INT NOT NULL,
    scheduled_start_ms BIGINT NOT NULL,
    recurrence TEXT NOT NULL DEFAULT 'once',
    reminder_sent_for_ms BIGINT,
    cancelled_at_ms BIGINT,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS club_game_rsvps (
    schedule_id BIGINT NOT NULL REFERENCES club_game_schedules(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL,
    status TEXT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (schedule_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_club_game_schedules_club_start
    ON club_game_schedules (club_id, scheduled_start_ms)
    WHERE cancelled_at_ms IS NULL;

CREATE INDEX IF NOT EXISTS idx_club_game_schedules_start
    ON club_game_schedules (scheduled_start_ms)
    WHERE cancelled_at_ms IS NULL;
