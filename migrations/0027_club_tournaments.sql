-- Durable Club Tournaments (Multi-Table MTT & Sit & Go) schema.

CREATE TABLE IF NOT EXISTS club_tournaments (
    id                  BIGSERIAL PRIMARY KEY,
    club_id             BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    creator_user_id     BIGINT NOT NULL,
    name                TEXT NOT NULL,
    status              TEXT NOT NULL,
    config_json         JSONB NOT NULL,
    blind_levels_json   JSONB NOT NULL,
    payout_json         JSONB NOT NULL,
    current_level_idx   INT NOT NULL DEFAULT 0,
    level_remaining_ms  BIGINT NOT NULL DEFAULT 0,
    late_reg_closed     BOOL NOT NULL DEFAULT FALSE,
    prize_pool_chips    BIGINT NOT NULL DEFAULT 0,
    club_pool_chips     BIGINT NOT NULL DEFAULT 0,
    total_entries       INT NOT NULL DEFAULT 0,
    total_rebuys        INT NOT NULL DEFAULT 0,
    total_addons        INT NOT NULL DEFAULT 0,
    created_at_ms       BIGINT NOT NULL,
    started_at_ms       BIGINT,
    ended_at_ms         BIGINT,
    updated_at_ms       BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_club_tournaments_club_status
    ON club_tournaments(club_id, status, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS tournament_entries (
    id                      BIGSERIAL PRIMARY KEY,
    tournament_id           BIGINT NOT NULL REFERENCES club_tournaments(id) ON DELETE CASCADE,
    user_id                 BIGINT NOT NULL,
    display_name            TEXT NOT NULL,
    status                  TEXT NOT NULL,
    entry_count             INT NOT NULL DEFAULT 1,
    rebuy_count             INT NOT NULL DEFAULT 0,
    addon_taken             BOOL NOT NULL DEFAULT FALSE,
    table_id                BIGINT,
    seat_idx                INT,
    stack_chips             BIGINT NOT NULL DEFAULT 0,
    current_bounty_chips    BIGINT NOT NULL DEFAULT 0,
    bounties_won_chips      BIGINT NOT NULL DEFAULT 0,
    knockouts               INT NOT NULL DEFAULT 0,
    finish_rank             INT,
    payout_chips            BIGINT NOT NULL DEFAULT 0,
    eliminated_by_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    eliminated_at_ms        BIGINT,
    created_at_ms           BIGINT NOT NULL,
    updated_at_ms           BIGINT NOT NULL,
    UNIQUE(tournament_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_tournament_entries_tid
    ON tournament_entries(tournament_id);

CREATE INDEX IF NOT EXISTS idx_tournament_entries_user
    ON tournament_entries(user_id);

CREATE TABLE IF NOT EXISTS tournament_tables (
    tournament_id   BIGINT NOT NULL REFERENCES club_tournaments(id) ON DELETE CASCADE,
    table_id        BIGINT PRIMARY KEY,
    table_number    INT NOT NULL,
    is_final_table  BOOL NOT NULL DEFAULT FALSE,
    status          TEXT NOT NULL,
    created_at_ms   BIGINT NOT NULL,
    broken_at_ms    BIGINT
);

CREATE INDEX IF NOT EXISTS idx_tournament_tables_tid
    ON tournament_tables(tournament_id);

CREATE TABLE IF NOT EXISTS tournament_events (
    id              BIGSERIAL PRIMARY KEY,
    tournament_id   BIGINT NOT NULL REFERENCES club_tournaments(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    message         TEXT NOT NULL,
    payload_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    actor_user_id   BIGINT,
    created_at_ms   BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tournament_events_tid
    ON tournament_events(tournament_id, id DESC);
