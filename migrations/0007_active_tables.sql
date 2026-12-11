-- Durable active table registry so standalone and club tables survive server restarts.

CREATE TABLE IF NOT EXISTS active_tables (
    table_id        BIGINT PRIMARY KEY,
    table_name      TEXT NOT NULL,
    club_id         BIGINT REFERENCES clubs(club_id) ON DELETE CASCADE,
    owner_id        BIGINT NOT NULL,
    launched_by     BIGINT NOT NULL,
    tier            TEXT NOT NULL,
    region          TEXT NOT NULL,
    room_code       TEXT,
    config_json     JSONB NOT NULL,
    created_at_ms   BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_active_tables_club ON active_tables(club_id);
