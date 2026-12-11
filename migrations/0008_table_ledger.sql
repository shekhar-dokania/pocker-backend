-- Table lifecycle status (Active | Terminated) and durable per-table player ledger sessions.

ALTER TABLE active_tables
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'Active',
    ADD COLUMN IF NOT EXISTS terminated_at_ms BIGINT;

CREATE INDEX IF NOT EXISTS idx_active_tables_status_created
    ON active_tables(status, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS table_ledger_sessions (
    id              BIGSERIAL PRIMARY KEY,
    table_id        BIGINT NOT NULL,
    club_id         BIGINT,
    user_id         BIGINT NOT NULL,
    display_name    TEXT NOT NULL DEFAULT '',
    chips_in        BIGINT NOT NULL CHECK (chips_in >= 0),
    chips_out       BIGINT NOT NULL CHECK (chips_out >= 0),
    net_delta       BIGINT NOT NULL,
    hands_played    INTEGER NOT NULL DEFAULT 0,
    closed_at_ms    BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_table_ledger_sessions_table
    ON table_ledger_sessions(table_id, closed_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_table_ledger_sessions_user
    ON table_ledger_sessions(user_id, table_id);
