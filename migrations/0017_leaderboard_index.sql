CREATE INDEX IF NOT EXISTS idx_session_chip_records_club_closed
    ON session_chip_records(club_id, closed_at_ms DESC);
