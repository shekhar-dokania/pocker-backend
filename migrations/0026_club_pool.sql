ALTER TABLE active_tables
    ADD COLUMN IF NOT EXISTS club_pool_collected BIGINT NOT NULL DEFAULT 0;
