-- P0 performance indexes, redundant index cleanup, and Cartesian join fix for v_pm_club_liquidity.
-- Executed inside SQLx MigrationType::Simple transaction, so standard CREATE INDEX (not CONCURRENTLY) is required.

CREATE INDEX IF NOT EXISTS idx_user_notifications_unresolved_tournament
    ON user_notifications ((payload_json->>'tournament_id'))
    WHERE is_read = FALSE AND payload_json ? 'tournament_id';

CREATE INDEX IF NOT EXISTS idx_table_ledger_sessions_club_table
    ON table_ledger_sessions (club_id, table_id);

CREATE INDEX IF NOT EXISTS idx_hand_records_retention
    ON hand_records (timestamp_ms DESC, hand_id DESC);

CREATE INDEX IF NOT EXISTS idx_club_tournaments_active
    ON club_tournaments (id)
    WHERE status IN ('registering', 'running', 'on_break', 'hand_for_hand', 'paused');

-- Redundant prefix indexes already covered by PRIMARY KEY / UNIQUE constraints:
-- - idx_player_stat_buckets_lookup is a prefix of PK (scope_kind, scope_id, user_id, variant, format, position_bucket, stack_bucket)
-- - idx_tournament_entries_tid is a prefix of UNIQUE (tournament_id, user_id)
DROP INDEX IF EXISTS idx_player_stat_buckets_lookup;
DROP INDEX IF EXISTS idx_tournament_entries_tid;

-- Eliminate Cartesian product across club_memberships x active_tables x hand_records
-- while preserving exact column names, order, and types from 0021_pm_product_views.sql.
CREATE OR REPLACE VIEW v_pm_club_liquidity AS
WITH member_counts AS (
    SELECT club_id, COUNT(*) AS active_members
    FROM club_memberships
    WHERE status = 'Active'
    GROUP BY club_id
),
table_counts AS (
    SELECT club_id, COUNT(*) AS live_tables
    FROM active_tables
    WHERE club_id IS NOT NULL AND terminated_at_ms IS NULL
    GROUP BY club_id
),
hand_stats AS (
    SELECT
        club_id,
        COUNT(*) AS total_hands_dealt,
        MAX(timestamp_ms) AS last_hand_ms
    FROM hand_records
    WHERE club_id IS NOT NULL
    GROUP BY club_id
)
SELECT
    c.club_id,
    c.name AS club_name,
    COALESCE(mc.active_members, 0::BIGINT) AS active_members,
    COALESCE(tc.live_tables, 0::BIGINT) AS live_tables,
    COALESCE(hs.total_hands_dealt, 0::BIGINT) AS total_hands_dealt,
    hs.last_hand_ms
FROM clubs c
LEFT JOIN member_counts mc ON mc.club_id = c.club_id
LEFT JOIN table_counts tc ON tc.club_id = c.club_id
LEFT JOIN hand_stats hs ON hs.club_id = c.club_id
ORDER BY total_hands_dealt DESC, active_members DESC;
