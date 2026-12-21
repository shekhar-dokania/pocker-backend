-- Shared Quick Seat tables persisted in PostgreSQL with TTL cleanup and bot analytics exclusion.

ALTER TABLE active_tables
    ADD COLUMN IF NOT EXISTS is_quick_seat BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_active_tables_quick_seat_ttl
    ON active_tables (status, COALESCE(terminated_at_ms, created_at_ms))
    WHERE is_quick_seat = TRUE;

-- Recreate PM/CEO/CTO views to exclude synthetic Quick Seat opponent IDs (>= 900_000_000_000_000)
-- and avoid counting active Quick Seat tables as stale club/standalone tables.

CREATE OR REPLACE VIEW v_pm_ceo_scorecard AS
WITH now_ref AS (
    SELECT
        EXTRACT(EPOCH FROM NOW())::BIGINT AS now_s,
        (EXTRACT(EPOCH FROM NOW()) * 1000)::BIGINT AS now_ms
)
SELECT
    (SELECT COUNT(*) FROM users) AS total_users,
    (SELECT COUNT(*) FROM users WHERE age_verified_18_plus) AS age_verified_users,
    (SELECT COUNT(DISTINCT hp.user_id)
     FROM hand_participants hp
     JOIN hand_records hr ON hr.hand_id = hp.hand_id, now_ref
     WHERE hp.user_id < 900000000000000
       AND hr.timestamp_ms >= now_ref.now_ms - 86400000) AS dau_players_24h,
    (SELECT COUNT(DISTINCT hp.user_id)
     FROM hand_participants hp
     JOIN hand_records hr ON hr.hand_id = hp.hand_id, now_ref
     WHERE hp.user_id < 900000000000000
       AND hr.timestamp_ms >= now_ref.now_ms - 604800000) AS wau_players_7d,
    (SELECT COUNT(DISTINCT hp.user_id)
     FROM hand_participants hp
     JOIN hand_records hr ON hr.hand_id = hp.hand_id, now_ref
     WHERE hp.user_id < 900000000000000
       AND hr.timestamp_ms >= now_ref.now_ms - 2592000000) AS mau_players_30d,
    (SELECT COUNT(*) FROM clubs) AS total_clubs,
    (SELECT COUNT(DISTINCT hr.club_id)
     FROM hand_records hr, now_ref
     WHERE hr.club_id IS NOT NULL
       AND hr.timestamp_ms >= now_ref.now_ms - 604800000) AS active_clubs_7d,
    (SELECT COUNT(*) FROM hand_records) AS total_hands,
    (SELECT COUNT(*) FROM hand_records, now_ref WHERE timestamp_ms >= now_ref.now_ms - 86400000) AS hands_24h,
    (SELECT COUNT(DISTINCT owner_id)
     FROM iap_receipts
     WHERE provider IN ('Apple', 'GooglePlay', 'Web') AND status = 'Granted') AS paying_hosts,
    (SELECT COALESCE(SUM(amount_centi), 0)
     FROM iap_receipts
     WHERE provider IN ('Apple', 'GooglePlay', 'Web') AND status = 'Granted') AS iap_centi_purchased,
    (SELECT COALESCE(SUM(amount_centi), 0)
     FROM iap_receipts
     WHERE provider IN ('Apple', 'GooglePlay', 'Web') AND status = 'Revoked') AS iap_centi_revoked,
    (SELECT COALESCE(SUM(-delta_centi), 0)
     FROM credit_ledger_entries
     WHERE delta_centi < 0) AS hosting_centi_burned,
    (SELECT COUNT(*) FROM grievance_tickets WHERE status = 'Submitted') AS open_grievances;

CREATE OR REPLACE VIEW v_pm_funnel_daily AS
WITH first_hand AS (
    SELECT hp.user_id, MIN(hr.timestamp_ms / 1000) AS first_hand_secs
    FROM hand_participants hp
    JOIN hand_records hr ON hr.hand_id = hp.hand_id
    WHERE hp.user_id < 900000000000000
    GROUP BY hp.user_id
)
SELECT
    DATE_TRUNC('day', TO_TIMESTAMP(u.created_at_secs))::date AS day_utc,
    COUNT(*) AS signups,
    COUNT(*) FILTER (WHERE u.age_verified_18_plus) AS age_verified,
    COUNT(*) FILTER (
        WHERE fh.first_hand_secs IS NOT NULL
          AND fh.first_hand_secs <= u.created_at_secs + 86400
    ) AS activated_within_24h
FROM users u
LEFT JOIN first_hand fh ON fh.user_id = u.user_id
GROUP BY 1
ORDER BY 1 DESC;

CREATE OR REPLACE VIEW v_pm_engagement_daily AS
SELECT
    DATE_TRUNC('day', TO_TIMESTAMP(hr.timestamp_ms / 1000.0))::date AS day_utc,
    hr.variant,
    COUNT(DISTINCT hr.hand_id) AS hands_played,
    COUNT(DISTINCT hp.user_id) FILTER (WHERE hp.user_id < 900000000000000) AS active_players,
    COUNT(DISTINCT hr.table_id) AS active_tables,
    ROUND(
        COUNT(hp.user_id) FILTER (WHERE hp.user_id < 900000000000000)::numeric
        / NULLIF(COUNT(DISTINCT hr.hand_id), 0),
        2
    ) AS avg_players_per_hand,
    COUNT(DISTINCT hr.hand_id) FILTER (WHERE hr.went_to_showdown) AS showdowns,
    COUNT(DISTINCT hr.hand_id) FILTER (WHERE hr.is_run_it_twice) AS run_it_twice_hands,
    COUNT(DISTINCT hr.hand_id) FILTER (WHERE hr.is_double_board) AS double_board_hands,
    COUNT(DISTINCT hr.hand_id) FILTER (WHERE hr.has_rabbit_hunt) AS rabbit_hunt_hands
FROM hand_records hr
LEFT JOIN hand_participants hp ON hp.hand_id = hr.hand_id
GROUP BY 1, 2
ORDER BY 1 DESC, hands_played DESC;

CREATE OR REPLACE VIEW v_cto_db_overview AS
WITH now_ref AS (
    SELECT
        EXTRACT(EPOCH FROM NOW())::BIGINT AS now_s,
        (EXTRACT(EPOCH FROM NOW()) * 1000)::BIGINT AS now_ms
)
SELECT
    ROUND((pg_database_size(current_database()) / 1048576.0)::numeric, 2) AS db_size_mb,
    (SELECT COUNT(*) FROM active_tables WHERE terminated_at_ms IS NULL) AS active_tables_live,
    (SELECT COUNT(*)
     FROM active_tables at, now_ref
     WHERE at.terminated_at_ms IS NULL
       AND NOT at.is_quick_seat
       AND at.created_at_ms < now_ref.now_ms - 86400000
       AND NOT EXISTS (
           SELECT 1 FROM hand_records hr
           WHERE hr.table_id = at.table_id
             AND hr.timestamp_ms >= now_ref.now_ms - 86400000
       )) AS stale_active_tables_24h,
    (SELECT COUNT(*) FROM wal_entries) AS wal_entries_count,
    (SELECT COUNT(*) FROM wal_snapshots) AS wal_snapshots_count,
    (SELECT COUNT(*)
     FROM refresh_tokens, now_ref
     WHERE NOT revoked AND NOT used AND expires_at_secs > now_ref.now_s) AS active_refresh_sessions,
    (SELECT COUNT(*) FROM user_device_tokens WHERE LOWER(platform) = 'ios') AS push_tokens_ios,
    (SELECT COUNT(*) FROM user_device_tokens WHERE LOWER(platform) = 'android') AS push_tokens_android,
    (SELECT COUNT(*) FROM credit_wallets WHERE delinquent) AS delinquent_wallets,
    (SELECT COUNT(*) FROM credit_wallets WHERE balance_centi < 0) AS negative_balance_wallets;
