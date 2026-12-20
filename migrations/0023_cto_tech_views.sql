-- Read-only CTO & SRE operational analytics views (standard PostgreSQL; zero PII).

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

CREATE OR REPLACE VIEW v_cto_table_storage AS
SELECT
    relname AS table_name,
    n_live_tup AS live_rows,
    n_dead_tup AS dead_rows,
    ROUND(100.0 * n_dead_tup / NULLIF(n_live_tup + n_dead_tup, 0), 1) AS dead_pct,
    ROUND((pg_total_relation_size(relid) / 1048576.0)::numeric, 2) AS total_mb,
    ROUND((pg_indexes_size(relid) / 1048576.0)::numeric, 2) AS index_mb,
    seq_scan,
    idx_scan,
    last_autovacuum,
    last_autoanalyze
FROM pg_stat_user_tables
WHERE schemaname = 'public'
ORDER BY pg_total_relation_size(relid) DESC;

CREATE OR REPLACE VIEW v_cto_wal_and_history_daily AS
WITH hand_daily AS (
    SELECT
        DATE_TRUNC('day', TO_TIMESTAMP(timestamp_ms / 1000.0))::date AS day_utc,
        COUNT(*) AS hands_persisted,
        ROUND((AVG(octet_length(record_json::text)) / 1024.0)::numeric, 2) AS avg_record_kb,
        ROUND((SUM(octet_length(record_json::text)) / 1048576.0)::numeric, 2) AS hand_json_mb
    FROM hand_records
    GROUP BY 1
),
ledger_daily AS (
    SELECT
        DATE_TRUNC('day', TO_TIMESTAMP(closed_at_ms / 1000.0))::date AS day_utc,
        COUNT(*) AS closed_ledger_sessions
    FROM table_ledger_sessions
    GROUP BY 1
)
SELECT
    h.day_utc,
    h.hands_persisted,
    h.avg_record_kb,
    h.hand_json_mb,
    COALESCE(l.closed_ledger_sessions, 0) AS closed_ledger_sessions
FROM hand_daily h
LEFT JOIN ledger_daily l ON l.day_utc = h.day_utc
ORDER BY h.day_utc DESC;

CREATE OR REPLACE VIEW v_cto_active_tables_health AS
WITH now_ref AS (
    SELECT (EXTRACT(EPOCH FROM NOW()) * 1000)::BIGINT AS now_ms
),
wal_counts AS (
    SELECT table_id, COUNT(*) AS wal_entries
    FROM wal_entries
    GROUP BY table_id
),
last_hands AS (
    SELECT table_id, MAX(timestamp_ms) AS last_hand_ms
    FROM hand_records
    GROUP BY table_id
)
SELECT
    at.table_id,
    at.tier,
    at.region,
    ROUND(((now_ref.now_ms - at.created_at_ms) / 3600000.0)::numeric, 1) AS age_hours,
    at.pending_terminate,
    jsonb_array_length(at.pending_chip_requests_json) AS pending_chip_requests,
    COALESCE(w.wal_entries, 0) AS wal_entries,
    CASE
        WHEN h.last_hand_ms IS NOT NULL
            THEN ROUND(((now_ref.now_ms - h.last_hand_ms) / 60000.0)::numeric, 1)
        ELSE NULL
    END AS last_hand_age_mins
FROM active_tables at
CROSS JOIN now_ref
LEFT JOIN wal_counts w ON w.table_id = at.table_id
LEFT JOIN last_hands h ON h.table_id = at.table_id
WHERE at.terminated_at_ms IS NULL
ORDER BY at.created_at_ms ASC;

CREATE OR REPLACE VIEW v_cto_auth_and_push_health AS
SELECT
    'auth_binding' AS kind,
    provider AS label,
    '' AS env,
    COUNT(*) AS total
FROM auth_bindings
GROUP BY provider
UNION ALL
SELECT
    'push_token' AS kind,
    platform AS label,
    apns_environment AS env,
    COUNT(*) AS total
FROM user_device_tokens
GROUP BY platform, apns_environment
ORDER BY kind, label, env;
