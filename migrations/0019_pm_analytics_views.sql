-- Read-only Product Manager & CTO analytics views

CREATE OR REPLACE VIEW v_pm_overview AS
SELECT
    (SELECT COUNT(*) FROM users) AS total_users,
    (SELECT COUNT(*) FROM users WHERE age_verified_18_plus) AS age_verified_users,
    (SELECT COUNT(*) FROM active_tables WHERE terminated_at_ms IS NULL) AS active_tables_count,
    (SELECT COUNT(*) FROM clubs) AS total_clubs,
    (SELECT COUNT(*) FROM hand_records) AS total_hands_played,
    (SELECT COUNT(*) FROM grievance_tickets WHERE status = 'Submitted') AS open_grievances;

CREATE OR REPLACE VIEW v_pm_daily_hands AS
SELECT
    DATE_TRUNC('day', TO_TIMESTAMP(timestamp_ms / 1000.0))::date AS day_utc,
    variant,
    COUNT(*) AS hands_played,
    COUNT(DISTINCT table_id) AS active_tables
FROM hand_records
GROUP BY 1, 2
ORDER BY 1 DESC, hands_played DESC;

CREATE OR REPLACE VIEW v_pm_credit_economy AS
SELECT
    reason,
    COUNT(*) AS tx_count,
    COALESCE(SUM(delta_centi), 0) AS net_centi_credits
FROM credit_ledger_entries
GROUP BY reason
ORDER BY tx_count DESC;
