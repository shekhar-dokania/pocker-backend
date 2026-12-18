-- CEO & Product Manager analytics views (standard PostgreSQL; works identically on Supabase & Fly Postgres).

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
     WHERE hr.timestamp_ms >= now_ref.now_ms - 86400000) AS dau_players_24h,
    (SELECT COUNT(DISTINCT hp.user_id)
     FROM hand_participants hp
     JOIN hand_records hr ON hr.hand_id = hp.hand_id, now_ref
     WHERE hr.timestamp_ms >= now_ref.now_ms - 604800000) AS wau_players_7d,
    (SELECT COUNT(DISTINCT hp.user_id)
     FROM hand_participants hp
     JOIN hand_records hr ON hr.hand_id = hp.hand_id, now_ref
     WHERE hr.timestamp_ms >= now_ref.now_ms - 2592000000) AS mau_players_30d,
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
    COUNT(DISTINCT hp.user_id) AS active_players,
    COUNT(DISTINCT hr.table_id) AS active_tables,
    ROUND(COUNT(hp.user_id)::numeric / NULLIF(COUNT(DISTINCT hr.hand_id), 0), 2) AS avg_players_per_hand,
    COUNT(DISTINCT hr.hand_id) FILTER (WHERE hr.went_to_showdown) AS showdowns,
    COUNT(DISTINCT hr.hand_id) FILTER (WHERE hr.is_run_it_twice) AS run_it_twice_hands,
    COUNT(DISTINCT hr.hand_id) FILTER (WHERE hr.is_double_board) AS double_board_hands,
    COUNT(DISTINCT hr.hand_id) FILTER (WHERE hr.has_rabbit_hunt) AS rabbit_hunt_hands
FROM hand_records hr
LEFT JOIN hand_participants hp ON hp.hand_id = hr.hand_id
GROUP BY 1, 2
ORDER BY 1 DESC, hands_played DESC;

CREATE OR REPLACE VIEW v_pm_club_liquidity AS
SELECT
    c.club_id,
    c.name AS club_name,
    COUNT(DISTINCT cm.user_id) FILTER (WHERE cm.status = 'Active') AS active_members,
    COUNT(DISTINCT at.table_id) FILTER (WHERE at.terminated_at_ms IS NULL) AS live_tables,
    COUNT(DISTINCT hr.hand_id) AS total_hands_dealt,
    MAX(hr.timestamp_ms) AS last_hand_ms
FROM clubs c
LEFT JOIN club_memberships cm ON cm.club_id = c.club_id
LEFT JOIN active_tables at ON at.club_id = c.club_id
LEFT JOIN hand_records hr ON hr.club_id = c.club_id
GROUP BY c.club_id, c.name
ORDER BY total_hands_dealt DESC, active_members DESC;

CREATE OR REPLACE VIEW v_pm_credit_economy_daily AS
SELECT
    DATE_TRUNC('day', TO_TIMESTAMP(created_at_secs))::date AS day_utc,
    COALESCE(SUM(delta_centi) FILTER (WHERE delta_centi > 0), 0) AS credits_minted_centi,
    COALESCE(SUM(-delta_centi) FILTER (WHERE delta_centi < 0), 0) AS credits_burned_centi,
    COUNT(*) FILTER (WHERE delta_centi < 0) AS burn_tx_count,
    COUNT(DISTINCT owner_id) FILTER (WHERE delta_centi < 0) AS active_spenders
FROM credit_ledger_entries
GROUP BY 1
ORDER BY 1 DESC;

CREATE OR REPLACE VIEW v_pm_grievance_health AS
SELECT
    category,
    status,
    COUNT(*) AS ticket_count,
    ROUND(
        PERCENTILE_CONT(0.5) WITHIN GROUP (
            ORDER BY CASE
                WHEN resolved_at_secs IS NOT NULL THEN resolved_at_secs - created_at_secs
                ELSE NULL
            END
        )::numeric,
        0
    ) AS median_resolve_secs
FROM grievance_tickets
GROUP BY category, status
ORDER BY ticket_count DESC;
