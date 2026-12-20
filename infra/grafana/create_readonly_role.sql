-- Least-privilege read-only role for Grafana CEO & CTO Metrics Dashboards.
-- Run this ONCE in the Neon SQL Editor (or via psql as the Neon owner role).
-- Replace 'REPLACE_WITH_STRONG_PASSWORD' with a strong generated password
-- before running — NEVER commit real passwords to git!

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_ro') THEN
        CREATE ROLE grafana_ro LOGIN PASSWORD 'REPLACE_WITH_STRONG_PASSWORD';
    END IF;
END
$$;

-- Hard safety rails: read-only sessions and 10s query cap
ALTER ROLE grafana_ro SET default_transaction_read_only = on;
ALTER ROLE grafana_ro SET statement_timeout = '10s';

-- Revoke broad access, grant strictly USAGE on public + SELECT on v_pm_* views only
REVOKE CREATE ON SCHEMA public FROM grafana_ro;
GRANT USAGE ON SCHEMA public TO grafana_ro;

GRANT SELECT ON
    v_pm_overview,
    v_pm_daily_hands,
    v_pm_credit_economy,
    v_pm_ceo_scorecard,
    v_pm_funnel_daily,
    v_pm_engagement_daily,
    v_pm_club_liquidity,
    v_pm_credit_economy_daily,
    v_pm_grievance_health,
    v_cto_db_overview,
    v_cto_table_storage,
    v_cto_wal_and_history_daily,
    v_cto_active_tables_health,
    v_cto_auth_and_push_health
TO grafana_ro;

COMMIT;

-- Verify (should return 0 errors on v_pm_*, and permission denied on users):
-- SET ROLE grafana_ro;
-- SELECT * FROM v_pm_ceo_scorecard;
-- SELECT * FROM users; -- MUST fail with permission denied
-- RESET ROLE;
