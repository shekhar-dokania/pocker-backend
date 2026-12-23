#!/usr/bin/env bash
# Non-destructive Neon Point-in-Time Recovery (PITR) restore drill for Ace Kicker.
#
# Creates an ephemeral Neon branch from the production branch at a past UTC timestamp,
# runs read-only schema and row-count verification via `psql`, measures wall-clock RTO,
# prints a Markdown evidence snippet, and deletes the temporary branch via `trap`.
# NEVER mutates the production branch.
#
# Required env / CLI prerequisites:
#   - `neonctl` (authenticated via `NEON_API_KEY` or `neonctl auth`)
#   - `psql` (PostgreSQL client)
#   - `NEON_PROJECT_ID` (Neon project ID for `club-poker-prod`)
#
# Optional env:
#   - `NEON_PARENT_BRANCH` (default: `production`)
#   - `NEON_DATABASE_NAME` (default: `neondb`)
#   - `NEON_ROLE_NAME`     (default: `neondb_owner`)
#   - `PITR_LOOKBACK_MINS` (default: `15`, minutes before current UTC time)
#   - `PITR_TIMESTAMP_ISO` (optional explicit ISO-8601 UTC timestamp, overrides lookback)

set -euo pipefail

PARENT_BRANCH="${NEON_PARENT_BRANCH:-production}"
DB_NAME="${NEON_DATABASE_NAME:-neondb}"
ROLE_NAME="${NEON_ROLE_NAME:-neondb_owner}"
LOOKBACK_MINS="${PITR_LOOKBACK_MINS:-15}"

if ! command -v neonctl >/dev/null 2>&1; then
  echo "ERROR: neonctl is required (install via: npm i -g neonctl)" >&2
  exit 1
fi
if ! command -v psql >/dev/null 2>&1; then
  echo "ERROR: psql is required (install via: brew install libpq)" >&2
  exit 1
fi
if [ -z "${NEON_PROJECT_ID:-}" ]; then
  echo "ERROR: NEON_PROJECT_ID must be set (do not hardcode project secrets in scripts)" >&2
  exit 1
fi

compute_pitr_timestamp() {
  if [ -n "${PITR_TIMESTAMP_ISO:-}" ]; then
    printf '%s\n' "$PITR_TIMESTAMP_ISO"
    return
  fi
  python3 - "$LOOKBACK_MINS" <<'PY'
import datetime as dt, sys
mins = max(1, int(sys.argv[1]))
ts = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=mins)
print(ts.strftime("%Y-%m-%dT%H:%M:%SZ"))
PY
}

PITR_TS="$(compute_pitr_timestamp)"
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DRILL_BRANCH="pitr-drill-${RUN_STAMP}"
BRANCH_CREATED=0

cleanup() {
  if [ "$BRANCH_CREATED" -eq 1 ]; then
    echo "Cleaning up temporary Neon PITR drill branch '${DRILL_BRANCH}'..." >&2
    neonctl branches delete "$DRILL_BRANCH" --project-id "$NEON_PROJECT_ID" >/dev/null 2>&1 || \
      echo "WARNING: failed to delete temporary branch '${DRILL_BRANCH}'; remove manually." >&2
  fi
}
trap cleanup EXIT

START_EPOCH="$(date +%s)"
echo "Starting non-destructive Neon PITR drill..." >&2
echo "  Parent branch : ${PARENT_BRANCH}" >&2
echo "  Target PITR TS: ${PITR_TS}" >&2
echo "  Temp branch   : ${DRILL_BRANCH}" >&2

neonctl branches create \
  --project-id "$NEON_PROJECT_ID" \
  --parent "$PARENT_BRANCH" \
  --name "$DRILL_BRANCH" \
  --type read-only \
  --timestamp "$PITR_TS" >/dev/null
BRANCH_CREATED=1

CONN_URI="$(neonctl connection-string "$DRILL_BRANCH" \
  --project-id "$NEON_PROJECT_ID" \
  --database-name "$DB_NAME" \
  --role-name "$ROLE_NAME")"

VERIFY_SQL="$(cat <<'SQL'
SET default_transaction_read_only = on;
SELECT
  (SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public') AS public_tables,
  (SELECT count(*) FROM _sqlx_migrations) AS applied_migrations,
  (SELECT count(*) FROM users) AS users_count,
  (SELECT count(*) FROM clubs) AS clubs_count,
  (SELECT count(*) FROM active_tables) AS active_tables_count,
  (SELECT count(*) FROM wal_entries) AS wal_entries_count,
  (SELECT count(*) FROM credit_wallets) AS credit_wallets_count,
  (SELECT count(*) FROM stats_entitlements) AS stats_entitlements_count;
SQL
)"

# Never print CONN_URI (contains DB credentials).
VERIFY_OUT="$(PGCONNECT_TIMEOUT=15 psql "$CONN_URI" -X -v ON_ERROR_STOP=1 -At -F '|' -c "$VERIFY_SQL")"
unset CONN_URI

END_EPOCH="$(date +%s)"
RTO_SECS="$((END_EPOCH - START_EPOCH))"

IFS='|' read -r PUBLIC_TABLES MIGRATIONS USERS_CNT CLUBS_CNT ACTIVE_TABLES_CNT WAL_CNT WALLETS_CNT ENTITLEMENTS_CNT <<< "$VERIFY_OUT"

cat <<EOF

### Neon PITR Restore Drill Evidence (${RUN_STAMP})

| Metric | Value |
|---|---|
| Parent Branch | \`${PARENT_BRANCH}\` (untouched) |
| Ephemeral Drill Branch | \`${DRILL_BRANCH}\` (deleted on exit) |
| Target PITR Timestamp (UTC) | \`${PITR_TS}\` |
| Measured Wall-Clock RTO | **${RTO_SECS}s** |
| Public Tables | ${PUBLIC_TABLES} |
| Applied Migrations (\`_sqlx_migrations\`) | ${MIGRATIONS} |
| \`users\` rows | ${USERS_CNT} |
| \`clubs\` rows | ${CLUBS_CNT} |
| \`active_tables\` rows | ${ACTIVE_TABLES_CNT} |
| \`wal_entries\` rows | ${WAL_CNT} |
| \`credit_wallets\` rows | ${WALLETS_CNT} |
| \`stats_entitlements\` rows | ${ENTITLEMENTS_CNT} |
| Result | **PASS (read-only verification succeeded)** |
EOF
