//! PostgreSQL connection pool initialization and embedded SQLx migrations.

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

/// Configuration for initializing a production PostgreSQL [`PgPool`].
#[derive(Clone, Debug)]
pub struct PgPoolConfig {
    /// PostgreSQL connection URI (e.g. `postgres://user:pass@localhost:5432/poker`).
    pub database_url: String,
    /// Maximum pool connections per server node.
    pub max_connections: u32,
    /// Minimum warm idle connections maintained in the pool.
    pub min_connections: u32,
    /// Acquire timeout in seconds.
    pub acquire_timeout_secs: u64,
    /// Idle connection reaper timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Maximum connection lifetime in seconds before clean recycling.
    pub max_lifetime_secs: u64,
    /// Threshold in milliseconds above which pool connection acquisition logs a warning.
    pub acquire_slow_threshold_ms: u64,
}

impl PgPoolConfig {
    /// Create a default configuration for `database_url` (`max_connections = 16`).
    pub fn new(database_url: impl Into<String>) -> Self {
        Self {
            database_url: database_url.into(),
            max_connections: 16,
            min_connections: 1,
            acquire_timeout_secs: 5,
            idle_timeout_secs: 120,
            max_lifetime_secs: 1800,
            acquire_slow_threshold_ms: 200,
        }
    }

    /// Create configuration from environment overrides (`POKER_PG_MAX_CONNECTIONS` clamped `2..=64`,
    /// `POKER_PG_MIN_CONNECTIONS` clamped `0..=max_connections`, `POKER_PG_SLOW_ACQUIRE_MS` clamped `50..=10_000`).
    pub fn from_env_with_url(database_url: impl Into<String>) -> Self {
        let mut cfg = Self::new(database_url);
        if let Ok(raw) = std::env::var("POKER_PG_MAX_CONNECTIONS") {
            if let Ok(parsed) = raw.trim().parse::<u32>() {
                cfg.max_connections = parsed.clamp(2, 64);
                cfg.min_connections = cfg.min_connections.min(cfg.max_connections);
            }
        }
        if let Ok(raw) = std::env::var("POKER_PG_MIN_CONNECTIONS") {
            if let Ok(parsed) = raw.trim().parse::<u32>() {
                cfg.min_connections = parsed.min(cfg.max_connections);
            }
        }
        if let Ok(raw) = std::env::var("POKER_PG_SLOW_ACQUIRE_MS") {
            if let Ok(parsed) = raw.trim().parse::<u64>() {
                cfg.acquire_slow_threshold_ms = parsed.clamp(50, 10_000);
            }
        }
        cfg
    }
}

/// Connect to PostgreSQL and run embedded SQLx migrations (`migrations/`).
pub async fn connect_and_migrate(cfg: &PgPoolConfig) -> Result<PgPool, sqlx::Error> {
    let pool = PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .min_connections(cfg.min_connections.min(cfg.max_connections))
        .acquire_timeout(Duration::from_secs(cfg.acquire_timeout_secs))
        .idle_timeout(Some(Duration::from_secs(cfg.idle_timeout_secs)))
        .max_lifetime(Some(Duration::from_secs(cfg.max_lifetime_secs)))
        .acquire_time_level(log::LevelFilter::Warn)
        .acquire_slow_threshold(Duration::from_millis(cfg.acquire_slow_threshold_ms))
        .connect(&cfg.database_url)
        .await?;
    run_migrations(&pool).await?;
    Ok(pool)
}

/// Execute embedded SQLx migrations on an existing [`PgPool`].
pub async fn run_migrations(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    let migrator = sqlx::migrate::Migrator::new(EmbeddedMigrations).await?;
    migrator.run(pool).await
}

#[derive(Debug)]
struct EmbeddedMigrations;

impl sqlx::migrate::MigrationSource<'static> for EmbeddedMigrations {
    fn resolve(
        self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        Vec<sqlx::migrate::Migration>,
                        Box<dyn std::error::Error + Send + Sync>,
                    >,
                > + Send,
        >,
    > {
        use sqlx::migrate::{Migration, MigrationType};
        use std::borrow::Cow;

        Box::pin(async move {
            let files: &[(i64, &'static str, &'static str)] = &[
                (1, "auth", include_str!("../../../migrations/0001_auth.sql")),
                (
                    2,
                    "clubs",
                    include_str!("../../../migrations/0002_clubs.sql"),
                ),
                (
                    3,
                    "ledger",
                    include_str!("../../../migrations/0003_ledger.sql"),
                ),
                (
                    4,
                    "billing",
                    include_str!("../../../migrations/0004_billing.sql"),
                ),
                (
                    5,
                    "history",
                    include_str!("../../../migrations/0005_history.sql"),
                ),
                (
                    6,
                    "history_hand_number",
                    include_str!("../../../migrations/0006_history_hand_number.sql"),
                ),
                (
                    7,
                    "active_tables",
                    include_str!("../../../migrations/0007_active_tables.sql"),
                ),
                (
                    8,
                    "table_ledger",
                    include_str!("../../../migrations/0008_table_ledger.sql"),
                ),
                (9, "wal", include_str!("../../../migrations/0009_wal.sql")),
                (
                    10,
                    "user_avatars",
                    include_str!("../../../migrations/0010_user_avatars.sql"),
                ),
                (
                    11,
                    "billing_catalog_promo",
                    include_str!("../../../migrations/0011_billing_catalog_promo.sql"),
                ),
                (
                    12,
                    "billing_iap_revocation",
                    include_str!("../../../migrations/0012_billing_iap_revocation.sql"),
                ),
                (
                    13,
                    "social_auth_refresh_sessions",
                    include_str!("../../../migrations/0013_social_auth_refresh_sessions.sql"),
                ),
                (
                    14,
                    "auth_email_account_linking",
                    include_str!("../../../migrations/0014_auth_email_account_linking.sql"),
                ),
                (
                    15,
                    "notifications",
                    include_str!("../../../migrations/0015_notifications.sql"),
                ),
                (
                    17,
                    "leaderboard_index",
                    include_str!("../../../migrations/0017_leaderboard_index.sql"),
                ),
                (
                    18,
                    "table_recovery_state",
                    include_str!("../../../migrations/0018_table_recovery_state.sql"),
                ),
                (
                    19,
                    "pm_analytics_views",
                    include_str!("../../../migrations/0019_pm_analytics_views.sql"),
                ),
                (
                    20,
                    "perf_indexes",
                    include_str!("../../../migrations/0020_perf_indexes.sql"),
                ),
                (
                    21,
                    "pm_product_views",
                    include_str!("../../../migrations/0021_pm_product_views.sql"),
                ),
                (
                    22,
                    "propagate_display_name_trigger",
                    include_str!("../../../migrations/0022_propagate_display_name_trigger.sql"),
                ),
                (
                    23,
                    "cto_tech_views",
                    include_str!("../../../migrations/0023_cto_tech_views.sql"),
                ),
                (
                    24,
                    "quick_seat_shared_tables",
                    include_str!("../../../migrations/0024_quick_seat_shared_tables.sql"),
                ),
                (
                    25,
                    "remote_config",
                    include_str!("../../../migrations/0025_remote_config.sql"),
                ),
                (
                    26,
                    "club_pool",
                    include_str!("../../../migrations/0026_club_pool.sql"),
                ),
                (
                    27,
                    "club_tournaments",
                    include_str!("../../../migrations/0027_club_tournaments.sql"),
                ),
                (
                    28,
                    "tournament_invite_codes",
                    include_str!("../../../migrations/0028_tournament_invite_codes.sql"),
                ),
                (
                    29,
                    "player_stats",
                    include_str!("../../../migrations/0029_player_stats.sql"),
                ),
                (
                    30,
                    "smart_notifications",
                    include_str!("../../../migrations/0030_smart_notifications.sql"),
                ),
                (
                    31,
                    "perf_indexes_and_fixes",
                    include_str!("../../../migrations/0031_perf_indexes_and_fixes.sql"),
                ),
                (
                    32,
                    "security_p0_hardening",
                    include_str!("../../../migrations/0032_security_p0_hardening.sql"),
                ),
                (
                    33,
                    "club_game_schedules",
                    include_str!("../../../migrations/0033_club_game_schedules.sql"),
                ),
                (
                    34,
                    "table_co_hosts",
                    include_str!("../../../migrations/0034_table_co_hosts.sql"),
                ),
                (
                    35,
                    "club_nickname_uniqueness",
                    include_str!("../../../migrations/0035_club_nickname_uniqueness.sql"),
                ),
                (
                    36,
                    "schedule_invite_codes",
                    include_str!("../../../migrations/0036_schedule_invite_codes.sql"),
                ),
                (
                    37,
                    "seed_member_launcher_co_hosts",
                    include_str!("../../../migrations/0037_seed_member_launcher_co_hosts.sql"),
                ),
                (
                    38,
                    "club_nickname_edit_and_cross_uniqueness",
                    include_str!(
                        "../../../migrations/0038_club_nickname_edit_and_cross_uniqueness.sql"
                    ),
                ),
                (
                    39,
                    "schedule_timezone",
                    include_str!("../../../migrations/0039_schedule_timezone.sql"),
                ),
                (
                    40,
                    "schedule_launched_table",
                    include_str!("../../../migrations/0040_schedule_launched_table.sql"),
                ),
                (
                    41,
                    "unify_global_player_name",
                    include_str!("../../../migrations/0041_unify_global_player_name.sql"),
                ),
                (
                    42,
                    "club_guardrails_plo5",
                    include_str!("../../../migrations/0042_club_guardrails_plo5.sql"),
                ),
                (
                    43,
                    "phone_otp_auth",
                    include_str!("../../../migrations/0043_phone_otp_auth.sql"),
                ),
            ];
            Ok(files
                .iter()
                .map(|&(version, desc, sql)| {
                    Migration::new(
                        version,
                        Cow::Borrowed(desc),
                        MigrationType::Simple,
                        Cow::Borrowed(sql),
                        false,
                    )
                })
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::EmbeddedMigrations;
    use sqlx::migrate::MigrationSource;
    use std::path::Path;

    #[test]
    fn embedded_migrations_matches_migrations_directory() {
        // Legacy manual data-cleanup script referencing nonexistent `table_ledger_entries`;
        // intentionally excluded so sqlx never retroactively inserts version 16 before 17..=31.
        const INTENTIONALLY_EXCLUDED: &[(i64, &str)] = &[(16, "normalize_player_names")];

        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
        let mut disk: Vec<(i64, String)> = std::fs::read_dir(&dir)
            .expect("read migrations directory")
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let stem = name.strip_suffix(".sql")?;
                let (ver_str, desc) = stem.split_once('_')?;
                let version: i64 = ver_str.parse().ok()?;
                if INTENTIONALLY_EXCLUDED.contains(&(version, desc)) {
                    return None;
                }
                Some((version, desc.to_owned()))
            })
            .collect();
        disk.sort_by_key(|(v, _)| *v);
        assert!(
            !disk.is_empty(),
            "expected at least one migration file in {}",
            dir.display()
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("build tokio runtime");
        let embedded = rt
            .block_on(EmbeddedMigrations.resolve())
            .expect("resolve embedded migrations");

        assert_eq!(
            embedded.len(),
            disk.len(),
            "EmbeddedMigrations count ({}) does not match migrations/*.sql ({})",
            embedded.len(),
            disk.len()
        );

        for (mig, (expected_version, expected_desc)) in embedded.iter().zip(disk.iter()) {
            assert_eq!(
                mig.version, *expected_version,
                "migration version mismatch: embedded={} disk={}",
                mig.version, expected_version
            );
            assert_eq!(
                mig.description.as_ref(),
                expected_desc.as_str(),
                "migration description mismatch for version {}",
                expected_version
            );
            assert!(
                !mig.sql.trim().is_empty(),
                "migration {} has empty SQL",
                expected_version
            );
        }
    }
}
