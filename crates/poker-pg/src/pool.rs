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
    /// Acquire timeout in seconds.
    pub acquire_timeout_secs: u64,
}

impl PgPoolConfig {
    /// Create a default configuration for `database_url` (`max_connections = 32`).
    pub fn new(database_url: impl Into<String>) -> Self {
        Self {
            database_url: database_url.into(),
            max_connections: 32,
            acquire_timeout_secs: 5,
        }
    }
}

/// Connect to PostgreSQL and run embedded SQLx migrations (`migrations/`).
pub async fn connect_and_migrate(cfg: &PgPoolConfig) -> Result<PgPool, sqlx::Error> {
    let pool = PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .acquire_timeout(Duration::from_secs(cfg.acquire_timeout_secs))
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
