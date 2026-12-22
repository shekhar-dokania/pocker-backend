//! PostgreSQL repository for dynamic remote configuration patches.

use serde_json::Value;
use sqlx::{PgPool, Row};

/// PostgreSQL-backed store for the `remote_config` table.
#[derive(Clone)]
pub struct PgRemoteConfigRepo {
    pool: PgPool,
}

impl PgRemoteConfigRepo {
    /// Creates a new [`PgRemoteConfigRepo`] using the shared pool.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Loads `(version, patch_json)` for the given configuration key.
    pub async fn get_patch(&self, key: &str) -> Result<Option<(i64, Value)>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT version, patch_json FROM remote_config WHERE config_key = $1",
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| (r.get::<i64, _>("version"), r.get::<Value, _>("patch_json"))))
    }

    /// Atomically upserts `patch` for `key`, incrementing `version`, and returns the new version.
    pub async fn upsert_patch(
        &self,
        key: &str,
        patch: Value,
        updated_by: Option<&str>,
        now_secs: i64,
    ) -> Result<i64, sqlx::Error> {
        let row = sqlx::query(
            "INSERT INTO remote_config (config_key, version, patch_json, updated_at_secs, updated_by)
             VALUES ($1, 1, $2, $3, $4)
             ON CONFLICT (config_key) DO UPDATE SET
                 version = remote_config.version + 1,
                 patch_json = EXCLUDED.patch_json,
                 updated_at_secs = EXCLUDED.updated_at_secs,
                 updated_by = EXCLUDED.updated_by
             RETURNING version",
        )
        .bind(key)
        .bind(patch)
        .bind(now_secs)
        .bind(updated_by)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("version"))
    }
}
