CREATE TABLE IF NOT EXISTS remote_config (
    config_key TEXT PRIMARY KEY,
    version BIGINT NOT NULL DEFAULT 1,
    patch_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at_secs BIGINT NOT NULL,
    updated_by TEXT
);
