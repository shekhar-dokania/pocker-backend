-- Persist per-table delegated co-host user IDs so co-host authority survives restarts.
ALTER TABLE active_tables
    ADD COLUMN IF NOT EXISTS co_host_user_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb;
