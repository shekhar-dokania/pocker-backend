-- Durable PostgreSQL Write-Ahead Log (WAL) entries and snapshots for mid-hand crash/restart recovery.

CREATE TABLE IF NOT EXISTS wal_entries (
    table_id        BIGINT NOT NULL,
    wal_seq         BIGINT NOT NULL,
    timestamp_ms    BIGINT NOT NULL,
    frame_bytes     BYTEA NOT NULL,
    PRIMARY KEY (table_id, wal_seq)
);

CREATE TABLE IF NOT EXISTS wal_snapshots (
    table_id        BIGINT PRIMARY KEY,
    wal_seq         BIGINT NOT NULL,
    snapshot_bytes  BYTEA NOT NULL,
    saved_at_ms     BIGINT NOT NULL
);
