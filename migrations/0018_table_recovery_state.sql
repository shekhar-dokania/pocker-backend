-- Persist lightweight TableActor runtime state (pending termination & pending chip requests)
-- so host approvals and end-of-hand termination survive abrupt machine crashes.

ALTER TABLE active_tables
    ADD COLUMN IF NOT EXISTS pending_terminate BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS pending_chip_requests_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS next_chip_request_id BIGINT NOT NULL DEFAULT 1;
