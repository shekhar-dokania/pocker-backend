-- Module 09 (poker-history): Table-local hand numbers and global storage hand_id sequence

ALTER TABLE hand_records
    ADD COLUMN IF NOT EXISTS table_hand_number BIGINT;

UPDATE hand_records
SET table_hand_number = hand_id
WHERE table_hand_number IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_hand_records_table_hand_num
    ON hand_records(table_id, table_hand_number);

CREATE SEQUENCE IF NOT EXISTS hand_records_global_id_seq;

SELECT setval(
    'hand_records_global_id_seq',
    COALESCE((SELECT MAX(hand_id) FROM hand_records), 0) + 1,
    false
);
