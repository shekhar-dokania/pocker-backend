-- Covering indexes for high-traffic foreign keys & hand history retention cleanup.

CREATE INDEX IF NOT EXISTS idx_hand_bookmarks_hand_id
    ON hand_bookmarks(hand_id);

CREATE INDEX IF NOT EXISTS idx_hand_share_links_hand_id
    ON hand_share_links(hand_id);

CREATE INDEX IF NOT EXISTS idx_grievance_tickets_user_id
    ON grievance_tickets(user_id);

CREATE INDEX IF NOT EXISTS idx_abuse_reports_reporter
    ON abuse_reports(reporter_user_id);

CREATE INDEX IF NOT EXISTS idx_abuse_reports_target
    ON abuse_reports(target_user_id);

CREATE INDEX IF NOT EXISTS idx_user_blocks_blocked
    ON user_blocks(blocked_user_id);

CREATE INDEX IF NOT EXISTS idx_chip_requests_user_id
    ON chip_requests(user_id);

CREATE INDEX IF NOT EXISTS idx_session_chip_records_user_id
    ON session_chip_records(user_id);

CREATE INDEX IF NOT EXISTS idx_iap_receipts_owner_id
    ON iap_receipts(owner_id);

CREATE INDEX IF NOT EXISTS idx_club_invites_club_id
    ON club_invites(club_id);
