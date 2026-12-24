-- Seed existing active club tables launched by regular Members so the launcher is a Co-Host by default.
UPDATE active_tables t
SET co_host_user_ids_json =
    CASE
        WHEN jsonb_typeof(t.co_host_user_ids_json) = 'array'
            THEN t.co_host_user_ids_json || to_jsonb(t.launched_by)
        ELSE jsonb_build_array(t.launched_by)
    END
WHERE t.status = 'Active'
  AND t.is_quick_seat = FALSE
  AND t.club_id IS NOT NULL
  AND t.launched_by > 0
  AND NOT (
      jsonb_typeof(t.co_host_user_ids_json) = 'array'
      AND t.co_host_user_ids_json @> jsonb_build_array(t.launched_by)
  )
  AND EXISTS (
      SELECT 1
      FROM club_memberships cm
      WHERE cm.club_id = t.club_id
        AND cm.user_id = t.launched_by
        AND cm.status = 'Active'
        AND cm.role = 'Member'
  );
