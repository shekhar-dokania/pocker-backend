//! Integration tests for `poker-ledger`.

#![forbid(unsafe_code)]

use std::future::Future;
use std::task::{Context, Poll, Waker};

use poker_ledger::{
    assert_zero_fiat_copy, export_club_period_csv, export_club_period_png,
    export_session_summary_csv, export_session_summary_png, extract_png_text_chunks,
    scan_forbidden_fiat_terms, ChipRequest, ChipRequestStatus, ClosePeriodRequest, ClubId,
    InMemoryClubLedger, LedgerActor, LedgerError, LedgerPort, LedgerRole, LimitScope,
    ManualAdjustmentRequest, MemberChipLimit, PeriodStatus, PlayerSessionClose, SessionId,
    StackAdjustment, TableId, TransferId, UserId, FORBIDDEN_CURRENCY_SYMBOLS, FORBIDDEN_FIAT_WORDS,
    MIN_PERIOD_RETENTION_MS,
};

fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn setup_ledger() -> (InMemoryClubLedger, ClubId, UserId, UserId, UserId, UserId) {
    let ledger = InMemoryClubLedger::new();
    let club = ClubId::new(100);
    let owner = UserId::new(1);
    let manager_full = UserId::new(2);
    let manager_floor = UserId::new(3);
    let member_a = UserId::new(10);

    ledger.set_member_role(club, owner, LedgerRole::Owner);
    ledger.set_member_role(
        club,
        manager_full,
        LedgerRole::Manager {
            can_view_full_ledger: true,
        },
    );
    ledger.set_member_role(
        club,
        manager_floor,
        LedgerRole::Manager {
            can_view_full_ledger: false,
        },
    );
    ledger.set_member_role(club, member_a, LedgerRole::Member);
    ledger.set_member_role(club, UserId::new(11), LedgerRole::Member);
    ledger.set_clock_ms(1_700_000_000_000);

    (ledger, club, owner, manager_full, manager_floor, member_a)
}

#[test]
fn auto_approve_threshold_and_floor_decision_queue() {
    let (ledger, club, _owner, _mgr_full, mgr_floor, member) = setup_ledger();
    let table = TableId::new(1);
    let session = SessionId::new(1);

    ledger.set_member_chip_limit(MemberChipLimit {
        club_id: club,
        user_id: member,
        auto_approve_limit: Some(5_000),
        scope: LimitScope::PerTable,
    });

    // Exactly at threshold (5000) -> AutoApproved
    let st1 = block_on(ledger.request_chips(ChipRequest {
        transfer_id: TransferId::new(1),
        club_id: club,
        table_id: table,
        session_id: session,
        user_id: member,
        amount: 5_000,
        requested_at: 1_000,
    }))
    .unwrap();
    assert_eq!(
        st1,
        ChipRequestStatus::AutoApproved {
            transfer_id: TransferId::new(1),
            approved_chips: 5_000,
        }
    );

    // Separate table with 5001 -> PendingApproval
    let table2 = TableId::new(2);
    let session2 = SessionId::new(2);
    let st2 = block_on(ledger.request_chips(ChipRequest {
        transfer_id: TransferId::new(2),
        club_id: club,
        table_id: table2,
        session_id: session2,
        user_id: member,
        amount: 5_001,
        requested_at: 1_001,
    }))
    .unwrap();
    assert_eq!(
        st2,
        ChipRequestStatus::PendingApproval {
            transfer_id: TransferId::new(2),
            requested_chips: 5_001,
        }
    );

    // Pending queue visible to floor manager, denied to member
    let err = ledger
        .pending_chip_requests(&LedgerActor::member(member), club)
        .unwrap_err();
    assert_eq!(err, LedgerError::Unauthorized);

    let pending = ledger
        .pending_chip_requests(
            &LedgerActor::manager(mgr_floor, false),
            club,
        )
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].transfer_id, TransferId::new(2));

    // Member cannot decide their own pending request
    let err = block_on(ledger.decide_chip_request(TransferId::new(2), member, true)).unwrap_err();
    assert_eq!(err, LedgerError::Unauthorized);

    // Floor manager approves request 2
    let decided = block_on(ledger.decide_chip_request(TransferId::new(2), mgr_floor, true)).unwrap();
    assert_eq!(
        decided,
        ChipRequestStatus::Approved {
            transfer_id: TransferId::new(2),
            approved_chips: 5_001,
            decided_by: mgr_floor,
            decided_at: 1_700_000_000_000,
        }
    );

    let pending_after = ledger
        .pending_chip_requests(&LedgerActor::manager(mgr_floor, false), club)
        .unwrap();
    assert!(pending_after.is_empty());
}

#[test]
fn cumulative_per_table_limit_and_none_limit_enter_pending() {
    let (ledger, club, owner, _, _, member) = setup_ledger();
    let table = TableId::new(7);
    let session = SessionId::new(70);

    ledger.set_member_chip_limit(MemberChipLimit {
        club_id: club,
        user_id: member,
        auto_approve_limit: Some(5_000),
        scope: LimitScope::PerTable,
    });

    // 3000 + 2000 <= 5000 -> both auto-approved
    assert!(matches!(
        block_on(ledger.request_chips(ChipRequest {
            transfer_id: TransferId::new(10),
            club_id: club,
            table_id: table,
            session_id: session,
            user_id: member,
            amount: 3_000,
            requested_at: 100,
        }))
        .unwrap(),
        ChipRequestStatus::AutoApproved { .. }
    ));

    assert!(matches!(
        block_on(ledger.request_chips(ChipRequest {
            transfer_id: TransferId::new(11),
            club_id: club,
            table_id: table,
            session_id: session,
            user_id: member,
            amount: 2_000,
            requested_at: 200,
        }))
        .unwrap(),
        ChipRequestStatus::AutoApproved { .. }
    ));

    // +1 exceeds 5000 -> PendingApproval
    assert!(matches!(
        block_on(ledger.request_chips(ChipRequest {
            transfer_id: TransferId::new(12),
            club_id: club,
            table_id: table,
            session_id: session,
            user_id: member,
            amount: 1,
            requested_at: 300,
        }))
        .unwrap(),
        ChipRequestStatus::PendingApproval { .. }
    ));

    // Rejecting clears from queue
    let rej = block_on(ledger.decide_chip_request(TransferId::new(12), owner, false)).unwrap();
    assert!(matches!(rej, ChipRequestStatus::Rejected { .. }));

    // Member with auto_approve_limit: None goes directly to PendingApproval
    let member_b = UserId::new(11);
    ledger.set_member_chip_limit(MemberChipLimit {
        club_id: club,
        user_id: member_b,
        auto_approve_limit: None,
        scope: LimitScope::PerSession,
    });
    let st_b = block_on(ledger.request_chips(ChipRequest {
        transfer_id: TransferId::new(13),
        club_id: club,
        table_id: table,
        session_id: SessionId::new(71),
        user_id: member_b,
        amount: 500,
        requested_at: 400,
    }))
    .unwrap();
    assert!(matches!(st_b, ChipRequestStatus::PendingApproval { .. }));
}

#[test]
fn idempotency_across_requests_adjustments_and_session_close() {
    let (ledger, club, owner, _, mgr_floor, member) = setup_ledger();
    let table = TableId::new(5);
    let session = SessionId::new(55);

    ledger.set_member_chip_limit(MemberChipLimit {
        club_id: club,
        user_id: member,
        auto_approve_limit: Some(5_000),
        scope: LimitScope::PerSession,
    });

    let req = ChipRequest {
        transfer_id: TransferId::new(100),
        club_id: club,
        table_id: table,
        session_id: session,
        user_id: member,
        amount: 2_000,
        requested_at: 1_000,
    };

    let first = block_on(ledger.request_chips(req.clone())).unwrap();
    let replay = block_on(ledger.request_chips(req.clone())).unwrap();
    assert_eq!(first, replay);

    // Conflicting payload with same transfer_id fails
    let mut conflict = req;
    conflict.amount = 2_500;
    assert_eq!(
        block_on(ledger.request_chips(conflict)).unwrap_err(),
        LedgerError::IdempotencyConflict {
            transfer_id: TransferId::new(100)
        }
    );

    // Stack adjustment idempotency
    let adj = StackAdjustment {
        transfer_id: TransferId::new(101),
        club_id: club,
        table_id: table,
        session_id: session,
        target_user_id: member,
        actor_user_id: mgr_floor,
        delta_chips: 500,
        reason: "Added rebuy stack between hands".to_owned(),
        adjusted_at: 1_500,
    };
    assert_eq!(
        block_on(ledger.record_stack_adjustment(adj.clone())).unwrap(),
        TransferId::new(101)
    );
    assert_eq!(
        block_on(ledger.record_stack_adjustment(adj)).unwrap(),
        TransferId::new(101)
    );

    // Close player session (chips_in computed as 2000 + 500 = 2500)
    let close = PlayerSessionClose {
        transfer_id: TransferId::new(102),
        session_id: session,
        club_id: club,
        table_id: table,
        user_id: member,
        chips_in: None,
        chips_out: 3_100,
        hands_played: 42,
        closed_at: 2_000,
    };
    block_on(ledger.close_player_session(close.clone())).unwrap();
    // Replay with same TransferId
    block_on(ledger.close_player_session(close.clone())).unwrap();
    // Replay with different TransferId but identical (table_id, session_id, user_id) & values
    let mut wal_replay = close;
    wal_replay.transfer_id = TransferId::new(999);
    block_on(ledger.close_player_session(wal_replay)).unwrap();

    // Conflicting close on same session fails
    let conflict_close = PlayerSessionClose {
        transfer_id: TransferId::new(103),
        session_id: session,
        club_id: club,
        table_id: table,
        user_id: member,
        chips_in: None,
        chips_out: 3_200,
        hands_played: 42,
        closed_at: 2_000,
    };
    assert_eq!(
        block_on(ledger.close_player_session(conflict_close)).unwrap_err(),
        LedgerError::SessionAlreadyClosed {
            table_id: table,
            session_id: session
        }
    );

    // Verify member summary has NOT double-counted anything
    let view = ledger
        .get_member_period_ledger(&LedgerActor::owner(owner), club, None, member)
        .unwrap();
    assert_eq!(view.sessions.len(), 1);
    assert_eq!(view.summary.total_chips_in, 2_500);
    assert_eq!(view.summary.total_chips_out, 3_100);
    assert_eq!(view.summary.net_delta, 600);
    assert_eq!(view.summary.hands_played, 42);
    assert_eq!(view.summary.sessions_attended, 1);
}

#[test]
fn cumulative_multi_table_aggregation_and_manual_adjustment_audit() {
    let (ledger, club, owner, _, mgr_floor, member) = setup_ledger();

    // Table 1: +1450
    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: TransferId::new(201),
        session_id: SessionId::new(1),
        club_id: club,
        table_id: TableId::new(1),
        user_id: member,
        chips_in: Some(2_000),
        chips_out: 3_450,
        hands_played: 35,
        closed_at: 10_000,
    }))
    .unwrap();

    // Table 2: -600
    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: TransferId::new(202),
        session_id: SessionId::new(2),
        club_id: club,
        table_id: TableId::new(2),
        user_id: member,
        chips_in: Some(1_000),
        chips_out: 400,
        hands_played: 20,
        closed_at: 20_000,
    }))
    .unwrap();

    // Manager cannot record manual club ledger adjustment (Owner-only)
    let err = ledger
        .record_manual_adjustment(ManualAdjustmentRequest {
            transfer_id: TransferId::new(203),
            club_id: club,
            target_user_id: member,
            actor_user_id: mgr_floor,
            delta_chips: 150,
            reason: "Reconciliation correction".to_owned(),
            created_at: 25_000,
        })
        .unwrap_err();
    assert_eq!(err, LedgerError::Unauthorized);

    // Owner records manual adjustment with mandatory reason
    let empty_reason_err = ledger
        .record_manual_adjustment(ManualAdjustmentRequest {
            transfer_id: TransferId::new(204),
            club_id: club,
            target_user_id: member,
            actor_user_id: owner,
            delta_chips: 150,
            reason: "   ".to_owned(),
            created_at: 25_000,
        })
        .unwrap_err();
    assert_eq!(empty_reason_err, LedgerError::EmptyReason);

    let adj = ledger
        .record_manual_adjustment(ManualAdjustmentRequest {
            transfer_id: TransferId::new(205),
            club_id: club,
            target_user_id: member,
            actor_user_id: owner,
            delta_chips: 150,
            reason: "Corrected miscounted chip stack from Friday table".to_owned(),
            created_at: 25_000,
        })
        .unwrap();
    assert_eq!(adj.actor_user_id, owner);
    assert_eq!(adj.delta_chips, 150);

    // Member views their own aggregated history including the manual adjustment audit entry
    let member_view = ledger
        .get_member_period_ledger(&LedgerActor::member(member), club, None, member)
        .unwrap();
    assert_eq!(member_view.summary.sessions_attended, 2);
    assert_eq!(member_view.summary.hands_played, 55);
    assert_eq!(member_view.summary.total_chips_in, 3_000);
    assert_eq!(member_view.summary.total_chips_out, 3_850);
    assert_eq!(member_view.summary.session_net_delta, 850);
    assert_eq!(member_view.summary.manual_adjustment_delta, 150);
    assert_eq!(member_view.summary.net_delta, 1_000);
    assert_eq!(member_view.manual_adjustments.len(), 1);
    assert_eq!(
        member_view.manual_adjustments[0].reason,
        "Corrected miscounted chip stack from Friday table"
    );
}

#[test]
fn visibility_split_prevents_member_and_restricted_manager_access() {
    let (ledger, club, owner, mgr_full, mgr_floor, member_a) = setup_ledger();
    let member_b = UserId::new(11);

    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: TransferId::new(301),
        session_id: SessionId::new(10),
        club_id: club,
        table_id: TableId::new(1),
        user_id: member_a,
        chips_in: Some(1_000),
        chips_out: 1_500,
        hands_played: 15,
        closed_at: 5_000,
    }))
    .unwrap();

    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: TransferId::new(302),
        session_id: SessionId::new(11),
        club_id: club,
        table_id: TableId::new(1),
        user_id: member_b,
        chips_in: Some(1_000),
        chips_out: 500,
        hands_played: 15,
        closed_at: 5_000,
    }))
    .unwrap();

    // Member A can view own history
    assert!(ledger
        .get_member_period_ledger(&LedgerActor::member(member_a), club, None, member_a)
        .is_ok());

    // Member A cannot query Member B's delta
    assert_eq!(
        ledger
            .get_member_period_ledger(&LedgerActor::member(member_a), club, None, member_b)
            .unwrap_err(),
        LedgerError::Unauthorized
    );

    // Member A cannot view full Club Period Ledger or export CSV/PNG
    assert_eq!(
        ledger
            .get_club_period_ledger(&LedgerActor::member(member_a), club, None)
            .unwrap_err(),
        LedgerError::Unauthorized
    );
    assert_eq!(
        ledger
            .export_club_period_csv(&LedgerActor::member(member_a), club, None)
            .unwrap_err(),
        LedgerError::Unauthorized
    );
    assert_eq!(
        ledger
            .export_club_period_png(&LedgerActor::member(member_a), club, None)
            .unwrap_err(),
        LedgerError::Unauthorized
    );
    assert_eq!(
        ledger
            .export_session_summary_csv(
                &LedgerActor::member(member_a),
                club,
                TableId::new(1),
                SessionId::new(10),
                member_a
            )
            .unwrap_err(),
        LedgerError::Unauthorized
    );

    // Restricted manager (can_view_full_ledger: false) also blocked from full club ledger & exports
    assert_eq!(
        ledger
            .get_club_period_ledger(&LedgerActor::manager(mgr_floor, false), club, None)
            .unwrap_err(),
        LedgerError::Unauthorized
    );
    assert_eq!(
        ledger
            .export_club_period_csv(&LedgerActor::manager(mgr_floor, false), club, None)
            .unwrap_err(),
        LedgerError::Unauthorized
    );

    // Spoofing Owner role for member_a is blocked
    assert_eq!(
        ledger
            .get_club_period_ledger(&LedgerActor::owner(member_a), club, None)
            .unwrap_err(),
        LedgerError::Unauthorized
    );

    // Permitted manager and Owner CAN view full club ledger & export CSV/PNG
    let full = ledger
        .get_club_period_ledger(&LedgerActor::manager(mgr_full, true), club, None)
        .unwrap();
    assert_eq!(full.member_summaries.len(), 2);

    assert!(ledger
        .export_club_period_csv(&LedgerActor::owner(owner), club, None)
        .is_ok());
}

#[test]
fn close_and_reset_period_creates_immutable_90d_archive() {
    let (ledger, club, owner, _, mgr_floor, member) = setup_ledger();
    let table = TableId::new(8);
    let session = SessionId::new(80);

    ledger.mark_table_active(club, table);
    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: TransferId::new(401),
        session_id: session,
        club_id: club,
        table_id: table,
        user_id: member,
        chips_in: Some(2_000),
        chips_out: 2_800,
        hands_played: 30,
        closed_at: 50_000,
    }))
    .unwrap();

    // Manager cannot close period
    assert_eq!(
        ledger
            .close_and_reset_period(ClosePeriodRequest {
                club_id: club,
                actor_user_id: mgr_floor,
                closed_at: 60_000,
                retain_until: None,
                require_zero_active_tables: true,
            })
            .unwrap_err(),
        LedgerError::Unauthorized
    );

    // Cannot close while table is still open
    assert_eq!(
        ledger
            .close_and_reset_period(ClosePeriodRequest {
                club_id: club,
                actor_user_id: owner,
                closed_at: 60_000,
                retain_until: None,
                require_zero_active_tables: true,
            })
            .unwrap_err(),
        LedgerError::ActiveTablesOpen { count: 1 }
    );

    ledger.mark_table_closed(club, table);

    // Retention < 90 days rejected
    assert_eq!(
        ledger
            .close_and_reset_period(ClosePeriodRequest {
                club_id: club,
                actor_user_id: owner,
                closed_at: 60_000,
                retain_until: Some(60_000 + MIN_PERIOD_RETENTION_MS - 1),
                require_zero_active_tables: true,
            })
            .unwrap_err(),
        LedgerError::InvalidRetentionPeriod
    );

    // Valid close & reset
    let closed_at = 60_000;
    let res = ledger
        .close_and_reset_period(ClosePeriodRequest {
            club_id: club,
            actor_user_id: owner,
            closed_at,
            retain_until: None,
            require_zero_active_tables: true,
        })
        .unwrap();

    let archived_pid = res.archived_period.period.period_id;
    let new_pid = res.new_active_period.period_id;
    assert_ne!(archived_pid, new_pid);
    assert_eq!(res.archived_period.period.status, PeriodStatus::Archived);
    assert_eq!(
        res.archived_period.period.retain_until,
        Some(closed_at + MIN_PERIOD_RETENTION_MS)
    );
    assert_eq!(res.archived_period.member_summaries.len(), 1);
    assert_eq!(res.archived_period.member_summaries[0].net_delta, 800);

    // Archived period is immutable
    assert_eq!(
        ledger.assert_period_mutable(club, archived_pid).unwrap_err(),
        LedgerError::PeriodArchived {
            period_id: archived_pid
        }
    );

    // New active period starts reset to zero
    let new_ledger = ledger
        .get_club_period_ledger(&LedgerActor::owner(owner), club, None)
        .unwrap();
    assert_eq!(new_ledger.period.period_id, new_pid);
    assert!(new_ledger.sessions.is_empty());
    assert!(new_ledger.member_summaries.is_empty());

    // New session binds to new_pid and leaves archive untouched
    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: TransferId::new(402),
        session_id: SessionId::new(81),
        club_id: club,
        table_id: table,
        user_id: member,
        chips_in: Some(1_000),
        chips_out: 700,
        hands_played: 10,
        closed_at: 70_000,
    }))
    .unwrap();

    let archived_view = ledger
        .get_club_period_ledger(&LedgerActor::owner(owner), club, Some(archived_pid))
        .unwrap();
    assert_eq!(archived_view.member_summaries[0].net_delta, 800);

    // Retention check: cannot purge at or before closed_at + 90 days
    assert_eq!(ledger.purge_expired_archives(closed_at + MIN_PERIOD_RETENTION_MS), 0);
    assert_eq!(
        ledger
            .list_archived_periods(&LedgerActor::owner(owner), club)
            .unwrap()
            .len(),
        1
    );

    // Can purge after retention expires
    assert_eq!(
        ledger.purge_expired_archives(closed_at + MIN_PERIOD_RETENTION_MS + 1),
        1
    );
    assert!(ledger
        .list_archived_periods(&LedgerActor::owner(owner), club)
        .unwrap()
        .is_empty());
}

#[test]
fn csv_and_png_exports_enforce_zero_fiat_copy_policy() {
    let (ledger, club, owner, _, _, member_a) = setup_ledger();
    let member_b = UserId::new(11);

    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: TransferId::new(501),
        session_id: SessionId::new(1),
        club_id: club,
        table_id: TableId::new(3),
        user_id: member_a,
        chips_in: Some(5_000),
        chips_out: 7_500,
        hands_played: 64,
        closed_at: 100_000,
    }))
    .unwrap();

    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: TransferId::new(502),
        session_id: SessionId::new(2),
        club_id: club,
        table_id: TableId::new(3),
        user_id: member_b,
        chips_in: Some(2_000),
        chips_out: 800,
        hands_played: 40,
        closed_at: 100_500,
    }))
    .unwrap();

    let actor = LedgerActor::owner(owner);
    let club_csv = ledger.export_club_period_csv(&actor, club, None).unwrap();
    assert!(club_csv.contains("Club Ledger"));
    assert!(club_csv.contains("Chips In"));
    assert!(club_csv.contains("Chips Out"));
    assert!(club_csv.contains("Net Delta"));
    assert!(club_csv.contains("+2500"));
    assert!(club_csv.contains("-1200"));
    assert!(scan_forbidden_fiat_terms(&club_csv).is_empty());

    let club_png = ledger.export_club_period_png(&actor, club, None).unwrap();
    assert_eq!(&club_png.png_bytes[..8], b"\x89PNG\r\n\x1a\n");
    assert!(club_png.png_bytes.ends_with(b"IEND\xAE\x42\x60\x82"));
    assert!(club_png.card_text.contains("Club Ledger"));
    assert!(club_png.card_text.contains("+2,500"));
    assert!(club_png.card_text.contains("-1,200"));
    assert!(scan_forbidden_fiat_terms(&club_png.card_text).is_empty());

    // Scan PNG tEXt metadata chunks and verify PNG chunk structure
    let text_chunks = extract_png_text_chunks(&club_png.png_bytes);
    assert_eq!(text_chunks.len(), 2);
    for (key, val) in &text_chunks {
        assert!(scan_forbidden_fiat_terms(key).is_empty());
        assert!(scan_forbidden_fiat_terms(val).is_empty());
    }
    assert_valid_png_chunks(&club_png.png_bytes);

    // Session summary CSV & PNG
    let session_csv = ledger
        .export_session_summary_csv(&actor, club, TableId::new(3), SessionId::new(1), member_a)
        .unwrap();
    assert!(session_csv.contains("Session Summary"));
    assert!(scan_forbidden_fiat_terms(&session_csv).is_empty());

    let session_png = ledger
        .export_session_summary_png(&actor, club, TableId::new(3), SessionId::new(1), member_a)
        .unwrap();
    assert_eq!(&session_png.png_bytes[..8], b"\x89PNG\r\n\x1a\n");
    assert!(session_png.card_text.contains("Session Summary"));
    assert!(scan_forbidden_fiat_terms(&session_png.card_text).is_empty());

    // Archived period export uses "Period Archive"
    let close_res = ledger
        .close_and_reset_period(ClosePeriodRequest {
            club_id: club,
            actor_user_id: owner,
            closed_at: 110_000,
            retain_until: None,
            require_zero_active_tables: false,
        })
        .unwrap();
    let archived_pid = close_res.archived_period.period.period_id;

    let archive_csv = ledger
        .export_club_period_csv(&actor, club, Some(archived_pid))
        .unwrap();
    assert!(archive_csv.contains("Period Archive"));
    assert!(scan_forbidden_fiat_terms(&archive_csv).is_empty());

    let archive_png = ledger
        .export_club_period_png(&actor, club, Some(archived_pid))
        .unwrap();
    assert!(archive_png.card_text.contains("Period Archive"));
    assert!(scan_forbidden_fiat_terms(&archive_png.card_text).is_empty());
}

fn assert_valid_png_chunks(png: &[u8]) {
    assert!(png.len() > 8);
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    let mut pos = 8;
    let mut chunk_types = Vec::new();
    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let chunk_type: [u8; 4] = png[pos + 4..pos + 8].try_into().unwrap();
        let data_start = pos + 8;
        let data_end = data_start + len;
        let crc_stored = u32::from_be_bytes([
            png[data_end],
            png[data_end + 1],
            png[data_end + 2],
            png[data_end + 3],
        ]);
        let mut crc = 0xFFFF_FFFFu32;
        for &b in chunk_type.iter().chain(png[data_start..data_end].iter()) {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        assert_eq!(!crc, crc_stored, "CRC mismatch on {:?}", chunk_type);
        chunk_types.push(chunk_type);
        pos = data_end + 4;
    }
    assert_eq!(pos, png.len());
    assert_eq!(chunk_types.first(), Some(b"IHDR"));
    assert_eq!(chunk_types.last(), Some(b"IEND"));
    assert!(chunk_types.contains(b"IDAT"));
    assert!(chunk_types.contains(b"tEXt"));
}

#[test]
fn zero_fiat_copy_scanner_catches_all_forbidden_tokens() {
    for &sym in FORBIDDEN_CURRENCY_SYMBOLS {
        let sample = format!("Player total {sym}500");
        assert!(assert_zero_fiat_copy(&sample).is_err(), "failed to catch {sym}");
    }
    for &word in FORBIDDEN_FIAT_WORDS {
        let sample = format!("Club {word} summary");
        assert!(
            assert_zero_fiat_copy(&sample).is_err(),
            "failed to catch {word}"
        );
        let upper = format!("CLUB {} SUMMARY", word.to_ascii_uppercase());
        assert!(
            assert_zero_fiat_copy(&upper).is_err(),
            "failed to catch uppercase {word}"
        );
    }

    // Permitted wording passes cleanly
    let permitted = "Club Ledger Period Archive Session Summary Chips In Chips Out Net Delta +2,500";
    assert!(assert_zero_fiat_copy(permitted).is_ok());

    // Direct exporter rejects any structure containing forbidden words
    let (ledger, club, owner, _, _, member) = setup_ledger();
    ledger
        .record_manual_adjustment(ManualAdjustmentRequest {
            transfer_id: TransferId::new(600),
            club_id: club,
            target_user_id: member,
            actor_user_id: owner,
            delta_chips: 100,
            reason: "Clean virtual chip correction".to_owned(),
            created_at: 1_000,
        })
        .unwrap();
    let full = ledger
        .get_club_period_ledger(&LedgerActor::owner(owner), club, None)
        .unwrap();
    assert!(export_club_period_csv(&full).is_ok());
    assert!(export_club_period_png(&full).is_ok());
    assert!(export_session_summary_csv(&poker_ledger::SessionChipRecord {
        session_id: SessionId::new(1),
        club_id: club,
        table_id: TableId::new(1),
        period_id: full.period.period_id,
        user_id: member,
        chips_in: 1_000,
        chips_out: 1_200,
        net_delta: 200,
        hands_played: 10,
        closed_at: 2_000,
    })
    .is_ok());
    assert!(export_session_summary_png(&poker_ledger::SessionChipRecord {
        session_id: SessionId::new(1),
        club_id: club,
        table_id: TableId::new(1),
        period_id: full.period.period_id,
        user_id: member,
        chips_in: 1_000,
        chips_out: 1_200,
        net_delta: 200,
        hands_played: 10,
        closed_at: 2_000,
    })
    .is_ok());
}
