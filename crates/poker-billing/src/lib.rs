//! Module 08: `poker-billing` — Hosting Credits, Shared Owner Wallet & IAP.
//!
//! This crate manages paid **Hosting Credits** (`CentiCredits = u64`, `1 Credit = 100 CentiCredits`)
//! in strict isolation from virtual table chips (`poker-ledger`). Pricing is strictly
//! stake-independent (`TableTier::Standard` vs `TableTier::Pro`) and metered in 15-minute ticks
//! drawn atomically and idempotently from a Shared Owner Wallet.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod memory;
pub mod port;
pub mod types;

pub use memory::{InMemoryBillingService, MockBillingPort, MockReceiptVerifier};
pub use port::{BillingPort, BoxFuture, ReceiptVerifier};
pub use types::{
    credits_to_centi_credits, day_index_from_secs, should_start_billing, BillingApproval,
    BillingError, BillingNotification, CentiCredits, ChargeTickRequest, ClubId, CreditPack,
    LaunchBillingCheck, ManagerCapKind, ManagerSpendCapConfig, OwnerWalletSnapshot, PauseReason,
    RawReceipt, ReceiptGrantOutcome, ReceiptProvider, RegionId, RunwayEstimate, RunwayWarning,
    TableBillingInfo, TableBillingStatus, TableId, TablePauseMarker, TableTier, TickOutcome, UserId,
    VerifiedReceipt, BILLING_TICK_DURATION_MS, BILLING_TICK_DURATION_SECS,
    CENTI_CREDITS_PER_CREDIT, IDLE_AUTO_PAUSE_SECS, LOW_BALANCE_WARNING_15M_SECS,
    LOW_BALANCE_WARNING_5M_SECS, MIN_PLAYERS_FOR_BILLING, PREFLIGHT_MIN_HOURS,
    PRO_HOURLY_CENTI_CREDITS, PRO_TICK_CENTI_CREDITS, SECONDS_PER_DAY,
    STANDARD_HOURLY_CENTI_CREDITS, STANDARD_TICK_CENTI_CREDITS, STARTER_GRANT_CENTI_CREDITS,
    ZERO_BALANCE_GRACE_WINDOW_MS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::sync::{Arc, Barrier};
    use std::task::{Context, Poll, Waker};
    use std::thread;

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        let mut pinned = Box::pin(fut);
        loop {
            match pinned.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => thread::yield_now(),
            }
        }
    }

    #[test]
    fn tier_pricing_and_starter_grant_constants() {
        assert_eq!(CENTI_CREDITS_PER_CREDIT, 100);
        assert_eq!(credits_to_centi_credits(4), Some(400));
        assert_eq!(STARTER_GRANT_CENTI_CREDITS, 400);

        assert_eq!(TableTier::Standard.hourly_cost(), 100);
        assert_eq!(TableTier::Standard.tick_cost(), 25);
        assert_eq!(TableTier::Standard.preflight_required_credits(), 100);

        assert_eq!(TableTier::Pro.hourly_cost(), 200);
        assert_eq!(TableTier::Pro.tick_cost(), 50);
        assert_eq!(TableTier::Pro.preflight_required_credits(), 200);

        assert!(!should_start_billing(1, true));
        assert!(!should_start_billing(2, false));
        assert!(should_start_billing(2, true));
    }

    #[test]
    fn starter_grant_is_one_time_only_and_idempotent_by_tx_id() {
        let svc = InMemoryBillingService::new();
        let owner = UserId::from("owner-1");

        let bal = block_on(svc.grant_starter_credits(owner.clone(), 1_000)).unwrap();
        assert_eq!(bal, 400);

        // Second direct starter grant claim must fail.
        let err = block_on(svc.grant_starter_credits(owner.clone(), 1_001)).unwrap_err();
        assert_eq!(
            err,
            BillingError::StarterGrantAlreadyClaimed {
                owner_id: owner.clone()
            }
        );

        // Replaying the exact same starter grant receipt is idempotent.
        let replay = block_on(svc.grant_credits_from_receipt(VerifiedReceipt {
            provider: ReceiptProvider::StarterGrant,
            external_tx_id: "starter-grant-owner-1".to_owned(),
            owner_id: owner.clone(),
            centi_credits: 400,
            product_sku: Some("starter_grant_4".to_owned()),
            verified_at_secs: 1_000,
        }))
        .unwrap();
        assert_eq!(replay, 400);

        // Submitting a new StarterGrant receipt with a different tx_id is rejected.
        let err2 = block_on(svc.grant_credits_from_receipt(VerifiedReceipt {
            provider: ReceiptProvider::StarterGrant,
            external_tx_id: "starter-grant-other-tx".to_owned(),
            owner_id: owner,
            centi_credits: 400,
            product_sku: Some("starter_grant_4".to_owned()),
            verified_at_secs: 1_002,
        }))
        .unwrap_err();
        assert!(matches!(
            err2,
            BillingError::StarterGrantAlreadyClaimed { .. }
        ));
    }

    #[test]
    fn preflight_requires_at_least_one_hour_for_tier() {
        let svc = InMemoryBillingService::new();
        let owner = UserId::from("owner-preflight");
        svc.seed_balance(owner.clone(), 99);

        let err_std = block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: TableId::from("tbl-std"),
            tier: TableTier::Standard,
            region: Some(RegionId::from("ap-south-1")),
            timestamp_secs: 10_000,
        }))
        .unwrap_err();
        assert_eq!(
            err_std,
            BillingError::InsufficientCredits {
                required: 100,
                available: 99
            }
        );

        svc.seed_balance(owner.clone(), 199);
        // Standard passes with 199, Pro fails (requires 200).
        let approval = block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: TableId::from("tbl-std"),
            tier: TableTier::Standard,
            region: None,
            timestamp_secs: 10_000,
        }))
        .unwrap();
        assert_eq!(approval.tick_cost, 25);

        let err_pro = block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: owner,
            club_id: None,
            table_id: TableId::from("tbl-pro"),
            tier: TableTier::Pro,
            region: None,
            timestamp_secs: 10_000,
        }))
        .unwrap_err();
        assert_eq!(
            err_pro,
            BillingError::InsufficientCredits {
                required: 200,
                available: 199
            }
        );
    }

    #[test]
    fn concurrent_five_tables_tick_contention_exact_atomic_balance() {
        let svc = Arc::new(InMemoryBillingService::new());
        let owner = UserId::from("owner-concurrent");
        // 350 CentiCredits = 14 Standard ticks total across 5 concurrent tables:
        // Round 0 (5 ticks = 125 -> 225)
        // Round 1 (5 ticks = 125 -> 100)
        // Round 2 (5 attempts -> exactly 4 succeed = 100 -> 0, and 1 gets BalanceExhausted)
        svc.seed_balance(owner.clone(), 350);

        for round in 0..3u64 {
            let barrier = Arc::new(Barrier::new(5));
            let mut handles = Vec::new();
            for t_idx in 0..5usize {
                let svc_c = Arc::clone(&svc);
                let owner_c = owner.clone();
                let barrier_c = Arc::clone(&barrier);
                handles.push(thread::spawn(move || {
                    barrier_c.wait();
                    block_on(svc_c.charge_tick(ChargeTickRequest {
                        owner_id: owner_c.clone(),
                        launched_by: owner_c,
                        club_id: Some(ClubId::from("club-1")),
                        table_id: TableId::from(format!("table-{t_idx}")),
                        tier: TableTier::Standard,
                        tick_index: round,
                        region: Some(RegionId::from("ap-south-1")),
                        timestamp_secs: 1_000 + round * 900,
                    }))
                    .unwrap()
                }));
            }

            let outcomes: Vec<TickOutcome> =
                handles.into_iter().map(|h| h.join().unwrap()).collect();

            let charged_count = outcomes
                .iter()
                .filter(|o| matches!(o, TickOutcome::Charged { .. }))
                .count();
            let exhausted_count = outcomes
                .iter()
                .filter(|o| matches!(o, TickOutcome::BalanceExhausted { .. }))
                .count();

            if round < 2 {
                assert_eq!(charged_count, 5);
                assert_eq!(exhausted_count, 0);
            } else {
                assert_eq!(charged_count, 4);
                assert_eq!(exhausted_count, 1);
            }
        }

        let wallet = block_on(svc.get_wallet(owner)).unwrap();
        assert_eq!(wallet.balance, 0);
    }

    #[test]
    fn idempotent_tick_replay_across_concurrent_wal_failover() {
        let svc = Arc::new(InMemoryBillingService::new());
        let owner = UserId::from("owner-wal");
        let manager = UserId::from("mgr-wal");
        svc.seed_balance(owner.clone(), 200);
        block_on(svc.set_manager_spend_cap(ManagerSpendCapConfig {
            owner_id: owner.clone(),
            club_id: Some(ClubId::from("club-wal")),
            manager_id: manager.clone(),
            daily_cap: Some(100),
            per_table_cap: Some(100),
        }))
        .unwrap();

        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let svc_c = Arc::clone(&svc);
            let owner_c = owner.clone();
            let mgr_c = manager.clone();
            let barrier_c = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier_c.wait();
                block_on(svc_c.charge_tick(ChargeTickRequest {
                    owner_id: owner_c,
                    launched_by: mgr_c,
                    club_id: Some(ClubId::from("club-wal")),
                    table_id: TableId::from("table-wal"),
                    tier: TableTier::Pro,
                    tick_index: 0,
                    region: None,
                    timestamp_secs: 86_400,
                }))
                .unwrap()
            }));
        }

        let outcomes: Vec<TickOutcome> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let non_replay_count = outcomes
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    TickOutcome::Charged {
                        idempotent_replay: false,
                        ..
                    }
                )
            })
            .count();
        let replay_count = outcomes
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    TickOutcome::Charged {
                        idempotent_replay: true,
                        ..
                    }
                )
            })
            .count();

        assert_eq!(non_replay_count, 1);
        assert_eq!(replay_count, 5);

        let wallet = block_on(svc.get_wallet(owner.clone())).unwrap();
        assert_eq!(wallet.balance, 150);
        assert_eq!(
            svc.manager_daily_spent(
                &owner,
                Some(&ClubId::from("club-wal")),
                &manager,
                day_index_from_secs(86_400)
            ),
            50
        );
    }

    #[test]
    fn manager_daily_and_per_table_spend_caps() {
        let svc = InMemoryBillingService::new();
        let owner = UserId::from("owner-cap");
        let manager = UserId::from("mgr-cap");
        let club = ClubId::from("club-cap");
        svc.seed_balance(owner.clone(), 1_000);

        // Manager gets daily_cap = 75 (3 Standard ticks/day) and per_table_cap = 50 (2 Standard ticks/table).
        block_on(svc.set_manager_spend_cap(ManagerSpendCapConfig {
            owner_id: owner.clone(),
            club_id: Some(club.clone()),
            manager_id: manager.clone(),
            daily_cap: Some(75),
            per_table_cap: Some(50),
        }))
        .unwrap();

        let day0_ts = 100_000;
        let tbl1 = TableId::from("tbl-1");
        let tbl2 = TableId::from("tbl-2");

        // Table 1 passes preflight and runs 2 ticks (50 CentiCredits).
        let approval = block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: manager.clone(),
            club_id: Some(club.clone()),
            table_id: tbl1.clone(),
            tier: TableTier::Standard,
            region: None,
            timestamp_secs: day0_ts,
        }))
        .unwrap();
        assert_eq!(approval.manager_daily_remaining, Some(75));
        assert_eq!(approval.manager_table_remaining, Some(50));

        for tick in 0..2u64 {
            let res = block_on(svc.charge_tick(ChargeTickRequest {
                owner_id: owner.clone(),
                launched_by: manager.clone(),
                club_id: Some(club.clone()),
                table_id: tbl1.clone(),
                tier: TableTier::Standard,
                tick_index: tick,
                region: None,
                timestamp_secs: day0_ts + tick * 900,
            }))
            .unwrap();
            assert!(matches!(res, TickOutcome::Charged { .. }));
        }

        // Tick 2 on Table 1 hits per_table_cap (50).
        let capped_table = block_on(svc.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: manager.clone(),
            club_id: Some(club.clone()),
            table_id: tbl1.clone(),
            tier: TableTier::Standard,
            tick_index: 2,
            region: None,
            timestamp_secs: day0_ts + 1_800,
        }))
        .unwrap();
        assert!(matches!(
            capped_table,
            TickOutcome::ManagerCapExceeded {
                kind: ManagerCapKind::PerTable,
                cap: 50,
                spent: 50,
                required: 25,
                ..
            }
        ));

        // Manager launches Table 2 on the same day: 25 remaining daily cap allows 1 tick!
        block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: manager.clone(),
            club_id: Some(club.clone()),
            table_id: tbl2.clone(),
            tier: TableTier::Standard,
            region: None,
            timestamp_secs: day0_ts + 2_000,
        }))
        .unwrap();

        let tbl2_tick0 = block_on(svc.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: manager.clone(),
            club_id: Some(club.clone()),
            table_id: tbl2.clone(),
            tier: TableTier::Standard,
            tick_index: 0,
            region: None,
            timestamp_secs: day0_ts + 2_000,
        }))
        .unwrap();
        assert!(matches!(tbl2_tick0, TickOutcome::Charged { .. }));

        // Tick 1 on Table 2 hits daily_cap (75).
        let capped_daily = block_on(svc.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: manager.clone(),
            club_id: Some(club.clone()),
            table_id: tbl2.clone(),
            tier: TableTier::Standard,
            tick_index: 1,
            region: None,
            timestamp_secs: day0_ts + 2_900,
        }))
        .unwrap();
        assert!(matches!(
            capped_daily,
            TickOutcome::ManagerCapExceeded {
                kind: ManagerCapKind::Daily,
                cap: 75,
                spent: 75,
                required: 25,
                ..
            }
        ));

        // Launching Table 3 on the same day fails preflight because daily cap is exhausted.
        let preflight_err = block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: manager.clone(),
            club_id: Some(club.clone()),
            table_id: TableId::from("tbl-3"),
            tier: TableTier::Standard,
            region: None,
            timestamp_secs: day0_ts + 3_000,
        }))
        .unwrap_err();
        assert!(matches!(
            preflight_err,
            BillingError::ManagerDailyCapExceeded {
                cap: 75,
                spent: 75,
                ..
            }
        ));

        // Next UTC day resets daily cap cleanly.
        let day1_ts = day0_ts + SECONDS_PER_DAY;
        block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: manager.clone(),
            club_id: Some(club.clone()),
            table_id: TableId::from("tbl-3"),
            tier: TableTier::Standard,
            region: None,
            timestamp_secs: day1_ts,
        }))
        .unwrap();

        // Owner launching their own table is never constrained by Manager caps.
        block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: Some(club),
            table_id: TableId::from("tbl-owner"),
            tier: TableTier::Pro,
            region: None,
            timestamp_secs: day0_ts + 3_000,
        }))
        .unwrap();

        // Wallet only deducted the 3 valid ticks (75 CentiCredits).
        let wallet = block_on(svc.get_wallet(owner)).unwrap();
        assert_eq!(wallet.balance, 925);
    }

    #[test]
    fn aggregate_runway_warnings_15m_and_5m_to_owner_and_managers() {
        let svc = InMemoryBillingService::new();
        let owner = UserId::from("owner-runway");
        let mgr_a = UserId::from("mgr-a");
        let mgr_b = UserId::from("mgr-b");

        // 1 Standard (100/hr, 25/tick) + 1 Pro (200/hr, 50/tick) = 300/hr aggregate burn (75/tick).
        // Seed 250 CentiCredits (passes Pro >= 200 preflight):
        // - Tick 0: Standard (-25 -> 225), Pro (-50 -> 175): 35m -> None
        // - Tick 1: Standard (-25 -> 150), Pro (-50 -> 100): 20m -> None
        // - Tick 2: Standard (-25 -> 75): 75 / 300 hr = 15m (900s) -> FifteenMinutes!
        // - Tick 2: Pro (-50 -> 25): 25 / 300 hr = 5m (300s) -> FiveMinutes!
        svc.seed_balance(owner.clone(), 250);

        let tbl_std = TableId::from("tbl-std-runway");
        let tbl_pro = TableId::from("tbl-pro-runway");

        block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: mgr_a.clone(),
            club_id: None,
            table_id: tbl_std.clone(),
            tier: TableTier::Standard,
            region: None,
            timestamp_secs: 1_000,
        }))
        .unwrap();
        block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: mgr_b.clone(),
            club_id: None,
            table_id: tbl_pro.clone(),
            tier: TableTier::Pro,
            region: None,
            timestamp_secs: 1_000,
        }))
        .unwrap();

        // PendingFirstHand tables do not count toward active runway yet.
        let initial_runway = block_on(svc.check_runway(owner.clone())).unwrap();
        assert_eq!(initial_runway.active_table_count, 0);
        assert_eq!(initial_runway.remaining_seconds, None);

        // Activate both tables via billing start condition (>= 2 players & first hand dealt).
        assert_eq!(
            block_on(svc.activate_table_billing(tbl_std.clone(), 2, true)).unwrap(),
            TableBillingStatus::Active
        );
        assert_eq!(
            block_on(svc.activate_table_billing(tbl_pro.clone(), 2, true)).unwrap(),
            TableBillingStatus::Active
        );

        for round in 0..2u64 {
            let out_s = block_on(svc.charge_tick(ChargeTickRequest {
                owner_id: owner.clone(),
                launched_by: mgr_a.clone(),
                club_id: None,
                table_id: tbl_std.clone(),
                tier: TableTier::Standard,
                tick_index: round,
                region: None,
                timestamp_secs: 1_000 + round * 900,
            }))
            .unwrap();
            assert!(matches!(
                out_s,
                TickOutcome::Charged {
                    newly_emitted_warning: None,
                    ..
                }
            ));

            let out_p = block_on(svc.charge_tick(ChargeTickRequest {
                owner_id: owner.clone(),
                launched_by: mgr_b.clone(),
                club_id: None,
                table_id: tbl_pro.clone(),
                tier: TableTier::Pro,
                tick_index: round,
                region: None,
                timestamp_secs: 1_000 + round * 900,
            }))
            .unwrap();
            assert!(matches!(
                out_p,
                TickOutcome::Charged {
                    newly_emitted_warning: None,
                    ..
                }
            ));
        }

        // Drops to 75 -> exactly 15 minutes (900s) aggregate runway.
        let out3 = block_on(svc.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: mgr_a.clone(),
            club_id: None,
            table_id: tbl_std,
            tier: TableTier::Standard,
            tick_index: 2,
            region: None,
            timestamp_secs: 2_800,
        }))
        .unwrap();
        match out3 {
            TickOutcome::Charged {
                remaining_balance,
                runway,
                newly_emitted_warning,
                ..
            } => {
                assert_eq!(remaining_balance, 75);
                assert_eq!(runway.remaining_seconds, Some(900));
                assert_eq!(runway.remaining_minutes, Some(15));
                assert_eq!(runway.warning, RunwayWarning::FifteenMinutes);
                assert_eq!(newly_emitted_warning, Some(RunwayWarning::FifteenMinutes));
                assert_eq!(
                    runway.recipients,
                    vec![mgr_a.clone(), mgr_b.clone(), owner.clone()]
                );
            }
            other => panic!("expected Charged with 15m warning, got {other:?}"),
        }

        // Drops to 25 -> exactly 5 minutes (300s) aggregate runway.
        let out4 = block_on(svc.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: mgr_b.clone(),
            club_id: None,
            table_id: tbl_pro,
            tier: TableTier::Pro,
            tick_index: 2,
            region: None,
            timestamp_secs: 2_800,
        }))
        .unwrap();
        match out4 {
            TickOutcome::Charged {
                remaining_balance,
                runway,
                newly_emitted_warning,
                ..
            } => {
                assert_eq!(remaining_balance, 25);
                assert_eq!(runway.remaining_seconds, Some(300));
                assert_eq!(runway.remaining_minutes, Some(5));
                assert_eq!(runway.warning, RunwayWarning::FiveMinutes);
                assert_eq!(newly_emitted_warning, Some(RunwayWarning::FiveMinutes));
            }
            other => panic!("expected Charged with 5m warning, got {other:?}"),
        }

        let warnings: Vec<_> = svc
            .notifications()
            .into_iter()
            .filter_map(|n| match n {
                BillingNotification::LowBalanceWarning {
                    level, recipients, ..
                } => Some((level, recipients)),
                _ => None,
            })
            .collect();
        assert_eq!(warnings.len(), 2);
        assert_eq!(warnings[0].0, RunwayWarning::FifteenMinutes);
        assert_eq!(warnings[1].0, RunwayWarning::FiveMinutes);
        assert_eq!(warnings[1].1, vec![mgr_a, mgr_b, owner]);
    }

    #[test]
    fn zero_balance_graceful_pause_and_ten_minute_topup_resume() {
        let svc = InMemoryBillingService::new();
        let owner = UserId::from("owner-zero");
        let tbl = TableId::from("tbl-zero");
        svc.seed_balance(owner.clone(), 200);

        block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: tbl.clone(),
            tier: TableTier::Pro,
            region: None,
            timestamp_secs: 5_000,
        }))
        .unwrap();

        // Ticks 0..=3 drain 200 -> 0.
        for tick in 0..4u64 {
            let expected_rem = 200 - (tick + 1) * 50;
            let outcome = block_on(svc.charge_tick(ChargeTickRequest {
                owner_id: owner.clone(),
                launched_by: owner.clone(),
                club_id: None,
                table_id: tbl.clone(),
                tier: TableTier::Pro,
                tick_index: tick,
                region: None,
                timestamp_secs: 5_000 + tick * 900,
            }))
            .unwrap();
            match outcome {
                TickOutcome::Charged {
                    remaining_balance, ..
                } => assert_eq!(remaining_balance, expected_rem),
                other => panic!("expected Charged on tick {tick}, got {other:?}"),
            }
        }

        // Tick 4 hits zero balance: graceful pause marker with 600_000 ms grace window.
        let outcome = block_on(svc.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: tbl.clone(),
            tier: TableTier::Pro,
            tick_index: 4,
            region: None,
            timestamp_secs: 8_600,
        }))
        .unwrap();

        match outcome {
            TickOutcome::BalanceExhausted {
                remaining_balance,
                required,
                pause_marker,
                ..
            } => {
                assert_eq!(remaining_balance, 0);
                assert_eq!(required, 50);
                assert_eq!(pause_marker.reason, PauseReason::HostingCreditsDepleted);
                assert_eq!(pause_marker.grace_window_ms, Some(600_000));
            }
            other => panic!("expected BalanceExhausted, got {other:?}"),
        }

        // Paused table does not contribute to active runway burn.
        let paused_runway = block_on(svc.check_runway(owner.clone())).unwrap();
        assert_eq!(paused_runway.active_table_count, 0);

        // Top-up via WebCheckout within 10-minute grace window (at +599s) resumes immediately.
        let new_bal = block_on(svc.grant_credits_from_receipt(VerifiedReceipt {
            provider: ReceiptProvider::WebCheckout,
            external_tx_id: "web-topup-1".to_owned(),
            owner_id: owner.clone(),
            centi_credits: 1_000,
            product_sku: Some("pack_starter_10".to_owned()),
            verified_at_secs: 9_100,
        }))
        .unwrap();
        assert_eq!(new_bal, 1_000);

        let resumed_status = block_on(svc.resume_table_after_topup(tbl.clone(), 9_199)).unwrap();
        assert_eq!(resumed_status, TableBillingStatus::Active);

        // Retrying tick 4 now succeeds.
        assert!(matches!(
            block_on(svc.charge_tick(ChargeTickRequest {
                owner_id: owner.clone(),
                launched_by: owner.clone(),
                club_id: None,
                table_id: tbl.clone(),
                tier: TableTier::Pro,
                tick_index: 4,
                region: None,
                timestamp_secs: 9_199,
            }))
            .unwrap(),
            TickOutcome::Charged {
                remaining_balance: 950,
                ..
            }
        ));

        // Exhaust again on a second table and verify > 600_000 ms grace expiry fails resume.
        let tbl_expired = TableId::from("tbl-expired");
        svc.seed_balance(owner.clone(), 0);
        assert!(matches!(
            block_on(svc.charge_tick(ChargeTickRequest {
                owner_id: owner.clone(),
                launched_by: owner.clone(),
                club_id: None,
                table_id: tbl_expired.clone(),
                tier: TableTier::Standard,
                tick_index: 0,
                region: None,
                timestamp_secs: 10_000,
            }))
            .unwrap(),
            TickOutcome::BalanceExhausted { .. }
        ));

        svc.seed_balance(owner, 500);
        let expired_err = block_on(svc.resume_table_after_topup(tbl_expired, 10_601)).unwrap_err();
        assert!(matches!(
            expired_err,
            BillingError::GraceWindowExpired {
                elapsed_ms: 601_000,
                grace_window_ms: 600_000,
                ..
            }
        ));
    }

    #[test]
    fn idle_table_auto_pause_under_two_players_for_15_minutes() {
        let svc = InMemoryBillingService::new();
        let owner = UserId::from("owner-idle");
        let tbl = TableId::from("tbl-idle");
        svc.seed_balance(owner.clone(), 500);

        block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: tbl.clone(),
            tier: TableTier::Standard,
            region: None,
            timestamp_secs: 1_000,
        }))
        .unwrap();
        block_on(svc.activate_table_billing(tbl.clone(), 2, true)).unwrap();

        // Less than 15 minutes or >= 2 players does not pause.
        assert_eq!(
            block_on(svc.evaluate_idle_timeout(tbl.clone(), 1, 899, 1_899)).unwrap(),
            None
        );
        assert_eq!(
            block_on(svc.evaluate_idle_timeout(tbl.clone(), 2, 900, 1_900)).unwrap(),
            None
        );

        // < 2 players for 15 consecutive minutes triggers auto-pause & host notification.
        let marker = block_on(svc.evaluate_idle_timeout(tbl.clone(), 1, 900, 1_900))
            .unwrap()
            .expect("should pause idle table");
        assert_eq!(marker.reason, PauseReason::IdleInsufficientPlayers);
        assert_eq!(marker.grace_window_ms, None);
        assert_eq!(
            svc.table_status(&tbl),
            Some(TableBillingStatus::Paused(marker))
        );

        // Active runway drops to 0 active tables after idle pause.
        let runway = block_on(svc.check_runway(owner)).unwrap();
        assert_eq!(runway.active_table_count, 0);
        assert!(svc
            .notifications()
            .iter()
            .any(|n| matches!(n, BillingNotification::TablePaused { .. })));
    }

    #[test]
    fn idempotent_apple_google_web_receipt_verification_and_conflict_guard() {
        let svc = Arc::new(InMemoryBillingService::new());
        let owner = UserId::from("owner-iap");

        // Invalid token rejected by MockReceiptVerifier.
        let invalid = block_on(svc.verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::AppleIap,
            external_tx_id: "apple-bad-1".to_owned(),
            owner_id: owner.clone(),
            product_sku: "pack_starter_10".to_owned(),
            payload_token: "invalid:forged".to_owned(),
            issued_at_secs: 1_000,
        }))
        .unwrap_err();
        assert!(matches!(
            invalid,
            BillingError::InvalidReceipt {
                provider: ReceiptProvider::AppleIap,
                ..
            }
        ));

        // Valid Google Play receipt grants 4,500 CentiCredits once.
        let first_google = block_on(svc.verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::GooglePlay,
            external_tx_id: "gp-order-123".to_owned(),
            owner_id: owner.clone(),
            product_sku: "pack_regular_45".to_owned(),
            payload_token: "gp-valid-token".to_owned(),
            issued_at_secs: 2_000,
        }))
        .unwrap();
        assert_eq!(
            first_google,
            ReceiptGrantOutcome {
                new_balance: 4_500,
                credited_amount: 4_500,
                already_processed: false,
            }
        );

        // Concurrent webhook replay of the same Apple receipt grants 1,000 strictly once.
        let barrier = Arc::new(Barrier::new(5));
        let mut handles = Vec::new();
        for _ in 0..5 {
            let svc_c = Arc::clone(&svc);
            let owner_c = owner.clone();
            let barrier_c = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier_c.wait();
                block_on(svc_c.verify_and_grant_receipt(RawReceipt {
                    provider: ReceiptProvider::AppleIap,
                    external_tx_id: "apple-tx-999".to_owned(),
                    owner_id: owner_c,
                    product_sku: "pack_starter_10".to_owned(),
                    payload_token: "apple-receipt-blob".to_owned(),
                    issued_at_secs: 3_000,
                }))
                .unwrap()
            }));
        }

        let outcomes: Vec<ReceiptGrantOutcome> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let fresh_grants = outcomes.iter().filter(|o| !o.already_processed).count();
        let dup_replays = outcomes.iter().filter(|o| o.already_processed).count();
        assert_eq!(fresh_grants, 1);
        assert_eq!(dup_replays, 4);

        // Same external_tx_id on a DIFFERENT provider (WebCheckout) is independent and succeeds.
        let web_grant = block_on(svc.verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::WebCheckout,
            external_tx_id: "apple-tx-999".to_owned(),
            owner_id: owner.clone(),
            product_sku: "pack_club_125".to_owned(),
            payload_token: "stripe-session-ok".to_owned(),
            issued_at_secs: 4_000,
        }))
        .unwrap();
        assert_eq!(web_grant.credited_amount, 12_500);
        assert_eq!(web_grant.new_balance, 4_500 + 1_000 + 12_500);

        // Reusing (GooglePlay, "gp-order-123") with a different owner or amount returns ReceiptConflict.
        let conflict = block_on(svc.grant_credits_from_receipt(VerifiedReceipt {
            provider: ReceiptProvider::GooglePlay,
            external_tx_id: "gp-order-123".to_owned(),
            owner_id: UserId::from("attacker-user"),
            centi_credits: 4_500,
            product_sku: Some("pack_regular_45".to_owned()),
            verified_at_secs: 5_000,
        }))
        .unwrap_err();
        assert!(matches!(conflict, BillingError::ReceiptConflict { .. }));

        let wallet = block_on(svc.get_wallet(owner)).unwrap();
        assert_eq!(wallet.balance, 18_000);
    }

    #[test]
    fn mock_billing_port_fault_injection_and_delegation() {
        let mock = MockBillingPort::new();
        let owner = UserId::from("mock-owner");
        mock.seed_balance(owner.clone(), 500);

        mock.inject_next_error(BillingError::InternalError {
            reason: "simulated postgres timeout".to_owned(),
        });

        let err = block_on(mock.check_runway(owner.clone())).unwrap_err();
        assert_eq!(
            err,
            BillingError::InternalError {
                reason: "simulated postgres timeout".to_owned()
            }
        );

        // Next call succeeds normally.
        let runway = block_on(mock.check_runway(owner)).unwrap();
        assert_eq!(runway.balance, 500);
    }

    #[test]
    fn table_activation_close_and_partial_balance_exhaustion() {
        let svc = InMemoryBillingService::new();
        let owner = UserId::from("owner-lifecycle");
        let tbl = TableId::from("tbl-lifecycle");
        svc.seed_balance(owner.clone(), 115);

        block_on(svc.preflight_table_launch(LaunchBillingCheck {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: Some(ClubId::from("club-life")),
            table_id: tbl.clone(),
            tier: TableTier::Standard,
            region: Some(RegionId::from("ap-south-1")),
            timestamp_secs: 1_000,
        }))
        .unwrap();

        assert_eq!(
            block_on(svc.activate_table_billing(tbl.clone(), 1, true)).unwrap(),
            TableBillingStatus::PendingFirstHand
        );
        assert_eq!(
            block_on(svc.activate_table_billing(tbl.clone(), 2, false)).unwrap(),
            TableBillingStatus::PendingFirstHand
        );
        assert_eq!(
            block_on(svc.activate_table_billing(tbl.clone(), 2, true)).unwrap(),
            TableBillingStatus::Active
        );

        let info = svc.table_info(&tbl).expect("table info should exist");
        assert_eq!(info.tier, TableTier::Standard);
        assert_eq!(info.club_id, Some(ClubId::from("club-life")));
        assert_eq!(info.region, Some(RegionId::from("ap-south-1")));

        // 4 ticks * 25 = 100 -> 15 CentiCredits remain.
        for tick in 0..4u64 {
            assert!(matches!(
                block_on(svc.charge_tick(ChargeTickRequest {
                    owner_id: owner.clone(),
                    launched_by: owner.clone(),
                    club_id: Some(ClubId::from("club-life")),
                    table_id: tbl.clone(),
                    tier: TableTier::Standard,
                    tick_index: tick,
                    region: Some(RegionId::from("ap-south-1")),
                    timestamp_secs: 1_000 + tick * 900,
                }))
                .unwrap(),
                TickOutcome::Charged { .. }
            ));
        }

        // 15 < 25: does NOT deduct partial credits and emits BalanceExhausted.
        let partial_exhausted = block_on(svc.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: Some(ClubId::from("club-life")),
            table_id: tbl.clone(),
            tier: TableTier::Standard,
            tick_index: 4,
            region: Some(RegionId::from("ap-south-1")),
            timestamp_secs: 4_600,
        }))
        .unwrap();
        assert!(matches!(
            partial_exhausted,
            TickOutcome::BalanceExhausted {
                required: 25,
                remaining_balance: 15,
                ..
            }
        ));
        assert_eq!(block_on(svc.get_wallet(owner.clone())).unwrap().balance, 15);

        // Close table and verify ticks are rejected afterwards.
        block_on(svc.close_table_billing(tbl.clone())).unwrap();
        assert_eq!(svc.table_status(&tbl), Some(TableBillingStatus::Closed));
        let closed_err = block_on(svc.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: owner,
            club_id: Some(ClubId::from("club-life")),
            table_id: tbl,
            tier: TableTier::Standard,
            tick_index: 5,
            region: None,
            timestamp_secs: 5_500,
        }))
        .unwrap_err();
        assert!(matches!(closed_err, BillingError::InvalidInput { .. }));
    }
}
