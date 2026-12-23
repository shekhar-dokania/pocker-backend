//! PostgreSQL integration tests for `PgBillingRepo` (M2).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use poker_billing::{
    BillingError, BillingPort, ChargeTickRequest, CreditHistoryQuery, CreditLedgerFilter,
    CreditLedgerKind, LaunchBillingCheck, MockReceiptVerifier, PromoCodeConfig, RawReceipt,
    ReceiptProvider, RevokeReceiptOutcome, RevokeReceiptRequest, TableBillingStatus, TableId,
    TableTier, TickOutcome, UserId, VerifiedReceipt, ZERO_BALANCE_GRACE_WINDOW_MS,
};
use poker_pg::{connect_and_migrate, PgBillingRepo, PgPoolConfig};
use sqlx::{PgPool, Row};
use tokio::sync::Barrier;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_suffix(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("pgtest-{label}-{nanos}-{seq}")
}

async fn setup_repo() -> Option<(PgPool, Arc<PgBillingRepo>)> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "DATABASE_URL must be set when CI is set (poker-pg billing_pg_tests cannot skip in CI)"
                );
            }
            eprintln!("skipping poker-pg billing_pg_tests: DATABASE_URL is not set");
            return None;
        }
    };
    let pool = connect_and_migrate(&PgPoolConfig::new(database_url))
        .await
        .expect("connect_and_migrate");
    let repo = Arc::new(PgBillingRepo::new(
        pool.clone(),
        Arc::new(MockReceiptVerifier::new()),
    ));
    Some((pool, repo))
}

#[tokio::test]
async fn starter_grant_records_receipt_and_ledger_entry_and_backfill_is_idempotent() {
    let Some((pool, repo)) = setup_repo().await else {
        return;
    };

    let owner = UserId::new(unique_suffix("starter"));
    let bal = repo
        .grant_starter_credits(owner.clone(), 1_700_001_000)
        .await
        .expect("grant_starter_credits");
    assert_eq!(bal, 400);

    // Second direct starter grant must fail.
    let err = repo
        .grant_starter_credits(owner.clone(), 1_700_001_001)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        BillingError::StarterGrantAlreadyClaimed {
            owner_id: owner.clone()
        }
    );

    // Verify iap_receipts row exists with product_sku = 'starter_grant_4'.
    let sku: Option<String> = sqlx::query_scalar(
        "SELECT product_sku FROM iap_receipts WHERE provider = 'StarterGrant' AND external_tx_id = $1",
    )
    .bind(format!("starter-grant-{}", owner.as_str()))
    .fetch_one(&pool)
    .await
    .expect("starter receipt row");
    assert_eq!(sku.as_deref(), Some("starter_grant_4"));

    // Verify ledger history shows Starter credit grant.
    let history = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 10,
            before_entry_id: None,
            filter: CreditLedgerFilter::All,
        })
        .await
        .expect("list_credit_history");
    assert_eq!(history.balance, 400);
    assert_eq!(history.entries.len(), 1);
    assert_eq!(history.entries[0].kind, CreditLedgerKind::StarterGrant);
    assert_eq!(history.entries[0].delta_centi, 400);
    assert_eq!(history.entries[0].balance_after_centi, 400);
    assert_eq!(history.entries[0].reason, "Starter credit grant");

    // Replaying exact starter grant receipt is idempotent.
    let replay_bal = repo
        .grant_credits_from_receipt(VerifiedReceipt {
            provider: ReceiptProvider::StarterGrant,
            external_tx_id: format!("starter-grant-{}", owner.as_str()),
            owner_id: owner.clone(),
            centi_credits: 400,
            product_sku: Some("starter_grant_4".to_owned()),
            verified_at_secs: 1_700_001_000,
        })
        .await
        .expect("replay starter receipt");
    assert_eq!(replay_bal, 400);

    // Different StarterGrant external_tx_id after claim must fail.
    let err2 = repo
        .grant_credits_from_receipt(VerifiedReceipt {
            provider: ReceiptProvider::StarterGrant,
            external_tx_id: format!("starter-other-{}", owner.as_str()),
            owner_id: owner.clone(),
            centi_credits: 400,
            product_sku: Some("starter_grant_4".to_owned()),
            verified_at_secs: 1_700_001_002,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err2,
        BillingError::StarterGrantAlreadyClaimed { .. }
    ));

    // Verify idempotent backfill SQL for a pre-existing starter_granted = TRUE wallet with no ledger entry.
    let legacy_owner = UserId::new(unique_suffix("legacy-starter"));
    sqlx::query(
        "INSERT INTO credit_wallets (owner_id, balance_centi, starter_granted, delinquent, updated_at_secs)
         VALUES ($1, 650, TRUE, FALSE, 1700000500)",
    )
    .bind(legacy_owner.as_str())
    .execute(&pool)
    .await
    .expect("insert legacy wallet");

    let backfill_sql = "INSERT INTO credit_ledger_entries (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
        SELECT w.owner_id, 400, GREATEST(w.balance_centi, 400), 'Starter credit grant', 'starter:' || w.owner_id, w.updated_at_secs
        FROM credit_wallets w
        WHERE w.starter_granted = TRUE
        ON CONFLICT (idempotency_key) DO NOTHING";
    sqlx::query(backfill_sql).execute(&pool).await.unwrap();
    sqlx::query(backfill_sql).execute(&pool).await.unwrap();

    let legacy_hist = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: legacy_owner,
            limit: 10,
            before_entry_id: None,
            filter: CreditLedgerFilter::All,
        })
        .await
        .expect("legacy history");
    assert_eq!(legacy_hist.entries.len(), 1);
    assert_eq!(legacy_hist.entries[0].kind, CreditLedgerKind::StarterGrant);
    assert_eq!(legacy_hist.entries[0].delta_centi, 400);
    assert_eq!(legacy_hist.entries[0].balance_after_centi, 650);
}

#[tokio::test]
async fn receipt_grant_atomic_conflict_and_concurrent_replay() {
    let Some((_pool, repo)) = setup_repo().await else {
        return;
    };

    let owner1 = UserId::new(unique_suffix("rcpt-owner1"));
    let owner2 = UserId::new(unique_suffix("rcpt-owner2"));
    let tx1 = unique_suffix("beta-tx1");

    // First grant via BetaSandbox.
    let first = repo
        .verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::BetaSandbox,
            external_tx_id: tx1.clone(),
            owner_id: owner1.clone(),
            product_sku: "pack_starter_10".to_owned(),
            payload_token: "beta-sandbox".to_owned(),
            issued_at_secs: 1_700_002_000,
        })
        .await
        .expect("first receipt grant");
    assert_eq!(first.new_balance, 1_000);
    assert_eq!(first.credited_amount, 1_000);
    assert!(!first.already_processed);

    // Exact replay returns already_processed = true and credited_amount = 0.
    let replay = repo
        .verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::BetaSandbox,
            external_tx_id: tx1.clone(),
            owner_id: owner1.clone(),
            product_sku: "pack_starter_10".to_owned(),
            payload_token: "beta-sandbox".to_owned(),
            issued_at_secs: 1_700_002_001,
        })
        .await
        .expect("replay receipt");
    assert_eq!(replay.new_balance, 1_000);
    assert_eq!(replay.credited_amount, 0);
    assert!(replay.already_processed);

    // Conflict: different owner_id.
    let err_owner = repo
        .verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::BetaSandbox,
            external_tx_id: tx1.clone(),
            owner_id: owner2,
            product_sku: "pack_starter_10".to_owned(),
            payload_token: "beta-sandbox".to_owned(),
            issued_at_secs: 1_700_002_002,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_owner, BillingError::ReceiptConflict { .. }));

    // Conflict: different product_sku (and amount).
    let err_sku = repo
        .verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::BetaSandbox,
            external_tx_id: tx1.clone(),
            owner_id: owner1.clone(),
            product_sku: "pack_regular_45".to_owned(),
            payload_token: "beta-sandbox".to_owned(),
            issued_at_secs: 1_700_002_003,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_sku, BillingError::ReceiptConflict { .. }));

    // Conflict: same amount via direct grant_credits_from_receipt with mismatched product_sku.
    let err_direct = repo
        .grant_credits_from_receipt(VerifiedReceipt {
            provider: ReceiptProvider::BetaSandbox,
            external_tx_id: tx1,
            owner_id: owner1.clone(),
            centi_credits: 1_000,
            product_sku: Some("pack_other".to_owned()),
            verified_at_secs: 1_700_002_004,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_direct, BillingError::ReceiptConflict { .. }));

    // Concurrent replay of a new receipt: strictly 1 newly processed, 5 already_processed.
    let tx_conc = unique_suffix("beta-conc");
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let repo_c = Arc::clone(&repo);
        let owner_c = owner1.clone();
        let tx_c = tx_conc.clone();
        let bar_c = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            bar_c.wait().await;
            repo_c
                .verify_and_grant_receipt(RawReceipt {
                    provider: ReceiptProvider::BetaSandbox,
                    external_tx_id: tx_c,
                    owner_id: owner_c,
                    product_sku: "pack_regular_45".to_owned(),
                    payload_token: "beta-sandbox".to_owned(),
                    issued_at_secs: 1_700_002_010,
                })
                .await
                .unwrap()
        }));
    }

    let mut newly_credited = 0usize;
    let mut replayed = 0usize;
    for h in handles {
        let out = h.await.unwrap();
        if out.already_processed {
            assert_eq!(out.credited_amount, 0);
            replayed += 1;
        } else {
            assert_eq!(out.credited_amount, 4_500);
            newly_credited += 1;
        }
    }
    assert_eq!(newly_credited, 1);
    assert_eq!(replayed, 5);

    let wallet = repo.get_wallet(owner1).await.unwrap();
    assert_eq!(wallet.balance, 5_500);
}

#[tokio::test]
async fn promo_code_creation_normalization_limits_and_concurrency() {
    let Some((_pool, repo)) = setup_repo().await else {
        return;
    };

    let alice = UserId::new(unique_suffix("promo-alice"));

    // Pre-seeded HOMEGAME10 with whitespace and lowercase normalization.
    let out = repo
        .redeem_promo_code(alice.clone(), "  homegame10  ".to_owned(), 1_700_003_000)
        .await
        .expect("redeem HOMEGAME10");
    assert_eq!(out.code, "HOMEGAME10");
    assert_eq!(out.credited_amount, 1_000);
    assert_eq!(out.new_balance, 1_000);

    // Duplicate redemption by same owner fails.
    let dup = repo
        .redeem_promo_code(alice.clone(), "HOMEGAME10".to_owned(), 1_700_003_001)
        .await
        .unwrap_err();
    assert_eq!(
        dup,
        BillingError::PromoAlreadyRedeemed {
            code: "HOMEGAME10".to_owned(),
            owner_id: alice.clone(),
        }
    );

    // Unknown and malformed codes.
    let not_found = repo
        .redeem_promo_code(alice.clone(), "NO_SUCH_PROMO_XYZ".to_owned(), 1_700_003_002)
        .await
        .unwrap_err();
    assert!(matches!(not_found, BillingError::PromoCodeNotFound { .. }));

    let malformed = repo
        .redeem_promo_code(alice.clone(), "bad code!".to_owned(), 1_700_003_002)
        .await
        .unwrap_err();
    assert!(matches!(malformed, BillingError::PromoCodeInvalid { .. }));

    // Inactive promo code.
    let inactive_code = unique_suffix("INACT").to_ascii_uppercase();
    repo.create_promo_code(PromoCodeConfig {
        code: inactive_code.to_ascii_lowercase(),
        amount_centi: 500,
        max_redemptions: None,
        expires_at_secs: None,
        active: false,
        description: "inactive test".to_owned(),
        created_at_secs: 1_700_003_000,
    })
    .await
    .unwrap();
    let inact_err = repo
        .redeem_promo_code(alice.clone(), inactive_code, 1_700_003_005)
        .await
        .unwrap_err();
    assert!(matches!(inact_err, BillingError::PromoCodeInvalid { .. }));

    // Expired promo code.
    let exp_code = unique_suffix("EXP").to_ascii_uppercase();
    repo.create_promo_code(PromoCodeConfig {
        code: exp_code.clone(),
        amount_centi: 500,
        max_redemptions: None,
        expires_at_secs: Some(1_700_003_100),
        active: true,
        description: "expiring test".to_owned(),
        created_at_secs: 1_700_003_000,
    })
    .await
    .unwrap();
    let exp_err = repo
        .redeem_promo_code(alice, exp_code.clone(), 1_700_003_100)
        .await
        .unwrap_err();
    assert_eq!(exp_err, BillingError::PromoCodeExpired { code: exp_code });

    // Concurrent single-redemption promo across 4 owners: strictly 1 winner, 3 PromoCodeExhausted.
    let conc_code = unique_suffix("ONESHOT").to_ascii_uppercase();
    repo.create_promo_code(PromoCodeConfig {
        code: conc_code.clone(),
        amount_centi: 750,
        max_redemptions: Some(1),
        expires_at_secs: None,
        active: true,
        description: "one shot".to_owned(),
        created_at_secs: 1_700_003_000,
    })
    .await
    .unwrap();

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for idx in 0..4 {
        let repo_c = Arc::clone(&repo);
        let owner_c = UserId::new(unique_suffix(&format!("conc-{idx}")));
        let code_c = conc_code.clone();
        let bar_c = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            bar_c.wait().await;
            repo_c
                .redeem_promo_code(owner_c, code_c, 1_700_003_200)
                .await
        }));
    }

    let mut wins = 0usize;
    let mut exhausted = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(res) => {
                assert_eq!(res.credited_amount, 750);
                wins += 1;
            }
            Err(BillingError::PromoCodeExhausted { .. }) => exhausted += 1,
            Err(other) => panic!("unexpected promo error: {other:?}"),
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(exhausted, 3);
}

#[tokio::test]
async fn resume_table_after_topup_enforces_paused_idle_vs_zero_balance_grace_window() {
    let Some((_pool, repo)) = setup_repo().await else {
        return;
    };

    let owner = UserId::new(unique_suffix("resume-owner"));
    let tbl1 = TableId::new(unique_suffix("tbl1"));
    let tbl2 = TableId::new(unique_suffix("tbl2"));

    // Grant 400 starter credits -> preflight needs >= 100.
    repo.grant_starter_credits(owner.clone(), 1_700_004_000)
        .await
        .unwrap();

    // Burn all 400 credits (16 ticks * 25) on tbl1.
    repo.preflight_table_launch(LaunchBillingCheck {
        owner_id: owner.clone(),
        launched_by: owner.clone(),
        club_id: None,
        table_id: tbl1.clone(),
        tier: TableTier::Standard,
        region: None,
        timestamp_secs: 1_700_004_000,
    })
    .await
    .unwrap();
    repo.activate_table_billing(tbl1.clone(), 2, true)
        .await
        .unwrap();
    assert_eq!(
        repo.resume_table_after_topup(tbl1.clone(), 1_700_004_010)
            .await
            .unwrap(),
        TableBillingStatus::Active
    );

    for tick in 0..16u64 {
        let out = repo
            .charge_tick(ChargeTickRequest {
                owner_id: owner.clone(),
                launched_by: owner.clone(),
                club_id: None,
                table_id: tbl1.clone(),
                tier: TableTier::Standard,
                tick_index: tick,
                region: None,
                timestamp_secs: 1_700_004_000 + tick * 900,
            })
            .await
            .unwrap();
        assert!(matches!(out, TickOutcome::Charged { .. }));
    }

    // Tick 16 hits BalanceExhausted -> PausedZeroBalance at 1_700_018_400.
    let paused_ts = 1_700_018_400;
    let exhausted = repo
        .charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: tbl1.clone(),
            tier: TableTier::Standard,
            tick_index: 16,
            region: None,
            timestamp_secs: paused_ts,
        })
        .await
        .unwrap();
    assert!(matches!(exhausted, TickOutcome::BalanceExhausted { .. }));

    // Resume without balance fails with InsufficientCredits.
    let insuff = repo
        .resume_table_after_topup(tbl1.clone(), paused_ts + 10)
        .await
        .unwrap_err();
    assert_eq!(
        insuff,
        BillingError::InsufficientCredits {
            required: 25,
            available: 0,
        }
    );

    // Top up via promo.
    repo.redeem_promo_code(owner.clone(), "HOMEGAME10".to_owned(), paused_ts + 20)
        .await
        .unwrap();

    // Past 10-min grace window fails with GraceWindowExpired.
    let grace_secs = ZERO_BALANCE_GRACE_WINDOW_MS / 1_000;
    let expired = repo
        .resume_table_after_topup(tbl1.clone(), paused_ts + grace_secs + 1)
        .await
        .unwrap_err();
    assert!(matches!(expired, BillingError::GraceWindowExpired { .. }));

    // Within 10-min grace window succeeds -> Active.
    let resumed = repo
        .resume_table_after_topup(tbl1.clone(), paused_ts + grace_secs)
        .await
        .unwrap();
    assert_eq!(resumed, TableBillingStatus::Active);

    // PausedIdle ignores the 10-min grace window even after 20 minutes.
    repo.preflight_table_launch(LaunchBillingCheck {
        owner_id: owner.clone(),
        launched_by: owner.clone(),
        club_id: None,
        table_id: tbl2.clone(),
        tier: TableTier::Standard,
        region: None,
        timestamp_secs: paused_ts + 30,
    })
    .await
    .unwrap();
    repo.activate_table_billing(tbl2.clone(), 2, true)
        .await
        .unwrap();
    let idle_ts = paused_ts + 100;
    let marker = repo
        .evaluate_idle_timeout(tbl2.clone(), 1, 900, idle_ts)
        .await
        .unwrap();
    assert!(marker.is_some());

    let resumed_idle = repo
        .resume_table_after_topup(tbl2.clone(), idle_ts + 1_200)
        .await
        .unwrap();
    assert_eq!(resumed_idle, TableBillingStatus::Active);

    // Closed table cannot be resumed.
    repo.close_table_billing(tbl2.clone()).await.unwrap();
    let closed_err = repo
        .resume_table_after_topup(tbl2, idle_ts + 1_300)
        .await
        .unwrap_err();
    assert!(matches!(closed_err, BillingError::InvalidInput { .. }));
}

#[tokio::test]
async fn credit_history_cursor_pagination_and_filters() {
    let Some((_pool, repo)) = setup_repo().await else {
        return;
    };

    let owner = UserId::new(unique_suffix("hist-owner"));
    let tbl = TableId::new(unique_suffix("hist-tbl"));

    repo.grant_starter_credits(owner.clone(), 1_700_005_000)
        .await
        .unwrap();
    repo.redeem_promo_code(owner.clone(), "HOMEGAME10".to_owned(), 1_700_005_010)
        .await
        .unwrap();
    repo.verify_and_grant_receipt(RawReceipt {
        provider: ReceiptProvider::BetaSandbox,
        external_tx_id: unique_suffix("hist-rcpt"),
        owner_id: owner.clone(),
        product_sku: "pack_starter_10".to_owned(),
        payload_token: "beta-sandbox".to_owned(),
        issued_at_secs: 1_700_005_020,
    })
    .await
    .unwrap();

    repo.preflight_table_launch(LaunchBillingCheck {
        owner_id: owner.clone(),
        launched_by: owner.clone(),
        club_id: None,
        table_id: tbl.clone(),
        tier: TableTier::Standard,
        region: None,
        timestamp_secs: 1_700_005_030,
    })
    .await
    .unwrap();
    repo.activate_table_billing(tbl.clone(), 2, true)
        .await
        .unwrap();

    for tick in 0..2u64 {
        repo.charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: tbl.clone(),
            tier: TableTier::Standard,
            tick_index: tick,
            region: None,
            timestamp_secs: 1_700_005_030 + tick * 900,
        })
        .await
        .unwrap();
    }

    // Page 1 (limit 2): 2 table ticks.
    let page1 = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 2,
            before_entry_id: None,
            filter: CreditLedgerFilter::All,
        })
        .await
        .unwrap();
    assert_eq!(page1.balance, 2_350);
    assert!(page1.has_more);
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.entries[0].kind, CreditLedgerKind::TableTick);
    assert_eq!(page1.entries[0].delta_centi, -25);
    assert_eq!(page1.entries[0].balance_after_centi, 2_350);
    assert_eq!(page1.entries[0].table_id.as_deref(), Some(tbl.as_str()));
    assert_eq!(page1.entries[1].kind, CreditLedgerKind::TableTick);
    assert_eq!(page1.entries[1].balance_after_centi, 2_375);
    assert_eq!(page1.next_cursor, Some(page1.entries[1].entry_id));

    // Page 2 (limit 2): pack purchase + promo redemption.
    let page2 = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 2,
            before_entry_id: page1.next_cursor,
            filter: CreditLedgerFilter::All,
        })
        .await
        .unwrap();
    assert!(page2.has_more);
    assert_eq!(page2.entries.len(), 2);
    assert_eq!(page2.entries[0].kind, CreditLedgerKind::PackPurchase);
    assert_eq!(
        page2.entries[0].reason,
        "Credit pack purchase (pack_starter_10)"
    );
    assert_eq!(page2.entries[0].table_id, None);
    assert_eq!(page2.entries[1].kind, CreditLedgerKind::PromoRedemption);
    assert_eq!(page2.entries[1].reason, "Promo code redeemed: HOMEGAME10");

    // Page 3 (limit 2): starter grant.
    let page3 = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 2,
            before_entry_id: page2.next_cursor,
            filter: CreditLedgerFilter::All,
        })
        .await
        .unwrap();
    assert!(!page3.has_more);
    assert_eq!(page3.next_cursor, None);
    assert_eq!(page3.entries.len(), 1);
    assert_eq!(page3.entries[0].kind, CreditLedgerKind::StarterGrant);
    assert_eq!(page3.entries[0].delta_centi, 400);

    // Filter checks.
    let credits = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 20,
            before_entry_id: None,
            filter: CreditLedgerFilter::CreditsOnly,
        })
        .await
        .unwrap();
    assert_eq!(credits.entries.len(), 3);

    let charges = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 20,
            before_entry_id: None,
            filter: CreditLedgerFilter::ChargesOnly,
        })
        .await
        .unwrap();
    assert_eq!(charges.entries.len(), 2);

    let packs = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 20,
            before_entry_id: None,
            filter: CreditLedgerFilter::Kind(CreditLedgerKind::PackPurchase),
        })
        .await
        .unwrap();
    assert_eq!(packs.entries.len(), 1);

    let promos = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 20,
            before_entry_id: None,
            filter: CreditLedgerFilter::Kind(CreditLedgerKind::PromoRedemption),
        })
        .await
        .unwrap();
    assert_eq!(promos.entries.len(), 1);

    let starters = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 20,
            before_entry_id: None,
            filter: CreditLedgerFilter::Kind(CreditLedgerKind::StarterGrant),
        })
        .await
        .unwrap();
    assert_eq!(starters.entries.len(), 1);

    let ticks = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner,
            limit: 20,
            before_entry_id: None,
            filter: CreditLedgerFilter::Kind(CreditLedgerKind::TableTick),
        })
        .await
        .unwrap();
    assert_eq!(ticks.entries.len(), 2);
}

#[tokio::test]
async fn iap_token_hash_persistence_and_replay_uniqueness() {
    let Some((pool, repo)) = setup_repo().await else {
        return;
    };

    let owner1 = UserId::new(unique_suffix("th-owner1"));
    let owner2 = UserId::new(unique_suffix("th-owner2"));
    let purchase_token = unique_suffix("gp-purchase-token");
    let expected_hash =
        poker_auth::crypto::hex_encode(&poker_auth::sha256(purchase_token.as_bytes()));
    let tx1 = unique_suffix("GPA.1001");

    let first = repo
        .verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::GooglePlay,
            external_tx_id: tx1.clone(),
            owner_id: owner1.clone(),
            product_sku: "pack_starter_10".to_owned(),
            payload_token: purchase_token.clone(),
            issued_at_secs: 1_700_006_000,
        })
        .await
        .expect("first Google Play grant");
    assert_eq!(first.new_balance, 1_000);
    assert_eq!(first.credited_amount, 1_000);
    assert!(!first.already_processed);

    // Verify token_hash was persisted in iap_receipts.
    let stored_hash: Option<String> = sqlx::query_scalar(
        "SELECT token_hash FROM iap_receipts WHERE provider = 'GooglePlay' AND external_tx_id = $1",
    )
    .bind(&tx1)
    .fetch_one(&pool)
    .await
    .expect("token_hash query");
    assert_eq!(stored_hash.as_deref(), Some(expected_hash.as_str()));

    // Same (GooglePlay, token_hash) with different external_tx_id and same (owner, amount, sku) -> idempotent replay.
    let tx_alt = unique_suffix("GPA.1001-alt");
    let replay = repo
        .verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::GooglePlay,
            external_tx_id: tx_alt.clone(),
            owner_id: owner1.clone(),
            product_sku: "pack_starter_10".to_owned(),
            payload_token: purchase_token.clone(),
            issued_at_secs: 1_700_006_010,
        })
        .await
        .expect("same-owner token_hash replay");
    assert!(replay.already_processed);
    assert_eq!(replay.credited_amount, 0);
    assert_eq!(replay.new_balance, 1_000);

    // Same (GooglePlay, token_hash) with different owner -> ReceiptConflict.
    let err_owner = repo
        .verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::GooglePlay,
            external_tx_id: tx_alt.clone(),
            owner_id: owner2,
            product_sku: "pack_starter_10".to_owned(),
            payload_token: purchase_token.clone(),
            issued_at_secs: 1_700_006_020,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_owner, BillingError::ReceiptConflict { .. }));

    // Same (GooglePlay, token_hash) with different SKU -> ReceiptConflict.
    let err_sku = repo
        .verify_and_grant_receipt(RawReceipt {
            provider: ReceiptProvider::GooglePlay,
            external_tx_id: tx_alt,
            owner_id: owner1,
            product_sku: "pack_regular_45".to_owned(),
            payload_token: purchase_token,
            issued_at_secs: 1_700_006_030,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_sku, BillingError::ReceiptConflict { .. }));
}

#[tokio::test]
async fn revoke_receipt_full_partial_zero_idempotent_and_delinquent_blocking() {
    let Some((pool, repo)) = setup_repo().await else {
        return;
    };

    // 1. Full balance revocation -> balance drops to 0, delinquent = false.
    let owner_full = UserId::new(unique_suffix("rev-full"));
    let apple_tx = unique_suffix("apple-tx-full");
    repo.verify_and_grant_receipt(RawReceipt {
        provider: ReceiptProvider::AppleIap,
        external_tx_id: apple_tx.clone(),
        owner_id: owner_full.clone(),
        product_sku: "pack_starter_10".to_owned(),
        payload_token: unique_suffix("apple-jws-full"),
        issued_at_secs: 1_700_007_000,
    })
    .await
    .unwrap();

    let rev_full = repo
        .revoke_receipt(RevokeReceiptRequest {
            provider: ReceiptProvider::AppleIap,
            external_tx_id: Some(apple_tx.clone()),
            token_hash: None,
            reason: "Apple REFUND (pack_starter_10)".to_owned(),
            revoked_at_secs: 1_700_007_010,
        })
        .await
        .unwrap();
    assert_eq!(
        rev_full,
        RevokeReceiptOutcome::Revoked {
            owner_id: owner_full.clone(),
            external_tx_id: apple_tx.clone(),
            reversed_centi: 1_000,
            deducted_centi: 1_000,
            new_balance: 0,
            delinquent: false,
        }
    );

    let wallet_full = repo.get_wallet(owner_full.clone()).await.unwrap();
    assert_eq!(wallet_full.balance, 0);
    assert!(!wallet_full.delinquent);

    let receipt_status: String = sqlx::query_scalar(
        "SELECT status FROM iap_receipts WHERE provider = 'Apple' AND external_tx_id = $1",
    )
    .bind(&apple_tx)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(receipt_status, "Revoked");

    // Idempotent second revocation -> AlreadyRevoked.
    let rev_dup = repo
        .revoke_receipt(RevokeReceiptRequest {
            provider: ReceiptProvider::AppleIap,
            external_tx_id: Some(apple_tx.clone()),
            token_hash: None,
            reason: "Apple REFUND (pack_starter_10)".to_owned(),
            revoked_at_secs: 1_700_007_020,
        })
        .await
        .unwrap();
    assert_eq!(
        rev_dup,
        RevokeReceiptOutcome::AlreadyRevoked {
            owner_id: owner_full.clone(),
            external_tx_id: apple_tx,
            current_balance: 0,
            delinquent: false,
        }
    );

    // Ledger filter for RefundReversal and exclusion from Other.
    let reversals = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner_full.clone(),
            limit: 10,
            before_entry_id: None,
            filter: CreditLedgerFilter::Kind(CreditLedgerKind::RefundReversal),
        })
        .await
        .unwrap();
    assert_eq!(reversals.entries.len(), 1);
    assert_eq!(reversals.entries[0].delta_centi, -1_000);
    assert_eq!(reversals.entries[0].balance_after_centi, 0);
    assert_eq!(reversals.entries[0].kind, CreditLedgerKind::RefundReversal);

    let others = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner_full,
            limit: 10,
            before_entry_id: None,
            filter: CreditLedgerFilter::Kind(CreditLedgerKind::Other),
        })
        .await
        .unwrap();
    assert!(others.entries.is_empty());

    // 2. Partial balance revocation by token_hash -> delinquent = true, blocks launch & resume.
    let owner_partial = UserId::new(unique_suffix("rev-partial"));
    let gp_tok = unique_suffix("gp-tok-partial");
    let gp_hash = poker_auth::crypto::hex_encode(&poker_auth::sha256(gp_tok.as_bytes()));
    let gp_tx = unique_suffix("GPA.partial");
    repo.verify_and_grant_receipt(RawReceipt {
        provider: ReceiptProvider::GooglePlay,
        external_tx_id: gp_tx.clone(),
        owner_id: owner_partial.clone(),
        product_sku: "pack_starter_10".to_owned(),
        payload_token: gp_tok,
        issued_at_secs: 1_700_007_100,
    })
    .await
    .unwrap();

    // Launch a table and spend 25 centi-credits (balance 1000 -> 975), then pause idle.
    let tbl_paused = TableId::new(unique_suffix("rev-tbl-paused"));
    repo.preflight_table_launch(LaunchBillingCheck {
        owner_id: owner_partial.clone(),
        launched_by: owner_partial.clone(),
        club_id: None,
        table_id: tbl_paused.clone(),
        tier: TableTier::Standard,
        region: None,
        timestamp_secs: 1_700_007_110,
    })
    .await
    .unwrap();
    repo.activate_table_billing(tbl_paused.clone(), 2, true)
        .await
        .unwrap();
    repo.charge_tick(ChargeTickRequest {
        owner_id: owner_partial.clone(),
        launched_by: owner_partial.clone(),
        club_id: None,
        table_id: tbl_paused.clone(),
        tier: TableTier::Standard,
        tick_index: 0,
        region: None,
        timestamp_secs: 1_700_007_110,
    })
    .await
    .unwrap();
    repo.evaluate_idle_timeout(tbl_paused.clone(), 1, 900, 1_700_008_010)
        .await
        .unwrap();

    // Revoke via token_hash only (external_tx_id = None).
    let rev_partial = repo
        .revoke_receipt(RevokeReceiptRequest {
            provider: ReceiptProvider::GooglePlay,
            external_tx_id: None,
            token_hash: Some(gp_hash),
            reason: "Google Play RTDN revocation (pack_starter_10)".to_owned(),
            revoked_at_secs: 1_700_008_020,
        })
        .await
        .unwrap();
    assert_eq!(
        rev_partial,
        RevokeReceiptOutcome::Revoked {
            owner_id: owner_partial.clone(),
            external_tx_id: gp_tx,
            reversed_centi: 1_000,
            deducted_centi: 975,
            new_balance: 0,
            delinquent: true,
        }
    );

    // Even if user tops up 1,000 via HOMEGAME10, delinquent = true still blocks launch and resume!
    repo.redeem_promo_code(
        owner_partial.clone(),
        "HOMEGAME10".to_owned(),
        1_700_008_030,
    )
    .await
    .unwrap();
    let snap = repo.get_wallet(owner_partial.clone()).await.unwrap();
    assert_eq!(snap.balance, 1_000);
    assert!(snap.delinquent);

    let tbl_new = TableId::new(unique_suffix("rev-tbl-new"));
    let launch_err = repo
        .preflight_table_launch(LaunchBillingCheck {
            owner_id: owner_partial.clone(),
            launched_by: owner_partial.clone(),
            club_id: None,
            table_id: tbl_new,
            tier: TableTier::Standard,
            region: None,
            timestamp_secs: 1_700_008_040,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        launch_err,
        BillingError::InsufficientCredits {
            required: 100,
            available: 1_000
        }
    ));

    let resume_err = repo
        .resume_table_after_topup(tbl_paused, 1_700_008_050)
        .await
        .unwrap_err();
    assert!(matches!(
        resume_err,
        BillingError::InsufficientCredits {
            required: 25,
            available: 1_000
        }
    ));

    // 3. Zero-balance revocation -> deducted_centi = 0, delta_centi = -1000, delinquent = true.
    let owner_zero = UserId::new(unique_suffix("rev-zero"));
    let tx_zero = unique_suffix("GPA.zero");
    repo.verify_and_grant_receipt(RawReceipt {
        provider: ReceiptProvider::GooglePlay,
        external_tx_id: tx_zero.clone(),
        owner_id: owner_zero.clone(),
        product_sku: "pack_starter_10".to_owned(),
        payload_token: unique_suffix("gp-tok-zero"),
        issued_at_secs: 1_700_009_000,
    })
    .await
    .unwrap();
    // Drain wallet to 0 via direct SQL update (simulating all credits burned).
    sqlx::query("UPDATE credit_wallets SET balance_centi = 0 WHERE owner_id = $1")
        .bind(owner_zero.as_str())
        .execute(&pool)
        .await
        .unwrap();

    let rev_zero = repo
        .revoke_receipt(RevokeReceiptRequest {
            provider: ReceiptProvider::GooglePlay,
            external_tx_id: Some(tx_zero.clone()),
            token_hash: None,
            reason: "Google Play voidedPurchase".to_owned(),
            revoked_at_secs: 1_700_009_010,
        })
        .await
        .unwrap();
    assert_eq!(
        rev_zero,
        RevokeReceiptOutcome::Revoked {
            owner_id: owner_zero.clone(),
            external_tx_id: tx_zero,
            reversed_centi: 1_000,
            deducted_centi: 0,
            new_balance: 0,
            delinquent: true,
        }
    );

    let zero_row = sqlx::query(
        "SELECT delta_centi, balance_after_centi FROM credit_ledger_entries
         WHERE owner_id = $1 AND idempotency_key LIKE 'reversal:%'",
    )
    .bind(owner_zero.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(zero_row.get::<i64, _>("delta_centi"), -1_000);
    assert_eq!(zero_row.get::<i64, _>("balance_after_centi"), 0);

    // 4. NotFound when receipt does not exist.
    let not_found = repo
        .revoke_receipt(RevokeReceiptRequest {
            provider: ReceiptProvider::AppleIap,
            external_tx_id: Some(unique_suffix("nonexistent-tx")),
            token_hash: None,
            reason: "test".to_owned(),
            revoked_at_secs: 1_700_009_020,
        })
        .await
        .unwrap();
    assert_eq!(not_found, RevokeReceiptOutcome::NotFound);
}
