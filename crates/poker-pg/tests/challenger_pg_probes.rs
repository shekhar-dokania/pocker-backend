//! Empirical challenger probes for `PgBillingRepo` concurrency, boundaries, and state transitions.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use poker_billing::{
    BillingError, BillingPort, ChargeTickRequest, CreditHistoryQuery, CreditLedgerFilter,
    LaunchBillingCheck, MockReceiptVerifier, PromoCodeConfig, RawReceipt, ReceiptProvider, TableId,
    TableTier, TickOutcome, UserId, ZERO_BALANCE_GRACE_WINDOW_MS,
};
use poker_pg::{connect_and_migrate, PgBillingRepo, PgPoolConfig};
use sqlx::PgPool;
use tokio::sync::Barrier;

static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_id(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("chal-{label}-{nanos}-{seq}")
}

async fn setup_repo() -> Option<(PgPool, Arc<PgBillingRepo>)> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "DATABASE_URL must be set when CI is set (poker-pg challenger_pg_probes cannot skip in CI)"
                );
            }
            eprintln!("skipping challenger_pg_probes: DATABASE_URL is not set");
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
async fn probe_concurrent_same_owner_promo_redemption_and_oneshot_race() {
    let Some((pool, repo)) = setup_repo().await else {
        return;
    };

    // 1. 16 concurrent redeem_promo_code calls for the SAME (code, owner_id).
    let owner = UserId::new(unique_id("same-owner"));
    let code_same = unique_id("SAME").to_ascii_uppercase();
    repo.create_promo_code(PromoCodeConfig {
        code: code_same.clone(),
        amount_centi: 1_200,
        max_redemptions: None,
        expires_at_secs: None,
        active: true,
        description: "same owner concurrency probe".to_owned(),
        created_at_secs: 1_700_000_000,
    })
    .await
    .unwrap();

    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let r = Arc::clone(&repo);
        let o = owner.clone();
        let c = code_same.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            r.redeem_promo_code(o, c, 1_700_000_010).await
        }));
    }

    let mut wins = 0usize;
    let mut already = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(out) => {
                assert_eq!(out.credited_amount, 1_200);
                wins += 1;
            }
            Err(BillingError::PromoAlreadyRedeemed { .. }) => already += 1,
            Err(other) => panic!("unexpected error on same-owner race: {other:?}"),
        }
    }
    assert_eq!(
        wins, 1,
        "exactly 1 task must win same-(code, owner_id) race"
    );
    assert_eq!(already, 15);
    assert_eq!(repo.get_wallet(owner).await.unwrap().balance, 1_200);

    let count: i32 = sqlx::query_scalar("SELECT redemption_count FROM promo_codes WHERE code = $1")
        .bind(&code_same)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // 2. 16 concurrent redeem_promo_code calls across 16 owners for max_redemptions = 1.
    let code_one = unique_id("ONE").to_ascii_uppercase();
    repo.create_promo_code(PromoCodeConfig {
        code: code_one.clone(),
        amount_centi: 900,
        max_redemptions: Some(1),
        expires_at_secs: None,
        active: true,
        description: "oneshot 16-way race".to_owned(),
        created_at_secs: 1_700_000_000,
    })
    .await
    .unwrap();

    let bar2 = Arc::new(Barrier::new(16));
    let mut handles2 = Vec::new();
    for i in 0..16 {
        let r = Arc::clone(&repo);
        let o = UserId::new(unique_id(&format!("multi-{i}")));
        let c = code_one.clone();
        let b = Arc::clone(&bar2);
        handles2.push(tokio::spawn(async move {
            b.wait().await;
            r.redeem_promo_code(o, c, 1_700_000_020).await
        }));
    }
    let mut wins2 = 0usize;
    let mut exhausted2 = 0usize;
    for h in handles2 {
        match h.await.unwrap() {
            Ok(_) => wins2 += 1,
            Err(BillingError::PromoCodeExhausted { .. }) => exhausted2 += 1,
            Err(other) => panic!("unexpected error on max_redemptions=1 race: {other:?}"),
        }
    }
    assert_eq!(wins2, 1);
    assert_eq!(exhausted2, 15);
}

#[tokio::test]
async fn probe_concurrent_receipt_grant_and_conflict_race() {
    let Some((_pool, repo)) = setup_repo().await else {
        return;
    };

    let owner = UserId::new(unique_id("rcpt-16"));
    let tx_id = unique_id("tx-16");
    let bar = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let r = Arc::clone(&repo);
        let o = owner.clone();
        let tx = tx_id.clone();
        let b = Arc::clone(&bar);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            r.verify_and_grant_receipt(RawReceipt {
                provider: ReceiptProvider::BetaSandbox,
                external_tx_id: tx,
                owner_id: o,
                product_sku: "pack_starter_10".to_owned(),
                payload_token: "beta".to_owned(),
                issued_at_secs: 1_700_001_000,
            })
            .await
            .unwrap()
        }));
    }

    let mut fresh = 0usize;
    let mut replay = 0usize;
    for h in handles {
        let out = h.await.unwrap();
        if out.already_processed {
            assert_eq!(out.credited_amount, 0);
            replay += 1;
        } else {
            assert_eq!(out.credited_amount, 1_000);
            fresh += 1;
        }
    }
    assert_eq!(
        fresh, 1,
        "strictly ONE caller may see already_processed=false"
    );
    assert_eq!(replay, 15);
    assert_eq!(repo.get_wallet(owner).await.unwrap().balance, 1_000);
}

#[tokio::test]
async fn probe_promo_code_edge_inputs_and_expiry_boundary() {
    let Some((_pool, repo)) = setup_repo().await else {
        return;
    };
    let owner = UserId::new(unique_id("edge-promo"));

    // 64 chars allowed
    let len64 = "A".repeat(64);
    repo.create_promo_code(PromoCodeConfig {
        code: len64.clone(),
        amount_centi: 100,
        max_redemptions: None,
        expires_at_secs: None,
        active: true,
        description: "64 chars".to_owned(),
        created_at_secs: 1_700_000_000,
    })
    .await
    .unwrap();
    let ok64 = repo
        .redeem_promo_code(
            owner.clone(),
            format!("  {}  ", len64.to_ascii_lowercase()),
            1_700_000_001,
        )
        .await
        .unwrap();
    assert_eq!(ok64.credited_amount, 100);

    // 65 chars rejected
    let len65 = "A".repeat(65);
    assert!(matches!(
        repo.redeem_promo_code(owner.clone(), len65, 1_700_000_001)
            .await,
        Err(BillingError::PromoCodeInvalid { .. })
    ));

    // Special chars ($ ; ') and empty rejected
    for bad in ["", "   ", "PROMO$1", "PROMO;DROP", "PROMO'1", "PROMO 1"] {
        assert!(
            matches!(
                repo.redeem_promo_code(owner.clone(), bad.to_owned(), 1_700_000_001)
                    .await,
                Err(BillingError::PromoCodeInvalid { .. })
            ),
            "expected PromoCodeInvalid for {bad:?}"
        );
    }

    // Expiry boundary: now_secs == expires_at_secs -> expired; now_secs == expires_at_secs - 1 -> valid
    let exp_code = unique_id("EXPBND").to_ascii_uppercase();
    repo.create_promo_code(PromoCodeConfig {
        code: exp_code.clone(),
        amount_centi: 200,
        max_redemptions: None,
        expires_at_secs: Some(1_700_005_000),
        active: true,
        description: "boundary".to_owned(),
        created_at_secs: 1_700_000_000,
    })
    .await
    .unwrap();
    assert_eq!(
        repo.redeem_promo_code(owner.clone(), exp_code.clone(), 1_700_005_000)
            .await
            .unwrap_err(),
        BillingError::PromoCodeExpired {
            code: exp_code.clone()
        }
    );
    let ok_before = repo
        .redeem_promo_code(owner.clone(), exp_code, 1_700_004_999)
        .await
        .unwrap();
    assert_eq!(ok_before.credited_amount, 200);

    // History limit=0, limit=9999, before_entry_id=0
    let h0 = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 0,
            before_entry_id: None,
            filter: CreditLedgerFilter::All,
        })
        .await
        .unwrap();
    assert_eq!(h0.entries.len(), 2);

    let hmax = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner.clone(),
            limit: 9999,
            before_entry_id: None,
            filter: CreditLedgerFilter::All,
        })
        .await
        .unwrap();
    assert_eq!(hmax.entries.len(), 2);

    let h_zero_cursor = repo
        .list_credit_history(CreditHistoryQuery {
            owner_id: owner,
            limit: 10,
            before_entry_id: Some(0),
            filter: CreditLedgerFilter::All,
        })
        .await
        .unwrap();
    assert!(h_zero_cursor.entries.is_empty());
    assert!(!h_zero_cursor.has_more);
}

#[tokio::test]
async fn probe_pg_charge_tick_after_mid_hand_topup_restores_active_status_for_runway() {
    let Some((_pool, repo)) = setup_repo().await else {
        return;
    };

    let owner = UserId::new(unique_id("midhand-pg"));
    let tbl = TableId::new(unique_id("midhand-tbl"));
    repo.grant_starter_credits(owner.clone(), 1_700_010_000)
        .await
        .unwrap();
    repo.preflight_table_launch(LaunchBillingCheck {
        owner_id: owner.clone(),
        launched_by: owner.clone(),
        club_id: None,
        table_id: tbl.clone(),
        tier: TableTier::Standard,
        region: None,
        timestamp_secs: 1_700_010_000,
    })
    .await
    .unwrap();
    repo.activate_table_billing(tbl.clone(), 2, true)
        .await
        .unwrap();

    // Drain 400 -> 0 across ticks 0..16
    for tick in 0..16u64 {
        let out = repo
            .charge_tick(ChargeTickRequest {
                owner_id: owner.clone(),
                launched_by: owner.clone(),
                club_id: None,
                table_id: tbl.clone(),
                tier: TableTier::Standard,
                tick_index: tick,
                region: None,
                timestamp_secs: 1_700_010_000 + tick * 900,
            })
            .await
            .unwrap();
        assert!(matches!(out, TickOutcome::Charged { .. }));
    }

    // Tick 16 hits BalanceExhausted -> billing_tables.status becomes 'PausedZeroBalance'.
    let exh = repo
        .charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: tbl.clone(),
            tier: TableTier::Standard,
            tick_index: 16,
            region: None,
            timestamp_secs: 1_700_024_400,
        })
        .await
        .unwrap();
    assert!(matches!(exh, TickOutcome::BalanceExhausted { .. }));

    // Top up and retry tick 16 directly (as TableActor::on_timer_tick does if top-up lands before hand ends).
    repo.redeem_promo_code(owner.clone(), "HOMEGAME10".to_owned(), 1_700_024_410)
        .await
        .unwrap();
    let retried = repo
        .charge_tick(ChargeTickRequest {
            owner_id: owner.clone(),
            launched_by: owner.clone(),
            club_id: None,
            table_id: tbl.clone(),
            tier: TableTier::Standard,
            tick_index: 16,
            region: None,
            timestamp_secs: 1_700_024_415,
        })
        .await
        .unwrap();
    assert!(matches!(retried, TickOutcome::Charged { .. }));

    let runway = repo.check_runway(owner.clone()).await.unwrap();
    assert_eq!(
        runway.active_table_count, 1,
        "charged active table must remain counted as Active in runway, got status/runway={runway:?}"
    );
    assert_eq!(
        ZERO_BALANCE_GRACE_WINDOW_MS, 600_000,
        "grace window constant must be 600_000ms"
    );
}
