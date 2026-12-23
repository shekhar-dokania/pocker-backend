//! PostgreSQL implementation of [`poker_billing::BillingPort`].

use std::sync::Arc;

use poker_billing::{
    day_index_from_secs, should_start_billing, BillingApproval, BillingError, BillingPort,
    BoxFuture, CentiCredits, ChargeTickRequest, CreditHistoryPage, CreditHistoryQuery,
    CreditLedgerEntry, CreditLedgerFilter, CreditLedgerKind, LaunchBillingCheck, ManagerCapKind,
    ManagerSpendCapConfig, OwnerWalletSnapshot, PauseReason, PromoCodeConfig, PromoRedeemOutcome,
    RawReceipt, ReceiptGrantOutcome, ReceiptProvider, ReceiptVerifier, RevokeReceiptOutcome,
    RevokeReceiptRequest, RunwayEstimate, RunwayWarning, TableBillingStatus, TableId,
    TablePauseMarker, TableTier, TickOutcome, UserId, VerifiedReceipt, IDLE_AUTO_PAUSE_SECS,
    LOW_BALANCE_WARNING_15M_SECS, LOW_BALANCE_WARNING_5M_SECS, STARTER_GRANT_CENTI_CREDITS,
    ZERO_BALANCE_GRACE_WINDOW_MS,
};
use sqlx::{PgPool, Row};

/// PostgreSQL-backed Shared Owner Wallet, 15-min tick metering, and IAP receipt repository.
pub struct PgBillingRepo {
    pool: PgPool,
    verifier: Arc<dyn ReceiptVerifier>,
}

impl PgBillingRepo {
    /// Construct a [`PgBillingRepo`] with a configured [`ReceiptVerifier`].
    pub fn new(pool: PgPool, verifier: Arc<dyn ReceiptVerifier>) -> Self {
        Self { pool, verifier }
    }

    async fn ensure_wallet_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        owner_id: &str,
        ts_secs: u64,
    ) -> Result<(), BillingError> {
        sqlx::query(
            "INSERT INTO credit_wallets (owner_id, balance_centi, starter_granted, delinquent, updated_at_secs)
             VALUES ($1, 0, FALSE, FALSE, $2)
             ON CONFLICT (owner_id) DO NOTHING",
        )
        .bind(owner_id)
        .bind(ts_secs as i64)
        .execute(&mut **tx)
        .await
        .map_err(|e| BillingError::InternalError {
            reason: format!("pg ensure wallet: {e}"),
        })?;
        Ok(())
    }

    async fn compute_runway_internal(
        pool_or_tx: &PgPool,
        owner_id: &UserId,
    ) -> Result<RunwayEstimate, BillingError> {
        let balance: i64 = sqlx::query_scalar(
            "SELECT COALESCE((SELECT balance_centi FROM credit_wallets WHERE owner_id = $1), 0)",
        )
        .bind(owner_id.as_str())
        .fetch_one(pool_or_tx)
        .await
        .map_err(|e| BillingError::InternalError {
            reason: format!("pg wallet balance: {e}"),
        })?;

        let rows = sqlx::query(
            "SELECT tier, launched_by FROM billing_tables WHERE owner_id = $1 AND status = 'Active'",
        )
        .bind(owner_id.as_str())
        .fetch_all(pool_or_tx)
        .await
        .map_err(|e| BillingError::InternalError {
            reason: format!("pg active tables: {e}"),
        })?;

        let active_count = rows.len();
        let mut total_hourly = 0u64;
        let mut total_tick = 0u64;
        let mut recipients = vec![owner_id.clone()];

        for r in rows {
            let tier_str: String = r.try_get("tier").map_err(|e| BillingError::InternalError {
                reason: format!("tier col: {e}"),
            })?;
            let launched_by: String =
                r.try_get("launched_by")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("launched_by col: {e}"),
                    })?;
            let tier = if tier_str == "Pro" {
                TableTier::Pro
            } else {
                TableTier::Standard
            };
            total_hourly += tier.hourly_cost();
            total_tick += tier.tick_cost();
            let mgr = UserId::new(launched_by);
            if !recipients.contains(&mgr) {
                recipients.push(mgr);
            }
        }

        let bal = balance as u64;
        let remaining_seconds = (bal * 3600).checked_div(total_hourly);
        let remaining_minutes = remaining_seconds.map(|s| s / 60);
        let warning = match remaining_seconds {
            None => RunwayWarning::None,
            Some(0) => RunwayWarning::Exhausted,
            Some(s) if s <= LOW_BALANCE_WARNING_5M_SECS => RunwayWarning::FiveMinutes,
            Some(s) if s <= LOW_BALANCE_WARNING_15M_SECS => RunwayWarning::FifteenMinutes,
            Some(_) => RunwayWarning::None,
        };

        Ok(RunwayEstimate {
            owner_id: owner_id.clone(),
            balance: bal,
            active_table_count: active_count,
            total_hourly_burn: total_hourly,
            total_tick_burn: total_tick,
            remaining_seconds,
            remaining_minutes,
            warning,
            recipients,
        })
    }
}

fn provider_str(p: ReceiptProvider) -> &'static str {
    match p {
        ReceiptProvider::AppleIap => "Apple",
        ReceiptProvider::GooglePlay => "GooglePlay",
        ReceiptProvider::WebCheckout => "Web",
        ReceiptProvider::StarterGrant => "StarterGrant",
        ReceiptProvider::BetaSandbox => "BetaSandbox",
    }
}

fn normalize_and_validate_promo_code(raw: &str) -> Result<String, BillingError> {
    let code = raw.trim().to_ascii_uppercase();
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(BillingError::PromoCodeInvalid {
            code,
            reason: "promo code must be 1..=64 characters of [A-Z0-9_-]".to_owned(),
        });
    }
    Ok(code)
}

fn receipt_ledger_metadata(receipt: &VerifiedReceipt, prov: &str) -> (String, String) {
    if receipt.provider == ReceiptProvider::StarterGrant {
        (
            format!("starter:{}", receipt.owner_id.as_str()),
            "Starter credit grant".to_owned(),
        )
    } else {
        let reason = match (receipt.provider, receipt.product_sku.as_deref()) {
            (ReceiptProvider::BetaSandbox, Some(sku)) => format!("Credit pack purchase ({sku})"),
            (ReceiptProvider::BetaSandbox, None) => "Credit pack purchase".to_owned(),
            (_, Some(sku)) => format!("IAP credit grant ({sku})"),
            (_, None) => "IAP credit grant".to_owned(),
        };
        (format!("receipt:{prov}:{}", receipt.external_tx_id), reason)
    }
}

fn extract_table_id_from_idempotency_key(key: &str) -> Option<String> {
    let rest = key.strip_prefix("tick:")?;
    let (table_id, _tick_idx) = rest.rsplit_once(':')?;
    if table_id.is_empty() {
        None
    } else {
        Some(table_id.to_owned())
    }
}

fn compute_token_hash_hex(payload_token: &str) -> String {
    poker_auth::crypto::hex_encode(&poker_auth::sha256(payload_token.as_bytes()))
}

impl PgBillingRepo {
    async fn apply_verified_receipt_tx(
        &self,
        receipt: VerifiedReceipt,
        token_hash: Option<String>,
    ) -> Result<ReceiptGrantOutcome, BillingError> {
        if receipt.external_tx_id.trim().is_empty() {
            return Err(BillingError::InvalidReceipt {
                provider: receipt.provider,
                reason: "external_tx_id cannot be empty".to_owned(),
            });
        }
        if receipt.owner_id.as_str().trim().is_empty() {
            return Err(BillingError::InvalidReceipt {
                provider: receipt.provider,
                reason: "owner_id cannot be empty".to_owned(),
            });
        }
        if receipt.centi_credits == 0 {
            return Err(BillingError::InvalidReceipt {
                provider: receipt.provider,
                reason: "receipt centi_credits must be greater than zero".to_owned(),
            });
        }
        if receipt.provider == ReceiptProvider::StarterGrant
            && receipt.centi_credits != STARTER_GRANT_CENTI_CREDITS
        {
            return Err(BillingError::InvalidReceipt {
                provider: receipt.provider,
                reason: format!(
                    "starter grant must be exactly {STARTER_GRANT_CENTI_CREDITS} centi-credits"
                ),
            });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg begin: {e}"),
            })?;
        Self::ensure_wallet_tx(&mut tx, receipt.owner_id.as_str(), receipt.verified_at_secs)
            .await?;

        let prov = provider_str(receipt.provider);
        let inserted = sqlx::query(
            "INSERT INTO iap_receipts
             (provider, external_tx_id, owner_id, amount_centi, product_sku, token_hash, status, created_at_secs)
             VALUES ($1, $2, $3, $4, $5, $6, 'Granted', $7)
             ON CONFLICT DO NOTHING",
        )
        .bind(prov)
        .bind(&receipt.external_tx_id)
        .bind(receipt.owner_id.as_str())
        .bind(receipt.centi_credits as i64)
        .bind(receipt.product_sku.as_deref())
        .bind(token_hash.as_deref())
        .bind(receipt.verified_at_secs as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| BillingError::InternalError {
            reason: format!("pg insert receipt: {e}"),
        })?;

        if inserted.rows_affected() > 0 {
            let new_bal = if receipt.provider == ReceiptProvider::StarterGrant {
                let row = sqlx::query(
                    "UPDATE credit_wallets
                     SET starter_granted = TRUE, balance_centi = balance_centi + $2, updated_at_secs = $3
                     WHERE owner_id = $1 AND starter_granted = FALSE
                     RETURNING balance_centi",
                )
                .bind(receipt.owner_id.as_str())
                .bind(receipt.centi_credits as i64)
                .bind(receipt.verified_at_secs as i64)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg starter receipt wallet update: {e}"),
                })?;
                let Some(row) = row else {
                    return Err(BillingError::StarterGrantAlreadyClaimed {
                        owner_id: receipt.owner_id,
                    });
                };
                row.try_get::<i64, _>("balance_centi")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("balance_centi col: {e}"),
                    })?
            } else {
                let row = sqlx::query(
                    "UPDATE credit_wallets
                     SET balance_centi = balance_centi + $2, updated_at_secs = $3
                     WHERE owner_id = $1
                     RETURNING balance_centi",
                )
                .bind(receipt.owner_id.as_str())
                .bind(receipt.centi_credits as i64)
                .bind(receipt.verified_at_secs as i64)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg credit wallet: {e}"),
                })?;
                row.try_get::<i64, _>("balance_centi")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("balance_centi col: {e}"),
                    })?
            };

            let (idem_key, reason) = receipt_ledger_metadata(&receipt, prov);
            sqlx::query(
                "INSERT INTO credit_ledger_entries
                 (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (idempotency_key) DO NOTHING",
            )
            .bind(receipt.owner_id.as_str())
            .bind(receipt.centi_credits as i64)
            .bind(new_bal)
            .bind(reason)
            .bind(idem_key)
            .bind(receipt.verified_at_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert receipt ledger: {e}"),
            })?;

            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;

            return Ok(ReceiptGrantOutcome {
                new_balance: new_bal as u64,
                credited_amount: receipt.centi_credits,
                already_processed: false,
            });
        }

        let existing_by_tx = sqlx::query(
            "SELECT owner_id, amount_centi, product_sku
             FROM iap_receipts
             WHERE provider = $1 AND external_tx_id = $2",
        )
        .bind(prov)
        .bind(&receipt.external_tx_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| BillingError::InternalError {
            reason: format!("pg select existing receipt: {e}"),
        })?;

        let existing = match existing_by_tx {
            Some(row) => row,
            None if matches!(
                receipt.provider,
                ReceiptProvider::GooglePlay | ReceiptProvider::AppleIap
            ) && token_hash.is_some() =>
            {
                sqlx::query(
                    "SELECT owner_id, amount_centi, product_sku
                     FROM iap_receipts
                     WHERE provider = $1 AND token_hash = $2",
                )
                .bind(prov)
                .bind(token_hash.as_deref())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg select existing receipt by token_hash: {e}"),
                })?
                .ok_or_else(|| BillingError::InternalError {
                    reason: "pg receipt conflict without matching row".to_owned(),
                })?
            }
            None => {
                return Err(BillingError::InternalError {
                    reason: "pg receipt insert skipped without matching row".to_owned(),
                });
            }
        };

        let stored_owner: String =
            existing
                .try_get("owner_id")
                .map_err(|e| BillingError::InternalError {
                    reason: format!("owner_id col: {e}"),
                })?;
        let stored_amount: i64 =
            existing
                .try_get("amount_centi")
                .map_err(|e| BillingError::InternalError {
                    reason: format!("amount_centi col: {e}"),
                })?;
        let stored_sku: Option<String> = existing.try_get("product_sku").ok().flatten();

        let sku_mismatch = match (stored_sku.as_deref(), receipt.product_sku.as_deref()) {
            (Some(stored), Some(incoming)) => stored != incoming,
            (Some(_), None) => true,
            (None, _) => false,
        };

        if stored_owner != receipt.owner_id.as_str()
            || stored_amount != receipt.centi_credits as i64
            || sku_mismatch
        {
            return Err(BillingError::ReceiptConflict {
                provider: receipt.provider,
                external_tx_id: receipt.external_tx_id,
                reason: "duplicate external_tx_id does not match previously recorded receipt"
                    .to_owned(),
            });
        }

        let existing_bal: i64 =
            sqlx::query_scalar("SELECT balance_centi FROM credit_wallets WHERE owner_id = $1")
                .bind(receipt.owner_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg existing balance: {e}"),
                })?;

        tx.commit().await.map_err(|e| BillingError::InternalError {
            reason: format!("pg commit: {e}"),
        })?;

        Ok(ReceiptGrantOutcome {
            new_balance: existing_bal as u64,
            credited_amount: 0,
            already_processed: true,
        })
    }
}

fn tier_str(t: TableTier) -> &'static str {
    match t {
        TableTier::Standard => "Standard",
        TableTier::Pro => "Pro",
    }
}

impl BillingPort for PgBillingRepo {
    fn preflight_table_launch(
        &self,
        req: LaunchBillingCheck,
    ) -> BoxFuture<'_, Result<BillingApproval, BillingError>> {
        Box::pin(async move {
            let required = req.tier.preflight_required_credits();
            let tick_cost = req.tier.tick_cost();
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg begin: {e}"),
                })?;

            Self::ensure_wallet_tx(&mut tx, req.owner_id.as_str(), req.timestamp_secs).await?;

            let wallet_row = sqlx::query(
                "SELECT balance_centi, delinquent FROM credit_wallets WHERE owner_id = $1 FOR UPDATE",
            )
            .bind(req.owner_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg lock wallet: {e}"),
            })?;

            let balance = wallet_row.try_get::<i64, _>("balance_centi").map_err(|e| {
                BillingError::InternalError {
                    reason: format!("balance col: {e}"),
                }
            })? as u64;
            let delinquent: bool =
                wallet_row
                    .try_get("delinquent")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("delinquent col: {e}"),
                    })?;

            if delinquent || balance < required {
                return Err(BillingError::InsufficientCredits {
                    required,
                    available: balance,
                });
            }

            let mut daily_rem = None;
            let mut table_rem = None;
            if req.launched_by != req.owner_id {
                let club_key = req
                    .club_id
                    .as_ref()
                    .map(|c| c.as_str().to_owned())
                    .unwrap_or_default();
                if let Some(cap_row) = sqlx::query(
                    "SELECT daily_cap_centi, per_table_cap_centi FROM manager_spend_caps
                     WHERE club_id = $1 AND manager_id = $2",
                )
                .bind(&club_key)
                .bind(req.launched_by.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg manager caps: {e}"),
                })? {
                    let daily_cap: Option<i64> = cap_row.try_get("daily_cap_centi").ok().flatten();
                    let per_table_cap: Option<i64> =
                        cap_row.try_get("per_table_cap_centi").ok().flatten();

                    if let Some(dcap) = daily_cap {
                        let day_bucket = day_index_from_secs(req.timestamp_secs) as i64;
                        let spent: i64 = sqlx::query_scalar(
                            "SELECT COALESCE((SELECT spent_centi FROM manager_spend_usage
                             WHERE club_id = $1 AND manager_id = $2 AND day_bucket = $3), 0)",
                        )
                        .bind(&club_key)
                        .bind(req.launched_by.as_str())
                        .bind(day_bucket)
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap_or(0);
                        if (spent as u64) + tick_cost > dcap as u64 {
                            return Err(BillingError::ManagerDailyCapExceeded {
                                manager_id: req.launched_by,
                                cap: dcap as u64,
                                spent: spent as u64,
                                required: tick_cost,
                            });
                        }
                        daily_rem = Some((dcap as u64).saturating_sub(spent as u64));
                    }
                    if let Some(tcap) = per_table_cap {
                        if tick_cost > tcap as u64 {
                            return Err(BillingError::ManagerPerTableCapExceeded {
                                manager_id: req.launched_by,
                                table_id: req.table_id,
                                cap: tcap as u64,
                                spent: 0,
                                required: tick_cost,
                            });
                        }
                        table_rem = Some(tcap as u64);
                    }
                }
            }

            sqlx::query(
                "INSERT INTO billing_tables (table_id, owner_id, launched_by, club_id, tier, region, status, created_at_secs)
                 VALUES ($1, $2, $3, $4, $5, $6, 'PendingFirstHand', $7)
                 ON CONFLICT (table_id) DO NOTHING",
            )
            .bind(req.table_id.as_str())
            .bind(req.owner_id.as_str())
            .bind(req.launched_by.as_str())
            .bind(req.club_id.as_ref().map(|c| c.as_str()))
            .bind(tier_str(req.tier))
            .bind(req.region.as_ref().map(|r| r.as_str()))
            .bind(req.timestamp_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg register billing table: {e}"),
            })?;

            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;

            Ok(BillingApproval {
                table_id: req.table_id,
                owner_id: req.owner_id,
                tier: req.tier,
                tick_cost,
                owner_balance: balance,
                manager_daily_remaining: daily_rem,
                manager_table_remaining: table_rem,
            })
        })
    }

    fn charge_tick(
        &self,
        req: ChargeTickRequest,
    ) -> BoxFuture<'_, Result<TickOutcome, BillingError>> {
        Box::pin(async move {
            let cost = req.tier.tick_cost();
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg begin: {e}"),
                })?;

            // Idempotency check on (table_id, tick_index)
            if let Some(existing) = sqlx::query(
                "SELECT charged_centi FROM billing_tick_charges WHERE table_id = $1 AND tick_index = $2",
            )
            .bind(req.table_id.as_str())
            .bind(req.tick_index as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg tick replay check: {e}"),
            })? {
                let charged = existing
                    .try_get::<i64, _>("charged_centi")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("charged_centi col: {e}"),
                    })? as u64;
                tx.commit()
                    .await
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("pg commit: {e}"),
                    })?;
                let runway = Self::compute_runway_internal(&self.pool, &req.owner_id).await?;
                return Ok(TickOutcome::Charged {
                    table_id: req.table_id,
                    tick_index: req.tick_index,
                    amount_charged: charged,
                    remaining_balance: runway.balance,
                    idempotent_replay: true,
                    runway,
                    newly_emitted_warning: None,
                });
            }

            Self::ensure_wallet_tx(&mut tx, req.owner_id.as_str(), req.timestamp_secs).await?;

            // Lock owner wallet row
            let bal_row = sqlx::query(
                "SELECT balance_centi, delinquent FROM credit_wallets WHERE owner_id = $1 FOR UPDATE",
            )
            .bind(req.owner_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg lock wallet: {e}"),
            })?;
            let current_bal = bal_row.try_get::<i64, _>("balance_centi").map_err(|e| {
                BillingError::InternalError {
                    reason: format!("balance_centi col: {e}"),
                }
            })? as u64;
            let delinquent = bal_row.try_get::<bool, _>("delinquent").map_err(|e| {
                BillingError::InternalError {
                    reason: format!("delinquent col: {e}"),
                }
            })?;

            if delinquent || current_bal < cost {
                sqlx::query(
                    "UPDATE billing_tables SET status = 'PausedZeroBalance', paused_at_secs = $2
                     WHERE table_id = $1",
                )
                .bind(req.table_id.as_str())
                .bind(req.timestamp_secs as i64)
                .execute(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg pause zero balance: {e}"),
                })?;
                tx.commit().await.map_err(|e| BillingError::InternalError {
                    reason: format!("pg commit: {e}"),
                })?;
                return Ok(TickOutcome::BalanceExhausted {
                    table_id: req.table_id.clone(),
                    tick_index: req.tick_index,
                    required: cost,
                    remaining_balance: current_bal,
                    pause_marker: TablePauseMarker {
                        table_id: req.table_id,
                        reason: PauseReason::HostingCreditsDepleted,
                        grace_window_ms: Some(ZERO_BALANCE_GRACE_WINDOW_MS),
                        paused_at_secs: req.timestamp_secs,
                    },
                });
            }

            // Check & update Manager caps if launched by a Manager
            if req.launched_by != req.owner_id {
                let club_key = req
                    .club_id
                    .as_ref()
                    .map(|c| c.as_str().to_owned())
                    .unwrap_or_default();
                if let Some(cap_row) = sqlx::query(
                    "SELECT daily_cap_centi, per_table_cap_centi FROM manager_spend_caps
                     WHERE club_id = $1 AND manager_id = $2",
                )
                .bind(&club_key)
                .bind(req.launched_by.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg manager caps: {e}"),
                })? {
                    let daily_cap: Option<i64> = cap_row.try_get("daily_cap_centi").ok().flatten();
                    let per_table_cap: Option<i64> =
                        cap_row.try_get("per_table_cap_centi").ok().flatten();

                    if let Some(tcap) = per_table_cap {
                        let table_spent: i64 = sqlx::query_scalar(
                            "SELECT COALESCE(SUM(charged_centi), 0) FROM billing_tick_charges
                             WHERE table_id = $1 AND launched_by = $2",
                        )
                        .bind(req.table_id.as_str())
                        .bind(req.launched_by.as_str())
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap_or(0);
                        if (table_spent as u64) + cost > tcap as u64 {
                            tx.commit().await.ok();
                            return Ok(TickOutcome::ManagerCapExceeded {
                                table_id: req.table_id.clone(),
                                tick_index: req.tick_index,
                                kind: ManagerCapKind::PerTable,
                                cap: tcap as u64,
                                spent: table_spent as u64,
                                required: cost,
                                pause_marker: TablePauseMarker {
                                    table_id: req.table_id,
                                    reason: PauseReason::ManagerSpendCapReached {
                                        kind: ManagerCapKind::PerTable,
                                    },
                                    grace_window_ms: None,
                                    paused_at_secs: req.timestamp_secs,
                                },
                            });
                        }
                    }

                    if let Some(dcap) = daily_cap {
                        let day_bucket = day_index_from_secs(req.timestamp_secs) as i64;
                        let daily_spent: i64 = sqlx::query_scalar(
                            "SELECT COALESCE((SELECT spent_centi FROM manager_spend_usage
                             WHERE club_id = $1 AND manager_id = $2 AND day_bucket = $3), 0)",
                        )
                        .bind(&club_key)
                        .bind(req.launched_by.as_str())
                        .bind(day_bucket)
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap_or(0);
                        if (daily_spent as u64) + cost > dcap as u64 {
                            tx.commit().await.ok();
                            return Ok(TickOutcome::ManagerCapExceeded {
                                table_id: req.table_id.clone(),
                                tick_index: req.tick_index,
                                kind: ManagerCapKind::Daily,
                                cap: dcap as u64,
                                spent: daily_spent as u64,
                                required: cost,
                                pause_marker: TablePauseMarker {
                                    table_id: req.table_id,
                                    reason: PauseReason::ManagerSpendCapReached {
                                        kind: ManagerCapKind::Daily,
                                    },
                                    grace_window_ms: None,
                                    paused_at_secs: req.timestamp_secs,
                                },
                            });
                        }
                        sqlx::query(
                            "INSERT INTO manager_spend_usage (club_id, manager_id, day_bucket, spent_centi)
                             VALUES ($1, $2, $3, $4)
                             ON CONFLICT (club_id, manager_id, day_bucket)
                             DO UPDATE SET spent_centi = manager_spend_usage.spent_centi + $4",
                        )
                        .bind(&club_key)
                        .bind(req.launched_by.as_str())
                        .bind(day_bucket)
                        .bind(cost as i64)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| BillingError::InternalError {
                            reason: format!("pg update daily usage: {e}"),
                        })?;
                    }
                }
            }

            let new_bal = current_bal - cost;
            sqlx::query(
                "UPDATE credit_wallets SET balance_centi = $2, updated_at_secs = $3 WHERE owner_id = $1",
            )
            .bind(req.owner_id.as_str())
            .bind(new_bal as i64)
            .bind(req.timestamp_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg debit wallet: {e}"),
            })?;

            sqlx::query(
                "INSERT INTO billing_tick_charges
                 (table_id, tick_index, owner_id, launched_by, club_id, charged_centi, charged_at_secs)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(req.table_id.as_str())
            .bind(req.tick_index as i64)
            .bind(req.owner_id.as_str())
            .bind(req.launched_by.as_str())
            .bind(req.club_id.as_ref().map(|c| c.as_str()))
            .bind(cost as i64)
            .bind(req.timestamp_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert tick charge: {e}"),
            })?;

            let idem_key = format!("tick:{}:{}", req.table_id.as_str(), req.tick_index);
            sqlx::query(
                "INSERT INTO credit_ledger_entries
                 (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
                 VALUES ($1, $2, $3, '15-min table runtime tick', $4, $5)",
            )
            .bind(req.owner_id.as_str())
            .bind(-(cost as i64))
            .bind(new_bal as i64)
            .bind(idem_key)
            .bind(req.timestamp_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert ledger entry: {e}"),
            })?;

            sqlx::query(
                "UPDATE billing_tables
                 SET status = 'Active', paused_at_secs = NULL
                 WHERE table_id = $1 AND status NOT IN ('Active', 'Closed')",
            )
            .bind(req.table_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg restore active table status: {e}"),
            })?;

            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;

            let runway = Self::compute_runway_internal(&self.pool, &req.owner_id).await?;
            let warning_opt = if runway.warning != RunwayWarning::None {
                Some(runway.warning)
            } else {
                None
            };

            Ok(TickOutcome::Charged {
                table_id: req.table_id,
                tick_index: req.tick_index,
                amount_charged: cost,
                remaining_balance: new_bal,
                idempotent_replay: false,
                runway,
                newly_emitted_warning: warning_opt,
            })
        })
    }

    fn check_runway(
        &self,
        owner_id: UserId,
    ) -> BoxFuture<'_, Result<RunwayEstimate, BillingError>> {
        Box::pin(async move { Self::compute_runway_internal(&self.pool, &owner_id).await })
    }

    fn grant_credits_from_receipt(
        &self,
        receipt: VerifiedReceipt,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>> {
        Box::pin(async move {
            let outcome = self.apply_verified_receipt_tx(receipt, None).await?;
            Ok(outcome.new_balance)
        })
    }

    fn verify_and_grant_receipt(
        &self,
        raw: RawReceipt,
    ) -> BoxFuture<'_, Result<ReceiptGrantOutcome, BillingError>> {
        Box::pin(async move {
            let token_hash = Some(compute_token_hash_hex(&raw.payload_token));
            let verified = self.verifier.verify_receipt(raw).await?;
            self.apply_verified_receipt_tx(verified, token_hash).await
        })
    }

    fn grant_starter_credits(
        &self,
        owner_id: UserId,
        timestamp_secs: u64,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>> {
        Box::pin(async move {
            if owner_id.as_str().trim().is_empty() {
                return Err(BillingError::InvalidInput {
                    reason: "owner_id must be non-empty".to_owned(),
                });
            }

            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg begin: {e}"),
                })?;
            Self::ensure_wallet_tx(&mut tx, owner_id.as_str(), timestamp_secs).await?;

            let res = sqlx::query(
                "UPDATE credit_wallets
                 SET starter_granted = TRUE, balance_centi = balance_centi + $2, updated_at_secs = $3
                 WHERE owner_id = $1 AND starter_granted = FALSE
                 RETURNING balance_centi",
            )
            .bind(owner_id.as_str())
            .bind(STARTER_GRANT_CENTI_CREDITS as i64)
            .bind(timestamp_secs as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg starter grant: {e}"),
            })?;

            let Some(row) = res else {
                return Err(BillingError::StarterGrantAlreadyClaimed { owner_id });
            };
            let new_bal = row.try_get::<i64, _>("balance_centi").map_err(|e| {
                BillingError::InternalError {
                    reason: format!("balance_centi col: {e}"),
                }
            })?;

            let external_tx_id = format!("starter-grant-{}", owner_id.as_str());
            sqlx::query(
                "INSERT INTO iap_receipts
                 (provider, external_tx_id, owner_id, amount_centi, product_sku, status, created_at_secs)
                 VALUES ('StarterGrant', $1, $2, $3, 'starter_grant_4', 'Granted', $4)
                 ON CONFLICT (provider, external_tx_id) DO NOTHING",
            )
            .bind(&external_tx_id)
            .bind(owner_id.as_str())
            .bind(STARTER_GRANT_CENTI_CREDITS as i64)
            .bind(timestamp_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert starter receipt: {e}"),
            })?;

            let idem_key = format!("starter:{}", owner_id.as_str());
            sqlx::query(
                "INSERT INTO credit_ledger_entries
                 (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
                 VALUES ($1, $2, $3, 'Starter credit grant', $4, $5)
                 ON CONFLICT (idempotency_key) DO NOTHING",
            )
            .bind(owner_id.as_str())
            .bind(STARTER_GRANT_CENTI_CREDITS as i64)
            .bind(new_bal)
            .bind(idem_key)
            .bind(timestamp_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert starter ledger: {e}"),
            })?;

            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;
            Ok(new_bal as u64)
        })
    }

    fn set_manager_spend_cap(
        &self,
        config: ManagerSpendCapConfig,
    ) -> BoxFuture<'_, Result<(), BillingError>> {
        Box::pin(async move {
            let club_key = config
                .club_id
                .as_ref()
                .map(|c| c.as_str().to_owned())
                .unwrap_or_default();
            sqlx::query(
                "INSERT INTO manager_spend_caps (club_id, manager_id, daily_cap_centi, per_table_cap_centi)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (club_id, manager_id)
                 DO UPDATE SET daily_cap_centi = $3, per_table_cap_centi = $4",
            )
            .bind(club_key)
            .bind(config.manager_id.as_str())
            .bind(config.daily_cap.map(|v| v as i64))
            .bind(config.per_table_cap.map(|v| v as i64))
            .execute(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg set manager cap: {e}"),
            })?;
            Ok(())
        })
    }

    fn activate_table_billing(
        &self,
        table_id: TableId,
        seated_funded_players: usize,
        first_hand_dealt: bool,
    ) -> BoxFuture<'_, Result<TableBillingStatus, BillingError>> {
        Box::pin(async move {
            if !should_start_billing(seated_funded_players, first_hand_dealt) {
                return Ok(TableBillingStatus::PendingFirstHand);
            }
            let res = sqlx::query(
                "UPDATE billing_tables SET status = 'Active', paused_at_secs = NULL
                 WHERE table_id = $1 AND status <> 'Closed'",
            )
            .bind(table_id.as_str())
            .execute(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg activate table billing: {e}"),
            })?;
            if res.rows_affected() == 0 {
                return Err(BillingError::TableNotFound { table_id });
            }
            Ok(TableBillingStatus::Active)
        })
    }

    fn evaluate_idle_timeout(
        &self,
        table_id: TableId,
        active_players: usize,
        idle_duration_secs: u64,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<Option<TablePauseMarker>, BillingError>> {
        Box::pin(async move {
            if active_players >= 2 || idle_duration_secs < IDLE_AUTO_PAUSE_SECS {
                return Ok(None);
            }
            sqlx::query(
                "UPDATE billing_tables SET status = 'PausedIdle', paused_at_secs = $2
                 WHERE table_id = $1 AND status = 'Active'",
            )
            .bind(table_id.as_str())
            .bind(now_secs as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg idle pause: {e}"),
            })?;

            Ok(Some(TablePauseMarker {
                table_id,
                reason: PauseReason::IdleInsufficientPlayers,
                grace_window_ms: None,
                paused_at_secs: now_secs,
            }))
        })
    }

    fn resume_table_after_topup(
        &self,
        table_id: TableId,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<TableBillingStatus, BillingError>> {
        Box::pin(async move {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg begin: {e}"),
                })?;

            let row = sqlx::query(
                "SELECT status, owner_id, tier, paused_at_secs
                 FROM billing_tables
                 WHERE table_id = $1
                 FOR UPDATE",
            )
            .bind(table_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg fetch resume table: {e}"),
            })?
            .ok_or_else(|| BillingError::TableNotFound {
                table_id: table_id.clone(),
            })?;

            let status: String =
                row.try_get("status")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("status col: {e}"),
                    })?;
            let owner_id: String =
                row.try_get("owner_id")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("owner_id col: {e}"),
                    })?;
            let tier_s: String = row
                .try_get("tier")
                .map_err(|e| BillingError::InternalError {
                    reason: format!("tier col: {e}"),
                })?;
            let paused_at: Option<i64> = row.try_get("paused_at_secs").ok().flatten();

            match status.as_str() {
                "Closed" => {
                    return Err(BillingError::InvalidInput {
                        reason: format!("cannot resume closed table {table_id}"),
                    });
                }
                "Active" => {
                    tx.commit().await.map_err(|e| BillingError::InternalError {
                        reason: format!("pg commit: {e}"),
                    })?;
                    return Ok(TableBillingStatus::Active);
                }
                "PendingFirstHand" => {
                    tx.commit().await.map_err(|e| BillingError::InternalError {
                        reason: format!("pg commit: {e}"),
                    })?;
                    return Ok(TableBillingStatus::PendingFirstHand);
                }
                "PausedIdle" => {}
                "PausedZeroBalance" => {
                    if let Some(p_secs) = paused_at {
                        let elapsed_ms =
                            now_secs.saturating_sub(p_secs as u64).saturating_mul(1_000);
                        if elapsed_ms > ZERO_BALANCE_GRACE_WINDOW_MS {
                            return Err(BillingError::GraceWindowExpired {
                                table_id,
                                elapsed_ms,
                                grace_window_ms: ZERO_BALANCE_GRACE_WINDOW_MS,
                            });
                        }
                    }
                }
                other => {
                    return Err(BillingError::InternalError {
                        reason: format!("unknown billing_tables status '{other}'"),
                    });
                }
            }

            let tier = if tier_s == "Pro" {
                TableTier::Pro
            } else {
                TableTier::Standard
            };
            let required = tier.tick_cost();
            let wallet_row = sqlx::query(
                "SELECT balance_centi, delinquent FROM credit_wallets WHERE owner_id = $1 FOR UPDATE",
            )
            .bind(&owner_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg wallet balance for resume: {e}"),
            })?;
            let (bal, delinquent) = match wallet_row {
                Some(r) => (
                    r.try_get::<i64, _>("balance_centi").map_err(|e| {
                        BillingError::InternalError {
                            reason: format!("balance_centi col: {e}"),
                        }
                    })? as u64,
                    r.try_get::<bool, _>("delinquent").map_err(|e| {
                        BillingError::InternalError {
                            reason: format!("delinquent col: {e}"),
                        }
                    })?,
                ),
                None => (0, false),
            };
            if delinquent || bal < required {
                return Err(BillingError::InsufficientCredits {
                    required,
                    available: bal,
                });
            }

            sqlx::query(
                "UPDATE billing_tables
                 SET status = 'Active', paused_at_secs = NULL
                 WHERE table_id = $1",
            )
            .bind(table_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg resume table: {e}"),
            })?;

            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;
            Ok(TableBillingStatus::Active)
        })
    }

    fn close_table_billing(&self, table_id: TableId) -> BoxFuture<'_, Result<(), BillingError>> {
        Box::pin(async move {
            sqlx::query("UPDATE billing_tables SET status = 'Closed' WHERE table_id = $1")
                .bind(table_id.as_str())
                .execute(&self.pool)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg close table billing: {e}"),
                })?;
            Ok(())
        })
    }

    fn get_wallet(
        &self,
        owner_id: UserId,
    ) -> BoxFuture<'_, Result<OwnerWalletSnapshot, BillingError>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT balance_centi, starter_granted, delinquent FROM credit_wallets WHERE owner_id = $1",
            )
            .bind(owner_id.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg get wallet: {e}"),
            })?;

            let (balance, starter, delinquent) = match row {
                Some(r) => (
                    r.try_get::<i64, _>("balance_centi").unwrap_or(0) as u64,
                    r.try_get::<bool, _>("starter_granted").unwrap_or(false),
                    r.try_get::<bool, _>("delinquent").unwrap_or(false),
                ),
                None => (0, false, false),
            };

            let active_rows = sqlx::query(
                "SELECT table_id FROM billing_tables WHERE owner_id = $1 AND status = 'Active'",
            )
            .bind(owner_id.as_str())
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default();

            let active_tables = active_rows
                .into_iter()
                .filter_map(|r| r.try_get::<String, _>("table_id").ok())
                .map(TableId::new)
                .collect();

            Ok(OwnerWalletSnapshot {
                owner_id,
                balance,
                starter_grant_claimed: starter,
                delinquent,
                active_tables,
            })
        })
    }

    fn create_promo_code(&self, promo: PromoCodeConfig) -> BoxFuture<'_, Result<(), BillingError>> {
        Box::pin(async move {
            let code = normalize_and_validate_promo_code(&promo.code)?;
            if promo.amount_centi == 0 {
                return Err(BillingError::InvalidInput {
                    reason: "promo amount_centi must be greater than zero".to_owned(),
                });
            }
            if promo.max_redemptions == Some(0) {
                return Err(BillingError::InvalidInput {
                    reason: "promo max_redemptions must be greater than zero".to_owned(),
                });
            }

            sqlx::query(
                "INSERT INTO promo_codes
                 (code, amount_centi, max_redemptions, redemption_count, expires_at_secs, active, description, created_at_secs)
                 VALUES ($1, $2, $3, 0, $4, $5, $6, $7)
                 ON CONFLICT (code) DO UPDATE SET
                     amount_centi = $2,
                     max_redemptions = $3,
                     expires_at_secs = $4,
                     active = $5,
                     description = $6",
            )
            .bind(&code)
            .bind(promo.amount_centi as i64)
            .bind(promo.max_redemptions.map(|m| m as i32))
            .bind(promo.expires_at_secs.map(|e| e as i64))
            .bind(promo.active)
            .bind(&promo.description)
            .bind(promo.created_at_secs as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg create promo code: {e}"),
            })?;

            Ok(())
        })
    }

    fn redeem_promo_code(
        &self,
        owner_id: UserId,
        code: String,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<PromoRedeemOutcome, BillingError>> {
        Box::pin(async move {
            if owner_id.as_str().trim().is_empty() {
                return Err(BillingError::InvalidInput {
                    reason: "owner_id must be non-empty".to_owned(),
                });
            }
            let code = normalize_and_validate_promo_code(&code)?;

            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg begin: {e}"),
                })?;

            // 1. Lock promo_codes row
            let promo_row = sqlx::query(
                "SELECT code, amount_centi, max_redemptions, redemption_count, expires_at_secs, active
                 FROM promo_codes
                 WHERE code = $1
                 FOR UPDATE",
            )
            .bind(&code)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg lock promo code: {e}"),
            })?
            .ok_or_else(|| BillingError::PromoCodeNotFound { code: code.clone() })?;

            let amount_centi = promo_row.try_get::<i64, _>("amount_centi").map_err(|e| {
                BillingError::InternalError {
                    reason: format!("amount_centi col: {e}"),
                }
            })?;
            let max_redemptions: Option<i32> = promo_row.try_get("max_redemptions").ok().flatten();
            let redemption_count =
                promo_row
                    .try_get::<i32, _>("redemption_count")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("redemption_count col: {e}"),
                    })?;
            let expires_at_secs: Option<i64> = promo_row.try_get("expires_at_secs").ok().flatten();
            let active = promo_row.try_get::<bool, _>("active").map_err(|e| {
                BillingError::InternalError {
                    reason: format!("active col: {e}"),
                }
            })?;

            if !active {
                return Err(BillingError::PromoCodeInvalid {
                    code,
                    reason: "promo code is inactive".to_owned(),
                });
            }
            if expires_at_secs.is_some_and(|exp| exp <= 0 || now_secs >= exp as u64) {
                return Err(BillingError::PromoCodeExpired { code });
            }
            if max_redemptions.is_some_and(|max| redemption_count >= max) {
                return Err(BillingError::PromoCodeExhausted { code });
            }

            // 2. Ensure credit_wallets row exists before FK-constrained promo_redemptions insert
            Self::ensure_wallet_tx(&mut tx, owner_id.as_str(), now_secs).await?;

            // 3. Insert redemption row (before modifying redemption_count or wallet)
            let inserted = sqlx::query(
                "INSERT INTO promo_redemptions (code, owner_id, amount_centi, redeemed_at_secs)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (code, owner_id) DO NOTHING",
            )
            .bind(&code)
            .bind(owner_id.as_str())
            .bind(amount_centi)
            .bind(now_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert promo redemption: {e}"),
            })?;

            if inserted.rows_affected() == 0 {
                return Err(BillingError::PromoAlreadyRedeemed { code, owner_id });
            }

            // 4. Lock wallet row and credit balance
            let _current_bal: i64 = sqlx::query_scalar(
                "SELECT balance_centi FROM credit_wallets WHERE owner_id = $1 FOR UPDATE",
            )
            .bind(owner_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg lock wallet for promo: {e}"),
            })?;

            let new_bal: i64 = sqlx::query_scalar(
                "UPDATE credit_wallets
                 SET balance_centi = balance_centi + $2, updated_at_secs = $3
                 WHERE owner_id = $1
                 RETURNING balance_centi",
            )
            .bind(owner_id.as_str())
            .bind(amount_centi)
            .bind(now_secs as i64)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg credit wallet promo: {e}"),
            })?;

            // 5. Increment promo redemption count
            sqlx::query(
                "UPDATE promo_codes SET redemption_count = redemption_count + 1 WHERE code = $1",
            )
            .bind(&code)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg increment promo count: {e}"),
            })?;

            // 6. Record ledger entry
            let idem_key = format!("promo:{code}:{}", owner_id.as_str());
            let reason = format!("Promo code redeemed: {code}");
            sqlx::query(
                "INSERT INTO credit_ledger_entries
                 (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (idempotency_key) DO NOTHING",
            )
            .bind(owner_id.as_str())
            .bind(amount_centi)
            .bind(new_bal)
            .bind(reason)
            .bind(idem_key)
            .bind(now_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert promo ledger: {e}"),
            })?;

            // 7. Commit
            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;

            Ok(PromoRedeemOutcome {
                code,
                credited_amount: amount_centi as u64,
                new_balance: new_bal as u64,
            })
        })
    }

    fn list_credit_history(
        &self,
        query: CreditHistoryQuery,
    ) -> BoxFuture<'_, Result<CreditHistoryPage, BillingError>> {
        Box::pin(async move {
            if query.owner_id.as_str().trim().is_empty() {
                return Err(BillingError::InvalidInput {
                    reason: "owner_id must be non-empty".to_owned(),
                });
            }
            let limit = if query.limit == 0 {
                30
            } else {
                query.limit.min(100)
            };

            let balance: i64 = sqlx::query_scalar(
                "SELECT COALESCE((SELECT balance_centi FROM credit_wallets WHERE owner_id = $1), 0)",
            )
            .bind(query.owner_id.as_str())
            .fetch_one(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg wallet balance for history: {e}"),
            })?;

            let filter_sql = match query.filter {
                CreditLedgerFilter::All => "TRUE",
                CreditLedgerFilter::CreditsOnly => "delta_centi > 0",
                CreditLedgerFilter::ChargesOnly => "delta_centi < 0",
                CreditLedgerFilter::Kind(CreditLedgerKind::StarterGrant) => {
                    "idempotency_key LIKE 'starter:%'"
                }
                CreditLedgerFilter::Kind(CreditLedgerKind::PackPurchase) => {
                    "idempotency_key LIKE 'receipt:%'"
                }
                CreditLedgerFilter::Kind(CreditLedgerKind::PromoRedemption) => {
                    "idempotency_key LIKE 'promo:%'"
                }
                CreditLedgerFilter::Kind(CreditLedgerKind::TableTick) => {
                    "idempotency_key LIKE 'tick:%'"
                }
                CreditLedgerFilter::Kind(CreditLedgerKind::RefundReversal) => {
                    "idempotency_key LIKE 'reversal:%'"
                }
                CreditLedgerFilter::Kind(CreditLedgerKind::Other) => {
                    "(idempotency_key NOT LIKE 'starter:%'
                      AND idempotency_key NOT LIKE 'receipt:%'
                      AND idempotency_key NOT LIKE 'promo:%'
                      AND idempotency_key NOT LIKE 'tick:%'
                      AND idempotency_key NOT LIKE 'reversal:%')"
                }
            };

            let sql = format!(
                "SELECT entry_id, owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs
                 FROM credit_ledger_entries
                 WHERE owner_id = $1
                   AND ($2::BIGINT IS NULL OR entry_id < $2)
                   AND {filter_sql}
                 ORDER BY entry_id DESC
                 LIMIT $3"
            );

            let rows = sqlx::query(&sql)
                .bind(query.owner_id.as_str())
                .bind(query.before_entry_id.map(|id| id as i64))
                .bind((limit + 1) as i64)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg list credit history: {e}"),
                })?;

            let mut entries = Vec::with_capacity(rows.len());
            for row in rows {
                let entry_id =
                    row.try_get::<i64, _>("entry_id")
                        .map_err(|e| BillingError::InternalError {
                            reason: format!("entry_id col: {e}"),
                        })? as u64;
                let owner = row.try_get::<String, _>("owner_id").map_err(|e| {
                    BillingError::InternalError {
                        reason: format!("owner_id col: {e}"),
                    }
                })?;
                let delta_centi = row.try_get::<i64, _>("delta_centi").map_err(|e| {
                    BillingError::InternalError {
                        reason: format!("delta_centi col: {e}"),
                    }
                })?;
                let balance_after_centi =
                    row.try_get::<i64, _>("balance_after_centi").map_err(|e| {
                        BillingError::InternalError {
                            reason: format!("balance_after_centi col: {e}"),
                        }
                    })? as u64;
                let reason = row.try_get::<String, _>("reason").map_err(|e| {
                    BillingError::InternalError {
                        reason: format!("reason col: {e}"),
                    }
                })?;
                let idempotency_key = row.try_get::<String, _>("idempotency_key").map_err(|e| {
                    BillingError::InternalError {
                        reason: format!("idempotency_key col: {e}"),
                    }
                })?;
                let created_at_secs = row.try_get::<i64, _>("created_at_secs").map_err(|e| {
                    BillingError::InternalError {
                        reason: format!("created_at_secs col: {e}"),
                    }
                })? as u64;

                let kind = CreditLedgerKind::from_idempotency_key(&idempotency_key);
                let table_id = if kind == CreditLedgerKind::TableTick {
                    extract_table_id_from_idempotency_key(&idempotency_key)
                } else {
                    None
                };

                entries.push(CreditLedgerEntry {
                    entry_id,
                    owner_id: UserId::new(owner),
                    delta_centi,
                    balance_after_centi,
                    kind,
                    reason,
                    table_id,
                    created_at_secs,
                });
            }

            let has_more = entries.len() > limit;
            if has_more {
                entries.truncate(limit);
            }
            let next_cursor = if has_more {
                entries.last().map(|entry| entry.entry_id)
            } else {
                None
            };

            Ok(CreditHistoryPage {
                owner_id: query.owner_id,
                balance: balance as u64,
                entries,
                next_cursor,
                has_more,
            })
        })
    }

    fn revoke_receipt(
        &self,
        req: RevokeReceiptRequest,
    ) -> BoxFuture<'_, Result<RevokeReceiptOutcome, BillingError>> {
        Box::pin(async move {
            let ext_tx_id = req
                .external_tx_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let tok_hash = req
                .token_hash
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase);
            if ext_tx_id.is_none() && tok_hash.is_none() {
                return Err(BillingError::InvalidInput {
                    reason: "external_tx_id or token_hash must be non-empty".to_owned(),
                });
            }

            let prov = provider_str(req.provider);
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg begin: {e}"),
                })?;

            let mut matched_row = if let Some(ref tx_id) = ext_tx_id {
                sqlx::query(
                    "SELECT external_tx_id, owner_id, amount_centi, status
                     FROM iap_receipts
                     WHERE provider = $1 AND external_tx_id = $2
                     FOR UPDATE",
                )
                .bind(prov)
                .bind(tx_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg lock receipt by external_tx_id: {e}"),
                })?
            } else {
                None
            };

            if matched_row.is_none() {
                if let Some(ref th) = tok_hash {
                    matched_row = sqlx::query(
                        "SELECT external_tx_id, owner_id, amount_centi, status
                         FROM iap_receipts
                         WHERE provider = $1 AND token_hash = $2
                         FOR UPDATE",
                    )
                    .bind(prov)
                    .bind(th)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("pg lock receipt by token_hash: {e}"),
                    })?;
                }
            }

            let Some(receipt_row) = matched_row else {
                tx.commit().await.map_err(|e| BillingError::InternalError {
                    reason: format!("pg commit: {e}"),
                })?;
                return Ok(RevokeReceiptOutcome::NotFound);
            };

            let canonical_tx_id: String =
                receipt_row
                    .try_get("external_tx_id")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("external_tx_id col: {e}"),
                    })?;
            let owner_id_str: String =
                receipt_row
                    .try_get("owner_id")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("owner_id col: {e}"),
                    })?;
            let amount_centi = receipt_row.try_get::<i64, _>("amount_centi").map_err(|e| {
                BillingError::InternalError {
                    reason: format!("amount_centi col: {e}"),
                }
            })? as u64;
            let status: String =
                receipt_row
                    .try_get("status")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("status col: {e}"),
                    })?;

            let wallet_row = sqlx::query(
                "SELECT balance_centi, delinquent FROM credit_wallets WHERE owner_id = $1 FOR UPDATE",
            )
            .bind(&owner_id_str)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg lock wallet for revoke: {e}"),
            })?;
            let old_balance = wallet_row.try_get::<i64, _>("balance_centi").map_err(|e| {
                BillingError::InternalError {
                    reason: format!("balance_centi col: {e}"),
                }
            })? as u64;
            let old_delinquent: bool =
                wallet_row
                    .try_get("delinquent")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("delinquent col: {e}"),
                    })?;

            if status == "Revoked" {
                tx.commit().await.map_err(|e| BillingError::InternalError {
                    reason: format!("pg commit: {e}"),
                })?;
                return Ok(RevokeReceiptOutcome::AlreadyRevoked {
                    owner_id: UserId::new(owner_id_str),
                    external_tx_id: canonical_tx_id,
                    current_balance: old_balance,
                    delinquent: old_delinquent,
                });
            }

            sqlx::query(
                "UPDATE iap_receipts SET status = 'Revoked' WHERE provider = $1 AND external_tx_id = $2",
            )
            .bind(prov)
            .bind(&canonical_tx_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg mark receipt revoked: {e}"),
            })?;

            let deducted = old_balance.min(amount_centi);
            let new_balance = old_balance - deducted;
            let became_delinquent = old_balance < amount_centi;

            let updated_delinquent: bool = sqlx::query_scalar(
                "UPDATE credit_wallets
                 SET balance_centi = $2, delinquent = delinquent OR $3, updated_at_secs = $4
                 WHERE owner_id = $1
                 RETURNING delinquent",
            )
            .bind(&owner_id_str)
            .bind(new_balance as i64)
            .bind(became_delinquent)
            .bind(req.revoked_at_secs as i64)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg update wallet revoke: {e}"),
            })?;

            let idem_key = format!("reversal:{prov}:{canonical_tx_id}");
            let reason = if req.reason.trim().is_empty() {
                "IAP refund/revocation".to_owned()
            } else {
                req.reason
            };
            let delta_centi = -(i64::try_from(amount_centi).unwrap_or(i64::MAX));
            sqlx::query(
                "INSERT INTO credit_ledger_entries
                 (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (idempotency_key) DO NOTHING",
            )
            .bind(&owner_id_str)
            .bind(delta_centi)
            .bind(new_balance as i64)
            .bind(reason)
            .bind(idem_key)
            .bind(req.revoked_at_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert reversal ledger: {e}"),
            })?;

            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;

            Ok(RevokeReceiptOutcome::Revoked {
                owner_id: UserId::new(owner_id_str),
                external_tx_id: canonical_tx_id,
                reversed_centi: amount_centi,
                deducted_centi: deducted,
                new_balance,
                delinquent: updated_delinquent,
            })
        })
    }

    fn debit_credits(
        &self,
        owner_id: UserId,
        amount: CentiCredits,
        reason: String,
        idempotency_key: String,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<(CentiCredits, bool), BillingError>> {
        Box::pin(async move {
            if owner_id.as_str().trim().is_empty() {
                return Err(BillingError::InvalidInput {
                    reason: "owner_id must be non-empty".to_owned(),
                });
            }
            if idempotency_key.trim().is_empty() {
                return Err(BillingError::InvalidInput {
                    reason: "idempotency_key must be non-empty".to_owned(),
                });
            }
            let amount_i64 = i64::try_from(amount).map_err(|_| BillingError::InvalidInput {
                reason: "debit amount overflows i64".to_owned(),
            })?;

            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg begin: {e}"),
                })?;

            Self::ensure_wallet_tx(&mut tx, owner_id.as_str(), now_secs).await?;

            // Lock wallet row before checking idempotency so concurrent retries serialize cleanly.
            let wallet_row = sqlx::query(
                "SELECT balance_centi, delinquent FROM credit_wallets WHERE owner_id = $1 FOR UPDATE",
            )
            .bind(owner_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg lock wallet for debit: {e}"),
            })?;
            let current_bal = wallet_row
                .try_get::<i64, _>("balance_centi")
                .map_err(|e| BillingError::InternalError {
                    reason: format!("balance_centi col: {e}"),
                })?
                .max(0) as u64;
            let delinquent: bool =
                wallet_row
                    .try_get("delinquent")
                    .map_err(|e| BillingError::InternalError {
                        reason: format!("delinquent col: {e}"),
                    })?;

            if let Some(existing_owner) = sqlx::query_scalar::<_, String>(
                "SELECT owner_id FROM credit_ledger_entries WHERE idempotency_key = $1",
            )
            .bind(&idempotency_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg debit idempotency check: {e}"),
            })? {
                if existing_owner != owner_id.as_str() {
                    return Err(BillingError::InvalidInput {
                        reason: "idempotency_key already exists for another wallet".to_owned(),
                    });
                }
                tx.commit().await.map_err(|e| BillingError::InternalError {
                    reason: format!("pg commit: {e}"),
                })?;
                return Ok((current_bal, true));
            }

            if delinquent || current_bal < amount {
                return Err(BillingError::InsufficientCredits {
                    required: amount,
                    available: current_bal,
                });
            }

            let new_balance = current_bal - amount;
            let new_bal_i64 =
                i64::try_from(new_balance).map_err(|_| BillingError::InternalError {
                    reason: "resulting balance overflows i64".to_owned(),
                })?;

            let inserted = sqlx::query(
                "INSERT INTO credit_ledger_entries
                 (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (idempotency_key) DO NOTHING",
            )
            .bind(owner_id.as_str())
            .bind(-amount_i64)
            .bind(new_bal_i64)
            .bind(&reason)
            .bind(&idempotency_key)
            .bind(now_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert debit ledger: {e}"),
            })?;

            if inserted.rows_affected() == 0 {
                let existing_owner: Option<String> = sqlx::query_scalar(
                    "SELECT owner_id FROM credit_ledger_entries WHERE idempotency_key = $1",
                )
                .bind(&idempotency_key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg debit conflict lookup: {e}"),
                })?;
                if existing_owner.as_deref() != Some(owner_id.as_str()) {
                    return Err(BillingError::InvalidInput {
                        reason: "idempotency_key already exists for another wallet".to_owned(),
                    });
                }
                tx.commit().await.map_err(|e| BillingError::InternalError {
                    reason: format!("pg commit: {e}"),
                })?;
                return Ok((current_bal, true));
            }

            sqlx::query(
                "UPDATE credit_wallets
                 SET balance_centi = $2, updated_at_secs = $3
                 WHERE owner_id = $1",
            )
            .bind(owner_id.as_str())
            .bind(new_bal_i64)
            .bind(now_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg debit wallet: {e}"),
            })?;

            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;

            Ok((new_balance, false))
        })
    }
}
