//! PostgreSQL implementation of [`poker_billing::BillingPort`].

use std::sync::Arc;

use poker_billing::{
    day_index_from_secs, should_start_billing, BillingApproval, BillingError, BillingPort,
    BoxFuture, CentiCredits, ChargeTickRequest, LaunchBillingCheck, ManagerCapKind,
    ManagerSpendCapConfig, OwnerWalletSnapshot, PauseReason, RawReceipt, ReceiptGrantOutcome,
    ReceiptProvider, ReceiptVerifier, RunwayEstimate, RunwayWarning, TableBillingStatus, TableId,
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
                "SELECT balance_centi FROM credit_wallets WHERE owner_id = $1 FOR UPDATE",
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

            if current_bal < cost {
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
                "INSERT INTO iap_receipts (provider, external_tx_id, owner_id, amount_centi, status, created_at_secs)
                 VALUES ($1, $2, $3, $4, 'Granted', $5)
                 ON CONFLICT (provider, external_tx_id) DO NOTHING",
            )
            .bind(prov)
            .bind(&receipt.external_tx_id)
            .bind(receipt.owner_id.as_str())
            .bind(receipt.centi_credits as i64)
            .bind(receipt.verified_at_secs as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg insert receipt: {e}"),
            })?;

            if inserted.rows_affected() > 0 {
                let row = sqlx::query(
                    "UPDATE credit_wallets SET balance_centi = balance_centi + $2, updated_at_secs = $3
                     WHERE owner_id = $1 RETURNING balance_centi",
                )
                .bind(receipt.owner_id.as_str())
                .bind(receipt.centi_credits as i64)
                .bind(receipt.verified_at_secs as i64)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| BillingError::InternalError {
                    reason: format!("pg credit wallet: {e}"),
                })?;
                let new_bal = row.try_get::<i64, _>("balance_centi").unwrap_or(0);
                let idem_key = format!("receipt:{prov}:{}", receipt.external_tx_id);
                sqlx::query(
                    "INSERT INTO credit_ledger_entries
                     (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
                     VALUES ($1, $2, $3, 'IAP credit grant', $4, $5)",
                )
                .bind(receipt.owner_id.as_str())
                .bind(receipt.centi_credits as i64)
                .bind(new_bal)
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
                return Ok(new_bal as u64);
            }

            let existing_bal: i64 =
                sqlx::query_scalar("SELECT balance_centi FROM credit_wallets WHERE owner_id = $1")
                    .bind(receipt.owner_id.as_str())
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap_or(0);
            tx.commit().await.ok();
            Ok(existing_bal as u64)
        })
    }

    fn verify_and_grant_receipt(
        &self,
        raw: RawReceipt,
    ) -> BoxFuture<'_, Result<ReceiptGrantOutcome, BillingError>> {
        Box::pin(async move {
            let verified = self.verifier.verify_receipt(raw).await?;
            let prov = provider_str(verified.provider);
            let exists: Option<i64> = sqlx::query_scalar(
                "SELECT amount_centi FROM iap_receipts WHERE provider = $1 AND external_tx_id = $2",
            )
            .bind(prov)
            .bind(&verified.external_tx_id)
            .fetch_optional(&self.pool)
            .await
            .unwrap_or(None);

            let amount = verified.centi_credits;
            let new_balance = self.grant_credits_from_receipt(verified).await?;
            Ok(ReceiptGrantOutcome {
                new_balance,
                credited_amount: if exists.is_some() { 0 } else { amount },
                already_processed: exists.is_some(),
            })
        })
    }

    fn grant_starter_credits(
        &self,
        owner_id: UserId,
        timestamp_secs: u64,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>> {
        Box::pin(async move {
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
            let new_bal = row.try_get::<i64, _>("balance_centi").unwrap_or(0) as u64;
            tx.commit().await.map_err(|e| BillingError::InternalError {
                reason: format!("pg commit: {e}"),
            })?;
            Ok(new_bal)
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
            let row = sqlx::query(
                "SELECT owner_id, tier, paused_at_secs FROM billing_tables WHERE table_id = $1",
            )
            .bind(table_id.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg fetch resume table: {e}"),
            })?
            .ok_or_else(|| BillingError::TableNotFound {
                table_id: table_id.clone(),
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

            if let Some(p_secs) = paused_at {
                let elapsed_ms = now_secs.saturating_sub(p_secs as u64) * 1000;
                if elapsed_ms > ZERO_BALANCE_GRACE_WINDOW_MS {
                    return Err(BillingError::GraceWindowExpired {
                        table_id,
                        elapsed_ms,
                        grace_window_ms: ZERO_BALANCE_GRACE_WINDOW_MS,
                    });
                }
            }

            let tier = if tier_s == "Pro" {
                TableTier::Pro
            } else {
                TableTier::Standard
            };
            let required = tier.tick_cost();
            let bal: i64 =
                sqlx::query_scalar("SELECT balance_centi FROM credit_wallets WHERE owner_id = $1")
                    .bind(&owner_id)
                    .fetch_one(&self.pool)
                    .await
                    .unwrap_or(0);
            if (bal as u64) < required {
                return Err(BillingError::InsufficientCredits {
                    required,
                    available: bal as u64,
                });
            }

            sqlx::query(
                "UPDATE billing_tables SET status = 'Active', paused_at_secs = NULL WHERE table_id = $1",
            )
            .bind(table_id.as_str())
            .execute(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg resume table: {e}"),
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
                "SELECT balance_centi, starter_granted FROM credit_wallets WHERE owner_id = $1",
            )
            .bind(owner_id.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| BillingError::InternalError {
                reason: format!("pg get wallet: {e}"),
            })?;

            let (balance, starter) = match row {
                Some(r) => (
                    r.try_get::<i64, _>("balance_centi").unwrap_or(0) as u64,
                    r.try_get::<bool, _>("starter_granted").unwrap_or(false),
                ),
                None => (0, false),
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
                active_tables,
            })
        })
    }
}
