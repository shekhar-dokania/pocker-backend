//! PostgreSQL implementation of [`poker_ledger::LedgerPort`] and [`poker_ledger::LedgerExportPort`].

use std::collections::BTreeMap;

use poker_ledger::{
    export_club_period_csv, export_club_period_png, format_signed_chips_plain, AdjustmentId,
    BoxFuture, ChipRequest, ChipRequestStatus, ClubId, ClubPeriodLedger, LedgerActor, LedgerError,
    LedgerExportPort, LedgerPeriod, LedgerPort, ManualLedgerAdjustment, MemberPeriodSummary,
    PeriodId, PeriodStatus, PlayerSessionClose, SessionChipRecord, SessionId, StackAdjustment,
    StackAdjustmentRecord, SummaryCardExport, TableId, TransferId, UserId,
};
use sqlx::{PgPool, Row};

/// PostgreSQL-backed zero-fiat Club & Session virtual chip ledger repository.
pub struct PgLedgerRepo {
    pool: PgPool,
}

impl PgLedgerRepo {
    /// Construct a new [`PgLedgerRepo`].
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn ensure_active_period(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        club_id: ClubId,
        now_ms: u64,
    ) -> Result<PeriodId, LedgerError> {
        let existing = sqlx::query(
            "SELECT period_id FROM ledger_periods WHERE club_id = $1 AND status = 'Active'",
        )
        .bind(club_id.0 as i64)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| LedgerError::NotFound)?;

        if let Some(row) = existing {
            let pid: i64 = row
                .try_get("period_id")
                .map_err(|_| LedgerError::NotFound)?;
            return Ok(PeriodId::new(pid as u64));
        }

        let max_pid: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(period_id), 0) + 1 FROM ledger_periods WHERE club_id = $1",
        )
        .bind(club_id.0 as i64)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| LedgerError::NotFound)?;

        sqlx::query(
            "INSERT INTO ledger_periods (period_id, club_id, status, opened_at_ms)
             VALUES ($1, $2, 'Active', $3)",
        )
        .bind(max_pid)
        .bind(club_id.0 as i64)
        .bind(now_ms as i64)
        .execute(&mut **tx)
        .await
        .map_err(|_| LedgerError::NotFound)?;

        Ok(PeriodId::new(max_pid as u64))
    }

    async fn load_period_ledger(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> Result<ClubPeriodLedger, LedgerError> {
        if !actor.can_view_full_ledger() {
            return Err(LedgerError::Unauthorized);
        }

        let row = match period_id {
            Some(pid) => sqlx::query(
                "SELECT period_id, status, opened_at_ms, closed_at_ms, retain_until_ms FROM ledger_periods
                 WHERE club_id = $1 AND period_id = $2",
            )
            .bind(club_id.0 as i64)
            .bind(pid.0 as i64)
            .fetch_optional(&self.pool)
            .await,
            None => sqlx::query(
                "SELECT period_id, status, opened_at_ms, closed_at_ms, retain_until_ms FROM ledger_periods
                 WHERE club_id = $1 AND status = 'Active'",
            )
            .bind(club_id.0 as i64)
            .fetch_optional(&self.pool)
            .await,
        }
        .map_err(|_| LedgerError::NotFound)?
        .ok_or(LedgerError::NotFound)?;

        let pid = PeriodId::new(
            row.try_get::<i64, _>("period_id")
                .map_err(|_| LedgerError::NotFound)? as u64,
        );
        let status_str: String = row.try_get("status").map_err(|_| LedgerError::NotFound)?;
        let opened_at_ms = row
            .try_get::<i64, _>("opened_at_ms")
            .map_err(|_| LedgerError::NotFound)? as u64;
        let closed_at_ms: Option<i64> = row.try_get("closed_at_ms").ok().flatten();
        let retain_until_ms: Option<i64> = row.try_get("retain_until_ms").ok().flatten();

        let session_rows = sqlx::query(
            "SELECT session_id, table_id, user_id, chips_in, chips_out, net_delta, hands_played, closed_at_ms
             FROM session_chip_records WHERE club_id = $1 AND period_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(pid.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|_| LedgerError::NotFound)?;

        let mut map: BTreeMap<UserId, MemberPeriodSummary> = BTreeMap::new();
        let mut sessions = Vec::with_capacity(session_rows.len());
        for s in session_rows {
            let sid = SessionId(
                s.try_get::<i64, _>("session_id")
                    .map_err(|_| LedgerError::NotFound)? as u64,
            );
            let tid = TableId(
                s.try_get::<i64, _>("table_id")
                    .map_err(|_| LedgerError::NotFound)? as u64,
            );
            let uid = UserId(
                s.try_get::<i64, _>("user_id")
                    .map_err(|_| LedgerError::NotFound)? as u64,
            );
            let chips_in = s
                .try_get::<i64, _>("chips_in")
                .map_err(|_| LedgerError::NotFound)? as u64;
            let chips_out = s
                .try_get::<i64, _>("chips_out")
                .map_err(|_| LedgerError::NotFound)? as u64;
            let net_delta = s
                .try_get::<i64, _>("net_delta")
                .map_err(|_| LedgerError::NotFound)?;
            let hands = s
                .try_get::<i32, _>("hands_played")
                .map_err(|_| LedgerError::NotFound)? as u32;
            let closed_at = s
                .try_get::<i64, _>("closed_at_ms")
                .map_err(|_| LedgerError::NotFound)? as u64;

            sessions.push(SessionChipRecord {
                session_id: sid,
                club_id,
                table_id: tid,
                period_id: pid,
                user_id: uid,
                chips_in,
                chips_out,
                net_delta,
                hands_played: hands,
                closed_at,
            });

            let entry = map.entry(uid).or_insert_with(|| MemberPeriodSummary {
                club_id,
                period_id: pid,
                user_id: uid,
                total_chips_in: 0,
                total_chips_out: 0,
                session_net_delta: 0,
                manual_adjustment_delta: 0,
                net_delta: 0,
                hands_played: 0,
                sessions_attended: 0,
            });
            entry.total_chips_in += chips_in;
            entry.total_chips_out += chips_out;
            entry.session_net_delta += net_delta;
            entry.net_delta += net_delta;
            entry.hands_played += u64::from(hands);
            entry.sessions_attended += 1;
        }

        let adj_rows = sqlx::query(
            "SELECT adjustment_id, transfer_id, target_user_id, actor_user_id, delta_chips, reason, created_at_ms
             FROM manual_adjustments WHERE club_id = $1 AND period_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(pid.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|_| LedgerError::NotFound)?;

        let mut manual_adjustments = Vec::with_capacity(adj_rows.len());
        for a in adj_rows {
            let adjustment_id = AdjustmentId::new(
                a.try_get::<i64, _>("adjustment_id")
                    .map_err(|_| LedgerError::NotFound)? as u64,
            );
            let transfer_id = TransferId::new(
                a.try_get::<i64, _>("transfer_id")
                    .map_err(|_| LedgerError::NotFound)? as u64,
            );
            let uid = UserId(
                a.try_get::<i64, _>("target_user_id")
                    .map_err(|_| LedgerError::NotFound)? as u64,
            );
            let actor_user_id = UserId(
                a.try_get::<i64, _>("actor_user_id")
                    .map_err(|_| LedgerError::NotFound)? as u64,
            );
            let delta: i64 = a
                .try_get("delta_chips")
                .map_err(|_| LedgerError::NotFound)?;
            let reason: String = a.try_get("reason").map_err(|_| LedgerError::NotFound)?;
            let created_at = a
                .try_get::<i64, _>("created_at_ms")
                .map_err(|_| LedgerError::NotFound)? as u64;

            manual_adjustments.push(ManualLedgerAdjustment {
                adjustment_id,
                transfer_id,
                club_id,
                period_id: pid,
                target_user_id: uid,
                actor_user_id,
                delta_chips: delta,
                reason,
                created_at,
            });

            let entry = map.entry(uid).or_insert_with(|| MemberPeriodSummary {
                club_id,
                period_id: pid,
                user_id: uid,
                total_chips_in: 0,
                total_chips_out: 0,
                session_net_delta: 0,
                manual_adjustment_delta: 0,
                net_delta: 0,
                hands_played: 0,
                sessions_attended: 0,
            });
            entry.manual_adjustment_delta += delta;
            entry.net_delta += delta;
        }

        let stack_rows = sqlx::query(
            "SELECT transfer_id, table_id, session_id, target_user_id, actor_user_id, delta_chips, reason, public_notice, adjusted_at_ms
             FROM stack_adjustments WHERE club_id = $1 AND period_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(pid.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|_| LedgerError::NotFound)?;

        let mut stack_adjustments = Vec::with_capacity(stack_rows.len());
        for r in stack_rows {
            stack_adjustments.push(StackAdjustmentRecord {
                transfer_id: TransferId::new(
                    r.try_get::<i64, _>("transfer_id")
                        .map_err(|_| LedgerError::NotFound)? as u64,
                ),
                club_id,
                period_id: pid,
                table_id: TableId::new(
                    r.try_get::<i64, _>("table_id")
                        .map_err(|_| LedgerError::NotFound)? as u64,
                ),
                session_id: SessionId::new(
                    r.try_get::<i64, _>("session_id")
                        .map_err(|_| LedgerError::NotFound)? as u64,
                ),
                target_user_id: UserId(
                    r.try_get::<i64, _>("target_user_id")
                        .map_err(|_| LedgerError::NotFound)? as u64,
                ),
                actor_user_id: UserId(
                    r.try_get::<i64, _>("actor_user_id")
                        .map_err(|_| LedgerError::NotFound)? as u64,
                ),
                delta_chips: r
                    .try_get("delta_chips")
                    .map_err(|_| LedgerError::NotFound)?,
                reason: r.try_get("reason").map_err(|_| LedgerError::NotFound)?,
                public_notice: r
                    .try_get("public_notice")
                    .map_err(|_| LedgerError::NotFound)?,
                adjusted_at: r
                    .try_get::<i64, _>("adjusted_at_ms")
                    .map_err(|_| LedgerError::NotFound)? as u64,
            });
        }

        Ok(ClubPeriodLedger {
            period: LedgerPeriod {
                period_id: pid,
                club_id,
                status: if status_str == "Archived" {
                    PeriodStatus::Archived
                } else {
                    PeriodStatus::Active
                },
                opened_at: opened_at_ms,
                closed_at: closed_at_ms.map(|v| v as u64),
                retain_until: retain_until_ms.map(|v| v as u64),
            },
            member_summaries: map.into_values().collect(),
            sessions,
            manual_adjustments,
            stack_adjustments,
        })
    }
}

impl LedgerExportPort for PgLedgerRepo {
    fn export_club_period_csv_async(
        &self,
        actor: LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> BoxFuture<'_, Result<String, LedgerError>> {
        Box::pin(async move {
            let ledger = self.load_period_ledger(&actor, club_id, period_id).await?;
            export_club_period_csv(&ledger)
        })
    }

    fn export_club_period_png_async(
        &self,
        actor: LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> BoxFuture<'_, Result<SummaryCardExport, LedgerError>> {
        Box::pin(async move {
            let ledger = self.load_period_ledger(&actor, club_id, period_id).await?;
            export_club_period_png(&ledger)
        })
    }
}

impl LedgerPort for PgLedgerRepo {
    fn request_chips(
        &self,
        req: ChipRequest,
    ) -> BoxFuture<'_, Result<ChipRequestStatus, LedgerError>> {
        Box::pin(async move {
            if req.amount == 0 {
                return Err(LedgerError::InvalidAmount);
            }
            let mut tx = self.pool.begin().await.map_err(|_| LedgerError::NotFound)?;

            if let Some(existing) = sqlx::query(
                "SELECT status, amount, decided_by_user_id, decided_at_ms FROM chip_requests WHERE transfer_id = $1",
            )
            .bind(req.transfer_id.0 as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| LedgerError::NotFound)?
            {
                let status_str: String = existing
                    .try_get("status")
                    .map_err(|_| LedgerError::NotFound)?;
                let amount = existing
                    .try_get::<i64, _>("amount")
                    .map_err(|_| LedgerError::NotFound)? as u64;
                if amount != req.amount {
                    return Err(LedgerError::IdempotencyConflict {
                        transfer_id: req.transfer_id,
                    });
                }
                let decided_by = UserId(
                    existing
                        .try_get::<Option<i64>, _>("decided_by_user_id")
                        .ok()
                        .flatten()
                        .unwrap_or(0) as u64,
                );
                let decided_at = existing
                    .try_get::<Option<i64>, _>("decided_at_ms")
                    .ok()
                    .flatten()
                    .unwrap_or(0) as u64;
                tx.commit().await.ok();
                return Ok(match status_str.as_str() {
                    "AutoApproved" => ChipRequestStatus::AutoApproved {
                        transfer_id: req.transfer_id,
                        approved_chips: amount,
                    },
                    "Approved" => ChipRequestStatus::Approved {
                        transfer_id: req.transfer_id,
                        approved_chips: amount,
                        decided_by,
                        decided_at,
                    },
                    "Rejected" => ChipRequestStatus::Rejected {
                        transfer_id: req.transfer_id,
                        requested_chips: amount,
                        decided_by,
                        decided_at,
                    },
                    _ => ChipRequestStatus::PendingApproval {
                        transfer_id: req.transfer_id,
                        requested_chips: amount,
                    },
                });
            }

            let period_id =
                Self::ensure_active_period(&mut tx, req.club_id, req.requested_at).await?;

            let limit_opt: Option<Option<i64>> = sqlx::query_scalar(
                "SELECT auto_approve_limit FROM member_chip_limits WHERE club_id = $1 AND user_id = $2",
            )
            .bind(req.club_id.0 as i64)
            .bind(req.user_id.0 as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| LedgerError::NotFound)?;

            let auto_approved = limit_opt
                .flatten()
                .is_some_and(|lim| req.amount <= lim as u64);
            let status_str = if auto_approved {
                "AutoApproved"
            } else {
                "PendingApproval"
            };

            sqlx::query(
                "INSERT INTO chip_requests
                 (transfer_id, club_id, period_id, table_id, session_id, user_id, amount, status, requested_at_ms, decided_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(req.transfer_id.0 as i64)
            .bind(req.club_id.0 as i64)
            .bind(period_id.0 as i64)
            .bind(req.table_id.0 as i64)
            .bind(req.session_id.0 as i64)
            .bind(req.user_id.0 as i64)
            .bind(req.amount as i64)
            .bind(status_str)
            .bind(req.requested_at as i64)
            .bind(if auto_approved {
                Some(req.requested_at as i64)
            } else {
                None
            })
            .execute(&mut *tx)
            .await
            .map_err(|_| LedgerError::NotFound)?;

            tx.commit().await.map_err(|_| LedgerError::NotFound)?;

            Ok(if auto_approved {
                ChipRequestStatus::AutoApproved {
                    transfer_id: req.transfer_id,
                    approved_chips: req.amount,
                }
            } else {
                ChipRequestStatus::PendingApproval {
                    transfer_id: req.transfer_id,
                    requested_chips: req.amount,
                }
            })
        })
    }

    fn decide_chip_request(
        &self,
        request_id: TransferId,
        actor_id: UserId,
        approve: bool,
    ) -> BoxFuture<'_, Result<ChipRequestStatus, LedgerError>> {
        Box::pin(async move {
            let new_status = if approve { "Approved" } else { "Rejected" };
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            let row = sqlx::query(
                "UPDATE chip_requests
                 SET status = $2, decided_by_user_id = $3, decided_at_ms = $4
                 WHERE transfer_id = $1 AND status = 'PendingApproval'
                 RETURNING amount",
            )
            .bind(request_id.0 as i64)
            .bind(new_status)
            .bind(actor_id.0 as i64)
            .bind(now_ms)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| LedgerError::NotFound)?;

            let Some(row) = row else {
                return Err(LedgerError::RequestAlreadyDecided {
                    transfer_id: request_id,
                });
            };
            let amount = row
                .try_get::<i64, _>("amount")
                .map_err(|_| LedgerError::NotFound)? as u64;

            Ok(if approve {
                ChipRequestStatus::Approved {
                    transfer_id: request_id,
                    approved_chips: amount,
                    decided_by: actor_id,
                    decided_at: now_ms as u64,
                }
            } else {
                ChipRequestStatus::Rejected {
                    transfer_id: request_id,
                    requested_chips: amount,
                    decided_by: actor_id,
                    decided_at: now_ms as u64,
                }
            })
        })
    }

    fn record_stack_adjustment(
        &self,
        adj: StackAdjustment,
    ) -> BoxFuture<'_, Result<TransferId, LedgerError>> {
        Box::pin(async move {
            if adj.delta_chips == 0 {
                return Err(LedgerError::InvalidAmount);
            }
            if adj.reason.trim().is_empty() {
                return Err(LedgerError::EmptyReason);
            }
            let mut tx = self.pool.begin().await.map_err(|_| LedgerError::NotFound)?;
            let period_id =
                Self::ensure_active_period(&mut tx, adj.club_id, adj.adjusted_at).await?;
            let notice = format!(
                "Table {} | User {} virtual stack adjusted by {} ({})",
                adj.table_id,
                adj.target_user_id,
                format_signed_chips_plain(adj.delta_chips),
                adj.reason.trim()
            );
            sqlx::query(
                "INSERT INTO stack_adjustments
                 (transfer_id, club_id, period_id, table_id, session_id, target_user_id, actor_user_id, delta_chips, reason, public_notice, adjusted_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT (transfer_id) DO NOTHING",
            )
            .bind(adj.transfer_id.0 as i64)
            .bind(adj.club_id.0 as i64)
            .bind(period_id.0 as i64)
            .bind(adj.table_id.0 as i64)
            .bind(adj.session_id.0 as i64)
            .bind(adj.target_user_id.0 as i64)
            .bind(adj.actor_user_id.0 as i64)
            .bind(adj.delta_chips)
            .bind(adj.reason)
            .bind(notice)
            .bind(adj.adjusted_at as i64)
            .execute(&mut *tx)
            .await
            .map_err(|_| LedgerError::NotFound)?;

            tx.commit().await.map_err(|_| LedgerError::NotFound)?;
            Ok(adj.transfer_id)
        })
    }

    fn close_player_session(
        &self,
        summary: PlayerSessionClose,
    ) -> BoxFuture<'_, Result<(), LedgerError>> {
        Box::pin(async move {
            let mut tx = self.pool.begin().await.map_err(|_| LedgerError::NotFound)?;
            let period_id =
                Self::ensure_active_period(&mut tx, summary.club_id, summary.closed_at).await?;
            let chips_in = summary.chips_in.unwrap_or(0);
            let net_delta = (summary.chips_out as i64) - (chips_in as i64);

            sqlx::query(
                "INSERT INTO session_chip_records
                 (transfer_id, club_id, period_id, table_id, session_id, user_id, chips_in, chips_out, net_delta, hands_played, closed_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT (table_id, session_id, user_id) DO NOTHING",
            )
            .bind(summary.transfer_id.0 as i64)
            .bind(summary.club_id.0 as i64)
            .bind(period_id.0 as i64)
            .bind(summary.table_id.0 as i64)
            .bind(summary.session_id.0 as i64)
            .bind(summary.user_id.0 as i64)
            .bind(chips_in as i64)
            .bind(summary.chips_out as i64)
            .bind(net_delta)
            .bind(summary.hands_played as i32)
            .bind(summary.closed_at as i64)
            .execute(&mut *tx)
            .await
            .map_err(|_| LedgerError::NotFound)?;

            tx.commit().await.map_err(|_| LedgerError::NotFound)?;
            Ok(())
        })
    }
}
