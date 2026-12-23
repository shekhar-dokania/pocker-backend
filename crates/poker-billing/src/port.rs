//! Async service ports for Hosting Credit billing and receipt verification.

use std::future::Future;
use std::pin::Pin;

use crate::types::{
    BillingApproval, BillingError, CentiCredits, ChargeTickRequest, CreditHistoryPage,
    CreditHistoryQuery, LaunchBillingCheck, ManagerSpendCapConfig, OwnerWalletSnapshot,
    PromoCodeConfig, PromoRedeemOutcome, RawReceipt, ReceiptGrantOutcome, RevokeReceiptOutcome,
    RevokeReceiptRequest, RunwayEstimate, TableBillingStatus, TableId, TablePauseMarker,
    TickOutcome, UserId, VerifiedReceipt,
};

/// Heap-allocated, `Send`-safe boxed future used across async port traits without external crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Verifies raw Apple IAP, Google Play Billing, Web Checkout, or Starter Grant payloads.
pub trait ReceiptVerifier: Send + Sync {
    /// Validates a [`RawReceipt`] against the storefront/provider and returns a [`VerifiedReceipt`].
    fn verify_receipt(&self, raw: RawReceipt) -> BoxFuture<'_, Result<VerifiedReceipt, BillingError>>;
}

/// Asynchronous boundary for Shared Owner Wallet metering, Manager spend caps, and IAP grants.
pub trait BillingPort: Send + Sync {
    /// Pre-flight check before opening a table: requires `>= 1 hour` of credits for the tier
    /// AND verifies Manager daily/per-table spend caps if launched by a Manager.
    fn preflight_table_launch(
        &self,
        req: LaunchBillingCheck,
    ) -> BoxFuture<'_, Result<BillingApproval, BillingError>>;

    /// Atomically deducts a 15-minute tick from the Shared Owner Wallet (and Manager spend counter).
    ///
    /// Idempotent via `(table_id, tick_index)`.
    fn charge_tick(&self, req: ChargeTickRequest) -> BoxFuture<'_, Result<TickOutcome, BillingError>>;

    /// Estimates remaining runway across ALL currently active tables funded by `owner_id`.
    fn check_runway(&self, owner_id: UserId) -> BoxFuture<'_, Result<RunwayEstimate, BillingError>>;

    /// Idempotently grants Hosting Credits from a verified Apple, Google, Web, or Starter Grant receipt.
    fn grant_credits_from_receipt(
        &self,
        receipt: VerifiedReceipt,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>>;

    /// Verifies a [`RawReceipt`] via the configured [`ReceiptVerifier`] and applies it idempotently.
    fn verify_and_grant_receipt(
        &self,
        raw: RawReceipt,
    ) -> BoxFuture<'_, Result<ReceiptGrantOutcome, BillingError>>;

    /// Grants the one-time `400` CentiCredit (`4.00 Credit`) starter grant to a new verified account.
    fn grant_starter_credits(
        &self,
        owner_id: UserId,
        timestamp_secs: u64,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>>;

    /// Configures or updates daily and/or per-table spend caps for a delegated Club Manager.
    fn set_manager_spend_cap(
        &self,
        config: ManagerSpendCapConfig,
    ) -> BoxFuture<'_, Result<(), BillingError>>;

    /// Evaluates whether a table has met the billing start condition (`>= 2` seated funded players
    /// and first hand dealt) and transitions it to [`TableBillingStatus::Active`] when eligible.
    fn activate_table_billing(
        &self,
        table_id: TableId,
        seated_funded_players: usize,
        first_hand_dealt: bool,
    ) -> BoxFuture<'_, Result<TableBillingStatus, BillingError>>;

    /// Evaluates idle table auto-pause (`< 2` active players for `>= 15` consecutive minutes).
    fn evaluate_idle_timeout(
        &self,
        table_id: TableId,
        active_players: usize,
        idle_duration_secs: u64,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<Option<TablePauseMarker>, BillingError>>;

    /// Resumes a paused table after Owner top-up, enforcing the 10-minute zero-balance grace window.
    fn resume_table_after_topup(
        &self,
        table_id: TableId,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<TableBillingStatus, BillingError>>;

    /// Marks a table closed so it no longer counts toward active aggregate runway burn.
    fn close_table_billing(&self, table_id: TableId) -> BoxFuture<'_, Result<(), BillingError>>;

    /// Returns a snapshot of an Owner's Shared Wallet balance and active tables.
    fn get_wallet(
        &self,
        owner_id: UserId,
    ) -> BoxFuture<'_, Result<OwnerWalletSnapshot, BillingError>>;

    /// Creates or updates a redeemable promo/voucher code configuration.
    fn create_promo_code(&self, promo: PromoCodeConfig)
        -> BoxFuture<'_, Result<(), BillingError>>;

    /// Atomically validates and redeems a promo/voucher code into the Owner's wallet.
    fn redeem_promo_code(
        &self,
        owner_id: UserId,
        code: String,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<PromoRedeemOutcome, BillingError>>;

    /// Queries paginated Hosting Credit ledger history for an Owner.
    fn list_credit_history(
        &self,
        query: CreditHistoryQuery,
    ) -> BoxFuture<'_, Result<CreditHistoryPage, BillingError>>;

    /// Atomically revokes a granted IAP receipt on refund/chargeback, deducting available credits
    /// and flagging the wallet delinquent if credits were already consumed.
    fn revoke_receipt(
        &self,
        req: RevokeReceiptRequest,
    ) -> BoxFuture<'_, Result<RevokeReceiptOutcome, BillingError>>;

    /// Atomically debits `amount` CentiCredits from `owner_id`'s wallet with an idempotency key
    /// and ledger reason (used for credit-wallet passes such as Table Intel Pro passes).
    ///
    /// Returns the wallet balance after the debit.
    fn debit_credits(
        &self,
        owner_id: UserId,
        amount: CentiCredits,
        reason: String,
        idempotency_key: String,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<(CentiCredits, bool), BillingError>> {
        let _ = (owner_id, amount, reason, idempotency_key, now_secs);
        Box::pin(async {
            Err(BillingError::InternalError {
                reason: "debit_credits not implemented for this BillingPort".to_owned(),
            })
        })
    }
}
