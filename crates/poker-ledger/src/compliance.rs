//! Zero-Fiat Copy Policy enforcement for `poker-ledger` exports and templates.

use crate::error::LedgerError;

/// Exact currency symbols forbidden across ledger UI and exports.
pub const FORBIDDEN_CURRENCY_SYMBOLS: &[&str] = &["₹", "$", "€", "£"];

/// Case-insensitive words/codes forbidden across ledger UI and exports.
pub const FORBIDDEN_FIAT_WORDS: &[&str] = &[
    "inr",
    "usd",
    "upi",
    "rake",
    "debt",
    "owe",
    "payout",
    "settlement",
    "withdraw",
    "deposit",
];

/// Permitted virtual-chip terminology for ledger templates and summary cards.
pub const PERMITTED_LEDGER_TERMS: &[&str] = &[
    "Chips In",
    "Chips Out",
    "Net Delta",
    "Session Summary",
    "Club Ledger",
    "Period Archive",
];

/// Scans `text` for any forbidden fiat currency symbol or prohibited terminology.
///
/// Word tokens are matched case-insensitively on ASCII alphanumeric word boundaries
/// (including plurals/derivatives starting with the forbidden stem, such as `owes`,
/// `payouts`, `settlements`, `withdraws`, `withdrawal`, `deposits`, `debts`).
#[must_use]
pub fn scan_forbidden_fiat_terms(text: &str) -> Vec<&'static str> {
    let mut found = Vec::new();

    for &sym in FORBIDDEN_CURRENCY_SYMBOLS {
        if text.contains(sym) {
            found.push(sym);
        }
    }

    let lower = text.to_ascii_lowercase();
    for word in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        for &forbidden in FORBIDDEN_FIAT_WORDS {
            let matched = match forbidden {
                "inr" | "usd" | "upi" | "rake" => word == forbidden,
                "owe" => word == "owe" || word == "owes" || word == "owed",
                _ => word == forbidden || word.starts_with(forbidden),
            };
            if matched && !found.contains(&forbidden) {
                found.push(forbidden);
            }
        }
    }

    found
}

/// Validates that `text` contains zero forbidden fiat symbols or terms.
pub fn assert_zero_fiat_copy(text: &str) -> Result<(), LedgerError> {
    if let Some(&token) = scan_forbidden_fiat_terms(text).first() {
        return Err(LedgerError::ForbiddenFiatTerminology { token });
    }
    Ok(())
}
