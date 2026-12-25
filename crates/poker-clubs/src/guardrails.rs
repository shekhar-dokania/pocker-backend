//! Owner-locked Club Rule Guardrails, reusable Table Templates (up to 5), and Table Launch Permits.

use poker_auth::{ClubId, Timestamp, UserId};
use poker_core::{TableConfig, Variant};

use crate::types::{ClubError, TemplateId};

/// Club-wide baseline table parameter guardrails locked by the Club Owner (PRD §5.4).
///
/// Managers can launch tables only if the requested `TableConfig` satisfies every guardrail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubGuardrails {
    /// Permitted poker variants (e.g., `[Variant::Nlh]` or `[Variant::Nlh, Variant::Plo4, Variant::Plo5]`).
    pub allowed_variants: Vec<Variant>,
    /// Minimum table seat count (`2..=9`).
    pub min_seats: u8,
    /// Maximum table seat count (`2..=9`).
    pub max_seats: u8,
    /// Minimum permitted small blind in virtual chips.
    pub min_small_blind: u64,
    /// Maximum permitted big blind in virtual chips.
    pub max_big_blind: u64,
    /// Floor for `TableConfig.min_buyin` in virtual chips.
    pub min_buyin_floor: u64,
    /// Ceiling for `TableConfig.max_buyin` in virtual chips.
    pub max_buyin_ceiling: u64,
    /// Optional minimum turn action clock in milliseconds.
    pub min_action_clock_ms: Option<u64>,
    /// Optional maximum turn action clock in milliseconds.
    pub max_action_clock_ms: Option<u64>,
    /// Whether `action_clock_ms == None` (Unlimited clock) is permitted.
    pub allow_unlimited_clock: bool,
    /// Minimum disconnect grace timer in milliseconds.
    pub min_disconnect_grace_ms: u64,
    /// Maximum disconnect grace timer in milliseconds.
    pub max_disconnect_grace_ms: u64,
    /// Whether UTG / Mississippi straddles are permitted.
    pub allow_straddles: bool,
    /// Whether Single / Double-Board Bomb Pots are permitted.
    pub allow_bomb_pots: bool,
    /// Whether Run It Twice is permitted.
    pub allow_run_it_twice: bool,
    /// Whether Rabbit Hunting is permitted.
    pub allow_rabbit_hunt: bool,
    /// Whether any active club member (not just Owner/Managers) may host tables in this club.
    pub allow_members_to_host: bool,
    /// Whether all active club members may view the Club Ledger & table breakdowns.
    pub show_ledger_to_all: bool,
    /// Whether all active club members may view the Club Members roster.
    pub show_members_to_all: bool,
    /// Whether join requests (direct or via invite code) are automatically approved.
    pub auto_approve_join_requests: bool,
    /// Default Club Pool rate in basis points (`0..=1000`, `0` = off).
    pub default_club_pool_bps: u16,
    /// Default Club Pool cap per hand in virtual play chips.
    pub default_club_pool_cap_chips: u64,
    /// Default Club Pool no-flop-no-drop setting.
    pub default_club_pool_no_flop_no_drop: bool,
    /// Whether opponent HUD & opponent scouting stats are permitted in this club.
    pub allow_opponent_hud: bool,
}

impl Default for ClubGuardrails {
    fn default() -> Self {
        Self {
            allowed_variants: vec![Variant::Nlh, Variant::Plo4, Variant::Plo5, Variant::Roe],
            min_seats: 2,
            max_seats: 9,
            min_small_blind: 1,
            max_big_blind: 10_000,
            min_buyin_floor: 20,
            max_buyin_ceiling: 2_000_000,
            min_action_clock_ms: Some(10_000),
            max_action_clock_ms: Some(30_000),
            allow_unlimited_clock: true,
            min_disconnect_grace_ms: 15_000,
            max_disconnect_grace_ms: 60_000,
            allow_straddles: true,
            allow_bomb_pots: true,
            allow_run_it_twice: true,
            allow_rabbit_hunt: true,
            allow_members_to_host: false,
            show_ledger_to_all: false,
            show_members_to_all: false,
            auto_approve_join_requests: false,
            default_club_pool_bps: 0,
            default_club_pool_cap_chips: 0,
            default_club_pool_no_flop_no_drop: true,
            allow_opponent_hud: true,
        }
    }
}

impl ClubGuardrails {
    /// Validates that the guardrail bounds themselves are coherent.
    pub fn validate_self(&self) -> Result<(), ClubError> {
        if self.allowed_variants.is_empty() {
            return Err(ClubError::GuardrailViolation(
                "allowed_variants cannot be empty".to_owned(),
            ));
        }
        if !(2..=9).contains(&self.min_seats)
            || !(2..=9).contains(&self.max_seats)
            || self.min_seats > self.max_seats
        {
            return Err(ClubError::GuardrailViolation(
                "seat bounds must satisfy 2 <= min_seats <= max_seats <= 9".to_owned(),
            ));
        }
        if self.min_small_blind > self.max_big_blind || self.max_big_blind == 0 {
            return Err(ClubError::GuardrailViolation(
                "blind bounds are inconsistent".to_owned(),
            ));
        }
        if self.min_buyin_floor == 0 || self.min_buyin_floor > self.max_buyin_ceiling {
            return Err(ClubError::GuardrailViolation(
                "buy-in bounds are inconsistent".to_owned(),
            ));
        }
        if let (Some(min_c), Some(max_c)) = (self.min_action_clock_ms, self.max_action_clock_ms) {
            if min_c > max_c {
                return Err(ClubError::GuardrailViolation(
                    "min_action_clock_ms > max_action_clock_ms".to_owned(),
                ));
            }
        }
        if self.min_disconnect_grace_ms > self.max_disconnect_grace_ms {
            return Err(ClubError::GuardrailViolation(
                "min_disconnect_grace_ms > max_disconnect_grace_ms".to_owned(),
            ));
        }
        if self.default_club_pool_bps > 1_000 {
            return Err(ClubError::GuardrailViolation(
                "default_club_pool_bps must be <= 1000".to_owned(),
            ));
        }
        if self.default_club_pool_bps > 0 && self.default_club_pool_cap_chips == 0 {
            return Err(ClubError::GuardrailViolation(
                "default_club_pool_cap_chips must be > 0 when default_club_pool_bps > 0".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates `cfg` against `poker-core` invariants and all Owner-locked guardrails.
    pub fn validate_table_config(&self, cfg: &TableConfig) -> Result<(), ClubError> {
        cfg.validate()
            .map_err(|e| ClubError::GuardrailViolation(format!("invalid table config: {e}")))?;

        let variant_allowed = self.allowed_variants.contains(&cfg.variant)
            || (cfg.variant == Variant::Roe
                && self.allowed_variants.contains(&Variant::Nlh)
                && self.allowed_variants.contains(&Variant::Plo4));
        if !variant_allowed {
            return Err(ClubError::GuardrailViolation(format!(
                "variant {:?} is not permitted by club guardrails",
                cfg.variant
            )));
        }
        if cfg.max_seats < self.min_seats || cfg.max_seats > self.max_seats {
            return Err(ClubError::GuardrailViolation(format!(
                "max_seats {} outside club bounds [{}..={}]",
                cfg.max_seats, self.min_seats, self.max_seats
            )));
        }
        if cfg.small_blind < self.min_small_blind {
            return Err(ClubError::GuardrailViolation(format!(
                "small_blind {} below club minimum {}",
                cfg.small_blind, self.min_small_blind
            )));
        }
        if cfg.big_blind > self.max_big_blind {
            return Err(ClubError::GuardrailViolation(format!(
                "big_blind {} exceeds club maximum {}",
                cfg.big_blind, self.max_big_blind
            )));
        }
        if cfg.min_buyin < self.min_buyin_floor || cfg.max_buyin > self.max_buyin_ceiling {
            return Err(ClubError::GuardrailViolation(format!(
                "buy-in range [{}..={}] outside club bounds [{}..={}]",
                cfg.min_buyin, cfg.max_buyin, self.min_buyin_floor, self.max_buyin_ceiling
            )));
        }

        match cfg.action_clock_ms {
            None if !self.allow_unlimited_clock => {
                return Err(ClubError::GuardrailViolation(
                    "unlimited action clock is disallowed by club guardrails".to_owned(),
                ));
            }
            Some(ms) => {
                if let Some(min_ms) = self.min_action_clock_ms {
                    if ms < min_ms {
                        return Err(ClubError::GuardrailViolation(format!(
                            "action_clock_ms {ms} below club minimum {min_ms}"
                        )));
                    }
                }
                if let Some(max_ms) = self.max_action_clock_ms {
                    if ms > max_ms {
                        return Err(ClubError::GuardrailViolation(format!(
                            "action_clock_ms {ms} exceeds club maximum {max_ms}"
                        )));
                    }
                }
            }
            None => {}
        }

        if cfg.disconnect_grace_ms < self.min_disconnect_grace_ms
            || cfg.disconnect_grace_ms > self.max_disconnect_grace_ms
        {
            return Err(ClubError::GuardrailViolation(format!(
                "disconnect_grace_ms {} outside club bounds [{}..={}]",
                cfg.disconnect_grace_ms, self.min_disconnect_grace_ms, self.max_disconnect_grace_ms
            )));
        }

        if (cfg.allow_utg_straddle || cfg.allow_mississippi_straddle) && !self.allow_straddles {
            return Err(ClubError::GuardrailViolation(
                "straddles are disallowed by club guardrails".to_owned(),
            ));
        }
        if cfg.bomb_pot_rule.is_some() && !self.allow_bomb_pots {
            return Err(ClubError::GuardrailViolation(
                "bomb pots are disallowed by club guardrails".to_owned(),
            ));
        }
        if cfg.allow_run_it_twice && !self.allow_run_it_twice {
            return Err(ClubError::GuardrailViolation(
                "run it twice is disallowed by club guardrails".to_owned(),
            ));
        }
        if cfg.allow_rabbit_hunt && !self.allow_rabbit_hunt {
            return Err(ClubError::GuardrailViolation(
                "rabbit hunting is disallowed by club guardrails".to_owned(),
            ));
        }
        if cfg.club_pool_bps > 1_000 {
            return Err(ClubError::GuardrailViolation(
                "club_pool_bps must be <= 1000".to_owned(),
            ));
        }
        if cfg.club_pool_bps > 0 && cfg.club_pool_cap_chips == 0 {
            return Err(ClubError::GuardrailViolation(
                "club_pool_cap_chips must be > 0 when club_pool_bps > 0".to_owned(),
            ));
        }

        Ok(())
    }
}

/// Reusable saved table preset inside a Club (max 5 per club).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableTemplate {
    /// Unique template identifier.
    pub template_id: TemplateId,
    /// Owning club identifier.
    pub club_id: ClubId,
    /// Display name of the preset (e.g., `"Weekend PLO4 Bomb Pot"`).
    pub name: String,
    /// Guardrail-validated `poker-core` table configuration.
    pub config: TableConfig,
    /// User who created the template (Club Owner).
    pub created_by: UserId,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// Permit returned by `ClubPort::authorize_table_launch` containing billing owner and caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubLaunchPermit {
    /// Club launching the table.
    pub club_id: ClubId,
    /// Owner or Manager who requested the launch.
    pub launched_by: UserId,
    /// Club Owner whose Shared Owner Wallet funds the table's Hosting Credits.
    pub funding_owner_id: UserId,
    /// Optional Manager daily credit spend cap (`None` for Owner).
    pub manager_daily_credit_cap: Option<u64>,
    /// Optional Manager per-table credit cap (`None` for Owner).
    pub manager_per_table_credit_cap: Option<u64>,
    /// Validated `TableConfig` approved under `ClubGuardrails`.
    pub validated_config: TableConfig,
}
