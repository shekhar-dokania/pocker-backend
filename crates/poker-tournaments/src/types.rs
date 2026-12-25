//! Core serde-ready domain models and validation for Club Tournaments.

use core::fmt;
use std::collections::BTreeMap;

use poker_core::{TableId, UserId, Variant};
use serde::{Deserialize, Serialize};

/// Maximum allowed virtual play-chip Club Pool entry rate in basis points (`10%`).
pub const MAX_CLUB_POOL_ENTRY_BPS: u16 = 1_000;

/// How a tournament transitions from registration to running play.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum TournamentStartMode {
    /// Sit & Go: starts automatically once `min_players` / table capacity is reached.
    Sng,
    /// Scheduled Multi-Table Tournament: starts at `scheduled_start_ms`.
    Scheduled,
}

/// Re-entry / rebuy / add-on rules governing tournament entries.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum TournamentEntryMode {
    /// Single entry per player; elimination is final.
    Freezeout,
    /// Eliminated players may purchase a fresh full entry up to `max_reentries` during late registration.
    Reentry,
    /// Players may rebuy while eligible and take an optional add-on during the break after `rebuy_levels`.
    RebuyAddon,
}

/// Knockout bounty format.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum BountyMode {
    /// Standard tournament with no knockout bounties.
    None,
    /// Fixed virtual play-chip bounty awarded immediately for each elimination.
    Fixed,
    /// Progressive Knockout (PKO): half awarded immediately, half added to the eliminator's live head bounty.
    Progressive,
}

/// Preset pacing speed for blind and break schedules.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum BlindSpeed {
    /// Deepstack pacing (15-minute levels, ~200 BB starting stack).
    Deepstack,
    /// Regular pacing (10-minute levels, ~100 BB starting stack).
    Regular,
    /// Turbo pacing (5-minute levels, ~50 BB starting stack).
    Turbo,
    /// Hyper-Turbo pacing (3-minute levels, ~25 BB starting stack).
    Hyper,
    /// Custom user-defined blind schedule.
    Custom,
}

/// Virtual prize pool distribution scheme.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum PayoutScheme {
    /// 100% of the virtual prize pool awarded to 1st place.
    WinnerTakeAll,
    /// 65% / 35% split across the top 2 finishers.
    Top2,
    /// 50% / 30% / 20% split across the top 3 finishers.
    Top3,
    /// Top 15% of total entries finish in the chip prizes (rounded up, minimum 1).
    Top15Pct,
    /// Top 20% of total entries finish in the chip prizes (rounded up, minimum 1).
    Top20Pct,
    /// Custom basis-point weights summing exactly to `10_000`.
    Custom(Vec<u16>),
}

/// Single blind or scheduled break level in a tournament structure.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct BlindLevel {
    /// 1-based playing level number (for break rows, carries the preceding playing level number).
    pub level: u32,
    /// Small blind amount in tournament chips (`0` during breaks).
    pub small_blind: u64,
    /// Big blind amount in tournament chips (`0` during breaks).
    pub big_blind: u64,
    /// Per-player ante or Big Blind Ante amount (`0` during breaks or ante-free levels).
    pub ante: u64,
    /// When `true`, only the big blind posts `ante` as dead money.
    pub big_blind_ante: bool,
    /// Level or break duration in seconds.
    pub duration_secs: u64,
    /// `true` when this entry represents a scheduled tournament break.
    pub is_break: bool,
}

/// High-level lifecycle state of a Club Tournament.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum TournamentStatus {
    /// Accepting registrations prior to start.
    Registering,
    /// Active tournament play across one or more child tables.
    Running,
    /// Scheduled or director-called break; tables pause between hands.
    OnBreak,
    /// Bubble protection mode synchronizing hand starts across all active tables.
    HandForHand,
    /// Paused by a Club Owner or Manager.
    Paused,
    /// Completed with a single winner and finalized chip prizes.
    Finished,
    /// Cancelled before completion.
    Cancelled,
}

/// Lifecycle state of an individual player's tournament entry.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum TournamentEntryStatus {
    /// Awaiting Club Owner or Manager registration approval.
    PendingApproval,
    /// Registered and awaiting seat draw.
    Registered,
    /// Actively seated at a tournament child table.
    Seated,
    /// Eliminated (Out) from the tournament.
    Eliminated,
    /// Completed the tournament (winner).
    Finished,
    /// Entry withdrawn or rejected before play began.
    Cancelled,
}

/// Complete configuration for a Club Tournament (MTT or Sit & Go).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TournamentConfig {
    /// Game variant (`Nlh`, `Plo4`, or `Plo5`).
    #[serde(with = "variant_serde")]
    pub variant: Variant,
    /// Maximum seats per child table (`2`, `6`, `8`, or `9`).
    pub table_size: u8,
    /// Minimum entries required to start (`>= 2`).
    pub min_players: u16,
    /// Maximum entries permitted (`<= max_players_limit`).
    pub max_players: u16,
    /// Starting tournament chip stack per entry.
    pub starting_stack: u64,
    /// Virtual play-chip entry fee (used to fund the virtual prize pool).
    pub buyin_chips: u64,
    /// Start trigger mode (`Sng` or `Scheduled`).
    pub start_mode: TournamentStartMode,
    /// Scheduled start timestamp in Unix epoch milliseconds (required when `start_mode == Scheduled`).
    pub scheduled_start_ms: Option<u64>,
    /// Optional IANA timezone identifier for scheduled start display & calendar invites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Entry format (`Freezeout`, `Reentry`, or `RebuyAddon`).
    pub entry_mode: TournamentEntryMode,
    /// Maximum re-entries permitted per player (`> 0` for `Reentry`, `0` for `Freezeout`).
    pub max_reentries: u16,
    /// Number of playing levels during which late registration remains open.
    pub late_reg_levels: u32,
    /// Number of playing levels during which rebuys are allowed (`RebuyAddon` mode).
    pub rebuy_levels: u32,
    /// Tournament chips granted per rebuy (`RebuyAddon` mode).
    pub rebuy_chips: u64,
    /// Tournament chips granted by the add-on (`RebuyAddon` mode).
    pub addon_chips: u64,
    /// Virtual play-chip cost of the add-on (`RebuyAddon` mode).
    pub addon_cost_chips: u64,
    /// Knockout bounty mode (`None`, `Fixed`, or `Progressive`).
    pub bounty_mode: BountyMode,
    /// Initial virtual play-chip bounty per player (`> 0` when `bounty_mode != None`).
    pub bounty_chips: u64,
    /// Blind progression pacing preset.
    pub blind_speed: BlindSpeed,
    /// Ordered list of blind and scheduled break levels.
    pub blind_levels: Vec<BlindLevel>,
    /// Virtual prize pool payout distribution scheme.
    pub payout_scheme: PayoutScheme,
    /// Per-turn action clock duration in milliseconds.
    pub action_clock_ms: u64,
    /// Per-chip timebank duration in milliseconds (`0` disables timebank).
    pub timebank_initial_ms: u64,
    /// Maximum discrete timebank chips per player (`0..=10`).
    pub timebank_max_chips: u8,
    /// Whether registrations require Club Owner/Manager approval.
    pub require_approval: bool,
    /// Optional Club Pool entry fee rate in basis points (`0..=1000`, owner/manager-private).
    pub club_pool_entry_bps: u16,
    /// Whether non-club members may preview and register via the tournament invite link.
    #[serde(default = "default_allow_guest_link")]
    pub allow_guest_link: bool,
}

const fn default_allow_guest_link() -> bool {
    true
}

impl TournamentConfig {
    /// Validate configuration invariants against server-configured limits.
    pub fn validate(
        &self,
        max_players_limit: u16,
        max_tables_limit: u16,
    ) -> Result<(), TournamentError> {
        if self.variant == Variant::Roe {
            return Err(TournamentError::InvalidConfig(
                "ROE is not supported for tournaments; use NLH, PLO4, or PLO5",
            ));
        }
        if !matches!(self.table_size, 2 | 6 | 8 | 9) {
            return Err(TournamentError::InvalidConfig(
                "table_size must be 2, 6, 8, or 9",
            ));
        }
        if self.min_players < 2 {
            return Err(TournamentError::InvalidConfig("min_players must be >= 2"));
        }
        if self.max_players < self.min_players {
            return Err(TournamentError::InvalidConfig(
                "max_players must be >= min_players",
            ));
        }
        if self.max_players > max_players_limit {
            return Err(TournamentError::InvalidConfig(
                "max_players exceeds server limit",
            ));
        }
        let max_tables_needed = usize::from(self.max_players).div_ceil(usize::from(self.table_size));
        if max_tables_needed > usize::from(max_tables_limit) {
            return Err(TournamentError::InvalidConfig(
                "tournament requires more child tables than allowed",
            ));
        }
        if self.starting_stack == 0 {
            return Err(TournamentError::InvalidConfig(
                "starting_stack must be > 0",
            ));
        }
        match self.start_mode {
            TournamentStartMode::Sng => {}
            TournamentStartMode::Scheduled => {
                if !self.scheduled_start_ms.is_some_and(|ts| ts > 0) {
                    return Err(TournamentError::InvalidConfig(
                        "scheduled tournaments require scheduled_start_ms > 0",
                    ));
                }
            }
        }
        match self.entry_mode {
            TournamentEntryMode::Freezeout => {
                if self.max_reentries != 0
                    || self.rebuy_levels != 0
                    || self.rebuy_chips != 0
                    || self.addon_chips != 0
                    || self.addon_cost_chips != 0
                {
                    return Err(TournamentError::InvalidConfig(
                        "freezeout tournaments cannot configure re-entries, rebuys, or add-ons",
                    ));
                }
            }
            TournamentEntryMode::Reentry => {
                if self.max_reentries == 0 {
                    return Err(TournamentError::InvalidConfig(
                        "re-entry tournaments require max_reentries >= 1",
                    ));
                }
                if self.rebuy_levels != 0
                    || self.rebuy_chips != 0
                    || self.addon_chips != 0
                    || self.addon_cost_chips != 0
                {
                    return Err(TournamentError::InvalidConfig(
                        "re-entry tournaments cannot configure rebuys or add-ons",
                    ));
                }
            }
            TournamentEntryMode::RebuyAddon => {
                if self.rebuy_levels == 0 || self.rebuy_chips == 0 {
                    return Err(TournamentError::InvalidConfig(
                        "rebuy/add-on tournaments require rebuy_levels >= 1 and rebuy_chips > 0",
                    ));
                }
                if self.addon_cost_chips > 0 && self.addon_chips == 0 {
                    return Err(TournamentError::InvalidConfig(
                        "addon_chips must be > 0 when addon_cost_chips > 0",
                    ));
                }
            }
        }
        match self.bounty_mode {
            BountyMode::None => {
                if self.bounty_chips != 0 {
                    return Err(TournamentError::InvalidConfig(
                        "bounty_chips must be 0 when bounty_mode is None",
                    ));
                }
            }
            BountyMode::Fixed | BountyMode::Progressive => {
                if self.bounty_chips == 0 {
                    return Err(TournamentError::InvalidConfig(
                        "bounty_chips must be > 0 for bounty tournaments",
                    ));
                }
            }
        }
        if self.blind_levels.is_empty() {
            return Err(TournamentError::InvalidConfig(
                "blind_levels must not be empty",
            ));
        }
        let mut playing_levels = 0u32;
        for lvl in &self.blind_levels {
            if lvl.duration_secs == 0 {
                return Err(TournamentError::InvalidConfig(
                    "every blind level and break must have duration_secs > 0",
                ));
            }
            if !lvl.is_break {
                playing_levels += 1;
                if lvl.big_blind == 0 {
                    return Err(TournamentError::InvalidConfig(
                        "playing blind level big_blind must be > 0",
                    ));
                }
                if lvl.small_blind > lvl.big_blind {
                    return Err(TournamentError::InvalidConfig(
                        "playing blind level small_blind must be <= big_blind",
                    ));
                }
            }
        }
        if playing_levels == 0 {
            return Err(TournamentError::InvalidConfig(
                "blind_levels must contain at least one playing level",
            ));
        }
        if let PayoutScheme::Custom(bps) = &self.payout_scheme {
            if bps.is_empty() {
                return Err(TournamentError::InvalidConfig(
                    "custom payout scheme must not be empty",
                ));
            }
            if bps.contains(&0) {
                return Err(TournamentError::InvalidConfig(
                    "custom payout weights must all be > 0",
                ));
            }
            let sum: u32 = bps.iter().map(|&w| u32::from(w)).sum();
            if sum != 10_000 {
                return Err(TournamentError::InvalidConfig(
                    "custom payout weights must sum to 10_000 basis points",
                ));
            }
        }
        if self.timebank_initial_ms > 120_000 {
            return Err(TournamentError::InvalidConfig(
                "timebank_initial_ms must be <= 120_000",
            ));
        }
        if self.timebank_max_chips > 10 {
            return Err(TournamentError::InvalidConfig(
                "timebank_max_chips must be <= 10",
            ));
        }
        if self.club_pool_entry_bps > MAX_CLUB_POOL_ENTRY_BPS {
            return Err(TournamentError::InvalidConfig(
                "club_pool_entry_bps must be <= 1000",
            ));
        }
        Ok(())
    }
}

/// Per-player state within a tournament.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TournamentEntryState {
    /// Player identifier.
    #[serde(with = "user_id_serde")]
    pub user_id: UserId,
    /// Current entry status.
    pub status: TournamentEntryStatus,
    /// Assigned child table ID (while seated).
    #[serde(with = "opt_table_id_serde")]
    pub table_id: Option<TableId>,
    /// Assigned seat index on the child table (while seated).
    pub seat: Option<u8>,
    /// Current tournament chip stack.
    pub stack: u64,
    /// Current live head bounty in virtual play chips (`0` if bounties disabled).
    pub current_bounty: u64,
    /// Cumulative locked bounty virtual chips earned from knockouts.
    pub locked_bounty_chips: u64,
    /// Total knockouts recorded by this player.
    pub knockouts: u32,
    /// Number of re-entries used.
    pub reentries_used: u16,
    /// Number of rebuys used.
    pub rebuys_used: u16,
    /// Whether the add-on has been purchased.
    pub addon_used: bool,
    /// Final placement (`1` = winner) once eliminated or finished.
    pub finish_place: Option<u16>,
    /// Virtual chip prize awarded from the virtual prize pool.
    pub prize_chips: u64,
    /// Timestamp in milliseconds when eliminated (`Out`).
    pub eliminated_at_ms: Option<u64>,
    /// Hand number at which the player was last moved during table balancing.
    pub last_moved_at_hand: Option<u64>,
}

/// Snapshot of a single active tournament child table used for seat draws, balancing, and breaks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TournamentTableState {
    /// Child table identifier.
    #[serde(with = "table_id_serde")]
    pub table_id: TableId,
    /// 1-based table number within the tournament (used for deterministic TDA tie-breaking).
    pub table_number: u32,
    /// Maximum number of seats at this table (`table_size`).
    pub table_size: u8,
    /// Currently seated players keyed by seat index (`0..table_size`).
    #[serde(with = "seat_map_serde")]
    pub seats: BTreeMap<u8, UserId>,
    /// Optional seat index of the current big blind (for next-BB balancing preference).
    pub current_bb_seat: Option<u8>,
    /// Whether a hand is currently in progress at this child table.
    pub hand_in_progress: bool,
}

impl TournamentTableState {
    /// Returns the number of currently seated players on this table.
    #[inline]
    pub fn seated_count(&self) -> usize {
        self.seats.len()
    }

    /// Returns all currently open seat indices in ascending order.
    pub fn open_seats(&self) -> Vec<u8> {
        (0..self.table_size)
            .filter(|seat| !self.seats.contains_key(seat))
            .collect()
    }

    /// Returns the next occupied seat clockwise from `current_bb_seat` (or lowest occupied seat).
    pub fn next_bb_seat(&self) -> Option<u8> {
        if self.seats.is_empty() {
            return None;
        }
        if let Some(bb) = self.current_bb_seat {
            for offset in 1..=self.table_size {
                let cand = (bb + offset) % self.table_size;
                if self.seats.contains_key(&cand) {
                    return Some(cand);
                }
            }
        }
        self.seats.keys().next().copied()
    }
}

/// Planned movement of a single player from one tournament child table seat to another.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct BalanceMove {
    /// Player being moved.
    #[serde(with = "user_id_serde")]
    pub user_id: UserId,
    /// Source child table ID.
    #[serde(with = "table_id_serde")]
    pub from_table_id: TableId,
    /// Source seat index.
    pub from_seat: u8,
    /// Destination child table ID.
    #[serde(with = "table_id_serde")]
    pub to_table_id: TableId,
    /// Destination seat index.
    pub to_seat: u8,
}

/// Result of resolving a single or split-pot knockout bounty.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BountyResolution {
    /// Locked virtual play-chip award credited immediately to each killer (aligned with killer order).
    pub locked_awards: Vec<u64>,
    /// Amount added to each killer's live head bounty (`0` unless `BountyMode::Progressive`).
    pub added_head_bounties: Vec<u64>,
}

/// Validation or state errors emitted by `poker-tournaments`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TournamentError {
    /// Invalid tournament configuration field or invariant violation.
    InvalidConfig(&'static str),
}

impl fmt::Display for TournamentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "Invalid tournament configuration: {msg}"),
        }
    }
}

impl std::error::Error for TournamentError {}

mod variant_serde {
    use poker_core::Variant;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Variant, s: S) -> Result<S::Ok, S::Error> {
        let name = match v {
            Variant::Nlh => "Nlh",
            Variant::Plo4 => "Plo4",
            Variant::Plo5 => "Plo5",
            Variant::Roe => "Roe",
        };
        s.serialize_str(name)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Variant, D::Error> {
        let raw = String::deserialize(d)?;
        match raw.as_str() {
            "Nlh" | "nlh" => Ok(Variant::Nlh),
            "Plo4" | "plo4" => Ok(Variant::Plo4),
            "Plo5" | "plo5" => Ok(Variant::Plo5),
            "Roe" | "roe" => Ok(Variant::Roe),
            other => Err(D::Error::custom(format!("unknown variant '{other}'"))),
        }
    }
}

mod user_id_serde {
    use poker_core::UserId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &UserId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(id.0)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<UserId, D::Error> {
        Ok(UserId(u64::deserialize(d)?))
    }
}

mod table_id_serde {
    use poker_core::TableId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &TableId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(id.0)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<TableId, D::Error> {
        Ok(TableId(u64::deserialize(d)?))
    }
}

mod opt_table_id_serde {
    use poker_core::TableId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &Option<TableId>, s: S) -> Result<S::Ok, S::Error> {
        match id {
            Some(tid) => s.serialize_some(&tid.0),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<TableId>, D::Error> {
        Ok(Option::<u64>::deserialize(d)?.map(TableId))
    }
}

mod seat_map_serde {
    use std::collections::BTreeMap;

    use poker_core::UserId;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<u8, UserId>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let raw: BTreeMap<u8, u64> = map.iter().map(|(&seat, &uid)| (seat, uid.0)).collect();
        raw.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<u8, UserId>, D::Error> {
        let raw = BTreeMap::<u8, u64>::deserialize(d)?;
        Ok(raw.into_iter().map(|(seat, uid)| (seat, UserId(uid))).collect())
    }
}
