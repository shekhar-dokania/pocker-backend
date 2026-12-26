//! Core data types, commands, events, errors, hand records, and redacted player views.

use core::fmt;

use poker_eval::{Card, HandCategory};

/// Default Run It Twice offer timeout in milliseconds (`8s`).
pub const DEFAULT_RIT_OFFER_MS: u64 = 8_000;

/// Default waitlist seat claim window in milliseconds (`45s`).
pub const DEFAULT_WAITLIST_CLAIM_MS: u64 = 45_000;

/// Default anti-rathole ("going south") cooldown window in milliseconds (`60 minutes`).
pub const DEFAULT_RATHOLE_COOLDOWN_MS: u64 = 60 * 60 * 1_000;

/// Maximum virtual chip amount permitted for blinds, antes, buy-ins, and caps (10 billion Play Chips).
pub const MAX_CHIPS: u64 = 10_000_000_000;

/// Maximum discrete timebank chips that may be activated during a single turn.
pub const MAX_TIMEBANK_CHIPS_PER_TURN: u8 = 2;

/// Cooldown after a disconnect grace timer ends before a new disconnect can pause the action clock.
pub const DISCONNECT_GRACE_COOLDOWN_MS: u64 = 10_000;

/// Rolling window (15 minutes) over which disconnect grace activations are capped per player per table.
pub const DISCONNECT_GRACE_WINDOW_MS: u64 = 15 * 60 * 1_000;

/// Maximum disconnect grace activations granted per player within [`DISCONNECT_GRACE_WINDOW_MS`].
pub const MAX_DISCONNECT_GRACES_PER_WINDOW: usize = 2;

/// Maximum decision window (ms) restored when a player reconnects during active disconnect grace on a clocked table.
pub const RECONNECT_ACTION_WINDOW_MS: u64 = 10_000;

/// Number of consecutive regular action-clock timeouts before auto-sit-out triggers.
pub const CONSECUTIVE_TIMEOUTS_FOR_SITOUT: u8 = 3;

/// Number of consecutive dealt hands missed while offline before auto-sit-out triggers.
pub const OFFLINE_HANDS_FOR_SITOUT: u8 = 2;

/// Wall-clock duration (`2 minutes`) continuously offline before auto-sit-out triggers.
pub const OFFLINE_AUTO_SITOUT_MS: u64 = 2 * 60 * 1_000;

/// Wall-clock duration (`15 minutes`) sitting out on a cash table before auto-stand-up triggers.
pub const CASH_SITOUT_AUTO_STANDUP_MS: u64 = 15 * 60 * 1_000;

/// Unique player identifier.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UserId(pub u64);

impl From<u64> for UserId {
    #[inline]
    fn from(v: u64) -> Self {
        Self(v)
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "u{}", self.0)
    }
}

/// Unique table identifier.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TableId(pub u64);

impl From<u64> for TableId {
    #[inline]
    fn from(v: u64) -> Self {
        Self(v)
    }
}

/// Unique club identifier (for club-hosted tables).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ClubId(pub u64);

impl From<u64> for ClubId {
    #[inline]
    fn from(v: u64) -> Self {
        Self(v)
    }
}

/// Unique hand identifier within a table or global history stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HandId(pub u64);

impl From<u64> for HandId {
    #[inline]
    fn from(v: u64) -> Self {
        Self(v)
    }
}

/// Unique ledger grant / top-up identifier for idempotency.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GrantId(pub u64);

impl From<u64> for GrantId {
    #[inline]
    fn from(v: u64) -> Self {
        Self(v)
    }
}

/// Provenance tag distinguishing external cash top-ups from internal tournament grants.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum StackGrantSource {
    /// External cash top-up or approved club buy-in reload. Rejected in `tournament_mode`.
    #[default]
    External,
    /// Internal tournament rebuy / add-on issued exclusively by `TournamentManager`.
    TournamentInternal,
}

/// Supported poker variants.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum Variant {
    /// No-Limit Texas Hold'em (2 hole cards, uncapped bets).
    Nlh,
    /// Pot-Limit Omaha 4-card (4 hole cards, exact 2-of-4 hand eval, pot-limit bets).
    Plo4,
    /// Pot-Limit Omaha 5-card (5 hole cards, exact 2-of-5 hand eval, pot-limit bets).
    Plo5,
    /// Round of Each (`NLH <-> PLO4` alternating every full dealer orbit).
    Roe,
}

impl Variant {
    /// Returns `true` if this variant is Round of Each (`NLH <-> PLO4`).
    #[inline]
    pub const fn is_roe(self) -> bool {
        matches!(self, Self::Roe)
    }

    /// Returns `true` if this variant is an Omaha game (`PLO4` or `PLO5`).
    #[inline]
    pub const fn is_omaha(self) -> bool {
        matches!(self, Self::Plo4 | Self::Plo5)
    }
}

/// Bomb pot scheduling rule for a table.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum BombPotRule {
    /// Triggered manually via `QueueBombPot` or `StartHand { force_bomb_pot: true }`.
    Manual {
        /// Bomb pot ante posted by each active seat.
        ante: u64,
        /// Whether to deal two independent 5-card boards.
        double_board: bool,
    },
    /// Automatically triggered every `n` hands (and may also be triggered manually).
    EveryNHands {
        /// Interval in hands (`n >= 1`).
        n: u32,
        /// Bomb pot ante posted by each active seat.
        ante: u64,
        /// Whether to deal two independent 5-card boards.
        double_board: bool,
    },
}

/// Table rules and timer configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TableConfig {
    /// Game variant (`Nlh`, `Plo4`, `Plo5`, or `Roe`).
    pub variant: Variant,
    /// Maximum number of seats (`2..=9`).
    pub max_seats: u8,
    /// Small blind amount in chips.
    pub small_blind: u64,
    /// Big blind amount in chips.
    pub big_blind: u64,
    /// Per-player ante (or Big Blind Ante amount when `big_blind_ante` is `true`).
    pub ante: u64,
    /// When `true`, only the big blind posts `ante` as dead money.
    pub big_blind_ante: bool,
    /// Minimum initial buy-in in chips.
    pub min_buyin: u64,
    /// Maximum initial buy-in in chips.
    pub max_buyin: u64,
    /// Optional per-turn action clock in milliseconds (`None` = unlimited).
    pub action_clock_ms: Option<u64>,
    /// Per-chip timebank duration in milliseconds (`0` disables timebank).
    pub timebank_initial_ms: u64,
    /// Maximum discrete timebank chips per player (`0..=10`).
    pub timebank_max_chips: u8,
    /// Number of hands between timebank replenishments (`0` = never replenish).
    pub timebank_replenish_hands: u32,
    /// Grace timer duration in milliseconds when the acting player is disconnected.
    pub disconnect_grace_ms: u64,
    /// Whether UTG straddles (`2 * big_blind`) are enabled.
    pub allow_utg_straddle: bool,
    /// Whether Mississippi (button) straddles (`2 * big_blind`) are enabled.
    pub allow_mississippi_straddle: bool,
    /// Whether Run It Twice mutual-consent offers are enabled on all-in runouts.
    pub allow_run_it_twice: bool,
    /// Optional bomb pot rule.
    pub bomb_pot_rule: Option<BombPotRule>,
    /// Whether Rabbit Hunting is permitted when a hand ends before the River without showdown.
    pub allow_rabbit_hunt: bool,
    /// Whether player buy-ins and reloads require floor/host approval (`false` = instant).
    pub require_buyin_approval: bool,
    /// Optional virtual play-chip Club Pool rate in basis points (`0..=1000`, i.e. `0%..=10%`). `0` = disabled.
    pub club_pool_bps: u16,
    /// Maximum virtual play chips deducted per hand for the Club Pool (required `> 0` when `club_pool_bps > 0`).
    pub club_pool_cap_chips: u64,
    /// When `true` (default), no Club Pool deduction occurs on hands ending before a flop is dealt.
    pub club_pool_no_flop_no_drop: bool,
    /// When `true`, enforces tournament table invariants (no player stand-up, no straddles, no Run It Twice,
    /// sitting-out seats stay dealt in, and busted seats emit `PlayerEliminated` and are vacated).
    pub tournament_mode: bool,
}

/// Staged blind and ante level update awaiting the next hand boundary.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PendingBlinds {
    /// Next small blind amount in chips.
    pub small_blind: u64,
    /// Next big blind amount in chips.
    pub big_blind: u64,
    /// Next per-player ante (or Big Blind Ante amount when `big_blind_ante` is `true`).
    pub ante: u64,
    /// When `true`, only the big blind posts `ante` as dead money.
    pub big_blind_ante: bool,
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

impl TableConfig {
    /// Smallest clean denomination unit for the table (`gcd(small_blind, big_blind, ante)`).
    /// Returns `10` for `10/20`, `5` for `5/10`, `25` for `25/50`, `50` for `50/100`, `1` for `1/2`.
    pub fn chip_unit(&self) -> u64 {
        let base = if self.small_blind > 0 {
            gcd_u64(self.small_blind, self.big_blind)
        } else {
            self.big_blind
        };
        let with_ante = if self.ante > 0 {
            gcd_u64(base, self.ante)
        } else {
            base
        };
        with_ante.max(1)
    }

    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<(), EngineError> {
        if !(2..=9).contains(&self.max_seats) {
            return Err(EngineError::InvalidConfig("max_seats must be 2..=9"));
        }
        if self.big_blind == 0 {
            return Err(EngineError::InvalidConfig("big_blind must be > 0"));
        }
        if self.small_blind > MAX_CHIPS || self.big_blind > MAX_CHIPS {
            return Err(EngineError::InvalidConfig("blinds exceed MAX_CHIPS"));
        }
        if self.ante > MAX_CHIPS {
            return Err(EngineError::InvalidConfig("ante exceeds MAX_CHIPS"));
        }
        if self.small_blind > self.big_blind {
            return Err(EngineError::InvalidConfig(
                "small_blind must be <= big_blind",
            ));
        }
        if self.min_buyin == 0 || self.min_buyin > self.max_buyin {
            return Err(EngineError::InvalidConfig(
                "min_buyin must be > 0 and <= max_buyin",
            ));
        }
        if self.max_buyin > MAX_CHIPS {
            return Err(EngineError::InvalidConfig("max_buyin exceeds MAX_CHIPS"));
        }
        if self.timebank_initial_ms > 120_000 {
            return Err(EngineError::InvalidConfig(
                "timebank_initial_ms must be <= 120_000",
            ));
        }
        if self.timebank_max_chips > 10 {
            return Err(EngineError::InvalidConfig(
                "timebank_max_chips must be <= 10",
            ));
        }
        match self.bomb_pot_rule {
            Some(BombPotRule::EveryNHands { n: 0, .. }) => {
                return Err(EngineError::InvalidConfig(
                    "bomb pot EveryNHands interval must be >= 1",
                ));
            }
            Some(BombPotRule::Manual { ante, .. })
            | Some(BombPotRule::EveryNHands { ante, .. })
                if ante > MAX_CHIPS =>
            {
                return Err(EngineError::InvalidConfig(
                    "bomb pot ante exceeds MAX_CHIPS",
                ));
            }
            _ => {}
        }
        if self.club_pool_bps > 1_000 {
            return Err(EngineError::InvalidConfig("club_pool_bps must be <= 1000"));
        }
        if self.club_pool_bps > 0 && self.club_pool_cap_chips == 0 {
            return Err(EngineError::InvalidConfig(
                "club_pool_cap_chips must be > 0 when club_pool_bps > 0",
            ));
        }
        if self.club_pool_cap_chips > MAX_CHIPS {
            return Err(EngineError::InvalidConfig(
                "club_pool_cap_chips exceeds MAX_CHIPS",
            ));
        }
        Ok(())
    }
}

/// Player betting action.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum BetAction {
    /// Surrender hand and forfeit claim to pots.
    Fold,
    /// Pass action when no bet is owed (`to_call == 0`).
    Check,
    /// Match the current bet (or go all-in if stack is smaller).
    Call,
    /// Open betting on a street with `current_bet == 0`.
    Bet(u64),
    /// Increase the street bet to the given total street amount.
    RaiseTo(u64),
}

/// Client-configured automatic pre-action for the upcoming turn.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum PreAction {
    /// Clear any queued pre-action.
    None,
    /// Check if legal, otherwise fold.
    CheckOrFold,
    /// Check only (automatically cleared if facing a bet).
    Check,
    /// Call up to `expected_bet` on the current street (automatically cleared if bet escalates above `expected_bet`).
    Call {
        /// Maximum total street bet the player consents to call.
        expected_bet: u64,
    },
    /// Automatically check when facing no bet or call any wager amount.
    CallAny,
    /// Fold immediately when turn arrives.
    Fold,
}

/// Post-hand hole-card reveal selection (`Show One / Show Both / Muck`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ShowMask {
    /// Keep all cards hidden (muck).
    None,
    /// Reveal only the first hole card (`bit 0`).
    First,
    /// Reveal only the second hole card (`bit 1`).
    Second,
    /// Reveal all dealt hole cards (`0b11` for NLH, `0b1111` for PLO4, `0b11111` for PLO5).
    Both,
    /// Explicit bitmask of cards to reveal (`bit i` corresponds to hole card `i`).
    Custom(u8),
}

impl ShowMask {
    /// Convert into a bitmask bounded by `num_cards`.
    pub const fn to_bits(self, num_cards: usize) -> u8 {
        let all = if num_cards >= 8 {
            0xFF
        } else {
            (1u8 << num_cards) - 1
        };
        match self {
            Self::None => 0,
            Self::First => 0b0001 & all,
            Self::Second => 0b0010 & all,
            Self::Both => all,
            Self::Custom(m) => m & all,
        }
    }
}

/// Kind of live preflop straddle posted.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum StraddleKind {
    /// UTG (left of big blind) straddle.
    Utg,
    /// Mississippi (button) straddle.
    Mississippi,
}

/// Betting street progression.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Street {
    /// Initial hole-card betting round.
    Preflop,
    /// 3-card community flop round.
    Flop,
    /// 4th community card round.
    Turn,
    /// 5th community card round.
    River,
}

/// High-level table lifecycle phase.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum TablePhase {
    /// Table has not yet completed a hand or is idle waiting for `StartHand`.
    WaitingForHand,
    /// Active hand is in a betting round awaiting a player's `BetAction`.
    Betting,
    /// All-in runout eligible for Run It Twice; waiting for contenders' responses.
    AwaitingRitConsent,
    /// Most recent hand has settled; post-hand `ShowCards` and `RabbitHunt` are allowed.
    BetweenHands,
}

/// A contested pot slice (main pot at index 0, followed by side pots).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pot {
    /// Total chips in this pot slice.
    pub amount: u64,
    /// Seat indices eligible to win this pot slice at showdown.
    pub eligible_seats: Vec<u8>,
}

/// Commands accepted by the pure table FSM (`apply`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EngineCommand {
    /// Seat a player at `seat` with initial `buyin`.
    SeatPlayer {
        /// Player identifier.
        player_id: UserId,
        /// Player display name snapshot for hand records / views.
        display_name: String,
        /// Target seat index (`0..max_seats`).
        seat: u8,
        /// Initial chip stack (`min_buyin..=max_buyin`).
        buyin: u64,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Remove a player from their seat (deferred until hand end if currently in a hand).
    StandUp {
        /// Player requesting to stand up.
        player_id: UserId,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Toggle sitting-out status for a seated player.
    SetSitOut {
        /// Target player.
        player_id: UserId,
        /// Whether to sit out (`true`) or return to active (`false`).
        sitting_out: bool,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Opt in or out of posting eligible straddles (`2 * big_blind`).
    SetStraddle {
        /// Target player.
        player_id: UserId,
        /// Whether the player opts to straddle when eligible.
        enabled: bool,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Queue a manual bomb pot for the next hand.
    QueueBombPot {
        /// Override ante (`None` uses table rule ante or `big_blind`).
        ante: Option<u64>,
        /// Whether to deal two independent boards (`None` uses table rule or `false`).
        double_board: Option<bool>,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Add a player to the table waitlist.
    JoinWaitlist {
        /// Player joining the waitlist.
        player_id: UserId,
        /// Display name snapshot.
        display_name: String,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Claim an offered open seat from the waitlist within the claim window.
    ClaimWaitlistSeat {
        /// Player claiming the seat.
        player_id: UserId,
        /// Target open seat index.
        seat: u8,
        /// Initial chip stack (`min_buyin..=max_buyin`).
        buyin: u64,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Apply an idempotent chip grant/top-up (`pending_topup` if mid-hand).
    ApplyStackGrant {
        /// Target seated player.
        player_id: UserId,
        /// Positive chip amount to credit.
        amount: u64,
        /// Idempotency key for this grant.
        grant_id: GrantId,
        /// Source provenance (external grants are forbidden in `tournament_mode`).
        source: StackGrantSource,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Floor/host stack adjustment applied between hands with a public notice event.
    AdjustStack {
        /// Target seat index.
        seat: u8,
        /// Signed chip delta.
        delta: i64,
        /// Human-readable reason for the audit trail.
        reason: String,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Start a new hand using a deterministic 256-bit seed.
    StartHand {
        /// 256-bit ChaCha20 deck shuffle seed.
        rng_seed: [u8; 32],
        /// Force this hand to be a bomb pot regardless of cadence.
        force_bomb_pot: bool,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Submit a player's betting action for the active turn.
    PlayerAction {
        /// Acting player.
        player_id: UserId,
        /// Turn token matching the active turn for idempotency and staleness checks.
        turn_token: u64,
        /// Betting action to execute.
        action: BetAction,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Configure or clear a player's queued pre-action.
    SetPreAction {
        /// Target player.
        player_id: UserId,
        /// Pre-action rule.
        pre_action: PreAction,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Respond to an active Run It Twice offer.
    RespondRunItTwice {
        /// Contender responding to the offer.
        player_id: UserId,
        /// `true` to accept two runouts, `false` to run once.
        accept: bool,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Reveal or muck hole cards after a hand settles.
    ShowCards {
        /// Player revealing or mucking their cards from the completed hand.
        player_id: UserId,
        /// Selection of cards to reveal.
        mask: ShowMask,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Request to peek at the next undealt street after an early non-showdown win.
    RequestRabbitHunt {
        /// Seated player or participant requesting the rabbit hunt.
        player_id: UserId,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Update a player's connection state (triggers or cancels `DisconnectGraceTimer`).
    SetConnectionState {
        /// Target player.
        player_id: UserId,
        /// Current connection status.
        connected: bool,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Pause table timers immediately.
    PauseTable {
        /// Reason shown to table participants.
        reason: String,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Resume table timers.
    ResumeTable {
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Update table configuration (applied immediately between hands, or queued for next hand).
    UpdateRules {
        /// New configuration to apply.
        next_config: TableConfig,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Advance time to fire expired action clocks, timebanks, grace timers, RIT offers, or waitlist offers.
    Tick {
        /// Current deterministic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Manager kick: remove a player from their seat without banning, auto-folding mid-hand if needed.
    ManagerKick {
        /// Target player identifier.
        player_id: UserId,
        /// Optional expected seat index guard.
        expected_seat: Option<u8>,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Manually activate the acting player's personal timebank for the current turn.
    ActivateTimebank {
        /// Acting player requesting timebank activation.
        player_id: UserId,
        /// Expected hand ID (`0` skips hand ID check).
        hand_id: u64,
        /// Expected turn token for idempotent turn correlation.
        turn_token: u64,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Clear a completed showdown/between-hands felt back to `WaitingForHand`.
    ClearFinishedHand {
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Update blinds and ante (applied immediately between hands, or staged in `pending_blinds` mid-hand).
    UpdateBlinds {
        /// Next small blind amount in chips.
        small_blind: u64,
        /// Next big blind amount in chips.
        big_blind: u64,
        /// Next per-player ante (or Big Blind Ante amount when `big_blind_ante` is `true`).
        ante: u64,
        /// When `true`, only the big blind posts `ante` as dead money.
        big_blind_ante: bool,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
    /// Set or clear the `pause_after_hand` flag (blocks `StartHand` / auto-deal between hands while `true`).
    SetPauseAfterHand {
        /// When `true`, block starting new hands once between hands until cleared with `false`.
        paused: bool,
        /// Command timestamp in milliseconds.
        now_ms: u64,
    },
}

/// Pot award entry emitted when a pot slice is distributed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PotAwardDetail {
    /// Pot index (`0` = main pot).
    pub pot_index: usize,
    /// Board index (`0` = main/Board A, `1` = Board B or RIT Run 2).
    pub board_index: u8,
    /// Winning seat index.
    pub seat: u8,
    /// Winning player ID.
    pub player_id: UserId,
    /// Chips awarded to this seat from this pot/board.
    pub amount: u64,
}

/// Showdown evaluation detail for a single seat on a single board.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShowdownEvalDetail {
    /// Board index (`0` or `1`).
    pub board_index: u8,
    /// Seat index.
    pub seat: u8,
    /// Player ID.
    pub player_id: UserId,
    /// Evaluated hand category.
    pub category: HandCategory,
    /// Exact best 5 cards forming the hand.
    pub best_five: [Card; 5],
}

/// Events emitted by `apply` describing every deterministic state transition.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum EngineEvent {
    /// Player took a seat.
    PlayerSeated {
        /// Seated player ID.
        player_id: UserId,
        /// Assigned seat index.
        seat: u8,
        /// Starting stack.
        buyin: u64,
    },
    /// Player stood up immediately or was removed at hand completion.
    PlayerStoodUp {
        /// Player ID.
        player_id: UserId,
        /// Vacated seat index.
        seat: u8,
        /// Chips cashed out (`stack + pending_topup`).
        cashout: u64,
        /// Authoritative total chips brought into this sit-down session (buy-in + top-ups + positive adjustments).
        session_chips_in: u64,
        /// Cumulative chips removed earlier in this session via negative floor adjustments.
        session_chips_out_offset: u64,
        /// Authoritative number of hands dealt to this player during this sit-down session.
        hands_played: u32,
    },
    /// Player marked to stand up once the active hand finishes.
    StandUpDeferred {
        /// Player ID.
        player_id: UserId,
        /// Seat index.
        seat: u8,
    },
    /// Player sit-out state changed.
    SitOutChanged {
        /// Player ID.
        player_id: UserId,
        /// Seat index.
        seat: u8,
        /// New sitting-out status (or scheduled for next hand).
        sitting_out: bool,
    },
    /// Player joined the waitlist.
    WaitlistJoined {
        /// Player ID.
        player_id: UserId,
        /// Position in queue (`0`-based).
        position: usize,
    },
    /// An open seat was offered to the head of the waitlist.
    WaitlistSeatOffered {
        /// Player ID receiving the offer.
        player_id: UserId,
        /// Claim window deadline in milliseconds.
        deadline_ms: u64,
    },
    /// A waitlist claim window expired without claiming.
    WaitlistOfferExpired {
        /// Player ID whose offer expired.
        player_id: UserId,
    },
    /// Stack grant applied (immediately or queued as `pending_topup`).
    StackGrantApplied {
        /// Target player ID.
        player_id: UserId,
        /// Target seat index.
        seat: u8,
        /// Chip amount added.
        amount: u64,
        /// Idempotency grant ID.
        grant_id: GrantId,
        /// `true` if queued for the next hand because a hand is in progress.
        pending: bool,
    },
    /// Floor stack adjustment applied between hands.
    StackAdjusted {
        /// Target seat index.
        seat: u8,
        /// Target player ID.
        player_id: UserId,
        /// Signed chip delta.
        delta: i64,
        /// Resulting stack.
        new_stack: u64,
        /// Reason string.
        reason: String,
    },
    /// Bomb pot queued for the next hand.
    BombPotQueued {
        /// Bomb pot ante.
        ante: u64,
        /// Whether two boards will be dealt.
        double_board: bool,
    },
    /// A new hand started.
    HandStarted {
        /// Assigned hand ID.
        hand_id: HandId,
        /// Dealer button seat index.
        dealer_seat: u8,
        /// Small blind seat (if applicable).
        sb_seat: Option<u8>,
        /// Big blind seat (if applicable).
        bb_seat: Option<u8>,
        /// Straddle seat and kind (if posted).
        straddle: Option<(u8, StraddleKind)>,
        /// Whether this hand is a bomb pot.
        is_bomb_pot: bool,
        /// Whether this hand deals two simultaneous boards.
        is_double_board: bool,
        /// Active seats dealt into the hand.
        participants: Vec<u8>,
    },
    /// Forced blind, ante, straddle, or bomb-pot ante posted.
    ForcedBetPosted {
        /// Seat index.
        seat: u8,
        /// Player ID.
        player_id: UserId,
        /// Chips posted.
        amount: u64,
        /// Description kind (`"ante"`, `"bba"`, `"sb"`, `"bb"`, `"straddle"`, `"bomb_ante"`).
        kind: &'static str,
    },
    /// Turn shifted to an active seat.
    TurnStarted {
        /// Acting seat index.
        seat: u8,
        /// Acting player ID.
        player_id: UserId,
        /// Unique turn token for idempotent `PlayerAction`.
        turn_token: u64,
        /// Deadline timestamp if a clock/grace timer is active.
        deadline_ms: Option<u64>,
    },
    /// A betting action was applied.
    ActionApplied {
        /// Acting seat index.
        seat: u8,
        /// Acting player ID.
        player_id: UserId,
        /// Executed action.
        action: BetAction,
        /// Chips moved from stack into street bet (`0` for Check/Fold).
        chips_committed: u64,
        /// Resulting street bet for this seat.
        street_bet: u64,
        /// Whether the player is now all-in (`stack == 0`).
        is_all_in: bool,
        /// Whether this action was auto-executed (pre-action, clock expiry, or grace expiry).
        is_auto: bool,
    },
    /// Duplicate idempotent action recognized without mutating state.
    ActionDeduplicated {
        /// Player ID.
        player_id: UserId,
        /// Deduplicated turn token.
        turn_token: u64,
    },
    /// Queued pre-action was cleared because the bet escalated or street advanced.
    PreActionCleared {
        /// Seat index.
        seat: u8,
        /// Player ID.
        player_id: UserId,
    },
    /// Uncalled excess bet was returned to a player's stack.
    UncalledBetReturned {
        /// Seat index.
        seat: u8,
        /// Player ID.
        player_id: UserId,
        /// Chips returned.
        amount: u64,
    },
    /// Community cards were dealt to a board.
    BoardDealt {
        /// Board index (`0` = main/Board A, `1` = Board B or RIT Run 2).
        board_index: u8,
        /// Street reached.
        street: Street,
        /// Newly dealt cards on this street.
        cards: Vec<Card>,
    },
    /// Run It Twice consent offer opened for all-in contenders.
    RitOffered {
        /// Seats that must consent.
        contenders: Vec<u8>,
        /// Deadline timestamp in milliseconds.
        deadline_ms: u64,
    },
    /// A contender responded to a Run It Twice offer.
    RitResponded {
        /// Responding seat index.
        seat: u8,
        /// Player ID.
        player_id: UserId,
        /// Decision (`true` = accept).
        accept: bool,
    },
    /// Run It Twice resolved (`accepted == true` means two boards will run).
    RitResolved {
        /// Whether Run It Twice was mutually accepted.
        accepted: bool,
    },
    /// Showdown cards revealed and evaluated.
    ShowdownEvaluated {
        /// Evaluations per board and revealed seat.
        evaluations: Vec<ShowdownEvalDetail>,
    },
    /// Pots distributed to winners.
    PotsAwarded {
        /// Individual award entries.
        awards: Vec<PotAwardDetail>,
    },
    /// Hand completed and full record extracted.
    HandCompleted(CompletedHandRecord),
    /// Player voluntarily showed or mucked cards post-hand.
    CardsShown {
        /// Player ID.
        player_id: UserId,
        /// Seat index.
        seat: u8,
        /// Revealed bitmask.
        mask: u8,
        /// Cards exposed according to `mask` (`None` slots remain hidden).
        revealed_cards: Vec<Option<Card>>,
    },
    /// Post-hand Rabbit Hunt cards peeked (strictly marked `not_dealt: true`).
    RabbitHuntRevealed {
        /// Undealt cards for the requested peek.
        cards: Vec<Card>,
        /// Always `true` to distinguish from active board cards.
        not_dealt: bool,
    },
    /// Acting player's timebank activated after action clock expiry.
    TimebankActivated {
        /// Seat index.
        seat: u8,
        /// Player ID.
        player_id: UserId,
        /// New deadline timestamp in milliseconds.
        deadline_ms: u64,
    },
    /// Disconnect grace timer started for disconnected acting player.
    DisconnectGraceStarted {
        /// Seat index.
        seat: u8,
        /// Player ID.
        player_id: UserId,
        /// Grace deadline timestamp in milliseconds.
        deadline_ms: u64,
    },
    /// Disconnect grace timer cancelled on reconnect.
    DisconnectGraceCancelled {
        /// Seat index.
        seat: u8,
        /// Player ID.
        player_id: UserId,
    },
    /// Table paused.
    TablePaused {
        /// Reason string.
        reason: String,
    },
    /// Table resumed.
    TableResumed,
    /// Table rules updated (immediately or at hand boundary).
    RulesUpdated {
        /// Active configuration after update.
        config: TableConfig,
    },
    /// Completed showdown felt cleared back to `WaitingForHand`.
    FinishedHandCleared,
    /// Player finished a tournament-mode hand with zero chips and their seat was vacated.
    PlayerEliminated {
        /// Eliminated player ID.
        player_id: UserId,
        /// Vacated seat index.
        seat: u8,
        /// Sorted, deduplicated winner IDs of the pot(s) that eliminated this player.
        eliminated_by: Vec<UserId>,
        /// Player's stack at the start of the hand (used for TDA simultaneous-bust tie-breaking).
        starting_stack: u64,
        /// Hand ID in which the player was eliminated.
        hand_id: u64,
    },
}

/// Errors returned by `apply`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EngineError {
    /// Invalid table configuration parameter.
    InvalidConfig(&'static str),
    /// Seat index out of `0..max_seats` bounds.
    InvalidSeat(u8),
    /// Target seat is already occupied.
    SeatOccupied(u8),
    /// Target seat is empty.
    SeatEmpty(u8),
    /// Player is already seated at the table.
    PlayerAlreadySeated(UserId),
    /// Player is not seated at the table.
    PlayerNotSeated(UserId),
    /// Player is already on the waitlist.
    AlreadyOnWaitlist(UserId),
    /// Player does not hold an active waitlist offer for a seat.
    WaitlistOfferNotFound(UserId),
    /// Seat cannot be taken directly while a waitlisted player holds priority.
    WaitlistPriority,
    /// Buy-in outside `[min_buyin, max_buyin]`.
    InvalidBuyin {
        /// Provided buy-in.
        buyin: u64,
        /// Minimum allowed buy-in.
        min: u64,
        /// Maximum allowed buy-in.
        max: u64,
    },
    /// Player stood up with more than `min_buyin` and tried to rebuy for less before cooldown expired.
    RatholeCooldown {
        /// Minimum buy-in required during cooldown (player's previous exiting stack).
        required_min_buyin: u64,
        /// Remaining cooldown duration in seconds.
        remaining_secs: u64,
    },
    /// Invalid chip amount or stack underflow.
    InvalidAmount(&'static str),
    /// Table is currently paused.
    TablePaused,
    /// Operation is not allowed while a hand is in progress.
    HandInProgress,
    /// No active hand is currently running.
    NoActiveHand,
    /// Fewer than 2 eligible funded players are available to start a hand.
    NotEnoughPlayers,
    /// Action arrived for a stale or mismatched turn token/player.
    StaleTurn,
    /// Action is illegal in the current betting state.
    InvalidAction(&'static str),
    /// Player is not an eligible contender in the current Run It Twice offer.
    NotRitContender(UserId),
    /// Run It Twice is not currently awaiting consent.
    NotAwaitingRit,
    /// ShowCards called when no completed hand is available or player was not dealt into it.
    ShowCardsUnavailable,
    /// Rabbit Hunt is disabled or unavailable (e.g. hand reached River or Showdown, or already peeked).
    RabbitHuntUnavailable(&'static str),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RatholeCooldown {
                required_min_buyin,
                remaining_secs,
            } => {
                let mins = remaining_secs / 60;
                let secs = remaining_secs % 60;
                if mins > 0 {
                    write!(
                        f,
                        "Anti-rathole cooldown active: buy in for at least {required_min_buyin} chips or wait {mins}m {secs}s."
                    )
                } else {
                    write!(
                        f,
                        "Anti-rathole cooldown active: buy in for at least {required_min_buyin} chips or wait {secs}s."
                    )
                }
            }
            _ => write!(f, "{self:?}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// Single ordered event in a completed hand's timeline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandTimelineEntry {
    /// Street on which the event occurred.
    pub street: Street,
    /// Structured timeline event payload.
    pub kind: TimelineEventKind,
}

/// Structured timeline entry inside [`CompletedHandRecord`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TimelineEventKind {
    /// Small or big blind posted.
    PostBlind {
        /// Seat index.
        seat: u8,
        /// Chips posted.
        amount: u64,
        /// `true` for small blind, `false` for big blind.
        is_small_blind: bool,
    },
    /// Regular ante or Big Blind Ante posted.
    PostAnte {
        /// Seat index.
        seat: u8,
        /// Chips posted.
        amount: u64,
        /// `true` if posted as Big Blind Ante dead money.
        is_big_blind_ante: bool,
    },
    /// Preflop straddle posted.
    Straddle {
        /// Seat index.
        seat: u8,
        /// Straddle type.
        kind: StraddleKind,
        /// Chips posted.
        amount: u64,
    },
    /// Bomb pot ante posted.
    BombPotAnte {
        /// Seat index.
        seat: u8,
        /// Chips posted.
        amount: u64,
    },
    /// Player checked.
    Check {
        /// Seat index.
        seat: u8,
    },
    /// Player opened betting.
    Bet {
        /// Seat index.
        seat: u8,
        /// Bet amount.
        amount: u64,
    },
    /// Player called.
    Call {
        /// Seat index.
        seat: u8,
        /// Chips added to call.
        amount: u64,
    },
    /// Player raised to a street total.
    RaiseTo {
        /// Seat index.
        seat: u8,
        /// Target street bet total.
        amount: u64,
    },
    /// Player folded.
    Fold {
        /// Seat index.
        seat: u8,
    },
    /// Auto-action triggered by disconnect grace or clock expiry.
    DisconnectAutoAction {
        /// Seat index.
        seat: u8,
        /// Auto-executed action (`Check` or `Fold`).
        action: BetAction,
    },
    /// Pot slice formed at street completion.
    SidePotFormed {
        /// Pot index (`0` = main pot).
        pot_index: usize,
        /// Total chips in pot slice.
        amount: u64,
        /// Seats eligible to win this pot.
        eligible_seats: Vec<u8>,
    },
    /// Run It Twice mutual consent resolution.
    RitConsent {
        /// Whether all contenders accepted.
        accepted: bool,
        /// Contender seats.
        contenders: Vec<u8>,
    },
    /// Community cards dealt.
    BoardDealt {
        /// Board index (`0` or `1`).
        board_index: u8,
        /// Newly dealt cards.
        cards: Vec<Card>,
    },
    /// Showdown evaluation for a revealed contender.
    ShowdownEval {
        /// Board index (`0` or `1`).
        board_index: u8,
        /// Seat index.
        seat: u8,
        /// Hand category.
        category: HandCategory,
        /// Best 5-card hand.
        best_five: [Card; 5],
    },
    /// Pot award payout.
    PotAward {
        /// Pot index.
        pot_index: usize,
        /// Board index.
        board_index: u8,
        /// Winning seat index.
        seat: u8,
        /// Chips awarded.
        amount: u64,
    },
    /// Rabbit hunt peeked cards (never part of actual deal).
    RabbitHuntPeek {
        /// Peeked cards.
        cards: Vec<Card>,
        /// Always `true`.
        not_dealt: bool,
    },
}

/// Participant summary inside [`CompletedHandRecord`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandParticipantRecord {
    /// Seat index.
    pub seat: u8,
    /// Player ID.
    pub player_id: UserId,
    /// Display name snapshot at hand start.
    pub display_name: String,
    /// Stack at the start of the hand (after any pending top-up flush).
    pub starting_stack: u64,
    /// Stack at hand completion.
    pub ending_stack: u64,
    /// Net chip delta (`ending_stack - starting_stack`).
    pub net_delta: i64,
    /// Authoritative dealt hole cards (2 for NLH, 4 for PLO4, 5 for PLO5).
    pub dealt_hole_cards: Vec<Card>,
    /// Bitmask of cards publicly revealed via Showdown or `ShowCards`.
    pub revealed_mask: u8,
}

/// Authoritative completed hand record for async persistence (`poker-history`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletedHandRecord {
    /// Hand identifier.
    pub hand_id: HandId,
    /// Completion timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Table identifier.
    pub table_id: TableId,
    /// Optional club identifier.
    pub club_id: Option<ClubId>,
    /// Game variant.
    pub variant: Variant,
    /// Small blind amount.
    pub small_blind: u64,
    /// Big blind amount.
    pub big_blind: u64,
    /// Configured ante amount.
    pub ante: u64,
    /// Whether Big Blind Ante mode was active.
    pub big_blind_ante: bool,
    /// Straddle seat and kind if a straddle occurred.
    pub straddle: Option<(u8, StraddleKind)>,
    /// Whether this hand was a bomb pot.
    pub is_bomb_pot: bool,
    /// Whether two independent boards were dealt (Double-Board Bomb Pot).
    pub is_double_board: bool,
    /// Whether Run It Twice was accepted.
    pub is_run_it_twice: bool,
    /// Dealer button seat index.
    pub dealer_seat: u8,
    /// Board A (or primary board).
    pub board_a: Vec<Card>,
    /// Board B (for Double-Board Bomb Pot or RIT Run 2).
    pub board_b: Option<Vec<Card>>,
    /// Per-participant hand data (with authoritative dealt cards + reveal mask).
    pub participants: Vec<HandParticipantRecord>,
    /// Ordered timeline of hand events.
    pub timeline: Vec<HandTimelineEntry>,
    /// Pre-deal SHA-256 commitment hash of the upcoming runout + salt.
    pub fairness_hash: Option<String>,
    /// Committed top undealt cards (`<= 10`) revealed after the hand.
    pub fairness_runout: Vec<Card>,
    /// Independent 256-bit hex salt revealed after the hand.
    pub fairness_salt: Option<String>,
    /// Multi-party commit-reveal seed proof (revealed after hand completion).
    pub seed_proof: Option<HandSeedProof>,
}

/// Single player's commit-reveal contribution to a hand's RNG seed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeedContribution {
    /// Participating player ID.
    pub player_id: UserId,
    /// Seat index (`0..max_seats`), used for deterministic seed sorting.
    pub seat: u8,
    /// Client commitment hash sent in phase 1 (`SHA-256(client_secret)`, 64 hex chars).
    pub client_commit: String,
    /// Revealed 32-byte client secret (64 hex chars), `None` if timed out or missing.
    pub client_secret: Option<String>,
    /// Whether `SHA-256(client_secret) == client_commit` succeeded and was mixed into `final_seed`.
    pub verified: bool,
}

/// Complete multi-party commit-reveal seed proof for a dealt hand.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandSeedProof {
    /// Revealed 32-byte OS CSPRNG server seed (64 hex chars). Kept secret server-side until hand completes.
    pub server_seed: String,
    /// Pre-deal SHA-256 commitment (`SHA-256(server_seed)`, 64 hex chars).
    pub server_commit: String,
    /// Deterministic mixed seed (`SHA-256("CP_SEED_V1" || server_seed || verified_client_secrets_by_seat)`, 64 hex chars).
    pub final_seed: String,
    /// Per-seat commit-reveal contributions sorted ascending by `seat`.
    pub contributions: Vec<SeedContribution>,
}

impl CompletedHandRecord {
    /// Returns the canonical `v1` runout commitment preimage if `fairness_salt` is present.
    #[must_use]
    pub fn fairness_preimage(&self) -> Option<String> {
        self.fairness_salt
            .as_deref()
            .map(|salt| poker_eval::format_fairness_preimage(&self.fairness_runout, salt))
    }
}

/// Redacted view of a participant's hole cards in [`PlayerView`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProjectedHoleCards {
    /// Player was not dealt hole cards in the current/last hand.
    NotDealt,
    /// Redacted hole cards (`Some(card)` if visible to the viewer, `None` if hidden).
    Cards(Vec<Option<Card>>),
}

/// Redacted per-seat snapshot inside [`PlayerView`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeatView {
    /// Seat index (`0..max_seats`).
    pub seat: u8,
    /// Occupying player ID.
    pub player_id: UserId,
    /// Player display name.
    pub display_name: String,
    /// Current available chip stack.
    pub stack: u64,
    /// Queued mid-hand top-up waiting for next hand.
    pub pending_topup: u64,
    /// Chips committed on the current street.
    pub street_bet: u64,
    /// Whether the seat is sitting out.
    pub sitting_out: bool,
    /// Whether the player is marked to stand up after the current hand.
    pub leaving_after_hand: bool,
    /// Whether the player is currently connected.
    pub connected: bool,
    /// Whether the player is dealt into the active/last hand.
    pub in_hand: bool,
    /// Whether the player folded in the active hand.
    pub folded: bool,
    /// Whether the player is all-in in the active hand.
    pub all_in: bool,
    /// Remaining timebank reserve in milliseconds.
    pub timebank_ms: u64,
    /// Remaining discrete timebank chips.
    pub timebank_chips: u8,
    /// Queued pre-action (redacted to `None` for non-owning viewers).
    pub pre_action: Option<PreAction>,
    /// Redacted hole cards (always visible to owning `viewer`, otherwise masked by `revealed_mask`).
    pub hole_cards: ProjectedHoleCards,
}

/// Strictly redacted table state view produced by `project_view`.
///
/// Never contains undealt deck cards or hidden opponent hole cards.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlayerView {
    /// Table identifier.
    pub table_id: TableId,
    /// Optional club identifier.
    pub club_id: Option<ClubId>,
    /// Viewer's `UserId`, or `None` for spectators / unprivileged observers.
    pub viewer: Option<UserId>,
    /// Active table configuration.
    pub config: TableConfig,
    /// Active concrete gameplay variant (`Nlh`, `Plo4`, or `Plo5`; reflects current ROE rotation).
    pub active_variant: Variant,
    /// Current lifecycle phase.
    pub phase: TablePhase,
    /// Whether the table is paused.
    pub paused: bool,
    /// Pause reason if paused.
    pub pause_reason: Option<String>,
    /// Current or most recent hand ID.
    pub current_hand_id: Option<HandId>,
    /// Current betting street if a hand is active.
    pub street: Option<Street>,
    /// Dealer button seat index.
    pub dealer_seat: Option<u8>,
    /// Active seat whose turn it is (if in `Betting`).
    pub acting_seat: Option<u8>,
    /// Active turn token (populated for clients; only usable by acting player).
    pub turn_token: Option<u64>,
    /// Current highest street bet.
    pub current_bet: u64,
    /// Minimum raise increment on the current street.
    pub min_raise_increment: u64,
    /// Primary community board (`board_a`).
    pub board_a: Vec<Card>,
    /// Secondary community board (`board_b`, used by Double-Board Bomb Pot or RIT Run 2).
    pub board_b: Option<Vec<Card>>,
    /// Contested main + side pots.
    pub pots: Vec<Pot>,
    /// Dead money waiting to be merged into main pot.
    pub dead_pot: u64,
    /// Active action/timebank deadline in milliseconds (if running).
    pub action_deadline_ms: Option<u64>,
    /// Whether the acting player is currently using their timebank.
    pub using_timebank: bool,
    /// Alias matching `TableSnapshot.is_timebank_active` (`true` while timebank is active).
    pub is_timebank_active: bool,
    /// Active disconnect grace deadline in milliseconds (if running).
    pub grace_deadline_ms: Option<u64>,
    /// Active RIT consent deadline in milliseconds (if in `AwaitingRitConsent`).
    pub rit_deadline_ms: Option<u64>,
    /// Contender seats in the active RIT offer and whether each accepted (`Some(bool)` or `None`).
    pub rit_responses: Vec<(u8, Option<bool>)>,
    /// Rabbit hunt peeked cards if revealed for the last hand (`not_dealt: true`).
    pub rabbit_hunt_cards: Option<Vec<Card>>,
    /// Ordered waitlist of waiting `UserId`s.
    pub waitlist: Vec<UserId>,
    /// Occupied seat views (`None` for empty seats).
    pub seats: Vec<Option<SeatView>>,
    /// Pre-deal SHA-256 commitment hash for the active hand's upcoming board (`None` between hands).
    pub fairness_hash: Option<String>,
    /// Viewer's required minimum buy-in due to an active anti-rathole cooldown (`None` if no cooldown).
    pub viewer_rathole_min_buyin: Option<u64>,
    /// Unix epoch timestamp (`ms`) when the viewer's anti-rathole cooldown expires (`None` if no cooldown).
    pub viewer_rathole_expires_at_ms: Option<u64>,
}
