//! Club Tournament (Multi-Table MTT & Sit & Go) coordinator, clock loop, auto-balancer,
//! table breaker, knockout/PKO bounty resolver, and real-time WS broadcaster.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use poker_auth::ConnId;
use poker_core::{ClubId, GrantId, TableConfig, TableId, UserId, Variant};
use poker_pg::{
    PersistedTournament, PersistedTournamentEntry, PersistedTournamentEvent,
    PersistedTournamentTable, PgClubRepo, PgTournamentRepo,
};
use poker_tournaments::{
    compute_payouts, generate_blind_schedule, initial_seat_draw_with_seed, plan_balance_moves,
    plan_table_break, resolve_knockout_bounty, BalanceMove, BlindLevel, BlindSpeed, BountyMode,
    PayoutScheme, TournamentConfig, TournamentEntryMode, TournamentStartMode, TournamentStatus,
    TournamentTableState,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc as tokio_mpsc, Mutex as TokioMutex};

use crate::actor::{TableActorHandle, TournamentTableEvent, TournamentTableEventHook};
use crate::config::ServerConfig;
use crate::executor::{now_ms, now_secs, spawn_task};
use crate::notifications::NotificationHub;
use crate::remote_config::RemoteConfigService;
use crate::server::{ServerError, ServerHandle};
use crate::ws::{BoundedWsOutbound, TournamentWsEnvelope, TournamentWsEvent};

const MAX_IN_MEMORY_EVENTS: usize = 200;
const MAX_ANNOUNCEMENT_LEN: usize = 160;
const MAX_TOURNAMENT_NAME_LEN: usize = 64;
const HUD_BROADCAST_INTERVAL_MS: u64 = 2_000;
const LAST_MOVED_HISTORY_CAP: usize = 16;
const TOURNAMENT_LIVE_ALERT_KINDS: &[&str] = &[
    "TOURNAMENT_CREATED",
    "TOURNAMENT_STARTING_SOON",
    "TOURNAMENT_STARTED",
    "TOURNAMENT_RESUMED",
    "TOURNAMENT_TABLE_MOVED",
    "TOURNAMENT_FINAL_TABLE",
    "TOURNAMENT_ENTRY_REQUEST",
];

/// Error returned by [`TournamentManager`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TournamentApiError {
    /// Feature disabled via Remote Config (`403 tournaments_disabled`).
    Disabled(&'static str),
    /// Caller lacks required Club Owner/Manager permission (`403 forbidden`).
    Forbidden(&'static str),
    /// Tournament or entry not found (`404 not_found`).
    NotFound(String),
    /// Invalid request or config (`400 invalid_input`).
    BadRequest(String),
    /// State conflict (`409 conflict`).
    Conflict(String),
    /// Hosting credit billing preflight failed (`402 insufficient_credits`).
    Billing(String),
    /// Unexpected internal error (`500 server_error`).
    Internal(String),
}

impl std::fmt::Display for TournamentApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled(m)
            | Self::Forbidden(m) => write!(f, "{m}"),
            Self::NotFound(m)
            | Self::BadRequest(m)
            | Self::Conflict(m)
            | Self::Billing(m)
            | Self::Internal(m) => write!(f, "{m}"),
        }
    }
}

/// Request payload to create a Club Tournament.
#[derive(Clone, Debug, Deserialize)]
pub struct CreateTournamentInput {
    /// Display name (1..=64 chars).
    pub name: String,
    /// Full tournament configuration (`blind_levels` may be empty to auto-generate from `blind_speed`).
    pub config: TournamentConfigInput,
}

/// JSON-friendly tournament configuration input allowing `blind_levels` auto-generation.
#[derive(Clone, Debug, Deserialize)]
pub struct TournamentConfigInput {
    /// Game variant (`"Nlh"`, `"Plo4"`, or `"Plo5"`, case-insensitive).
    pub variant: String,
    /// Maximum seats per child table (`2`, `6`, `8`, or `9`).
    pub table_size: u8,
    /// Minimum entries required to start (`>= 2`).
    pub min_players: u16,
    /// Maximum entries allowed.
    pub max_players: u16,
    /// Starting tournament chip stack per entry.
    pub starting_stack: u64,
    /// Total virtual play-chip entry amount per entry (includes any Club Pool entry fee and bounty).
    pub buyin_chips: u64,
    /// Start trigger mode (`Sng` or `Scheduled`).
    pub start_mode: TournamentStartMode,
    /// Optional scheduled start Unix epoch ms (required when `start_mode == Scheduled`).
    #[serde(default)]
    pub scheduled_start_ms: Option<u64>,
    /// Optional IANA timezone identifier (e.g. `"America/Los_Angeles"`); defaults to `"UTC"` for scheduled tournaments.
    #[serde(default)]
    pub timezone: Option<String>,
    /// Entry mode (`Freezeout`, `Reentry`, or `RebuyAddon`).
    pub entry_mode: TournamentEntryMode,
    /// Max re-entries per player (`Reentry` mode).
    #[serde(default)]
    pub max_reentries: u16,
    /// Number of playing levels where late registration remains open.
    #[serde(default)]
    pub late_reg_levels: u32,
    /// Number of playing levels where rebuys remain open (`RebuyAddon` mode).
    #[serde(default)]
    pub rebuy_levels: u32,
    /// Tournament chips added per rebuy.
    #[serde(default)]
    pub rebuy_chips: u64,
    /// Tournament chips added by add-on.
    #[serde(default)]
    pub addon_chips: u64,
    /// Virtual play-chip cost of add-on.
    #[serde(default)]
    pub addon_cost_chips: u64,
    /// Knockout bounty mode (`None`, `Fixed`, or `Progressive`).
    #[serde(default = "default_bounty_none")]
    pub bounty_mode: BountyMode,
    /// Initial bounty per player carved from `buyin_chips` (`> 0` when `bounty_mode != None`).
    #[serde(default)]
    pub bounty_chips: u64,
    /// Blind progression pacing preset.
    #[serde(default = "default_blind_regular")]
    pub blind_speed: BlindSpeed,
    /// Optional custom blind levels (auto-generated from `blind_speed` if omitted/empty).
    #[serde(default)]
    pub blind_levels: Vec<BlindLevel>,
    /// Payout distribution scheme.
    #[serde(default = "default_payout_top3")]
    pub payout_scheme: PayoutScheme,
    /// Per-turn action clock in milliseconds (`0` disables clock).
    #[serde(default = "default_action_clock_ms")]
    pub action_clock_ms: u64,
    /// Timebank chip duration in milliseconds.
    #[serde(default = "default_timebank_initial_ms")]
    pub timebank_initial_ms: u64,
    /// Discrete timebank chip count (`0..=10`).
    #[serde(default = "default_timebank_max_chips")]
    pub timebank_max_chips: u8,
    /// Whether registrations require Club Owner/Manager approval.
    #[serde(default)]
    pub require_approval: bool,
    /// Optional Club Pool entry fee rate in basis points (`0..=1000`, Owner/Manager-private).
    #[serde(default)]
    pub club_pool_entry_bps: u16,
    /// Whether non-club members may preview and register via the shareable invite link.
    #[serde(default = "default_allow_guest_link")]
    pub allow_guest_link: bool,
}

const fn default_allow_guest_link() -> bool {
    true
}

const fn default_bounty_none() -> BountyMode {
    BountyMode::None
}
const fn default_blind_regular() -> BlindSpeed {
    BlindSpeed::Regular
}
const fn default_payout_top3() -> PayoutScheme {
    PayoutScheme::Top3
}
const fn default_action_clock_ms() -> u64 {
    20_000
}
const fn default_timebank_initial_ms() -> u64 {
    15_000
}
const fn default_timebank_max_chips() -> u8 {
    3
}

/// Director control request payload.
#[derive(Clone, Debug, Deserialize)]
pub struct DirectorActionInput {
    /// Action name (`start_now`, `pause`, `resume`, `trigger_break`, `close_late_reg`,
    /// `cancel`, `approve_entry`, `reject_entry`, `remove_entry`, `announce`).
    pub action: String,
    /// Target user ID for `approve_entry`, `reject_entry`, or `remove_entry`.
    #[serde(default)]
    pub target_user_id: Option<u64>,
    /// Break duration in seconds for `trigger_break` (defaults to `300`, clamped `1..=3600`).
    #[serde(default)]
    pub break_duration_secs: Option<u64>,
    /// Broadcast message for `announce` (trimmed, 1..=160 chars).
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Clone, Debug)]
struct TournamentEntryRecord {
    id: i64,
    user_id: u64,
    display_name: String,
    /// `"pending" | "registered" | "seated" | "eliminated" | "removed" | "finished"`
    status: String,
    entry_count: u32,
    rebuy_count: u32,
    addon_taken: bool,
    table_id: Option<u64>,
    seat_idx: Option<u8>,
    stack_chips: u64,
    current_bounty_chips: u64,
    bounties_won_chips: u64,
    knockouts: u32,
    finish_rank: Option<u32>,
    payout_chips: u64,
    eliminated_by: Vec<u64>,
    eliminated_at_ms: Option<u64>,
    elimination_seq: Option<u64>,
    bust_table_id: Option<u64>,
    bust_hand_id: Option<u64>,
    bust_starting_stack: Option<u64>,
    created_at_ms: u64,
    updated_at_ms: u64,
}

impl TournamentEntryRecord {
    fn to_persisted(&self, tournament_id: i64) -> PersistedTournamentEntry {
        PersistedTournamentEntry {
            id: self.id,
            tournament_id,
            user_id: self.user_id,
            display_name: self.display_name.clone(),
            status: self.status.clone(),
            entry_count: self.entry_count,
            rebuy_count: self.rebuy_count,
            addon_taken: self.addon_taken,
            table_id: self.table_id,
            seat_idx: self.seat_idx,
            stack_chips: self.stack_chips,
            current_bounty_chips: self.current_bounty_chips,
            bounties_won_chips: self.bounties_won_chips,
            knockouts: self.knockouts,
            finish_rank: self.finish_rank,
            payout_chips: self.payout_chips,
            eliminated_by: self.eliminated_by.clone(),
            eliminated_at_ms: self.eliminated_at_ms,
            created_at_ms: self.created_at_ms,
            updated_at_ms: self.updated_at_ms,
        }
    }

    fn from_persisted(p: PersistedTournamentEntry, fallback_seq: u64) -> Self {
        let elimination_seq = if p.status == "eliminated" {
            p.eliminated_at_ms.or(Some(fallback_seq))
        } else {
            None
        };
        Self {
            id: p.id,
            user_id: p.user_id,
            display_name: p.display_name,
            status: p.status,
            entry_count: p.entry_count,
            rebuy_count: p.rebuy_count,
            addon_taken: p.addon_taken,
            table_id: p.table_id,
            seat_idx: p.seat_idx,
            stack_chips: p.stack_chips,
            current_bounty_chips: p.current_bounty_chips,
            bounties_won_chips: p.bounties_won_chips,
            knockouts: p.knockouts,
            finish_rank: p.finish_rank,
            payout_chips: p.payout_chips,
            eliminated_by: p.eliminated_by,
            eliminated_at_ms: p.eliminated_at_ms,
            elimination_seq,
            bust_table_id: None,
            bust_hand_id: None,
            bust_starting_stack: None,
            created_at_ms: p.created_at_ms,
            updated_at_ms: p.updated_at_ms,
        }
    }
}

#[derive(Clone, Debug)]
struct TournamentTableRecord {
    table_id: u64,
    table_number: u32,
    is_final_table: bool,
    /// `"active" | "broken" | "finished"`
    status: String,
    created_at_ms: u64,
    broken_at_ms: Option<u64>,
}

impl TournamentTableRecord {
    fn to_persisted(&self, tournament_id: i64) -> PersistedTournamentTable {
        PersistedTournamentTable {
            tournament_id,
            table_id: self.table_id,
            table_number: self.table_number,
            is_final_table: self.is_final_table,
            status: self.status.clone(),
            created_at_ms: self.created_at_ms,
            broken_at_ms: self.broken_at_ms,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct TournamentEventView {
    id: i64,
    kind: String,
    message: String,
    payload: Value,
    actor_user_id: Option<u64>,
    created_at_ms: u64,
}

#[derive(Clone, Debug)]
struct TournamentRecord {
    id: i64,
    club_id: u64,
    creator_user_id: u64,
    name: String,
    invite_code: String,
    status: TournamentStatus,
    config: TournamentConfig,
    blind_levels: Vec<BlindLevel>,
    current_level_idx: usize,
    level_remaining_ms: u64,
    late_reg_closed: bool,
    prize_pool_chips: u64,
    bounty_pool_chips: u64,
    club_pool_chips: u64,
    total_entries: u32,
    total_rebuys: u32,
    total_addons: u32,
    total_buyin_collected: u64,
    payouts: Vec<u64>,
    entries: HashMap<u64, TournamentEntryRecord>,
    tables: HashMap<u64, TournamentTableRecord>,
    events: VecDeque<TournamentEventView>,
    last_moved_user_ids: Vec<UserId>,
    next_elim_seq: u64,
    next_event_id: i64,
    next_grant_id: u64,
    manual_break_active: bool,
    manual_break_remaining_ms: u64,
    pending_break: bool,
    pre_pause_status: Option<TournamentStatus>,
    pending_break_table_id: Option<u64>,
    created_at_ms: u64,
    started_at_ms: Option<u64>,
    ended_at_ms: Option<u64>,
    updated_at_ms: u64,
    ws_seq: u64,
    last_hud_push_ms: u64,
    clock_task_spawned: bool,
    starting_soon_notified: bool,
    last_tick_ms: u64,
}

impl TournamentRecord {
    fn to_persisted(&self) -> PersistedTournament {
        PersistedTournament {
            id: self.id,
            club_id: self.club_id,
            creator_user_id: self.creator_user_id,
            name: self.name.clone(),
            status: status_to_wire(self.status).to_owned(),
            invite_code: self.invite_code.clone(),
            allow_guest_link: self.config.allow_guest_link,
            config: self.config.clone(),
            blind_levels: self.blind_levels.clone(),
            payouts: self.payouts.clone(),
            current_level_idx: self.current_level_idx as u32,
            level_remaining_ms: self.effective_remaining_ms(),
            late_reg_closed: self.late_reg_closed,
            prize_pool_chips: self.prize_pool_chips,
            club_pool_chips: self.club_pool_chips,
            total_entries: self.total_entries,
            total_rebuys: self.total_rebuys,
            total_addons: self.total_addons,
            created_at_ms: self.created_at_ms,
            started_at_ms: self.started_at_ms,
            ended_at_ms: self.ended_at_ms,
            updated_at_ms: self.updated_at_ms,
        }
    }

    fn effective_remaining_ms(&self) -> u64 {
        if self.manual_break_active {
            self.manual_break_remaining_ms
        } else {
            self.level_remaining_ms
        }
    }

    fn current_level_row(&self) -> BlindLevel {
        self.blind_levels
            .get(self.current_level_idx)
            .copied()
            .or_else(|| self.blind_levels.last().copied())
            .unwrap_or(BlindLevel {
                level: 1,
                small_blind: 10,
                big_blind: 20,
                ante: 0,
                big_blind_ante: false,
                duration_secs: 600,
                is_break: false,
            })
    }

    fn current_playing_level(&self) -> BlindLevel {
        let cur = self.current_level_row();
        if !cur.is_break {
            return cur;
        }
        for idx in (0..self.current_level_idx).rev() {
            if let Some(lvl) = self.blind_levels.get(idx) {
                if !lvl.is_break {
                    return *lvl;
                }
            }
        }
        self.blind_levels
            .iter()
            .find(|l| !l.is_break)
            .copied()
            .unwrap_or(cur)
    }

    fn next_playing_level(&self) -> Option<BlindLevel> {
        self.blind_levels
            .iter()
            .skip(self.current_level_idx.saturating_add(1))
            .find(|l| !l.is_break)
            .copied()
    }

    fn playing_levels_started_count(&self) -> u32 {
        self.blind_levels
            .iter()
            .take(self.current_level_idx.saturating_add(1))
            .filter(|l| !l.is_break)
            .count() as u32
    }

    fn active_table_ids(&self) -> Vec<u64> {
        let mut ids: Vec<(u32, u64)> = self
            .tables
            .values()
            .filter(|t| t.status == "active")
            .map(|t| (t.table_number, t.table_id))
            .collect();
        ids.sort_unstable();
        ids.into_iter().map(|(_, tid)| tid).collect()
    }

    fn registered_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.status == "registered")
            .count()
    }

    fn active_player_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.status.as_str(), "registered" | "seated"))
            .count()
    }

    fn avg_stack(&self) -> u64 {
        let seated: Vec<u64> = self
            .entries
            .values()
            .filter(|e| e.status == "seated")
            .map(|e| e.stack_chips)
            .collect();
        if seated.is_empty() {
            return 0;
        }
        let sum: u128 = seated.iter().map(|&s| u128::from(s)).sum();
        (sum / seated.len() as u128) as u64
    }

    fn paid_basis_count(&self) -> usize {
        let eligible = self
            .entries
            .values()
            .filter(|e| !matches!(e.status.as_str(), "pending" | "removed"))
            .count();
        eligible.max(1)
    }

    fn compute_preview_payouts(&self) -> Vec<u64> {
        if self.status == TournamentStatus::Finished && !self.payouts.is_empty() {
            return self.payouts.clone();
        }
        compute_payouts(
            self.prize_pool_chips,
            self.paid_basis_count(),
            &self.config.payout_scheme,
        )
    }

    fn can_user_reenter(&self, entry: &TournamentEntryRecord) -> bool {
        self.config.entry_mode == TournamentEntryMode::Reentry
            && !self.late_reg_closed
            && matches!(
                self.status,
                TournamentStatus::Running | TournamentStatus::OnBreak | TournamentStatus::HandForHand
            )
            && entry.status == "eliminated"
            && entry.entry_count.saturating_sub(1) < u32::from(self.config.max_reentries)
    }

    fn push_event(
        &mut self,
        kind: &str,
        message: String,
        payload: Value,
        actor_user_id: Option<u64>,
        created_at_ms: u64,
    ) -> PersistedTournamentEvent {
        let id = self.next_event_id;
        self.next_event_id += 1;
        let view = TournamentEventView {
            id,
            kind: kind.to_owned(),
            message: message.clone(),
            payload: payload.clone(),
            actor_user_id,
            created_at_ms,
        };
        if self.events.len() >= MAX_IN_MEMORY_EVENTS {
            self.events.pop_back();
        }
        self.events.push_front(view);
        PersistedTournamentEvent {
            id,
            tournament_id: self.id,
            kind: kind.to_owned(),
            message,
            payload_json: payload,
            actor_user_id,
            created_at_ms,
        }
    }

    fn build_hud_event(&mut self, t_ms: u64) -> TournamentWsEnvelope {
        self.ws_seq += 1;
        let cur = self.current_level_row();
        let next = self.next_playing_level();
        let paid_places = self.compute_preview_payouts().len() as u32;
        let pending_entries = self
            .entries
            .values()
            .filter(|e| e.status == "pending")
            .count() as u32;
        TournamentWsEnvelope::new(
            self.ws_seq,
            t_ms,
            self.id as u64,
            TournamentWsEvent::TournamentHudUpdate {
                status: status_to_wire(self.status).to_owned(),
                current_level: cur.level,
                current_level_idx: self.current_level_idx as u32,
                is_break: cur.is_break || self.manual_break_active,
                small_blind: if self.manual_break_active {
                    0
                } else {
                    cur.small_blind
                },
                big_blind: if self.manual_break_active {
                    0
                } else {
                    cur.big_blind
                },
                ante: if self.manual_break_active {
                    0
                } else {
                    cur.ante
                },
                big_blind_ante: !self.manual_break_active && cur.big_blind_ante,
                next_small_blind: next.map(|l| l.small_blind),
                next_big_blind: next.map(|l| l.big_blind),
                next_ante: next.map(|l| l.ante),
                next_big_blind_ante: next.map(|l| l.big_blind_ante),
                level_remaining_ms: self.effective_remaining_ms(),
                players_remaining: self.active_player_count() as u32,
                total_entries: self.total_entries,
                active_tables: self.active_table_ids().len() as u32,
                avg_stack: self.avg_stack(),
                prize_pool_chips: self.prize_pool_chips,
                late_reg_closed: self.late_reg_closed,
                hand_for_hand: self.status == TournamentStatus::HandForHand,
                paid_places,
                pending_entries,
            },
        )
    }

    fn build_child_table_config(&self) -> TableConfig {
        let first_lvl = self.current_playing_level();
        let max_buyin = self
            .config
            .starting_stack
            .saturating_mul(u64::from(self.config.max_players))
            .saturating_mul(100)
            .max(1_000_000_000);
        TableConfig {
            variant: self.config.variant,
            max_seats: self.config.table_size,
            small_blind: first_lvl.small_blind,
            big_blind: first_lvl.big_blind,
            ante: first_lvl.ante,
            big_blind_ante: first_lvl.big_blind_ante,
            min_buyin: 1,
            max_buyin,
            action_clock_ms: (self.config.action_clock_ms > 0)
                .then_some(self.config.action_clock_ms),
            timebank_initial_ms: self.config.timebank_initial_ms,
            timebank_max_chips: self.config.timebank_max_chips,
            timebank_replenish_hands: 0,
            disconnect_grace_ms: 30_000,
            allow_utg_straddle: false,
            allow_mississippi_straddle: false,
            allow_run_it_twice: false,
            bomb_pot_rule: None,
            allow_rabbit_hunt: false,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: true,
        }
    }

    fn next_table_number(&self) -> u32 {
        self.tables
            .values()
            .map(|t| t.table_number)
            .max()
            .unwrap_or(0)
            + 1
    }
}

#[derive(Default)]
struct ManagerState {
    tournaments: HashMap<i64, TournamentRecord>,
    invite_codes: HashMap<String, i64>,
    /// Lobby observer sockets registered via `/ws?tournament_id=<id>`.
    observers: HashMap<u64, HashMap<ConnId, (Option<u64>, BoundedWsOutbound)>>,
}

/// Public preview fields returned for the `/tourney/{code}` HTML landing page.
#[derive(Clone, Debug)]
pub struct PublicTournamentPreview {
    /// Owning club ID.
    pub club_id: u64,
    /// Tournament ID.
    pub tournament_id: i64,
    /// Normalized 8-character uppercase invite code.
    pub invite_code: String,
    /// Tournament display name.
    pub name: String,
    /// Canonical status string.
    pub status: String,
    /// Game variant wire label (`NLH`, `PLO4`, or `PLO5`).
    pub variant: String,
    /// Starting stack in tournament chips.
    pub starting_stack: u64,
    /// Entry buy-in in virtual play chips.
    pub buyin_chips: u64,
    /// Max seats per table.
    pub table_size: u8,
    /// Max players allowed.
    pub max_players: u16,
    /// Current total entries.
    pub total_entries: u32,
    /// Whether non-members may view/register via this invite link.
    pub allow_guest_link: bool,
    /// Scheduled start timestamp in Unix epoch ms (if any).
    pub scheduled_start_ms: Option<u64>,
    /// Optional IANA timezone identifier for scheduled start display & calendar invites.
    pub timezone: Option<String>,
}

/// Compact summary item returned by `GET /v1/tournaments/mine`.
#[derive(Clone, Debug)]
pub struct UserTournamentSummary {
    /// Tournament ID.
    pub tournament_id: i64,
    /// Owning club ID.
    pub club_id: u64,
    /// Display name.
    pub name: String,
    /// Shareable invite code.
    pub invite_code: String,
    /// Tournament status wire string.
    pub status: String,
    /// User's entry status (`pending`, `registered`, `seated`, `eliminated`, `finished`).
    pub my_status: String,
    /// Assigned child table ID while seated.
    pub table_id: Option<u64>,
    /// Variant wire string (`Nlh` / `Plo4` / `Plo5`).
    pub variant: String,
    /// Current players remaining.
    pub players_remaining: u32,
    /// Total entries.
    pub total_entries: u32,
    /// Scheduled start epoch ms (if any).
    pub scheduled_start_ms: Option<u64>,
    /// Optional IANA timezone identifier.
    pub timezone: Option<String>,
    /// Last updated epoch ms.
    pub updated_at_ms: u64,
    /// Ended epoch ms (if terminal).
    pub ended_at_ms: Option<u64>,
}

/// Maximum concurrent lobby WebSocket observer sockets per user per tournament (`SEC-26`).
const MAX_OBSERVERS_PER_USER_PER_TOURNAMENT: usize = 2;
/// Maximum concurrent lobby WebSocket observer sockets per tournament (`SEC-26`).
const MAX_OBSERVERS_PER_TOURNAMENT: usize = 500;

/// Central coordinator managing all active Club Tournaments (MTT + SNG).
#[derive(Clone)]
pub struct TournamentManager {
    handle: ServerHandle,
    config: Arc<ServerConfig>,
    remote_config: Arc<RemoteConfigService>,
    notification_hub: Arc<NotificationHub>,
    pg_tournaments: Option<Arc<PgTournamentRepo>>,
    pg_club: Option<Arc<PgClubRepo>>,
    next_id: Arc<AtomicI64>,
    state: Arc<TokioMutex<ManagerState>>,
    seat_locks: Arc<TokioMutex<HashMap<i64, Arc<TokioMutex<()>>>>>,
    event_tx: tokio_mpsc::UnboundedSender<TournamentTableEvent>,
    tick_interval_ms: u64,
}

impl TournamentManager {
    /// Construct a new [`TournamentManager`] (backed by Postgres when `pg_tournaments` is `Some`).
    pub fn new(
        handle: ServerHandle,
        config: Arc<ServerConfig>,
        remote_config: Arc<RemoteConfigService>,
        notification_hub: Arc<NotificationHub>,
        pg_tournaments: Option<Arc<PgTournamentRepo>>,
        pg_club: Option<Arc<PgClubRepo>>,
    ) -> Self {
        let tick_interval_ms = std::env::var("POKER_TOURNAMENT_TICK_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|ms| ms.clamp(50, 5_000))
            .unwrap_or(1_000);
        let (event_tx, mut event_rx) = tokio_mpsc::unbounded_channel::<TournamentTableEvent>();
        let mgr = Self {
            handle,
            config,
            remote_config,
            notification_hub,
            pg_tournaments,
            pg_club,
            next_id: Arc::new(AtomicI64::new(1)),
            state: Arc::new(TokioMutex::new(ManagerState::default())),
            seat_locks: Arc::new(TokioMutex::new(HashMap::new())),
            event_tx,
            tick_interval_ms,
        };
        let worker = mgr.clone();
        spawn_task(async move {
            while let Some(ev) = event_rx.recv().await {
                worker.on_table_event(ev).await;
            }
        });
        mgr
    }

    /// Borrow the shared [`RemoteConfigService`] backing this manager.
    #[must_use]
    pub fn remote_config(&self) -> Arc<RemoteConfigService> {
        Arc::clone(&self.remote_config)
    }

    async fn tournament_seat_lock(&self, tournament_id: i64) -> Arc<TokioMutex<()>> {
        let mut map = self.seat_locks.lock().await;
        Arc::clone(
            map.entry(tournament_id)
                .or_insert_with(|| Arc::new(TokioMutex::new(()))),
        )
    }

    /// Returns the owning `club_id` for `tournament_id`, if present.
    pub async fn get_tournament_club_id(&self, tournament_id: i64) -> Option<u64> {
        let g = self.state.lock().await;
        g.tournaments.get(&tournament_id).map(|t| t.club_id)
    }

    /// Register a lobby WebSocket observer for `tournament_id` enforcing per-user and per-tournament caps (`SEC-26`).
    /// Returns `true` if registered, `false` if rejected because a cap was reached.
    pub async fn register_observer(
        &self,
        tournament_id: u64,
        conn_id: ConnId,
        user_id: Option<u64>,
        outbound: BoundedWsOutbound,
    ) -> bool {
        let mut g = self.state.lock().await;
        let map = g.observers.entry(tournament_id).or_default();
        if map.len() >= MAX_OBSERVERS_PER_TOURNAMENT {
            return false;
        }
        if let Some(uid) = user_id {
            let user_conns = map
                .values()
                .filter(|(existing_uid, _)| *existing_uid == Some(uid))
                .count();
            if user_conns >= MAX_OBSERVERS_PER_USER_PER_TOURNAMENT {
                return false;
            }
        }
        map.insert(conn_id, (user_id, outbound));
        true
    }

    /// Remove a lobby WebSocket observer for `tournament_id`.
    pub async fn unregister_observer(&self, tournament_id: u64, conn_id: ConnId) {
        let mut g = self.state.lock().await;
        if let Some(map) = g.observers.get_mut(&tournament_id) {
            map.remove(&conn_id);
            if map.is_empty() {
                g.observers.remove(&tournament_id);
            }
        }
    }

    /// Reload non-terminal tournaments from PostgreSQL after server restart and re-attach to
    /// recovered `TableActor` instances.
    pub async fn recover_from_pg(&self) -> Result<usize, String> {
        let Some(pg) = &self.pg_tournaments else {
            return Ok(0);
        };
        let active = pg.list_active_tournaments().await?;
        let mut recovered = 0usize;
        for pt in active {
            let tid = pt.id;
            let entries_raw = pg.list_entries(tid).await.unwrap_or_default();
            let tables_raw = pg.list_tables(tid).await.unwrap_or_default();
            let events_raw = pg.list_events(tid, MAX_IN_MEMORY_EVENTS as i64).await.unwrap_or_default();

            let mut entries = HashMap::new();
            let mut next_elim_seq = 1u64;
            for (idx, pe) in entries_raw.into_iter().enumerate() {
                let rec = TournamentEntryRecord::from_persisted(pe, (idx as u64) + 1);
                if let Some(seq) = rec.elimination_seq {
                    next_elim_seq = next_elim_seq.max(seq.saturating_add(1));
                }
                entries.insert(rec.user_id, rec);
            }

            let mut tables = HashMap::new();
            for tbl in tables_raw {
                tables.insert(
                    tbl.table_id,
                    TournamentTableRecord {
                        table_id: tbl.table_id,
                        table_number: tbl.table_number,
                        is_final_table: tbl.is_final_table,
                        status: tbl.status,
                        created_at_ms: tbl.created_at_ms,
                        broken_at_ms: tbl.broken_at_ms,
                    },
                );
            }

            let mut events = VecDeque::new();
            let mut next_event_id = 1i64;
            for ev in events_raw {
                next_event_id = next_event_id.max(ev.id.saturating_add(1));
                events.push_back(TournamentEventView {
                    id: ev.id,
                    kind: ev.kind,
                    message: ev.message,
                    payload: ev.payload_json,
                    actor_user_id: ev.actor_user_id,
                    created_at_ms: ev.created_at_ms,
                });
            }

            let status = parse_status(&pt.status);
            let total_buyin_collected = (u64::from(pt.total_entries)
                .saturating_add(u64::from(pt.total_rebuys)))
            .saturating_mul(pt.config.buyin_chips)
            .saturating_add(u64::from(pt.total_addons).saturating_mul(pt.config.addon_cost_chips));
            let bounty_pool_chips = entries
                .values()
                .map(|e| e.current_bounty_chips.saturating_add(e.bounties_won_chips))
                .sum();

            let mut rec = TournamentRecord {
                id: pt.id,
                club_id: pt.club_id,
                creator_user_id: pt.creator_user_id,
                name: pt.name.clone(),
                invite_code: pt.invite_code.clone(),
                status,
                config: pt.config,
                blind_levels: pt.blind_levels,
                current_level_idx: pt.current_level_idx as usize,
                level_remaining_ms: pt.level_remaining_ms,
                late_reg_closed: pt.late_reg_closed,
                prize_pool_chips: pt.prize_pool_chips,
                bounty_pool_chips,
                club_pool_chips: pt.club_pool_chips,
                total_entries: pt.total_entries,
                total_rebuys: pt.total_rebuys,
                total_addons: pt.total_addons,
                total_buyin_collected,
                payouts: pt.payouts,
                entries,
                tables,
                events,
                last_moved_user_ids: Vec::new(),
                next_elim_seq,
                next_event_id,
                next_grant_id: now_ms().max(1),
                manual_break_active: false,
                manual_break_remaining_ms: 0,
                pending_break: false,
                pre_pause_status: None,
                pending_break_table_id: None,
                created_at_ms: pt.created_at_ms,
                started_at_ms: pt.started_at_ms,
                ended_at_ms: pt.ended_at_ms,
                updated_at_ms: pt.updated_at_ms,
                ws_seq: 1,
                last_hud_push_ms: now_ms(),
                clock_task_spawned: true,
                starting_soon_notified: false,
                last_tick_ms: now_ms(),
            };

            let mut needs_post_recovery_reconcile = false;
            let hook = self.build_table_hook();
            let now_rec_ms = now_ms();
            for tbl_id in rec.active_table_ids() {
                if let Ok(actor) = self.handle.get_table_actor(TableId(tbl_id)) {
                    actor.attach_tournament(tid as u64, pt.name.clone(), Arc::clone(&hook));
                    if let Ok(live) = actor.inspect_tournament_table_state_async().await {
                        let mut present_uids = std::collections::HashSet::new();
                        for (seat, uid, name, stack) in live.seats {
                            present_uids.insert(uid.0);
                            if let Some(entry) = rec.entries.get_mut(&uid.0) {
                                entry.table_id = Some(tbl_id);
                                entry.seat_idx = Some(seat);
                                entry.stack_chips = stack;
                                if !name.is_empty() {
                                    entry.display_name = name;
                                }
                            }
                        }
                        if matches!(
                            rec.status,
                            TournamentStatus::Running
                                | TournamentStatus::OnBreak
                                | TournamentStatus::HandForHand
                                | TournamentStatus::Paused
                        ) && !live.hand_in_progress
                        {
                            let missing_uids: Vec<u64> = rec
                                .entries
                                .values()
                                .filter(|e| {
                                    e.status == "seated"
                                        && e.table_id == Some(tbl_id)
                                        && !present_uids.contains(&e.user_id)
                                })
                                .map(|e| e.user_id)
                                .collect();
                            for uid in missing_uids {
                                let seq = rec.next_elim_seq;
                                rec.next_elim_seq += 1;
                                if let Some(entry) = rec.entries.get_mut(&uid) {
                                    entry.status = "eliminated".to_owned();
                                    entry.table_id = None;
                                    entry.seat_idx = None;
                                    entry.stack_chips = 0;
                                    entry.eliminated_at_ms = Some(now_rec_ms);
                                    entry.elimination_seq = Some(seq);
                                    entry.updated_at_ms = now_rec_ms;
                                    needs_post_recovery_reconcile = true;
                                }
                            }
                        }
                    }
                }
            }

            if matches!(
                rec.status,
                TournamentStatus::Running
                    | TournamentStatus::OnBreak
                    | TournamentStatus::HandForHand
                    | TournamentStatus::Paused
            ) && rec.active_player_count() <= 1
            {
                needs_post_recovery_reconcile = true;
            }

            for entry in rec.entries.values() {
                if entry.status != "removed" {
                    self.handle
                        .set_tournament_participant(tid as u64, entry.user_id, true);
                }
            }
            {
                let mut g = self.state.lock().await;
                g.invite_codes.insert(rec.invite_code.clone(), tid);
                g.tournaments.insert(tid, rec);
            }
            if needs_post_recovery_reconcile {
                let mgr = self.clone();
                spawn_task(async move {
                    mgr.reconcile_post_hand(tid).await;
                });
            }
            self.spawn_clock_task(tid);
            recovered += 1;
        }
        Ok(recovered)
    }

    fn build_table_hook(&self) -> TournamentTableEventHook {
        let tx = self.event_tx.clone();
        Arc::new(move |ev: TournamentTableEvent| {
            let _ = tx.send(ev);
        })
    }

    /// Create a new Club Tournament (caller must already be authenticated as Owner or Manager).
    pub async fn create_tournament(
        &self,
        club_id: u64,
        creator_user_id: u64,
        input: CreateTournamentInput,
    ) -> Result<Value, TournamentApiError> {
        let rc = self.remote_config.tournaments_config(&self.config).await;
        if !rc.enabled {
            return Err(TournamentApiError::Disabled(
                "Club Tournaments are currently disabled.",
            ));
        }

        let name = input.name.trim().to_owned();
        if name.is_empty() || name.chars().count() > MAX_TOURNAMENT_NAME_LEN {
            return Err(TournamentApiError::BadRequest(format!(
                "Tournament name must be 1..={MAX_TOURNAMENT_NAME_LEN} characters."
            )));
        }
        if self
            .handle
            .services()
            .moderation
            .contains_profanity(&name)
        {
            return Err(TournamentApiError::BadRequest(
                "Tournament name contains disallowed words.".to_owned(),
            ));
        }

        let config = build_validated_config(input.config, rc.max_players, rc.max_tables_per_tournament)?;
        let blind_levels = config.blind_levels.clone();
        let first_duration_ms = blind_levels
            .first()
            .map_or(600_000, |l| l.duration_secs.saturating_mul(1_000));
        let t_ms = now_ms();

        let invite_code = {
            let g = self.state.lock().await;
            let mut candidate = generate_tournament_invite_code(t_ms ^ creator_user_id ^ club_id);
            let mut salt = 1u64;
            while g.invite_codes.contains_key(&candidate) {
                candidate = generate_tournament_invite_code(
                    t_ms ^ creator_user_id ^ club_id ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                );
                salt = salt.wrapping_add(1);
            }
            candidate
        };

        let mut rec = TournamentRecord {
            id: 0,
            club_id,
            creator_user_id,
            name: name.clone(),
            invite_code,
            status: TournamentStatus::Registering,
            config,
            blind_levels,
            current_level_idx: 0,
            level_remaining_ms: first_duration_ms,
            late_reg_closed: false,
            prize_pool_chips: 0,
            bounty_pool_chips: 0,
            club_pool_chips: 0,
            total_entries: 0,
            total_rebuys: 0,
            total_addons: 0,
            total_buyin_collected: 0,
            payouts: Vec::new(),
            entries: HashMap::new(),
            tables: HashMap::new(),
            events: VecDeque::new(),
            last_moved_user_ids: Vec::new(),
            next_elim_seq: 1,
            next_event_id: 1,
            next_grant_id: t_ms.max(1),
            manual_break_active: false,
            manual_break_remaining_ms: 0,
            pending_break: false,
            pre_pause_status: None,
            pending_break_table_id: None,
            created_at_ms: t_ms,
            started_at_ms: None,
            ended_at_ms: None,
            updated_at_ms: t_ms,
            ws_seq: 0,
            last_hud_push_ms: t_ms,
            clock_task_spawned: false,
            starting_soon_notified: false,
            last_tick_ms: t_ms,
        };

        let id = if let Some(pg) = &self.pg_tournaments {
            pg.create_tournament(&rec.to_persisted())
                .await
                .map_err(TournamentApiError::Internal)?
        } else {
            self.next_id.fetch_add(1, Ordering::SeqCst)
        };
        rec.id = id;

        let ev = rec.push_event(
            "CREATED",
            format!("Tournament \"{name}\" created."),
            json!({}),
            Some(creator_user_id),
            t_ms,
        );
        self.persist_event(&ev).await;

        let should_spawn_clock = rec.config.start_mode == TournamentStartMode::Scheduled;
        if should_spawn_clock {
            rec.clock_task_spawned = true;
        }
        let lobby = self.build_lobby_json(&rec, Some(creator_user_id), true).await;
        {
            let mut g = self.state.lock().await;
            g.invite_codes.insert(rec.invite_code.clone(), id);
            g.tournaments.insert(id, rec);
        }

        if should_spawn_clock {
            self.spawn_clock_task(id);
        }

        Ok(lobby)
    }

    /// List tournaments for a club grouped logically with privacy filtering applied.
    pub async fn list_club_tournaments(
        &self,
        club_id: u64,
        is_director: bool,
    ) -> Result<Value, TournamentApiError> {
        // Hydrate from Postgres if not yet loaded into memory (without holding `self.state` across I/O).
        if let Some(pg) = &self.pg_tournaments {
            let rows = pg
                .list_club_tournaments(club_id, 100)
                .await
                .map_err(TournamentApiError::Internal)?;
            let missing_ids: Vec<i64> = {
                let g = self.state.lock().await;
                rows.iter()
                    .filter(|pt| !g.tournaments.contains_key(&pt.id))
                    .map(|pt| pt.id)
                    .collect()
            };
            if !missing_ids.is_empty() {
                let entries_raw = pg
                    .list_entries_for_tournaments(&missing_ids)
                    .await
                    .unwrap_or_default();
                let tables_raw = pg
                    .list_tables_for_tournaments(&missing_ids)
                    .await
                    .unwrap_or_default();
                let mut entries_by_tid: HashMap<i64, Vec<PersistedTournamentEntry>> =
                    HashMap::new();
                for pe in entries_raw {
                    entries_by_tid.entry(pe.tournament_id).or_default().push(pe);
                }
                let mut tables_by_tid: HashMap<i64, Vec<PersistedTournamentTable>> =
                    HashMap::new();
                for ptbl in tables_raw {
                    tables_by_tid
                        .entry(ptbl.tournament_id)
                        .or_default()
                        .push(ptbl);
                }
                let missing_set: HashSet<i64> = missing_ids.into_iter().collect();
                let mut participants_to_register: Vec<(u64, u64)> = Vec::new();
                {
                    let mut g = self.state.lock().await;
                    for pt in rows {
                        if !missing_set.contains(&pt.id) {
                            continue;
                        }
                        if let std::collections::hash_map::Entry::Vacant(slot) =
                            g.tournaments.entry(pt.id)
                        {
                            let entries: HashMap<u64, TournamentEntryRecord> = entries_by_tid
                                .remove(&pt.id)
                                .unwrap_or_default()
                                .into_iter()
                                .enumerate()
                                .map(|(idx, pe)| {
                                    let r =
                                        TournamentEntryRecord::from_persisted(pe, (idx as u64) + 1);
                                    (r.user_id, r)
                                })
                                .collect();
                            let total_buyin_collected = (u64::from(pt.total_entries)
                                .saturating_add(u64::from(pt.total_rebuys)))
                            .saturating_mul(pt.config.buyin_chips)
                            .saturating_add(
                                u64::from(pt.total_addons)
                                    .saturating_mul(pt.config.addon_cost_chips),
                            );
                            let bounty_pool_chips = entries
                                .values()
                                .map(|e| e.current_bounty_chips.saturating_add(e.bounties_won_chips))
                                .sum();
                            let tables = tables_by_tid
                                .remove(&pt.id)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|t| {
                                    (
                                        t.table_id,
                                        TournamentTableRecord {
                                            table_id: t.table_id,
                                            table_number: t.table_number,
                                            is_final_table: t.is_final_table,
                                            status: t.status,
                                            created_at_ms: t.created_at_ms,
                                            broken_at_ms: t.broken_at_ms,
                                        },
                                    )
                                })
                                .collect();
                            for entry in entries.values() {
                                if entry.status != "removed" {
                                    participants_to_register.push((pt.id as u64, entry.user_id));
                                }
                            }
                            let inv_code = pt.invite_code.clone();
                            slot.insert(TournamentRecord {
                                id: pt.id,
                                club_id: pt.club_id,
                                creator_user_id: pt.creator_user_id,
                                name: pt.name,
                                invite_code: inv_code.clone(),
                                status: parse_status(&pt.status),
                                config: pt.config,
                                blind_levels: pt.blind_levels,
                                current_level_idx: pt.current_level_idx as usize,
                                level_remaining_ms: pt.level_remaining_ms,
                                late_reg_closed: pt.late_reg_closed,
                                prize_pool_chips: pt.prize_pool_chips,
                                bounty_pool_chips,
                                club_pool_chips: pt.club_pool_chips,
                                total_entries: pt.total_entries,
                                total_rebuys: pt.total_rebuys,
                                total_addons: pt.total_addons,
                                total_buyin_collected,
                                payouts: pt.payouts,
                                entries,
                                tables,
                                events: VecDeque::new(),
                                last_moved_user_ids: Vec::new(),
                                next_elim_seq: 1,
                                next_event_id: 1,
                                next_grant_id: now_ms().max(1),
                                manual_break_active: false,
                                manual_break_remaining_ms: 0,
                                pending_break: false,
                                pre_pause_status: None,
                                pending_break_table_id: None,
                                created_at_ms: pt.created_at_ms,
                                started_at_ms: pt.started_at_ms,
                                ended_at_ms: pt.ended_at_ms,
                                updated_at_ms: pt.updated_at_ms,
                                ws_seq: 0,
                                last_hud_push_ms: 0,
                                clock_task_spawned: false,
                                starting_soon_notified: false,
                                last_tick_ms: now_ms(),
                            });
                            g.invite_codes.insert(inv_code, pt.id);
                        }
                    }
                }
                for (tid_u64, uid) in participants_to_register {
                    self.handle.set_tournament_participant(tid_u64, uid, true);
                }
            }
        }

        let g = self.state.lock().await;
        let mut items: Vec<&TournamentRecord> = g
            .tournaments
            .values()
            .filter(|t| t.club_id == club_id)
            .collect();
        items.sort_by_key(|t| (std::cmp::Reverse(t.created_at_ms), std::cmp::Reverse(t.id)));

        let mut upcoming = Vec::new();
        let mut live = Vec::new();
        let mut completed = Vec::new();
        let mut all = Vec::new();

        for t in items {
            let summary = build_summary_json(t, is_director);
            match t.status {
                TournamentStatus::Registering => upcoming.push(summary.clone()),
                TournamentStatus::Running
                | TournamentStatus::OnBreak
                | TournamentStatus::HandForHand
                | TournamentStatus::Paused => live.push(summary.clone()),
                TournamentStatus::Finished | TournamentStatus::Cancelled => {
                    completed.push(summary.clone())
                }
            }
            all.push(summary);
        }

        Ok(json!({
            "tournaments": all,
            "upcoming": upcoming,
            "live": live,
            "completed": completed,
        }))
    }

    /// Return the owning `club_id` for `tournament_id`, checking in-memory state first and
    /// falling back to PostgreSQL when available.
    pub async fn tournament_club_id(&self, tournament_id: i64) -> Option<u64> {
        {
            let g = self.state.lock().await;
            if let Some(rec) = g.tournaments.get(&tournament_id) {
                return Some(rec.club_id);
            }
        }
        if let Some(pg) = &self.pg_tournaments {
            if let Ok(Some(pt)) = pg.get_tournament(tournament_id).await {
                return Some(pt.club_id);
            }
        }
        None
    }

    /// Resolve a shareable invite code into `(club_id, tournament_id, allow_guest_link)`.
    pub async fn resolve_invite_code(&self, code: &str) -> Option<(u64, i64, bool)> {
        let norm = code.trim().to_ascii_uppercase();
        if norm.is_empty() {
            return None;
        }
        {
            let g = self.state.lock().await;
            if let Some(&tid) = g.invite_codes.get(&norm) {
                if let Some(rec) = g.tournaments.get(&tid) {
                    return Some((rec.club_id, rec.id, rec.config.allow_guest_link));
                }
            }
        }
        if let Some(pg) = &self.pg_tournaments {
            if let Ok(Some(pt)) = pg.get_tournament_by_invite_code(&norm).await {
                let club_id = pt.club_id;
                let tid = pt.id;
                let allow_guest = pt.allow_guest_link;
                self.hydrate_tournament_from_pg(pt).await;
                return Some((club_id, tid, allow_guest));
            }
        }
        None
    }

    async fn hydrate_tournament_from_pg(&self, pt: PersistedTournament) {
        let Some(pg) = &self.pg_tournaments else {
            return;
        };
        let tid = pt.id;
        let entries_raw = pg.list_entries(tid).await.unwrap_or_default();
        let entries: HashMap<u64, TournamentEntryRecord> = entries_raw
            .into_iter()
            .enumerate()
            .map(|(idx, pe)| {
                let r = TournamentEntryRecord::from_persisted(pe, (idx as u64) + 1);
                (r.user_id, r)
            })
            .collect();
        for entry in entries.values() {
            if entry.status != "removed" {
                self.handle
                    .set_tournament_participant(tid as u64, entry.user_id, true);
            }
        }
        let total_buyin_collected = (u64::from(pt.total_entries)
            .saturating_add(u64::from(pt.total_rebuys)))
        .saturating_mul(pt.config.buyin_chips)
        .saturating_add(u64::from(pt.total_addons).saturating_mul(pt.config.addon_cost_chips));
        let bounty_pool_chips = entries
            .values()
            .map(|e| e.current_bounty_chips.saturating_add(e.bounties_won_chips))
            .sum();
        let tables = pg
            .list_tables(tid)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|t| {
                (
                    t.table_id,
                    TournamentTableRecord {
                        table_id: t.table_id,
                        table_number: t.table_number,
                        is_final_table: t.is_final_table,
                        status: t.status,
                        created_at_ms: t.created_at_ms,
                        broken_at_ms: t.broken_at_ms,
                    },
                )
            })
            .collect();
        let inv_code = pt.invite_code.clone();
        let mut g = self.state.lock().await;
        g.invite_codes.insert(inv_code.clone(), tid);
        g.tournaments.entry(tid).or_insert_with(|| TournamentRecord {
            id: pt.id,
            club_id: pt.club_id,
            creator_user_id: pt.creator_user_id,
            name: pt.name,
            invite_code: inv_code,
            status: parse_status(&pt.status),
            config: pt.config,
            blind_levels: pt.blind_levels,
            current_level_idx: pt.current_level_idx as usize,
            level_remaining_ms: pt.level_remaining_ms,
            late_reg_closed: pt.late_reg_closed,
            prize_pool_chips: pt.prize_pool_chips,
            bounty_pool_chips,
            club_pool_chips: pt.club_pool_chips,
            total_entries: pt.total_entries,
            total_rebuys: pt.total_rebuys,
            total_addons: pt.total_addons,
            total_buyin_collected,
            payouts: pt.payouts,
            entries,
            tables,
            events: VecDeque::new(),
            last_moved_user_ids: Vec::new(),
            next_elim_seq: 1,
            next_event_id: 1,
            next_grant_id: now_ms().max(1),
            manual_break_active: false,
            manual_break_remaining_ms: 0,
            pending_break: false,
            pre_pause_status: None,
            pending_break_table_id: None,
            created_at_ms: pt.created_at_ms,
            started_at_ms: pt.started_at_ms,
            ended_at_ms: pt.ended_at_ms,
            updated_at_ms: pt.updated_at_ms,
            ws_seq: 0,
            last_hud_push_ms: 0,
            clock_task_spawned: false,
            starting_soon_notified: false,
            last_tick_ms: now_ms(),
        });
    }

    /// Return public preview metadata for `/tourney/{code}` (never exposes Club Pool fields).
    pub async fn get_public_invite_preview(&self, code: &str) -> Option<PublicTournamentPreview> {
        let (_club_id, tid, _allow) = self.resolve_invite_code(code).await?;
        let g = self.state.lock().await;
        let rec = g.tournaments.get(&tid)?;
        Some(PublicTournamentPreview {
            club_id: rec.club_id,
            tournament_id: rec.id,
            invite_code: rec.invite_code.clone(),
            name: rec.name.clone(),
            status: status_to_wire(rec.status).to_owned(),
            variant: format!("{:?}", rec.config.variant).to_ascii_uppercase(),
            starting_stack: rec.config.starting_stack,
            buyin_chips: rec.config.buyin_chips,
            table_size: rec.config.table_size,
            max_players: rec.config.max_players,
            total_entries: rec.total_entries,
            allow_guest_link: rec.config.allow_guest_link,
            scheduled_start_ms: rec.config.scheduled_start_ms,
            timezone: rec.config.timezone.clone(),
        })
    }

    /// Verify that `code` matches the tournament's invite code and guest links are enabled.
    pub async fn verify_invite_code_for_tournament(
        &self,
        club_id: u64,
        tournament_id: i64,
        code: &str,
    ) -> bool {
        let norm = code.trim().to_ascii_uppercase();
        if norm.is_empty() {
            return false;
        }
        {
            let g = self.state.lock().await;
            if let Some(rec) = g.tournaments.get(&tournament_id) {
                return rec.club_id == club_id
                    && rec.config.allow_guest_link
                    && rec.invite_code == norm;
            }
        }
        if let Some((rc, tid, allow)) = self.resolve_invite_code(&norm).await {
            return rc == club_id && tid == tournament_id && allow;
        }
        false
    }

    /// Returns `true` if `user_id` holds a non-removed entry in `tournament_id`.
    pub async fn is_tournament_participant(&self, tournament_id: i64, user_id: u64) -> bool {
        if self.handle.is_tournament_participant(tournament_id as u64, user_id) {
            return true;
        }
        let g = self.state.lock().await;
        if let Some(rec) = g.tournaments.get(&tournament_id) {
            if let Some(entry) = rec.entries.get(&user_id) {
                return entry.status != "removed";
            }
        }
        false
    }

    /// Returns `true` if `table_id` belongs to a tournament where `user_id` holds a non-removed entry.
    pub async fn is_tournament_table_participant(&self, table_id: u64, user_id: u64) -> bool {
        {
            let g = self.state.lock().await;
            for rec in g.tournaments.values() {
                if rec.tables.contains_key(&table_id) {
                    return rec
                        .entries
                        .get(&user_id)
                        .is_some_and(|e| e.status != "removed");
                }
            }
        }
        if let Some(pg) = &self.pg_tournaments {
            if let Ok(Some(tid)) = pg.get_tournament_id_for_table(table_id).await {
                if self.handle.is_tournament_participant(tid as u64, user_id) {
                    return true;
                }
                if let Ok(entries) = pg.list_entries(tid).await {
                    return entries
                        .into_iter()
                        .any(|e| e.user_id == user_id && e.status != "removed");
                }
            }
        }
        false
    }

    /// List tournaments the user is registered in / playing / recently finished (including guest tournaments).
    pub async fn list_user_tournaments(&self, user_id: u64) -> Vec<UserTournamentSummary> {
        let mut by_id: HashMap<i64, UserTournamentSummary> = HashMap::new();
        {
            let g = self.state.lock().await;
            for rec in g.tournaments.values() {
                if let Some(entry) = rec.entries.get(&user_id) {
                    if entry.status == "removed" {
                        continue;
                    }
                    by_id.insert(
                        rec.id,
                        UserTournamentSummary {
                            tournament_id: rec.id,
                            club_id: rec.club_id,
                            name: rec.name.clone(),
                            invite_code: rec.invite_code.clone(),
                            status: status_to_wire(rec.status).to_owned(),
                            my_status: entry.status.clone(),
                            table_id: entry.table_id,
                            variant: format!("{:?}", rec.config.variant),
                            players_remaining: rec.active_player_count() as u32,
                            total_entries: rec.total_entries,
                            scheduled_start_ms: rec.config.scheduled_start_ms,
                            timezone: rec.config.timezone.clone(),
                            updated_at_ms: rec.updated_at_ms,
                            ended_at_ms: rec.ended_at_ms,
                        },
                    );
                }
            }
        }
        if let Some(pg) = &self.pg_tournaments {
            if let Ok(rows) = pg.list_user_tournaments(user_id, 25).await {
                for (pt, pe) in rows {
                    by_id.entry(pt.id).or_insert_with(|| UserTournamentSummary {
                        tournament_id: pt.id,
                        club_id: pt.club_id,
                        name: pt.name,
                        invite_code: pt.invite_code,
                        status: pt.status,
                        my_status: pe.status,
                        table_id: pe.table_id,
                        variant: format!("{:?}", pt.config.variant),
                        players_remaining: 0,
                        total_entries: pt.total_entries,
                        scheduled_start_ms: pt.config.scheduled_start_ms,
                        timezone: pt.config.timezone,
                        updated_at_ms: pt.updated_at_ms,
                        ended_at_ms: pt.ended_at_ms,
                    });
                }
            }
        }
        let now = now_ms();
        let cutoff_24h = now.saturating_sub(24 * 60 * 60 * 1_000);
        let mut list: Vec<UserTournamentSummary> = by_id
            .into_values()
            .filter(|t| {
                !matches!(t.status.as_str(), "finished" | "cancelled")
                    || t.ended_at_ms.unwrap_or(t.updated_at_ms) >= cutoff_24h
            })
            .collect();
        list.sort_by_key(|t| {
            let bucket = match t.status.as_str() {
                "running" | "on_break" | "hand_for_hand" | "paused" => 0,
                "registering" => 1,
                _ => 2,
            };
            (bucket, std::cmp::Reverse(t.updated_at_ms), std::cmp::Reverse(t.tournament_id))
        });
        list
    }

    /// Load `tournament_id` from PostgreSQL into memory when it is missing (e.g. finished or
    /// cancelled tournaments that are not recovered on startup but still appear in
    /// `GET /v1/tournaments/mine`). Enforces the `club_id` tenant guard.
    async fn ensure_tournament_loaded(&self, club_id: u64, tournament_id: i64) {
        {
            let g = self.state.lock().await;
            if g.tournaments.contains_key(&tournament_id) {
                return;
            }
        }
        let Some(pg) = &self.pg_tournaments else {
            return;
        };
        if let Ok(Some(pt)) = pg.get_tournament(tournament_id).await {
            if pt.club_id == club_id {
                self.hydrate_tournament_from_pg(pt).await;
            }
        }
    }

    /// Return the full tournament lobby view for `caller_user_id`.
    pub async fn get_tournament_lobby(
        &self,
        club_id: u64,
        tournament_id: i64,
        caller_user_id: u64,
        is_director: bool,
    ) -> Result<Value, TournamentApiError> {
        self.ensure_tournament_loaded(club_id, tournament_id).await;
        let rec = {
            let g = self.state.lock().await;
            g.tournaments
                .get(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .cloned()
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?
        };
        Ok(self
            .build_lobby_json(&rec, Some(caller_user_id), is_director)
            .await)
    }

    /// Return final rankings, bounties, and payouts for a tournament.
    pub async fn get_tournament_results(
        &self,
        club_id: u64,
        tournament_id: i64,
        is_director: bool,
    ) -> Result<Value, TournamentApiError> {
        self.ensure_tournament_loaded(club_id, tournament_id).await;
        let rec = {
            let g = self.state.lock().await;
            g.tournaments
                .get(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .cloned()
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?
        };

        let mut ranked: Vec<&TournamentEntryRecord> = rec
            .entries
            .values()
            .filter(|e| !matches!(e.status.as_str(), "pending" | "removed"))
            .collect();
        ranked.sort_by_key(|e| {
            (
                e.finish_rank.unwrap_or(u32::MAX),
                std::cmp::Reverse(e.stack_chips),
                e.user_id,
            )
        });
        let total_bounties_won: u64 = ranked.iter().map(|e| e.bounties_won_chips).sum();
        let total_payouts: u64 = ranked.iter().map(|e| e.payout_chips).sum();
        let rankings: Vec<Value> = ranked
            .iter()
            .map(|e| {
                json!({
                    "user_id": e.user_id,
                    "display_name": e.display_name,
                    "status": e.status,
                    "finish_rank": e.finish_rank,
                    "payout_chips": e.payout_chips,
                    "bounties_won_chips": e.bounties_won_chips,
                    "current_bounty_chips": e.current_bounty_chips,
                    "knockouts": e.knockouts,
                    "entry_count": e.entry_count,
                    "rebuy_count": e.rebuy_count,
                    "addon_taken": e.addon_taken,
                    "eliminated_by": e.eliminated_by,
                    "eliminated_at_ms": e.eliminated_at_ms,
                })
            })
            .collect();

        let mut body = json!({
            "tournament_id": rec.id,
            "club_id": rec.club_id,
            "name": rec.name,
            "status": status_to_wire(rec.status),
            "prize_pool_chips": rec.prize_pool_chips,
            "bounty_pool_chips": rec.bounty_pool_chips,
            "total_payouts_chips": total_payouts,
            "total_bounties_won_chips": total_bounties_won,
            "total_entries": rec.total_entries,
            "total_rebuys": rec.total_rebuys,
            "total_addons": rec.total_addons,
            "payouts": rec.compute_preview_payouts(),
            "rankings": rankings,
            "started_at_ms": rec.started_at_ms,
            "ended_at_ms": rec.ended_at_ms,
            "is_director": is_director,
        });
        if is_director {
            body["club_pool_chips"] = json!(rec.club_pool_chips);
            body["club_pool_entry_bps"] = json!(rec.config.club_pool_entry_bps);
            body["total_buyin_collected"] = json!(rec.total_buyin_collected);
        }
        Ok(body)
    }

    /// Register a club member into a tournament (initial entry or late registration).
    pub async fn register_player(
        &self,
        club_id: u64,
        tournament_id: i64,
        user_id: u64,
        display_name: String,
        is_director: bool,
    ) -> Result<Value, TournamentApiError> {
        let t_ms = now_ms();
        let (needs_approval, clean_name, should_auto_start, seat_on_table, hud_env, persist_rec, ev_to_persist) = {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;

            match rec.status {
                TournamentStatus::Registering => {}
                TournamentStatus::Running
                | TournamentStatus::OnBreak
                | TournamentStatus::HandForHand
                | TournamentStatus::Paused => {
                    if rec.late_reg_closed {
                        return Err(TournamentApiError::Conflict(
                            "Late registration is closed.".to_owned(),
                        ));
                    }
                }
                TournamentStatus::Finished | TournamentStatus::Cancelled => {
                    return Err(TournamentApiError::Conflict(
                        "Tournament is no longer accepting registrations.".to_owned(),
                    ));
                }
            }

            if let Some(existing) = rec.entries.get(&user_id) {
                match existing.status.as_str() {
                    "pending" | "registered" | "seated" => {
                        return Err(TournamentApiError::Conflict(
                            "You are already registered in this tournament.".to_owned(),
                        ));
                    }
                    "eliminated" => {
                        return Err(TournamentApiError::Conflict(
                            "Use re-entry to buy back into this tournament.".to_owned(),
                        ));
                    }
                    _ => {}
                }
            }

            let active_or_pending = rec
                .entries
                .values()
                .filter(|e| matches!(e.status.as_str(), "pending" | "registered" | "seated"))
                .count();
            if active_or_pending >= usize::from(rec.config.max_players) {
                return Err(TournamentApiError::Conflict(
                    "Tournament is full.".to_owned(),
                ));
            }

            let clean_name = if display_name.trim().is_empty() {
                format!("Player #{user_id}")
            } else {
                display_name.trim().to_owned()
            };

            let needs_approval = rec.config.require_approval && !is_director;
            let (entry_status, current_bounty, stack_chips, seat_now) = if needs_approval {
                ("pending".to_owned(), 0, 0, false)
            } else {
                let (club_share, bounty_share, prize_share) = split_entry_fee(
                    rec.config.buyin_chips,
                    rec.config.club_pool_entry_bps,
                    rec.config.bounty_mode,
                    rec.config.bounty_chips,
                )?;
                rec.club_pool_chips = rec.club_pool_chips.saturating_add(club_share);
                rec.bounty_pool_chips = rec.bounty_pool_chips.saturating_add(bounty_share);
                rec.prize_pool_chips = rec.prize_pool_chips.saturating_add(prize_share);
                rec.total_entries = rec.total_entries.saturating_add(1);
                rec.total_buyin_collected = rec
                    .total_buyin_collected
                    .saturating_add(rec.config.buyin_chips);
                let live_now = rec.status != TournamentStatus::Registering;
                (
                    "registered".to_owned(),
                    bounty_share,
                    rec.config.starting_stack,
                    live_now,
                )
            };

            rec.entries.insert(
                user_id,
                TournamentEntryRecord {
                    id: 0,
                    user_id,
                    display_name: clean_name.clone(),
                    status: entry_status.clone(),
                    entry_count: if needs_approval { 0 } else { 1 },
                    rebuy_count: 0,
                    addon_taken: false,
                    table_id: None,
                    seat_idx: None,
                    stack_chips,
                    current_bounty_chips: current_bounty,
                    bounties_won_chips: 0,
                    knockouts: 0,
                    finish_rank: None,
                    payout_chips: 0,
                    eliminated_by: Vec::new(),
                    eliminated_at_ms: None,
                    elimination_seq: None,
                    bust_table_id: None,
                    bust_hand_id: None,
                    bust_starting_stack: None,
                    created_at_ms: t_ms,
                    updated_at_ms: t_ms,
                },
            );
            rec.updated_at_ms = t_ms;
            let ev = rec.push_event(
                if needs_approval {
                    "ENTRY_PENDING"
                } else {
                    "PLAYER_REGISTERED"
                },
                if needs_approval {
                    format!("{clean_name} requested registration.")
                } else {
                    format!("{clean_name} registered.")
                },
                json!({ "user_id": user_id }),
                Some(user_id),
                t_ms,
            );
            let auto_start = !needs_approval
                && rec.status == TournamentStatus::Registering
                && rec.config.start_mode == TournamentStartMode::Sng
                && rec.registered_count() >= usize::from(rec.config.max_players);
            let hud = rec.build_hud_event(t_ms);
            (needs_approval, clean_name, auto_start, seat_now, hud, rec.clone(), ev)
        };

        self.handle
            .set_tournament_participant(tournament_id as u64, user_id, true);
        self.persist_tournament_and_entries(&persist_rec).await;
        self.persist_event(&ev_to_persist).await;
        self.broadcast_envelope(&persist_rec, &hud_env, false).await;
        self.resolve_notifications(
            tournament_id,
            &["TOURNAMENT_CREATED"],
            Some(user_id),
            None,
            "Registered",
        )
        .await;

        if needs_approval {
            if let Some(pg_club) = &self.pg_club {
                let pg_club_bg = Arc::clone(pg_club);
                let hub = Arc::clone(&self.notification_hub);
                let tname = persist_rec.name.clone();
                let applicant_name = clean_name.clone();
                spawn_task(async move {
                    let admins = pg_club_bg
                        .list_club_admin_ids(poker_auth::ClubId(club_id))
                        .await
                        .unwrap_or_default();
                    let recipients: Vec<u64> = admins
                        .into_iter()
                        .map(|u| u.0)
                        .filter(|&uid| uid != user_id)
                        .collect();
                    if !recipients.is_empty() {
                        hub.notify_users(
                            recipients,
                            "TOURNAMENT_ENTRY_REQUEST",
                            Some(club_id),
                            None,
                            format!("Registration request • {tname}"),
                            format!("{applicant_name} requested to register for {tname}."),
                            json!({
                                "tournament_id": tournament_id,
                                "applicant_user_id": user_id,
                            }),
                        )
                        .await;
                    }
                });
            }
        }

        if seat_on_table {
            self.seat_late_or_reentry_player(tournament_id, user_id)
                .await?;
        } else if should_auto_start {
            self.start_tournament_internal(tournament_id, None, Some(club_id))
                .await?;
        }

        self.get_tournament_lobby(club_id, tournament_id, user_id, is_director)
            .await
    }

    /// Withdraw a player's registration prior to tournament start.
    pub async fn unregister_player(
        &self,
        club_id: u64,
        tournament_id: i64,
        user_id: u64,
        is_director: bool,
    ) -> Result<Value, TournamentApiError> {
        let t_ms = now_ms();
        let (hud_env, persist_rec, ev_to_persist) = {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;

            if rec.status != TournamentStatus::Registering {
                return Err(TournamentApiError::Conflict(
                    "Cannot unregister after the tournament has started.".to_owned(),
                ));
            }
            let Some(removed) = rec.entries.remove(&user_id) else {
                return Err(TournamentApiError::NotFound(
                    "You are not registered in this tournament.".to_owned(),
                ));
            };
            if removed.status == "registered" && removed.entry_count > 0 {
                refund_entry_fee(rec, removed.entry_count);
            }
            rec.updated_at_ms = t_ms;
            let ev = rec.push_event(
                "PLAYER_UNREGISTERED",
                format!("{} withdrew registration.", removed.display_name),
                json!({ "user_id": user_id }),
                Some(user_id),
                t_ms,
            );
            let hud = rec.build_hud_event(t_ms);
            (hud, rec.clone(), ev)
        };

        self.handle
            .set_tournament_participant(tournament_id as u64, user_id, false);
        if let Some(pg) = &self.pg_tournaments {
            let _ = pg.delete_entry(tournament_id, user_id).await;
        }
        self.persist_tournament_and_entries(&persist_rec).await;
        self.persist_event(&ev_to_persist).await;
        self.broadcast_envelope(&persist_rec, &hud_env, false).await;
        self.resolve_notifications(
            tournament_id,
            &["TOURNAMENT_ENTRY_REQUEST"],
            None,
            Some(user_id),
            "Withdrawn",
        )
        .await;

        self.get_tournament_lobby(club_id, tournament_id, user_id, is_director)
            .await
    }

    /// Re-enter an eliminated player during open late registration in `Reentry` mode.
    pub async fn reenter_player(
        &self,
        club_id: u64,
        tournament_id: i64,
        user_id: u64,
        is_director: bool,
    ) -> Result<Value, TournamentApiError> {
        let t_ms = now_ms();
        let (hud_env, persist_rec, ev_to_persist) = {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;

            if rec.config.entry_mode != TournamentEntryMode::Reentry {
                return Err(TournamentApiError::BadRequest(
                    "Re-entry is not enabled for this tournament.".to_owned(),
                ));
            }
            if rec.late_reg_closed {
                return Err(TournamentApiError::Conflict(
                    "Late registration is closed.".to_owned(),
                ));
            }
            if !matches!(
                rec.status,
                TournamentStatus::Running | TournamentStatus::OnBreak | TournamentStatus::HandForHand
            ) {
                return Err(TournamentApiError::Conflict(
                    "Tournament is not currently running.".to_owned(),
                ));
            }
            let entry = rec
                .entries
                .get(&user_id)
                .ok_or_else(|| TournamentApiError::NotFound("Entry not found.".to_owned()))?;
            if entry.status != "eliminated" {
                return Err(TournamentApiError::Conflict(
                    "Only eliminated players may re-enter.".to_owned(),
                ));
            }
            if entry.entry_count.saturating_sub(1) >= u32::from(rec.config.max_reentries) {
                return Err(TournamentApiError::Conflict(
                    "Maximum re-entries reached.".to_owned(),
                ));
            }

            let (club_share, bounty_share, prize_share) = split_entry_fee(
                rec.config.buyin_chips,
                rec.config.club_pool_entry_bps,
                rec.config.bounty_mode,
                rec.config.bounty_chips,
            )?;
            let starting_stack = rec.config.starting_stack;
            let display_name = {
                let Some(entry_mut) = rec.entries.get_mut(&user_id) else {
                    return Err(TournamentApiError::NotFound("Entry not found.".to_owned()));
                };
                entry_mut.entry_count = entry_mut.entry_count.saturating_add(1);
                entry_mut.status = "registered".to_owned();
                entry_mut.table_id = None;
                entry_mut.seat_idx = None;
                entry_mut.stack_chips = starting_stack;
                entry_mut.current_bounty_chips = bounty_share;
                entry_mut.finish_rank = None;
                entry_mut.eliminated_by.clear();
                entry_mut.eliminated_at_ms = None;
                entry_mut.elimination_seq = None;
                entry_mut.updated_at_ms = t_ms;
                entry_mut.display_name.clone()
            };
            rec.club_pool_chips = rec.club_pool_chips.saturating_add(club_share);
            rec.bounty_pool_chips = rec.bounty_pool_chips.saturating_add(bounty_share);
            rec.prize_pool_chips = rec.prize_pool_chips.saturating_add(prize_share);
            rec.total_entries = rec.total_entries.saturating_add(1);
            rec.total_buyin_collected = rec
                .total_buyin_collected
                .saturating_add(rec.config.buyin_chips);
            rec.updated_at_ms = t_ms;
            let ev = rec.push_event(
                "PLAYER_REENTERED",
                format!("{display_name} re-entered the tournament."),
                json!({ "user_id": user_id }),
                Some(user_id),
                t_ms,
            );
            let hud = rec.build_hud_event(t_ms);
            (hud, rec.clone(), ev)
        };

        self.persist_tournament_and_entries(&persist_rec).await;
        self.persist_event(&ev_to_persist).await;
        self.seat_late_or_reentry_player(tournament_id, user_id)
            .await?;
        self.broadcast_envelope(&persist_rec, &hud_env, false).await;

        self.get_tournament_lobby(club_id, tournament_id, user_id, is_director)
            .await
    }

    /// Purchase a rebuy during `rebuy_levels` in `RebuyAddon` mode.
    pub async fn rebuy_player(
        &self,
        club_id: u64,
        tournament_id: i64,
        user_id: u64,
        is_director: bool,
    ) -> Result<Value, TournamentApiError> {
        let t_ms = now_ms();
        let (
            table_id_opt,
            grant_id,
            rebuy_chips,
            need_reseat,
            starting_stack_threshold,
            club_share,
            bounty_share,
            prize_share,
            buyin_chips,
        ) = {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;

            if rec.config.entry_mode != TournamentEntryMode::RebuyAddon {
                return Err(TournamentApiError::BadRequest(
                    "Rebuys are not enabled for this tournament.".to_owned(),
                ));
            }
            if !matches!(
                rec.status,
                TournamentStatus::Running | TournamentStatus::OnBreak | TournamentStatus::HandForHand
            ) {
                return Err(TournamentApiError::Conflict(
                    "Tournament is not currently accepting rebuys.".to_owned(),
                ));
            }
            if rec.late_reg_closed
                || rec.playing_levels_started_count() > rec.config.rebuy_levels
            {
                return Err(TournamentApiError::Conflict(
                    "The rebuy period has ended.".to_owned(),
                ));
            }
            let (status, cached_stack, table_id, rebuy_count) = {
                let entry = rec
                    .entries
                    .get(&user_id)
                    .ok_or_else(|| TournamentApiError::NotFound("Entry not found.".to_owned()))?;
                (
                    entry.status.clone(),
                    entry.stack_chips,
                    entry.table_id,
                    entry.rebuy_count,
                )
            };
            if rec.config.max_reentries > 0 && rebuy_count >= u32::from(rec.config.max_reentries) {
                return Err(TournamentApiError::Conflict(
                    "Maximum rebuys reached.".to_owned(),
                ));
            }
            if !matches!(status.as_str(), "seated" | "eliminated") {
                return Err(TournamentApiError::Conflict(
                    "Player is not eligible for a rebuy.".to_owned(),
                ));
            }
            if status == "seated" && cached_stack > rec.config.starting_stack {
                return Err(TournamentApiError::Conflict(
                    "Stack is above the rebuy threshold.".to_owned(),
                ));
            }
            let (club_share, bounty_share, prize_share) = split_entry_fee(
                rec.config.buyin_chips,
                rec.config.club_pool_entry_bps,
                rec.config.bounty_mode,
                rec.config.bounty_chips,
            )?;
            let rebuy_chips = rec.config.rebuy_chips;
            let need_reseat = status == "eliminated";
            let gid = rec.next_grant_id;
            rec.next_grant_id += 1;
            (
                table_id,
                gid,
                rebuy_chips,
                need_reseat,
                rec.config.starting_stack,
                club_share,
                bounty_share,
                prize_share,
                rec.config.buyin_chips,
            )
        };

        // SEC-14: Execute live stack check + actor grant/reseat BEFORE committing pool accounting.
        if need_reseat {
            {
                let mut g = self.state.lock().await;
                if let Some(rec) = g.tournaments.get_mut(&tournament_id) {
                    if let Some(e) = rec.entries.get_mut(&user_id) {
                        if e.status != "eliminated" {
                            return Err(TournamentApiError::Conflict(
                                "Player is no longer eligible for a rebuy.".to_owned(),
                            ));
                        }
                        e.stack_chips = rebuy_chips;
                        e.current_bounty_chips = bounty_share;
                    }
                }
            }
            if let Err(err) = self
                .seat_late_or_reentry_player(tournament_id, user_id)
                .await
            {
                let mut g = self.state.lock().await;
                if let Some(rec) = g.tournaments.get_mut(&tournament_id) {
                    if let Some(e) = rec.entries.get_mut(&user_id) {
                        e.stack_chips = 0;
                        e.current_bounty_chips = 0;
                    }
                }
                return Err(err);
            }
        } else if let Some(tid) = table_id_opt {
            let actor = self
                .handle
                .get_table_actor(TableId(tid))
                .map_err(|e| TournamentApiError::Internal(e.to_string()))?;
            let live_st = actor
                .inspect_tournament_table_state_async()
                .await
                .map_err(TournamentApiError::Conflict)?;
            let live_stack = live_st
                .seats
                .iter()
                .find(|(_, uid, _, _)| uid.0 == user_id)
                .map(|(_, _, _, stk)| *stk)
                .ok_or_else(|| {
                    TournamentApiError::Conflict("Player is not currently seated at table.".to_owned())
                })?;
            if live_stack > starting_stack_threshold {
                return Err(TournamentApiError::Conflict(
                    "Stack is above the rebuy threshold.".to_owned(),
                ));
            }
            actor
                .apply_tournament_stack_grant_async(
                    UserId(user_id),
                    rebuy_chips,
                    GrantId(0xC000_0000_0000_0000 | (grant_id & 0x0FFF_FFFF_FFFF_FFFF)),
                    t_ms,
                )
                .await
                .map_err(TournamentApiError::Conflict)?;
        }

        let (hud_env, persist_rec, ev_to_persist) = {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;
            let display_name = {
                let Some(e) = rec.entries.get_mut(&user_id) else {
                    return Err(TournamentApiError::NotFound("Entry not found.".to_owned()));
                };
                e.rebuy_count = e.rebuy_count.saturating_add(1);
                if need_reseat {
                    e.finish_rank = None;
                    e.eliminated_by.clear();
                    e.eliminated_at_ms = None;
                    e.elimination_seq = None;
                    e.current_bounty_chips = bounty_share;
                    e.stack_chips = rebuy_chips;
                } else {
                    e.stack_chips = e.stack_chips.saturating_add(rebuy_chips);
                }
                e.updated_at_ms = t_ms;
                e.display_name.clone()
            };
            rec.club_pool_chips = rec.club_pool_chips.saturating_add(club_share);
            rec.bounty_pool_chips = rec.bounty_pool_chips.saturating_add(bounty_share);
            rec.prize_pool_chips = rec.prize_pool_chips.saturating_add(prize_share);
            rec.total_rebuys = rec.total_rebuys.saturating_add(1);
            rec.total_buyin_collected = rec.total_buyin_collected.saturating_add(buyin_chips);
            rec.updated_at_ms = t_ms;
            let ev = rec.push_event(
                "PLAYER_REBUY",
                format!("{display_name} took a rebuy (+{rebuy_chips} chips)."),
                json!({ "user_id": user_id, "chips": rebuy_chips }),
                Some(user_id),
                t_ms,
            );
            let hud = rec.build_hud_event(t_ms);
            (hud, rec.clone(), ev)
        };

        self.persist_tournament_and_entries(&persist_rec).await;
        self.persist_event(&ev_to_persist).await;
        self.broadcast_envelope(&persist_rec, &hud_env, false).await;
        self.resolve_notifications(
            tournament_id,
            &["TOURNAMENT_ENTRY_REQUEST"],
            None,
            Some(user_id),
            "Withdrawn",
        )
        .await;

        self.get_tournament_lobby(club_id, tournament_id, user_id, is_director)
            .await
    }

    /// Purchase an add-on during the add-on break window in `RebuyAddon` mode.
    pub async fn addon_player(
        &self,
        club_id: u64,
        tournament_id: i64,
        user_id: u64,
        is_director: bool,
    ) -> Result<Value, TournamentApiError> {
        let t_ms = now_ms();
        let (tid, grant_id, amount, club_share, prize_share, addon_cost_chips) = {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;

            if rec.config.entry_mode != TournamentEntryMode::RebuyAddon
                || rec.config.addon_chips == 0
            {
                return Err(TournamentApiError::BadRequest(
                    "Add-ons are not enabled for this tournament.".to_owned(),
                ));
            }
            if !matches!(
                rec.status,
                TournamentStatus::OnBreak | TournamentStatus::Running | TournamentStatus::Paused
            ) {
                return Err(TournamentApiError::Conflict(
                    "Add-ons are not currently available.".to_owned(),
                ));
            }
            // SEC-14: Enforce both lower AND upper bounds on the add-on window (at rebuy_levels break).
            let cur_playing = rec.playing_levels_started_count();
            let in_addon_window = cur_playing == rec.config.rebuy_levels
                || (rec.status == TournamentStatus::OnBreak
                    && cur_playing == rec.config.rebuy_levels.saturating_add(1));
            if !in_addon_window {
                return Err(TournamentApiError::Conflict(
                    "Add-ons are only available during the add-on break at the end of the rebuy period."
                        .to_owned(),
                ));
            }
            let (status, addon_taken, table_id) = {
                let entry = rec
                    .entries
                    .get(&user_id)
                    .ok_or_else(|| TournamentApiError::NotFound("Entry not found.".to_owned()))?;
                (entry.status.clone(), entry.addon_taken, entry.table_id)
            };
            if status != "seated" {
                return Err(TournamentApiError::Conflict(
                    "Only seated players may purchase an add-on.".to_owned(),
                ));
            }
            if addon_taken {
                return Err(TournamentApiError::Conflict(
                    "You have already taken your add-on.".to_owned(),
                ));
            }
            let Some(table_id) = table_id else {
                return Err(TournamentApiError::Conflict(
                    "Player is not currently assigned to a table.".to_owned(),
                ));
            };

            let club_share = ((rec.config.addon_cost_chips as u128)
                * (rec.config.club_pool_entry_bps as u128)
                / 10_000) as u64;
            let prize_share = rec.config.addon_cost_chips.saturating_sub(club_share);
            let addon_chips = rec.config.addon_chips;
            let gid = rec.next_grant_id;
            rec.next_grant_id += 1;
            (
                table_id,
                gid,
                addon_chips,
                club_share,
                prize_share,
                rec.config.addon_cost_chips,
            )
        };

        // SEC-14: Apply stack grant BEFORE mutating pool accounting / addon_taken.
        let actor = self
            .handle
            .get_table_actor(TableId(tid))
            .map_err(|e| TournamentApiError::Internal(e.to_string()))?;
        actor
            .apply_tournament_stack_grant_async(
                UserId(user_id),
                amount,
                GrantId(0xC000_0000_0000_0000 | (grant_id & 0x0FFF_FFFF_FFFF_FFFF)),
                t_ms,
            )
            .await
            .map_err(TournamentApiError::Conflict)?;

        let (hud_env, persist_rec, ev_to_persist) = {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .filter(|t| t.club_id == club_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;
            let display_name = {
                let Some(e) = rec.entries.get_mut(&user_id) else {
                    return Err(TournamentApiError::NotFound("Entry not found.".to_owned()));
                };
                e.addon_taken = true;
                e.stack_chips = e.stack_chips.saturating_add(amount);
                e.updated_at_ms = t_ms;
                e.display_name.clone()
            };
            rec.club_pool_chips = rec.club_pool_chips.saturating_add(club_share);
            rec.prize_pool_chips = rec.prize_pool_chips.saturating_add(prize_share);
            rec.total_addons = rec.total_addons.saturating_add(1);
            rec.total_buyin_collected = rec.total_buyin_collected.saturating_add(addon_cost_chips);
            rec.updated_at_ms = t_ms;
            let ev = rec.push_event(
                "PLAYER_ADDON",
                format!("{display_name} purchased an add-on (+{amount} chips)."),
                json!({ "user_id": user_id, "chips": amount }),
                Some(user_id),
                t_ms,
            );
            let hud = rec.build_hud_event(t_ms);
            (hud, rec.clone(), ev)
        };

        self.persist_tournament_and_entries(&persist_rec).await;
        self.persist_event(&ev_to_persist).await;
        self.broadcast_envelope(&persist_rec, &hud_env, false).await;
        self.resolve_notifications(
            tournament_id,
            &["TOURNAMENT_ENTRY_REQUEST"],
            None,
            Some(user_id),
            "Withdrawn",
        )
        .await;

        self.get_tournament_lobby(club_id, tournament_id, user_id, is_director)
            .await
    }

    /// Execute a Club Owner/Manager director action on a tournament.
    pub async fn director_action(
        &self,
        club_id: u64,
        tournament_id: i64,
        actor_user_id: u64,
        input: DirectorActionInput,
    ) -> Result<Value, TournamentApiError> {
        let action = input.action.trim().to_ascii_lowercase();
        match action.as_str() {
            "start_now" => {
                // SEC-04: Enforce club ownership before force-starting a tournament.
                self.start_tournament_internal(tournament_id, Some(actor_user_id), Some(club_id))
                    .await?;
            }
            "pause" => {
                let t_ms = now_ms();
                let (table_ids, hud, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get_mut(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    if !matches!(
                        rec.status,
                        TournamentStatus::Running
                            | TournamentStatus::OnBreak
                            | TournamentStatus::HandForHand
                    ) {
                        return Err(TournamentApiError::Conflict(
                            "Tournament cannot be paused in its current state.".to_owned(),
                        ));
                    }
                    rec.pre_pause_status = Some(rec.status);
                    rec.status = TournamentStatus::Paused;
                    rec.updated_at_ms = t_ms;
                    let ev = rec.push_event(
                        "PAUSED",
                        "Tournament paused by director.".to_owned(),
                        json!({}),
                        Some(actor_user_id),
                        t_ms,
                    );
                    let hud = rec.build_hud_event(t_ms);
                    (rec.active_table_ids(), hud, ev, rec.clone())
                };
                for tid in table_ids {
                    if let Ok(actor) = self.handle.get_table_actor(TableId(tid)) {
                        let _ = actor.set_pause_after_hand_async(true, t_ms).await;
                    }
                }
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, true).await;
            }
            "resume" => {
                let t_ms = now_ms();
                let (table_ids, hud, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get_mut(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    if rec.status != TournamentStatus::Paused {
                        return Err(TournamentApiError::Conflict(
                            "Tournament is not paused.".to_owned(),
                        ));
                    }
                    rec.status = rec.pre_pause_status.take().unwrap_or(TournamentStatus::Running);
                    rec.last_tick_ms = t_ms;
                    rec.updated_at_ms = t_ms;
                    let ev = rec.push_event(
                        "RESUMED",
                        "Tournament resumed by director.".to_owned(),
                        json!({}),
                        Some(actor_user_id),
                        t_ms,
                    );
                    let hud = rec.build_hud_event(t_ms);
                    (rec.active_table_ids(), hud, ev, rec.clone())
                };
                if snap.status != TournamentStatus::OnBreak {
                    for tid in table_ids {
                        if let Ok(actor) = self.handle.get_table_actor(TableId(tid)) {
                            let _ = actor.set_pause_after_hand_async(false, t_ms).await;
                        }
                    }
                }
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, true).await;
                if snap.status != TournamentStatus::OnBreak {
                    self.notify_seated_by_table(
                        &snap,
                        "TOURNAMENT_RESUMED",
                        format!("{} resumed", snap.name),
                        "Play has resumed — return to your seat!".to_owned(),
                    );
                }
            }
            "trigger_break" => {
                let dur = input.break_duration_secs.unwrap_or(300).clamp(1, 3_600);
                let t_ms = now_ms();
                let (table_ids, break_env, hud_env, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get_mut(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    if !matches!(
                        rec.status,
                        TournamentStatus::Running | TournamentStatus::HandForHand
                    ) {
                        return Err(TournamentApiError::Conflict(
                            "Tournament must be running to call a break.".to_owned(),
                        ));
                    }
                    rec.pre_pause_status = Some(rec.status);
                    rec.status = TournamentStatus::OnBreak;
                    rec.manual_break_active = true;
                    rec.manual_break_remaining_ms = dur.saturating_mul(1_000);
                    rec.pending_break = true;
                    rec.last_tick_ms = t_ms;
                    rec.updated_at_ms = t_ms;
                    let msg = format!("Break called by director ({dur}s).");
                    let ev = rec.push_event(
                        "BREAK_STARTED",
                        msg.clone(),
                        json!({ "duration_secs": dur, "manual": true }),
                        Some(actor_user_id),
                        t_ms,
                    );
                    rec.ws_seq += 1;
                    let break_env = TournamentWsEnvelope::new(
                        rec.ws_seq,
                        t_ms,
                        rec.id as u64,
                        TournamentWsEvent::TournamentBreakStarted {
                            duration_secs: dur,
                            remaining_ms: rec.manual_break_remaining_ms,
                            manual: true,
                            message: msg,
                        },
                    );
                    let hud_env = rec.build_hud_event(t_ms);
                    (rec.active_table_ids(), break_env, hud_env, ev, rec.clone())
                };
                let mut all_idle = true;
                for tid in table_ids {
                    if let Ok(actor) = self.handle.get_table_actor(TableId(tid)) {
                        let _ = actor.set_pause_after_hand_async(true, t_ms).await;
                        if let Ok(st) = actor.inspect_tournament_table_state_async().await {
                            if st.hand_in_progress {
                                all_idle = false;
                            }
                        }
                    }
                }
                if all_idle {
                    if let Some(rec) = self.state.lock().await.tournaments.get_mut(&tournament_id) {
                        rec.pending_break = false;
                    }
                }
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &break_env, true).await;
                self.broadcast_envelope(&snap, &hud_env, false).await;
            }
            "close_late_reg" => {
                let t_ms = now_ms();
                let (hud, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get_mut(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    rec.late_reg_closed = true;
                    rec.payouts = rec.compute_preview_payouts();
                    rec.updated_at_ms = t_ms;
                    let ev = rec.push_event(
                        "LATE_REG_CLOSED",
                        "Late registration closed by director.".to_owned(),
                        json!({}),
                        Some(actor_user_id),
                        t_ms,
                    );
                    let hud = rec.build_hud_event(t_ms);
                    (hud, ev, rec.clone())
                };
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, true).await;
                if matches!(
                    snap.status,
                    TournamentStatus::Running
                        | TournamentStatus::OnBreak
                        | TournamentStatus::HandForHand
                        | TournamentStatus::Paused
                ) {
                    self.reconcile_post_hand(tournament_id).await;
                }
            }
            "cancel" => {
                let t_ms = now_ms();
                let (cancel_recipients, table_ids, hud, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get_mut(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    if matches!(
                        rec.status,
                        TournamentStatus::Finished | TournamentStatus::Cancelled
                    ) {
                        return Err(TournamentApiError::Conflict(
                            "Tournament is already ended.".to_owned(),
                        ));
                    }
                    rec.status = TournamentStatus::Cancelled;
                    rec.ended_at_ms = Some(t_ms);
                    rec.updated_at_ms = t_ms;
                    let table_ids = rec.active_table_ids();
                    for tbl in rec.tables.values_mut() {
                        if tbl.status == "active" {
                            tbl.status = "finished".to_owned();
                            tbl.broken_at_ms = Some(t_ms);
                        }
                    }
                    let cancel_recipients: Vec<u64> = rec
                        .entries
                        .values()
                        .filter(|e| matches!(e.status.as_str(), "pending" | "registered" | "seated"))
                        .map(|e| e.user_id)
                        .filter(|&uid| uid != actor_user_id)
                        .collect();
                    for entry in rec.entries.values_mut() {
                        if matches!(entry.status.as_str(), "pending" | "registered" | "seated") {
                            entry.status = "removed".to_owned();
                            entry.table_id = None;
                            entry.seat_idx = None;
                            entry.updated_at_ms = t_ms;
                        }
                    }
                    let ev = rec.push_event(
                        "CANCELLED",
                        "Tournament cancelled by director.".to_owned(),
                        json!({}),
                        Some(actor_user_id),
                        t_ms,
                    );
                    let hud = rec.build_hud_event(t_ms);
                    (cancel_recipients, table_ids, hud, ev, rec.clone())
                };
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, true).await;
                for tid in table_ids {
                    self.handle.close_table_async(TableId(tid)).await;
                }
                self.handle.clear_tournament_participants(tournament_id as u64);
                self.resolve_notifications(
                    tournament_id,
                    TOURNAMENT_LIVE_ALERT_KINDS,
                    None,
                    None,
                    "Cancelled",
                )
                .await;
                if !cancel_recipients.is_empty() {
                    let hub = Arc::clone(&self.notification_hub);
                    let tname = snap.name.clone();
                    let cid = snap.club_id;
                    spawn_task(async move {
                        hub.notify_users(
                            cancel_recipients,
                            "TOURNAMENT_CANCELLED",
                            Some(cid),
                            None,
                            format!("{tname} cancelled"),
                            "The host cancelled this tournament.".to_owned(),
                            json!({ "tournament_id": tournament_id }),
                        )
                        .await;
                    });
                }
            }
            "approve_entry" => {
                let target = input.target_user_id.ok_or_else(|| {
                    TournamentApiError::BadRequest("target_user_id is required.".to_owned())
                })?;
                let t_ms = now_ms();
                let (should_auto_start, seat_now, hud, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get_mut(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    if matches!(
                        rec.status,
                        TournamentStatus::Finished | TournamentStatus::Cancelled
                    ) {
                        return Err(TournamentApiError::Conflict(
                            "Tournament has already ended.".to_owned(),
                        ));
                    }
                    if rec.late_reg_closed {
                        return Err(TournamentApiError::Conflict(
                            "Late registration is closed.".to_owned(),
                        ));
                    }
                    if rec.registered_count() >= usize::from(rec.config.max_players) {
                        return Err(TournamentApiError::Conflict(
                            "Tournament is already full.".to_owned(),
                        ));
                    }
                    let is_pending = rec
                        .entries
                        .get(&target)
                        .is_some_and(|e| e.status == "pending");
                    if !is_pending {
                        return Err(TournamentApiError::Conflict(
                            "Target player does not have a pending registration.".to_owned(),
                        ));
                    }
                    let (club_share, bounty_share, prize_share) = split_entry_fee(
                        rec.config.buyin_chips,
                        rec.config.club_pool_entry_bps,
                        rec.config.bounty_mode,
                        rec.config.bounty_chips,
                    )?;
                    let starting_stack = rec.config.starting_stack;
                    let display_name = {
                        let Some(e) = rec.entries.get_mut(&target) else {
                            return Err(TournamentApiError::NotFound(
                                "Target entry not found.".to_owned(),
                            ));
                        };
                        e.status = "registered".to_owned();
                        e.entry_count = 1;
                        e.stack_chips = starting_stack;
                        e.current_bounty_chips = bounty_share;
                        e.updated_at_ms = t_ms;
                        e.display_name.clone()
                    };
                    rec.club_pool_chips = rec.club_pool_chips.saturating_add(club_share);
                    rec.bounty_pool_chips = rec.bounty_pool_chips.saturating_add(bounty_share);
                    rec.prize_pool_chips = rec.prize_pool_chips.saturating_add(prize_share);
                    rec.total_entries = rec.total_entries.saturating_add(1);
                    rec.total_buyin_collected = rec
                        .total_buyin_collected
                        .saturating_add(rec.config.buyin_chips);
                    rec.updated_at_ms = t_ms;
                    let ev = rec.push_event(
                        "ENTRY_APPROVED",
                        format!("{display_name} approved for play."),
                        json!({ "user_id": target }),
                        Some(actor_user_id),
                        t_ms,
                    );
                    let seat_now = rec.status != TournamentStatus::Registering && !rec.late_reg_closed;
                    let auto_start = rec.status == TournamentStatus::Registering
                        && rec.config.start_mode == TournamentStartMode::Sng
                        && rec.registered_count() >= usize::from(rec.config.max_players);
                    let hud = rec.build_hud_event(t_ms);
                    (auto_start, seat_now, hud, ev, rec.clone())
                };
                self.handle
                    .set_tournament_participant(tournament_id as u64, target, true);
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, false).await;
                self.resolve_notifications(
                    tournament_id,
                    &["TOURNAMENT_ENTRY_REQUEST"],
                    None,
                    Some(target),
                    "Approved",
                )
                .await;
                {
                    let hub = Arc::clone(&self.notification_hub);
                    let tname = snap.name.clone();
                    spawn_task(async move {
                        hub.notify_users(
                            vec![target],
                            "TOURNAMENT_ENTRY_APPROVED",
                            Some(club_id),
                            None,
                            format!("Registration approved • {tname}"),
                            format!("You're confirmed for {tname}!"),
                            json!({ "tournament_id": tournament_id }),
                        )
                        .await;
                    });
                }
                if seat_now {
                    self.seat_late_or_reentry_player(tournament_id, target)
                        .await?;
                } else if should_auto_start {
                    self.start_tournament_internal(
                        tournament_id,
                        Some(actor_user_id),
                        Some(club_id),
                    )
                    .await?;
                }
            }
            "reject_entry" => {
                let target = input.target_user_id.ok_or_else(|| {
                    TournamentApiError::BadRequest("target_user_id is required.".to_owned())
                })?;
                let t_ms = now_ms();
                let (hud, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get_mut(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    let e = rec.entries.get_mut(&target).ok_or_else(|| {
                        TournamentApiError::NotFound("Target entry not found.".to_owned())
                    })?;
                    if e.status != "pending" {
                        return Err(TournamentApiError::Conflict(
                            "Target player is not pending approval.".to_owned(),
                        ));
                    }
                    e.status = "removed".to_owned();
                    e.updated_at_ms = t_ms;
                    let display_name = e.display_name.clone();
                    rec.updated_at_ms = t_ms;
                    let ev = rec.push_event(
                        "ENTRY_REJECTED",
                        format!("{display_name} registration was declined."),
                        json!({ "user_id": target }),
                        Some(actor_user_id),
                        t_ms,
                    );
                    let hud = rec.build_hud_event(t_ms);
                    (hud, ev, rec.clone())
                };
                self.handle
                    .set_tournament_participant(tournament_id as u64, target, false);
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, false).await;
                self.resolve_notifications(
                    tournament_id,
                    &["TOURNAMENT_ENTRY_REQUEST"],
                    None,
                    Some(target),
                    "Rejected",
                )
                .await;
                {
                    let hub = Arc::clone(&self.notification_hub);
                    let tname = snap.name.clone();
                    spawn_task(async move {
                        hub.notify_users(
                            vec![target],
                            "TOURNAMENT_ENTRY_REJECTED",
                            Some(club_id),
                            None,
                            format!("Registration declined • {tname}"),
                            format!("Your registration request for {tname} was declined."),
                            json!({ "tournament_id": tournament_id }),
                        )
                        .await;
                    });
                }
            }
            "remove_entry" => {
                let target = input.target_user_id.ok_or_else(|| {
                    TournamentApiError::BadRequest("target_user_id is required.".to_owned())
                })?;
                let t_ms = now_ms();
                let seated_tid = {
                    let g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    let e = rec.entries.get(&target).ok_or_else(|| {
                        TournamentApiError::NotFound("Target entry not found.".to_owned())
                    })?;
                    if e.status == "seated" {
                        e.table_id
                    } else {
                        None
                    }
                };
                if let Some(tid) = seated_tid {
                    let actor = self
                        .handle
                        .get_table_actor(TableId(tid))
                        .map_err(|e| TournamentApiError::Internal(e.to_string()))?;
                    actor
                        .remove_tournament_player_for_move_async(UserId(target), t_ms)
                        .await
                        .map_err(TournamentApiError::Conflict)?;
                }
                let (hud, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                        return Err(TournamentApiError::NotFound(
                            "Tournament not found.".to_owned(),
                        ));
                    };
                    let (was_status, entry_count, display_name) = {
                        let Some(e) = rec.entries.get_mut(&target) else {
                            return Err(TournamentApiError::NotFound(
                                "Target entry not found.".to_owned(),
                            ));
                        };
                        let prev = e.status.clone();
                        let ec = e.entry_count;
                        e.status = "removed".to_owned();
                        e.table_id = None;
                        e.seat_idx = None;
                        e.stack_chips = 0;
                        e.current_bounty_chips = 0;
                        e.updated_at_ms = t_ms;
                        (prev, ec, e.display_name.clone())
                    };
                    if rec.status == TournamentStatus::Registering
                        && was_status == "registered"
                        && entry_count > 0
                    {
                        refund_entry_fee(rec, entry_count);
                    }
                    rec.updated_at_ms = t_ms;
                    let ev = rec.push_event(
                        "ENTRY_REMOVED",
                        format!("{display_name} removed by director."),
                        json!({ "user_id": target }),
                        Some(actor_user_id),
                        t_ms,
                    );
                    let hud = rec.build_hud_event(t_ms);
                    (hud, ev, rec.clone())
                };
                self.handle
                    .set_tournament_participant(tournament_id as u64, target, false);
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, true).await;
                self.resolve_notifications(
                    tournament_id,
                    &["TOURNAMENT_ENTRY_REQUEST"],
                    None,
                    Some(target),
                    "Withdrawn",
                )
                .await;
                {
                    let hub = Arc::clone(&self.notification_hub);
                    let tname = snap.name.clone();
                    let cid = snap.club_id;
                    spawn_task(async move {
                        hub.notify_users(
                            vec![target],
                            "TOURNAMENT_ENTRY_REMOVED",
                            Some(cid),
                            None,
                            format!("Removed from {tname}"),
                            "You were removed from the tournament by the host.".to_owned(),
                            json!({ "tournament_id": tournament_id }),
                        )
                        .await;
                    });
                }
                if snap.status != TournamentStatus::Registering {
                    self.reconcile_post_hand(tournament_id).await;
                }
            }
            "announce" => {
                let raw = input.message.unwrap_or_default();
                let msg = raw.trim().to_owned();
                if msg.is_empty() || msg.chars().count() > MAX_ANNOUNCEMENT_LEN {
                    return Err(TournamentApiError::BadRequest(format!(
                        "Announcement message must be 1..={MAX_ANNOUNCEMENT_LEN} characters."
                    )));
                }
                if self.handle.services().moderation.contains_profanity(&msg) {
                    return Err(TournamentApiError::BadRequest(
                        "Announcement contains disallowed words.".to_owned(),
                    ));
                }
                let t_ms = now_ms();
                let (env, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let rec = g
                        .tournaments
                        .get_mut(&tournament_id)
                        .filter(|t| t.club_id == club_id)
                        .ok_or_else(|| {
                            TournamentApiError::NotFound("Tournament not found.".to_owned())
                        })?;
                    rec.ws_seq += 1;
                    let env = TournamentWsEnvelope::new(
                        rec.ws_seq,
                        t_ms,
                        rec.id as u64,
                        TournamentWsEvent::TournamentAnnouncement {
                            message: msg.clone(),
                            actor_user_id,
                        },
                    );
                    let ev = rec.push_event(
                        "ANNOUNCEMENT",
                        msg,
                        json!({}),
                        Some(actor_user_id),
                        t_ms,
                    );
                    rec.updated_at_ms = t_ms;
                    (env, ev, rec.clone())
                };
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &env, true).await;
                let recipients: Vec<u64> = snap
                    .entries
                    .values()
                    .filter(|e| e.status != "removed")
                    .map(|e| e.user_id)
                    .filter(|&uid| uid != actor_user_id)
                    .collect();
                if !recipients.is_empty() {
                    let hub = Arc::clone(&self.notification_hub);
                    let tname = snap.name.clone();
                    let cid = snap.club_id;
                    let body = ev.message.clone();
                    spawn_task(async move {
                        hub.notify_users(
                            recipients,
                            "TOURNAMENT_ANNOUNCEMENT",
                            Some(cid),
                            None,
                            format!("Host announcement • {tname}"),
                            body,
                            json!({ "tournament_id": tournament_id }),
                        )
                        .await;
                    });
                }
            }
            other => {
                return Err(TournamentApiError::BadRequest(format!(
                    "Unknown director action '{other}'."
                )));
            }
        }

        self.get_tournament_lobby(club_id, tournament_id, actor_user_id, true)
            .await
    }

    async fn start_tournament_internal(
        &self,
        tournament_id: i64,
        actor_user_id: Option<u64>,
        expected_club_id: Option<u64>,
    ) -> Result<(), TournamentApiError> {
        let t_ms = now_ms();
        let (club_id, creator_user_id, name, table_cfg, table_size, players, start_clock) = {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .filter(|t| expected_club_id.is_none_or(|cid| t.club_id == cid))
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;
            if rec.status != TournamentStatus::Registering {
                return Err(TournamentApiError::Conflict(
                    "Tournament has already started or ended.".to_owned(),
                ));
            }
            let players: Vec<(UserId, String, u64)> = rec
                .entries
                .values()
                .filter(|e| e.status == "registered")
                .map(|e| (UserId(e.user_id), e.display_name.clone(), e.stack_chips))
                .collect();
            if players.len() < 2 {
                return Err(TournamentApiError::Conflict(
                    "At least 2 registered players are required to start.".to_owned(),
                ));
            }
            let spawn_clock = !rec.clock_task_spawned;
            rec.clock_task_spawned = true;
            (
                rec.club_id,
                rec.creator_user_id,
                rec.name.clone(),
                rec.build_child_table_config(),
                rec.config.table_size,
                players,
                spawn_clock,
            )
        };

        let player_ids: Vec<UserId> = players.iter().map(|p| p.0).collect();
        let name_map: HashMap<UserId, String> =
            players.iter().map(|(u, n, _)| (*u, n.clone())).collect();
        let stack_map: HashMap<UserId, u64> = players.iter().map(|(u, _, s)| (*u, *s)).collect();

        let mut seed_256 = [0u8; 32];
        crate::server::fill_os_random_bytes(&mut seed_256);
        let drawn_tables = initial_seat_draw_with_seed(&player_ids, table_size, seed_256);
        let single_table = drawn_tables.len() == 1;
        let hook = self.build_table_hook();

        let mut spawned: Vec<(u64, u32, TableActorHandle, BTreeMap<u8, UserId>)> =
            Vec::with_capacity(drawn_tables.len());
        for tbl_plan in drawn_tables {
            let (tid, actor) = match self
                .handle
                .launch_tournament_table_async(
                    ClubId(club_id),
                    UserId(creator_user_id),
                    tournament_id as u64,
                    name.clone(),
                    tbl_plan.table_number,
                    table_cfg.clone(),
                    Arc::clone(&hook),
                )
                .await
            {
                Ok(pair) => pair,
                Err(err) => {
                    // Roll back already spawned child tables on failure (stops billing).
                    for (prev_tid, _, _, _) in spawned {
                        self.handle.close_table_async(TableId(prev_tid)).await;
                    }
                    if let Some(rec) = self.state.lock().await.tournaments.get_mut(&tournament_id) {
                        rec.clock_task_spawned = false;
                    }
                    return Err(match err {
                        ServerError::Billing(m) => TournamentApiError::Billing(m),
                        other => TournamentApiError::Internal(other.to_string()),
                    });
                }
            };
            for (&seat, &uid) in &tbl_plan.seats {
                let disp = name_map
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| format!("Player #{}", uid.0));
                let stack = stack_map.get(&uid).copied().unwrap_or(1_000);
                let _ = actor
                    .seat_tournament_player_async(uid, disp, seat, stack, t_ms)
                    .await;
            }
            spawned.push((tid.0, tbl_plan.table_number, actor, tbl_plan.seats));
        }

        let (hud_env, ev_to_persist, snap, notify_users) = {
            let mut g = self.state.lock().await;
            let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                drop(g);
                for (prev_tid, _, _, _) in spawned {
                    self.handle.close_table_async(TableId(prev_tid)).await;
                }
                return Err(TournamentApiError::NotFound(
                    "Tournament not found.".to_owned(),
                ));
            };
            rec.status = TournamentStatus::Running;
            rec.started_at_ms = Some(t_ms);
            rec.updated_at_ms = t_ms;
            rec.last_tick_ms = t_ms;
            rec.current_level_idx = 0;
            rec.level_remaining_ms = rec
                .current_level_row()
                .duration_secs
                .saturating_mul(1_000);
            rec.late_reg_closed = rec.config.late_reg_levels == 0;
            for (tid, table_num, _, seats) in &spawned {
                rec.tables.insert(
                    *tid,
                    TournamentTableRecord {
                        table_id: *tid,
                        table_number: *table_num,
                        is_final_table: single_table,
                        status: "active".to_owned(),
                        created_at_ms: t_ms,
                        broken_at_ms: None,
                    },
                );
                for (&seat, &uid) in seats {
                    if let Some(entry) = rec.entries.get_mut(&uid.0) {
                        entry.status = "seated".to_owned();
                        entry.table_id = Some(*tid);
                        entry.seat_idx = Some(seat);
                        entry.updated_at_ms = t_ms;
                    }
                }
            }
            let ev = rec.push_event(
                "STARTED",
                format!(
                    "Tournament started with {} players across {} table(s).",
                    players.len(),
                    spawned.len()
                ),
                json!({ "tables": spawned.len(), "players": players.len() }),
                actor_user_id,
                t_ms,
            );
            let hud = rec.build_hud_event(t_ms);
            let notify_ids: Vec<u64> = players.iter().map(|(u, _, _)| u.0).collect();
            (hud, ev, rec.clone(), notify_ids)
        };

        self.persist_tournament_and_entries(&snap).await;
        self.persist_event(&ev_to_persist).await;
        self.broadcast_envelope(&snap, &hud_env, true).await;

        if start_clock {
            self.spawn_clock_task(tournament_id);
        }

        self.resolve_notifications(
            tournament_id,
            &["TOURNAMENT_CREATED", "TOURNAMENT_STARTING_SOON"],
            None,
            None,
            "Started",
        )
        .await;
        for uid in &notify_users {
            self.resolve_notifications(
                tournament_id,
                &["TOURNAMENT_ENTRY_APPROVED"],
                Some(*uid),
                None,
                "Seated",
            )
            .await;
        }
        self.notify_seated_by_table(
            &snap,
            "TOURNAMENT_STARTED",
            format!("{} has started", snap.name),
            "Take your seat — cards are in the air!".to_owned(),
        );

        Ok(())
    }

    async fn seat_late_or_reentry_player(
        &self,
        tournament_id: i64,
        user_id: u64,
    ) -> Result<(), TournamentApiError> {
        // SEC-14: Serialize seat lease allocation per tournament before actor dispatch.
        let seat_lock = self.tournament_seat_lock(tournament_id).await;
        let _seat_guard = seat_lock.lock().await;
        let t_ms = now_ms();
        let (active_table_ids, club_id, creator_user_id, name, table_cfg, disp, stack, max_tables, next_tnum) = {
            let g = self.state.lock().await;
            let rec = g
                .tournaments
                .get(&tournament_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;
            let e = rec
                .entries
                .get(&user_id)
                .ok_or_else(|| TournamentApiError::NotFound("Entry not found.".to_owned()))?;
            (
                rec.active_table_ids(),
                rec.club_id,
                rec.creator_user_id,
                rec.name.clone(),
                rec.build_child_table_config(),
                e.display_name.clone(),
                e.stack_chips,
                usize::from(
                    rec.config
                        .max_players
                        .div_ceil(u16::from(rec.config.table_size))
                        .max(1),
                ),
                rec.next_table_number(),
            )
        };

        // Choose least-full active table with an open seat.
        let mut best: Option<(usize, u64, u8, TableActorHandle)> = None;
        for tid in &active_table_ids {
            if let Ok(actor) = self.handle.get_table_actor(TableId(*tid)) {
                if let Ok(st) = actor.inspect_tournament_table_state_async().await {
                    let occupied: HashSet<u8> = st.seats.iter().map(|s| s.0).collect();
                    let open = (0..table_cfg.max_seats).find(|s| !occupied.contains(s));
                    if let Some(seat) = open {
                        let count = occupied.len();
                        if best.as_ref().is_none_or(|(c, _, _, _)| count < *c) {
                            best = Some((count, *tid, seat, actor));
                        }
                    }
                }
            }
        }

        let (chosen_tid, chosen_seat, spawned_new) = if let Some((_, tid, seat, actor)) = best {
            actor
                .seat_tournament_player_async(UserId(user_id), disp, seat, stack, t_ms)
                .await
                .map_err(TournamentApiError::Conflict)?;
            (tid, seat, false)
        } else if active_table_ids.len() < max_tables {
            let (tid, actor) = self
                .handle
                .launch_tournament_table_async(
                    ClubId(club_id),
                    UserId(creator_user_id),
                    tournament_id as u64,
                    name,
                    next_tnum,
                    table_cfg,
                    self.build_table_hook(),
                )
                .await
                .map_err(|e| match e {
                    ServerError::Billing(m) => TournamentApiError::Billing(m),
                    other => TournamentApiError::Internal(other.to_string()),
                })?;
            actor
                .seat_tournament_player_async(UserId(user_id), disp, 0, stack, t_ms)
                .await
                .map_err(TournamentApiError::Conflict)?;
            (tid.0, 0, true)
        } else {
            return Err(TournamentApiError::Conflict(
                "No open tournament seats available.".to_owned(),
            ));
        };

        let snap = {
            let mut g = self.state.lock().await;
            let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                drop(g);
                if spawned_new {
                    self.handle.close_table_async(TableId(chosen_tid)).await;
                }
                return Err(TournamentApiError::NotFound(
                    "Tournament not found.".to_owned(),
                ));
            };
            if spawned_new {
                rec.tables.insert(
                    chosen_tid,
                    TournamentTableRecord {
                        table_id: chosen_tid,
                        table_number: next_tnum,
                        is_final_table: false,
                        status: "active".to_owned(),
                        created_at_ms: t_ms,
                        broken_at_ms: None,
                    },
                );
                for tbl in rec.tables.values_mut() {
                    if tbl.status == "active" {
                        tbl.is_final_table = false;
                    }
                }
            }
            if let Some(e) = rec.entries.get_mut(&user_id) {
                e.status = "seated".to_owned();
                e.table_id = Some(chosen_tid);
                e.seat_idx = Some(chosen_seat);
                e.updated_at_ms = t_ms;
            }
            rec.updated_at_ms = t_ms;
            rec.clone()
        };
        self.persist_tournament_and_entries(&snap).await;
        self.resolve_notifications(
            tournament_id,
            &["TOURNAMENT_STARTED", "TOURNAMENT_ENTRY_APPROVED"],
            Some(user_id),
            None,
            "Seated",
        )
        .await;
        Ok(())
    }

    /// Handle an event emitted by a tournament child `TableActor`.
    pub async fn on_table_event(&self, ev: TournamentTableEvent) {
        match ev {
            TournamentTableEvent::PlayerEliminated {
                table_id,
                tournament_id,
                player_id,
                seat,
                eliminated_by,
                starting_stack,
                hand_id,
            } => {
                self.handle_player_eliminated(
                    tournament_id as i64,
                    table_id.0,
                    player_id.0,
                    seat,
                    eliminated_by.into_iter().map(|u| u.0).collect(),
                    hand_id,
                    starting_stack,
                )
                .await;
            }
            TournamentTableEvent::HandCompleted {
                table_id,
                tournament_id,
                hand_id: _,
                seated,
                pause_after_hand,
            } => {
                self.handle_hand_completed(
                    tournament_id as i64,
                    table_id.0,
                    seated,
                    pause_after_hand,
                )
                .await;
            }
            TournamentTableEvent::PausedBetweenHands {
                table_id: _,
                tournament_id,
            } => {
                self.check_synchronized_pause_ready(tournament_id as i64)
                    .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_player_eliminated(
        &self,
        tournament_id: i64,
        table_id: u64,
        victim_user_id: u64,
        seat: u8,
        eliminated_by: Vec<u64>,
        hand_id: u64,
        starting_stack: u64,
    ) {
        let t_ms = now_ms();
        let (elim_env, ev_to_persist, snap) = {
            let mut g = self.state.lock().await;
            let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                return;
            };
            if matches!(
                rec.status,
                TournamentStatus::Finished | TournamentStatus::Cancelled
            ) {
                return;
            }
            let Some((victim_name, victim_bounty)) = rec
                .entries
                .get(&victim_user_id)
                .map(|e| (e.display_name.clone(), e.current_bounty_chips))
            else {
                return;
            };

            // Resolve knockout bounty using poker-tournaments exact-conservation helper.
            let killer_count = eliminated_by.len();
            let bounty_res =
                resolve_knockout_bounty(rec.config.bounty_mode, victim_bounty, killer_count);
            let total_locked: u64 = bounty_res.locked_awards.iter().sum();
            let total_head_added: u64 = bounty_res.added_head_bounties.iter().sum();

            for (idx, killer_uid) in eliminated_by.iter().enumerate() {
                if let Some(killer) = rec.entries.get_mut(killer_uid) {
                    let locked = bounty_res.locked_awards.get(idx).copied().unwrap_or(0);
                    let head_add = bounty_res
                        .added_head_bounties
                        .get(idx)
                        .copied()
                        .unwrap_or(0);
                    killer.bounties_won_chips = killer.bounties_won_chips.saturating_add(locked);
                    killer.current_bounty_chips =
                        killer.current_bounty_chips.saturating_add(head_add);
                    killer.knockouts = killer.knockouts.saturating_add(1);
                    killer.updated_at_ms = t_ms;
                }
            }

            let elim_seq = rec.next_elim_seq;
            rec.next_elim_seq += 1;
            let remaining_after = rec
                .entries
                .values()
                .filter(|e| e.user_id != victim_user_id && matches!(e.status.as_str(), "seated" | "registered"))
                .count() as u32;
            let tentative_rank = remaining_after.saturating_add(1);

            let can_reenter = {
                let Some(v) = rec.entries.get_mut(&victim_user_id) else {
                    return;
                };
                v.status = "eliminated".to_owned();
                v.table_id = None;
                v.seat_idx = None;
                v.stack_chips = 0;
                if killer_count > 0 {
                    v.current_bounty_chips = 0;
                }
                v.finish_rank = Some(tentative_rank);
                v.eliminated_by = eliminated_by.clone();
                v.eliminated_at_ms = Some(t_ms);
                v.elimination_seq = Some(elim_seq);
                v.bust_table_id = Some(table_id);
                v.bust_hand_id = Some(hand_id);
                v.bust_starting_stack = Some(starting_stack);
                v.updated_at_ms = t_ms;
                let snapshot = v.clone();
                rec.can_user_reenter(&snapshot)
            };

            let ev = rec.push_event(
                "PLAYER_ELIMINATED",
                format!("{victim_name} eliminated (Out #{tentative_rank})."),
                json!({
                    "user_id": victim_user_id,
                    "table_id": table_id,
                    "finish_rank": tentative_rank,
                    "eliminated_by": eliminated_by,
                    "bounty_locked_chips": total_locked,
                    "bounty_head_added_chips": total_head_added,
                }),
                None,
                t_ms,
            );
            rec.updated_at_ms = t_ms;
            rec.ws_seq += 1;
            let env = TournamentWsEnvelope::new(
                rec.ws_seq,
                t_ms,
                rec.id as u64,
                TournamentWsEvent::TournamentEliminated {
                    user_id: victim_user_id,
                    display_name: victim_name,
                    table_id,
                    seat,
                    finish_rank: Some(tentative_rank),
                    eliminated_by,
                    bounty_locked_chips: total_locked,
                    bounty_head_added_chips: total_head_added,
                    players_remaining: remaining_after,
                    can_reenter,
                },
            );
            (env, ev, rec.clone())
        };

        self.persist_tournament_and_entries(&snap).await;
        self.persist_event(&ev_to_persist).await;
        self.broadcast_envelope(&snap, &elim_env, true).await;
    }

    async fn handle_hand_completed(
        &self,
        tournament_id: i64,
        table_id: u64,
        seated: Vec<(u8, UserId, u64)>,
        pause_after_hand: bool,
    ) {
        let t_ms = now_ms();
        let is_h4h = {
            let mut g = self.state.lock().await;
            let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                return;
            };
            for (seat, uid, stack) in seated {
                if let Some(e) = rec.entries.get_mut(&uid.0) {
                    if e.status == "seated" {
                        e.table_id = Some(table_id);
                        e.seat_idx = Some(seat);
                        e.stack_chips = stack;
                        e.updated_at_ms = t_ms;
                    }
                }
            }
            rec.updated_at_ms = t_ms;
            rec.status == TournamentStatus::HandForHand
        };
        if is_h4h && !pause_after_hand {
            if let Ok(actor) = self.handle.get_table_actor(TableId(table_id)) {
                let _ = actor.set_pause_after_hand_async(true, t_ms).await;
            }
        }
        self.reconcile_post_hand(tournament_id).await;
        self.check_synchronized_pause_ready(tournament_id).await;
    }

    /// Re-evaluate finish condition, Hand-for-Hand bubble, table breaking, and table balancing.
    pub async fn reconcile_post_hand(&self, tournament_id: i64) {
        let t_ms = now_ms();
        // 1. Check if <= 1 player remains -> finish tournament.
        let should_finish = {
            let g = self.state.lock().await;
            let Some(rec) = g.tournaments.get(&tournament_id) else {
                return;
            };
            if !matches!(
                rec.status,
                TournamentStatus::Running
                    | TournamentStatus::OnBreak
                    | TournamentStatus::HandForHand
                    | TournamentStatus::Paused
            ) {
                return;
            }
            let has_unseated_registered = rec
                .entries
                .values()
                .any(|e| e.status == "registered");
            rec.active_player_count() <= 1 && rec.late_reg_closed && !has_unseated_registered
        };
        if should_finish {
            self.finish_tournament(tournament_id).await;
            return;
        }

        // 2. Gather live child table states.
        let (active_ids, table_size, last_moved, current_status, paid_spots, remaining_players) = {
            let g = self.state.lock().await;
            let Some(rec) = g.tournaments.get(&tournament_id) else {
                return;
            };
            let paid_spots = rec.compute_preview_payouts().len();
            (
                rec.active_table_ids(),
                rec.config.table_size,
                rec.last_moved_user_ids.clone(),
                rec.status,
                paid_spots,
                rec.active_player_count(),
            )
        };

        // 3. Hand-for-Hand bubble transition check (when >= 2 tables and remaining == paid_spots + 1).
        if active_ids.len() >= 2 && remaining_players == paid_spots.saturating_add(1) {
            if current_status == TournamentStatus::Running {
                let (hud, ev, snap) = {
                    let mut g = self.state.lock().await;
                    let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                        return;
                    };
                    rec.status = TournamentStatus::HandForHand;
                    let ev = rec.push_event(
                        "HAND_FOR_HAND",
                        "Bubble reached — Hand-for-Hand play active!".to_owned(),
                        json!({ "paid_places": paid_spots, "remaining": remaining_players }),
                        None,
                        t_ms,
                    );
                    let hud = rec.build_hud_event(t_ms);
                    (hud, ev, rec.clone())
                };
                for tid in &active_ids {
                    if let Ok(actor) = self.handle.get_table_actor(TableId(*tid)) {
                        let _ = actor.set_pause_after_hand_async(true, t_ms).await;
                    }
                }
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, true).await;
            }
        } else if current_status == TournamentStatus::HandForHand {
            let (hud, ev, snap) = {
                let mut g = self.state.lock().await;
                let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                    return;
                };
                rec.status = TournamentStatus::Running;
                let ev = rec.push_event(
                    "IN_THE_PRIZES",
                    "All remaining players are in the chip prizes!".to_owned(),
                    json!({ "paid_places": paid_spots }),
                    None,
                    t_ms,
                );
                let hud = rec.build_hud_event(t_ms);
                (hud, ev, rec.clone())
            };
            for tid in &active_ids {
                if let Ok(actor) = self.handle.get_table_actor(TableId(*tid)) {
                    let _ = actor.set_pause_after_hand_async(false, t_ms).await;
                }
            }
            self.persist_tournament_and_entries(&snap).await;
            self.persist_event(&ev).await;
            self.broadcast_envelope(&snap, &hud, true).await;
        }

        // 4. Snapshot all active tables for table-break and auto-balance planning.
        let mut table_states = Vec::with_capacity(active_ids.len());
        let mut table_numbers: HashMap<u64, u32> = HashMap::new();
        {
            let g = self.state.lock().await;
            if let Some(rec) = g.tournaments.get(&tournament_id) {
                for tid in &active_ids {
                    if let Some(tr) = rec.tables.get(tid) {
                        table_numbers.insert(*tid, tr.table_number);
                    }
                }
            }
        }
        for tid in &active_ids {
            if let Ok(actor) = self.handle.get_table_actor(TableId(*tid)) {
                if let Ok(st) = actor.inspect_tournament_table_state_async().await {
                    let seats: BTreeMap<u8, UserId> =
                        st.seats.iter().map(|(s, u, _, _)| (*s, *u)).collect();
                    table_states.push(TournamentTableState {
                        table_id: TableId(*tid),
                        table_number: table_numbers.get(tid).copied().unwrap_or(1),
                        table_size,
                        seats,
                        current_bb_seat: st.current_bb_seat,
                        hand_in_progress: st.hand_in_progress,
                    });
                }
            }
        }

        // 5. Try breaking a table first.
        if let Some(break_moves) = plan_table_break(&table_states, table_size, &last_moved) {
            if let Some(first_mv) = break_moves.first() {
                let break_tid = first_mv.from_table_id.0;
                let source_idle = table_states
                    .iter()
                    .find(|t| t.table_id.0 == break_tid)
                    .is_some_and(|t| !t.hand_in_progress);
                if source_idle {
                    let expected_moves = break_moves.len();
                    let will_be_final = active_ids.len() == 2;
                    let moved_count = self
                        .execute_moves(
                            tournament_id,
                            break_moves,
                            &table_numbers,
                            if will_be_final {
                                "final_table"
                            } else {
                                "table_break"
                            },
                            will_be_final,
                        )
                        .await;
                    if moved_count != expected_moves {
                        tracing::error!(
                            tournament_id,
                            break_tid,
                            moved_count,
                            expected_moves,
                            "table break incomplete; keeping source table open to prevent orphaned players"
                        );
                        return;
                    }
                    // Close the broken child table immediately (stops 1 credit/hr billing!).
                    let (hud, ev, snap) = {
                        let mut g = self.state.lock().await;
                        let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                            return;
                        };
                        let broken_num = rec
                            .tables
                            .get(&break_tid)
                            .map_or(0, |t| t.table_number);
                        if let Some(tbl) = rec.tables.get_mut(&break_tid) {
                            tbl.status = "broken".to_owned();
                            tbl.broken_at_ms = Some(t_ms);
                        }
                        if rec.pending_break_table_id == Some(break_tid) {
                            rec.pending_break_table_id = None;
                        }
                        let active_left: Vec<u64> = rec.active_table_ids();
                        let reached_ft = active_left.len() == 1;
                        if reached_ft {
                            if let Some(ft_id) = active_left.first() {
                                if let Some(ft) = rec.tables.get_mut(ft_id) {
                                    ft.is_final_table = true;
                                }
                            }
                        }
                        let ev = rec.push_event(
                            if reached_ft {
                                "FINAL_TABLE"
                            } else {
                                "TABLE_BROKEN"
                            },
                            if reached_ft {
                                format!("Table {broken_num} closed — Final Table is set!")
                            } else {
                                format!("Table {broken_num} broken and players redistributed.")
                            },
                            json!({ "broken_table_id": break_tid, "is_final_table": reached_ft }),
                            None,
                            t_ms,
                        );
                        let hud = rec.build_hud_event(t_ms);
                        (hud, ev, rec.clone())
                    };
                    self.handle.close_table_async(TableId(break_tid)).await;
                    self.persist_tournament_and_entries(&snap).await;
                    self.persist_event(&ev).await;
                    self.broadcast_envelope(&snap, &hud, true).await;

                    if snap.tables.values().filter(|t| t.status == "active" && t.is_final_table).count() == 1 {
                        let ft_tid = snap
                            .tables
                            .values()
                            .find(|t| t.status == "active" && t.is_final_table)
                            .map(|t| t.table_id);
                        let survivors: Vec<u64> = snap
                            .entries
                            .values()
                            .filter(|e| e.status == "seated")
                            .map(|e| e.user_id)
                            .collect();
                        let hub = Arc::clone(&self.notification_hub);
                        let tname = snap.name.clone();
                        let cid = snap.club_id;
                        spawn_task(async move {
                            hub.notify_users(
                                survivors,
                                "TOURNAMENT_FINAL_TABLE",
                                Some(cid),
                                ft_tid,
                                format!("Final Table — {tname}"),
                                "You made the Final Table! Good luck.".to_owned(),
                                json!({ "tournament_id": tournament_id }),
                            )
                            .await;
                        });
                    }
                    return;
                } else {
                    if let Ok(actor) = self.handle.get_table_actor(TableId(break_tid)) {
                        let _ = actor.set_pause_after_hand_async(true, t_ms).await;
                    }
                    if let Some(rec) = self.state.lock().await.tournaments.get_mut(&tournament_id) {
                        rec.pending_break_table_id = Some(break_tid);
                    }
                    return;
                }
            }
        }

        // 6. Otherwise check normal TDA table balancing moves.
        let moves = plan_balance_moves(&table_states, &last_moved);
        let ready_moves: Vec<BalanceMove> = moves
            .into_iter()
            .filter(|m| {
                table_states
                    .iter()
                    .find(|t| t.table_id == m.from_table_id)
                    .is_some_and(|t| !t.hand_in_progress)
            })
            .collect();
        if !ready_moves.is_empty() {
            self.execute_moves(tournament_id, ready_moves, &table_numbers, "balance", false)
                .await;
        }
    }

    async fn execute_moves(
        &self,
        tournament_id: i64,
        moves: Vec<BalanceMove>,
        table_numbers: &HashMap<u64, u32>,
        reason: &str,
        is_final_table_move: bool,
    ) -> usize {
        let t_ms = now_ms();
        let mut succeeded = 0usize;
        for mv in moves {
            let Ok(from_actor) = self.handle.get_table_actor(mv.from_table_id) else {
                continue;
            };
            let Ok(to_actor) = self.handle.get_table_actor(mv.to_table_id) else {
                continue;
            };
            let Ok((stack, disp)) = from_actor
                .remove_tournament_player_for_move_async(mv.user_id, t_ms)
                .await
            else {
                continue;
            };
            let target_seat = if let Ok(dest_st) = to_actor.inspect_tournament_table_state_async().await {
                let occupied: HashSet<u8> = dest_st.seats.iter().map(|s| s.0).collect();
                if !occupied.contains(&mv.to_seat) {
                    mv.to_seat
                } else {
                    (0..9u8).find(|s| !occupied.contains(s)).unwrap_or(mv.to_seat)
                }
            } else {
                mv.to_seat
            };
            if to_actor
                .seat_tournament_player_async(mv.user_id, disp.clone(), target_seat, stack, t_ms)
                .await
                .is_err()
            {
                // Best-effort rollback back to source table if destination rejected; log loudly if rollback fails.
                if let Err(rb_err) = from_actor
                    .seat_tournament_player_async(mv.user_id, disp, mv.from_seat, stack, t_ms)
                    .await
                {
                    tracing::error!(
                        tournament_id,
                        user_id = mv.user_id.0,
                        from_table = mv.from_table_id.0,
                        to_table = mv.to_table_id.0,
                        error = %rb_err,
                        "CRITICAL: failed to roll back player after tournament move failure"
                    );
                }
                continue;
            }
            succeeded += 1;

            let to_table_number = table_numbers
                .get(&mv.to_table_id.0)
                .copied()
                .unwrap_or(1);
            let (move_env, ev, snap) = {
                let mut g = self.state.lock().await;
                let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                    continue;
                };
                if let Some(e) = rec.entries.get_mut(&mv.user_id.0) {
                    e.table_id = Some(mv.to_table_id.0);
                    e.seat_idx = Some(target_seat);
                    e.stack_chips = stack;
                    e.updated_at_ms = t_ms;
                }
                rec.last_moved_user_ids.push(mv.user_id);
                if rec.last_moved_user_ids.len() > LAST_MOVED_HISTORY_CAP {
                    let drop_n = rec.last_moved_user_ids.len() - LAST_MOVED_HISTORY_CAP;
                    rec.last_moved_user_ids.drain(0..drop_n);
                }
                rec.ws_seq += 1;
                let move_env = TournamentWsEnvelope::new(
                    rec.ws_seq,
                    t_ms,
                    rec.id as u64,
                    TournamentWsEvent::TournamentTableMoved {
                        user_id: mv.user_id.0,
                        from_table_id: mv.from_table_id.0,
                        from_seat: mv.from_seat,
                        to_table_id: mv.to_table_id.0,
                        to_table_number,
                        to_seat: target_seat,
                        stack_chips: stack,
                        is_final_table: is_final_table_move,
                        reason: reason.to_owned(),
                    },
                );
                let ev = rec.push_event(
                    "TABLE_MOVED",
                    format!("{disp} moved to Table {to_table_number}, Seat {}.", target_seat + 1),
                    json!({
                        "user_id": mv.user_id.0,
                        "from_table_id": mv.from_table_id.0,
                        "to_table_id": mv.to_table_id.0,
                        "to_seat": target_seat,
                        "reason": reason,
                    }),
                    None,
                    t_ms,
                );
                (move_env, ev, rec.clone())
            };
            self.persist_tournament_and_entries(&snap).await;
            self.persist_event(&ev).await;
            self.broadcast_envelope(&snap, &move_env, true).await;

            let hub = Arc::clone(&self.notification_hub);
            let cid = snap.club_id;
            let moved_uid = mv.user_id.0;
            let to_tid = mv.to_table_id.0;
            let title = if is_final_table_move {
                "Final Table Seat Assigned".to_owned()
            } else {
                "Table Moved".to_owned()
            };
            let body = format!(
                "You were moved to Table {to_table_number}, Seat {}.",
                target_seat + 1
            );
            spawn_task(async move {
                hub.notify_users(
                    vec![moved_uid],
                    "TOURNAMENT_TABLE_MOVED",
                    Some(cid),
                    Some(to_tid),
                    title,
                    body,
                    json!({ "tournament_id": tournament_id, "to_table_id": to_tid, "to_seat": target_seat }),
                )
                .await;
            });
        }
        succeeded
    }

    async fn finish_tournament(&self, tournament_id: i64) {
        let t_ms = now_ms();
        let (table_ids, finish_env, hud_env, ev, snap, notify_users) = {
            let mut g = self.state.lock().await;
            let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                return;
            };
            if matches!(
                rec.status,
                TournamentStatus::Finished | TournamentStatus::Cancelled
            ) {
                return;
            }
            rec.status = TournamentStatus::Finished;
            rec.late_reg_closed = true;
            rec.ended_at_ms = Some(t_ms);
            rec.updated_at_ms = t_ms;

            // Collect eligible finishers: survivor(s) first, then eliminated in descending elimination_seq.
            // Engine emits simultaneous busts in ascending starting_stack order, so larger starting_stack
            // receives a higher elimination_seq and better rank per TDA rules (SEC-10).
            #[allow(clippy::type_complexity)]
            let mut ordered: Vec<(u64, bool, u64, Option<(u64, u64, u64)>)> = rec
                .entries
                .values()
                .filter(|e| !matches!(e.status.as_str(), "pending" | "removed"))
                .map(|e| {
                    let is_alive = matches!(e.status.as_str(), "seated" | "registered");
                    let seq = e.elimination_seq.unwrap_or(0);
                    let tie_key = match (e.bust_table_id, e.bust_hand_id, e.bust_starting_stack) {
                        (Some(t), Some(h), Some(s)) if !is_alive => Some((t, h, s)),
                        _ => None,
                    };
                    (e.user_id, is_alive, seq, tie_key)
                })
                .collect();
            ordered.sort_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| a.0.cmp(&b.0))
            });

            let payouts = compute_payouts(
                rec.prize_pool_chips,
                ordered.len(),
                &rec.config.payout_scheme,
            );
            rec.payouts = payouts.clone();

            // SEC-10: Split summed prize slots evenly across exact simultaneous-bust ties
            // (identical bust_table_id, bust_hand_id, and bust_starting_stack) per TDA rules.
            let mut winner_id = 0u64;
            let mut winner_name = String::new();
            let mut winner_payout = 0u64;
            let mut winner_bounties = 0u64;

            let assignments = resolve_tda_rankings_and_payouts(&ordered, &payouts);
            for (uid, is_alive, rank, prize) in assignments {
                if let Some(e) = rec.entries.get_mut(&uid) {
                    e.finish_rank = Some(rank);
                    e.payout_chips = prize;
                    e.table_id = None;
                    e.seat_idx = None;
                    if is_alive {
                        e.status = "finished".to_owned();
                        // Winner keeps/claims their own live head bounty in KO/PKO formats.
                        if rec.config.bounty_mode != BountyMode::None {
                            e.bounties_won_chips =
                                e.bounties_won_chips.saturating_add(e.current_bounty_chips);
                            e.current_bounty_chips = 0;
                        }
                        winner_id = e.user_id;
                        winner_name = e.display_name.clone();
                        winner_payout = prize;
                        winner_bounties = e.bounties_won_chips;
                    }
                    e.updated_at_ms = t_ms;
                }
            }

            let table_ids = rec.active_table_ids();
            for tbl in rec.tables.values_mut() {
                if tbl.status == "active" {
                    tbl.status = "finished".to_owned();
                    tbl.broken_at_ms = Some(t_ms);
                }
            }

            let ev = rec.push_event(
                "FINISHED",
                format!("{winner_name} won \"{}\"!", rec.name),
                json!({
                    "winner_user_id": winner_id,
                    "winner_payout_chips": winner_payout,
                    "winner_bounties_won_chips": winner_bounties,
                }),
                None,
                t_ms,
            );
            rec.ws_seq += 1;
            let finish_env = TournamentWsEnvelope::new(
                rec.ws_seq,
                t_ms,
                rec.id as u64,
                TournamentWsEvent::TournamentFinished {
                    winner_user_id: winner_id,
                    winner_display_name: winner_name,
                    winner_payout_chips: winner_payout,
                    winner_bounties_won_chips: winner_bounties,
                    prize_pool_chips: rec.prize_pool_chips,
                    total_entries: rec.total_entries,
                },
            );
            let hud_env = rec.build_hud_event(t_ms);
            let notify_ids: Vec<u64> = ordered.iter().map(|(u, _, _, _)| *u).collect();
            (table_ids, finish_env, hud_env, ev, rec.clone(), notify_ids)
        };

        self.persist_tournament_and_entries(&snap).await;
        self.persist_event(&ev).await;
        let finish_json = finish_env.to_json_string();
        let hud_json = hud_env.to_json_string();
        for tid in &table_ids {
            if let Ok(actor) = self.handle.get_table_actor(TableId(*tid)) {
                let _ = actor.set_pause_after_hand_async(true, t_ms).await;
                actor.broadcast_tournament_text(finish_json.clone(), None, true);
                actor.broadcast_tournament_text(hud_json.clone(), None, false);
            }
        }
        {
            let g = self.state.lock().await;
            if let Some(obs) = g.observers.get(&(snap.id as u64)) {
                for (_uid, outbound) in obs.values() {
                    outbound.push_text(&finish_json, true);
                    outbound.push_text(&hud_json, false);
                }
            }
        }
        if !table_ids.is_empty() {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        for tid in table_ids {
            self.handle.close_table_async(TableId(tid)).await;
        }
        self.handle.clear_tournament_participants(tournament_id as u64);

        self.resolve_notifications(
            tournament_id,
            TOURNAMENT_LIVE_ALERT_KINDS,
            None,
            None,
            "Finished",
        )
        .await;

        let hub = Arc::clone(&self.notification_hub);
        let tname = snap.name.clone();
        let cid = snap.club_id;
        let finish_body = ev.message.clone();
        spawn_task(async move {
            hub.notify_users(
                notify_users,
                "TOURNAMENT_FINISHED",
                Some(cid),
                None,
                format!("{tname} finished"),
                format!("{finish_body} View final standings and chip prizes."),
                json!({ "tournament_id": tournament_id }),
            )
            .await;
        });
    }

    async fn check_synchronized_pause_ready(&self, tournament_id: i64) {
        let (status, table_ids, pending_break) = {
            let g = self.state.lock().await;
            let Some(rec) = g.tournaments.get(&tournament_id) else {
                return;
            };
            (rec.status, rec.active_table_ids(), rec.pending_break)
        };
        if !matches!(status, TournamentStatus::OnBreak | TournamentStatus::HandForHand) {
            return;
        }
        let mut all_idle = true;
        for tid in &table_ids {
            if let Ok(actor) = self.handle.get_table_actor(TableId(*tid)) {
                if let Ok(st) = actor.inspect_tournament_table_state_async().await {
                    if st.hand_in_progress {
                        all_idle = false;
                        break;
                    }
                }
            }
        }
        if !all_idle {
            return;
        }
        if status == TournamentStatus::OnBreak && pending_break {
            if let Some(rec) = self.state.lock().await.tournaments.get_mut(&tournament_id) {
                rec.pending_break = false;
                rec.last_tick_ms = now_ms();
            }
        } else if status == TournamentStatus::HandForHand {
            // Release all tables simultaneously for the next synchronized bubble hand;
            // `handle_hand_completed` re-arms `pause_after_hand = true` as each hand finishes.
            let t_ms = now_ms();
            for tid in table_ids {
                if let Ok(actor) = self.handle.get_table_actor(TableId(tid)) {
                    let _ = actor.set_pause_after_hand_async(false, t_ms).await;
                }
            }
        }
    }

    fn spawn_clock_task(&self, tournament_id: i64) {
        let mgr = self.clone();
        let interval_ms = self.tick_interval_ms;
        spawn_task(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                if !mgr.handle.is_running() {
                    break;
                }
                if !mgr.advance_clock_tick(tournament_id, now_ms()).await {
                    break;
                }
            }
        });
    }

    /// Advance a tournament's clock by one tick. Returns `false` when the task should exit.
    async fn advance_clock_tick(&self, tournament_id: i64, cur_ms: u64) -> bool {
        enum TickAction {
            None,
            StartScheduled,
            StartingSoon {
                snap: TournamentRecord,
            },
            ApplyBlinds {
                level: BlindLevel,
                table_ids: Vec<u64>,
                snap: TournamentRecord,
                hud: TournamentWsEnvelope,
                ev: PersistedTournamentEvent,
            },
            StartScheduledBreak {
                table_ids: Vec<u64>,
                break_env: TournamentWsEnvelope,
                hud: TournamentWsEnvelope,
                ev: PersistedTournamentEvent,
                snap: TournamentRecord,
            },
            EndBreak {
                level: BlindLevel,
                table_ids: Vec<u64>,
                end_env: TournamentWsEnvelope,
                hud: TournamentWsEnvelope,
                ev: PersistedTournamentEvent,
                snap: TournamentRecord,
            },
            CancelScheduled {
                snap: TournamentRecord,
                hud: TournamentWsEnvelope,
                ev: PersistedTournamentEvent,
            },
            BroadcastHud {
                snap: TournamentRecord,
                hud: TournamentWsEnvelope,
            },
        }

        let action = {
            let mut g = self.state.lock().await;
            let Some(rec) = g.tournaments.get_mut(&tournament_id) else {
                return false;
            };
            if matches!(
                rec.status,
                TournamentStatus::Finished | TournamentStatus::Cancelled
            ) {
                return false;
            }
            let elapsed = cur_ms.saturating_sub(rec.last_tick_ms).min(60_000);
            rec.last_tick_ms = cur_ms;

            match rec.status {
                TournamentStatus::Registering => {
                    if rec.config.start_mode == TournamentStartMode::Scheduled {
                        if let Some(sched) = rec.config.scheduled_start_ms {
                            if cur_ms >= sched {
                                if rec.registered_count() >= usize::from(rec.config.min_players) {
                                    TickAction::StartScheduled
                                } else {
                                    rec.status = TournamentStatus::Cancelled;
                                    rec.ended_at_ms = Some(cur_ms);
                                    rec.updated_at_ms = cur_ms;
                                    let ev = rec.push_event(
                                        "CANCELLED",
                                        "Tournament cancelled: minimum players not reached."
                                            .to_owned(),
                                        json!({}),
                                        None,
                                        cur_ms,
                                    );
                                    let hud = rec.build_hud_event(cur_ms);
                                    TickAction::CancelScheduled {
                                        snap: rec.clone(),
                                        hud,
                                        ev,
                                    }
                                }
                            } else if !rec.starting_soon_notified
                                && sched > cur_ms
                                && sched.saturating_sub(cur_ms) <= 300_000
                            {
                                rec.starting_soon_notified = true;
                                TickAction::StartingSoon { snap: rec.clone() }
                            } else {
                                TickAction::None
                            }
                        } else {
                            TickAction::None
                        }
                    } else {
                        TickAction::None
                    }
                }
                TournamentStatus::Paused => TickAction::None,
                TournamentStatus::OnBreak => {
                    if rec.pending_break {
                        TickAction::None
                    } else if rec.manual_break_active {
                        rec.manual_break_remaining_ms =
                            rec.manual_break_remaining_ms.saturating_sub(elapsed);
                        if rec.manual_break_remaining_ms == 0 {
                            rec.manual_break_active = false;
                            rec.status = rec
                                .pre_pause_status
                                .take()
                                .unwrap_or(TournamentStatus::Running);
                            let lvl = rec.current_playing_level();
                            rec.ws_seq += 1;
                            let end_env = TournamentWsEnvelope::new(
                                rec.ws_seq,
                                cur_ms,
                                rec.id as u64,
                                TournamentWsEvent::TournamentBreakEnded {
                                    current_level: lvl.level,
                                    small_blind: lvl.small_blind,
                                    big_blind: lvl.big_blind,
                                    ante: lvl.ante,
                                    big_blind_ante: lvl.big_blind_ante,
                                },
                            );
                            let ev = rec.push_event(
                                "BREAK_ENDED",
                                format!("Break ended — Level {} resumed.", lvl.level),
                                json!({ "level": lvl.level }),
                                None,
                                cur_ms,
                            );
                            let hud = rec.build_hud_event(cur_ms);
                            TickAction::EndBreak {
                                level: lvl,
                                table_ids: rec.active_table_ids(),
                                end_env,
                                hud,
                                ev,
                                snap: rec.clone(),
                            }
                        } else if cur_ms.saturating_sub(rec.last_hud_push_ms)
                            >= HUD_BROADCAST_INTERVAL_MS
                        {
                            rec.last_hud_push_ms = cur_ms;
                            let hud = rec.build_hud_event(cur_ms);
                            TickAction::BroadcastHud {
                                snap: rec.clone(),
                                hud,
                            }
                        } else {
                            TickAction::None
                        }
                    } else {
                        rec.level_remaining_ms = rec.level_remaining_ms.saturating_sub(elapsed);
                        if rec.level_remaining_ms == 0 {
                            if rec.current_level_idx + 1 < rec.blind_levels.len() {
                                rec.current_level_idx += 1;
                            }
                            let lvl = rec.current_playing_level();
                            rec.level_remaining_ms = lvl.duration_secs.saturating_mul(1_000);
                            if rec.playing_levels_started_count() > rec.config.late_reg_levels {
                                rec.late_reg_closed = true;
                            }
                            rec.status = rec
                                .pre_pause_status
                                .take()
                                .unwrap_or(TournamentStatus::Running);
                            rec.ws_seq += 1;
                            let end_env = TournamentWsEnvelope::new(
                                rec.ws_seq,
                                cur_ms,
                                rec.id as u64,
                                TournamentWsEvent::TournamentBreakEnded {
                                    current_level: lvl.level,
                                    small_blind: lvl.small_blind,
                                    big_blind: lvl.big_blind,
                                    ante: lvl.ante,
                                    big_blind_ante: lvl.big_blind_ante,
                                },
                            );
                            let ev = rec.push_event(
                                "BREAK_ENDED",
                                format!(
                                    "Break ended — Blinds now {}/{}.",
                                    lvl.small_blind, lvl.big_blind
                                ),
                                json!({ "level": lvl.level }),
                                None,
                                cur_ms,
                            );
                            let hud = rec.build_hud_event(cur_ms);
                            TickAction::EndBreak {
                                level: lvl,
                                table_ids: rec.active_table_ids(),
                                end_env,
                                hud,
                                ev,
                                snap: rec.clone(),
                            }
                        } else {
                            TickAction::None
                        }
                    }
                }
                TournamentStatus::Running | TournamentStatus::HandForHand => {
                    rec.level_remaining_ms = rec.level_remaining_ms.saturating_sub(elapsed);
                    if rec.level_remaining_ms == 0 {
                        if rec.current_level_idx + 1 < rec.blind_levels.len() {
                            rec.current_level_idx += 1;
                            let next = rec.current_level_row();
                            rec.level_remaining_ms = next.duration_secs.saturating_mul(1_000);
                            rec.updated_at_ms = cur_ms;
                            if next.is_break {
                                rec.pre_pause_status = Some(rec.status);
                                rec.status = TournamentStatus::OnBreak;
                                rec.pending_break = true;
                                let msg = format!("Scheduled break ({}s).", next.duration_secs);
                                let ev = rec.push_event(
                                    "BREAK_STARTED",
                                    msg.clone(),
                                    json!({ "duration_secs": next.duration_secs, "manual": false }),
                                    None,
                                    cur_ms,
                                );
                                rec.ws_seq += 1;
                                let break_env = TournamentWsEnvelope::new(
                                    rec.ws_seq,
                                    cur_ms,
                                    rec.id as u64,
                                    TournamentWsEvent::TournamentBreakStarted {
                                        duration_secs: next.duration_secs,
                                        remaining_ms: rec.level_remaining_ms,
                                        manual: false,
                                        message: msg,
                                    },
                                );
                                let hud = rec.build_hud_event(cur_ms);
                                TickAction::StartScheduledBreak {
                                    table_ids: rec.active_table_ids(),
                                    break_env,
                                    hud,
                                    ev,
                                    snap: rec.clone(),
                                }
                            } else {
                                if rec.playing_levels_started_count() > rec.config.late_reg_levels {
                                    rec.late_reg_closed = true;
                                }
                                let ev = rec.push_event(
                                    "BLINDS_UP",
                                    format!(
                                        "Level {} — Blinds {}/{}{}.",
                                        next.level,
                                        next.small_blind,
                                        next.big_blind,
                                        if next.ante > 0 {
                                            format!(" (ante {})", next.ante)
                                        } else {
                                            String::new()
                                        }
                                    ),
                                    json!({
                                        "level": next.level,
                                        "small_blind": next.small_blind,
                                        "big_blind": next.big_blind,
                                        "ante": next.ante,
                                        "big_blind_ante": next.big_blind_ante,
                                    }),
                                    None,
                                    cur_ms,
                                );
                                let hud = rec.build_hud_event(cur_ms);
                                TickAction::ApplyBlinds {
                                    level: next,
                                    table_ids: rec.active_table_ids(),
                                    snap: rec.clone(),
                                    hud,
                                    ev,
                                }
                            }
                        } else {
                            let cur = rec.current_playing_level();
                            rec.level_remaining_ms = cur.duration_secs.saturating_mul(1_000);
                            TickAction::None
                        }
                    } else if cur_ms.saturating_sub(rec.last_hud_push_ms)
                        >= HUD_BROADCAST_INTERVAL_MS
                    {
                        rec.last_hud_push_ms = cur_ms;
                        let hud = rec.build_hud_event(cur_ms);
                        TickAction::BroadcastHud {
                            snap: rec.clone(),
                            hud,
                        }
                    } else {
                        TickAction::None
                    }
                }
                TournamentStatus::Finished | TournamentStatus::Cancelled => return false,
            }
        };

        match action {
            TickAction::None => {}
            TickAction::StartScheduled => {
                let _ = self.start_tournament_internal(tournament_id, None, None).await;
            }
            TickAction::StartingSoon { snap } => {
                let recipients: Vec<u64> = snap
                    .entries
                    .values()
                    .filter(|e| matches!(e.status.as_str(), "registered" | "pending"))
                    .map(|e| e.user_id)
                    .collect();
                if !recipients.is_empty() {
                    let hub = Arc::clone(&self.notification_hub);
                    let tname = snap.name.clone();
                    let cid = snap.club_id;
                    spawn_task(async move {
                        hub.notify_users(
                            recipients,
                            "TOURNAMENT_STARTING_SOON",
                            Some(cid),
                            None,
                            format!("{tname} starts in 5 minutes"),
                            "Get ready — tables open soon!".to_owned(),
                            json!({ "tournament_id": tournament_id }),
                        )
                        .await;
                    });
                }
            }
            TickAction::CancelScheduled { snap, hud, ev } => {
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, true).await;
                self.handle.clear_tournament_participants(tournament_id as u64);
                self.resolve_notifications(
                    tournament_id,
                    TOURNAMENT_LIVE_ALERT_KINDS,
                    None,
                    None,
                    "Cancelled",
                )
                .await;
                let recipients: Vec<u64> = snap
                    .entries
                    .values()
                    .filter(|e| e.status != "removed")
                    .map(|e| e.user_id)
                    .collect();
                if !recipients.is_empty() {
                    let hub = Arc::clone(&self.notification_hub);
                    let tname = snap.name.clone();
                    let cid = snap.club_id;
                    spawn_task(async move {
                        hub.notify_users(
                            recipients,
                            "TOURNAMENT_CANCELLED",
                            Some(cid),
                            None,
                            format!("{tname} cancelled"),
                            "Tournament was cancelled because the minimum player count was not reached.".to_owned(),
                            json!({ "tournament_id": tournament_id }),
                        )
                        .await;
                    });
                }
                return false;
            }
            TickAction::ApplyBlinds {
                level,
                table_ids,
                snap,
                hud,
                ev,
            } => {
                for tid in table_ids {
                    if let Ok(actor) = self.handle.get_table_actor(TableId(tid)) {
                        let _ = actor
                            .update_blinds_async(
                                level.small_blind,
                                level.big_blind,
                                level.ante,
                                level.big_blind_ante,
                                cur_ms,
                            )
                            .await;
                    }
                }
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &hud, false).await;
            }
            TickAction::StartScheduledBreak {
                table_ids,
                break_env,
                hud,
                ev,
                snap,
            } => {
                let mut all_idle = true;
                for tid in table_ids {
                    if let Ok(actor) = self.handle.get_table_actor(TableId(tid)) {
                        let _ = actor.set_pause_after_hand_async(true, cur_ms).await;
                        if let Ok(st) = actor.inspect_tournament_table_state_async().await {
                            if st.hand_in_progress {
                                all_idle = false;
                            }
                        }
                    }
                }
                if all_idle {
                    if let Some(rec) = self.state.lock().await.tournaments.get_mut(&tournament_id) {
                        rec.pending_break = false;
                    }
                }
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &break_env, true).await;
                self.broadcast_envelope(&snap, &hud, false).await;
            }
            TickAction::EndBreak {
                level,
                table_ids,
                end_env,
                hud,
                ev,
                snap,
            } => {
                for tid in table_ids {
                    if let Ok(actor) = self.handle.get_table_actor(TableId(tid)) {
                        let _ = actor
                            .update_blinds_async(
                                level.small_blind,
                                level.big_blind,
                                level.ante,
                                level.big_blind_ante,
                                cur_ms,
                            )
                            .await;
                        let _ = actor.set_pause_after_hand_async(false, cur_ms).await;
                    }
                }
                self.persist_tournament_and_entries(&snap).await;
                self.persist_event(&ev).await;
                self.broadcast_envelope(&snap, &end_env, true).await;
                self.broadcast_envelope(&snap, &hud, false).await;
                self.notify_seated_by_table(
                    &snap,
                    "TOURNAMENT_RESUMED",
                    format!("{} break ended", snap.name),
                    "Play has resumed — return to your seat!".to_owned(),
                );
            }
            TickAction::BroadcastHud { snap, hud } => {
                self.broadcast_envelope(&snap, &hud, false).await;
            }
        }
        true
    }

    /// Testing / operational helper: immediately advance the blind level by 1 step.
    pub async fn force_advance_level_for_test(&self, tournament_id: i64) -> Result<(), TournamentApiError> {
        let cur_ms = now_ms();
        {
            let mut g = self.state.lock().await;
            let rec = g
                .tournaments
                .get_mut(&tournament_id)
                .ok_or_else(|| TournamentApiError::NotFound("Tournament not found.".to_owned()))?;
            rec.level_remaining_ms = 0;
            rec.last_tick_ms = cur_ms;
        }
        self.advance_clock_tick(tournament_id, cur_ms).await;
        Ok(())
    }

    async fn build_lobby_json(
        &self,
        rec: &TournamentRecord,
        caller_user_id: Option<u64>,
        is_director: bool,
    ) -> Value {
        let cur = rec.current_level_row();
        let next = rec.next_playing_level();

        let mut players: Vec<&TournamentEntryRecord> = rec.entries.values().collect();
        players.sort_by_key(|e| {
            let status_ord = match e.status.as_str() {
                "seated" => 0u8,
                "registered" => 1,
                "pending" => 2,
                "finished" => 3,
                "eliminated" => 4,
                _ => 5,
            };
            (
                status_ord,
                e.finish_rank.unwrap_or(u32::MAX),
                std::cmp::Reverse(e.stack_chips),
                e.user_id,
            )
        });
        let standings: Vec<Value> = players
            .iter()
            .filter(|e| {
                if is_director {
                    return true;
                }
                match e.status.as_str() {
                    "pending" | "removed" => caller_user_id == Some(e.user_id),
                    _ => true,
                }
            })
            .map(|e| {
                json!({
                    "user_id": e.user_id,
                    "display_name": e.display_name,
                    "status": e.status,
                    "entry_count": e.entry_count,
                    "rebuy_count": e.rebuy_count,
                    "addon_taken": e.addon_taken,
                    "table_id": e.table_id,
                    "seat_idx": e.seat_idx,
                    "stack_chips": e.stack_chips,
                    "current_bounty_chips": e.current_bounty_chips,
                    "bounties_won_chips": e.bounties_won_chips,
                    "knockouts": e.knockouts,
                    "finish_rank": e.finish_rank,
                    "payout_chips": e.payout_chips,
                    "eliminated_by": e.eliminated_by,
                    "eliminated_at_ms": e.eliminated_at_ms,
                    "can_reenter": rec.can_user_reenter(e),
                })
            })
            .collect();

        let mut tables_json = Vec::new();
        for tbl_id in rec.active_table_ids() {
            let Some(tr) = rec.tables.get(&tbl_id) else {
                continue;
            };
            if let Ok(actor) = self.handle.get_table_actor(TableId(tbl_id)) {
                if let Ok(st) = actor.inspect_tournament_table_state_async().await {
                    let stacks: Vec<u64> = st.seats.iter().map(|s| s.3).collect();
                    let min_stack = stacks.iter().copied().min().unwrap_or(0);
                    let max_stack = stacks.iter().copied().max().unwrap_or(0);
                    let avg_stack = if stacks.is_empty() {
                        0
                    } else {
                        (stacks.iter().map(|&s| u128::from(s)).sum::<u128>()
                            / stacks.len() as u128) as u64
                    };
                    tables_json.push(json!({
                        "table_id": tbl_id,
                        "table_number": tr.table_number,
                        "is_final_table": tr.is_final_table,
                        "status": tr.status,
                        "seated_count": stacks.len(),
                        "hand_number": st.hand_number,
                        "min_stack": min_stack,
                        "max_stack": max_stack,
                        "avg_stack": avg_stack,
                        "blinds": {
                            "small_blind": st.small_blind,
                            "big_blind": st.big_blind,
                            "ante": st.ante,
                            "big_blind_ante": st.big_blind_ante,
                        }
                    }));
                    continue;
                }
            }
            tables_json.push(json!({
                "table_id": tbl_id,
                "table_number": tr.table_number,
                "is_final_table": tr.is_final_table,
                "status": tr.status,
                "seated_count": 0,
                "hand_number": 0,
                "min_stack": 0,
                "max_stack": 0,
                "avg_stack": 0,
                "blinds": {
                    "small_blind": cur.small_blind,
                    "big_blind": cur.big_blind,
                    "ante": cur.ante,
                    "big_blind_ante": cur.big_blind_ante,
                }
            }));
        }

        let mut config_json = serde_json::to_value(&rec.config).unwrap_or_else(|_| json!({}));
        if !is_director {
            if let Some(obj) = config_json.as_object_mut() {
                obj.remove("club_pool_entry_bps");
            }
        }

        let my_entry = caller_user_id
            .and_then(|uid| rec.entries.get(&uid))
            .map(|e| {
                json!({
                    "user_id": e.user_id,
                    "display_name": e.display_name,
                    "status": e.status,
                    "entry_count": e.entry_count,
                    "rebuy_count": e.rebuy_count,
                    "addon_taken": e.addon_taken,
                    "table_id": e.table_id,
                    "seat_idx": e.seat_idx,
                    "stack_chips": e.stack_chips,
                    "current_bounty_chips": e.current_bounty_chips,
                    "bounties_won_chips": e.bounties_won_chips,
                    "knockouts": e.knockouts,
                    "finish_rank": e.finish_rank,
                    "payout_chips": e.payout_chips,
                    "can_reenter": rec.can_user_reenter(e),
                })
            });

        const ADMIN_ONLY_EVENT_KINDS: &[&str] = &[
            "ENTRY_PENDING",
            "ENTRY_APPROVED",
            "ENTRY_REJECTED",
            "ENTRY_REMOVED",
        ];
        let events_json: Vec<Value> = rec
            .events
            .iter()
            .filter(|ev| is_director || !ADMIN_ONLY_EVENT_KINDS.contains(&ev.kind.as_str()))
            .take(50)
            .map(|ev| serde_json::to_value(ev).unwrap_or_else(|_| json!({})))
            .collect();

        let mut resp = json!({
            "id": rec.id,
            "club_id": rec.club_id,
            "creator_user_id": rec.creator_user_id,
            "name": rec.name,
            "invite_code": rec.invite_code,
            "allow_guest_link": rec.config.allow_guest_link,
            "status": status_to_wire(rec.status),
            "config": config_json,
            "blind_levels": rec.blind_levels,
            "current_level_idx": rec.current_level_idx,
            "level_remaining_ms": rec.effective_remaining_ms(),
            "current_blinds": {
                "level": cur.level,
                "small_blind": cur.small_blind,
                "big_blind": cur.big_blind,
                "ante": cur.ante,
                "big_blind_ante": cur.big_blind_ante,
                "is_break": cur.is_break || rec.manual_break_active,
            },
            "next_blinds": next.map(|l| json!({
                "level": l.level,
                "small_blind": l.small_blind,
                "big_blind": l.big_blind,
                "ante": l.ante,
                "big_blind_ante": l.big_blind_ante,
            })),
            "late_reg_closed": rec.late_reg_closed,
            "prize_pool_chips": rec.prize_pool_chips,
            "bounty_pool_chips": rec.bounty_pool_chips,
            "total_entries": rec.total_entries,
            "total_rebuys": rec.total_rebuys,
            "total_addons": rec.total_addons,
            "players_remaining": rec.active_player_count(),
            "avg_stack": rec.avg_stack(),
            "payouts": rec.compute_preview_payouts(),
            "standings": standings,
            "tables": tables_json,
            "events": events_json,
            "my_entry": my_entry,
            "is_director": is_director,
            "created_at_ms": rec.created_at_ms,
            "started_at_ms": rec.started_at_ms,
            "ended_at_ms": rec.ended_at_ms,
            "updated_at_ms": rec.updated_at_ms,
        });

        if is_director {
            resp["club_pool_chips"] = json!(rec.club_pool_chips);
            resp["total_buyin_collected"] = json!(rec.total_buyin_collected);
        }

        // Suppress unused field warning if pg_club is wired for future club-wide notices.
        let _ = &self.pg_club;
        resp
    }

    async fn resolve_notifications(
        &self,
        tournament_id: i64,
        kinds: &[&str],
        user_id_filter: Option<u64>,
        applicant_user_id: Option<u64>,
        label: &str,
    ) {
        if let Err(e) = self
            .notification_hub
            .resolve_by_tournament(
                tournament_id,
                kinds,
                user_id_filter,
                applicant_user_id,
                label,
                now_secs() as i64,
            )
            .await
        {
            tracing::warn!(
                tournament_id,
                label,
                error = %e,
                "failed to resolve tournament notifications"
            );
        }
    }

    fn notify_seated_by_table(
        &self,
        snap: &TournamentRecord,
        kind: &'static str,
        title: String,
        body: String,
    ) {
        let mut by_table: HashMap<Option<u64>, Vec<u64>> = HashMap::new();
        for e in snap.entries.values() {
            if e.status == "seated" {
                by_table.entry(e.table_id).or_default().push(e.user_id);
            }
        }
        let cid = snap.club_id;
        let tid = snap.id;
        for (table_id, uids) in by_table {
            if uids.is_empty() {
                continue;
            }
            let hub = Arc::clone(&self.notification_hub);
            let t = title.clone();
            let b = body.clone();
            spawn_task(async move {
                hub.notify_users(
                    uids,
                    kind,
                    Some(cid),
                    table_id,
                    t,
                    b,
                    json!({ "tournament_id": tid }),
                )
                .await;
            });
        }
    }

    async fn broadcast_envelope(
        &self,
        snap: &TournamentRecord,
        env: &TournamentWsEnvelope,
        critical: bool,
    ) {
        let json_text = env.to_json_string();
        for tid in snap.active_table_ids() {
            if let Ok(actor) = self.handle.get_table_actor(TableId(tid)) {
                actor.broadcast_tournament_text(json_text.clone(), None, critical);
            }
        }
        let g = self.state.lock().await;
        if let Some(obs) = g.observers.get(&(snap.id as u64)) {
            for (_uid, outbound) in obs.values() {
                outbound.push_text(&json_text, critical);
            }
        }
    }

    async fn persist_tournament_and_entries(&self, snap: &TournamentRecord) {
        let Some(pg) = &self.pg_tournaments else {
            return;
        };
        let entries: Vec<PersistedTournamentEntry> = snap
            .entries
            .values()
            .map(|e| e.to_persisted(snap.id))
            .collect();
        let tables: Vec<PersistedTournamentTable> = snap
            .tables
            .values()
            .map(|t| t.to_persisted(snap.id))
            .collect();
        if let Err(err) = pg
            .save_full_state(&snap.to_persisted(), &entries, &tables)
            .await
        {
            tracing::warn!(tournament_id = snap.id, error = %err, "failed to persist tournament state");
        }
    }

    async fn persist_event(&self, ev: &PersistedTournamentEvent) {
        let Some(pg) = &self.pg_tournaments else {
            return;
        };
        if let Err(err) = pg.append_event(ev).await {
            tracing::warn!(tournament_id = ev.tournament_id, error = %err, "failed to append tournament event");
        }
    }
}

fn build_summary_json(t: &TournamentRecord, is_director: bool) -> Value {
    let cur = t.current_level_row();
    let mut obj = json!({
        "id": t.id,
        "club_id": t.club_id,
        "creator_user_id": t.creator_user_id,
        "name": t.name,
        "invite_code": t.invite_code,
        "allow_guest_link": t.config.allow_guest_link,
        "status": status_to_wire(t.status),
        "variant": format!("{:?}", t.config.variant),
        "table_size": t.config.table_size,
        "min_players": t.config.min_players,
        "max_players": t.config.max_players,
        "buyin_chips": t.config.buyin_chips,
        "starting_stack": t.config.starting_stack,
        "start_mode": t.config.start_mode,
        "scheduled_start_ms": t.config.scheduled_start_ms,
        "timezone": t.config.timezone,
        "entry_mode": t.config.entry_mode,
        "bounty_mode": t.config.bounty_mode,
        "bounty_chips": t.config.bounty_chips,
        "blind_speed": t.config.blind_speed,
        "current_level": cur.level,
        "small_blind": cur.small_blind,
        "big_blind": cur.big_blind,
        "ante": cur.ante,
        "big_blind_ante": cur.big_blind_ante,
        "level_remaining_ms": t.effective_remaining_ms(),
        "late_reg_closed": t.late_reg_closed,
        "prize_pool_chips": t.prize_pool_chips,
        "bounty_pool_chips": t.bounty_pool_chips,
        "players_remaining": t.active_player_count(),
        "total_entries": t.total_entries,
        "active_tables": t.active_table_ids().len(),
        "created_at_ms": t.created_at_ms,
        "started_at_ms": t.started_at_ms,
        "ended_at_ms": t.ended_at_ms,
    });
    if is_director {
        obj["club_pool_chips"] = json!(t.club_pool_chips);
        obj["club_pool_entry_bps"] = json!(t.config.club_pool_entry_bps);
    }
    obj
}

fn build_validated_config(
    input: TournamentConfigInput,
    max_players_limit: u16,
    max_tables_limit: u16,
) -> Result<TournamentConfig, TournamentApiError> {
    let variant = match input.variant.trim().to_ascii_lowercase().as_str() {
        "nlh" => Variant::Nlh,
        "plo4" => Variant::Plo4,
        "plo5" => Variant::Plo5,
        "roe" => {
            return Err(TournamentApiError::BadRequest(
                "ROE is not supported for tournaments. Use NLH, PLO4, or PLO5.".to_owned(),
            ));
        }
        other => {
            return Err(TournamentApiError::BadRequest(format!(
                "Unsupported variant '{other}'. Use Nlh, Plo4, or Plo5."
            )));
        }
    };
    let blind_levels = if input.blind_levels.is_empty() {
        generate_blind_schedule(input.blind_speed, input.starting_stack)
    } else {
        input.blind_levels
    };
    let normalized_tz = match crate::club_schedules::normalize_timezone_format(
        input.timezone.as_deref(),
    ) {
        Ok(tz) if matches!(input.start_mode, TournamentStartMode::Scheduled) => Some(tz),
        Ok(tz) if input.timezone.as_deref().is_some_and(|s| !s.trim().is_empty()) => Some(tz),
        Ok(_) => None,
        Err(msg) => return Err(TournamentApiError::BadRequest(msg)),
    };
    let cfg = TournamentConfig {
        variant,
        table_size: input.table_size,
        min_players: input.min_players,
        max_players: input.max_players,
        starting_stack: input.starting_stack,
        buyin_chips: input.buyin_chips,
        start_mode: input.start_mode,
        scheduled_start_ms: input.scheduled_start_ms,
        timezone: normalized_tz,
        entry_mode: input.entry_mode,
        max_reentries: input.max_reentries,
        late_reg_levels: input.late_reg_levels,
        rebuy_levels: input.rebuy_levels,
        rebuy_chips: input.rebuy_chips,
        addon_chips: input.addon_chips,
        addon_cost_chips: input.addon_cost_chips,
        bounty_mode: input.bounty_mode,
        bounty_chips: input.bounty_chips,
        blind_speed: input.blind_speed,
        blind_levels,
        payout_scheme: input.payout_scheme,
        action_clock_ms: input.action_clock_ms,
        timebank_initial_ms: input.timebank_initial_ms,
        timebank_max_chips: input.timebank_max_chips,
        require_approval: input.require_approval,
        club_pool_entry_bps: input.club_pool_entry_bps,
        allow_guest_link: input.allow_guest_link,
    };
    cfg.validate(max_players_limit.max(2), max_tables_limit.max(1))
        .map_err(|e| TournamentApiError::BadRequest(e.to_string()))?;
    // Verify bounty fits inside buyin after Club Pool entry fee.
    split_entry_fee(
        cfg.buyin_chips,
        cfg.club_pool_entry_bps,
        cfg.bounty_mode,
        cfg.bounty_chips,
    )?;
    Ok(cfg)
}

fn split_entry_fee(
    buyin_chips: u64,
    club_pool_entry_bps: u16,
    bounty_mode: BountyMode,
    bounty_chips: u64,
) -> Result<(u64, u64, u64), TournamentApiError> {
    let club_pool = ((buyin_chips as u128) * (club_pool_entry_bps as u128) / 10_000) as u64;
    let net = buyin_chips.saturating_sub(club_pool);
    let bounty = match bounty_mode {
        BountyMode::None => 0,
        BountyMode::Fixed | BountyMode::Progressive => {
            if bounty_chips > net {
                return Err(TournamentApiError::BadRequest(
                    "bounty_chips exceeds buyin_chips after Club Pool entry fee.".to_owned(),
                ));
            }
            bounty_chips
        }
    };
    Ok((club_pool, bounty, net - bounty))
}

fn refund_entry_fee(rec: &mut TournamentRecord, count: u32) {
    if let Ok((club_share, bounty_share, prize_share)) = split_entry_fee(
        rec.config.buyin_chips,
        rec.config.club_pool_entry_bps,
        rec.config.bounty_mode,
        rec.config.bounty_chips,
    ) {
        let c = u64::from(count);
        rec.club_pool_chips = rec.club_pool_chips.saturating_sub(club_share.saturating_mul(c));
        rec.bounty_pool_chips = rec
            .bounty_pool_chips
            .saturating_sub(bounty_share.saturating_mul(c));
        rec.prize_pool_chips = rec
            .prize_pool_chips
            .saturating_sub(prize_share.saturating_mul(c));
        rec.total_entries = rec.total_entries.saturating_sub(count);
        rec.total_buyin_collected = rec
            .total_buyin_collected
            .saturating_sub(rec.config.buyin_chips.saturating_mul(c));
    }
}

/// Canonical snake_case wire string for [`TournamentStatus`].
#[must_use]
pub const fn status_to_wire(status: TournamentStatus) -> &'static str {
    match status {
        TournamentStatus::Registering => "registering",
        TournamentStatus::Running => "running",
        TournamentStatus::OnBreak => "on_break",
        TournamentStatus::HandForHand => "hand_for_hand",
        TournamentStatus::Paused => "paused",
        TournamentStatus::Finished => "finished",
        TournamentStatus::Cancelled => "cancelled",
    }
}

fn parse_status(raw: &str) -> TournamentStatus {
    match raw {
        "running" => TournamentStatus::Running,
        "on_break" => TournamentStatus::OnBreak,
        "hand_for_hand" => TournamentStatus::HandForHand,
        "paused" => TournamentStatus::Paused,
        "finished" => TournamentStatus::Finished,
        "cancelled" => TournamentStatus::Cancelled,
        _ => TournamentStatus::Registering,
    }
}

fn generate_tournament_invite_code(_seed: u64) -> String {
    // SEC-17: OS CSPRNG invite code with 10 chars over a 32-symbol alphabet (50 bits uniform entropy).
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 10];
    crate::server::fill_os_random_bytes(&mut bytes);
    let mut out = String::with_capacity(10);
    for b in bytes {
        out.push(ALPHABET[(b & 31) as usize] as char);
    }
    out
}

/// Resolves TDA finish ranks and prize splits from an already-sorted slice of
/// `(user_id, is_alive, elimination_seq, optional_tie_key)` where `tie_key` is
/// `Some((bust_table_id, bust_hand_id, bust_starting_stack))` for eliminated entries.
///
/// Exact simultaneous-bust ties share the summed prize slots evenly, with remainder chips
/// distributed `+1` deterministically to preserve exact prize-pool conservation.
#[allow(clippy::type_complexity)]
fn resolve_tda_rankings_and_payouts(
    ordered: &[(u64, bool, u64, Option<(u64, u64, u64)>)],
    payouts: &[u64],
) -> Vec<(u64, bool, u32, u64)> {
    let mut visited = vec![false; ordered.len()];
    let mut assigned = Vec::with_capacity(ordered.len());
    let mut next_slot = 0usize;

    for i in 0..ordered.len() {
        if visited[i] {
            continue;
        }
        visited[i] = true;
        let mut group = vec![i];
        if let Some(tie_key) = ordered[i].3 {
            for j in (i + 1)..ordered.len() {
                if !visited[j] && ordered[j].3 == Some(tie_key) {
                    visited[j] = true;
                    group.push(j);
                }
            }
        }

        let group_size = group.len();
        let group_prize: u64 = (next_slot..next_slot + group_size)
            .map(|slot| payouts.get(slot).copied().unwrap_or(0))
            .sum();
        let base_share = group_prize / (group_size as u64);
        let rem = group_prize % (group_size as u64);
        let shared_rank = (next_slot + 1) as u32;

        for (offset, &idx) in group.iter().enumerate() {
            let (uid, is_alive, _, _) = ordered[idx];
            let extra = if (offset as u64) < rem { 1 } else { 0 };
            assigned.push((uid, is_alive, shared_rank, base_share + extra));
        }
        next_slot += group_size;
    }

    assigned
}

#[cfg(test)]
mod sec10_tests {
    use super::*;

    #[test]
    fn tda_simultaneous_bust_ordering_and_exact_tie_split() {
        // Survivor (uid 1) wins 1st; uid 2 (stack 600) eliminated AFTER uid 3 (stack 300)
        // and uid 4 (stack 300) on the same table/hand -> uid 2 takes 2nd, uid 3 & 4 tie for 3rd.
        let ordered = vec![
            (1u64, true, 0u64, None),
            (2u64, false, 3u64, Some((10, 5, 600))),
            (3u64, false, 2u64, Some((10, 5, 300))),
            (4u64, false, 1u64, Some((10, 5, 300))),
        ];
        // Total pool 1001: 1st=500, 2nd=300, 3rd=151, 4th=50 -> tied 3rd/4th split 201 => 101 + 100
        let payouts = vec![500u64, 300, 151, 50];
        let res = resolve_tda_rankings_and_payouts(&ordered, &payouts);

        assert_eq!(res.len(), 4);
        assert_eq!(res[0], (1, true, 1, 500));
        assert_eq!(res[1], (2, false, 2, 300));
        assert_eq!(res[2], (3, false, 3, 101));
        assert_eq!(res[3], (4, false, 3, 100));
        assert_eq!(res.iter().map(|r| r.3).sum::<u64>(), 1_001);

        // 3-way exact tie on same table/hand/starting_stack splits 1st+2nd+3rd equally.
        let three_way = vec![
            (10u64, false, 30u64, Some((7, 9, 1_500))),
            (11u64, false, 20u64, Some((7, 9, 1_500))),
            (12u64, false, 10u64, Some((7, 9, 1_500))),
        ];
        let payouts_3 = vec![500u64, 300, 200];
        let res_3 = resolve_tda_rankings_and_payouts(&three_way, &payouts_3);
        assert_eq!(res_3[0], (10, false, 1, 334));
        assert_eq!(res_3[1], (11, false, 1, 333));
        assert_eq!(res_3[2], (12, false, 1, 333));
        assert_eq!(res_3.iter().map(|r| r.3).sum::<u64>(), 1_000);

        // Different table_id on same hand_id must NOT be merged as a tie!
        let cross_table = vec![
            (20u64, true, 0u64, None),
            (21u64, false, 5u64, Some((1, 10, 500))),
            (22u64, false, 4u64, Some((2, 10, 500))),
        ];
        let res_cross = resolve_tda_rankings_and_payouts(&cross_table, &[600, 300, 100]);
        assert_eq!(res_cross[1], (21, false, 2, 300));
        assert_eq!(res_cross[2], (22, false, 3, 100));
    }
}
