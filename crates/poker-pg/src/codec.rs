//! Serde JSON DTOs bridging pure zero-dependency core/domain structs with PostgreSQL `JSONB`.

use poker_clubs::{ClubGuardrails, ManagerPermissions};
use poker_core::{
    BetAction, BombPotRule, Card, ClubId, CompletedHandRecord, HandCategory, HandId,
    HandParticipantRecord, HandSeedProof, HandTimelineEntry, SeedContribution, StraddleKind,
    Street, TableConfig, TableId, TimelineEventKind, UserId, Variant,
};
use poker_history::{RedactedHandReplay, RedactedParticipant};
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize)]
pub(crate) struct TableConfigDto {
    pub variant: String,
    pub max_seats: u8,
    pub small_blind: u64,
    pub big_blind: u64,
    pub ante: u64,
    pub big_blind_ante: bool,
    pub min_buyin: u64,
    pub max_buyin: u64,
    pub action_clock_ms: Option<u64>,
    pub timebank_initial_ms: u64,
    #[serde(default)]
    pub timebank_max_chips: Option<u8>,
    pub timebank_replenish_hands: u32,
    pub disconnect_grace_ms: u64,
    pub allow_utg_straddle: bool,
    pub allow_mississippi_straddle: bool,
    pub allow_run_it_twice: bool,
    pub bomb_pot_rule: Option<BombPotRuleDto>,
    pub allow_rabbit_hunt: bool,
    #[serde(default)]
    pub require_buyin_approval: bool,
    #[serde(default)]
    pub club_pool_bps: u16,
    #[serde(default)]
    pub club_pool_cap_chips: u64,
    #[serde(default = "default_true")]
    pub club_pool_no_flop_no_drop: bool,
    #[serde(default)]
    pub tournament_mode: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum BombPotRuleDto {
    Manual {
        ante: u64,
        double_board: bool,
    },
    EveryNHands {
        every_n: u32,
        ante: u64,
        double_board: bool,
    },
}

pub(crate) const fn variant_to_pg_str(v: Variant) -> &'static str {
    match v {
        Variant::Nlh => "Nlh",
        Variant::Plo4 => "Plo4",
        Variant::Plo5 => "Plo5",
        Variant::Roe => "Roe",
    }
}

pub(crate) fn variant_from_pg_str(s: &str) -> Variant {
    if s.eq_ignore_ascii_case("plo5") {
        Variant::Plo5
    } else if s.eq_ignore_ascii_case("plo4") {
        Variant::Plo4
    } else if s.eq_ignore_ascii_case("roe") {
        Variant::Roe
    } else {
        Variant::Nlh
    }
}

impl From<&TableConfig> for TableConfigDto {
    fn from(c: &TableConfig) -> Self {
        Self {
            variant: variant_to_pg_str(c.variant).to_owned(),
            max_seats: c.max_seats,
            small_blind: c.small_blind,
            big_blind: c.big_blind,
            ante: c.ante,
            big_blind_ante: c.big_blind_ante,
            min_buyin: c.min_buyin,
            max_buyin: c.max_buyin,
            action_clock_ms: c.action_clock_ms,
            timebank_initial_ms: c.timebank_initial_ms,
            timebank_max_chips: Some(c.timebank_max_chips),
            timebank_replenish_hands: c.timebank_replenish_hands,
            disconnect_grace_ms: c.disconnect_grace_ms,
            allow_utg_straddle: c.allow_utg_straddle,
            allow_mississippi_straddle: c.allow_mississippi_straddle,
            allow_run_it_twice: c.allow_run_it_twice,
            bomb_pot_rule: c.bomb_pot_rule.map(|r| match r {
                BombPotRule::Manual { ante, double_board } => {
                    BombPotRuleDto::Manual { ante, double_board }
                }
                BombPotRule::EveryNHands {
                    n,
                    ante,
                    double_board,
                } => BombPotRuleDto::EveryNHands {
                    every_n: n,
                    ante,
                    double_board,
                },
            }),
            allow_rabbit_hunt: c.allow_rabbit_hunt,
            require_buyin_approval: c.require_buyin_approval,
            club_pool_bps: c.club_pool_bps,
            club_pool_cap_chips: c.club_pool_cap_chips,
            club_pool_no_flop_no_drop: c.club_pool_no_flop_no_drop,
            tournament_mode: c.tournament_mode,
        }
    }
}

impl From<TableConfigDto> for TableConfig {
    fn from(d: TableConfigDto) -> Self {
        let timebank_max_chips = d
            .timebank_max_chips
            .unwrap_or(if d.timebank_initial_ms > 0 { 3 } else { 0 });
        Self {
            variant: variant_from_pg_str(&d.variant),
            max_seats: d.max_seats,
            small_blind: d.small_blind,
            big_blind: d.big_blind,
            ante: d.ante,
            big_blind_ante: d.big_blind_ante,
            min_buyin: d.min_buyin,
            max_buyin: d.max_buyin,
            action_clock_ms: d.action_clock_ms,
            timebank_initial_ms: d.timebank_initial_ms,
            timebank_max_chips,
            timebank_replenish_hands: d.timebank_replenish_hands,
            disconnect_grace_ms: d.disconnect_grace_ms,
            allow_utg_straddle: d.allow_utg_straddle,
            allow_mississippi_straddle: d.allow_mississippi_straddle,
            allow_run_it_twice: d.allow_run_it_twice,
            bomb_pot_rule: d.bomb_pot_rule.map(|r| match r {
                BombPotRuleDto::Manual { ante, double_board } => {
                    BombPotRule::Manual { ante, double_board }
                }
                BombPotRuleDto::EveryNHands {
                    every_n,
                    ante,
                    double_board,
                } => BombPotRule::EveryNHands {
                    n: every_n,
                    ante,
                    double_board,
                },
            }),
            allow_rabbit_hunt: d.allow_rabbit_hunt,
            require_buyin_approval: d.require_buyin_approval,
            club_pool_bps: d.club_pool_bps,
            club_pool_cap_chips: d.club_pool_cap_chips,
            club_pool_no_flop_no_drop: d.club_pool_no_flop_no_drop,
            tournament_mode: d.tournament_mode,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ClubGuardrailsDto {
    pub allowed_variants: Vec<String>,
    pub min_seats: u8,
    pub max_seats: u8,
    pub min_small_blind: u64,
    pub max_big_blind: u64,
    pub min_buyin_floor: u64,
    pub max_buyin_ceiling: u64,
    pub min_action_clock_ms: Option<u64>,
    pub max_action_clock_ms: Option<u64>,
    pub allow_unlimited_clock: bool,
    pub min_disconnect_grace_ms: u64,
    pub max_disconnect_grace_ms: u64,
    pub allow_straddles: bool,
    pub allow_bomb_pots: bool,
    pub allow_run_it_twice: bool,
    pub allow_rabbit_hunt: bool,
    #[serde(default)]
    pub allow_members_to_host: bool,
    #[serde(default)]
    pub show_ledger_to_all: bool,
    #[serde(default)]
    pub show_members_to_all: bool,
    #[serde(default)]
    pub auto_approve_join_requests: bool,
    #[serde(default)]
    pub default_club_pool_bps: u16,
    #[serde(default)]
    pub default_club_pool_cap_chips: u64,
    #[serde(default = "default_true")]
    pub default_club_pool_no_flop_no_drop: bool,
    #[serde(default = "default_true")]
    pub allow_opponent_hud: bool,
}

impl From<&ClubGuardrails> for ClubGuardrailsDto {
    fn from(g: &ClubGuardrails) -> Self {
        Self {
            allowed_variants: g
                .allowed_variants
                .iter()
                .map(|v| variant_to_pg_str(*v).to_owned())
                .collect(),
            min_seats: g.min_seats,
            max_seats: g.max_seats,
            min_small_blind: g.min_small_blind,
            max_big_blind: g.max_big_blind,
            min_buyin_floor: g.min_buyin_floor,
            max_buyin_ceiling: g.max_buyin_ceiling,
            min_action_clock_ms: g.min_action_clock_ms,
            max_action_clock_ms: g.max_action_clock_ms,
            allow_unlimited_clock: g.allow_unlimited_clock,
            min_disconnect_grace_ms: g.min_disconnect_grace_ms,
            max_disconnect_grace_ms: g.max_disconnect_grace_ms,
            allow_straddles: g.allow_straddles,
            allow_bomb_pots: g.allow_bomb_pots,
            allow_run_it_twice: g.allow_run_it_twice,
            allow_rabbit_hunt: g.allow_rabbit_hunt,
            allow_members_to_host: g.allow_members_to_host,
            show_ledger_to_all: g.show_ledger_to_all,
            show_members_to_all: g.show_members_to_all,
            auto_approve_join_requests: g.auto_approve_join_requests,
            default_club_pool_bps: g.default_club_pool_bps,
            default_club_pool_cap_chips: g.default_club_pool_cap_chips,
            default_club_pool_no_flop_no_drop: g.default_club_pool_no_flop_no_drop,
            allow_opponent_hud: g.allow_opponent_hud,
        }
    }
}

impl From<ClubGuardrailsDto> for ClubGuardrails {
    fn from(d: ClubGuardrailsDto) -> Self {
        Self {
            allowed_variants: d
                .allowed_variants
                .into_iter()
                .map(|v| variant_from_pg_str(&v))
                .collect(),
            min_seats: d.min_seats,
            max_seats: d.max_seats,
            min_small_blind: d.min_small_blind,
            max_big_blind: d.max_big_blind,
            min_buyin_floor: d.min_buyin_floor,
            max_buyin_ceiling: d.max_buyin_ceiling,
            min_action_clock_ms: d.min_action_clock_ms,
            max_action_clock_ms: d.max_action_clock_ms,
            allow_unlimited_clock: d.allow_unlimited_clock,
            min_disconnect_grace_ms: d.min_disconnect_grace_ms,
            max_disconnect_grace_ms: d.max_disconnect_grace_ms,
            allow_straddles: d.allow_straddles,
            allow_bomb_pots: d.allow_bomb_pots,
            allow_run_it_twice: d.allow_run_it_twice,
            allow_rabbit_hunt: d.allow_rabbit_hunt,
            allow_members_to_host: d.allow_members_to_host,
            show_ledger_to_all: d.show_ledger_to_all,
            show_members_to_all: d.show_members_to_all,
            auto_approve_join_requests: d.auto_approve_join_requests,
            default_club_pool_bps: d.default_club_pool_bps,
            default_club_pool_cap_chips: d.default_club_pool_cap_chips,
            default_club_pool_no_flop_no_drop: d.default_club_pool_no_flop_no_drop,
            allow_opponent_hud: d.allow_opponent_hud,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ManagerPermissionsDto {
    pub can_manage_members: bool,
    pub can_view_full_ledger: bool,
    pub daily_credit_spend_cap: Option<u64>,
    pub per_table_credit_cap: Option<u64>,
}

impl From<&ManagerPermissions> for ManagerPermissionsDto {
    fn from(m: &ManagerPermissions) -> Self {
        Self {
            can_manage_members: m.can_manage_members,
            can_view_full_ledger: m.can_view_full_ledger,
            daily_credit_spend_cap: m.daily_credit_spend_cap,
            per_table_credit_cap: m.per_table_credit_cap,
        }
    }
}

impl From<ManagerPermissionsDto> for ManagerPermissions {
    fn from(d: ManagerPermissionsDto) -> Self {
        Self {
            can_manage_members: d.can_manage_members,
            can_view_full_ledger: d.can_view_full_ledger,
            daily_credit_spend_cap: d.daily_credit_spend_cap,
            per_table_credit_cap: d.per_table_credit_cap,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct HandParticipantDto {
    pub seat: u8,
    pub player_id: u64,
    pub display_name: String,
    pub starting_stack: u64,
    pub ending_stack: u64,
    pub net_delta: i64,
    pub hole_cards: Vec<u8>,
    pub revealed_mask: u8,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum StreetDto {
    Preflop,
    Flop,
    Turn,
    River,
}

impl From<Street> for StreetDto {
    fn from(s: Street) -> Self {
        match s {
            Street::Preflop => Self::Preflop,
            Street::Flop => Self::Flop,
            Street::Turn => Self::Turn,
            Street::River => Self::River,
        }
    }
}

impl From<StreetDto> for Street {
    fn from(s: StreetDto) -> Self {
        match s {
            StreetDto::Preflop => Self::Preflop,
            StreetDto::Flop => Self::Flop,
            StreetDto::Turn => Self::Turn,
            StreetDto::River => Self::River,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum StraddleKindDto {
    Utg,
    Mississippi,
}

impl From<StraddleKind> for StraddleKindDto {
    fn from(k: StraddleKind) -> Self {
        match k {
            StraddleKind::Utg => Self::Utg,
            StraddleKind::Mississippi => Self::Mississippi,
        }
    }
}

impl From<StraddleKindDto> for StraddleKind {
    fn from(k: StraddleKindDto) -> Self {
        match k {
            StraddleKindDto::Utg => Self::Utg,
            StraddleKindDto::Mississippi => Self::Mississippi,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum BetActionDto {
    Fold,
    Check,
    Call,
    Bet(u64),
    RaiseTo(u64),
}

impl From<BetAction> for BetActionDto {
    fn from(a: BetAction) -> Self {
        match a {
            BetAction::Fold => Self::Fold,
            BetAction::Check => Self::Check,
            BetAction::Call => Self::Call,
            BetAction::Bet(v) => Self::Bet(v),
            BetAction::RaiseTo(v) => Self::RaiseTo(v),
        }
    }
}

impl From<BetActionDto> for BetAction {
    fn from(a: BetActionDto) -> Self {
        match a {
            BetActionDto::Fold => Self::Fold,
            BetActionDto::Check => Self::Check,
            BetActionDto::Call => Self::Call,
            BetActionDto::Bet(v) => Self::Bet(v),
            BetActionDto::RaiseTo(v) => Self::RaiseTo(v),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum HandCategoryDto {
    HighCard,
    OnePair,
    TwoPair,
    ThreeOfAKind,
    Straight,
    Flush,
    FullHouse,
    FourOfAKind,
    StraightFlush,
}

impl From<HandCategory> for HandCategoryDto {
    fn from(c: HandCategory) -> Self {
        match c {
            HandCategory::HighCard => Self::HighCard,
            HandCategory::OnePair => Self::OnePair,
            HandCategory::TwoPair => Self::TwoPair,
            HandCategory::ThreeOfAKind => Self::ThreeOfAKind,
            HandCategory::Straight => Self::Straight,
            HandCategory::Flush => Self::Flush,
            HandCategory::FullHouse => Self::FullHouse,
            HandCategory::FourOfAKind => Self::FourOfAKind,
            HandCategory::StraightFlush => Self::StraightFlush,
        }
    }
}

impl From<HandCategoryDto> for HandCategory {
    fn from(c: HandCategoryDto) -> Self {
        match c {
            HandCategoryDto::HighCard => Self::HighCard,
            HandCategoryDto::OnePair => Self::OnePair,
            HandCategoryDto::TwoPair => Self::TwoPair,
            HandCategoryDto::ThreeOfAKind => Self::ThreeOfAKind,
            HandCategoryDto::Straight => Self::Straight,
            HandCategoryDto::Flush => Self::Flush,
            HandCategoryDto::FullHouse => Self::FullHouse,
            HandCategoryDto::FourOfAKind => Self::FourOfAKind,
            HandCategoryDto::StraightFlush => Self::StraightFlush,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum TimelineEventKindDto {
    PostBlind {
        seat: u8,
        amount: u64,
        is_small_blind: bool,
    },
    PostAnte {
        seat: u8,
        amount: u64,
        is_big_blind_ante: bool,
    },
    Straddle {
        seat: u8,
        kind: StraddleKindDto,
        amount: u64,
    },
    BombPotAnte {
        seat: u8,
        amount: u64,
    },
    Check {
        seat: u8,
    },
    Bet {
        seat: u8,
        amount: u64,
    },
    Call {
        seat: u8,
        amount: u64,
    },
    RaiseTo {
        seat: u8,
        amount: u64,
    },
    Fold {
        seat: u8,
    },
    DisconnectAutoAction {
        seat: u8,
        action: BetActionDto,
    },
    SidePotFormed {
        pot_index: u64,
        amount: u64,
        eligible_seats: Vec<u8>,
    },
    RitConsent {
        accepted: bool,
        contenders: Vec<u8>,
    },
    BoardDealt {
        board_index: u8,
        cards: Vec<u8>,
    },
    ShowdownEval {
        board_index: u8,
        seat: u8,
        category: HandCategoryDto,
        best_five: [u8; 5],
    },
    PotAward {
        pot_index: u64,
        board_index: u8,
        seat: u8,
        amount: u64,
    },
    RabbitHuntPeek {
        cards: Vec<u8>,
        not_dealt: bool,
    },
}

#[derive(Serialize, Deserialize)]
pub(crate) struct HandTimelineEntryDto {
    pub street: StreetDto,
    pub kind: TimelineEventKindDto,
}

impl From<&HandTimelineEntry> for HandTimelineEntryDto {
    fn from(entry: &HandTimelineEntry) -> Self {
        let kind = match &entry.kind {
            TimelineEventKind::PostBlind {
                seat,
                amount,
                is_small_blind,
            } => TimelineEventKindDto::PostBlind {
                seat: *seat,
                amount: *amount,
                is_small_blind: *is_small_blind,
            },
            TimelineEventKind::PostAnte {
                seat,
                amount,
                is_big_blind_ante,
            } => TimelineEventKindDto::PostAnte {
                seat: *seat,
                amount: *amount,
                is_big_blind_ante: *is_big_blind_ante,
            },
            TimelineEventKind::Straddle { seat, kind, amount } => TimelineEventKindDto::Straddle {
                seat: *seat,
                kind: (*kind).into(),
                amount: *amount,
            },
            TimelineEventKind::BombPotAnte { seat, amount } => TimelineEventKindDto::BombPotAnte {
                seat: *seat,
                amount: *amount,
            },
            TimelineEventKind::Check { seat } => TimelineEventKindDto::Check { seat: *seat },
            TimelineEventKind::Bet { seat, amount } => TimelineEventKindDto::Bet {
                seat: *seat,
                amount: *amount,
            },
            TimelineEventKind::Call { seat, amount } => TimelineEventKindDto::Call {
                seat: *seat,
                amount: *amount,
            },
            TimelineEventKind::RaiseTo { seat, amount } => TimelineEventKindDto::RaiseTo {
                seat: *seat,
                amount: *amount,
            },
            TimelineEventKind::Fold { seat } => TimelineEventKindDto::Fold { seat: *seat },
            TimelineEventKind::DisconnectAutoAction { seat, action } => {
                TimelineEventKindDto::DisconnectAutoAction {
                    seat: *seat,
                    action: (*action).into(),
                }
            }
            TimelineEventKind::SidePotFormed {
                pot_index,
                amount,
                eligible_seats,
            } => TimelineEventKindDto::SidePotFormed {
                pot_index: *pot_index as u64,
                amount: *amount,
                eligible_seats: eligible_seats.clone(),
            },
            TimelineEventKind::RitConsent {
                accepted,
                contenders,
            } => TimelineEventKindDto::RitConsent {
                accepted: *accepted,
                contenders: contenders.clone(),
            },
            TimelineEventKind::BoardDealt { board_index, cards } => {
                TimelineEventKindDto::BoardDealt {
                    board_index: *board_index,
                    cards: cards.iter().map(|c| c.0).collect(),
                }
            }
            TimelineEventKind::ShowdownEval {
                board_index,
                seat,
                category,
                best_five,
            } => TimelineEventKindDto::ShowdownEval {
                board_index: *board_index,
                seat: *seat,
                category: (*category).into(),
                best_five: best_five.map(|c| c.0),
            },
            TimelineEventKind::PotAward {
                pot_index,
                board_index,
                seat,
                amount,
            } => TimelineEventKindDto::PotAward {
                pot_index: *pot_index as u64,
                board_index: *board_index,
                seat: *seat,
                amount: *amount,
            },
            TimelineEventKind::RabbitHuntPeek { cards, not_dealt } => {
                TimelineEventKindDto::RabbitHuntPeek {
                    cards: cards.iter().map(|c| c.0).collect(),
                    not_dealt: *not_dealt,
                }
            }
        };
        Self {
            street: entry.street.into(),
            kind,
        }
    }
}

impl From<HandTimelineEntryDto> for HandTimelineEntry {
    fn from(entry: HandTimelineEntryDto) -> Self {
        let kind = match entry.kind {
            TimelineEventKindDto::PostBlind {
                seat,
                amount,
                is_small_blind,
            } => TimelineEventKind::PostBlind {
                seat,
                amount,
                is_small_blind,
            },
            TimelineEventKindDto::PostAnte {
                seat,
                amount,
                is_big_blind_ante,
            } => TimelineEventKind::PostAnte {
                seat,
                amount,
                is_big_blind_ante,
            },
            TimelineEventKindDto::Straddle { seat, kind, amount } => TimelineEventKind::Straddle {
                seat,
                kind: kind.into(),
                amount,
            },
            TimelineEventKindDto::BombPotAnte { seat, amount } => {
                TimelineEventKind::BombPotAnte { seat, amount }
            }
            TimelineEventKindDto::Check { seat } => TimelineEventKind::Check { seat },
            TimelineEventKindDto::Bet { seat, amount } => TimelineEventKind::Bet { seat, amount },
            TimelineEventKindDto::Call { seat, amount } => TimelineEventKind::Call { seat, amount },
            TimelineEventKindDto::RaiseTo { seat, amount } => {
                TimelineEventKind::RaiseTo { seat, amount }
            }
            TimelineEventKindDto::Fold { seat } => TimelineEventKind::Fold { seat },
            TimelineEventKindDto::DisconnectAutoAction { seat, action } => {
                TimelineEventKind::DisconnectAutoAction {
                    seat,
                    action: action.into(),
                }
            }
            TimelineEventKindDto::SidePotFormed {
                pot_index,
                amount,
                eligible_seats,
            } => TimelineEventKind::SidePotFormed {
                pot_index: pot_index as usize,
                amount,
                eligible_seats,
            },
            TimelineEventKindDto::RitConsent {
                accepted,
                contenders,
            } => TimelineEventKind::RitConsent {
                accepted,
                contenders,
            },
            TimelineEventKindDto::BoardDealt { board_index, cards } => {
                TimelineEventKind::BoardDealt {
                    board_index,
                    cards: cards.into_iter().map(Card).collect(),
                }
            }
            TimelineEventKindDto::ShowdownEval {
                board_index,
                seat,
                category,
                best_five,
            } => TimelineEventKind::ShowdownEval {
                board_index,
                seat,
                category: category.into(),
                best_five: best_five.map(Card),
            },
            TimelineEventKindDto::PotAward {
                pot_index,
                board_index,
                seat,
                amount,
            } => TimelineEventKind::PotAward {
                pot_index: pot_index as usize,
                board_index,
                seat,
                amount,
            },
            TimelineEventKindDto::RabbitHuntPeek { cards, not_dealt } => {
                TimelineEventKind::RabbitHuntPeek {
                    cards: cards.into_iter().map(Card).collect(),
                    not_dealt,
                }
            }
        };
        Self {
            street: entry.street.into(),
            kind,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct CompletedHandDto {
    pub hand_id: u64,
    pub timestamp_ms: u64,
    pub table_id: u64,
    pub club_id: Option<u64>,
    pub variant: String,
    pub small_blind: u64,
    pub big_blind: u64,
    pub ante: u64,
    pub big_blind_ante: bool,
    pub straddle: Option<(u8, String)>,
    pub is_bomb_pot: bool,
    pub is_double_board: bool,
    pub is_run_it_twice: bool,
    pub dealer_seat: u8,
    pub board_a: Vec<u8>,
    pub board_b: Option<Vec<u8>>,
    pub rabbit_hunt_cards: Vec<u8>,
    pub participants: Vec<HandParticipantDto>,
    #[serde(default)]
    pub timeline_debug: Vec<String>,
    #[serde(default)]
    pub timeline: Vec<HandTimelineEntryDto>,
    #[serde(default)]
    pub fairness_hash: Option<String>,
    #[serde(default)]
    pub fairness_runout: Vec<u8>,
    #[serde(default)]
    pub fairness_salt: Option<String>,
    #[serde(default)]
    pub seed_proof: Option<HandSeedProofDto>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SeedContributionDto {
    pub player_id: u64,
    pub seat: u8,
    pub client_commit: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    pub verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HandSeedProofDto {
    pub server_seed: String,
    pub server_commit: String,
    pub final_seed: String,
    #[serde(default)]
    pub contributions: Vec<SeedContributionDto>,
}

impl From<&HandSeedProof> for HandSeedProofDto {
    fn from(p: &HandSeedProof) -> Self {
        Self {
            server_seed: p.server_seed.clone(),
            server_commit: p.server_commit.clone(),
            final_seed: p.final_seed.clone(),
            contributions: p
                .contributions
                .iter()
                .map(|c| SeedContributionDto {
                    player_id: c.player_id.0,
                    seat: c.seat,
                    client_commit: c.client_commit.clone(),
                    client_secret: c.client_secret.clone(),
                    verified: c.verified,
                })
                .collect(),
        }
    }
}

impl HandSeedProofDto {
    pub fn into_proof(self) -> HandSeedProof {
        HandSeedProof {
            server_seed: self.server_seed,
            server_commit: self.server_commit,
            final_seed: self.final_seed,
            contributions: self
                .contributions
                .into_iter()
                .map(|c| SeedContribution {
                    player_id: UserId(c.player_id),
                    seat: c.seat,
                    client_commit: c.client_commit,
                    client_secret: c.client_secret,
                    verified: c.verified,
                })
                .collect(),
        }
    }
}

impl From<&CompletedHandRecord> for CompletedHandDto {
    fn from(r: &CompletedHandRecord) -> Self {
        Self {
            hand_id: r.hand_id.0,
            timestamp_ms: r.timestamp_ms,
            table_id: r.table_id.0,
            club_id: r.club_id.map(|c| c.0),
            variant: variant_to_pg_str(r.variant).to_owned(),
            small_blind: r.small_blind,
            big_blind: r.big_blind,
            ante: r.ante,
            big_blind_ante: r.big_blind_ante,
            straddle: r.straddle.map(|(s, k)| {
                (
                    s,
                    match k {
                        StraddleKind::Utg => "Utg".to_owned(),
                        StraddleKind::Mississippi => "Mississippi".to_owned(),
                    },
                )
            }),
            is_bomb_pot: r.is_bomb_pot,
            is_double_board: r.is_double_board,
            is_run_it_twice: r.is_run_it_twice,
            dealer_seat: r.dealer_seat,
            board_a: r.board_a.iter().map(|c| c.0).collect(),
            board_b: r.board_b.as_ref().map(|b| b.iter().map(|c| c.0).collect()),
            rabbit_hunt_cards: Vec::new(),
            participants: r
                .participants
                .iter()
                .map(|p| HandParticipantDto {
                    seat: p.seat,
                    player_id: p.player_id.0,
                    display_name: p.display_name.clone(),
                    starting_stack: p.starting_stack,
                    ending_stack: p.ending_stack,
                    net_delta: p.net_delta,
                    hole_cards: p.dealt_hole_cards.iter().map(|c| c.0).collect(),
                    revealed_mask: p.revealed_mask,
                })
                .collect(),
            timeline_debug: r.timeline.iter().map(|e| format!("{e:?}")).collect(),
            timeline: r.timeline.iter().map(HandTimelineEntryDto::from).collect(),
            fairness_hash: r.fairness_hash.clone(),
            fairness_runout: r.fairness_runout.iter().map(|c| c.0).collect(),
            fairness_salt: r.fairness_salt.clone(),
            seed_proof: r.seed_proof.as_ref().map(HandSeedProofDto::from),
        }
    }
}

impl CompletedHandDto {
    pub fn into_record(self) -> CompletedHandRecord {
        CompletedHandRecord {
            hand_id: HandId(self.hand_id),
            timestamp_ms: self.timestamp_ms,
            table_id: TableId(self.table_id),
            club_id: self.club_id.map(ClubId),
            variant: variant_from_pg_str(&self.variant),
            small_blind: self.small_blind,
            big_blind: self.big_blind,
            ante: self.ante,
            big_blind_ante: self.big_blind_ante,
            straddle: self.straddle.map(|(s, k)| {
                (
                    s,
                    if k == "Mississippi" {
                        StraddleKind::Mississippi
                    } else {
                        StraddleKind::Utg
                    },
                )
            }),
            is_bomb_pot: self.is_bomb_pot,
            is_double_board: self.is_double_board,
            is_run_it_twice: self.is_run_it_twice,
            dealer_seat: self.dealer_seat,
            board_a: self.board_a.into_iter().map(Card).collect(),
            board_b: self.board_b.map(|b| b.into_iter().map(Card).collect()),
            participants: self
                .participants
                .into_iter()
                .map(|p| HandParticipantRecord {
                    seat: p.seat,
                    player_id: UserId(p.player_id),
                    display_name: p.display_name,
                    starting_stack: p.starting_stack,
                    ending_stack: p.ending_stack,
                    net_delta: p.net_delta,
                    dealt_hole_cards: p.hole_cards.into_iter().map(Card).collect(),
                    revealed_mask: p.revealed_mask,
                })
                .collect(),
            timeline: self
                .timeline
                .into_iter()
                .map(HandTimelineEntry::from)
                .collect(),
            fairness_hash: self.fairness_hash,
            fairness_runout: self.fairness_runout.into_iter().map(Card).collect(),
            fairness_salt: self.fairness_salt,
            seed_proof: self.seed_proof.map(HandSeedProofDto::into_proof),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct RedactedParticipantDto {
    pub seat: u8,
    pub user_id: Option<u64>,
    pub display_name: String,
    pub starting_stack: u64,
    pub ending_stack: u64,
    pub net_delta: i64,
    pub hole_cards: Vec<Option<u8>>,
    pub revealed_mask: u8,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct RedactedReplayDto {
    pub hand_id: u64,
    #[serde(default)]
    pub hand_number: u64,
    pub timestamp_ms: u64,
    pub table_id: u64,
    pub club_id: Option<u64>,
    pub variant: String,
    pub small_blind: u64,
    pub big_blind: u64,
    pub ante: u64,
    pub big_blind_ante: bool,
    pub straddle: Option<(u8, String)>,
    pub is_bomb_pot: bool,
    pub is_double_board: bool,
    pub is_run_it_twice: bool,
    pub dealer_seat: u8,
    pub board_a: Vec<u8>,
    pub board_b: Option<Vec<u8>>,
    pub total_pot: u64,
    pub rabbit_hunt_cards: Vec<u8>,
    pub rabbit_hunt_not_dealt: bool,
    pub participants: Vec<RedactedParticipantDto>,
    pub anonymized: bool,
    pub text_summary: String,
    #[serde(default)]
    pub fairness_hash: Option<String>,
    #[serde(default)]
    pub fairness_runout: Vec<u8>,
    #[serde(default)]
    pub fairness_salt: Option<String>,
    #[serde(default)]
    pub timeline: Vec<HandTimelineEntryDto>,
    #[serde(default)]
    pub seed_proof: Option<HandSeedProofDto>,
}

impl From<&RedactedHandReplay> for RedactedReplayDto {
    fn from(r: &RedactedHandReplay) -> Self {
        Self {
            hand_id: r.hand_id.0,
            hand_number: r.display_hand_number(),
            timestamp_ms: r.timestamp_ms,
            table_id: r.table_id.0,
            club_id: r.club_id.map(|c| c.0),
            variant: variant_to_pg_str(r.variant).to_owned(),
            small_blind: r.small_blind,
            big_blind: r.big_blind,
            ante: r.ante,
            big_blind_ante: r.big_blind_ante,
            straddle: r.straddle.map(|(s, k)| {
                (
                    s,
                    match k {
                        StraddleKind::Utg => "Utg".to_owned(),
                        StraddleKind::Mississippi => "Mississippi".to_owned(),
                    },
                )
            }),
            is_bomb_pot: r.is_bomb_pot,
            is_double_board: r.is_double_board,
            is_run_it_twice: r.is_run_it_twice,
            dealer_seat: r.dealer_seat,
            board_a: r.board_a.iter().map(|c| c.0).collect(),
            board_b: r.board_b.as_ref().map(|b| b.iter().map(|c| c.0).collect()),
            total_pot: r.total_pot,
            rabbit_hunt_cards: r.rabbit_hunt_cards.iter().map(|c| c.0).collect(),
            rabbit_hunt_not_dealt: r.rabbit_hunt_not_dealt,
            participants: r
                .participants
                .iter()
                .map(|p| RedactedParticipantDto {
                    seat: p.seat,
                    user_id: p.user_id.map(|u| u.0),
                    display_name: p.display_name.clone(),
                    starting_stack: p.starting_stack,
                    ending_stack: p.ending_stack,
                    net_delta: p.net_delta,
                    hole_cards: p.hole_cards.iter().map(|c| c.map(|x| x.0)).collect(),
                    revealed_mask: p.revealed_mask,
                })
                .collect(),
            anonymized: r.anonymized,
            text_summary: r.text_summary.clone(),
            fairness_hash: r.fairness_hash.clone(),
            fairness_runout: r.fairness_runout.iter().map(|c| c.0).collect(),
            fairness_salt: r.fairness_salt.clone(),
            timeline: r.timeline.iter().map(HandTimelineEntryDto::from).collect(),
            seed_proof: r.seed_proof.as_ref().map(HandSeedProofDto::from),
        }
    }
}

impl RedactedReplayDto {
    pub fn into_replay(self) -> RedactedHandReplay {
        RedactedHandReplay {
            hand_id: HandId(self.hand_id),
            hand_number: if self.hand_number > 0 {
                self.hand_number
            } else {
                self.hand_id
            },
            timestamp_ms: self.timestamp_ms,
            table_id: TableId(self.table_id),
            club_id: self.club_id.map(ClubId),
            variant: variant_from_pg_str(&self.variant),
            small_blind: self.small_blind,
            big_blind: self.big_blind,
            ante: self.ante,
            big_blind_ante: self.big_blind_ante,
            straddle: self.straddle.map(|(s, k)| {
                (
                    s,
                    if k == "Mississippi" {
                        StraddleKind::Mississippi
                    } else {
                        StraddleKind::Utg
                    },
                )
            }),
            is_bomb_pot: self.is_bomb_pot,
            is_double_board: self.is_double_board,
            is_run_it_twice: self.is_run_it_twice,
            dealer_seat: self.dealer_seat,
            board_a: self.board_a.into_iter().map(Card).collect(),
            board_b: self.board_b.map(|b| b.into_iter().map(Card).collect()),
            total_pot: self.total_pot,
            rabbit_hunt_cards: self.rabbit_hunt_cards.into_iter().map(Card).collect(),
            rabbit_hunt_not_dealt: self.rabbit_hunt_not_dealt,
            participants: self
                .participants
                .into_iter()
                .map(|p| RedactedParticipant {
                    seat: p.seat,
                    user_id: p.user_id.map(UserId),
                    display_name: p.display_name,
                    starting_stack: p.starting_stack,
                    ending_stack: p.ending_stack,
                    net_delta: p.net_delta,
                    hole_cards: p.hole_cards.into_iter().map(|c| c.map(Card)).collect(),
                    revealed_mask: p.revealed_mask,
                })
                .collect(),
            timeline: self
                .timeline
                .into_iter()
                .map(HandTimelineEntry::from)
                .collect(),
            text_summary: self.text_summary,
            anonymized: self.anonymized,
            fairness_hash: self.fairness_hash,
            fairness_runout: self.fairness_runout.into_iter().map(Card).collect(),
            fairness_salt: self.fairness_salt,
            seed_proof: self.seed_proof.map(HandSeedProofDto::into_proof),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use poker_core::{HandCategory, Street};

    #[test]
    fn completed_hand_dto_round_trips_timeline_and_handles_legacy_json() {
        let record = CompletedHandRecord {
            hand_id: HandId(1),
            timestamp_ms: 1_700_000_000_000,
            table_id: TableId(42),
            club_id: Some(ClubId(7)),
            variant: Variant::Nlh,
            small_blind: 10,
            big_blind: 20,
            ante: 5,
            big_blind_ante: true,
            straddle: Some((3, StraddleKind::Utg)),
            is_bomb_pot: false,
            is_double_board: false,
            is_run_it_twice: false,
            dealer_seat: 0,
            board_a: vec![Card(0), Card(1), Card(2), Card(3), Card(4)],
            board_b: None,
            participants: vec![HandParticipantRecord {
                seat: 0,
                player_id: UserId(10),
                display_name: "Alice".to_owned(),
                starting_stack: 1000,
                ending_stack: 1040,
                net_delta: 40,
                dealt_hole_cards: vec![Card(51), Card(50)],
                revealed_mask: 0b11,
            }],
            timeline: vec![
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostBlind {
                        seat: 0,
                        amount: 10,
                        is_small_blind: true,
                    },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::RaiseTo {
                        seat: 0,
                        amount: 40,
                    },
                },
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::ShowdownEval {
                        board_index: 0,
                        seat: 0,
                        category: HandCategory::OnePair,
                        best_five: [Card(51), Card(50), Card(0), Card(1), Card(2)],
                    },
                },
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::PotAward {
                        pot_index: 0,
                        board_index: 0,
                        seat: 0,
                        amount: 40,
                    },
                },
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::RabbitHuntPeek {
                        cards: vec![Card(10)],
                        not_dealt: true,
                    },
                },
            ],
            fairness_hash: None,
            fairness_runout: Vec::new(),
            fairness_salt: None,
            seed_proof: Some(HandSeedProof {
                server_seed: "11".repeat(32),
                server_commit: "22".repeat(32),
                final_seed: "33".repeat(32),
                contributions: vec![SeedContribution {
                    player_id: UserId(101),
                    seat: 0,
                    client_commit: "44".repeat(32),
                    client_secret: Some("55".repeat(32)),
                    verified: true,
                }],
            }),
        };

        let dto = CompletedHandDto::from(&record);
        let json = serde_json::to_value(&dto).unwrap();
        let decoded: CompletedHandDto = serde_json::from_value(json.clone()).unwrap();
        let round_tripped = decoded.into_record();
        assert_eq!(round_tripped.timeline, record.timeline);
        assert_eq!(round_tripped.seed_proof, record.seed_proof);

        // Legacy rows without `timeline` or `seed_proof` fields deserialize cleanly.
        let mut legacy = json;
        legacy.as_object_mut().unwrap().remove("timeline");
        legacy.as_object_mut().unwrap().remove("seed_proof");
        let legacy_dto: CompletedHandDto = serde_json::from_value(legacy).unwrap();
        let legacy_rec = legacy_dto.into_record();
        assert!(legacy_rec.timeline.is_empty());
        assert!(legacy_rec.seed_proof.is_none());
    }

    #[test]
    fn plo5_variant_round_trips_across_all_pg_codecs() {
        let cfg = TableConfig {
            variant: Variant::Plo5,
            max_seats: 9,
            small_blind: 25,
            big_blind: 50,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 1_000,
            max_buyin: 5_000,
            action_clock_ms: Some(15_000),
            timebank_initial_ms: 10_000,
            timebank_max_chips: 3,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 30_000,
            allow_utg_straddle: false,
            allow_mississippi_straddle: false,
            allow_run_it_twice: true,
            bomb_pot_rule: None,
            allow_rabbit_hunt: true,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        };
        let cfg_dto = TableConfigDto::from(&cfg);
        assert_eq!(cfg_dto.variant, "Plo5");
        let cfg_back = TableConfig::from(cfg_dto);
        assert_eq!(cfg_back.variant, Variant::Plo5);

        let guardrails = ClubGuardrails {
            allowed_variants: vec![Variant::Nlh, Variant::Plo4, Variant::Plo5],
            ..ClubGuardrails::default()
        };
        let g_dto = ClubGuardrailsDto::from(&guardrails);
        assert_eq!(g_dto.allowed_variants, vec!["Nlh", "Plo4", "Plo5"]);
        let g_back = ClubGuardrails::from(g_dto);
        assert_eq!(g_back.allowed_variants, guardrails.allowed_variants);

        assert_eq!(variant_to_pg_str(Variant::Plo5), "Plo5");
        assert_eq!(variant_from_pg_str("PLO5"), Variant::Plo5);
        assert_eq!(variant_from_pg_str("plo5"), Variant::Plo5);
    }
}
