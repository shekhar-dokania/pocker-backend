//! Serde JSON DTOs bridging pure zero-dependency core/domain structs with PostgreSQL `JSONB`.

use poker_clubs::{ClubGuardrails, ManagerPermissions};
use poker_core::{
    BombPotRule, Card, ClubId, CompletedHandRecord, HandId, HandParticipantRecord,
    HandTimelineEntry, StraddleKind, TableConfig, TableId, UserId, Variant,
};
use poker_history::{RedactedHandReplay, RedactedParticipant};
use serde::{Deserialize, Serialize};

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
    pub timebank_replenish_hands: u32,
    pub disconnect_grace_ms: u64,
    pub allow_utg_straddle: bool,
    pub allow_mississippi_straddle: bool,
    pub allow_run_it_twice: bool,
    pub bomb_pot_rule: Option<BombPotRuleDto>,
    pub allow_rabbit_hunt: bool,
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

impl From<&TableConfig> for TableConfigDto {
    fn from(c: &TableConfig) -> Self {
        Self {
            variant: match c.variant {
                Variant::Nlh => "Nlh".to_owned(),
                Variant::Plo4 => "Plo4".to_owned(),
            },
            max_seats: c.max_seats,
            small_blind: c.small_blind,
            big_blind: c.big_blind,
            ante: c.ante,
            big_blind_ante: c.big_blind_ante,
            min_buyin: c.min_buyin,
            max_buyin: c.max_buyin,
            action_clock_ms: c.action_clock_ms,
            timebank_initial_ms: c.timebank_initial_ms,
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
        }
    }
}

impl From<TableConfigDto> for TableConfig {
    fn from(d: TableConfigDto) -> Self {
        Self {
            variant: if d.variant == "Plo4" {
                Variant::Plo4
            } else {
                Variant::Nlh
            },
            max_seats: d.max_seats,
            small_blind: d.small_blind,
            big_blind: d.big_blind,
            ante: d.ante,
            big_blind_ante: d.big_blind_ante,
            min_buyin: d.min_buyin,
            max_buyin: d.max_buyin,
            action_clock_ms: d.action_clock_ms,
            timebank_initial_ms: d.timebank_initial_ms,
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
}

impl From<&ClubGuardrails> for ClubGuardrailsDto {
    fn from(g: &ClubGuardrails) -> Self {
        Self {
            allowed_variants: g
                .allowed_variants
                .iter()
                .map(|v| match v {
                    Variant::Nlh => "Nlh".to_owned(),
                    Variant::Plo4 => "Plo4".to_owned(),
                })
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
        }
    }
}

impl From<ClubGuardrailsDto> for ClubGuardrails {
    fn from(d: ClubGuardrailsDto) -> Self {
        Self {
            allowed_variants: d
                .allowed_variants
                .into_iter()
                .map(|v| {
                    if v == "Plo4" {
                        Variant::Plo4
                    } else {
                        Variant::Nlh
                    }
                })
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
    pub timeline_debug: Vec<String>,
}

impl From<&CompletedHandRecord> for CompletedHandDto {
    fn from(r: &CompletedHandRecord) -> Self {
        Self {
            hand_id: r.hand_id.0,
            timestamp_ms: r.timestamp_ms,
            table_id: r.table_id.0,
            club_id: r.club_id.map(|c| c.0),
            variant: match r.variant {
                Variant::Nlh => "Nlh".to_owned(),
                Variant::Plo4 => "Plo4".to_owned(),
            },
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
            variant: if self.variant == "Plo4" {
                Variant::Plo4
            } else {
                Variant::Nlh
            },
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
            timeline: Vec::<HandTimelineEntry>::new(),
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
}

impl From<&RedactedHandReplay> for RedactedReplayDto {
    fn from(r: &RedactedHandReplay) -> Self {
        Self {
            hand_id: r.hand_id.0,
            timestamp_ms: r.timestamp_ms,
            table_id: r.table_id.0,
            club_id: r.club_id.map(|c| c.0),
            variant: match r.variant {
                Variant::Nlh => "Nlh".to_owned(),
                Variant::Plo4 => "Plo4".to_owned(),
            },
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
        }
    }
}

impl RedactedReplayDto {
    pub fn into_replay(self) -> RedactedHandReplay {
        RedactedHandReplay {
            hand_id: HandId(self.hand_id),
            timestamp_ms: self.timestamp_ms,
            table_id: TableId(self.table_id),
            club_id: self.club_id.map(ClubId),
            variant: if self.variant == "Plo4" {
                Variant::Plo4
            } else {
                Variant::Nlh
            },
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
            timeline: Vec::new(),
            text_summary: self.text_summary,
            anonymized: self.anonymized,
        }
    }
}
