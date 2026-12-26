//! Server-side opponents and real-table dynamics for Quick Seat tables.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

use poker_core::{
    BetAction, CompletedHandRecord, ShowMask as CoreShowMask, TableState, UserId, Variant,
};
use poker_eval::{
    eval_5, eval_nlh_7, eval_plo4, eval_plo5, plo_max_street_bet, Card, ChaCha20Rng, HandCategory,
};

use crate::quick_seat_llm::{
    normalize_phrase, ChatVoiceStyle, QuickSeatLlmRequest, QuickSeatLlmTrigger,
};

/// Starting synthetic `UserId` reserved for Quick Seat opponents.
/// Positive `i64` and exact in JSON (`< 2^53`), completely disjoint from real `users.user_id`.
pub const QUICK_SEAT_BOT_ID_BASE: u64 = 900_000_000_000_001;

/// Returns `true` if `uid` belongs to the reserved Quick Seat opponent ID range.
#[must_use]
pub const fn is_quick_seat_bot_id(uid: UserId) -> bool {
    uid.0 >= QUICK_SEAT_BOT_ID_BASE && uid.0 < QUICK_SEAT_BOT_ID_BASE + 1_000_000_000
}

/// Process-wide monotonic offset allocator for unique Quick Seat opponent sessions.
/// Offsets `0..1_000` remain reserved for static [`QUICK_SEAT_PERSONAS`] compatibility in tests.
static NEXT_QUICK_SEAT_OPPONENT_OFFSET: AtomicU64 = AtomicU64::new(1_000);

/// Allocates a globally unique synthetic [`UserId`] for a Quick Seat opponent session.
#[must_use]
pub fn allocate_quick_seat_opponent_id() -> UserId {
    UserId(QUICK_SEAT_BOT_ID_BASE + NEXT_QUICK_SEAT_OPPONENT_OFFSET.fetch_add(1, Ordering::Relaxed))
}

/// Natural avatar preset identifiers allowed for Quick Seat opponents (excludes `"gto_bot"`).
pub const NATURAL_QUICK_SEAT_AVATARS: &[&str] = &[
    "shark",
    "fox",
    "lion",
    "owl",
    "wolf",
    "panda",
    "tiger",
    "bear",
    "eagle",
    "dragon",
    "maverick",
    "grinder",
    "high_roller",
    "gentleman",
    "joker",
];

/// Descriptor for a Quick Seat opponent seated when a new table opens.
#[derive(Clone, Debug)]
pub struct InitialQuickSeatOpponent {
    /// Globally unique synthetic user ID for this opponent session.
    pub user_id: UserId,
    /// Target seat index (`1..max_seats`).
    pub seat: u8,
    /// Natural player display name.
    pub display_name: String,
    /// Natural avatar preset identifier from [`NATURAL_QUICK_SEAT_AVATARS`].
    pub avatar_id: &'static str,
    /// Realistic in-progress starting stack.
    pub buyin: u64,
    /// Jittered playstyle persona.
    pub persona: QuickSeatBotPersona,
}

/// Clean round newcomer buy-in amounts (weighted toward `100 BB` = `2_000`).
const NEWCOMER_BUYIN_CHOICES: &[u64] = &[1_000, 1_500, 2_000, 2_000, 2_000, 2_500, 3_000, 4_000];

/// Persona descriptor for a Quick Seat opponent.
#[derive(Clone, Copy, Debug)]
pub struct QuickSeatBotPersona {
    /// Offset added to [`QUICK_SEAT_BOT_ID_BASE`].
    pub id_offset: u64,
    /// Natural player display name.
    pub display_name: &'static str,
    /// Natural avatar preset identifier from the shared catalog.
    pub avatar_id: &'static str,
    /// Approximate voluntary-put-in-pot looseness (`0..=100`).
    pub vpip: u8,
    /// Postflop betting/raising aggression (`0..=100`).
    pub aggression: u8,
    /// Semi-bluff / bluff frequency (`0..=100`).
    pub bluff_pct: u8,
    /// Likelihood of accepting Run It Twice when all-in (`0..=100`).
    pub rit_accept_pct: u8,
}

impl QuickSeatBotPersona {
    /// Stable synthetic [`UserId`] for this persona.
    #[must_use]
    pub const fn user_id(self) -> UserId {
        UserId(QUICK_SEAT_BOT_ID_BASE + self.id_offset)
    }
}

/// Eight distinct natural personas seated in Quick Seat games (supports up to 9-Max).
pub const QUICK_SEAT_PERSONAS: [QuickSeatBotPersona; 8] = [
    QuickSeatBotPersona {
        id_offset: 0,
        display_name: "Vikram",
        avatar_id: "shark",
        vpip: 23,
        aggression: 60,
        bluff_pct: 16,
        rit_accept_pct: 65,
    },
    QuickSeatBotPersona {
        id_offset: 1,
        display_name: "Aria",
        avatar_id: "fox",
        vpip: 26,
        aggression: 54,
        bluff_pct: 14,
        rit_accept_pct: 75,
    },
    QuickSeatBotPersona {
        id_offset: 2,
        display_name: "Rohan",
        avatar_id: "wolf",
        vpip: 31,
        aggression: 68,
        bluff_pct: 22,
        rit_accept_pct: 80,
    },
    QuickSeatBotPersona {
        id_offset: 3,
        display_name: "Maya",
        avatar_id: "owl",
        vpip: 18,
        aggression: 46,
        bluff_pct: 8,
        rit_accept_pct: 55,
    },
    QuickSeatBotPersona {
        id_offset: 4,
        display_name: "Kabir",
        avatar_id: "dragon",
        vpip: 34,
        aggression: 34,
        bluff_pct: 10,
        rit_accept_pct: 85,
    },
    QuickSeatBotPersona {
        id_offset: 5,
        display_name: "Kenji",
        avatar_id: "lion",
        vpip: 21,
        aggression: 64,
        bluff_pct: 17,
        rit_accept_pct: 70,
    },
    QuickSeatBotPersona {
        id_offset: 6,
        display_name: "Elena",
        avatar_id: "tiger",
        vpip: 28,
        aggression: 58,
        bluff_pct: 19,
        rit_accept_pct: 75,
    },
    QuickSeatBotPersona {
        id_offset: 7,
        display_name: "Diego",
        avatar_id: "eagle",
        vpip: 16,
        aggression: 42,
        bluff_pct: 6,
        rit_accept_pct: 60,
    },
];

/// Diverse regional/ethnic first-name pools sampled for Quick Seat tables.
/// Each seated opponent is drawn from a distinct group so every table feels global and natural.
pub const QUICK_SEAT_NAME_GROUPS: &[&[&str]] = &[
    &[
        "Vikram", "Rohan", "Kabir", "Priya", "Arjun", "Ananya", "Dev", "Meera",
    ],
    &[
        "Kenji", "Mei", "Jin", "Hana", "Wei", "Sora", "Minjun", "Yuna",
    ],
    &[
        "Elena", "Lukas", "Marco", "Sophie", "Liam", "Freya", "Noah", "Chloe",
    ],
    &[
        "Tariq", "Layla", "Omar", "Nadia", "Sami", "Yasmin", "Karim", "Rami",
    ],
    &[
        "Amara", "Kofi", "Zuri", "Kwame", "Nia", "Tunde", "Binta", "Chidi",
    ],
    &[
        "Diego", "Sofia", "Carlos", "Camila", "Rafael", "Lucia", "Mateo", "Valeria",
    ],
    &["Linh", "Budi", "Sita", "Minh", "Tuan", "Nari"],
    &[
        "Stefan", "Klara", "Marek", "Anya", "Tomas", "Ivana", "Emre", "Selin",
    ],
];

/// Samples up to `count` opponents with shuffled playstyles/avatars and unique names
/// drawn from distinct groups in [`QUICK_SEAT_NAME_GROUPS`], excluding `exclude_display_name`.
#[must_use]
pub fn sample_table_opponents(
    count: usize,
    exclude_display_name: &str,
    seed: [u8; 32],
) -> Vec<(QuickSeatBotPersona, &'static str)> {
    let take = count.min(QUICK_SEAT_PERSONAS.len());
    let mut rng = ChaCha20Rng::from_seed(seed);

    let mut shuffled_personas = QUICK_SEAT_PERSONAS;
    for i in (1..shuffled_personas.len()).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        shuffled_personas.swap(i, j);
    }

    let mut group_indices: Vec<usize> = (0..QUICK_SEAT_NAME_GROUPS.len()).collect();
    for i in (1..group_indices.len()).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        group_indices.swap(i, j);
    }

    let exclude = exclude_display_name.trim().to_ascii_lowercase();
    let mut used_names = std::collections::HashSet::with_capacity(take);
    let mut result = Vec::with_capacity(take);
    for i in 0..take {
        let group = QUICK_SEAT_NAME_GROUPS[group_indices[i % group_indices.len()]];
        let filtered: Vec<&'static str> = group
            .iter()
            .copied()
            .filter(|name| {
                let lower = name.to_ascii_lowercase();
                lower != exclude && !used_names.contains(&lower)
            })
            .collect();
        let candidates = if filtered.is_empty() {
            group
        } else {
            &filtered
        };
        let picked = candidates[(rng.next_u32() as usize) % candidates.len()];
        used_names.insert(picked.to_ascii_lowercase());
        result.push((shuffled_personas[i], picked));
    }
    result
}

fn jitter_persona(mut p: QuickSeatBotPersona, rng: &mut ChaCha20Rng) -> QuickSeatBotPersona {
    let dv = (rng.next_u32() % 7) as i32 - 3;
    let da = (rng.next_u32() % 7) as i32 - 3;
    let db = (rng.next_u32() % 7) as i32 - 3;
    p.vpip = (i32::from(p.vpip) + dv).clamp(14, 40) as u8;
    p.aggression = (i32::from(p.aggression) + da).clamp(28, 76) as u8;
    p.bluff_pct = (i32::from(p.bluff_pct) + db).clamp(5, 28) as u8;
    p
}

/// Samples a non-full, scattered starting roster with realistic in-progress stacks
/// and unique synthetic [`UserId`]s, natural names, and avatars.
#[must_use]
pub fn sample_initial_quick_seat_roster(
    max_seats: u8,
    exclude_display_names: &[String],
    big_blind: u64,
    min_buyin: u64,
    max_buyin: u64,
    seed: [u8; 32],
) -> Vec<InitialQuickSeatOpponent> {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let max_opps = usize::from(max_seats.saturating_sub(1)).min(QUICK_SEAT_PERSONAS.len());
    let roll = rng.next_u32() % 100;
    let opp_count = match max_seats {
        2 => 1,
        6 => {
            if roll < 30 {
                3
            } else if roll < 75 {
                4
            } else {
                5
            }
        }
        9 => {
            // Leave 1..=4 seats open on 9-Max so incoming real players drop straight in.
            if roll < 25 {
                4
            } else if roll < 60 {
                5
            } else if roll < 85 {
                6
            } else {
                7
            }
        }
        _ => max_opps.saturating_sub(1).max(1),
    }
    .min(max_opps);

    // Shuffle seat indices `1..max_seats` so open seats are scattered naturally.
    let mut seats: Vec<u8> = (1..max_seats).collect();
    for i in (1..seats.len()).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        seats.swap(i, j);
    }

    let mut avatars: Vec<&'static str> = NATURAL_QUICK_SEAT_AVATARS.to_vec();
    for i in (1..avatars.len()).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        avatars.swap(i, j);
    }

    let mut personas = QUICK_SEAT_PERSONAS;
    for i in (1..personas.len()).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        personas.swap(i, j);
    }

    let mut group_indices: Vec<usize> = (0..QUICK_SEAT_NAME_GROUPS.len()).collect();
    for i in (1..group_indices.len()).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        group_indices.swap(i, j);
    }

    let mut used_names: HashSet<String> = exclude_display_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let bb = big_blind.max(1);
    let step = (bb / 2).max(1);
    let round_to_step = |val: u64| -> u64 { ((val / step) * step).clamp(min_buyin, max_buyin) };

    // Assign realistic in-progress stacks: 1 big stack, 0..=1 short stack, rest medium.
    let big_idx = (rng.next_u32() as usize) % opp_count.max(1);
    let short_idx = if opp_count >= 3 && (rng.next_u32() % 100) < 65 {
        let mut idx = (rng.next_u32() as usize) % opp_count;
        if idx == big_idx {
            idx = (idx + 1) % opp_count;
        }
        Some(idx)
    } else {
        None
    };

    let mut out = Vec::with_capacity(opp_count);
    for i in 0..opp_count {
        let group = QUICK_SEAT_NAME_GROUPS[group_indices[i % group_indices.len()]];
        let filtered: Vec<&'static str> = group
            .iter()
            .copied()
            .filter(|n| !used_names.contains(&n.to_ascii_lowercase()))
            .collect();
        let candidates = if filtered.is_empty() {
            group
        } else {
            &filtered
        };
        let picked_name = candidates[(rng.next_u32() as usize) % candidates.len()];
        used_names.insert(picked_name.to_ascii_lowercase());

        let raw_stack = if i == big_idx {
            bb.saturating_mul(130 + u64::from(rng.next_u32() % 56))
        } else if short_idx == Some(i) {
            bb.saturating_mul(42 + u64::from(rng.next_u32() % 27))
        } else {
            bb.saturating_mul(75 + u64::from(rng.next_u32() % 51))
        };
        // Add subtle SB-aligned jitter so stacks look naturally in-progress rather than round.
        let jitter = u64::from(rng.next_u32() % 5) * step;
        let buyin = round_to_step(raw_stack.saturating_add(jitter));
        let mut persona = jitter_persona(personas[i % personas.len()], &mut rng);
        persona.avatar_id = avatars[i % avatars.len()];

        out.push(InitialQuickSeatOpponent {
            user_id: allocate_quick_seat_opponent_id(),
            seat: seats[i],
            display_name: picked_name.to_owned(),
            avatar_id: persona.avatar_id,
            buyin,
            persona,
        });
    }
    out
}

/// Content payload for a scheduled Quick Seat chat message or overhead reaction/sticker.
#[derive(Clone, Debug)]
pub enum PendingQuickSeatChatContent {
    /// Natural short table chat text.
    Text(String),
    /// Preset emoji or animated sticker ID matching client `PresetReaction`.
    PresetReaction(u32),
}

/// Scheduled natural chat line or reaction from a seated Quick Seat opponent.
#[derive(Clone, Debug)]
pub struct PendingQuickSeatChat {
    /// Timestamp when the message should be broadcast.
    pub fire_at_ms: u64,
    /// Sender seat index.
    pub seat: u8,
    /// Sender synthetic user ID.
    pub user_id: UserId,
    /// Sender display name.
    pub display_name: String,
    /// Message text or preset reaction ID.
    pub content: PendingQuickSeatChatContent,
}

/// Lifecycle action emitted by [`QuickSeatBotController::take_due_roster_action`].
#[derive(Clone, Debug)]
pub enum QuickSeatRosterAction {
    /// Seat a newly arrived opponent into an empty seat (works mid-hand or between hands).
    SeatNewcomer {
        /// Globally unique synthetic user ID.
        user_id: UserId,
        /// Natural display name.
        display_name: String,
        /// Natural avatar preset ID.
        avatar_id: &'static str,
        /// Target empty seat index.
        seat: u8,
        /// Clean round buy-in stack.
        buyin: u64,
        /// Optional greeting line to send shortly after sitting down.
        greeting_chat: Option<PendingQuickSeatChat>,
    },
    /// Say goodbye visibly while still seated, before vacating the seat a few seconds later.
    SayFarewell {
        /// Farewell chat line to broadcast immediately.
        chat: PendingQuickSeatChat,
    },
    /// Have an opponent stand up and cash out.
    StandUpOpponent {
        /// Target opponent user ID.
        user_id: UserId,
        /// Optional short farewell chat line.
        farewell_chat: Option<PendingQuickSeatChat>,
    },
    /// Toggle brief sit-out ("BRB") or return to active play.
    SetSitOut {
        /// Target opponent user ID.
        user_id: UserId,
        /// `true` to sit out, `false` to sit back in.
        sitting_out: bool,
    },
    /// Toggle UTG straddle opt-in for an opponent.
    SetStraddle {
        /// Target opponent user ID.
        user_id: UserId,
        /// Whether to post eligible UTG straddles.
        enabled: bool,
    },
    /// Add chips after a delayed bust-out rebuy or short-stack top-up.
    RebuyOpponent {
        /// Target opponent user ID.
        user_id: UserId,
        /// Chips to add.
        amount: u64,
    },
}

/// How chatty a seated Quick Seat opponent is over their session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatChattiness {
    /// Never types text; only very rare passive emoji reaction.
    Silent,
    /// Never types text; occasionally taps contextual emojis or stickers.
    EmojiOnly,
    /// Types only when directly involved or addressed.
    Rare,
    /// Occasionally chats on notable hands or responds to table banter.
    Social,
}

impl ChatChattiness {
    /// Returns `true` if this opponent is allowed to send typed text chat.
    #[must_use]
    pub const fn can_text(self) -> bool {
        matches!(self, Self::Rare | Self::Social)
    }
}

/// Result of attempting to schedule a Quick Seat opponent chat/reaction.
#[derive(Clone, Debug)]
pub enum QuickSeatChatDispatch {
    /// Stay silent (most natural choice or cooldown active).
    None,
    /// Local reaction or exact-intent text was scheduled into `pending_chat`.
    ScheduledLocal,
    /// Dispatch an async LLM request off the actor loop.
    RequestLlm(Box<QuickSeatLlmRequest>),
}

/// Public-only summary of the last completed hand used for context-accurate chat.
/// `speaker_cards_by_uid` stores a bot's own hole cards privately so it can only ever
/// be revealed to *that specific speaker* — never another player's cards.
#[derive(Clone, Debug)]
struct LastHandChatContext {
    winner_uid: Option<UserId>,
    biggest_loser_uid: Option<UserId>,
    last_aggressor_uid: Option<UserId>,
    involved_uids: HashSet<UserId>,
    public_summary_line: String,
    speaker_cards_by_uid: HashMap<UserId, String>,
}

fn format_hand_category(cat: HandCategory) -> &'static str {
    match cat {
        HandCategory::HighCard => "high card",
        HandCategory::OnePair => "one pair",
        HandCategory::TwoPair => "two pair",
        HandCategory::ThreeOfAKind => "trips/set",
        HandCategory::Straight => "a straight",
        HandCategory::Flush => "a flush",
        HandCategory::FullHouse => "a full house",
        HandCategory::FourOfAKind => "quads",
        HandCategory::StraightFlush => "a straight flush",
    }
}

fn sample_chattiness(rng: &mut ChaCha20Rng) -> ChatChattiness {
    match rng.next_u32() % 100 {
        0..35 => ChatChattiness::Silent,
        35..55 => ChatChattiness::EmojiOnly,
        55..80 => ChatChattiness::Rare,
        _ => ChatChattiness::Social,
    }
}

fn format_cards(cards: &[Card]) -> String {
    cards
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_street_label(street: poker_core::Street) -> &'static str {
    match street {
        poker_core::Street::Preflop => "Preflop",
        poker_core::Street::Flop => "Flop",
        poker_core::Street::Turn => "Turn",
        poker_core::Street::River => "River",
    }
}

fn summarize_table_roster(state: &TableState) -> String {
    let bb = state.config.big_blind.max(1);
    state
        .seats
        .iter()
        .flatten()
        .filter(|s| !s.sitting_out)
        .map(|s| format!("{} ({}BB)", s.display_name, s.stack / bb))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Public-only summary of the currently active hand plus **only** `speaker_uid`'s own hole cards.
fn summarize_live_hand(
    state: &TableState,
    speaker_uid: UserId,
) -> (Option<String>, Option<String>) {
    let Some(hand) = state.hand.as_ref() else {
        return (None, None);
    };
    let bb = state.config.big_blind.max(1);
    let pot_total: u64 = hand.pots.iter().map(|p| p.amount).sum::<u64>()
        + hand.dead_pot
        + state
            .seats
            .iter()
            .flatten()
            .map(|s| s.street_bet)
            .sum::<u64>();
    let pot_bb = pot_total as f64 / bb as f64;
    let board_str = if hand.board_a.is_empty() {
        String::new()
    } else {
        format!(", board [{}]", format_cards(&hand.board_a))
    };
    let acting = hand
        .acting_seat
        .and_then(|idx| state.seats.get(idx as usize).and_then(|s| s.as_ref()))
        .map(|s| format!(", {} to act", s.display_name))
        .unwrap_or_default();
    let active_names: Vec<&str> = state
        .seats
        .iter()
        .flatten()
        .filter(|s| s.in_hand && !s.folded)
        .map(|s| s.display_name.as_str())
        .collect();
    let summary = format!(
        "{}{}, pot {:.1}BB, bet {}BB, in hand: [{}]{}",
        format_street_label(hand.street),
        board_str,
        pot_bb,
        hand.current_bet / bb,
        active_names.join(", "),
        acting,
    );
    let own_cards = state
        .seats
        .iter()
        .flatten()
        .find(|s| s.player_id == speaker_uid && s.in_hand && !s.hole_cards.is_empty())
        .map(|s| format_cards(&s.hole_cards));
    (Some(summary), own_cards)
}

/// Builds a rich, strictly public-only hand context from a completed hand.
/// `speaker_cards_by_uid` stores each bot's own dealt hole cards privately keyed by `UserId`
/// so a speaker can only ever see their own cards — never another player's unrevealed cards.
fn build_last_hand_context(
    record: &CompletedHandRecord,
    state: &TableState,
    last_aggressor_uid: Option<UserId>,
) -> LastHandChatContext {
    let bb = record.big_blind.max(1);
    let total_pot: u64 = record
        .participants
        .iter()
        .filter_map(|p| (p.net_delta > 0).then_some(p.net_delta as u64))
        .sum();
    let pot_bb = total_pot / bb;
    let had_showdown = record
        .timeline
        .iter()
        .any(|e| matches!(e.kind, poker_core::TimelineEventKind::ShowdownEval { .. }));

    let mut seat_name_map: HashMap<u8, String> = HashMap::new();
    let mut involved_uids = HashSet::new();
    let mut speaker_cards_by_uid = HashMap::new();
    let mut revealed_parts = Vec::new();
    let mut winner_uid = None;
    let mut winner_name = None;
    let mut best_delta = 0i64;
    let mut biggest_loser_uid = None;
    let mut worst_delta = 0i64;

    for p in &record.participants {
        seat_name_map.insert(p.seat, p.display_name.clone());
        involved_uids.insert(p.player_id);
        if is_quick_seat_bot_id(p.player_id) && !p.dealt_hole_cards.is_empty() {
            speaker_cards_by_uid.insert(p.player_id, format_cards(&p.dealt_hole_cards));
        }
        // Publicly revealed cards ONLY — strictly filtered by bitmask.
        if p.revealed_mask != 0 && !p.dealt_hole_cards.is_empty() {
            let shown: Vec<Card> = p
                .dealt_hole_cards
                .iter()
                .enumerate()
                .filter(|(i, _)| (p.revealed_mask & (1u8 << *i)) != 0)
                .map(|(_, &c)| c)
                .collect();
            if !shown.is_empty() {
                revealed_parts.push(format!(
                    "{} showed [{}]",
                    p.display_name,
                    format_cards(&shown)
                ));
            }
        }
        if p.net_delta > best_delta {
            best_delta = p.net_delta;
            winner_uid = Some(p.player_id);
            winner_name = Some(p.display_name.clone());
        }
        if p.net_delta < worst_delta {
            worst_delta = p.net_delta;
            biggest_loser_uid = Some(p.player_id);
        }
    }

    // Compact street-by-street key action digest (capped to keep prompts fast and tight).
    let mut action_parts = Vec::new();
    let mut cur_street = None;
    for entry in &record.timeline {
        let name = |seat: u8| -> String {
            seat_name_map
                .get(&seat)
                .cloned()
                .or_else(|| {
                    state
                        .seats
                        .get(seat as usize)
                        .and_then(|s| s.as_ref())
                        .map(|s| s.display_name.clone())
                })
                .unwrap_or_else(|| format!("S{}", seat + 1))
        };
        let snippet = match &entry.kind {
            poker_core::TimelineEventKind::Straddle { seat, amount, .. } => {
                Some(format!("{} straddled {}BB", name(*seat), amount / bb))
            }
            poker_core::TimelineEventKind::Bet { seat, amount } => {
                Some(format!("{} bet {}BB", name(*seat), amount / bb))
            }
            poker_core::TimelineEventKind::RaiseTo { seat, amount } => {
                Some(format!("{} raised to {}BB", name(*seat), amount / bb))
            }
            poker_core::TimelineEventKind::Call { seat, .. } => {
                Some(format!("{} called", name(*seat)))
            }
            poker_core::TimelineEventKind::Fold { seat } => Some(format!("{} folded", name(*seat))),
            poker_core::TimelineEventKind::Check { seat } => {
                Some(format!("{} checked", name(*seat)))
            }
            poker_core::TimelineEventKind::ShowdownEval { seat, category, .. } => Some(format!(
                "{} had {}",
                name(*seat),
                format_hand_category(*category)
            )),
            _ => None,
        };
        if let Some(s) = snippet {
            if cur_street != Some(entry.street) {
                cur_street = Some(entry.street);
                action_parts.push(format!("{}:", format_street_label(entry.street)));
            }
            action_parts.push(s);
        }
    }
    let mut action_digest = action_parts.join(" ");
    if action_digest.len() > 280 {
        action_digest.truncate(277);
        action_digest.push_str("...");
    }

    let mut flags = Vec::new();
    if record.straddle.is_some() {
        flags.push("straddle");
    }
    if record.is_run_it_twice {
        flags.push("run-it-twice");
    }
    if record.is_bomb_pot {
        flags.push("bomb pot");
    }
    let flag_str = if flags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", flags.join(", "))
    };
    let board_str = if record.board_a.is_empty() {
        "preflop".to_owned()
    } else if let Some(bb_cards) = &record.board_b {
        format!(
            "board1 [{}] board2 [{}]",
            format_cards(&record.board_a),
            format_cards(bb_cards)
        )
    } else {
        format!("board [{}]", format_cards(&record.board_a))
    };
    let win_str = match (&winner_name, had_showdown) {
        (Some(w), true) => format!(
            "{w} won +{:.1}BB at showdown",
            best_delta as f64 / bb as f64
        ),
        (Some(w), false) => format!(
            "{w} won +{:.1}BB uncontested",
            best_delta as f64 / bb as f64
        ),
        (None, _) => "split/no winner".to_owned(),
    };
    let rev_str = if revealed_parts.is_empty() {
        String::new()
    } else {
        format!(" | {}", revealed_parts.join(", "))
    };
    let public_summary_line = format!(
        "{:?} {}/{} {}{}BB pot, {}, {}{}. Action: {}",
        record.variant,
        record.small_blind,
        record.big_blind,
        flag_str,
        pot_bb,
        board_str,
        win_str,
        rev_str,
        action_digest
    );

    LastHandChatContext {
        winner_uid,
        biggest_loser_uid,
        last_aggressor_uid,
        involved_uids,
        public_summary_line,
        speaker_cards_by_uid,
    }
}

fn sample_voice_style(rng: &mut ChaCha20Rng) -> ChatVoiceStyle {
    match rng.next_u32() % 100 {
        0..35 => ChatVoiceStyle::TerseLowercase,
        35..80 => ChatVoiceStyle::Casual,
        _ => ChatVoiceStyle::Expressive,
    }
}

fn playstyle_label_for_persona(p: QuickSeatBotPersona) -> &'static str {
    if p.vpip >= 28 && p.aggression >= 60 {
        "loose-aggressive"
    } else if p.vpip <= 20 && p.aggression <= 48 {
        "tight-passive"
    } else if p.vpip >= 30 && p.aggression < 45 {
        "loose-passive"
    } else if p.vpip <= 24 && p.aggression >= 55 {
        "tight-aggressive"
    } else {
        "balanced regular"
    }
}

#[derive(Clone, Debug)]
struct OpponentSessionState {
    persona: QuickSeatBotPersona,
    avatar_id: &'static str,
    chattiness: ChatChattiness,
    voice: ChatVoiceStyle,
    hands_played: u32,
    target_hands: u32,
    sit_out_hands_remaining: u8,
    tilt_hands_remaining: u8,
    straddle_hands_remaining: u8,
    pending_rebuy_at_ms: Option<u64>,
    pending_rebuy_amount: u64,
    pending_leave: bool,
    pending_farewell: Option<String>,
    farewell_sent_at_ms: Option<u64>,
    leave_after_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
struct BoardTexture {
    is_dry: bool,
    has_flush_complete: bool,
    high_card_turn_river: bool,
}

fn analyze_board_texture(board: &[Card]) -> BoardTexture {
    if board.len() < 3 {
        return BoardTexture {
            is_dry: true,
            has_flush_complete: false,
            high_card_turn_river: false,
        };
    }
    let mut suit_counts = [0u8; 4];
    let mut rank_counts = [0u8; 13];
    let mut ranks: Vec<u8> = Vec::with_capacity(board.len());
    for c in board {
        suit_counts[c.suit() as usize] += 1;
        rank_counts[c.rank() as usize] += 1;
        ranks.push(c.rank() as u8);
    }
    let max_suit = suit_counts.iter().copied().max().unwrap_or(0);
    let paired = rank_counts.iter().any(|&c| c >= 2);
    let mut unique = ranks.clone();
    unique.sort_unstable();
    unique.dedup();
    let connected_pairs = unique
        .windows(2)
        .filter(|w| w[1].saturating_sub(w[0]) <= 2)
        .count();
    let is_dry = !paired && max_suit <= 2 && connected_pairs <= 1;
    let has_flush_complete = board.len() >= 4 && max_suit >= 3;
    let high_card_turn_river = if board.len() >= 4 {
        let last_rank = ranks[board.len() - 1];
        let flop_max = ranks[..3].iter().copied().max().unwrap_or(0);
        last_rank >= 10 && last_rank >= flop_max
    } else {
        false
    };
    BoardTexture {
        is_dry,
        has_flush_complete,
        high_card_turn_river,
    }
}

fn has_flush_blocker(hole: &[Card], board: &[Card]) -> bool {
    if board.len() < 3 {
        return false;
    }
    let mut board_suits = [0u8; 4];
    for c in board {
        board_suits[c.suit() as usize] += 1;
    }
    for (s, &cnt) in board_suits.iter().enumerate() {
        if cnt >= 3
            && hole
                .iter()
                .any(|c| c.suit() as usize == s && c.rank() as u8 >= 10)
        {
            return true;
        }
    }
    false
}

fn is_ace_suited_blocker(hole: &[Card]) -> bool {
    if hole.len() != 2 || hole[0].suit() != hole[1].suit() {
        return false;
    }
    let r0 = hole[0].rank() as u8;
    let r1 = hole[1].rank() as u8;
    let hi = r0.max(r1);
    let lo = r0.min(r1);
    hi == 12 && lo <= 3
}

/// Returns preflop positional adjustment: negative widens opening/stealing (BTN/CO/SB),
/// positive tightens early position (UTG).
fn preflop_position_adj(state: &TableState, seat_idx: u8) -> i32 {
    let Some(hand) = state.hand.as_ref() else {
        return 0;
    };
    let active_seats: Vec<u8> = state
        .seats
        .iter()
        .enumerate()
        .filter_map(|(idx, opt)| {
            let s = opt.as_ref()?;
            (!s.sitting_out).then_some(idx as u8)
        })
        .collect();
    let n = active_seats.len();
    if n <= 3 {
        return -8;
    }
    let Some(btn_pos) = active_seats.iter().position(|&s| s == hand.dealer_seat) else {
        return 0;
    };
    let Some(my_pos) = active_seats.iter().position(|&s| s == seat_idx) else {
        return 0;
    };
    // Distance clockwise from button (0 = BTN, 1 = SB, 2 = BB, n-1 = CO, etc.).
    let rel = (my_pos + n - btn_pos) % n;
    if rel == 0 || rel == 1 || rel == n - 1 {
        -9 // BTN, SB, CO: wider steals
    } else if (3..=4).contains(&rel) && n >= 6 {
        5 // UTG / UTG+1: tighter
    } else {
        0 // Middle position / BB
    }
}

/// Single-writer controller driving all Quick Seat opponents inside a `TableActor`.
#[derive(Debug)]
pub struct QuickSeatBotController {
    rng: ChaCha20Rng,
    personas: HashMap<UserId, QuickSeatBotPersona>,
    sessions: HashMap<UserId, OpponentSessionState>,
    allocated_ids: Vec<UserId>,
    recently_departed_names: VecDeque<String>,
    hero_recent_aggression: VecDeque<bool>,
    /// Starting stack (`100 BB`) used as baseline for stack sizing.
    pub starting_stack: u64,
    /// Scheduled timestamp when the next opponent action should execute.
    pub next_action_at_ms: Option<u64>,
    /// Seat index associated with [`Self::next_action_at_ms`].
    pub pending_action_seat: Option<u8>,
    /// Scheduled timestamp for automated Run-It-Twice opponent consent.
    pub next_rit_at_ms: Option<u64>,
    /// Scheduled big-spot timebank activation (`fire_at_ms`, `seat_idx`, `uid`, `turn_token`).
    pub pending_timebank: Option<(u64, u8, UserId, u64)>,
    /// Timestamp when the last human disconnected (`None` while at least one human is connected).
    pub empty_since_ms: Option<u64>,
    /// Next wall-clock timestamp to consider seating a newcomer opponent.
    next_join_at_ms: Option<u64>,
    /// Timestamp of the last voluntary leave/join action for anti-churn pacing.
    last_roster_change_at_ms: u64,
    /// Hand ID currently being tracked for multi-street storytelling.
    tracked_hand_id: u64,
    /// Last preflop raiser seat index for c-betting context.
    preflop_aggressor: Option<u8>,
    /// Seats that initiated a bluff or semi-bluff earlier in this hand.
    bluff_committed_seats: HashSet<u8>,
    /// Seats slow-playing a monster hand on a dry flop to spring a trap later.
    trapped_seats: HashSet<u8>,
    /// Records if the latest postflop aggressor was a Quick Seat opponent bluffing (`made_strength <= 32`).
    last_aggressor_was_bluff: Option<(u8, UserId)>,
    /// Records if the latest postflop aggressor was a Quick Seat opponent with a monster (`made_strength >= 82`).
    last_aggressor_was_monster: Option<(u8, UserId)>,
    /// Scheduled post-hand bluff or value reveal (`fire_at_ms`, `bot_uid`, `mask`).
    pub pending_bluff_show: Option<(u64, UserId, CoreShowMask)>,
    /// Scheduled natural chat message or overhead reaction from an opponent.
    pub pending_chat: Option<PendingQuickSeatChat>,
    /// Timestamp of the last opponent chat message/reaction for cooldown enforcement.
    last_bot_chat_at_ms: u64,
    /// Timestamp of the last unprompted opponent text message (sparse pacing).
    last_unprompted_text_at_ms: u64,
    /// Public-only summary of the most recent completed hand.
    last_hand_summary: Option<LastHandChatContext>,
    /// Rolling recent chat transcript (`"Name: text"`, capped at 10).
    recent_chat_log: VecDeque<String>,
    /// Normalized recent opponent text phrases for deduplication (capped at 15).
    recent_bot_phrases: VecDeque<String>,
    /// Timestamp when an async LLM chat request started (`None` when idle; auto-heals after 15s).
    llm_in_flight_since_ms: Option<u64>,
    /// Timestamp of the last LLM call initiated on this table.
    last_llm_call_at_ms: u64,
    /// Sliding 1-hour window of LLM call timestamps on this table.
    llm_calls_window: VecDeque<u64>,
}

impl QuickSeatBotController {
    /// Creates a new controller populated with the provided opponent personas.
    #[must_use]
    pub fn new(seed: [u8; 32], personas: &[QuickSeatBotPersona], starting_stack: u64) -> Self {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let mut map = HashMap::with_capacity(personas.len());
        let mut sessions = HashMap::with_capacity(personas.len());
        for &p in personas {
            map.insert(p.user_id(), p);
            sessions.insert(
                p.user_id(),
                OpponentSessionState {
                    persona: p,
                    avatar_id: p.avatar_id,
                    chattiness: sample_chattiness(&mut rng),
                    voice: sample_voice_style(&mut rng),
                    hands_played: 0,
                    target_hands: 8 + (rng.next_u32() % 19),
                    sit_out_hands_remaining: 0,
                    tilt_hands_remaining: 0,
                    straddle_hands_remaining: 0,
                    pending_rebuy_at_ms: None,
                    pending_rebuy_amount: 0,
                    pending_leave: false,
                    pending_farewell: None,
                    farewell_sent_at_ms: None,
                    leave_after_ms: None,
                },
            );
        }
        Self {
            rng,
            personas: map,
            sessions,
            allocated_ids: Vec::new(),
            recently_departed_names: VecDeque::with_capacity(12),
            hero_recent_aggression: VecDeque::with_capacity(6),
            starting_stack,
            next_action_at_ms: None,
            pending_action_seat: None,
            next_rit_at_ms: None,
            pending_timebank: None,
            empty_since_ms: None,
            next_join_at_ms: None,
            last_roster_change_at_ms: 0,
            tracked_hand_id: 0,
            preflop_aggressor: None,
            bluff_committed_seats: HashSet::new(),
            trapped_seats: HashSet::new(),
            last_aggressor_was_bluff: None,
            last_aggressor_was_monster: None,
            pending_bluff_show: None,
            pending_chat: None,
            last_bot_chat_at_ms: 0,
            last_unprompted_text_at_ms: 0,
            last_hand_summary: None,
            recent_chat_log: VecDeque::with_capacity(10),
            recent_bot_phrases: VecDeque::with_capacity(15),
            llm_in_flight_since_ms: None,
            last_llm_call_at_ms: 0,
            llm_calls_window: VecDeque::with_capacity(30),
        }
    }

    /// Registers dynamically sampled initial opponents so the controller tracks their exact
    /// synthetic IDs, personas, avatars, and session targets from Hand #1.
    pub fn register_initial_roster(&mut self, initial: &[InitialQuickSeatOpponent], now_ms: u64) {
        for opp in initial {
            self.personas.insert(opp.user_id, opp.persona);
            let chattiness = sample_chattiness(&mut self.rng);
            let voice = sample_voice_style(&mut self.rng);
            self.sessions.insert(
                opp.user_id,
                OpponentSessionState {
                    persona: opp.persona,
                    avatar_id: opp.avatar_id,
                    chattiness,
                    voice,
                    hands_played: 0,
                    target_hands: 8 + (self.rng.next_u32() % 19),
                    sit_out_hands_remaining: 0,
                    tilt_hands_remaining: 0,
                    straddle_hands_remaining: 0,
                    pending_rebuy_at_ms: None,
                    pending_rebuy_amount: 0,
                    pending_leave: false,
                    pending_farewell: None,
                    farewell_sent_at_ms: None,
                    leave_after_ms: None,
                },
            );
            if !self.allocated_ids.contains(&opp.user_id) {
                self.allocated_ids.push(opp.user_id);
            }
        }
        // Ensure every fresh table has at least one Social seat so direct Hero chat isn't dead air.
        if !initial.is_empty()
            && !initial.iter().any(|o| {
                self.sessions
                    .get(&o.user_id)
                    .is_some_and(|s| s.chattiness == ChatChattiness::Social)
            })
        {
            let pick = (self.rng.next_u32() as usize) % initial.len();
            if let Some(sess) = self.sessions.get_mut(&initial[pick].user_id) {
                sess.chattiness = ChatChattiness::Social;
            }
        }
        self.next_join_at_ms =
            Some(now_ms.saturating_add(22_000 + u64::from(self.rng.next_u32() % 30_000)));
    }

    /// Hydrates opponent sessions from recovered WAL seat state on server restart.
    /// Returns `(user_id, avatar_id)` pairs to re-register in `AvatarRegistry`.
    pub fn hydrate_recovered_seats(
        &mut self,
        state: &TableState,
        now_ms: u64,
    ) -> Vec<(UserId, &'static str)> {
        let mut avatar_entries = Vec::new();
        let mut used_avatars: HashSet<&'static str> = HashSet::new();
        for seat in state.seats.iter().flatten() {
            if !is_quick_seat_bot_id(seat.player_id) {
                continue;
            }
            if !self.sessions.contains_key(&seat.player_id) {
                let p_idx = (seat.player_id.0 as usize) % QUICK_SEAT_PERSONAS.len();
                let mut persona = jitter_persona(QUICK_SEAT_PERSONAS[p_idx], &mut self.rng);
                let avail: Vec<&'static str> = NATURAL_QUICK_SEAT_AVATARS
                    .iter()
                    .copied()
                    .filter(|a| !used_avatars.contains(a))
                    .collect();
                let av = if avail.is_empty() {
                    NATURAL_QUICK_SEAT_AVATARS[p_idx % NATURAL_QUICK_SEAT_AVATARS.len()]
                } else {
                    avail[(self.rng.next_u32() as usize) % avail.len()]
                };
                used_avatars.insert(av);
                persona.avatar_id = av;
                self.personas.insert(seat.player_id, persona);
                let chattiness = sample_chattiness(&mut self.rng);
                let voice = sample_voice_style(&mut self.rng);
                self.sessions.insert(
                    seat.player_id,
                    OpponentSessionState {
                        persona,
                        avatar_id: av,
                        chattiness,
                        voice,
                        hands_played: 0,
                        target_hands: 8 + (self.rng.next_u32() % 19),
                        sit_out_hands_remaining: 0,
                        tilt_hands_remaining: 0,
                        straddle_hands_remaining: 0,
                        pending_rebuy_at_ms: None,
                        pending_rebuy_amount: 0,
                        pending_leave: false,
                        pending_farewell: None,
                        farewell_sent_at_ms: None,
                        leave_after_ms: None,
                    },
                );
                if !self.allocated_ids.contains(&seat.player_id) {
                    self.allocated_ids.push(seat.player_id);
                }
                avatar_entries.push((seat.player_id, av));
            }
        }
        // Ensure a recovered table always has at least one Social seat so chat never goes dead.
        let seated_bot_uids: Vec<UserId> = state
            .seats
            .iter()
            .flatten()
            .filter(|s| is_quick_seat_bot_id(s.player_id))
            .map(|s| s.player_id)
            .collect();
        if !seated_bot_uids.is_empty()
            && !seated_bot_uids.iter().any(|uid| {
                self.sessions
                    .get(uid)
                    .is_some_and(|s| s.chattiness == ChatChattiness::Social)
            })
        {
            let pick = seated_bot_uids[(self.rng.next_u32() as usize) % seated_bot_uids.len()];
            if let Some(sess) = self.sessions.get_mut(&pick) {
                sess.chattiness = ChatChattiness::Social;
            }
        }
        if self.next_join_at_ms.is_none() {
            self.next_join_at_ms =
                Some(now_ms.saturating_add(18_000 + u64::from(self.rng.next_u32() % 25_000)));
        }
        avatar_entries
    }

    /// Returns all synthetic opponent IDs allocated by this controller (for avatar cleanup).
    #[must_use]
    pub fn allocated_bot_ids(&self) -> &[UserId] {
        &self.allocated_ids
    }

    /// Computes the earliest upcoming timer deadline across all Quick Seat tasks.
    #[must_use]
    pub fn next_wake_ms(&self, quick_seat_idle_timeout_ms: u64) -> Option<u64> {
        let mut wake: Option<u64> = None;
        let mut push = |t: u64| {
            wake = Some(match wake {
                Some(cur) => cur.min(t),
                None => t,
            });
        };
        if let Some(dl) = self.next_action_at_ms {
            push(dl);
        }
        if let Some(dl) = self.next_rit_at_ms {
            push(dl);
        }
        if let Some((dl, _, _, _)) = self.pending_timebank {
            push(dl);
        }
        if let Some((dl, _, _)) = self.pending_bluff_show {
            push(dl);
        }
        if let Some(chat) = &self.pending_chat {
            push(chat.fire_at_ms);
        }
        if let Some(dl) = self.next_join_at_ms {
            push(dl);
        }
        for s in self.sessions.values() {
            if let Some(dl) = s.pending_rebuy_at_ms {
                push(dl);
            }
            if let Some(dl) = s.leave_after_ms {
                push(dl);
            }
        }
        if let Some(empty_since) = self.empty_since_ms {
            push(empty_since.saturating_add(quick_seat_idle_timeout_ms));
        }
        wake
    }

    fn sync_hand_tracking(&mut self, hand_id: u64) {
        if self.tracked_hand_id != hand_id {
            self.tracked_hand_id = hand_id;
            self.preflop_aggressor = None;
            self.bluff_committed_seats.clear();
            self.trapped_seats.clear();
            self.last_aggressor_was_bluff = None;
            self.last_aggressor_was_monster = None;
            self.pending_timebank = None;
        }
    }

    /// Returns the persona for `uid`, if `uid` is a Quick Seat opponent on this table.
    #[must_use]
    pub fn persona(&self, uid: UserId) -> Option<&QuickSeatBotPersona> {
        self.personas.get(&uid)
    }

    /// Clears any pending action or timebank timer.
    pub fn clear_action_timer(&mut self) {
        self.next_action_at_ms = None;
        self.pending_action_seat = None;
        self.pending_timebank = None;
    }

    /// Schedules the opponent's turn think timer, occasionally triggering a realistic
    /// big-spot tank + `ActivateTimebank` on major turn/river decisions.
    pub fn schedule_turn_think(
        &mut self,
        state: &TableState,
        seat_idx: u8,
        uid: UserId,
        turn_token: u64,
        cur_ms: u64,
    ) {
        self.pending_action_seat = Some(seat_idx);
        self.pending_timebank = None;
        if let (Some(hand), Some(seat)) = (
            state.hand.as_ref(),
            state.seats.get(seat_idx as usize).and_then(|s| s.as_ref()),
        ) {
            let to_call = hand.current_bet.saturating_sub(seat.street_bet);
            let bb = state.config.big_blind.max(1);
            let pot_total: u64 = hand.pots.iter().map(|p| p.amount).sum::<u64>()
                + hand.dead_pot
                + state
                    .seats
                    .iter()
                    .flatten()
                    .map(|s| s.street_bet)
                    .sum::<u64>();
            let huge_spot = hand.board_a.len() >= 4
                && seat.timebank_chips > 0
                && (to_call >= bb.saturating_mul(12)
                    || (to_call >= pot_total.saturating_mul(45) / 100
                        && to_call >= bb.saturating_mul(4)));
            if huge_spot && (self.rng.next_u32() % 100) < 12 {
                let tb_delay = 5_500 + u64::from(self.rng.next_u32() % 3_001);
                let act_after_tb = 2_500 + u64::from(self.rng.next_u32() % 2_001);
                let tb_at = cur_ms.saturating_add(tb_delay);
                self.pending_timebank = Some((tb_at, seat_idx, uid, turn_token));
                self.next_action_at_ms = Some(tb_at.saturating_add(act_after_tb));
                return;
            }
        }
        let delay = self.next_think_delay_for_spot(state, seat_idx);
        self.next_action_at_ms = Some(cur_ms.saturating_add(delay));
    }

    /// Takes a due big-spot timebank activation if `cur_ms` has reached its fire timestamp.
    pub fn take_due_timebank(&mut self, cur_ms: u64) -> Option<(u8, UserId, u64)> {
        let (fire_at, seat_idx, uid, turn_token) = self.pending_timebank?;
        if cur_ms >= fire_at {
            self.pending_timebank = None;
            Some((seat_idx, uid, turn_token))
        } else {
            None
        }
    }

    /// Picks a replaceable opponent seat for an incoming real player.
    /// Preference order: sitting-out -> short stack -> most hands played.
    #[must_use]
    pub fn pick_replaceable_bot(
        &self,
        state: &TableState,
        require_not_in_hand: bool,
    ) -> Option<(u8, UserId)> {
        let hand_active = state.hand.is_some();
        state
            .seats
            .iter()
            .enumerate()
            .filter_map(|(idx, opt)| {
                let s = opt.as_ref()?;
                if !is_quick_seat_bot_id(s.player_id) || s.leaving_after_hand {
                    return None;
                }
                if require_not_in_hand && hand_active && s.in_hand {
                    return None;
                }
                let sess = self.sessions.get(&s.player_id);
                let sit_out_rank: u8 = if s.sitting_out { 0 } else { 1 };
                let stack_rank: u64 = s.stack;
                let hands_rank: u32 = sess.map_or(0, |x| x.hands_played);
                Some((
                    (sit_out_rank, stack_rank, std::cmp::Reverse(hands_rank)),
                    (idx as u8, s.player_id),
                ))
            })
            .min_by_key(|(key, _)| *key)
            .map(|(_, val)| val)
    }

    /// Records that a bot has departed so its display name won't immediately repeat.
    pub fn record_bot_departed(&mut self, uid: UserId, display_name: &str) {
        self.sessions.remove(&uid);
        self.personas.remove(&uid);
        let lower = display_name.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            self.recently_departed_names.push_back(lower);
            while self.recently_departed_names.len() > 12 {
                self.recently_departed_names.pop_front();
            }
        }
    }

    /// Generates a natural human-like thinking delay in milliseconds (`650..=1550ms`).
    pub fn next_think_delay_ms(&mut self) -> u64 {
        650 + u64::from(self.rng.next_u32() % 901)
    }

    /// Generates a situational thinking delay: snappy on routine checks, longer tanks on big river/raise spots.
    pub fn next_think_delay_for_spot(&mut self, state: &TableState, seat_idx: u8) -> u64 {
        let Some(hand) = state.hand.as_ref() else {
            return self.next_think_delay_ms();
        };
        let Some(seat) = state.seats.get(seat_idx as usize).and_then(|s| s.as_ref()) else {
            return self.next_think_delay_ms();
        };
        let to_call = hand.current_bet.saturating_sub(seat.street_bet);
        let bb = state.config.big_blind.max(1);
        let pot_total: u64 = hand.pots.iter().map(|p| p.amount).sum::<u64>()
            + hand.dead_pot
            + state
                .seats
                .iter()
                .flatten()
                .map(|s| s.street_bet)
                .sum::<u64>();
        let big_spot = (hand.board_a.len() >= 4 && pot_total >= bb.saturating_mul(12))
            || (to_call >= pot_total / 2 && to_call >= bb.saturating_mul(3))
            || (hand.board_a.is_empty() && hand.current_bet >= bb.saturating_mul(6));
        if big_spot && (self.rng.next_u32() % 100) < 78 {
            return 1_600 + u64::from(self.rng.next_u32() % 1_401);
        }
        if to_call == 0 && hand.board_a.len() <= 3 {
            return 500 + u64::from(self.rng.next_u32() % 551);
        }
        750 + u64::from(self.rng.next_u32() % 801)
    }

    /// Generates a short Run-It-Twice response delay (`500..=1000ms`).
    pub fn next_rit_delay_ms(&mut self) -> u64 {
        500 + u64::from(self.rng.next_u32() % 501)
    }

    /// Chooses whether opponent `uid` accepts a Run-It-Twice offer.
    pub fn decide_rit(&mut self, uid: UserId) -> bool {
        let pct = self
            .personas
            .get(&uid)
            .map_or(65, |p| u32::from(p.rit_accept_pct));
        (self.rng.next_u32() % 100) < pct
    }

    /// Chooses a post-hand Show/Muck mask (usually muck, occasionally show).
    pub fn decide_show_mask(&mut self, variant: Variant) -> CoreShowMask {
        let roll = self.rng.next_u32() % 100;
        if roll < 75 {
            CoreShowMask::None
        } else if roll < 90 {
            CoreShowMask::Both
        } else {
            match variant {
                Variant::Nlh => CoreShowMask::First,
                Variant::Plo4 | Variant::Plo5 | Variant::Roe => CoreShowMask::Both,
            }
        }
    }

    fn human_chat_delay_ms(
        &mut self,
        content: &PendingQuickSeatChatContent,
        base_min_ms: u64,
        base_spread_ms: u64,
    ) -> u64 {
        let base = base_min_ms + u64::from(self.rng.next_u32()) % base_spread_ms.max(1);
        match content {
            PendingQuickSeatChatContent::Text(txt) => {
                let chars = (txt.chars().count() as u64).min(40);
                let ms_per_char = 120 + u64::from(self.rng.next_u32() % 66);
                base.saturating_add(chars.saturating_mul(ms_per_char))
            }
            PendingQuickSeatChatContent::PresetReaction(_) => base,
        }
    }

    /// Records a chat message or reaction in the rolling table transcript for LLM context
    /// and phrase deduplication.
    pub fn record_chat_message(
        &mut self,
        sender_name: &str,
        text_or_reaction: &str,
        is_bot_text: bool,
    ) {
        let entry = format!("{sender_name}: {text_or_reaction}");
        self.recent_chat_log.push_back(entry);
        while self.recent_chat_log.len() > 10 {
            self.recent_chat_log.pop_front();
        }
        if is_bot_text {
            let norm = normalize_phrase(text_or_reaction);
            if !norm.is_empty() {
                self.recent_bot_phrases.push_back(norm);
                while self.recent_bot_phrases.len() > 15 {
                    self.recent_bot_phrases.pop_front();
                }
            }
        }
    }

    /// Returns `true` if a new async LLM chat call is allowed under cooldown and hourly caps.
    /// Automatically clears stale `llm_in_flight_since_ms` flags older than 15s so chat can never
    /// permanently wedge.
    pub fn can_start_llm_call(&mut self, now_ms: u64, is_hero_chat: bool) -> bool {
        if let Some(started_at) = self.llm_in_flight_since_ms {
            if now_ms < started_at.saturating_add(15_000) {
                return false;
            }
            self.llm_in_flight_since_ms = None;
        }
        let cooldown_ms = if is_hero_chat { 5_000 } else { 25_000 };
        if self.last_llm_call_at_ms > 0
            && now_ms < self.last_llm_call_at_ms.saturating_add(cooldown_ms)
        {
            return false;
        }
        let cutoff = now_ms.saturating_sub(3_600_000);
        while self.llm_calls_window.front().is_some_and(|&t| t < cutoff) {
            self.llm_calls_window.pop_front();
        }
        self.llm_calls_window.len() < 120
    }

    /// Marks an async LLM call as started for rate-limiting and concurrency control.
    pub fn mark_llm_call_started(&mut self, now_ms: u64) {
        self.llm_in_flight_since_ms = Some(now_ms);
        self.last_llm_call_at_ms = now_ms;
        self.llm_calls_window.push_back(now_ms);
    }

    /// Marks the active async LLM call as completed.
    pub fn finish_llm_call(&mut self) {
        self.llm_in_flight_since_ms = None;
    }

    /// Schedules a validated LLM reply once it returns from the async task, absorbing API
    /// latency into the natural human typing delay window.
    #[allow(clippy::too_many_arguments)]
    pub fn schedule_delivered_llm_chat(
        &mut self,
        state: &TableState,
        seat: u8,
        user_id: UserId,
        display_name: String,
        text: String,
        scheduled_at_ms: u64,
        now_ms: u64,
    ) -> bool {
        if self.pending_chat.is_some() {
            return false;
        }
        let still_active = state
            .seats
            .get(seat as usize)
            .and_then(|s| s.as_ref())
            .is_some_and(|s| s.player_id == user_id && !s.sitting_out);
        if !still_active {
            return false;
        }
        let norm = normalize_phrase(&text);
        if norm.is_empty() || self.recent_bot_phrases.iter().any(|p| p == &norm) {
            return false;
        }
        let content = PendingQuickSeatChatContent::Text(text);
        let delay_ms = self.human_chat_delay_ms(&content, 3_200, 3_301);
        let fire_at_ms = scheduled_at_ms
            .saturating_add(delay_ms)
            .max(now_ms.saturating_add(450));
        self.pending_chat = Some(PendingQuickSeatChat {
            fire_at_ms,
            seat,
            user_id,
            display_name,
            content,
        });
        true
    }

    fn pick_fresh_phrase<'a>(&mut self, pool: &[&'a str]) -> Option<&'a str> {
        let fresh: Vec<&'a str> = pool
            .iter()
            .copied()
            .filter(|&p| {
                let norm = normalize_phrase(p);
                !self.recent_bot_phrases.iter().any(|r| r == &norm)
            })
            .collect();
        if fresh.is_empty() {
            return None;
        }
        Some(fresh[(self.rng.next_u32() as usize) % fresh.len()])
    }

    #[allow(clippy::too_many_arguments)]
    fn build_llm_request(
        &self,
        state: &TableState,
        seat: u8,
        user_id: UserId,
        display_name: String,
        trigger: QuickSeatLlmTrigger,
        scheduled_at_ms: u64,
        fallback_text: Option<String>,
    ) -> QuickSeatLlmRequest {
        let (voice, playstyle_label) = self
            .sessions
            .get(&user_id)
            .map(|s| (s.voice, playstyle_label_for_persona(s.persona)))
            .unwrap_or((ChatVoiceStyle::Casual, "balanced regular"));
        let speaker_role = match &self.last_hand_summary {
            Some(ctx) if ctx.winner_uid == Some(user_id) => "won the last hand".to_owned(),
            Some(ctx) if ctx.last_aggressor_uid == Some(user_id) => {
                "was the last postflop aggressor in the last hand".to_owned()
            }
            Some(ctx) if ctx.biggest_loser_uid == Some(user_id) => {
                "lost a big pot in the last hand".to_owned()
            }
            Some(ctx) if ctx.involved_uids.contains(&user_id) => {
                "played in the last hand".to_owned()
            }
            _ => "watching / folded early".to_owned(),
        };
        let (live_hand_summary, live_own_cards) = summarize_live_hand(state, user_id);
        let speaker_own_cards = live_own_cards.or_else(|| {
            self.last_hand_summary
                .as_ref()
                .and_then(|ctx| ctx.speaker_cards_by_uid.get(&user_id).cloned())
        });
        QuickSeatLlmRequest {
            seat,
            user_id,
            speaker_name: display_name,
            voice,
            playstyle_label,
            speaker_role,
            speaker_own_cards,
            table_roster_summary: summarize_table_roster(state),
            live_hand_summary,
            public_hand_summary: self
                .last_hand_summary
                .as_ref()
                .map(|c| c.public_summary_line.clone()),
            recent_chat: self.recent_chat_log.iter().cloned().collect(),
            recent_phrases: self.recent_bot_phrases.iter().cloned().collect(),
            trigger,
            scheduled_at_ms,
            fallback_text,
        }
    }

    /// Selects a role-accurate, non-sitting-out Quick Seat opponent to reply to a real player's
    /// chat message. Prefers async Gemini Flash-Lite when enabled and within rate caps, and
    /// stays silent instead of blurting off-topic canned lines when unmatched locally.
    pub fn schedule_reply_to_hero_chat(
        &mut self,
        state: &TableState,
        sender_name: &str,
        hero_text: &str,
        now_ms: u64,
        llm_enabled: bool,
    ) -> QuickSeatChatDispatch {
        if self.pending_chat.is_some() {
            tracing::info!(
                reason = "pending_chat",
                "quick seat hero chat reply skipped"
            );
            return QuickSeatChatDispatch::None;
        }
        if self.last_bot_chat_at_ms > 0 && now_ms < self.last_bot_chat_at_ms.saturating_add(2_500) {
            tracing::info!(reason = "cooldown", "quick seat hero chat reply skipped");
            return QuickSeatChatDispatch::None;
        }
        let lower = hero_text.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return QuickSeatChatDispatch::None;
        }

        // Gather all seated, active (not sitting out) opponents.
        let active_bots: Vec<(u8, UserId, String, ChatChattiness, ChatVoiceStyle)> = state
            .seats
            .iter()
            .enumerate()
            .filter_map(|(idx, opt)| {
                let s = opt.as_ref()?;
                if !is_quick_seat_bot_id(s.player_id) || s.sitting_out {
                    return None;
                }
                let sess = self.sessions.get(&s.player_id);
                let ch = sess.map_or(ChatChattiness::Rare, |x| x.chattiness);
                let voice = sess.map_or(ChatVoiceStyle::Casual, |x| x.voice);
                Some((idx as u8, s.player_id, s.display_name.clone(), ch, voice))
            })
            .collect();
        if active_bots.is_empty() {
            return QuickSeatChatDispatch::None;
        }

        let is_word = |needle: &str| -> bool {
            let n = needle.to_ascii_lowercase();
            lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == n)
        };

        // 1. Named callout (e.g. "rohan what was that").
        let named_target = active_bots
            .iter()
            .find(|(_, _, name, _, _)| is_word(name))
            .cloned();

        let is_bluff_query = lower.contains("bluff")
            || is_word("cap")
            || is_word("liar")
            || lower.contains("nothing")
            || lower.contains("what did you have")
            || is_word("show");
        let is_compliment = lower.contains("nice hand")
            || is_word("nh")
            || lower.contains("well played")
            || is_word("wp")
            || is_word("gg")
            || lower.contains("nice call")
            || lower.contains("nice bet");
        let is_greeting = is_word("hi")
            || is_word("hey")
            || is_word("yo")
            || is_word("sup")
            || is_word("gl")
            || is_word("glhf")
            || lower.contains("hello")
            || lower.contains("good luck");
        let is_drama_word = is_word("lol")
            || is_word("haha")
            || is_word("lmao")
            || is_word("wow")
            || is_word("omg")
            || is_word("sick")
            || is_word("brutal")
            || is_word("unlucky")
            || is_word("rigged")
            || is_word("ouch");

        let last_winner_uid = self.last_hand_summary.as_ref().and_then(|c| c.winner_uid);
        let last_aggressor_uid = self
            .last_hand_summary
            .as_ref()
            .and_then(|c| c.last_aggressor_uid);
        let hero_won_last = last_winner_uid.is_some_and(|u| !is_quick_seat_bot_id(u));

        // Pick the right speaker by role in the hand (never random bystander for nh/bluff).
        type ChatCandidate = (u8, UserId, String, ChatChattiness, ChatVoiceStyle);
        type ChatIntentPlan<'a> = (
            Option<ChatCandidate>,
            Option<&'a [&'a str]>,
            u32,
            Option<&'a [u32]>,
        );
        let text_eligible = |ch: ChatChattiness| ch.can_text();
        let (target, local_pool, reply_chance, allow_emoji_only_reaction): ChatIntentPlan<'_> =
            if let Some(named) = named_target {
                (Some(named), None, 95, Some(&[5u32, 4, 14]))
            } else if is_compliment {
                if let Some(win_bot) =
                    last_winner_uid.and_then(|uid| active_bots.iter().find(|b| b.1 == uid).cloned())
                {
                    let pool: &[&str] = match win_bot.4 {
                        ChatVoiceStyle::TerseLowercase => &["ty", "thx", "gg"],
                        ChatVoiceStyle::Casual => &["thanks!", "appreciate it", "got lucky there"],
                        ChatVoiceStyle::Expressive => {
                            &["thanks! 😉", "got lucky there 😅", "ty gg!"]
                        }
                    };
                    (Some(win_bot), Some(pool), 85, Some(&[1u32, 14]))
                } else if hero_won_last {
                    let cands: Vec<_> = active_bots
                        .iter()
                        .filter(|b| text_eligible(b.3))
                        .cloned()
                        .collect();
                    let pick = if !cands.is_empty() {
                        Some(cands[(self.rng.next_u32() as usize) % cands.len()].clone())
                    } else {
                        None
                    };
                    (
                        pick,
                        Some(&["gg", "wp", "nice hand"]),
                        55,
                        Some(&[1u32, 14]),
                    )
                } else {
                    (None, None, 0, None)
                }
            } else if is_bluff_query {
                let agg_uid = last_aggressor_uid.or(last_winner_uid);
                if let Some(agg_bot) =
                    agg_uid.and_then(|uid| active_bots.iter().find(|b| b.1 == uid).cloned())
                {
                    let pool: &[&str] = match agg_bot.4 {
                        ChatVoiceStyle::TerseLowercase => {
                            &["maybe", "never know", "gotta call to see"]
                        }
                        ChatVoiceStyle::Casual => &[
                            "you'll never know",
                            "only one way to find out",
                            "maybe, maybe not",
                        ],
                        ChatVoiceStyle::Expressive => &[
                            "you'll never know 😉",
                            "next time call me! 😅",
                            "always have it 😎",
                        ],
                    };
                    (Some(agg_bot), Some(pool), 85, Some(&[5u32, 4]))
                } else {
                    // No bot was the aggressor: let LLM comment as observer or stay silent.
                    let social: Vec<_> = active_bots
                        .iter()
                        .filter(|b| b.3 == ChatChattiness::Social)
                        .cloned()
                        .collect();
                    let pick = social
                        .get((self.rng.next_u32() as usize) % social.len().max(1))
                        .cloned();
                    (pick, None, 50, None)
                }
            } else if is_greeting {
                let cands: Vec<_> = active_bots
                    .iter()
                    .filter(|b| b.3 == ChatChattiness::Social || b.3 == ChatChattiness::Rare)
                    .cloned()
                    .collect();
                let pick = if !cands.is_empty() {
                    Some(cands[(self.rng.next_u32() as usize) % cands.len()].clone())
                } else {
                    active_bots
                        .iter()
                        .find(|b| b.3 == ChatChattiness::EmojiOnly)
                        .cloned()
                };
                (
                    pick,
                    Some(&["hey! gl", "gl everyone", "glhf", "hey, let's play"]),
                    75,
                    Some(&[14u32, 3]),
                )
            } else if is_drama_word {
                let cands: Vec<_> = active_bots
                    .iter()
                    .filter(|b| b.3 == ChatChattiness::Social || b.3 == ChatChattiness::Rare)
                    .cloned()
                    .collect();
                let pick = if !cands.is_empty() {
                    Some(cands[(self.rng.next_u32() as usize) % cands.len()].clone())
                } else {
                    None
                };
                (
                    pick,
                    Some(&["wild runout", "that was brutal", "what a card"]),
                    65,
                    Some(&[4u32, 13, 30]),
                )
            } else {
                // Freeform question/banter: prefer Social seats, then Rare seats involved in hand.
                // NO off-topic canned fallback! Silence over nonsense if LLM is unavailable.
                let mut cands: Vec<_> = active_bots
                    .iter()
                    .filter(|b| b.3 == ChatChattiness::Social)
                    .cloned()
                    .collect();
                if cands.is_empty() {
                    cands = active_bots
                        .iter()
                        .filter(|b| b.3 == ChatChattiness::Rare)
                        .cloned()
                        .collect();
                }
                let pick = if !cands.is_empty() {
                    Some(cands[(self.rng.next_u32() as usize) % cands.len()].clone())
                } else {
                    // If all talkative seats rotated out, promote one active seat to Social so
                    // the table never becomes permanently mute.
                    let mut promoted =
                        active_bots[(self.rng.next_u32() as usize) % active_bots.len()].clone();
                    if let Some(sess) = self.sessions.get_mut(&promoted.1) {
                        sess.chattiness = ChatChattiness::Social;
                    }
                    promoted.3 = ChatChattiness::Social;
                    Some(promoted)
                };
                (pick, None, 95, None)
            };

        let Some((seat, user_id, display_name, chattiness, _voice)) = target else {
            tracing::info!(reason = "no_target", "quick seat hero chat reply skipped");
            return QuickSeatChatDispatch::None;
        };
        if (self.rng.next_u32() % 100) >= reply_chance {
            tracing::info!(reason = "roll_missed", speaker = %display_name, "quick seat hero chat reply skipped");
            return QuickSeatChatDispatch::None;
        }

        // Silent / EmojiOnly players never emit typed text — at most a contextual emoji/sticker.
        if !chattiness.can_text() {
            if chattiness == ChatChattiness::EmojiOnly {
                if let Some(r_pool) = allow_emoji_only_reaction {
                    let rid = r_pool[(self.rng.next_u32() as usize) % r_pool.len()];
                    let content = PendingQuickSeatChatContent::PresetReaction(rid);
                    let delay_ms = self.human_chat_delay_ms(&content, 2_000, 2_400);
                    self.pending_chat = Some(PendingQuickSeatChat {
                        fire_at_ms: now_ms.saturating_add(delay_ms),
                        seat,
                        user_id,
                        display_name,
                        content,
                    });
                    return QuickSeatChatDispatch::ScheduledLocal;
                }
            }
            return QuickSeatChatDispatch::None;
        }

        let fallback_text = local_pool
            .and_then(|pool| self.pick_fresh_phrase(pool))
            .map(ToOwned::to_owned);

        // Use async Gemini Flash-Lite whenever enabled and within rate caps for organic replies.
        if llm_enabled && self.can_start_llm_call(now_ms, true) {
            self.mark_llm_call_started(now_ms);
            let req = self.build_llm_request(
                state,
                seat,
                user_id,
                display_name,
                QuickSeatLlmTrigger::HeroChat {
                    sender_name: sender_name.to_owned(),
                    text: hero_text.to_owned(),
                },
                now_ms,
                fallback_text,
            );
            return QuickSeatChatDispatch::RequestLlm(Box::new(req));
        }

        // Local exact-intent fallback only (freeform unmatched text stays naturally silent).
        let Some(text) = fallback_text else {
            tracing::info!(
                reason = if llm_enabled { "llm_rate_limited" } else { "no_local_fallback" },
                speaker = %display_name,
                "quick seat hero chat reply skipped"
            );
            return QuickSeatChatDispatch::None;
        };
        let content = PendingQuickSeatChatContent::Text(text);
        let delay_ms = self.human_chat_delay_ms(&content, 3_200, 3_301);
        self.pending_chat = Some(PendingQuickSeatChat {
            fire_at_ms: now_ms.saturating_add(delay_ms),
            seat,
            user_id,
            display_name,
            content,
        });
        QuickSeatChatDispatch::ScheduledLocal
    }

    /// Picks a seated, active opponent to occasionally respond to a real player's emoji or sticker.
    pub fn schedule_reply_to_hero_reaction(
        &mut self,
        state: &TableState,
        reaction_id: u32,
        now_ms: u64,
    ) {
        if self.pending_chat.is_some()
            || (self.last_bot_chat_at_ms > 0
                && now_ms < self.last_bot_chat_at_ms.saturating_add(10_000))
        {
            return;
        }
        if (self.rng.next_u32() % 100) >= 50 {
            return;
        }
        let candidates: Vec<(u8, UserId, String, ChatChattiness)> = state
            .seats
            .iter()
            .enumerate()
            .filter_map(|(idx, opt)| {
                let s = opt.as_ref()?;
                if !is_quick_seat_bot_id(s.player_id) || s.sitting_out {
                    return None;
                }
                let ch = self
                    .sessions
                    .get(&s.player_id)
                    .map_or(ChatChattiness::EmojiOnly, |x| x.chattiness);
                if ch == ChatChattiness::Silent {
                    return None;
                }
                Some((idx as u8, s.player_id, s.display_name.clone(), ch))
            })
            .collect();
        if candidates.is_empty() {
            return;
        }
        let (seat, user_id, display_name, _ch) =
            candidates[(self.rng.next_u32() as usize) % candidates.len()].clone();
        let choices: &[u32] = match reaction_id {
            23 | 27 => &[5u32, 4, 27],
            1 | 2 | 14 | 3 => &[1u32, 2, 14, 3],
            29 | 20 => &[4u32, 13],
            35 | 10 => &[30u32, 22],
            _ => &[3u32, 4, 5, 14, 22],
        };
        let content = PendingQuickSeatChatContent::PresetReaction(
            choices[(self.rng.next_u32() as usize) % choices.len()],
        );
        let delay_ms = self.human_chat_delay_ms(&content, 2_200, 2_501);
        self.pending_chat = Some(PendingQuickSeatChat {
            fire_at_ms: now_ms.saturating_add(delay_ms),
            seat,
            user_id,
            display_name,
            content,
        });
    }

    /// Fires an occasional sweat reaction or animated sticker when an all-in runout starts.
    pub fn on_all_in_runout_started(&mut self, state: &TableState, now_ms: u64) {
        if self.pending_chat.is_some()
            || now_ms < self.last_bot_chat_at_ms.saturating_add(12_000)
            || (self.rng.next_u32() % 100) >= 40
        {
            return;
        }
        let candidates: Vec<(u8, UserId, String)> = state
            .seats
            .iter()
            .enumerate()
            .filter_map(|(idx, opt)| {
                let s = opt.as_ref()?;
                is_quick_seat_bot_id(s.player_id)
                    .then(|| (idx as u8, s.player_id, s.display_name.clone()))
            })
            .collect();
        if candidates.is_empty() {
            return;
        }
        let (seat, user_id, display_name) =
            candidates[(self.rng.next_u32() as usize) % candidates.len()].clone();
        // 35 = One Time!, 30 = Drama!, 4 = 😅, 22 = 🍿, 31 = River Magic!
        let sweat_ids = [35u32, 30, 4, 22, 31];
        let rid = sweat_ids[(self.rng.next_u32() as usize) % sweat_ids.len()];
        let content = PendingQuickSeatChatContent::PresetReaction(rid);
        let delay_ms = self.human_chat_delay_ms(&content, 1_400, 1_601);
        self.pending_chat = Some(PendingQuickSeatChat {
            fire_at_ms: now_ms.saturating_add(delay_ms),
            seat,
            user_id,
            display_name,
            content,
        });
    }

    /// Handles post-hand lifecycle (hands played, tilt, departures, delayed rebuys, sit-outs),
    /// stores public-only hand context, schedules bluff/value card flashes, and emits sparse
    /// role-accurate chat/reactions (or an async LLM remark on notable pots).
    pub fn on_hand_completed(
        &mut self,
        state: &TableState,
        record: &CompletedHandRecord,
        now_ms: u64,
        llm_enabled: bool,
    ) -> QuickSeatChatDispatch {
        let had_showdown = record
            .timeline
            .iter()
            .any(|e| matches!(e.kind, poker_core::TimelineEventKind::ShowdownEval { .. }));
        let total_pot: u64 = record
            .participants
            .iter()
            .filter_map(|p| (p.net_delta > 0).then_some(p.net_delta as u64))
            .sum();
        let bb = record.big_blind.max(1);
        let picked_off_bluff = self.last_aggressor_was_bluff.take();
        let monster_uncontested = self.last_aggressor_was_monster.take();
        let last_agg_uid = picked_off_bluff
            .map(|(_, u)| u)
            .or_else(|| monster_uncontested.map(|(_, u)| u));
        self.last_hand_summary = Some(build_last_hand_context(record, state, last_agg_uid));

        // Track recent human aggression so opponents adapt instead of blindly over-folding.
        let hero_was_aggressive = record.timeline.iter().any(|e| match &e.kind {
            poker_core::TimelineEventKind::Bet { seat, .. }
            | poker_core::TimelineEventKind::RaiseTo { seat, .. } => state
                .seats
                .get(*seat as usize)
                .and_then(|s| s.as_ref())
                .is_some_and(|s| !is_quick_seat_bot_id(s.player_id)),
            _ => false,
        });
        self.hero_recent_aggression.push_back(hero_was_aggressive);
        while self.hero_recent_aggression.len() > 6 {
            self.hero_recent_aggression.pop_front();
        }

        // Update per-opponent session stats, tilt, sit-outs, bust-outs, and hit-and-run departures.
        let real_humans = state
            .seats
            .iter()
            .flatten()
            .filter(|s| !is_quick_seat_bot_id(s.player_id))
            .count();
        let total_seated = state.seats.iter().flatten().count();
        let max_seats = usize::from(state.config.max_seats);
        let floor_total = if max_seats >= 9 { 5 } else { 3 };
        let mut scheduled_leave_count = self.sessions.values().filter(|s| s.pending_leave).count();

        let seat_map: HashMap<UserId, u64> = state
            .seats
            .iter()
            .flatten()
            .map(|s| (s.player_id, s.stack))
            .collect();
        let participant_deltas: HashMap<UserId, i64> = record
            .participants
            .iter()
            .map(|p| (p.player_id, p.net_delta))
            .collect();
        let participant_names: HashMap<UserId, String> = record
            .participants
            .iter()
            .map(|p| (p.player_id, p.display_name.clone()))
            .collect();

        let bot_uids: Vec<UserId> = seat_map
            .keys()
            .copied()
            .filter(|&uid| is_quick_seat_bot_id(uid))
            .collect();

        for uid in bot_uids {
            let stack = seat_map.get(&uid).copied().unwrap_or(0);
            let delta = participant_deltas.get(&uid).copied().unwrap_or(0);
            let Some(sess) = self.sessions.get_mut(&uid) else {
                continue;
            };
            if participant_deltas.contains_key(&uid) {
                sess.hands_played = sess.hands_played.saturating_add(1);
            }
            if sess.tilt_hands_remaining > 0 {
                sess.tilt_hands_remaining = sess.tilt_hands_remaining.saturating_sub(1);
            }
            if delta <= -(bb.saturating_mul(30) as i64) {
                sess.tilt_hands_remaining = 3 + (self.rng.next_u32() % 3) as u8;
            }
            if sess.straddle_hands_remaining > 0 {
                sess.straddle_hands_remaining = sess.straddle_hands_remaining.saturating_sub(1);
            }
            if sess.sit_out_hands_remaining > 0 {
                sess.sit_out_hands_remaining = sess.sit_out_hands_remaining.saturating_sub(1);
                if sess.sit_out_hands_remaining == 0 && (self.rng.next_u32() % 100) < 20 {
                    sess.pending_leave = true;
                    scheduled_leave_count += 1;
                    continue;
                }
            }

            if sess.pending_leave {
                continue;
            }

            // Bust-out: ~50% leave cleanly, ~50% delayed rebuy (2.0..=5.0s).
            if stack == 0 {
                if (self.rng.next_u32() % 100) < 50
                    && total_seated.saturating_sub(scheduled_leave_count) > floor_total
                {
                    sess.pending_leave = true;
                    if (self.rng.next_u32() % 100) < 35 {
                        let quips = ["gg everyone", "rough one, gl", "gg, catching you later"];
                        sess.pending_farewell =
                            Some(quips[(self.rng.next_u32() as usize) % quips.len()].to_owned());
                    }
                    scheduled_leave_count += 1;
                } else if sess.pending_rebuy_at_ms.is_none() {
                    let choices = [1_000u64, 1_500, 2_000, 2_000, 2_500, 3_000];
                    let amt = choices[(self.rng.next_u32() as usize) % choices.len()]
                        .clamp(state.config.min_buyin, state.config.max_buyin);
                    sess.pending_rebuy_amount = amt;
                    sess.pending_rebuy_at_ms =
                        Some(now_ms.saturating_add(2_000 + u64::from(self.rng.next_u32() % 3_001)));
                }
                continue;
            }

            // Short stack: only ~35% top up; ~65% play short-stacked like real cash players.
            let low_threshold = bb.saturating_mul(40);
            if stack < low_threshold && sess.pending_rebuy_at_ms.is_none() {
                if (self.rng.next_u32() % 100) < 35 {
                    let add = self.starting_stack.saturating_sub(stack);
                    if add > 0 {
                        sess.pending_rebuy_amount = add;
                        sess.pending_rebuy_at_ms = Some(
                            now_ms.saturating_add(1_500 + u64::from(self.rng.next_u32() % 2_001)),
                        );
                    }
                }
                continue;
            }

            // Voluntary departure: hit-and-run after big win, session end, or making room for humans.
            let can_leave = total_seated.saturating_sub(scheduled_leave_count) > floor_total
                || real_humans >= 6;
            if can_leave {
                let big_win = stack >= bb.saturating_mul(220) && sess.hands_played >= 5;
                let session_end = sess.hands_played >= sess.target_hands;
                let human_crowding = real_humans >= 6;
                let roll = self.rng.next_u32() % 100;
                let leave = (big_win && roll < 18)
                    || (session_end && roll < 30)
                    || (human_crowding && roll < 35);
                if leave {
                    sess.pending_leave = true;
                    if sess.chattiness.can_text() && (self.rng.next_u32() % 100) < 25 {
                        let quips = if big_win {
                            &["cashing out, gl!", "gg everyone, great run"][..]
                        } else {
                            &["gg all", "gotta run, gl", "nice playing"][..]
                        };
                        sess.pending_farewell =
                            Some(quips[(self.rng.next_u32() as usize) % quips.len()].to_owned());
                    }
                    scheduled_leave_count += 1;
                }
            }
        }

        // Occasional "show the bluff" (mix 2-card and 1-card blocker flashes).
        if !had_showdown {
            if let Some((bluff_seat, bluff_uid)) = picked_off_bluff {
                let won = record
                    .participants
                    .iter()
                    .any(|p| p.player_id == bluff_uid && p.net_delta > 0);
                let agg_bluff = self
                    .personas
                    .get(&bluff_uid)
                    .is_some_and(|p| p.bluff_pct >= 10);
                if won && agg_bluff && (self.rng.next_u32() % 100) < 24 {
                    let mask = if record.variant == Variant::Nlh && (self.rng.next_u32() % 100) < 45
                    {
                        if self.rng.next_u32().is_multiple_of(2) {
                            CoreShowMask::First
                        } else {
                            CoreShowMask::Second
                        }
                    } else {
                        CoreShowMask::Both
                    };
                    self.pending_bluff_show = Some((now_ms.saturating_add(650), bluff_uid, mask));
                    let bluffer_ch = self
                        .sessions
                        .get(&bluff_uid)
                        .map_or(ChatChattiness::Silent, |s| s.chattiness);
                    if self.pending_chat.is_none()
                        && now_ms >= self.last_unprompted_text_at_ms.saturating_add(45_000)
                        && bluffer_ch.can_text()
                        && (self.rng.next_u32() % 100) < 35
                    {
                        let name = participant_names
                            .get(&bluff_uid)
                            .cloned()
                            .unwrap_or_default();
                        if let Some(text) =
                            self.pick_fresh_phrase(&["😉", "had to try", "got one through"])
                        {
                            let content = PendingQuickSeatChatContent::Text(text.to_owned());
                            let delay_ms = self.human_chat_delay_ms(&content, 2_400, 2_201);
                            self.last_unprompted_text_at_ms = now_ms.saturating_add(delay_ms);
                            self.pending_chat = Some(PendingQuickSeatChat {
                                fire_at_ms: now_ms.saturating_add(delay_ms),
                                seat: bluff_seat,
                                user_id: bluff_uid,
                                display_name: name,
                                content,
                            });
                            return QuickSeatChatDispatch::ScheduledLocal;
                        }
                    } else if self.pending_chat.is_none()
                        && now_ms >= self.last_bot_chat_at_ms.saturating_add(20_000)
                        && (self.rng.next_u32() % 100) < 18
                    {
                        // Occasional 2-beat reaction from a DIFFERENT active seat watching the bluff.
                        let others: Vec<(u8, UserId, String)> = state
                            .seats
                            .iter()
                            .enumerate()
                            .filter_map(|(idx, opt)| {
                                let s = opt.as_ref()?;
                                (is_quick_seat_bot_id(s.player_id)
                                    && !s.sitting_out
                                    && s.player_id != bluff_uid
                                    && self
                                        .sessions
                                        .get(&s.player_id)
                                        .is_some_and(|x| x.chattiness != ChatChattiness::Silent))
                                .then(|| (idx as u8, s.player_id, s.display_name.clone()))
                            })
                            .collect();
                        if !others.is_empty() {
                            let (seat, user_id, display_name) =
                                others[(self.rng.next_u32() as usize) % others.len()].clone();
                            let content = PendingQuickSeatChatContent::PresetReaction(4);
                            let delay_ms = self.human_chat_delay_ms(&content, 1_900, 1_800);
                            self.pending_chat = Some(PendingQuickSeatChat {
                                fire_at_ms: now_ms.saturating_add(delay_ms),
                                seat,
                                user_id,
                                display_name,
                                content,
                            });
                            return QuickSeatChatDispatch::ScheduledLocal;
                        }
                    }
                    return QuickSeatChatDispatch::None;
                }
            }
            // Rare monster flash after everyone folds to a big value bet.
            if let Some((m_seat, m_uid)) = monster_uncontested {
                let won = record
                    .participants
                    .iter()
                    .any(|p| p.player_id == m_uid && p.net_delta > 0);
                if won && total_pot >= bb.saturating_mul(12) && (self.rng.next_u32() % 100) < 12 {
                    let mask = if record.variant == Variant::Nlh
                        && self.rng.next_u32().is_multiple_of(2)
                    {
                        CoreShowMask::First
                    } else {
                        CoreShowMask::Both
                    };
                    self.pending_bluff_show = Some((now_ms.saturating_add(650), m_uid, mask));
                    let _ = m_seat;
                    return QuickSeatChatDispatch::None;
                }
            }
        } else if let Some((_, bluff_uid)) = picked_off_bluff {
            // Caught bluff at showdown: occasional animated sticker reaction from an active seat.
            let bluff_lost = record
                .participants
                .iter()
                .any(|p| p.player_id == bluff_uid && p.net_delta < 0);
            if bluff_lost
                && self.pending_chat.is_none()
                && now_ms >= self.last_bot_chat_at_ms.saturating_add(18_000)
                && (self.rng.next_u32() % 100) < 35
            {
                let candidates: Vec<(u8, UserId, String)> = state
                    .seats
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, opt)| {
                        let s = opt.as_ref()?;
                        (is_quick_seat_bot_id(s.player_id)
                            && !s.sitting_out
                            && self
                                .sessions
                                .get(&s.player_id)
                                .is_some_and(|x| x.chattiness != ChatChattiness::Silent))
                        .then(|| (idx as u8, s.player_id, s.display_name.clone()))
                    })
                    .collect();
                if !candidates.is_empty() {
                    let (seat, user_id, display_name) =
                        candidates[(self.rng.next_u32() as usize) % candidates.len()].clone();
                    let rid = if self.rng.next_u32().is_multiple_of(2) {
                        27 // Bluff Busted!
                    } else {
                        4 // 😅
                    };
                    let content = PendingQuickSeatChatContent::PresetReaction(rid);
                    let delay_ms = self.human_chat_delay_ms(&content, 1_800, 1_801);
                    self.pending_chat = Some(PendingQuickSeatChat {
                        fire_at_ms: now_ms.saturating_add(delay_ms),
                        seat,
                        user_id,
                        display_name,
                        content,
                    });
                    return QuickSeatChatDispatch::ScheduledLocal;
                }
            }
        }

        // Sparse table chat or overhead reaction/sticker after a big pot (>= 18 BB).
        if total_pot >= bb.saturating_mul(18)
            && self.pending_chat.is_none()
            && now_ms >= self.last_bot_chat_at_ms.saturating_add(20_000)
        {
            let hero_won = record
                .participants
                .iter()
                .any(|p| !is_quick_seat_bot_id(p.player_id) && p.net_delta > 0);
            let pot_bb = total_pot / bb;
            let text_candidates: Vec<(u8, UserId, String)> = state
                .seats
                .iter()
                .enumerate()
                .filter_map(|(idx, opt)| {
                    let s = opt.as_ref()?;
                    (is_quick_seat_bot_id(s.player_id)
                        && !s.sitting_out
                        && self
                            .sessions
                            .get(&s.player_id)
                            .is_some_and(|x| x.chattiness == ChatChattiness::Social))
                    .then(|| (idx as u8, s.player_id, s.display_name.clone()))
                })
                .collect();

            if llm_enabled
                && pot_bb >= 20
                && !text_candidates.is_empty()
                && now_ms >= self.last_unprompted_text_at_ms.saturating_add(45_000)
                && self.can_start_llm_call(now_ms, false)
                && (self.rng.next_u32() % 100) < 28
            {
                let (seat, user_id, display_name) =
                    text_candidates[(self.rng.next_u32() as usize) % text_candidates.len()].clone();
                self.mark_llm_call_started(now_ms);
                self.last_unprompted_text_at_ms = now_ms;
                let reason = if hero_won {
                    format!("A real player just dragged a {pot_bb}BB pot")
                } else {
                    format!("A big {pot_bb}BB pot just finished")
                };
                let req = self.build_llm_request(
                    state,
                    seat,
                    user_id,
                    display_name,
                    QuickSeatLlmTrigger::NotableHand { reason },
                    now_ms,
                    None,
                );
                return QuickSeatChatDispatch::RequestLlm(Box::new(req));
            }

            if (self.rng.next_u32() % 100) < 26 {
                let r_candidates: Vec<(u8, UserId, String)> = state
                    .seats
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, opt)| {
                        let s = opt.as_ref()?;
                        (is_quick_seat_bot_id(s.player_id)
                            && !s.sitting_out
                            && self
                                .sessions
                                .get(&s.player_id)
                                .is_some_and(|x| x.chattiness != ChatChattiness::Silent))
                        .then(|| (idx as u8, s.player_id, s.display_name.clone()))
                    })
                    .collect();
                if !r_candidates.is_empty() {
                    let (seat, user_id, display_name) =
                        r_candidates[(self.rng.next_u32() as usize) % r_candidates.len()].clone();
                    let r_pool: &[u32] = if hero_won {
                        &[1, 3, 14, 25]
                    } else {
                        &[4, 13, 30, 31, 34]
                    };
                    let content = PendingQuickSeatChatContent::PresetReaction(
                        r_pool[(self.rng.next_u32() as usize) % r_pool.len()],
                    );
                    let delay_ms = self.human_chat_delay_ms(&content, 1_900, 2_001);
                    self.pending_chat = Some(PendingQuickSeatChat {
                        fire_at_ms: now_ms.saturating_add(delay_ms),
                        seat,
                        user_id,
                        display_name,
                        content,
                    });
                    return QuickSeatChatDispatch::ScheduledLocal;
                }
            }
        }
        QuickSeatChatDispatch::None
    }

    /// Emits at most one due roster lifecycle action (newcomer arrival, departure, sit-out,
    /// delayed rebuy, or UTG straddle toggle).
    pub fn take_due_roster_action(
        &mut self,
        state: &TableState,
        cur_ms: u64,
    ) -> Option<QuickSeatRosterAction> {
        let hand_active = state.hand.is_some();
        let max_seats = usize::from(state.config.max_seats);
        let empty_seats: Vec<u8> = state
            .seats
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.is_none().then_some(i as u8))
            .collect();
        let real_humans = state
            .seats
            .iter()
            .flatten()
            .filter(|s| !is_quick_seat_bot_id(s.player_id))
            .count();
        let total_seated = state.seats.iter().flatten().count();
        let floor_total = if max_seats >= 9 { 5 } else { 3 };

        // 1. Between-hands actions: delayed rebuys, departures, sit-backs, brief sit-outs, straddles.
        if !hand_active {
            // Delayed rebuys & short-stack top-ups.
            let due_rebuy = self.sessions.iter().find_map(|(&uid, sess)| {
                let at = sess.pending_rebuy_at_ms?;
                (cur_ms >= at && sess.pending_rebuy_amount > 0)
                    .then_some((uid, sess.pending_rebuy_amount))
            });
            if let Some((uid, amount)) = due_rebuy {
                if let Some(sess) = self.sessions.get_mut(&uid) {
                    sess.pending_rebuy_at_ms = None;
                    sess.pending_rebuy_amount = 0;
                }
                if state.seats.iter().flatten().any(|s| s.player_id == uid) {
                    return Some(QuickSeatRosterAction::RebuyOpponent {
                        user_id: uid,
                        amount,
                    });
                }
            }

            // Sit back in once brief BRB break finishes.
            let sit_back_uid = state.seats.iter().flatten().find_map(|s| {
                if !is_quick_seat_bot_id(s.player_id) || !s.sitting_out || s.stack == 0 {
                    return None;
                }
                let sess = self.sessions.get(&s.player_id)?;
                (sess.sit_out_hands_remaining == 0 && !sess.pending_leave).then_some(s.player_id)
            });
            if let Some(uid) = sit_back_uid {
                return Some(QuickSeatRosterAction::SetSitOut {
                    user_id: uid,
                    sitting_out: false,
                });
            }

            // Voluntary / bust-out departures (farewell fires 1.8s-3.2s BEFORE standing up).
            if let Some(ready_uid) = state.seats.iter().flatten().find_map(|s| {
                if !is_quick_seat_bot_id(s.player_id) {
                    return None;
                }
                let sess = self.sessions.get(&s.player_id)?;
                let leave_at = sess.leave_after_ms?;
                (cur_ms >= leave_at).then_some((s.player_id, s.display_name.clone()))
            }) {
                let (uid, name) = ready_uid;
                self.last_roster_change_at_ms = cur_ms;
                self.record_bot_departed(uid, &name);
                return Some(QuickSeatRosterAction::StandUpOpponent {
                    user_id: uid,
                    farewell_chat: None,
                });
            }

            if cur_ms >= self.last_roster_change_at_ms.saturating_add(10_000) {
                let leave_info = state.seats.iter().enumerate().find_map(|(idx, opt)| {
                    let s = opt.as_ref()?;
                    if !is_quick_seat_bot_id(s.player_id) {
                        return None;
                    }
                    let sess = self.sessions.get(&s.player_id)?;
                    (sess.pending_leave && sess.leave_after_ms.is_none()).then(|| {
                        (
                            idx as u8,
                            s.player_id,
                            s.display_name.clone(),
                            sess.pending_farewell.clone(),
                            sess.farewell_sent_at_ms.is_some(),
                        )
                    })
                });
                if let Some((seat, uid, name, farewell, already_said)) = leave_info {
                    if let (Some(txt), false) = (farewell, already_said) {
                        let leave_delay = 1_800 + u64::from(self.rng.next_u32() % 1_401);
                        if let Some(sess) = self.sessions.get_mut(&uid) {
                            sess.farewell_sent_at_ms = Some(cur_ms);
                            sess.leave_after_ms = Some(cur_ms.saturating_add(leave_delay));
                            sess.pending_farewell = None;
                        }
                        return Some(QuickSeatRosterAction::SayFarewell {
                            chat: PendingQuickSeatChat {
                                fire_at_ms: cur_ms,
                                seat,
                                user_id: uid,
                                display_name: name,
                                content: PendingQuickSeatChatContent::Text(txt),
                            },
                        });
                    }
                    self.last_roster_change_at_ms = cur_ms;
                    self.record_bot_departed(uid, &name);
                    return Some(QuickSeatRosterAction::StandUpOpponent {
                        user_id: uid,
                        farewell_chat: None,
                    });
                }
            }

            // Occasional brief "BRB" sit-out (1..=3 hands) when table has plenty of active players.
            let sitting_out_bots = state
                .seats
                .iter()
                .flatten()
                .filter(|s| is_quick_seat_bot_id(s.player_id) && s.sitting_out)
                .count();
            let active_players = state
                .seats
                .iter()
                .flatten()
                .filter(|s| !s.sitting_out && s.stack > 0)
                .count();
            let max_brb = if max_seats >= 9 { 2 } else { 1 };
            if sitting_out_bots < max_brb
                && active_players > floor_total
                && (self.rng.next_u32() % 100) < 4
            {
                let brb_uid = state.seats.iter().flatten().find_map(|s| {
                    (is_quick_seat_bot_id(s.player_id) && !s.sitting_out && s.stack > 0)
                        .then_some(s.player_id)
                });
                if let Some(uid) = brb_uid {
                    if let Some(sess) = self.sessions.get_mut(&uid) {
                        sess.sit_out_hands_remaining = 1 + (self.rng.next_u32() % 3) as u8;
                    }
                    return Some(QuickSeatRosterAction::SetSitOut {
                        user_id: uid,
                        sitting_out: true,
                    });
                }
            }

            // Optional UTG straddle toggle for loose-aggressive opponents (1 orbit).
            if state.config.allow_utg_straddle {
                let disable_uid = state.seats.iter().flatten().find_map(|s| {
                    if !is_quick_seat_bot_id(s.player_id) || !s.straddle_enabled {
                        return None;
                    }
                    let sess = self.sessions.get(&s.player_id)?;
                    (sess.straddle_hands_remaining == 0).then_some(s.player_id)
                });
                if let Some(uid) = disable_uid {
                    return Some(QuickSeatRosterAction::SetStraddle {
                        user_id: uid,
                        enabled: false,
                    });
                }
                let any_bot_straddling = state
                    .seats
                    .iter()
                    .flatten()
                    .any(|s| is_quick_seat_bot_id(s.player_id) && s.straddle_enabled);
                if !any_bot_straddling && (self.rng.next_u32() % 100) < 12 {
                    let lag_uid = state.seats.iter().flatten().find_map(|s| {
                        if !is_quick_seat_bot_id(s.player_id)
                            || s.sitting_out
                            || s.stack < state.config.big_blind * 50
                        {
                            return None;
                        }
                        let sess = self.sessions.get(&s.player_id)?;
                        (sess.persona.vpip >= 26).then_some(s.player_id)
                    });
                    if let Some(uid) = lag_uid {
                        if let Some(sess) = self.sessions.get_mut(&uid) {
                            sess.straddle_hands_remaining = (state.config.max_seats).max(3);
                        }
                        return Some(QuickSeatRosterAction::SetStraddle {
                            user_id: uid,
                            enabled: true,
                        });
                    }
                }
            }
        }

        // 2. Newcomer arrival (works mid-hand AND between hands!).
        // Keep at least 1 warm open seat most of the time so real players can drop straight in.
        let target_max_total = if (self.rng.next_u32() % 100) < 15 {
            max_seats
        } else {
            max_seats.saturating_sub(1)
        };
        let can_bot_join = !empty_seats.is_empty()
            && real_humans < 6
            && total_seated < target_max_total
            && self.empty_since_ms.is_none();
        if can_bot_join {
            let join_at = self.next_join_at_ms.get_or_insert_with(|| {
                let wait = if total_seated <= floor_total {
                    8_000 + u64::from(self.rng.next_u32() % 10_000)
                } else {
                    20_000 + u64::from(self.rng.next_u32() % 35_000)
                };
                cur_ms.saturating_add(wait)
            });
            if cur_ms >= *join_at && cur_ms >= self.last_roster_change_at_ms.saturating_add(10_000)
            {
                let next_wait = if total_seated < floor_total {
                    10_000 + u64::from(self.rng.next_u32() % 10_000)
                } else {
                    22_000 + u64::from(self.rng.next_u32() % 35_000)
                };
                self.next_join_at_ms = Some(cur_ms.saturating_add(next_wait));
                self.last_roster_change_at_ms = cur_ms;

                let seat = empty_seats[(self.rng.next_u32() as usize) % empty_seats.len()];
                let mut used_names: HashSet<String> = state
                    .seats
                    .iter()
                    .flatten()
                    .map(|s| s.display_name.trim().to_ascii_lowercase())
                    .collect();
                for n in &self.recently_departed_names {
                    used_names.insert(n.clone());
                }
                let used_avatars: HashSet<&'static str> =
                    self.sessions.values().map(|s| s.avatar_id).collect();
                let mut all_names: Vec<&'static str> = QUICK_SEAT_NAME_GROUPS
                    .iter()
                    .flat_map(|g| g.iter().copied())
                    .filter(|n| !used_names.contains(&n.to_ascii_lowercase()))
                    .collect();
                if all_names.is_empty() {
                    all_names = QUICK_SEAT_NAME_GROUPS
                        .iter()
                        .flat_map(|g| g.iter().copied())
                        .collect();
                }
                let picked_name =
                    all_names[(self.rng.next_u32() as usize) % all_names.len()].to_owned();
                let avail_avatars: Vec<&'static str> = NATURAL_QUICK_SEAT_AVATARS
                    .iter()
                    .copied()
                    .filter(|a| !used_avatars.contains(a))
                    .collect();
                let avatar_id = if avail_avatars.is_empty() {
                    NATURAL_QUICK_SEAT_AVATARS
                        [(self.rng.next_u32() as usize) % NATURAL_QUICK_SEAT_AVATARS.len()]
                } else {
                    avail_avatars[(self.rng.next_u32() as usize) % avail_avatars.len()]
                };
                let base_persona =
                    QUICK_SEAT_PERSONAS[(self.rng.next_u32() as usize) % QUICK_SEAT_PERSONAS.len()];
                let mut persona = jitter_persona(base_persona, &mut self.rng);
                persona.avatar_id = avatar_id;
                let buyin = NEWCOMER_BUYIN_CHOICES
                    [(self.rng.next_u32() as usize) % NEWCOMER_BUYIN_CHOICES.len()]
                .clamp(state.config.min_buyin, state.config.max_buyin);
                let user_id = allocate_quick_seat_opponent_id();
                self.personas.insert(user_id, persona);
                let has_social = state.seats.iter().flatten().any(|s| {
                    is_quick_seat_bot_id(s.player_id)
                        && self
                            .sessions
                            .get(&s.player_id)
                            .is_some_and(|x| x.chattiness == ChatChattiness::Social)
                });
                let chattiness = if has_social {
                    sample_chattiness(&mut self.rng)
                } else {
                    ChatChattiness::Social
                };
                let voice = sample_voice_style(&mut self.rng);
                self.sessions.insert(
                    user_id,
                    OpponentSessionState {
                        persona,
                        avatar_id,
                        chattiness,
                        voice,
                        hands_played: 0,
                        target_hands: 8 + (self.rng.next_u32() % 19),
                        sit_out_hands_remaining: 0,
                        tilt_hands_remaining: 0,
                        straddle_hands_remaining: 0,
                        pending_rebuy_at_ms: None,
                        pending_rebuy_amount: 0,
                        pending_leave: false,
                        pending_farewell: None,
                        farewell_sent_at_ms: None,
                        leave_after_ms: None,
                    },
                );
                self.allocated_ids.push(user_id);

                let greeting_chat = if chattiness == ChatChattiness::Social
                    && (self.rng.next_u32() % 100) < 20
                    && self.pending_chat.is_none()
                    && cur_ms >= self.last_unprompted_text_at_ms.saturating_add(45_000)
                {
                    self.pick_fresh_phrase(&["hey all", "gl everyone", "hey, gl"])
                        .map(|txt| {
                            let content = PendingQuickSeatChatContent::Text(txt.to_owned());
                            let delay_ms = self.human_chat_delay_ms(&content, 3_000, 3_001);
                            self.last_unprompted_text_at_ms = cur_ms.saturating_add(delay_ms);
                            PendingQuickSeatChat {
                                fire_at_ms: cur_ms.saturating_add(delay_ms),
                                seat,
                                user_id,
                                display_name: picked_name.clone(),
                                content,
                            }
                        })
                } else {
                    None
                };

                return Some(QuickSeatRosterAction::SeatNewcomer {
                    user_id,
                    display_name: picked_name,
                    avatar_id,
                    seat,
                    buyin,
                    greeting_chat,
                });
            }
        }
        None
    }

    /// Takes a scheduled bluff-show if `cur_ms` has reached its fire timestamp.
    pub fn take_due_bluff_show(&mut self, cur_ms: u64) -> Option<(UserId, CoreShowMask)> {
        let (fire_at, uid, mask) = self.pending_bluff_show?;
        if cur_ms >= fire_at {
            self.pending_bluff_show = None;
            Some((uid, mask))
        } else {
            None
        }
    }

    /// Takes a scheduled natural chat line if `cur_ms` has reached its fire timestamp.
    pub fn take_due_chat(&mut self, cur_ms: u64) -> Option<PendingQuickSeatChat> {
        let fire_at = self.pending_chat.as_ref()?.fire_at_ms;
        if cur_ms >= fire_at {
            let msg = self.pending_chat.take();
            self.last_bot_chat_at_ms = cur_ms;
            msg
        } else {
            None
        }
    }

    /// Chooses a guaranteed-legal [`BetAction`] directly against `poker_core::TableState`.
    pub fn decide_bet_action(&mut self, state: &TableState, seat_idx: u8) -> Option<BetAction> {
        let hand = state.hand.as_ref()?;
        if hand.acting_seat != Some(seat_idx) {
            return None;
        }
        self.sync_hand_tracking(hand.hand_id.0);
        let seat = state.seats.get(seat_idx as usize)?.as_ref()?;
        if seat.folded || seat.all_in {
            return None;
        }
        let persona = self
            .personas
            .get(&seat.player_id)
            .copied()
            .unwrap_or(QUICK_SEAT_PERSONAS[0]);

        let to_call = hand.current_bet.saturating_sub(seat.street_bet);
        let pot_total: u64 = hand.pots.iter().map(|p| p.amount).sum::<u64>()
            + hand.dead_pot
            + state
                .seats
                .iter()
                .flatten()
                .map(|s| s.street_bet)
                .sum::<u64>();

        let active_variant = state.active_variant();
        let (made_strength, draw_bonus) =
            evaluate_hand_strength_parts(&seat.hole_cards, &hand.board_a, active_variant);
        let strength = i32::from(made_strength.saturating_add(draw_bonus).min(99));
        let roll = (self.rng.next_u32() % 100) as i32;
        let is_preflop = hand.board_a.is_empty();
        let bb = state.config.big_blind.max(1);
        let chip_unit = state.config.chip_unit();
        let sess_tilt = self
            .sessions
            .get(&seat.player_id)
            .is_some_and(|s| s.tilt_hands_remaining > 0);
        let deep_adj: i32 = if seat.stack >= bb.saturating_mul(180) {
            4
        } else {
            0
        };
        let tilt_vpip: i32 = if sess_tilt { 6 } else { 0 };
        let tilt_bluff: i32 = if sess_tilt { 5 } else { 0 };
        let hero_agg_count = self.hero_recent_aggression.iter().filter(|&&x| x).count();
        let hero_agg_adj: i32 = if hero_agg_count >= 4 { -5 } else { 0 };
        let active_seated = state
            .seats
            .iter()
            .flatten()
            .filter(|s| !s.sitting_out)
            .count();
        let hu_adj: i32 = if active_seated <= 2 { 10 } else { 0 };
        let vpip_adj: i32 = i32::from(persona.vpip) - 24 + tilt_vpip + deep_adj;
        let pos_adj: i32 = if is_preflop {
            preflop_position_adj(state, seat_idx)
        } else {
            0
        };
        let texture = analyze_board_texture(&hand.board_a);
        let flush_blocker = has_flush_blocker(&seat.hole_cards, &hand.board_a);
        let is_bluff_committed = self.bluff_committed_seats.contains(&seat_idx);
        let is_trapping = self.trapped_seats.contains(&seat_idx);
        let is_pfa = self.preflop_aggressor == Some(seat_idx);

        // Compute legal raise/bet bounds.
        let max_stack_target = seat.street_bet.saturating_add(seat.stack);
        let max_allowed_target = match active_variant {
            Variant::Nlh | Variant::Roe => max_stack_target,
            Variant::Plo4 | Variant::Plo5 => {
                plo_max_street_bet(hand.current_bet, seat.street_bet, pot_total)
                    .min(max_stack_target)
            }
        };
        let min_raise_to = hand
            .current_bet
            .saturating_add(hand.min_raise_increment)
            .min(max_allowed_target);
        let has_opponent_with_chips = state.seats.iter().enumerate().any(|(idx, slot)| {
            idx != seat_idx as usize
                && slot
                    .as_ref()
                    .is_some_and(|s| s.in_hand && !s.folded && !s.all_in && s.stack > 0)
        });

        if to_call == 0 {
            if seat.stack == 0 || !has_opponent_with_chips {
                return Some(BetAction::Check);
            }
            let agg_threshold = i32::from(persona.aggression);
            let bluff_pct = i32::from(persona.bluff_pct) + tilt_bluff;

            if hand.current_bet == 0 {
                // Slow-play / trap occasionally on dry flops with monsters.
                if hand.board_a.len() == 3 && texture.is_dry && made_strength >= 82 && roll < 22 {
                    self.trapped_seats.insert(seat_idx);
                    return Some(BetAction::Check);
                }

                let spring_trap = is_trapping && made_strength >= 78;
                let value_bet =
                    spring_trap || strength >= 66 || (strength >= 55 && roll < agg_threshold);
                let flop_cbet = hand.board_a.len() == 3
                    && is_pfa
                    && roll < (if texture.is_dry { 66 } else { 44 }) + (agg_threshold - 50) / 3;
                let turn_barrel = hand.board_a.len() == 4
                    && ((draw_bonus >= 12 && roll < agg_threshold / 2 + bluff_pct + 12)
                        || (is_bluff_committed
                            && (texture.high_card_turn_river
                                || texture.has_flush_complete
                                || made_strength <= 30)
                            && roll < bluff_pct + 16)
                        || (pot_total <= bb.saturating_mul(8) && roll < bluff_pct + 8));
                let river_bluff = hand.board_a.len() == 5
                    && made_strength <= 30
                    && (is_bluff_committed
                        || flush_blocker
                        || texture.has_flush_complete
                        || texture.high_card_turn_river)
                    && roll < bluff_pct + if is_bluff_committed { 16 } else { 6 };
                let semi_bluff = draw_bonus >= 15 && roll < agg_threshold / 2 + bluff_pct;
                let pure_bluff = made_strength <= 30 && roll < bluff_pct;

                if !(value_bet
                    || flop_cbet
                    || turn_barrel
                    || river_bluff
                    || semi_bluff
                    || pure_bluff)
                {
                    return Some(BetAction::Check);
                }

                let max_bet = match active_variant {
                    Variant::Nlh | Variant::Roe => seat.stack,
                    Variant::Plo4 | Variant::Plo5 => {
                        plo_max_street_bet(0, seat.street_bet, pot_total).min(seat.stack)
                    }
                };
                if max_bet == 0 {
                    return Some(BetAction::Check);
                }
                let min_bet = bb.min(max_bet);
                // Polarized sizing: bluffs & river bets mirror value sizing so sizes aren't a tell.
                let frac_pct = if spring_trap {
                    78
                } else if hand.board_a.len() == 5 && (river_bluff || strength >= 80) {
                    if roll % 3 == 0 {
                        92
                    } else {
                        68
                    }
                } else if hand.board_a.len() == 3 && texture.is_dry && !value_bet {
                    38
                } else if strength >= 80 || (turn_barrel && roll % 2 == 0) {
                    70
                } else if strength >= 66 || semi_bluff || river_bluff {
                    58
                } else {
                    44
                };
                let sized = round_bot_chip_amount(
                    (pot_total.saturating_mul(frac_pct)) / 100,
                    chip_unit,
                    min_bet,
                    max_bet,
                );
                if made_strength <= 32 {
                    self.bluff_committed_seats.insert(seat_idx);
                    self.last_aggressor_was_bluff = Some((seat_idx, seat.player_id));
                    self.last_aggressor_was_monster = None;
                } else {
                    if made_strength >= 82 {
                        self.last_aggressor_was_monster = Some((seat_idx, seat.player_id));
                    } else if self
                        .last_aggressor_was_monster
                        .is_some_and(|(s, _)| s == seat_idx)
                    {
                        self.last_aggressor_was_monster = None;
                    }
                    if self
                        .last_aggressor_was_bluff
                        .is_some_and(|(s, _)| s == seat_idx)
                    {
                        self.last_aggressor_was_bluff = None;
                    }
                }
                return Some(BetAction::Bet(sized));
            }

            // Big blind / straddle option: current_bet > 0, so opening aggression must use RaiseTo.
            if seat.acted_on_full_raise || max_allowed_target <= hand.current_bet {
                return Some(BetAction::Check);
            }
            let want_iso = strength >= 78 - hu_adj / 2
                || (strength >= 68 - hu_adj / 2 && roll < agg_threshold);
            if want_iso {
                let raise_target = hand
                    .current_bet
                    .saturating_mul(3)
                    .clamp(min_raise_to, max_allowed_target);
                if raise_target > hand.current_bet && raise_target <= max_allowed_target {
                    if is_preflop {
                        self.preflop_aggressor = Some(seat_idx);
                    }
                    return Some(BetAction::RaiseTo(raise_target));
                }
            }
            return Some(BetAction::Check);
        }

        // Facing a bet or raise (`to_call > 0`).
        let can_raise = has_opponent_with_chips
            && !seat.acted_on_full_raise
            && seat.stack > to_call
            && max_allowed_target > hand.current_bet;
        let bluff_pct = i32::from(persona.bluff_pct) + tilt_bluff;

        if is_preflop {
            let bet_x10 = hand.current_bet.saturating_mul(10) / bb;

            // Tier 1: Unopened / limped pot (<= 1.2 BB).
            if bet_x10 <= 12 {
                let open_floor = (61 - vpip_adj / 2 - hu_adj + pos_adj).clamp(38, 74);
                if strength >= open_floor {
                    if can_raise && (strength >= 72 || roll < i32::from(persona.aggression) + 35) {
                        let open_to = round_bot_chip_amount(
                            if roll % 2 == 0 {
                                bb.saturating_mul(3)
                            } else {
                                bb.saturating_mul(5) / 2
                            },
                            chip_unit,
                            min_raise_to,
                            max_allowed_target,
                        );
                        if open_to > hand.current_bet && open_to <= max_allowed_target {
                            self.preflop_aggressor = Some(seat_idx);
                            return Some(BetAction::RaiseTo(open_to));
                        }
                    }
                    return Some(BetAction::Call);
                }
                if to_call <= bb / 2 && strength >= open_floor - 10 {
                    return Some(BetAction::Call);
                }
                return Some(BetAction::Fold);
            }

            // Tier 2: Facing an open raise (1.2 BB ..= 4.5 BB).
            if bet_x10 <= 45 {
                let light_3bet_bluff = persona.aggression >= 48
                    && ((54..=66).contains(&strength) || is_ace_suited_blocker(&seat.hole_cards))
                    && roll < bluff_pct + 4;
                let want_3bet = can_raise
                    && (strength >= 88
                        || (strength >= 82 - hu_adj / 2 && roll < i32::from(persona.aggression))
                        || light_3bet_bluff);
                if want_3bet {
                    let desired = hand
                        .current_bet
                        .saturating_mul(3)
                        .clamp(min_raise_to, max_allowed_target);
                    if desired > hand.current_bet && desired <= max_allowed_target {
                        self.preflop_aggressor = Some(seat_idx);
                        if light_3bet_bluff && strength < 72 {
                            self.bluff_committed_seats.insert(seat_idx);
                        }
                        return Some(BetAction::RaiseTo(desired));
                    }
                }
                let size_pen = if bet_x10 >= 35 { 4 } else { 0 };
                let bb_disc = if seat.street_bet >= bb { 5 } else { 0 };
                let call_floor =
                    (65 - (vpip_adj * 2 / 3) - hu_adj + size_pen - bb_disc).clamp(48, 76);
                return if strength >= call_floor {
                    Some(BetAction::Call)
                } else {
                    Some(BetAction::Fold)
                };
            }

            // Tier 3: Facing a 3-bet (4.5 BB ..= 13.5 BB).
            if bet_x10 <= 135 {
                let light_4bet_bluff = persona.aggression >= 56
                    && is_ace_suited_blocker(&seat.hole_cards)
                    && roll < bluff_pct / 3;
                let want_4bet = can_raise
                    && (strength >= 94
                        || (strength >= 89 && roll < i32::from(persona.aggression))
                        || light_4bet_bluff);
                if want_4bet {
                    let raw = hand.current_bet.saturating_mul(5) / 2;
                    let desired = if !active_variant.is_omaha()
                        && raw >= max_allowed_target.saturating_mul(6) / 10
                    {
                        max_allowed_target
                    } else {
                        round_bot_chip_amount(raw, chip_unit, min_raise_to, max_allowed_target)
                    };
                    if desired > hand.current_bet && desired <= max_allowed_target {
                        self.preflop_aggressor = Some(seat_idx);
                        return Some(BetAction::RaiseTo(desired));
                    }
                }
                let size_pen = if bet_x10 >= 100 { 4 } else { 0 };
                let call_floor = (80 - (vpip_adj / 3) - (hu_adj / 2) + size_pen).clamp(70, 86);
                let pot_committed =
                    seat.street_bet >= (hand.current_bet.saturating_mul(2) / 3) && strength >= 68;
                return if strength >= call_floor || pot_committed {
                    Some(BetAction::Call)
                } else {
                    Some(BetAction::Fold)
                };
            }

            // Tier 4: Facing a 4-bet / jam (> 13.5 BB).
            let want_5bet = can_raise
                && (strength >= 97 || (strength >= 94 && roll < i32::from(persona.aggression)));
            if want_5bet && max_allowed_target > hand.current_bet {
                self.preflop_aggressor = Some(seat_idx);
                return Some(BetAction::RaiseTo(max_allowed_target));
            }
            let jam_floor = if to_call <= seat.stack / 3 {
                86
            } else {
                90 - (hu_adj / 4)
            };
            return if strength >= jam_floor {
                Some(BetAction::Call)
            } else {
                Some(BetAction::Fold)
            };
        }

        // Postflop facing a bet or raise.
        let pot_before_bet = pot_total.saturating_sub(to_call).max(1);
        let bet_pct_pot = (to_call.saturating_mul(100) / pot_before_bet).min(250) as i32;
        let pot_odds_pct =
            ((to_call.saturating_mul(100)) / (pot_total.saturating_add(to_call)).max(1)) as i32;
        let facing_raise = seat.street_bet > 0;
        let street_pen = match hand.board_a.len() {
            3 => 0,
            4 => 5,
            _ => 9,
        };
        let raise_pen = if facing_raise { 14 } else { 0 };
        let size_pen = if bet_pct_pot >= 120 {
            10
        } else if bet_pct_pot >= 75 {
            5
        } else if bet_pct_pot <= 35 {
            -5
        } else {
            0
        };
        let persona_adj = (i32::from(persona.vpip) - 25) / 3;

        let trap_raise = is_trapping && made_strength >= 80;
        let check_raise_semi_bluff =
            !facing_raise && hand.board_a.len() <= 4 && draw_bonus >= 15 && roll < bluff_pct + 8;
        let check_raise_pure_bluff = !facing_raise
            && hand.board_a.len() == 3
            && texture.is_dry
            && bet_pct_pot <= 45
            && roll < bluff_pct / 2;
        let river_bluff_raise = !facing_raise
            && hand.board_a.len() == 5
            && made_strength <= 28
            && flush_blocker
            && bet_pct_pot <= 60
            && roll < bluff_pct / 3;

        let want_raise = can_raise
            && (trap_raise
                || if !facing_raise {
                    strength >= 82
                        || (strength >= 74 && roll < i32::from(persona.aggression) / 2)
                        || check_raise_semi_bluff
                        || check_raise_pure_bluff
                        || river_bluff_raise
                } else {
                    strength >= 91
                        || (strength >= 86
                            && hand.board_a.len() < 5
                            && roll < i32::from(persona.aggression))
                });

        if want_raise {
            let raw_desired = if strength >= 90 || river_bluff_raise {
                pot_total.saturating_add(hand.current_bet)
            } else {
                hand.current_bet.saturating_mul(5) / 2
            };
            let desired =
                round_bot_chip_amount(raw_desired, chip_unit, min_raise_to, max_allowed_target);
            if desired > hand.current_bet && desired <= max_allowed_target {
                if made_strength <= 32 {
                    self.bluff_committed_seats.insert(seat_idx);
                    self.last_aggressor_was_bluff = Some((seat_idx, seat.player_id));
                } else if self
                    .last_aggressor_was_bluff
                    .is_some_and(|(s, _)| s == seat_idx)
                {
                    self.last_aggressor_was_bluff = None;
                }
                return Some(BetAction::RaiseTo(desired));
            }
        }

        // Occasional float vs small flop c-bet to stab turn if checked to.
        let float_call = !facing_raise
            && hand.board_a.len() == 3
            && bet_pct_pot <= 42
            && made_strength >= 22
            && roll < bluff_pct + 10;
        if float_call {
            self.bluff_committed_seats.insert(seat_idx);
            return Some(BetAction::Call);
        }

        let call_floor = (34 + (pot_odds_pct * 7 / 10) + street_pen + raise_pen + size_pen
            - persona_adj
            + hero_agg_adj)
            .clamp(34, 86);
        if strength >= call_floor {
            Some(BetAction::Call)
        } else {
            Some(BetAction::Fold)
        }
    }
}

/// Evaluates a hole + board hand into a rough `0..=100` strength score.
#[cfg(test)]
fn evaluate_hand_strength(hole: &[Card], board: &[Card], variant: Variant) -> u8 {
    let (made, draw) = evaluate_hand_strength_parts(hole, board, variant);
    made.saturating_add(draw).min(99)
}

/// Evaluates `(made_score, draw_bonus)` for a hole + board hand.
fn evaluate_hand_strength_parts(hole: &[Card], board: &[Card], variant: Variant) -> (u8, u8) {
    if board.is_empty() {
        return (evaluate_preflop_strength(hole), 0);
    }

    let made_score = match variant {
        Variant::Plo5 if hole.len() == 5 && board.len() == 5 => eval_plo5(
            [hole[0], hole[1], hole[2], hole[3], hole[4]],
            [board[0], board[1], board[2], board[3], board[4]],
        )
        .map(|h| plo4_category_score(h.rank.category()))
        .unwrap_or(18),
        Variant::Plo4 | Variant::Plo5 if hole.len() == 4 && board.len() == 5 => eval_plo4(
            [hole[0], hole[1], hole[2], hole[3]],
            [board[0], board[1], board[2], board[3], board[4]],
        )
        .map(|h| plo4_category_score(h.rank.category()))
        .unwrap_or(18),
        Variant::Plo4 | Variant::Plo5 if hole.len() >= 4 && board.len() >= 3 => {
            best_plo_partial_score(hole, board)
        }
        _ if hole.len() == 2 && board.len() >= 3 => {
            evaluate_nlh_postflop([hole[0], hole[1]], board)
        }
        _ => 30,
    };

    let draw_bonus = if board.len() < 5 {
        estimate_draw_bonus(hole, board, variant)
    } else {
        0
    };
    (made_score, draw_bonus)
}

fn evaluate_preflop_strength(hole: &[Card]) -> u8 {
    if hole.len() == 2 {
        let r0 = hole[0].rank() as u8;
        let r1 = hole[1].rank() as u8;
        let hi = r0.max(r1);
        let lo = r0.min(r1);
        let suited = hole[0].suit() == hole[1].suit();
        if hi == lo {
            return match hi {
                12 => 99, // AA
                11 => 97, // KK
                10 => 94, // QQ
                9 => 90,  // JJ
                8 => 85,  // TT
                7 => 79,  // 99
                6 => 74,  // 88
                5 => 69,  // 77
                4 => 64,  // 66
                3 => 60,  // 55
                2 => 56,  // 44
                1 => 53,  // 33
                _ => 50,  // 22
            };
        }
        let gap = hi - lo;
        let high_val: i32 = match hi {
            12 => 49,
            11 => 40,
            10 => 34,
            9 => 30,
            8 => 27,
            r => 10 + i32::from(r) * 2,
        };
        let low_val: i32 = match lo {
            11 => 27,
            10 => 21,
            9 => 18,
            8 => 15,
            7 => 12,
            6 => 10,
            5 => 8,
            4 => 6,
            3 => 5,
            2 => 3,
            1 => 2,
            _ => 0,
        };
        let suited_bonus: i32 = if suited { 10 } else { 0 };
        let conn_adj: i32 = if gap == 1 && lo >= 8 {
            8
        } else if gap == 1 && lo >= 4 {
            12
        } else if gap == 1 {
            8
        } else if gap == 2 && lo >= 5 {
            6
        } else if gap == 2 {
            3
        } else if gap == 3 && lo >= 8 {
            2
        } else if gap == 3 && lo >= 5 {
            -2
        } else if gap == 3 {
            -6
        } else if gap == 4 && lo >= 8 {
            -4
        } else if gap == 4 {
            -9
        } else {
            -14
        };
        let wheel_bonus: i32 = if hi == 12 && lo <= 3 { 5 } else { 0 };
        let broadway_bonus: i32 = if lo >= 8 { 3 } else { 0 };
        let total = high_val + low_val + suited_bonus + conn_adj + wheel_bonus + broadway_bonus;
        return total.clamp(5, 94) as u8;
    }

    if hole.len() == 4 || hole.len() == 5 {
        let mut rank_counts = [0u8; 13];
        let mut suit_counts = [0u8; 4];
        let mut suit_has_ace = [false; 4];
        for c in hole {
            let r = c.rank() as usize;
            let s = c.suit() as usize;
            rank_counts[r] += 1;
            suit_counts[s] += 1;
            if r == 12 {
                suit_has_ace[s] = true;
            }
        }

        let mut score: i32 = 16;
        if rank_counts.iter().any(|&cnt| cnt >= 3) {
            score -= 12;
        }
        for (r, &cnt) in rank_counts.iter().enumerate() {
            if cnt == 2 {
                score += match r {
                    12 => 28,
                    11 => 24,
                    10 => 20,
                    8..=9 => 15,
                    4..=7 => 9,
                    _ => 4,
                };
            }
        }

        let mut distinct: Vec<u8> = rank_counts
            .iter()
            .enumerate()
            .filter_map(|(r, &cnt)| (cnt > 0).then_some(r as u8))
            .collect();
        distinct.sort_unstable();

        let mut high_bonus = 0;
        let mut mid_bonus = 0;
        for &r in &distinct {
            if r >= 10 {
                high_bonus += 5;
            } else if r >= 8 {
                mid_bonus += 3;
            }
        }
        score += high_bonus.min(15) + mid_bonus.min(6);

        let steps = distinct
            .windows(2)
            .filter(|w| w[1].saturating_sub(w[0]) <= 2)
            .count();
        let spread = distinct
            .last()
            .zip(distinct.first())
            .map_or(0, |(hi, lo)| hi - lo);
        if steps >= 3 && spread <= 4 {
            score += 18;
        } else if steps >= 2 {
            score += 10;
        } else if steps >= 1 {
            score += 4;
        }
        if spread > 8 && distinct.len() >= 4 {
            score -= 5;
        }

        let suited_pairs: Vec<usize> = suit_counts
            .iter()
            .enumerate()
            .filter_map(|(s, &cnt)| (cnt == 2).then_some(s))
            .collect();
        if suited_pairs.len() == 2 {
            score += 16;
            if suited_pairs.iter().any(|&s| suit_has_ace[s]) {
                score += 4;
            }
        } else if suited_pairs.len() == 1 {
            score += 7;
            if suit_has_ace[suited_pairs[0]] {
                score += 2;
            }
        }
        if suit_counts.iter().any(|&cnt| cnt >= 3) {
            score -= 6;
        }
        return score.clamp(10, 96) as u8;
    }

    40
}

fn evaluate_nlh_postflop(hole: [Card; 2], board: &[Card]) -> u8 {
    let Ok(hand) = eval_nlh_7(hole, board) else {
        return 22;
    };

    let mut board_ranks: Vec<u8> = board.iter().map(|c| c.rank() as u8).collect();
    board_ranks.sort_unstable_by(|a, b| b.cmp(a));
    let top_board = board_ranks[0];
    let second_board = board_ranks.get(1).copied().unwrap_or(0);

    let mut board_counts = [0u8; 13];
    for &r in &board_ranks {
        board_counts[r as usize] += 1;
    }
    let board_pairs_count = board_counts.iter().filter(|&&cnt| cnt >= 2).count();
    let board_has_pair = board_pairs_count >= 1;
    let board_has_trips = board_counts.iter().any(|&cnt| cnt >= 3);

    let h0 = hole[0].rank() as u8;
    let h1 = hole[1].rank() as u8;
    let h_hi = h0.max(h1);
    let h_lo = h0.min(h1);

    match hand.rank.category() {
        HandCategory::HighCard => {
            if h_hi == 12 && h_lo >= 8 {
                26
            } else {
                18
            }
        }
        HandCategory::OnePair => {
            if h0 == h1 {
                if h0 > top_board {
                    if h0 >= 10 {
                        77
                    } else {
                        74
                    }
                } else if h0 > second_board {
                    54
                } else {
                    38
                }
            } else if board_counts[h0 as usize] >= 1 || board_counts[h1 as usize] >= 1 {
                let (paired_rank, kicker) = if board_counts[h0 as usize] >= 1
                    && (board_counts[h1 as usize] == 0 || h0 >= h1)
                {
                    (h0, h1)
                } else {
                    (h1, h0)
                };
                if paired_rank == top_board {
                    if kicker >= 9 {
                        69
                    } else if kicker >= 6 {
                        63
                    } else {
                        57
                    }
                } else if paired_rank >= second_board {
                    48
                } else {
                    36
                }
            } else if h_hi == 12 {
                24
            } else {
                20
            }
        }
        HandCategory::TwoPair => {
            if board_pairs_count >= 2 {
                if h_hi == 12 {
                    30
                } else {
                    24
                }
            } else if board_has_pair {
                if h0 == h1 && h0 > top_board {
                    72
                } else if (board_counts[h0 as usize] == 1 && h0 == top_board)
                    || (board_counts[h1 as usize] == 1 && h1 == top_board)
                {
                    66
                } else if h0 == h1 && h0 > second_board {
                    56
                } else {
                    48
                }
            } else if h_hi == top_board {
                82
            } else {
                78
            }
        }
        HandCategory::ThreeOfAKind => {
            if board_has_trips {
                if h_hi >= 11 {
                    38
                } else {
                    26
                }
            } else if h0 == h1 {
                86
            } else if h_hi >= 10 || h_lo >= 10 {
                81
            } else {
                77
            }
        }
        HandCategory::Straight => 88,
        HandCategory::Flush => 91,
        HandCategory::FullHouse => 96,
        HandCategory::FourOfAKind => 98,
        HandCategory::StraightFlush => 99,
    }
}

fn best_plo_partial_score(hole: &[Card], board: &[Card]) -> u8 {
    let mut best = 18u8;
    for i in 0..hole.len() {
        for j in (i + 1)..hole.len() {
            for a in 0..board.len() {
                for b in (a + 1)..board.len() {
                    for c in (b + 1)..board.len() {
                        let r = eval_5([hole[i], hole[j], board[a], board[b], board[c]]);
                        let s = plo4_category_score(r.category());
                        if s > best {
                            best = s;
                        }
                    }
                }
            }
        }
    }
    best
}

const fn plo4_category_score(cat: HandCategory) -> u8 {
    match cat {
        HandCategory::HighCard => 18,
        HandCategory::OnePair => 38,
        HandCategory::TwoPair => 64,
        HandCategory::ThreeOfAKind => 78,
        HandCategory::Straight => 86,
        HandCategory::Flush => 90,
        HandCategory::FullHouse => 95,
        HandCategory::FourOfAKind => 98,
        HandCategory::StraightFlush => 99,
    }
}

fn estimate_draw_bonus(hole: &[Card], board: &[Card], variant: Variant) -> u8 {
    if board.len() >= 5 {
        return 0;
    }
    let is_flop = board.len() == 3;

    let mut hole_suits = [0u8; 4];
    let mut board_suits = [0u8; 4];
    for c in hole {
        hole_suits[c.suit() as usize] += 1;
    }
    for c in board {
        board_suits[c.suit() as usize] += 1;
    }

    let mut flush_bonus = 0u8;
    for s in 0..4 {
        if variant.is_omaha() {
            if hole_suits[s] >= 2 && board_suits[s] == 2 {
                flush_bonus = flush_bonus.max(if is_flop { 24 } else { 14 });
            }
        } else if hole_suits[s] == 2 && board_suits[s] == 2 {
            flush_bonus = flush_bonus.max(if is_flop { 25 } else { 15 });
        } else if hole_suits[s] == 1 && board_suits[s] == 3 {
            let max_hole_rank = hole
                .iter()
                .filter(|c| c.suit() as usize == s)
                .map(|c| c.rank() as u8)
                .max()
                .unwrap_or(0);
            let bonus = if max_hole_rank >= 9 {
                if is_flop {
                    18
                } else {
                    10
                }
            } else if is_flop {
                10
            } else {
                6
            };
            flush_bonus = flush_bonus.max(bonus);
        }
    }

    // Shift ranks up by 1 so Ace can sit at bit 0 (wheel) and bit 13 (high).
    let mut board_bits = 0u16;
    let mut all_bits = 0u16;
    for c in board {
        let r = c.rank() as u8;
        board_bits |= 1u16 << (r + 1);
        if r == 12 {
            board_bits |= 1u16;
        }
    }
    all_bits |= board_bits;
    for c in hole {
        let r = c.rank() as u8;
        all_bits |= 1u16 << (r + 1);
        if r == 12 {
            all_bits |= 1u16;
        }
    }

    let mut straight_bonus = 0u8;
    for low in 0..=9 {
        let mask = 0b11111u16 << low;
        if (all_bits & mask).count_ones() == 4 && (board_bits & mask).count_ones() < 4 {
            straight_bonus = if is_flop { 18 } else { 11 };
            break;
        }
    }

    let cap = if is_flop { 32 } else { 20 };
    flush_bonus.saturating_add(straight_bonus).min(cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use poker_core::{apply, EngineCommand, TableConfig, TableId};

    #[test]
    fn quick_seat_name_sampler_is_diverse_unique_and_natural() {
        let mut all_names = std::collections::HashSet::new();
        for group in QUICK_SEAT_NAME_GROUPS {
            for &name in *group {
                assert!(!name.trim().is_empty());
                let lower = name.to_ascii_lowercase();
                assert!(!lower.contains("ai"), "unexpected 'ai' in {name}");
                assert!(!lower.contains("bot"), "unexpected 'bot' in {name}");
                assert!(
                    !lower.contains("practice"),
                    "unexpected 'practice' in {name}"
                );
                assert!(
                    all_names.insert(lower),
                    "duplicate name across groups: {name}"
                );
            }
        }

        let group_of = |name: &str| {
            QUICK_SEAT_NAME_GROUPS
                .iter()
                .position(|g| g.contains(&name))
                .expect("sampled name must come from QUICK_SEAT_NAME_GROUPS")
        };

        let sample_a = sample_table_opponents(5, "Vikram", [1u8; 32]);
        let sample_b = sample_table_opponents(5, "vikram", [2u8; 32]);

        for sample in [&sample_a, &sample_b] {
            assert_eq!(sample.len(), 5);
            let mut ids = std::collections::HashSet::new();
            let mut names = std::collections::HashSet::new();
            let mut groups = std::collections::HashSet::new();
            for &(persona, name) in sample {
                assert!(ids.insert(persona.user_id()));
                assert!(names.insert(name));
                assert_ne!(name.to_ascii_lowercase(), "vikram");
                assert!(groups.insert(group_of(name)));
            }
        }

        let names_a: Vec<&str> = sample_a.iter().map(|&(_, n)| n).collect();
        let names_b: Vec<&str> = sample_b.iter().map(|&(_, n)| n).collect();
        assert_ne!(names_a, names_b);

        let hu = sample_table_opponents(1, "Kenji", [3u8; 32]);
        assert_eq!(hu.len(), 1);
        assert_ne!(hu[0].1.to_ascii_lowercase(), "kenji");

        let full_ring = sample_table_opponents(8, "Vikram", [4u8; 32]);
        assert_eq!(full_ring.len(), 8);
        let mut fr_ids = std::collections::HashSet::new();
        let mut fr_names = std::collections::HashSet::new();
        let mut fr_groups = std::collections::HashSet::new();
        for &(persona, name) in &full_ring {
            assert!(fr_ids.insert(persona.user_id()));
            assert!(fr_names.insert(name));
            assert_ne!(name.to_ascii_lowercase(), "vikram");
            assert!(fr_groups.insert(group_of(name)));
        }
    }

    #[test]
    fn quick_seat_personas_use_natural_names_and_disjoint_ids() {
        for p in QUICK_SEAT_PERSONAS {
            let lower = p.display_name.to_ascii_lowercase();
            assert!(!lower.contains("ai"));
            assert!(!lower.contains("bot"));
            assert!(!lower.contains("practice"));
            assert_ne!(p.avatar_id, "gto_bot");
            assert!(is_quick_seat_bot_id(p.user_id()));
        }
    }

    #[test]
    fn quick_seat_bot_plays_legal_nlh_and_plo4_hands() {
        for variant in [Variant::Nlh, Variant::Plo4, Variant::Plo5] {
            let cfg = TableConfig {
                variant,
                max_seats: 6,
                small_blind: 10,
                big_blind: 20,
                ante: 0,
                big_blind_ante: false,
                min_buyin: 400,
                max_buyin: 4_000,
                action_clock_ms: Some(20_000),
                timebank_initial_ms: 15_000,
                timebank_max_chips: 3,
                timebank_replenish_hands: 10,
                disconnect_grace_ms: 10_000,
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
            let mut state = TableState::new(TableId(999), None, cfg).unwrap();
            let mut bots = QuickSeatBotController::new([7u8; 32], &QUICK_SEAT_PERSONAS[..5], 2_000);

            for (idx, p) in QUICK_SEAT_PERSONAS.iter().take(5).enumerate() {
                apply(
                    &mut state,
                    EngineCommand::SeatPlayer {
                        player_id: p.user_id(),
                        display_name: p.display_name.to_owned(),
                        seat: idx as u8,
                        buyin: 2_000,
                        now_ms: 1_000,
                    },
                )
                .unwrap();
            }

            for hand_i in 0..5u8 {
                let seed = [hand_i.wrapping_add(11); 32];
                apply(
                    &mut state,
                    EngineCommand::StartHand {
                        rng_seed: seed,
                        force_bomb_pot: false,
                        now_ms: 2_000 + u64::from(hand_i) * 10_000,
                    },
                )
                .unwrap();

                let mut steps = 0;
                while let Some(hand) = state.hand.as_ref() {
                    steps += 1;
                    assert!(steps < 200, "hand stalled in {:?}", variant);
                    if let Some(rit) = hand.rit_offer.as_ref() {
                        let uids: Vec<UserId> = rit
                            .contenders
                            .iter()
                            .filter_map(|&s_idx| {
                                state
                                    .seats
                                    .get(s_idx as usize)?
                                    .as_ref()
                                    .map(|s| s.player_id)
                            })
                            .collect();
                        for uid in uids {
                            let accept = bots.decide_rit(uid);
                            let _ = apply(
                                &mut state,
                                EngineCommand::RespondRunItTwice {
                                    player_id: uid,
                                    accept,
                                    now_ms: 3_000,
                                },
                            );
                        }
                        continue;
                    }
                    let Some(seat_idx) = hand.acting_seat else {
                        break;
                    };
                    let seat = state.seats[seat_idx as usize].as_ref().unwrap();
                    let uid = seat.player_id;
                    let turn_token = hand.turn_token;
                    let action = bots.decide_bet_action(&state, seat_idx).unwrap();
                    apply(
                        &mut state,
                        EngineCommand::PlayerAction {
                            player_id: uid,
                            turn_token,
                            action,
                            now_ms: 3_000 + steps,
                        },
                    )
                    .expect("bot action must always be legal");
                }
            }
        }
    }

    #[test]
    fn quick_seat_bluffs_position_and_chat_replies_behave_naturally() {
        // 1. Late position opens wider than early position.
        let mut cfg = nlh_test_config();
        cfg.max_seats = 6;
        let mut state = TableState::new(TableId(1), None, cfg.clone()).unwrap();
        state.dealer_seat = Some(0);
        let hero = UserId(10);
        for (idx, p) in QUICK_SEAT_PERSONAS.iter().take(5).enumerate() {
            let _ = apply(
                &mut state,
                EngineCommand::SeatPlayer {
                    seat: idx as u8,
                    player_id: p.user_id(),
                    display_name: p.display_name.to_owned(),
                    buyin: 2_000,
                    now_ms: 1,
                },
            );
        }
        let _ = apply(
            &mut state,
            EngineCommand::SeatPlayer {
                seat: 5,
                player_id: hero,
                display_name: "Hero".to_owned(),
                buyin: 2_000,
                now_ms: 1,
            },
        );
        let _ = apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [7u8; 32],
                force_bomb_pot: false,
                now_ms: 2,
            },
        );
        // BTN (seat 0) should get negative adj (wider), UTG (seat 3) should get positive adj (tighter).
        assert!(preflop_position_adj(&state, 0) < preflop_position_adj(&state, 3));

        // 2. Reply to Hero chat schedules natural non-forbidden message with cooldown & human delay.
        let mut ctrl = QuickSeatBotController::new([9u8; 32], &QUICK_SEAT_PERSONAS, 2_000);
        // Ensure a known bot is the aggressor & Social so the test deterministically checks reply timing.
        let rohan_uid = QUICK_SEAT_PERSONAS[2].user_id();
        if let Some(sess) = ctrl.sessions.get_mut(&rohan_uid) {
            sess.chattiness = ChatChattiness::Social;
        }
        ctrl.last_hand_summary = Some(LastHandChatContext {
            winner_uid: Some(rohan_uid),
            biggest_loser_uid: None,
            last_aggressor_uid: Some(rohan_uid),
            involved_uids: [rohan_uid].into_iter().collect(),
            public_summary_line: "NLH 10/20 18BB pot, board As 9c 2d, Rohan won".to_owned(),
            speaker_cards_by_uid: HashMap::new(),
        });
        let mut replied = false;
        for t in (1_000..=46_000).step_by(15_000) {
            let _ = ctrl.schedule_reply_to_hero_chat(&state, "Hero", "nice bluff!", t, false);
            if let Some(chat) = ctrl.pending_chat.clone() {
                assert_eq!(
                    chat.user_id, rohan_uid,
                    "only the aggressor should answer bluff?"
                );
                if let PendingQuickSeatChatContent::Text(txt) = &chat.content {
                    let lower = txt.to_ascii_lowercase();
                    assert!(!lower.contains("ai"));
                    assert!(!lower.contains("bot"));
                    assert!(!lower.contains("practice"));
                }
                assert!(
                    chat.fire_at_ms >= t + 3_200,
                    "expected human read/typing delay >= 3200ms, got {}ms",
                    chat.fire_at_ms.saturating_sub(t)
                );
                assert!(
                    ctrl.take_due_chat(t + 1_500).is_none(),
                    "chat reply must not fire immediately"
                );
                let due = ctrl.take_due_chat(chat.fire_at_ms);
                assert!(due.is_some());
                replied = true;
                break;
            }
        }
        assert!(replied, "expected at least one natural reply to Hero chat");

        // 3. Aggressive persona fires polarized river bluffs on missed air when bluff-committed.
        let mut bluff_count = 0usize;
        let trials = 200usize;
        for i in 0..trials {
            let mut bctrl = QuickSeatBotController::new([i as u8; 32], &QUICK_SEAT_PERSONAS, 2_000);
            let mut st = TableState::new(TableId(10 + i as u64), None, cfg.clone()).unwrap();
            let lag = QUICK_SEAT_PERSONAS[2]; // Rohan (bluff_pct = 22)
            let _ = apply(
                &mut st,
                EngineCommand::SeatPlayer {
                    seat: 0,
                    player_id: lag.user_id(),
                    display_name: lag.display_name.to_owned(),
                    buyin: 2_000,
                    now_ms: 1,
                },
            );
            let _ = apply(
                &mut st,
                EngineCommand::SeatPlayer {
                    seat: 1,
                    player_id: hero,
                    display_name: "Hero".to_owned(),
                    buyin: 2_000,
                    now_ms: 1,
                },
            );
            let _ = apply(
                &mut st,
                EngineCommand::StartHand {
                    rng_seed: [i as u8; 32],
                    force_bomb_pot: false,
                    now_ms: 2,
                },
            );
            if let Some(hand) = st.hand.as_mut() {
                hand.board_a = vec![card("As"), card("9s"), card("4d"), card("2c"), card("7s")];
                hand.current_bet = 0;
                hand.acting_seat = Some(0);
                hand.pots = vec![poker_core::Pot {
                    amount: 300,
                    eligible_seats: vec![0, 1],
                }];
                let h_id = hand.hand_id.0;
                if let Some(s0) = st.seats[0].as_mut() {
                    s0.hole_cards = vec![card("Ks"), card("3h")]; // Nut flush blocker, missed air
                    s0.street_bet = 0;
                    s0.folded = false;
                    s0.all_in = false;
                }
                bctrl.sync_hand_tracking(h_id);
                bctrl.bluff_committed_seats.insert(0);
                if matches!(bctrl.decide_bet_action(&st, 0), Some(BetAction::Bet(_))) {
                    bluff_count += 1;
                }
            }
        }
        assert!(
            (35..=130).contains(&bluff_count),
            "expected balanced river bluff frequency (35..=130 / {trials}), got {bluff_count}"
        );
    }

    fn card(s: &str) -> Card {
        s.parse::<Card>().unwrap()
    }

    fn nlh_test_config() -> TableConfig {
        TableConfig {
            variant: Variant::Nlh,
            max_seats: 6,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 400,
            max_buyin: 4_000,
            action_clock_ms: Some(20_000),
            timebank_initial_ms: 15_000,
            timebank_max_chips: 3,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 10_000,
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
        }
    }

    #[test]
    fn preflop_strength_ranks_premiums_above_trash() {
        let aa = evaluate_preflop_strength(&[card("As"), card("Ah")]);
        let kk = evaluate_preflop_strength(&[card("Ks"), card("Kh")]);
        let aks = evaluate_preflop_strength(&[card("As"), card("Ks")]);
        let aqo = evaluate_preflop_strength(&[card("As"), card("Qh")]);
        let jts = evaluate_preflop_strength(&[card("Js"), card("Ts")]);
        let a5s = evaluate_preflop_strength(&[card("As"), card("5s")]);
        let k8o = evaluate_preflop_strength(&[card("Ks"), card("8d")]);
        let trash = evaluate_preflop_strength(&[card("7c"), card("2d")]);

        assert!(aa > kk, "AA={aa} KK={kk}");
        assert!(kk > aks, "KK={kk} AKs={aks}");
        assert!(aks > aqo, "AKs={aks} AQo={aqo}");
        assert!(aqo > jts, "AQo={aqo} JTs={jts}");
        assert!(jts > a5s, "JTs={jts} A5s={a5s}");
        assert!(a5s > k8o, "A5s={a5s} K8o={k8o}");
        assert!(k8o > trash, "K8o={k8o} 72o={trash}");
        assert!(trash <= 15, "72o={trash}");
        assert!(k8o <= 42, "K8o={k8o}");
    }

    #[test]
    fn paired_board_air_does_not_inflate_to_one_pair() {
        let board = [card("7s"), card("7d"), card("Kh")];
        let air = evaluate_hand_strength(&[card("9c"), card("4d")], &board, Variant::Nlh);
        let top_pair = evaluate_hand_strength(&[card("Ks"), card("Qc")], &board, Variant::Nlh);
        let overpair = evaluate_hand_strength(&[card("As"), card("Ah")], &board, Variant::Nlh);

        assert!(air <= 26, "paired board air should stay low, got {air}");
        assert!(
            top_pair >= 62,
            "top pair good kicker should be strong, got {top_pair}"
        );
        assert!(overpair >= 72, "overpair should be strong, got {overpair}");
    }

    #[test]
    fn bots_fold_realistically_to_preflop_opens_and_3bets() {
        let mut open_folds = 0usize;
        let mut open_total = 0usize;
        let mut three_bet_folds = 0usize;
        let mut three_bet_total = 0usize;

        for hand_i in 0..200u64 {
            let mut state = TableState::new(TableId(777), None, nlh_test_config()).unwrap();
            let mut bots = QuickSeatBotController::new(
                [hand_i.wrapping_add(13) as u8; 32],
                &QUICK_SEAT_PERSONAS[..5],
                2_000,
            );
            for (idx, p) in QUICK_SEAT_PERSONAS.iter().take(5).enumerate() {
                apply(
                    &mut state,
                    EngineCommand::SeatPlayer {
                        player_id: p.user_id(),
                        display_name: p.display_name.to_owned(),
                        seat: idx as u8,
                        buyin: 2_000,
                        now_ms: 1_000,
                    },
                )
                .unwrap();
            }
            let mut seed = [0u8; 32];
            seed[0..8].copy_from_slice(&hand_i.wrapping_mul(31).wrapping_add(7).to_le_bytes());
            apply(
                &mut state,
                EngineCommand::StartHand {
                    rng_seed: seed,
                    force_bomb_pot: false,
                    now_ms: 2_000,
                },
            )
            .unwrap();

            // First actor faces blinds -> force an open to 60 (3 BB).
            let opener_idx = state.hand.as_ref().unwrap().acting_seat.unwrap();
            let opener_uid = state.seats[opener_idx as usize].as_ref().unwrap().player_id;
            let opener_token = state.hand.as_ref().unwrap().turn_token;
            apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: opener_uid,
                    turn_token: opener_token,
                    action: BetAction::RaiseTo(60),
                    now_ms: 2_100,
                },
            )
            .unwrap();

            // Observe next actor facing the 3 BB open.
            let caller_idx = state.hand.as_ref().unwrap().acting_seat.unwrap();
            let open_action = bots.decide_bet_action(&state, caller_idx).unwrap();
            open_total += 1;
            if matches!(open_action, BetAction::Fold) {
                open_folds += 1;
            }

            // Force a 3-bet to 180 (9 BB) by that player and observe the next actor.
            let caller_uid = state.seats[caller_idx as usize].as_ref().unwrap().player_id;
            let caller_token = state.hand.as_ref().unwrap().turn_token;
            apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: caller_uid,
                    turn_token: caller_token,
                    action: BetAction::RaiseTo(180),
                    now_ms: 2_200,
                },
            )
            .unwrap();

            let defender_idx = state.hand.as_ref().unwrap().acting_seat.unwrap();
            let three_bet_action = bots.decide_bet_action(&state, defender_idx).unwrap();
            three_bet_total += 1;
            if matches!(three_bet_action, BetAction::Fold) {
                three_bet_folds += 1;
            }
        }

        let open_fold_pct = (open_folds * 100) / open_total;
        let three_bet_fold_pct = (three_bet_folds * 100) / three_bet_total;
        assert!(
            open_fold_pct >= 55,
            "expected >=55% fold vs 3BB open, got {open_fold_pct}% ({open_folds}/{open_total})"
        );
        assert!(
            three_bet_fold_pct >= 75,
            "expected >=75% fold vs 9BB 3-bet, got {three_bet_fold_pct}% ({three_bet_folds}/{three_bet_total})"
        );

        // Verify every persona folds 72o vs both a 3BB open and a 9BB 3-bet.
        for (p_idx, p) in QUICK_SEAT_PERSONAS.iter().enumerate() {
            let mut nine_max_cfg = nlh_test_config();
            nine_max_cfg.max_seats = 9;
            let mut state = TableState::new(TableId(778), None, nine_max_cfg).unwrap();
            let mut bots = QuickSeatBotController::new([p_idx as u8 + 5; 32], &[*p], 2_000);
            for (idx, persona) in QUICK_SEAT_PERSONAS.iter().enumerate() {
                apply(
                    &mut state,
                    EngineCommand::SeatPlayer {
                        player_id: persona.user_id(),
                        display_name: persona.display_name.to_owned(),
                        seat: idx as u8,
                        buyin: 2_000,
                        now_ms: 1_000,
                    },
                )
                .unwrap();
            }
            apply(
                &mut state,
                EngineCommand::StartHand {
                    rng_seed: [42; 32],
                    force_bomb_pot: false,
                    now_ms: 2_000,
                },
            )
            .unwrap();
            let opener_idx = state.hand.as_ref().unwrap().acting_seat.unwrap();
            let opener_uid = state.seats[opener_idx as usize].as_ref().unwrap().player_id;
            let opener_token = state.hand.as_ref().unwrap().turn_token;
            apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: opener_uid,
                    turn_token: opener_token,
                    action: BetAction::RaiseTo(60),
                    now_ms: 2_100,
                },
            )
            .unwrap();
            let hero_idx = state.hand.as_ref().unwrap().acting_seat.unwrap();
            state.seats[hero_idx as usize].as_mut().unwrap().hole_cards =
                vec![card("7c"), card("2d")];
            assert_eq!(
                bots.decide_bet_action(&state, hero_idx),
                Some(BetAction::Fold),
                "{} should fold 72o vs 3BB open",
                p.display_name
            );

            // Now force a 3-bet to 180 and give the next actor 72o.
            let mid_uid = state.seats[hero_idx as usize].as_ref().unwrap().player_id;
            let mid_token = state.hand.as_ref().unwrap().turn_token;
            apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: mid_uid,
                    turn_token: mid_token,
                    action: BetAction::RaiseTo(180),
                    now_ms: 2_200,
                },
            )
            .unwrap();
            let def_idx = state.hand.as_ref().unwrap().acting_seat.unwrap();
            state.seats[def_idx as usize].as_mut().unwrap().hole_cards =
                vec![card("7c"), card("2d")];
            assert_eq!(
                bots.decide_bet_action(&state, def_idx),
                Some(BetAction::Fold),
                "{} should fold 72o vs 9BB 3-bet",
                p.display_name
            );
        }
    }

    #[test]
    fn quick_seat_initial_roster_is_non_full_scattered_and_varied_stacks() {
        let mut saw_non_contiguous = false;
        let mut distinct_counts = HashSet::new();
        for i in 0..40u8 {
            let roster = sample_initial_quick_seat_roster(
                9,
                &["Shekhar".to_owned()],
                20,
                400,
                4_000,
                [i.wrapping_mul(17).wrapping_add(3); 32],
            );
            assert!(
                (4..=7).contains(&roster.len()),
                "9-max initial roster should have 4..=7 opponents, got {}",
                roster.len()
            );
            distinct_counts.insert(roster.len());

            let mut seen_names = HashSet::new();
            let mut seen_seats = Vec::new();
            let mut seen_ids = HashSet::new();
            let mut seen_stacks = HashSet::new();
            for opp in &roster {
                assert!(is_quick_seat_bot_id(opp.user_id));
                assert!(seen_ids.insert(opp.user_id));
                assert!((1..=8).contains(&opp.seat));
                assert!(!seen_seats.contains(&opp.seat));
                seen_seats.push(opp.seat);
                assert!(opp.buyin >= 400 && opp.buyin <= 4_000);
                seen_stacks.insert(opp.buyin);
                assert_ne!(opp.avatar_id, "gto_bot");
                assert!(NATURAL_QUICK_SEAT_AVATARS.contains(&opp.avatar_id));
                let lower = opp.display_name.to_ascii_lowercase();
                assert_ne!(lower, "shekhar");
                assert!(seen_names.insert(lower));
            }
            seen_seats.sort_unstable();
            if seen_seats.windows(2).any(|w| w[1] > w[0] + 1) {
                saw_non_contiguous = true;
            }
            assert!(seen_stacks.len() >= 2, "expected varied in-progress stacks");
        }
        assert!(
            distinct_counts.len() >= 2,
            "expected varying initial fill counts"
        );
        assert!(saw_non_contiguous, "expected scattered open seats");
    }

    #[test]
    fn quick_seat_turnover_reactions_timebank_and_replacement() {
        let cfg = poker_core::TableConfig {
            variant: Variant::Nlh,
            max_seats: 9,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 400,
            max_buyin: 4_000,
            action_clock_ms: Some(20_000),
            timebank_initial_ms: 15_000,
            timebank_max_chips: 3,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 10_000,
            allow_utg_straddle: true,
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
        let mut state = TableState::new(TableId(77), None, cfg.clone()).unwrap();
        let _ = apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: UserId(10),
                display_name: "Hero".to_owned(),
                seat: 0,
                buyin: 2_000,
                now_ms: 1_000,
            },
        );
        let initial =
            sample_initial_quick_seat_roster(9, &["Hero".to_owned()], 20, 400, 4_000, [42; 32]);
        for opp in &initial {
            let _ = apply(
                &mut state,
                EngineCommand::SeatPlayer {
                    player_id: opp.user_id,
                    display_name: opp.display_name.clone(),
                    seat: opp.seat,
                    buyin: opp.buyin,
                    now_ms: 1_000,
                },
            );
        }
        let mut ctrl = QuickSeatBotController::new([13; 32], &[], 2_000);
        ctrl.register_initial_roster(&initial, 1_000);
        assert_eq!(ctrl.allocated_bot_ids().len(), initial.len());

        // Replacement prefers sitting-out opponents first.
        let sit_out_uid = initial[1].user_id;
        let _ = apply(
            &mut state,
            EngineCommand::SetSitOut {
                player_id: sit_out_uid,
                sitting_out: true,
                now_ms: 1_010,
            },
        );
        assert_eq!(
            ctrl.pick_replaceable_bot(&state, true).map(|(_, u)| u),
            Some(sit_out_uid)
        );

        // Ensure we have room below the warm cap (e.g. sit out one bot back in and test arrival).
        let _ = apply(
            &mut state,
            EngineCommand::SetSitOut {
                player_id: sit_out_uid,
                sitting_out: false,
                now_ms: 1_020,
            },
        );
        // If seed sampled 7 opponents (8/9 total), remove one so there are open seats below 8.
        if state.seats.iter().flatten().count() >= 8 {
            let _ = apply(
                &mut state,
                EngineCommand::StandUp {
                    player_id: sit_out_uid,
                    now_ms: 1_030,
                },
            );
        }

        // Newcomer arrival fires when wake timer elapses.
        let mut saw_newcomer = false;
        for t in (15_000..=180_000).step_by(5_000) {
            if let Some(QuickSeatRosterAction::SeatNewcomer {
                user_id,
                avatar_id,
                buyin,
                ..
            }) = ctrl.take_due_roster_action(&state, t)
            {
                assert!(is_quick_seat_bot_id(user_id));
                assert_ne!(avatar_id, "gto_bot");
                assert!(NEWCOMER_BUYIN_CHOICES.contains(&buyin));
                saw_newcomer = true;
                break;
            }
        }
        assert!(
            saw_newcomer,
            "expected newcomer arrival into open 9-Max seat"
        );

        // All-in runout reaction & hero reaction replies work naturally.
        let mut saw_reaction = false;
        for t in (200_000..=500_000).step_by(15_000) {
            ctrl.on_all_in_runout_started(&state, t);
            if let Some(chat) = ctrl.pending_chat.clone() {
                assert!(matches!(
                    chat.content,
                    PendingQuickSeatChatContent::PresetReaction(_)
                ));
                let _ = ctrl.take_due_chat(chat.fire_at_ms);
                saw_reaction = true;
                break;
            }
        }
        assert!(saw_reaction, "expected sweat reaction on all-in runout");
    }

    #[test]
    fn quick_seat_chat_is_role_accurate_private_sparse_and_llm_ready() {
        let cfg = poker_core::TableConfig {
            variant: Variant::Nlh,
            max_seats: 9,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 400,
            max_buyin: 4_000,
            action_clock_ms: Some(20_000),
            timebank_initial_ms: 15_000,
            timebank_max_chips: 3,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 10_000,
            allow_utg_straddle: true,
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
        let mut state = TableState::new(TableId(77), None, cfg).unwrap();
        let hero_uid = UserId(42);
        let rohan = QUICK_SEAT_PERSONAS[2];
        let maya = QUICK_SEAT_PERSONAS[3];
        let vikram = QUICK_SEAT_PERSONAS[0];
        for (uid, name, seat) in [
            (hero_uid, "Shekhar", 0),
            (rohan.user_id(), rohan.display_name, 1),
            (maya.user_id(), maya.display_name, 2),
            (vikram.user_id(), vikram.display_name, 3),
        ] {
            let _ = apply(
                &mut state,
                EngineCommand::SeatPlayer {
                    player_id: uid,
                    display_name: name.to_owned(),
                    seat,
                    buyin: 2_000,
                    now_ms: 1_000,
                },
            );
        }

        let mut ctrl = QuickSeatBotController::new([21; 32], &QUICK_SEAT_PERSONAS, 2_000);
        ctrl.sessions.get_mut(&rohan.user_id()).unwrap().chattiness = ChatChattiness::Social;
        ctrl.sessions.get_mut(&maya.user_id()).unwrap().chattiness = ChatChattiness::Silent;
        ctrl.sessions.get_mut(&vikram.user_id()).unwrap().chattiness = ChatChattiness::Rare;
        ctrl.last_hand_summary = Some(LastHandChatContext {
            winner_uid: Some(vikram.user_id()),
            biggest_loser_uid: Some(hero_uid),
            last_aggressor_uid: Some(rohan.user_id()),
            involved_uids: [hero_uid, vikram.user_id(), rohan.user_id()]
                .into_iter()
                .collect(),
            public_summary_line: "NLH 10/20 24BB pot, board Qh 9c 2d 5s 3c, Vikram won".to_owned(),
            speaker_cards_by_uid: [(rohan.user_id(), "7s 6s".to_owned())]
                .into_iter()
                .collect(),
        });
        ctrl.record_chat_message("Shekhar", "nice river!", false);

        // 1. Unmatched freeform Hero chat stays silent locally (no off-topic canned fallback).
        let local = ctrl.schedule_reply_to_hero_chat(
            &state,
            "Shekhar",
            "where are you guys playing from?",
            5_000,
            false,
        );
        assert!(matches!(local, QuickSeatChatDispatch::None));

        // 2. With LLM enabled, freeform Hero chat emits RequestLlm with full context & NO other player's cards.
        let llm_dispatch = ctrl.schedule_reply_to_hero_chat(
            &state,
            "Shekhar",
            "where are you guys playing from?",
            5_000,
            true,
        );
        let QuickSeatChatDispatch::RequestLlm(req) = llm_dispatch else {
            panic!("expected RequestLlm for freeform hero chat when LLM is enabled");
        };
        assert_eq!(req.user_id, rohan.user_id());
        assert!(req.fallback_text.is_none());
        assert!(req.table_roster_summary.contains("Shekhar"));
        assert!(req
            .public_hand_summary
            .as_deref()
            .unwrap_or("")
            .contains("24BB"));
        assert!(req
            .recent_chat
            .iter()
            .any(|l| l.contains("Shekhar: nice river!")));
        assert_eq!(req.speaker_own_cards.as_deref(), Some("7s 6s"));
        // Rate limit blocks immediate second call while in flight.
        assert!(!ctrl.can_start_llm_call(6_000, true));
        // Stale in-flight flag self-heals after 15s even without finish_llm_call().
        assert!(ctrl.can_start_llm_call(21_000, true));
        ctrl.finish_llm_call();
        assert!(!ctrl.can_start_llm_call(8_000, true)); // inside 5s cooldown
        assert!(ctrl.can_start_llm_call(11_000, true)); // past 5s cooldown

        // 3. Compliment "nh" targets the hand winner (Vikram), not a random bystander.
        let mut nh_sender = None;
        for t in (20_000..=100_000).step_by(15_000) {
            let _ = ctrl.schedule_reply_to_hero_chat(&state, "Shekhar", "nh", t, false);
            if let Some(chat) = ctrl.pending_chat.take() {
                nh_sender = Some(chat.user_id);
                break;
            }
        }
        assert_eq!(nh_sender, Some(vikram.user_id()));

        // 4. Sitting-out players never respond.
        let _ = apply(
            &mut state,
            EngineCommand::SetSitOut {
                player_id: rohan.user_id(),
                sitting_out: true,
                now_ms: 110_000,
            },
        );
        let d_sitout = ctrl.schedule_reply_to_hero_chat(
            &state,
            "Shekhar",
            "rohan what was that?",
            120_000,
            true,
        );
        if let QuickSeatChatDispatch::RequestLlm(req) = d_sitout {
            assert_ne!(
                req.user_id,
                rohan.user_id(),
                "sitting-out player must never respond"
            );
            ctrl.finish_llm_call();
        }

        // 5. Pre-standup farewell fires BEFORE StandUpOpponent.
        let _ = apply(
            &mut state,
            EngineCommand::SetSitOut {
                player_id: rohan.user_id(),
                sitting_out: false,
                now_ms: 125_000,
            },
        );
        {
            let sess = ctrl.sessions.get_mut(&rohan.user_id()).unwrap();
            sess.pending_leave = true;
            sess.pending_farewell = Some("gg all".to_owned());
        }
        let act1 = ctrl.take_due_roster_action(&state, 200_000);
        assert!(matches!(
            act1,
            Some(QuickSeatRosterAction::SayFarewell { .. })
        ));
        let act2_too_early = ctrl.take_due_roster_action(&state, 200_500);
        assert!(
            !matches!(act2_too_early, Some(QuickSeatRosterAction::StandUpOpponent { user_id, .. }) if user_id == rohan.user_id()),
            "opponent must not stand up immediately after farewell"
        );
        let act3 = ctrl.take_due_roster_action(&state, 205_000);
        assert!(matches!(
            act3,
            Some(QuickSeatRosterAction::StandUpOpponent { user_id, .. }) if user_id == rohan.user_id()
        ));
    }

    #[test]
    fn round_bot_chip_amount_snaps_to_table_unit_and_preserves_all_in() {
        // On 10/20 (chip_unit = 10), fractional % of pot rounds cleanly to multiples of 10
        assert_eq!(round_bot_chip_amount(69, 10, 20, 1000), 70);   // 58% of 120 = 69 -> 70
        assert_eq!(round_bot_chip_amount(104, 10, 20, 1000), 100);
        assert_eq!(round_bot_chip_amount(1458, 10, 20, 2000), 1460);
        // All-In at max_allowed is preserved even if odd
        assert_eq!(round_bot_chip_amount(1458, 10, 20, 1458), 1458);
        assert_eq!(round_bot_chip_amount(1500, 10, 20, 1458), 1458);
        // On 1/2 (chip_unit = 1), exact integer amounts are preserved
        assert_eq!(round_bot_chip_amount(69, 1, 2, 1000), 69);
    }
}

fn round_bot_chip_amount(raw: u64, unit: u64, min_allowed: u64, max_allowed: u64) -> u64 {
    if raw >= max_allowed {
        return max_allowed;
    }
    let u = unit.max(1);
    let rounded = ((raw.saturating_add(u / 2)) / u).saturating_mul(u);
    rounded.clamp(min_allowed, max_allowed)
}
