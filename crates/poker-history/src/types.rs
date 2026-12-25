//! Core types, share options, filters, and errors for `poker-history`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use poker_core::{
    Card, ClubId, HandId, HandSeedProof, HandTimelineEntry, StraddleKind, TableId, UserId, Variant,
};

/// Maximum number of pinned/starred hand bookmarks permitted per user in MVP.
pub const MAX_BOOKMARKS_PER_USER: usize = 50;

/// Default historical archive retention duration: 30 days in milliseconds.
pub const DEFAULT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Default maximum number of unpinned hands retained per club/player before rolling eviction.
pub const DEFAULT_MAX_UNPINNED_HANDS: usize = 500;

/// Heap-allocated, `Send` boxed future used by [`crate::HistoryQueryPort`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Privacy toggles controlled by the sharer when creating a public replay link (`/h/XXXXXXXX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareOptions {
    /// When `true` (default), the sharer's own dealt hole cards are visible in the shared replay.
    /// Other players' hidden hole cards are NEVER shown regardless of this flag.
    pub show_sharer_hole_cards: bool,
    /// When `true`, replaces player nicknames with `Hero` (for the sharer) and `Seat N` labels,
    /// and strips `user_id` references from the frozen snapshot.
    pub anonymize_names: bool,
}

impl Default for ShareOptions {
    fn default() -> Self {
        Self {
            show_sharer_hole_cards: true,
            anonymize_names: false,
        }
    }
}

/// Shareable 8-character read-only web replay slug (`app.domain/h/XXXXXXXX`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShareSlug(
    /// Raw 8-character alphanumeric share code.
    pub String,
);

impl ShareSlug {
    /// Returns the raw 8-character slug code.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.0
    }

    /// Returns the canonical relative web path `/h/XXXXXXXX`.
    #[must_use]
    pub fn path(&self) -> String {
        format!("/h/{}", self.0)
    }

    /// Formats a full HTTPS share URL for the given domain (e.g., `app.domain/h/XXXXXXXX`).
    #[must_use]
    pub fn url(&self, domain: &str) -> String {
        let trimmed = domain.trim_end_matches('/');
        format!("{trimmed}/h/{}", self.0)
    }
}

impl fmt::Display for ShareSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Quick filter modes for querying a user's hand history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryFilter {
    /// All hands the user participated in, ordered newest first.
    All,
    /// Only hands starred/bookmarked by the user.
    Bookmarked,
    /// Participated hands sorted by largest total pot descending.
    LargestPots,
    /// Participated hands with a positive net chip delta (`net_delta > 0`).
    Won,
    /// Participated hands with a negative net chip delta (`net_delta < 0`).
    Lost,
    /// Participated hands that reached showdown.
    Showdowns,
}

/// Confidentiality-projected participant inside a [`RedactedHandReplay`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedParticipant {
    /// Seat index (`0..max_seats`).
    pub seat: u8,
    /// Player ID (`None` when anonymized in a public share link).
    pub user_id: Option<UserId>,
    /// Display name (or `"Hero"` / `"Seat N"` when anonymized).
    pub display_name: String,
    /// Stack at hand start.
    pub starting_stack: u64,
    /// Stack at hand end.
    pub ending_stack: u64,
    /// Signed net chip delta (`ending_stack - starting_stack`).
    pub net_delta: i64,
    /// Confidentiality-filtered hole cards (`Some(card)` if visible to viewer or revealed, `None` for `??`).
    pub hole_cards: Vec<Option<Card>>,
    /// Bitmask of cards publicly revealed via Showdown or `Show One / Show Both`.
    pub revealed_mask: u8,
}

/// Complete, confidentiality-projected hand replay payload suitable for visual replay and text view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedHandReplay {
    /// Hand identifier.
    pub hand_id: HandId,
    /// Per-table sequential hand number (`1, 2, 3...`).
    pub hand_number: u64,
    /// Completion timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Table identifier.
    pub table_id: TableId,
    /// Optional club identifier (`None` for standalone tables).
    pub club_id: Option<ClubId>,
    /// Game variant (`Nlh`, `Plo4`, `Plo5`, or `Roe`).
    pub variant: Variant,
    /// Small blind amount.
    pub small_blind: u64,
    /// Big blind amount.
    pub big_blind: u64,
    /// Configured ante amount.
    pub ante: u64,
    /// Whether Big Blind Ante mode was active.
    pub big_blind_ante: bool,
    /// Straddle seat and kind, if posted.
    pub straddle: Option<(u8, StraddleKind)>,
    /// Whether this hand was a bomb pot.
    pub is_bomb_pot: bool,
    /// Whether two independent boards were dealt.
    pub is_double_board: bool,
    /// Whether Run It Twice was accepted.
    pub is_run_it_twice: bool,
    /// Dealer button seat index.
    pub dealer_seat: u8,
    /// Primary community board.
    pub board_a: Vec<Card>,
    /// Secondary community board (Double-Board Bomb Pot or RIT Run 2).
    pub board_b: Option<Vec<Card>>,
    /// Total chips awarded across all pots in this hand.
    pub total_pot: u64,
    /// Rabbit-hunt cards peeked post-hand (explicitly marked `not_dealt`, never active board cards).
    pub rabbit_hunt_cards: Vec<Card>,
    /// Always `true` when `rabbit_hunt_cards` is non-empty, confirming cards were never dealt live.
    pub rabbit_hunt_not_dealt: bool,
    /// Confidentiality-projected participants.
    pub participants: Vec<RedactedParticipant>,
    /// Ordered street-by-street timeline.
    pub timeline: Vec<HandTimelineEntry>,
    /// Pre-rendered street-by-street text summary derived solely from redacted state.
    pub text_summary: String,
    /// Whether participant identities were anonymized.
    pub anonymized: bool,
    /// Pre-deal SHA-256 commitment hash of the hand's upcoming runout + salt.
    pub fairness_hash: Option<String>,
    /// Committed top undealt cards (`<= 10`) revealed after the hand.
    pub fairness_runout: Vec<Card>,
    /// Independent 256-bit hex salt revealed after the hand.
    pub fairness_salt: Option<String>,
    /// Multi-party commit-reveal seed proof (revealed after hand completion).
    pub seed_proof: Option<HandSeedProof>,
}

impl RedactedHandReplay {
    /// Returns the per-table sequential hand number (`1, 2, 3...`), falling back to `hand_id`.
    #[must_use]
    pub const fn display_hand_number(&self) -> u64 {
        if self.hand_number > 0 {
            self.hand_number
        } else {
            self.hand_id.0
        }
    }
}

/// Compact summary row for session drawers and filtered hand lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandSummary {
    /// Hand identifier.
    pub hand_id: HandId,
    /// Per-table sequential hand number (`1`-based).
    pub hand_number: u64,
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
    /// Total pot awarded in this hand.
    pub total_pot: u64,
    /// Whether the hand had two boards (Double-Board Bomb Pot or RIT).
    pub is_double_board: bool,
    /// Whether Run It Twice was accepted.
    pub is_run_it_twice: bool,
    /// Whether the hand reached showdown.
    pub went_to_showdown: bool,
    /// Whether post-hand rabbit-hunt cards were peeked.
    pub has_rabbit_hunt: bool,
    /// Viewer's net delta if they participated in the hand.
    pub viewer_net_delta: Option<i64>,
    /// Viewer's own hole cards if they participated (redacted otherwise).
    pub viewer_hole_cards: Vec<Option<Card>>,
    /// Winner display names for quick list scanning.
    pub winner_names: Vec<String>,
    /// Winning hand description (e.g. `"Two Pair"`, `"Showdown"`, or `"Won without showdown"`).
    pub winning_hand: String,
    /// Board A community cards dealt in this hand (up to 5).
    pub board_a: Vec<Card>,
    /// Whether the viewer bookmarked/starred this hand.
    pub bookmarked: bool,
}

/// Retention thresholds for rolling hand history eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Maximum age of unpinned hands in milliseconds (default 30 days).
    pub max_age_ms: u64,
    /// Maximum number of unpinned hands retained per club/player scope (default 500).
    pub max_unpinned_hands: usize,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_age_ms: DEFAULT_RETENTION_MS,
            max_unpinned_hands: DEFAULT_MAX_UNPINNED_HANDS,
        }
    }
}

/// Summary counts returned by a rolling eviction pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvictionReport {
    /// Number of unpinned hands evicted during this pass.
    pub evicted_unpinned: usize,
    /// Number of unpinned hands remaining after eviction.
    pub remaining_unpinned: usize,
    /// Number of pinned/bookmarked hands preserved across eviction.
    pub preserved_pinned: usize,
}

/// Errors returned by [`crate::HistoryQueryPort`] and [`crate::InMemoryHistoryStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryError {
    /// Requested hand or share slug does not exist.
    NotFound,
    /// Actor is not a participant in the hand (e.g., attempting to create a share link).
    NotParticipant,
    /// User already reached the maximum of 50 pinned bookmarks.
    BookmarkLimitReached {
        /// Maximum allowed bookmarks per user.
        limit: usize,
    },
    /// Invalid or malformed share slug format.
    InvalidShareSlug,
    /// Unexpected storage or serialization failure.
    Storage(String),
}

impl fmt::Display for HistoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "requested hand history record or share link not found"),
            Self::NotParticipant => {
                write!(f, "only hand participants may perform this action")
            }
            Self::BookmarkLimitReached { limit } => {
                write!(f, "bookmark limit of {limit} hands reached")
            }
            Self::InvalidShareSlug => write!(f, "invalid share link slug"),
            Self::Storage(msg) => write!(f, "hand history storage error: {msg}"),
        }
    }
}

impl std::error::Error for HistoryError {}
