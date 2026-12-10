//! Compact 1-byte playing card, rank, and suit definitions.

use core::fmt;
use core::str::FromStr;

/// Error returned when parsing or validating cards or evaluation inputs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EvalError {
    /// Raw card byte was outside `0..52`.
    InvalidCardByte(u8),
    /// String card representation was invalid (expected 2 chars like `"As"` or `"Td"`).
    InvalidCardString,
    /// Board length for NLH evaluation must be `3..=5`.
    InvalidBoardLength(usize),
    /// Input cards contained at least one duplicate card.
    DuplicateCard(Card),
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCardByte(b) => write!(f, "invalid card byte: {b} (expected 0..52)"),
            Self::InvalidCardString => write!(f, "invalid card string (expected e.g. 'As', 'Td')"),
            Self::InvalidBoardLength(n) => write!(f, "invalid board length {n} (expected 3..=5)"),
            Self::DuplicateCard(c) => write!(f, "duplicate card in input: {c}"),
        }
    }
}

/// Standard poker card rank (`2..=A`), ordered ascending from `0..=12`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum Rank {
    /// Deuce (`2`).
    Two = 0,
    /// Three (`3`).
    Three = 1,
    /// Four (`4`).
    Four = 2,
    /// Five (`5`).
    Five = 3,
    /// Six (`6`).
    Six = 4,
    /// Seven (`7`).
    Seven = 5,
    /// Eight (`8`).
    Eight = 6,
    /// Nine (`9`).
    Nine = 7,
    /// Ten (`T`).
    Ten = 8,
    /// Jack (`J`).
    Jack = 9,
    /// Queen (`Q`).
    Queen = 10,
    /// King (`K`).
    King = 11,
    /// Ace (`A`).
    Ace = 12,
}

impl Rank {
    /// All 13 ranks in ascending order (`2..=A`).
    pub const ALL: [Self; 13] = [
        Self::Two,
        Self::Three,
        Self::Four,
        Self::Five,
        Self::Six,
        Self::Seven,
        Self::Eight,
        Self::Nine,
        Self::Ten,
        Self::Jack,
        Self::Queen,
        Self::King,
        Self::Ace,
    ];

    /// Construct a `Rank` from `0..=12`.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        if v < 13 {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }

    /// Short single-character symbol (`'2'..='9'`, `'T'`, `'J'`, `'Q'`, `'K'`, `'A'`).
    #[inline]
    pub const fn as_char(self) -> char {
        match self {
            Self::Two => '2',
            Self::Three => '3',
            Self::Four => '4',
            Self::Five => '5',
            Self::Six => '6',
            Self::Seven => '7',
            Self::Eight => '8',
            Self::Nine => '9',
            Self::Ten => 'T',
            Self::Jack => 'J',
            Self::Queen => 'Q',
            Self::King => 'K',
            Self::Ace => 'A',
        }
    }

    /// Singular English name (e.g. `"Ace"`, `"Ten"`, `"Deuce"`).
    #[inline]
    pub const fn singular_name(self) -> &'static str {
        match self {
            Self::Two => "Two",
            Self::Three => "Three",
            Self::Four => "Four",
            Self::Five => "Five",
            Self::Six => "Six",
            Self::Seven => "Seven",
            Self::Eight => "Eight",
            Self::Nine => "Nine",
            Self::Ten => "Ten",
            Self::Jack => "Jack",
            Self::Queen => "Queen",
            Self::King => "King",
            Self::Ace => "Ace",
        }
    }

    /// Plural English name (e.g. `"Aces"`, `"Sixes"`).
    #[inline]
    pub const fn plural_name(self) -> &'static str {
        match self {
            Self::Two => "Twos",
            Self::Three => "Threes",
            Self::Four => "Fours",
            Self::Five => "Fives",
            Self::Six => "Sixes",
            Self::Seven => "Sevens",
            Self::Eight => "Eights",
            Self::Nine => "Nines",
            Self::Ten => "Tens",
            Self::Jack => "Jacks",
            Self::Queen => "Queens",
            Self::King => "Kings",
            Self::Ace => "Aces",
        }
    }
}

/// Standard playing card suit (`C, D, H, S`), ordered `0..=3`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum Suit {
    /// Clubs (`c`).
    Clubs = 0,
    /// Diamonds (`d`).
    Diamonds = 1,
    /// Hearts (`h`).
    Hearts = 2,
    /// Spades (`s`).
    Spades = 3,
}

impl Suit {
    /// All 4 suits.
    pub const ALL: [Self; 4] = [Self::Clubs, Self::Diamonds, Self::Hearts, Self::Spades];

    /// Short lowercase suit character (`'c'`, `'d'`, `'h'`, `'s'`).
    #[inline]
    pub const fn as_char(self) -> char {
        match self {
            Self::Clubs => 'c',
            Self::Diamonds => 'd',
            Self::Hearts => 'h',
            Self::Spades => 's',
        }
    }
}

/// Compact 1-byte card representation (`0..52`, where `rank = c % 13`, `suit = c / 13`).
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Card(pub u8);

impl Card {
    /// Construct a `Card` from a `Rank` and `Suit`.
    #[inline]
    pub const fn new(rank: Rank, suit: Suit) -> Self {
        Self((suit as u8) * 13 + (rank as u8))
    }

    /// Validate and construct a `Card` from a raw byte `0..52`.
    #[inline]
    pub const fn from_u8(raw: u8) -> Result<Self, EvalError> {
        if raw < 52 {
            Ok(Self(raw))
        } else {
            Err(EvalError::InvalidCardByte(raw))
        }
    }

    /// Rank index (`0..13`).
    #[inline]
    pub const fn rank_idx(self) -> u8 {
        self.0 % 13
    }

    /// Suit index (`0..4`).
    #[inline]
    pub const fn suit_idx(self) -> u8 {
        self.0 / 13
    }

    /// Typed `Rank`.
    #[inline]
    pub const fn rank(self) -> Rank {
        Rank::ALL[(self.0 % 13) as usize]
    }

    /// Typed `Suit`.
    #[inline]
    pub const fn suit(self) -> Suit {
        Suit::ALL[(self.0 / 13) as usize]
    }
}

impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.rank().as_char(), self.suit().as_char())
    }
}

impl fmt::Display for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.rank().as_char(), self.suit().as_char())
    }
}

impl FromStr for Card {
    type Err = EvalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        if bytes.len() != 2 {
            return Err(EvalError::InvalidCardString);
        }
        let rank = match bytes[0] {
            b'2' => Rank::Two,
            b'3' => Rank::Three,
            b'4' => Rank::Four,
            b'5' => Rank::Five,
            b'6' => Rank::Six,
            b'7' => Rank::Seven,
            b'8' => Rank::Eight,
            b'9' => Rank::Nine,
            b'T' | b't' => Rank::Ten,
            b'J' | b'j' => Rank::Jack,
            b'Q' | b'q' => Rank::Queen,
            b'K' | b'k' => Rank::King,
            b'A' | b'a' => Rank::Ace,
            _ => return Err(EvalError::InvalidCardString),
        };
        let suit = match bytes[1] {
            b'c' | b'C' => Suit::Clubs,
            b'd' | b'D' => Suit::Diamonds,
            b'h' | b'H' => Suit::Hearts,
            b's' | b'S' => Suit::Spades,
            _ => return Err(EvalError::InvalidCardString),
        };
        Ok(Self::new(rank, suit))
    }
}
