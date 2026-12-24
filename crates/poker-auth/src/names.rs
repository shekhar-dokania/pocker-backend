//! Player display name normalization, canonical uniqueness keys, reserved-name guards,
//! suggestion generation, and cool random poker alias generation.

/// Minimum allowed length (in Unicode scalar values) for a player display name or club nickname.
pub const MIN_PLAYER_NAME_LEN: usize = 2;

/// Maximum allowed length (in Unicode scalar values) for a player display name or club nickname.
/// Unified with [`crate::ModerationContext::DisplayName`].
pub const MAX_PLAYER_NAME_LEN: usize = 24;

/// Cooldown window between manual player display-name changes (`0` = no cooldown).
/// Seated-at-active-table and cross-table uniqueness guards remain enforced.
pub const DISPLAY_NAME_RENAME_COOLDOWN_SECS: u64 = 0;

const ADJECTIVES: [&str; 16] = [
    "Ace", "Royal", "Velvet", "Golden", "River", "Flop", "Pocket", "AllIn",
    "Lucky", "Shadow", "Silver", "Crimson", "Emerald", "Turbo", "Diamond", "Midnight",
];

const NOUNS: [&str; 16] = [
    "Shark", "Maverick", "Fox", "Titan", "Falcon", "Wizard", "Knight", "Viper",
    "Eagle", "Wolf", "Baron", "Jack", "Joker", "Phantom", "Hawk", "Crown",
];

const RESERVED_EXACT_KEYS: &[&str] = &[
    "admin",
    "administrator",
    "moderator",
    "mod",
    "support",
    "staff",
    "acekicker",
    "acekickerapp",
    "dealer",
    "floor",
    "system",
    "bot",
    "guest",
    "host",
    "owner",
    "manager",
    "official",
    "deleteduser",
    "clubpoker",
    "security",
    "helpdesk",
];

/// Returns `true` if `ch` is an invisible, zero-width, soft-hyphen, or bidi formatting character.
#[must_use]
pub fn is_invisible_name_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{FEFF}'
            | '\u{00AD}'
            | '\u{2060}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Fold common Cyrillic, Greek, Latin, and fullwidth ASCII visual confusables to lowercase ASCII.
/// Kept character-for-character aligned with PostgreSQL `canonical_name_key(TEXT)` (migration 0035).
#[must_use]
pub fn fold_confusable_char(ch: char) -> char {
    if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
        if let Some(ascii) = char::from_u32(ch as u32 - 0xFEE0) {
            return ascii.to_ascii_lowercase();
        }
    }
    match ch {
        // Cyrillic uppercase confusables
        'А' => 'a',
        'В' => 'b',
        'Е' => 'e',
        'К' => 'k',
        'М' => 'm',
        'Н' => 'h',
        'О' => 'o',
        'Р' => 'p',
        'С' => 'c',
        'Т' => 't',
        'Х' => 'x',
        'І' => 'i',
        'Ј' => 'j',
        'Ѕ' => 's',
        'Ү' => 'y',
        // Cyrillic lowercase confusables
        'а' => 'a',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'у' => 'y',
        'х' => 'x',
        'і' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ѵ' => 'v',
        'к' => 'k',
        // Greek uppercase confusables
        'Α' => 'a',
        'Β' => 'b',
        'Ε' => 'e',
        'Ζ' => 'z',
        'Η' => 'h',
        'Ι' => 'i',
        'Κ' => 'k',
        'Μ' => 'm',
        'Ν' => 'n',
        'Ο' => 'o',
        'Ρ' => 'p',
        'Τ' => 't',
        'Υ' => 'y',
        'Χ' => 'x',
        // Greek lowercase confusables
        'α' => 'a',
        'ο' => 'o',
        'ε' => 'e',
        'ι' => 'i',
        'κ' => 'k',
        'ν' => 'v',
        'ρ' => 'p',
        'τ' => 't',
        'υ' => 'u',
        // Latin confusables
        'ı' => 'i',
        'ł' | 'Ł' => 'l',
        'ß' => 's',
        other => other,
    }
}

/// Canonical comparison key for uniqueness and anti-impersonation checks:
/// - Strips zero-width / invisible / bidi chars.
/// - Folds common Cyrillic, Greek, Latin, and fullwidth ASCII confusables.
/// - Lowercases and keeps only alphanumeric chars (collapsing spaces, `_`, `.`, `-`, punctuation).
///
/// Examples: `"Ace King"`, `"AceKing"`, `"ace_king"`, and Cyrillic `"Асе King"` all yield `"aceking"`.
#[must_use]
pub fn canonical_player_name_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_invisible_name_char(ch) {
            continue;
        }
        let folded = fold_confusable_char(ch);
        for lc in folded.to_lowercase() {
            if lc.is_alphanumeric() {
                out.push(lc);
            }
        }
    }
    out
}

/// Returns `true` if `raw` matches a reserved staff, brand, system, or GDPR erasure name.
#[must_use]
pub fn is_reserved_player_name(raw: &str) -> bool {
    let key = canonical_player_name_key(raw);
    RESERVED_EXACT_KEYS.contains(&key.as_str())
        || key.starts_with("acekicker")
        || key.starts_with("official")
}

/// Normalize a player display name or club nickname:
/// - Strips invisible, zero-width, and bidi formatting characters.
/// - Replaces separator punctuation (`.`, `,`, `_`, `-`, `+`, `/`, `\`) with spaces.
/// - Strips remaining non-alphanumeric characters (keeping spaces).
/// - Capitalizes each word (preserving intentional mixed-case such as `McDonald`).
/// - Truncates to [`MAX_PLAYER_NAME_LEN`] (24) characters and returns `None` if nothing remains.
#[must_use]
pub fn normalize_player_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !is_invisible_name_char(*c))
        .map(|c| match c {
            '.' | ',' | '_' | '-' | '+' | '/' | '\\' => ' ',
            _ if c.is_alphanumeric() || c.is_whitespace() => c,
            _ => ' ',
        })
        .collect();

    let mut words = Vec::new();
    for word in cleaned.split_whitespace() {
        let mut chars = word.chars();
        let Some(first) = chars.next() else {
            continue;
        };
        let rest: String = chars.collect();
        let has_lower = rest.chars().any(char::is_lowercase);
        let has_upper = rest.chars().any(char::is_uppercase);

        let mut normalized_word = String::new();
        for uc in first.to_uppercase() {
            normalized_word.push(uc);
        }
        if has_lower && has_upper {
            normalized_word.push_str(&rest);
        } else {
            normalized_word.push_str(&rest.to_lowercase());
        }
        words.push(normalized_word);
    }

    if words.is_empty() {
        return None;
    }

    let joined = words.join(" ");
    let truncated: String = joined.chars().take(MAX_PLAYER_NAME_LEN).collect();
    let final_str = truncated.trim().to_owned();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str)
    }
}

/// Generate a deterministic-from-seed cool 2-word poker alias (e.g. `"River Shark"`).
#[must_use]
pub fn random_poker_alias(seed: u64) -> String {
    let mixed = seed
        .wrapping_add(0x9E37_79B9_7F4A_7C15)
        .wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let adj_idx = ((mixed >> 4) as usize) % ADJECTIVES.len();
    let noun_idx = ((mixed >> 12) as usize) % NOUNS.len();
    format!("{} {}", ADJECTIVES[adj_idx], NOUNS[noun_idx])
}

/// Normalize `raw`, falling back to [`random_poker_alias`] if empty after sanitization.
#[must_use]
pub fn normalize_player_name_or_random(raw: &str, seed: u64) -> String {
    normalize_player_name(raw).unwrap_or_else(|| random_poker_alias(seed))
}

/// Sanitize a first-time signup/OAuth display name so sign-up never fails on empty, too-short,
/// reserved, or profane names (falls back cleanly to a [`random_poker_alias`]).
#[must_use]
pub fn sanitize_signup_display_name(raw: &str, seed: u64) -> String {
    let Some(name) = normalize_player_name(raw) else {
        return random_poker_alias(seed);
    };
    if name.chars().count() < MIN_PLAYER_NAME_LEN
        || is_reserved_player_name(&name)
        || crate::ModerationFilter::new().contains_profanity(&name)
    {
        return random_poker_alias(seed);
    }
    name
}

/// Fit `base` + `suffix` within [`MAX_PLAYER_NAME_LEN`] (24) characters cleanly.
#[must_use]
pub fn append_name_suffix(base: &str, suffix: &str) -> String {
    let trimmed = base.trim();
    let suffix_len = suffix.chars().count();
    let keep = MAX_PLAYER_NAME_LEN.saturating_sub(suffix_len);
    let prefix: String = trimmed.chars().take(keep).collect();
    format!("{}{suffix}", prefix.trim_end())
}

/// Generate clean 2..=24 character candidate suggestions for availability filtering.
#[must_use]
pub fn candidate_name_suggestions(base: &str, seed: u64) -> Vec<String> {
    let clean_base = normalize_player_name(base)
        .filter(|s| {
            s.chars().count() >= MIN_PLAYER_NAME_LEN
                && !is_reserved_player_name(s)
                && !crate::ModerationFilter::new().contains_profanity(s)
        })
        .unwrap_or_else(|| random_poker_alias(seed));

    let suffixes = [" 2", " 7", " 99", " 21", " Pro", " Ace", " 77", " 88"];
    let mut out = Vec::with_capacity(suffixes.len() + 6);
    for suffix in suffixes {
        let cand = append_name_suffix(&clean_base, suffix);
        if cand.chars().count() >= MIN_PLAYER_NAME_LEN && !is_reserved_player_name(&cand) {
            out.push(cand);
        }
    }
    for offset in 0..6u64 {
        let alias = random_poker_alias(seed.wrapping_add(offset.wrapping_mul(37)));
        if alias.chars().count() >= MIN_PLAYER_NAME_LEN && !is_reserved_player_name(&alias) {
            out.push(alias);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_lowercase_and_separators() {
        assert_eq!(
            normalize_player_name("shekhar dokania").as_deref(),
            Some("Shekhar Dokania")
        );
        assert_eq!(
            normalize_player_name("shekhar.pesit").as_deref(),
            Some("Shekhar Pesit")
        );
        assert_eq!(
            normalize_player_name("doe, john_jr-2").as_deref(),
            Some("Doe John Jr 2")
        );
        assert_eq!(
            normalize_player_name("JOHN DOE").as_deref(),
            Some("John Doe")
        );
        assert_eq!(
            normalize_player_name("McDonald").as_deref(),
            Some("McDonald")
        );
    }

    #[test]
    fn unifies_max_length_at_24_chars_and_strips_invisibles() {
        let long = "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        let norm = normalize_player_name(long).expect("non-empty");
        assert_eq!(norm.chars().count(), MAX_PLAYER_NAME_LEN);
        assert_eq!(
            normalize_player_name("Al\u{200B}ex\u{FEFF}").as_deref(),
            Some("Alex")
        );
    }

    #[test]
    fn canonical_key_folds_spaces_separators_invisibles_and_confusables() {
        assert_eq!(canonical_player_name_key("Ace King"), "aceking");
        assert_eq!(canonical_player_name_key("AceKing"), "aceking");
        assert_eq!(canonical_player_name_key("ace_king"), "aceking");
        assert_eq!(canonical_player_name_key("A.c.e-K.i.n.g"), "aceking");
        assert_eq!(canonical_player_name_key("А\u{200B}се King"), "aceking"); // Cyrillic А, с, е
        assert_eq!(canonical_player_name_key("Αce Κing"), "aceking"); // Greek Α, Κ
        assert_eq!(canonical_player_name_key("ＡｃｅＫｉｎｇ"), "aceking"); // Fullwidth
    }

    #[test]
    fn reserved_names_and_signup_fallback_work() {
        assert!(is_reserved_player_name("Admin"));
        assert!(is_reserved_player_name("Аdmin")); // Cyrillic A
        assert!(is_reserved_player_name("Ace Kicker"));
        assert!(is_reserved_player_name("AceKicker Support"));
        assert!(is_reserved_player_name("Official Dealer"));
        assert!(is_reserved_player_name("Deleted User"));
        assert!(!is_reserved_player_name("Modern Alex"));
        assert!(!is_reserved_player_name("Pocket Aces"));

        let fallback = sanitize_signup_display_name("Admin", 42);
        assert!(!is_reserved_player_name(&fallback));
        assert!(fallback.chars().count() >= MIN_PLAYER_NAME_LEN);
        assert!(fallback.chars().count() <= MAX_PLAYER_NAME_LEN);

        let clean = sanitize_signup_display_name("Alex Rivera", 42);
        assert_eq!(clean, "Alex Rivera");
    }

    #[test]
    fn empty_or_punctuation_only_falls_back_to_cool_alias() {
        assert_eq!(normalize_player_name("...,,--"), None);
        let alias = normalize_player_name_or_random("...", 42);
        assert!(alias.contains(' '));
        assert!(alias.chars().next().is_some_and(char::is_uppercase));
    }
}
