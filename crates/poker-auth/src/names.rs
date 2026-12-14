//! Player display name normalization and cool random poker alias generation.

const ADJECTIVES: [&str; 16] = [
    "Ace", "Royal", "Velvet", "Golden", "River", "Flop", "Pocket", "AllIn",
    "Lucky", "Shadow", "Silver", "Crimson", "Emerald", "Turbo", "Diamond", "Midnight",
];

const NOUNS: [&str; 16] = [
    "Shark", "Maverick", "Fox", "Titan", "Falcon", "Wizard", "Knight", "Viper",
    "Eagle", "Wolf", "Baron", "Jack", "Joker", "Phantom", "Hawk", "Crown",
];

/// Normalize a player display name or club nickname:
/// - Replaces separator punctuation (`.`, `,`, `_`, `-`, `+`, `/`, `\`) with spaces.
/// - Strips remaining non-alphanumeric characters (keeping spaces).
/// - Capitalizes each word (preserving intentional mixed-case such as `McDonald`).
/// - Truncates to 32 characters and returns `None` if nothing remains.
pub fn normalize_player_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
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
    let truncated: String = joined.chars().take(32).collect();
    let final_str = truncated.trim().to_owned();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str)
    }
}

/// Generate a deterministic-from-seed cool 2-word poker alias (e.g. `"River Shark"`).
pub fn random_poker_alias(seed: u64) -> String {
    let mixed = seed
        .wrapping_add(0x9E37_79B9_7F4A_7C15)
        .wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let adj_idx = ((mixed >> 4) as usize) % ADJECTIVES.len();
    let noun_idx = ((mixed >> 12) as usize) % NOUNS.len();
    format!("{} {}", ADJECTIVES[adj_idx], NOUNS[noun_idx])
}

/// Normalize `raw`, falling back to [`random_poker_alias`] if empty after sanitization.
pub fn normalize_player_name_or_random(raw: &str, seed: u64) -> String {
    normalize_player_name(raw).unwrap_or_else(|| random_poker_alias(seed))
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
    fn empty_or_punctuation_only_falls_back_to_cool_alias() {
        assert_eq!(normalize_player_name("...,,--"), None);
        let alias = normalize_player_name_or_random("...", 42);
        assert!(alias.contains(' '));
        assert!(alias.chars().next().is_some_and(char::is_uppercase));
    }
}
