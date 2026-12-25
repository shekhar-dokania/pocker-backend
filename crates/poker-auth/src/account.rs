//! User account model, authentication provider bindings (`PhoneE164` with `+91` DLT, `GoogleSub`,
//! `AppleSub`, `FacebookSub`), E.164 phone validation, and Apple revocation events.

use crate::types::{AuthError, Timestamp, UserId};

/// Indian Telecom DLT (Distributed Ledger Technology) compliance metadata for `+91` OTP SMS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DltConfig {
    /// Registered Principal Entity ID (e.g., 19-digit DLT PE ID).
    pub entity_id: String,
    /// Registered 6-character alphanumeric DLT header / sender ID (e.g., `"TBLFUL"`).
    pub sender_id: String,
    /// Registered DLT Content Template ID for OTP messages.
    pub otp_template_id: String,
    /// Approved DLT message template containing `{#var#}` placeholder for the OTP code.
    pub template_text: String,
}

impl DltConfig {
    /// Returns an illustrative default Indian DLT configuration for local testing/sandboxes.
    #[must_use]
    pub fn default_india_sandbox() -> Self {
        Self {
            entity_id: "1101000000000000001".to_owned(),
            sender_id: "TBLFUL".to_owned(),
            otp_template_id: "1107160000000000001".to_owned(),
            template_text: "Your Ace Kicker verification code is {#var#}. Valid for 5 minutes."
                .to_owned(),
        }
    }

    /// Validates that DLT entity, sender, and template IDs are properly populated.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.entity_id.trim().is_empty() {
            return Err(AuthError::DltConfigurationMissing(
                "entity_id is empty".to_owned(),
            ));
        }
        let sender = self.sender_id.trim();
        if sender.len() != 6 || !sender.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AuthError::DltConfigurationMissing(
                "sender_id must be 6 ASCII alphanumeric characters".to_owned(),
            ));
        }
        if self.otp_template_id.trim().is_empty() {
            return Err(AuthError::DltConfigurationMissing(
                "otp_template_id is empty".to_owned(),
            ));
        }
        if !self.template_text.contains("{#var#}") {
            return Err(AuthError::DltConfigurationMissing(
                "template_text must contain {#var#} placeholder".to_owned(),
            ));
        }
        Ok(())
    }

    /// Renders the DLT-compliant SMS body by substituting `{#var#}` with `otp_code`.
    #[must_use]
    pub fn render_otp_message(&self, otp_code: &str) -> String {
        self.template_text.replacen("{#var#}", otp_code, 1)
    }
}

/// Verified authentication provider binding attached to a `UserAccount`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthBinding {
    /// E.164 phone number authentication (`+91` requires Indian DLT metadata).
    PhoneE164 {
        /// Normalized E.164 phone number (e.g., `"+919876543210"`).
        e164: String,
        /// Indian DLT configuration used for `+91` OTP delivery.
        dlt_config: Option<DltConfig>,
    },
    /// Google Sign-In OIDC binding.
    GoogleSub {
        /// Google OIDC `sub` claim.
        subject: String,
        /// Verified email address, if provided by Google.
        email: Option<String>,
    },
    /// Apple Sign-In OIDC binding.
    AppleSub {
        /// Apple OIDC `sub` claim.
        subject: String,
        /// Email address (real or Apple private relay), if provided.
        email: Option<String>,
        /// Whether Apple's Hide My Email relay address is used.
        is_private_relay: bool,
    },
    /// Facebook Login OIDC / Graph API binding.
    FacebookSub {
        /// Facebook user ID / OIDC `sub` claim.
        subject: String,
        /// Verified email address, if granted by user.
        email: Option<String>,
    },
}

/// Core authenticated user account record (zero anonymous guest accounts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAccount {
    /// Unique user identifier.
    pub user_id: UserId,
    /// Public display name / nickname.
    pub display_name: String,
    /// Mandatory 18+ age verification confirmation flag.
    pub age_verified_18_plus: bool,
    /// Timestamp when 18+ age verification was confirmed, if completed.
    pub age_verified_at: Option<Timestamp>,
    /// Linked authentication bindings (`PhoneE164`, `GoogleSub`, `AppleSub`, `FacebookSub`).
    pub auth_providers: Vec<AuthBinding>,
    /// User IDs blocked by this account.
    pub blocked_user_ids: Vec<UserId>,
}

/// Availability evaluation result returned by display-name check endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayNameCheckResult {
    /// Whether `normalized` can be claimed by the requesting user right now.
    pub available: bool,
    /// Normalized display name preview (`2..=24` chars when valid).
    pub normalized: String,
    /// Optional human-readable reason when `available == false`.
    pub reason: Option<String>,
    /// Up to 3 guaranteed-available alternative player names when unavailable.
    pub suggestions: Vec<String>,
}

/// Profile metadata including rename cooldown status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfileMeta {
    /// Current display name.
    pub display_name: String,
    /// Whether 18+ age verification is confirmed.
    pub age_verified_18_plus: bool,
    /// Optional preset avatar identifier.
    pub avatar_id: Option<String>,
    /// Whether the user still has their one-time free initial (or post-migration) rename.
    pub free_rename_available: bool,
    /// Remaining cooldown seconds before the next manual rename (`0` when allowed now).
    pub rename_cooldown_remaining_secs: u64,
    /// Epoch seconds when the next manual rename is allowed (present when cooldown active).
    pub next_rename_available_at_secs: Option<u64>,
}

/// Apple Sign-In server-to-server notification event types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleRevocationEventType {
    /// User revoked consent for the app in Apple ID settings.
    ConsentRevoked,
    /// User deleted their Apple ID account.
    AccountDelete,
    /// User disabled email forwarding.
    EmailDisabled,
    /// User enabled email forwarding.
    EmailEnabled,
}

/// Apple Sign-In revocation/account webhook payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleRevocationEvent {
    /// Apple OIDC `sub` identifier.
    pub subject: String,
    /// Event type emitted by Apple.
    pub event_type: AppleRevocationEventType,
    /// Timestamp of the event.
    pub event_time: Timestamp,
}

/// Validates and normalizes an E.164 phone number (`+<country><subscriber>`).
///
/// Strips benign formatting characters (`' '`, `'-'`, `'('`, `')'`) after `'+'`.
/// Enforces 7..=15 digits, non-zero leading country digit, `+91` Indian mobile rules (10 national
/// digits starting with `6`..=`9`), and `+1` NANPA rules (10 national digits starting with `2`..=`9`).
pub fn validate_e164_phone(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('+') {
        return Err(AuthError::InvalidPhoneNumber(
            "E.164 phone number must start with '+'".to_owned(),
        ));
    }
    let mut normalized = String::with_capacity(trimmed.len());
    normalized.push('+');
    for ch in trimmed[1..].chars() {
        if matches!(ch, ' ' | '-' | '(' | ')') {
            continue;
        }
        if !ch.is_ascii_digit() {
            return Err(AuthError::InvalidPhoneNumber(
                "E.164 phone number must contain 7 to 15 digits after '+'".to_owned(),
            ));
        }
        normalized.push(ch);
    }
    let digits = &normalized[1..];
    if digits.len() < 7 || digits.len() > 15 {
        return Err(AuthError::InvalidPhoneNumber(
            "E.164 phone number must contain 7 to 15 digits after '+'".to_owned(),
        ));
    }
    if digits.starts_with('0') {
        return Err(AuthError::InvalidPhoneNumber(
            "E.164 country code cannot start with '0'".to_owned(),
        ));
    }
    if let Some(in_national) = digits.strip_prefix("91") {
        let first = in_national.as_bytes().first().copied().unwrap_or(0);
        if in_national.len() != 10 || !matches!(first, b'6'..=b'9') {
            return Err(AuthError::InvalidPhoneNumber(
                "Indian +91 mobile number must have 10 digits starting with 6-9".to_owned(),
            ));
        }
    } else if let Some(nanpa_national) = digits.strip_prefix('1') {
        let first = nanpa_national.as_bytes().first().copied().unwrap_or(0);
        if nanpa_national.len() != 10 || !matches!(first, b'2'..=b'9') {
            return Err(AuthError::InvalidPhoneNumber(
                "NANPA +1 phone number must have 10 national digits starting with 2-9".to_owned(),
            ));
        }
    }
    Ok(normalized)
}

/// Standard 3-digit ITU-T E.164 calling codes.
const ITU_3_DIGIT_CALLING_CODES: &[&str] = &[
    "211", "212", "213", "216", "218", "220", "221", "222", "223", "224", "225", "226", "227",
    "228", "229", "230", "231", "232", "233", "234", "235", "236", "237", "238", "239", "240",
    "241", "242", "243", "244", "245", "246", "247", "248", "249", "250", "251", "252", "253",
    "254", "255", "256", "257", "258", "260", "261", "262", "263", "264", "265", "266", "267",
    "268", "269", "290", "291", "297", "298", "299", "350", "351", "352", "353", "354", "355",
    "356", "357", "358", "359", "370", "371", "372", "373", "374", "375", "376", "377", "378",
    "379", "380", "381", "382", "383", "385", "386", "387", "389", "420", "421", "423", "500",
    "501", "502", "503", "504", "505", "506", "507", "508", "509", "590", "591", "592", "593",
    "594", "595", "596", "597", "598", "599", "670", "672", "673", "674", "675", "676", "677",
    "678", "679", "680", "681", "682", "683", "685", "686", "687", "688", "689", "690", "691",
    "692", "800", "808", "850", "852", "853", "855", "856", "870", "878", "880", "881", "882",
    "883", "886", "888", "960", "961", "962", "963", "964", "965", "966", "967", "968", "970",
    "971", "972", "973", "974", "975", "976", "977", "979", "991", "992", "993", "994", "995",
    "996", "998",
];

/// Standard 2-digit ITU-T E.164 calling codes.
const ITU_2_DIGIT_CALLING_CODES: &[&str] = &[
    "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46",
    "47", "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63",
    "64", "65", "66", "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
];

/// Extracts the ITU-T E.164 numeric country calling code (longest-prefix match) from an E.164
/// phone number (with or without leading `'+'`).
#[must_use]
pub fn extract_calling_code(e164: &str) -> Option<&'static str> {
    let trimmed = e164.trim();
    let digits = trimmed.strip_prefix('+').unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() >= 3 {
        if let Some(&cc) = ITU_3_DIGIT_CALLING_CODES
            .iter()
            .find(|&&code| digits.starts_with(code))
        {
            return Some(cc);
        }
    }
    if digits.len() >= 2 {
        if let Some(&cc) = ITU_2_DIGIT_CALLING_CODES
            .iter()
            .find(|&&code| digits.starts_with(code))
        {
            return Some(cc);
        }
    }
    if digits.starts_with('1') {
        return Some("1");
    }
    if digits.starts_with('7') {
        return Some("7");
    }
    None
}

/// Masks a phone number for safe display/logging using char-safe boundaries.
///
/// For E.164 numbers with 10..=15 digits, preserves `+` + calling code + `•` bullets + last 4 digits
/// (e.g. `+1••••••2671`). For 7..=9 digit E.164 numbers, preserves `+` + calling code + `•` bullets
/// + last 2 digits (e.g. `+1••••67`). Never panics on malformed or short inputs.
#[must_use]
pub fn mask_phone_e164(e164: &str) -> String {
    let trimmed = e164.trim();
    if let Some(digits) = trimmed.strip_prefix('+') {
        if digits.bytes().all(|b| b.is_ascii_digit()) && digits.len() >= 5 {
            let suffix_len = if digits.len() >= 10 { 4 } else { 2 };
            let cc = extract_calling_code(trimmed).unwrap_or("");
            let suffix = &digits[digits.len() - suffix_len..];
            if cc.len() + suffix_len < digits.len() {
                let bullet_count = digits.len() - cc.len() - suffix_len;
                return format!("+{cc}{}{suffix}", "•".repeat(bullet_count));
            }
            let bullet_count = digits.len().saturating_sub(suffix_len);
            return format!("+{}{suffix}", "•".repeat(bullet_count));
        }
    }
    let char_count = trimmed.chars().count();
    if char_count <= 2 {
        "••••".to_owned()
    } else {
        let tail: String = trimmed
            .chars()
            .rev()
            .take(2)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("••••{tail}")
    }
}

/// Returns `true` if the normalized E.164 phone number is an Indian `+91` number.
#[must_use]
pub fn is_india_phone(e164: &str) -> bool {
    e164.starts_with("+91")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_india_and_international_e164() {
        assert_eq!(
            validate_e164_phone("+919876543210").expect("valid +91"),
            "+919876543210"
        );
        assert_eq!(
            validate_e164_phone(" +1 (415) 555-2671 ").expect("normalized +1"),
            "+14155552671"
        );
        assert_eq!(
            validate_e164_phone("+44 20 7946 0958").expect("normalized +44"),
            "+442079460958"
        );
        assert_eq!(
            validate_e164_phone("+971 50 123 4567").expect("normalized +971"),
            "+971501234567"
        );
        assert!(validate_e164_phone("9876543210").is_err());
        assert!(validate_e164_phone("+911234567890").is_err());
        assert!(validate_e164_phone("+9198765").is_err());
        assert!(validate_e164_phone("+012345678").is_err());
        // +1 NANPA checks
        assert!(validate_e164_phone("+10123456789").is_err());
        assert!(validate_e164_phone("+11123456789").is_err());
        assert!(validate_e164_phone("+141555526").is_err());
        assert!(validate_e164_phone("+141555526710").is_err());
    }

    #[test]
    fn extracts_itu_calling_codes() {
        assert_eq!(extract_calling_code("+14155552671"), Some("1"));
        assert_eq!(extract_calling_code("+79161234567"), Some("7"));
        assert_eq!(extract_calling_code("+919876543210"), Some("91"));
        assert_eq!(extract_calling_code("+442079460958"), Some("44"));
        assert_eq!(extract_calling_code("+6581234567"), Some("65"));
        assert_eq!(extract_calling_code("+971501234567"), Some("971"));
        assert_eq!(extract_calling_code("+353871234567"), Some("353"));
        assert_eq!(extract_calling_code("+85291234567"), Some("852"));
        assert_eq!(extract_calling_code("+886912345678"), Some("886"));
        assert_eq!(extract_calling_code("+012345678"), None);
        assert_eq!(extract_calling_code("invalid"), None);
    }

    #[test]
    fn masks_e164_phones_safely() {
        assert_eq!(mask_phone_e164("+14155552671"), "+1••••••2671");
        assert_eq!(mask_phone_e164("+919876543210"), "+91••••••3210");
        assert_eq!(mask_phone_e164("+971501234567"), "+971•••••4567");
        assert_eq!(mask_phone_e164("+1234567"), "+1••••67");
        assert_eq!(mask_phone_e164("+3531234"), "+353••34");
        assert_eq!(mask_phone_e164(""), "••••");
        assert_eq!(mask_phone_e164("+αβγδεζη"), "••••ζη");
    }

    #[test]
    fn dlt_config_validation_and_rendering() {
        let cfg = DltConfig::default_india_sandbox();
        cfg.validate().expect("valid default DLT");
        assert!(cfg
            .render_otp_message("482910")
            .contains("482910"));

        let mut bad = cfg.clone();
        bad.sender_id = "BAD".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(AuthError::DltConfigurationMissing(_))
        ));
    }
}
