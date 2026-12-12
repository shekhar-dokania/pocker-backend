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
            template_text: "Your Club Poker verification code is {#var#}. Valid for 5 minutes."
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
/// For `+91` Indian numbers, enforces 10 subscriber digits starting with `6`..=`9`.
pub fn validate_e164_phone(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('+') {
        return Err(AuthError::InvalidPhoneNumber(
            "E.164 phone number must start with '+'".to_owned(),
        ));
    }
    let digits = &trimmed[1..];
    if digits.len() < 7 || digits.len() > 15 || !digits.bytes().all(|b| b.is_ascii_digit()) {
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
    }
    Ok(trimmed.to_owned())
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
            validate_e164_phone("+14155552671").expect("valid +1"),
            "+14155552671"
        );
        assert!(validate_e164_phone("9876543210").is_err());
        assert!(validate_e164_phone("+911234567890").is_err());
        assert!(validate_e164_phone("+9198765").is_err());
        assert!(validate_e164_phone("+012345678").is_err());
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
