//! Deferred deep-link intent tokens (`app.domain/c/XXXXXXXX`, `app.domain/t/XXXXXX`)
//! preserved across app install and sign-in flows.

use std::collections::HashMap;

use crate::crypto::generate_opaque_token;
use crate::types::{AuthError, Timestamp, UserId};

/// Parsed destination for a Club Invite or Standalone Table deep link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepLinkTarget {
    /// Club invite link (`app.domain/c/XXXXXXXX`, 8 alphanumeric chars).
    ClubInvite {
        /// Normalized 8-character alphanumeric club invite code.
        club_code: String,
    },
    /// Standalone quick-table link (`app.domain/t/XXXXXX`, 6 alphanumeric chars).
    StandaloneTable {
        /// Normalized 6-character alphanumeric standalone table room code.
        table_code: String,
    },
}

impl DeepLinkTarget {
    /// Parses a deep link URL or path (`https://app.domain/c/XXXXXXXX`, `/t/XXXXXX`, etc.).
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AuthError::InvalidDeepLink("empty deep link".to_owned()));
        }

        // Strip scheme + authority if present, keeping path before '?' or '#'.
        let without_query = trimmed
            .split(['?', '#'])
            .next()
            .unwrap_or(trimmed);

        let path = if let Some(idx) = without_query.find("://") {
            let after_scheme = &without_query[idx + 3..];
            match after_scheme.find('/') {
                Some(slash) => &after_scheme[slash..],
                None => {
                    return Err(AuthError::InvalidDeepLink(
                        "deep link URL missing path".to_owned(),
                    ));
                }
            }
        } else if without_query.starts_with('/') {
            without_query
        } else if let Some(slash) = without_query.find('/') {
            // e.g., "app.domain/c/XXXXXXXX"
            &without_query[slash..]
        } else {
            return Err(AuthError::InvalidDeepLink(
                "expected /c/XXXXXXXX or /t/XXXXXX path".to_owned(),
            ));
        };

        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.len() != 2 {
            return Err(AuthError::InvalidDeepLink(
                "deep link path must be /c/<8-char> or /t/<6-char>".to_owned(),
            ));
        }

        let kind = segments[0];
        let code = segments[1];
        if !code.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AuthError::InvalidDeepLink(
                "deep link code must be ASCII alphanumeric".to_owned(),
            ));
        }

        match kind {
            "c" => {
                if code.len() != 8 {
                    return Err(AuthError::InvalidDeepLink(
                        "club invite code /c/XXXXXXXX must be 8 characters".to_owned(),
                    ));
                }
                Ok(Self::ClubInvite {
                    club_code: code.to_ascii_uppercase(),
                })
            }
            "t" => {
                if code.len() != 6 {
                    return Err(AuthError::InvalidDeepLink(
                        "standalone table code /t/XXXXXX must be 6 characters".to_owned(),
                    ));
                }
                Ok(Self::StandaloneTable {
                    table_code: code.to_ascii_uppercase(),
                })
            }
            _ => Err(AuthError::InvalidDeepLink(format!(
                "unsupported deep link prefix '/{kind}/'"
            ))),
        }
    }

    /// Formats the canonical path representation (`/c/XXXXXXXX` or `/t/XXXXXX`).
    #[must_use]
    pub fn canonical_path(&self) -> String {
        match self {
            Self::ClubInvite { club_code } => format!("/c/{club_code}"),
            Self::StandaloneTable { table_code } => format!("/t/{table_code}"),
        }
    }
}

/// Stored deferred deep-link intent captured before install/login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredDeepLinkIntent {
    /// Opaque intent token returned to the pre-auth client / install referrer.
    pub intent_token: String,
    /// Parsed deep-link target.
    pub target: DeepLinkTarget,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Expiration timestamp.
    pub expires_at: Timestamp,
    /// Authenticated user that claimed this intent, if already resolved.
    pub claimed_by: Option<UserId>,
    /// Timestamp when the intent was resolved.
    pub claimed_at: Option<Timestamp>,
}

/// In-memory registry of deferred deep-link intent tokens.
#[derive(Default)]
pub struct DeepLinkRegistry {
    intents: HashMap<String, DeferredDeepLinkIntent>,
}

impl DeepLinkRegistry {
    /// Creates an empty [`DeepLinkRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses `raw_url_or_path` and stores a single-use deferred intent valid for `ttl_secs`.
    pub fn create_intent(
        &mut self,
        raw_url_or_path: &str,
        now: Timestamp,
        ttl_secs: u64,
    ) -> Result<DeferredDeepLinkIntent, AuthError> {
        let target = DeepLinkTarget::parse(raw_url_or_path)?;
        let token = format!("dli_{}", generate_opaque_token(18));
        let intent = DeferredDeepLinkIntent {
            intent_token: token.clone(),
            target,
            created_at: now,
            expires_at: now.saturating_add_secs(ttl_secs),
            claimed_by: None,
            claimed_at: None,
        };
        self.intents.insert(token, intent.clone());
        Ok(intent)
    }

    /// Resolves and consumes a deferred intent token for an authenticated `user_id`.
    pub fn resolve_intent(
        &mut self,
        intent_token: &str,
        user_id: UserId,
        now: Timestamp,
    ) -> Result<DeepLinkTarget, AuthError> {
        let intent = self
            .intents
            .get_mut(intent_token)
            .ok_or(AuthError::DeepLinkNotFound)?;

        if intent.claimed_by.is_some() {
            return Err(AuthError::DeepLinkAlreadyConsumed);
        }
        if now >= intent.expires_at {
            return Err(AuthError::DeepLinkExpired);
        }

        intent.claimed_by = Some(user_id);
        intent.claimed_at = Some(now);
        Ok(intent.target.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_club_and_table_deep_links() {
        assert_eq!(
            DeepLinkTarget::parse("https://app.domain/c/ab12cd34?utm=wa").expect("club"),
            DeepLinkTarget::ClubInvite {
                club_code: "AB12CD34".to_owned()
            }
        );
        assert_eq!(
            DeepLinkTarget::parse("app.domain/t/xyz789").expect("table"),
            DeepLinkTarget::StandaloneTable {
                table_code: "XYZ789".to_owned()
            }
        );
        assert_eq!(
            DeepLinkTarget::parse("/c/12345678").expect("relative"),
            DeepLinkTarget::ClubInvite {
                club_code: "12345678".to_owned()
            }
        );

        assert!(DeepLinkTarget::parse("/c/short").is_err());
        assert!(DeepLinkTarget::parse("/t/toolong12").is_err());
        assert!(DeepLinkTarget::parse("/h/12345678").is_err());
    }

    #[test]
    fn deferred_intent_single_use_and_expiry() {
        let mut reg = DeepLinkRegistry::new();
        let t0 = Timestamp::from_secs(1_000);
        let intent = reg
            .create_intent("app.domain/c/CLUB9988", t0, 300)
            .expect("create");

        let resolved = reg
            .resolve_intent(&intent.intent_token, UserId(5), t0.saturating_add_secs(50))
            .expect("resolve");
        assert_eq!(
            resolved,
            DeepLinkTarget::ClubInvite {
                club_code: "CLUB9988".to_owned()
            }
        );

        // Second use rejected
        assert_eq!(
            reg.resolve_intent(&intent.intent_token, UserId(5), t0.saturating_add_secs(60)),
            Err(AuthError::DeepLinkAlreadyConsumed)
        );

        // Expired intent rejected
        let expired = reg
            .create_intent("/t/TBL123", t0, 10)
            .expect("create2");
        assert_eq!(
            reg.resolve_intent(&expired.intent_token, UserId(6), t0.saturating_add_secs(10)),
            Err(AuthError::DeepLinkExpired)
        );
    }
}
