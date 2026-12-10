//! Invite-only Club invite links and 8-character Club Codes (`app.domain/c/XXXXXXXX`).

use poker_auth::crypto::generate_opaque_token;
use poker_auth::{ClubId, Timestamp, UserId};

use crate::types::{ClubError, InviteId};

/// Approval policy attached to a Club Invite Link or 8-char Club Code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteApprovalMode {
    /// Default mode: invited authenticated user enters the Pending Requests queue for Admin approval.
    ApprovalQueue,
    /// Auto-approves joining into `Active` status, optionally constrained by expiry and/or max uses.
    AutoApprove {
        /// Optional expiration timestamp (`None` = does not expire).
        expires_at: Option<Timestamp>,
        /// Optional maximum redemptions (`Some(1)` = single-use token).
        max_uses: Option<u32>,
    },
}

/// Invite link / 8-character Club Code record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubInviteLink {
    /// Unique invite record identifier.
    pub invite_id: InviteId,
    /// Target club identifier.
    pub club_id: ClubId,
    /// 8-character uppercase ASCII alphanumeric club code (for `/c/XXXXXXXX` links).
    pub code: String,
    /// Approval & expiry behavior for this invite.
    pub mode: InviteApprovalMode,
    /// Number of times this invite has been redeemed.
    pub uses_count: u32,
    /// Whether an Admin has explicitly revoked this invite.
    pub revoked: bool,
    /// Admin who issued the invite.
    pub created_by: UserId,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl ClubInviteLink {
    /// Returns the shareable deep-link path (`/c/XXXXXXXX`).
    #[must_use]
    pub fn deep_link_path(&self) -> String {
        format!("/c/{}", self.code)
    }

    /// Validates that this invite can be redeemed at `now`.
    pub fn check_redeemable(&self, now: Timestamp) -> Result<(), ClubError> {
        if self.revoked {
            return Err(ClubError::InviteRevoked);
        }
        if let InviteApprovalMode::AutoApprove {
            expires_at,
            max_uses,
        } = self.mode
        {
            if let Some(exp) = expires_at {
                if now >= exp {
                    return Err(ClubError::InviteExpired);
                }
            }
            if let Some(limit) = max_uses {
                if self.uses_count >= limit {
                    return Err(ClubError::InviteExhausted);
                }
            }
        }
        Ok(())
    }
}

/// Validates and normalizes an 8-character alphanumeric Club Code.
pub fn normalize_club_code(raw: &str) -> Result<String, ClubError> {
    let trimmed = raw.trim();
    let code = trimmed
        .strip_prefix("/c/")
        .or_else(|| trimmed.strip_prefix("c/"))
        .unwrap_or(trimmed);
    if code.len() != 8 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(ClubError::InvalidOperation(
            "club code must be exactly 8 ASCII alphanumeric characters".to_owned(),
        ));
    }
    Ok(code.to_ascii_uppercase())
}

/// Generates an 8-character uppercase alphanumeric Club Code avoiding visually ambiguous `0/O/1/I`.
#[must_use]
pub fn generate_club_code() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let token = generate_opaque_token(12);
    let mut out = String::with_capacity(8);
    for b in token.bytes() {
        let ch = ALPHABET[(b as usize) % ALPHABET.len()] as char;
        out.push(ch);
        if out.len() == 8 {
            break;
        }
    }
    while out.len() < 8 {
        out.push('7');
    }
    out
}
