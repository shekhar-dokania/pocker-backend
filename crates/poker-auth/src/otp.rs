//! Sliding-window OTP rate limiter (`3 OTPs / 10 min`, `5 failed verifies -> 15 min cooldown`)
//! and single-use OTP challenge tracking.

use std::collections::{HashMap, VecDeque};

use crate::crypto::{constant_time_eq, generate_numeric_otp};
use crate::types::{AuthError, Timestamp};

/// Configuration for OTP issuance, rate limiting, and brute-force lockout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpConfig {
    /// Maximum OTP send requests allowed per sliding window per phone or IP (default: `3`).
    pub max_sends_per_window: usize,
    /// Sliding window duration in seconds for OTP send rate limiting (default: `600` = 10 min).
    pub send_window_secs: u64,
    /// Maximum consecutive/windowed failed OTP verifications before lockout (default: `5`).
    pub max_failed_verifies: usize,
    /// Window in seconds over which failed OTP verification attempts accumulate (default: `900` = 15 min).
    pub failure_window_secs: u64,
    /// Cooldown lockout duration in seconds after hitting `max_failed_verifies` (default: `900` = 15 min).
    pub verify_cooldown_secs: u64,
    /// Validity duration of a single OTP challenge in seconds (default: `300` = 5 min).
    pub otp_ttl_secs: u64,
    /// Number of digits in generated numeric OTP codes (default: `6`).
    pub otp_digits: usize,
}

impl Default for OtpConfig {
    fn default() -> Self {
        Self {
            max_sends_per_window: 3,
            send_window_secs: 600,
            max_failed_verifies: 5,
            failure_window_secs: 900,
            verify_cooldown_secs: 900,
            otp_ttl_secs: 300,
            otp_digits: 6,
        }
    }
}

/// Active OTP challenge waiting to be verified for a phone number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpChallenge {
    /// Normalized E.164 phone number.
    pub e164: String,
    /// Expected OTP code.
    pub code: String,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Expiration timestamp.
    pub expires_at: Timestamp,
}

/// Summary returned when an OTP challenge is issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpDispatchInfo {
    /// Normalized E.164 phone number.
    pub e164: String,
    /// Provider receipt message ID.
    pub provider_message_id: String,
    /// Timestamp when the OTP challenge expires.
    pub expires_at: Timestamp,
}

#[derive(Default)]
struct VerifyLockState {
    failures: VecDeque<Timestamp>,
    locked_until: Option<Timestamp>,
}

/// In-memory sliding-window OTP rate limiter and challenge store.
///
/// Mirrors the Redis sliding-window design specified in Module 05:
/// - `3 OTPs / 10 min` per phone number AND per IP address
/// - `5 failed verifies -> 15 min cooldown`
pub struct SlidingWindowOtpRateLimiter {
    config: OtpConfig,
    phone_sends: HashMap<String, VecDeque<Timestamp>>,
    ip_sends: HashMap<String, VecDeque<Timestamp>>,
    verify_locks: HashMap<String, VerifyLockState>,
    challenges: HashMap<String, OtpChallenge>,
}

impl SlidingWindowOtpRateLimiter {
    /// Creates a new rate limiter with the provided [`OtpConfig`].
    #[must_use]
    pub fn new(config: OtpConfig) -> Self {
        Self {
            config,
            phone_sends: HashMap::new(),
            ip_sends: HashMap::new(),
            verify_locks: HashMap::new(),
            challenges: HashMap::new(),
        }
    }

    /// Checks whether a phone number is currently in OTP verification lockout.
    pub fn check_not_locked_out(&self, e164: &str, now: Timestamp) -> Result<(), AuthError> {
        if let Some(state) = self.verify_locks.get(e164) {
            if let Some(until) = state.locked_until {
                if now < until {
                    return Err(AuthError::OtpLockedOut {
                        retry_after_secs: until.as_secs().saturating_sub(now.as_secs()).max(1),
                    });
                }
            }
        }
        Ok(())
    }

    /// Checks sliding-window send limits for `(e164, ip_addr)` and, if permitted, records the
    /// send attempt and generates a fresh single-use [`OtpChallenge`].
    pub fn check_and_issue_challenge(
        &mut self,
        e164: &str,
        ip_addr: &str,
        now: Timestamp,
    ) -> Result<OtpChallenge, AuthError> {
        self.check_not_locked_out(e164, now)?;

        let window = self.config.send_window_secs;
        let max_sends = self.config.max_sends_per_window;

        if let Some(retry) = check_window_limit(self.phone_sends.get_mut(e164), now, window, max_sends)
        {
            return Err(AuthError::OtpRateLimited {
                retry_after_secs: retry,
            });
        }

        if let Some(retry) = check_window_limit(self.ip_sends.get_mut(ip_addr), now, window, max_sends)
        {
            return Err(AuthError::OtpRateLimited {
                retry_after_secs: retry,
            });
        }

        self.phone_sends
            .entry(e164.to_owned())
            .or_default()
            .push_back(now);
        self.ip_sends
            .entry(ip_addr.to_owned())
            .or_default()
            .push_back(now);

        let challenge = OtpChallenge {
            e164: e164.to_owned(),
            code: generate_numeric_otp(self.config.otp_digits),
            created_at: now,
            expires_at: now.saturating_add_secs(self.config.otp_ttl_secs),
        };
        self.challenges.insert(e164.to_owned(), challenge.clone());
        Ok(challenge)
    }

    /// Rolls back a recorded send slot (e.g., if the SMS provider failed before sending).
    pub fn rollback_last_send(&mut self, e164: &str, ip_addr: &str) {
        if let Some(q) = self.phone_sends.get_mut(e164) {
            let _ = q.pop_back();
        }
        if let Some(q) = self.ip_sends.get_mut(ip_addr) {
            let _ = q.pop_back();
        }
        self.challenges.remove(e164);
    }

    /// Verifies `submitted_code` against the active challenge for `e164`, enforcing brute-force
    /// lockout after `max_failed_verifies` incorrect attempts.
    pub fn verify_code(
        &mut self,
        e164: &str,
        submitted_code: &str,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.check_not_locked_out(e164, now)?;

        let Some(challenge) = self.challenges.get(e164).cloned() else {
            return Err(AuthError::OtpChallengeExpired);
        };

        if now >= challenge.expires_at {
            self.challenges.remove(e164);
            return Err(AuthError::OtpChallengeExpired);
        }

        if constant_time_eq(challenge.code.as_bytes(), submitted_code.trim().as_bytes()) {
            self.challenges.remove(e164);
            self.verify_locks.remove(e164);
            return Ok(());
        }

        // Record failed verification attempt in sliding failure window.
        let lock_state = self.verify_locks.entry(e164.to_owned()).or_default();
        if let Some(until) = lock_state.locked_until {
            if now >= until {
                lock_state.locked_until = None;
            }
        }
        prune_old(&mut lock_state.failures, now, self.config.failure_window_secs);
        lock_state.failures.push_back(now);

        if lock_state.failures.len() >= self.config.max_failed_verifies {
            lock_state.failures.clear();
            lock_state.locked_until = Some(now.saturating_add_secs(self.config.verify_cooldown_secs));
            return Err(AuthError::OtpLockedOut {
                retry_after_secs: self.config.verify_cooldown_secs,
            });
        }

        Err(AuthError::InvalidOtpCode)
    }
}

fn prune_old(queue: &mut VecDeque<Timestamp>, now: Timestamp, window_secs: u64) {
    while let Some(&front) = queue.front() {
        if now.as_secs().saturating_sub(front.as_secs()) >= window_secs {
            queue.pop_front();
        } else {
            break;
        }
    }
}

fn check_window_limit(
    queue: Option<&mut VecDeque<Timestamp>>,
    now: Timestamp,
    window_secs: u64,
    max_attempts: usize,
) -> Option<u64> {
    let q = queue?;
    prune_old(q, now, window_secs);
    if q.len() >= max_attempts {
        let oldest = q.front().copied().unwrap_or(now);
        let unlock_at = oldest.as_secs().saturating_add(window_secs);
        let retry = unlock_at.saturating_sub(now.as_secs()).max(1);
        Some(retry)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_limits_per_phone_and_ip() {
        let mut limiter = SlidingWindowOtpRateLimiter::new(OtpConfig::default());
        let t0 = Timestamp::from_secs(10_000);

        // 3 sends succeed
        for i in 0..3 {
            limiter
                .check_and_issue_challenge("+919876543210", "1.2.3.4", t0.saturating_add_secs(i * 60))
                .expect("within limit");
        }

        // 4th send on same phone fails even from different IP
        let err = limiter
            .check_and_issue_challenge("+919876543210", "5.6.7.8", t0.saturating_add_secs(200))
            .unwrap_err();
        assert_eq!(
            err,
            AuthError::OtpRateLimited {
                retry_after_secs: 400
            }
        );

        // Different phone from original IP is also blocked by IP limit
        let ip_err = limiter
            .check_and_issue_challenge("+919876543211", "1.2.3.4", t0.saturating_add_secs(200))
            .unwrap_err();
        assert!(matches!(ip_err, AuthError::OtpRateLimited { .. }));

        // After 10 minutes from first send, slot opens
        limiter
            .check_and_issue_challenge("+919876543210", "1.2.3.4", t0.saturating_add_secs(600))
            .expect("window slid forward");
    }

    #[test]
    fn five_failed_verifies_trigger_fifteen_minute_cooldown() {
        let mut limiter = SlidingWindowOtpRateLimiter::new(OtpConfig::default());
        let t0 = Timestamp::from_secs(20_000);
        let ch = limiter
            .check_and_issue_challenge("+919876543210", "10.0.0.1", t0)
            .expect("issued");

        for _ in 0..4 {
            assert_eq!(
                limiter.verify_code("+919876543210", "000000", t0.saturating_add_secs(10)),
                Err(AuthError::InvalidOtpCode)
            );
        }

        // 5th wrong attempt triggers 15m (900s) lockout
        assert_eq!(
            limiter.verify_code("+919876543210", "000000", t0.saturating_add_secs(15)),
            Err(AuthError::OtpLockedOut {
                retry_after_secs: 900
            })
        );

        // Even the real code is rejected during cooldown
        assert!(matches!(
            limiter.verify_code("+919876543210", &ch.code, t0.saturating_add_secs(500)),
            Err(AuthError::OtpLockedOut { .. })
        ));

        // Issuing a new OTP is also blocked during cooldown
        assert!(matches!(
            limiter.check_and_issue_challenge(
                "+919876543210",
                "10.0.0.2",
                t0.saturating_add_secs(500)
            ),
            Err(AuthError::OtpLockedOut { .. })
        ));

        // After 900s cooldown expires, can issue and verify
        let ch2 = limiter
            .check_and_issue_challenge("+919876543210", "10.0.0.2", t0.saturating_add_secs(916))
            .expect("cooldown elapsed");
        limiter
            .verify_code("+919876543210", &ch2.code, t0.saturating_add_secs(920))
            .expect("valid after cooldown");
    }
}
