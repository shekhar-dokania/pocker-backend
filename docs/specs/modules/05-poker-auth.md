# Module 05: `poker-auth` — Identity, Age Gate, Moderation & Grievance

> **Dependencies:** Independent service module (Postgres, Redis, SMS/OAuth ports).
> **PRD Coverage:** §4 (Mandatory auth, Phone OTP DLT, Google/Apple Sign-In, 18+ gate, deep-link continuity, single active seat binding), §12.1–12.2 (Session reminders, Tier-1 Grievance Redressal, UGC moderation)

---

## 1. Responsibilities & Boundaries

- Enforces **authenticated-only access** (zero anonymous guest tokens).
- Integrates Phone OTP (`+91` Indian DLT-compliant sender/template IDs + international E.164), Google Sign-In (OIDC), and Apple Sign-In (OIDC + revocation webhook).
- Issues short-lived JWT access tokens + rotating refresh tokens; maintains active device/seat session bindings.
- Enforces the mandatory **18+ Age Verification Gate** before granting `GameplayScope` claims.
- Stores deferred deep-link intents (`app.domain/c/XXXXXXXX`, `app.domain/t/XXXXXX`) across sign-in/install flows.
- Houses compliance & safety utilities: session play-time reminder thresholds, UGC profanity filter / Mute / Block / Report APIs, and Tier-1 Grievance Redressal ticket tracking.

---

## 2. Core Data Model & Interfaces

```rust
pub struct UserAccount {
    pub user_id: UserId,
    pub display_name: String,
    pub age_verified_18_plus: bool,
    pub age_verified_at: Option<Timestamp>,
    pub auth_providers: Vec<AuthBinding>, // PhoneE164 | GoogleSub | AppleSub
    pub blocked_user_ids: Vec<UserId>,
}

pub trait AuthPort: Send + Sync {
    async fn verify_jwt(&self, token: &str) -> Result<AuthClaims, AuthError>;
    async fn require_gameplay_eligible(&self, user_id: UserId) -> Result<(), AuthError>; // Checks 18+ gate & global suspension
    async fn register_active_table_device(&self, user_id: UserId, table_id: TableId, conn_id: ConnId) -> Result<Option<ConnId>, AuthError>;
}
```

### Auth & Safety Flows
1. **OTP Rate Limiting & DLT:**
   - Redis sliding-window rate limits per phone number and IP (`3 OTPs / 10 min`, `5 failed verifies -> 15 min cooldown`).
   - Pluggable `SmsProviderPort` configured with Indian DLT `entity_id` and `template_id`s.
2. **18+ Gate Enforcement:**
   - Fresh accounts authenticate with `age_verified_18_plus = false`. API middleware rejects Club Join / Table Seat endpoints with `403 AgeVerificationRequired` until the user explicitly confirms 18+.
3. **UGC Moderation & Grievance Redressal:**
   - `ModerationFilter::sanitize_or_reject(text)` applied to Club names, announcements, nicknames, and table chat.
   - `ReportAbuse` & `GrievanceTicket` endpoints storing Ticket ID, category, timestamps, SLA status, and Grievance Officer contact metadata.
   - `PlayTimeReminderConfig`: tracks continuous session duration (`2–3 hr` default) and emits non-blocking reminder flags to clients.

---

## 3. Testing Requirements

- `MockSmsProvider` and `MockOidcVerifier` for full headless integration tests.
- Verify `age_verified_18_plus == false` blocks table seating and club entry.
- Verify `register_active_table_device` returns the prior `ConnId` for clean multi-device seat takeover.
- Verify OTP brute-force lockout and profanity filter rejection.
