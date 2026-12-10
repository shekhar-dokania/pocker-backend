# Product Requirements Document (PRD): Private Poker Hosting Platform (MVP v1.4)

| Field | Details |
| :--- | :--- |
| **Product Name** | Club Poker |
| **Document Version** | 1.4 — **Frozen for Technical Design (TDD)** |
| **Launch Market** | India-First (built on a globally extensible multi-region architecture) |
| **Target Platforms** | Native Android (Primary), Native iOS, Lightweight Web Client *(Authenticated Join & Replay Viewer)* |
| **Authentication Policy** | Authenticated Users Only (No anonymous guest sessions) |
| **Monetization Model** | Host / Club Owner–Funded Consumable In-App Credits ("Hosting Credits") |
| **Player Cost** | Free to join clubs and play |
| **Regulatory Posture** | Online Social Game (OSG) / Play-Money Utility Software (No real-money custody, stakes, wagering, or in-app rake; any community management remains offline) |

---

## 1. Executive Summary

Project TableFuel is a high-performance private poker platform engineered for hosts and community organizers running real-time games for friends and private clubs. Built first for India's mobile-heavy network environment on a globally extensible architecture, TableFuel replaces lagging social poker apps and manual spreadsheets with a crisp, fault-tolerant table experience where **players play for free** and **hosts / club owners purchase consumable Hosting Credits** to fund active table runtime and advanced game rules.

MVP v1.4 combines **Invite-Only Clubs**, a **Persistent Club Ledger**, and a first-class **Hand History & Visual Replayer** while keeping scope tightly focused by deferring anti-collusion suites to v2.0+. This ensures maximum engineering investment in ultra-low latency, high throughput, mid-hand fault tolerance, connection recovery, and poor-network resilience.

The MVP rests on five core pillars:
1. **Invite-Only Club Operations:** Centralized authenticated member onboarding, role-based floor delegation, reusable table templates, and club-wide table defaults.
2. **Persistent Virtual Chip Ledger:** Automatic session and multi-session virtual chip accounting with clean period resets and exportable summaries for offline admin workflows.
3. **First-Class Hand History & Visual Replayer:** In-table hand review, interactive street-by-street playback, hidden-card confidentiality, and shareable read-only web replay links across all tables.
4. **Resilient Mobile Gameplay:** Graceful degradation, fast state recovery, and transparent network telemetry tailored for mid-tier Android devices and variable Indian 4G/5G cellular networks.
5. **Clean Host Monetization & India 2026 Compliance:** Predictable, metered table-time billing separating paid Hosting Credits from no-cash-value virtual Table Chips, structured as an Online Social Game.

---

## 2. Objectives, Non-Goals & Illustrative Target Metrics

### Product Objectives
* Enable a Club Admin to create an invite-only club, onboard authenticated members, and launch a live poker table from a template in under 60 seconds.
* Deliver a responsive, mobile-first poker table that handles congested cellular links, Wi-Fi-to-4G/5G handoffs, and brief mid-hand disconnects smoothly without aborting hands.
* Drive organic group-chat engagement and host retention through instant visual hand replays and an auditable virtual chip ledger.
* Launch cleanly on Google Play and the Apple App Store in India under an Online Social Game compliance posture.

### Explicit Non-Goals (MVP v1.4)
* **Anti-collusion & integrity suites:** GPS proximity gates, IP/subnet/VPN filtering, device fingerprinting, randomized seat draw, delayed name visibility, provably fair verifier UI, and behavioral ML collusion/RTA detection are deferred to v2.0+.
* **Anonymous guest play:** Unauthenticated guest sessions are not supported on Club or Standalone tables.
* **Real-money mechanics:** Handling, custodying, advertising, or facilitating real-money stakes, deposits, payouts, peer-to-peer transfers, or in-app rake collection.
* **Public liquidity & complex formats:** Public club directories, open matchmaking lobbies, player-facing virtual chip stores, multi-tier agent/sub-agent commission trees, Multi-Table Tournaments (MTTs), and native WebRTC voice/video chat.

### Illustrative Launch KPIs & Product SLAs
*(Target benchmarks to validate and tune during closed beta and India soft launch.)*

| Category | Metric | Target Benchmark |
| :--- | :--- | :--- |
| **Table Launch Speed** | Club Admin launching a templated table to first hand dealt | Under 30 seconds |
| **Host Conversion** | Hosts/Admins purchasing credits after starter grant | 15%–25% *(illustrative)* |
| **Session Reliability** | Active hands completed without forced abort due to server faults | At least 99.95% |
| **Reconnection UX** | Client state recovery after cellular/Wi-Fi network switch | Under 2 seconds typical |
| **Domestic Latency** | Client-to-server RTT across major Indian metros (Mumbai cluster) | 20–50 ms typical |
| **Input Responsiveness** | Perceived action latency (tap to local pending state + server ack) | Under 150 ms typical |
| **Replay Availability** | Time from hand completion until hand appears in history/replayer | Under 2 seconds typical |

---

## 3. User Personas & Role Hierarchy

### 1. Club Owner (Primary Paying Customer)
* **Profile:** Organizes recurring weekly friend games or private communities (10–200+ players) coordinated via WhatsApp, Telegram, or Discord.
* **Needs:** One hub to manage trusted members, standardize house rules, fund tables from a single Hosting Credit wallet, delegate table floor operations, and export clean weekly chip ledgers.

### 2. Club Manager (Delegated Floor Operator)
* **Profile:** Trusted co-host appointed by the Club Owner.
* **Needs:** Spin up tables from pre-approved club templates, approve player buy-in requests, adjust stacks, and pause games without accessing the Owner's billing settings or club deletion controls.

### 3. Club Member / Invited Player (Free User)
* **Profile:** Invited player joining predominantly from an Android/iOS smartphone (or authenticated web fallback), often on cellular data across cities or while commuting.
* **Needs:** Instant visibility into active club tables, fast seating, smooth card animations, forgiving disconnect protection, personal ledger history, and shareable hand replays for post-game banter.

### 4. Standalone Host (Lightweight Ad-Hoc Flow)
* **Profile:** Runs an occasional one-off home game without setting up a persistent club.
* **Needs:** Launch a quick table using Hosting Credits, share a 6-character room code, review hands, and export a single-session summary when finished.

---

## 4. Authentication & Onboarding

* **Mandatory Authentication (No Guest Sessions):** Every user—Club Owners, Managers, Members, and Standalone Quick Table players—must sign in with a verified account before joining any club lobby or sitting at any table.
* **Supported Sign-In Methods:**
  * **Phone Number OTP** (`+91` default for India launch, with international country-code support; requires Indian telecom DLT sender/template registration prior to launch).
  * **Google Sign-In** (fast, zero-SMS friction on Android).
  * **Apple Sign-In** (required on iOS alongside third-party social login).
* **Age Verification Gate:** First-time account setup requires explicit **18+ age confirmation** before accessing gameplay features.
* **Deep-Link Continuity:** Tapping a Club Invite Link (`app.domain/c/XXXXXXXX`) or Standalone Table Link (`app.domain/t/XXXXXX`) preserves the target destination across app installation and authentication so users land directly on the invite confirmation screen after signing in.
* **Single Active Seat Binding:** Authenticated accounts enable reliable multi-device seat takeover, persistent hand history ownership, Club ledger reconciliation, and enforceable Club bans.

---

## 5. Club System & Community Management

Clubs act as persistent, invite-only containers for recurring communities, member permissions, reusable rule templates, and cumulative virtual chip tracking.

### 5.1 Club Creation & Invite-Only Onboarding
* **Free Club Creation:** Any authenticated user can create a Club for free (illustrative MVP soft limits: up to 3 owned clubs per account and up to 250 members per club, configurable server-side).
* **No Public Discovery:** Clubs are unlisted and unsearchable by name. Entry requires an explicit **Club Invite Link** or **8-Character Club Code** issued by a Club Admin.
* **Controlled Invite Links:** Admins can generate invite links with configurable approval rules:
  * **Approval Mode (Default):** Invited authenticated user taps the link and enters a **Pending Requests** queue for Admin approval.
  * **Single-Use / Time-Limited Auto-Approve:** Optional expiring token (e.g., valid for 24 hours or 1 use) for fast onboarding of known friends.
  * **Link Revocation:** Admins can rotate or invalidate active invite links at any time.

### 5.2 Role-Based Permissions Matrix

| Capability | Club Owner | Club Manager | Club Member |
| :--- | :---: | :---: | :---: |
| Purchase & fund Hosting Credits | Yes | No | No |
| Edit Club Default Rules & Table Templates | Yes | No | No |
| Approve / Reject / Kick / Ban Club Members | Yes | Optional *(Owner toggle)* | No |
| Appoint or Revoke Club Managers | Yes | No | No |
| Create / Close Club Tables *(from Owner wallet)* | Yes | Yes *(subject to spend cap)* | No |
| Approve Table Buy-Ins, Adjust Stacks & Pause | Yes | Yes | No |
| View Full Club Ledger & Export CSV/PNG | Yes | Optional *(Owner toggle)* | Own history only |
| Reset / Archive Club Ledger Period | Yes | No | No |
| Join Open Club Tables, View & Share Hand Replays | Yes | Yes | Yes |

### 5.3 Club Lobby & Table Templates
* **Private Club Lobby:** Members open the app directly into their joined Club(s), viewing active tables (variant, blinds, seated count, open seats/waitlist), pinned Admin announcements (e.g., *"Friday 9 PM NLH"*), recent hand bookmarks, and their personal ledger summary.
* **Reusable Table Templates:** Club Owners can save up to 5 table presets (e.g., *Standard 6-Max NLH*, *Weekend PLO4 Bomb Pot*) defining variant, seat count, blinds, clocks, stack bounds, and modifiers. Owners or Managers can launch a templated table in two taps.
* **Concurrent Tables:** A single Club can run up to 5 concurrent tables simultaneously.

### 5.4 Club-Wide Governance & Rule Enforcement
* **Club Rule Guardrails:** Club Owners can lock baseline table parameters (default turn clocks, buy-in min/max bounds, disconnect grace timers, and permitted game variants) so Managers spin up consistent games aligned with house rules.
* **Club-Wide Account Bans:** Banning a member account immediately removes them from the Club Lobby, blocks them from sitting at any table in that Club, and prevents re-entry via future invite links.
* **Member Nickname Lock & Admin Alias:** Optional Club toggle locking a member's club-specific nickname once approved—paired with private Admin alias notes—so Admins can accurately reconcile ledgers even if users alter their account display names.

---

## 6. Persistent Club Ledger & Session Accounting

The Club Ledger replaces error-prone manual spreadsheets while remaining within a play-money utility boundary.

### 6.1 Core Ledger Capabilities
* **Automatic Session Aggregation:** Whenever a Club table closes (or a player stands up and leaves a session), the system automatically records:
  * Total virtual chips requested and approved (`Chips In`)
  * Final virtual stack upon leaving (`Chips Out`)
  * Session Net Delta (`Chips Out - Chips In`, e.g., `+1,450` or `-600`)
* **Cumulative Multi-Session Ledger:** Aggregates each member's Net Delta, total hands played, and sessions attended across all Club tables within the active **Ledger Period** (e.g., weekly or monthly).
* **Ledger Visibility Split (v1.4):**
  * **Club Members** view only their own session records and cumulative personal period delta.
  * **Club Owners** (and Managers granted ledger permission) view the full Club Period Ledger across all members and hold export privileges.
* **Period Reconciliation & Archive Cycles:**
  * Club Owners can trigger **Close & Reset Period** (e.g., every Monday morning) to lock the active period into an immutable **Historical Period Archive** (retained read-only for at least 90 days) and reset active period counters to `0` for the new cycle.
* **Pre-Approved Member Stack Limits (Optional):** Admins can assign each member a per-table or per-session **Auto-Approve Chip Limit** (e.g., automatic approval up to `5,000` virtual chips; requests above that threshold route to the Admin/Manager approval queue).
* **Manual Adjustments with Public Audit Trail:** Club Owners can record manual virtual chip adjustments on the Club Ledger to correct human accounting errors. Every adjustment requires a brief reason note, records the acting Admin's ID and timestamp, and appears visibly in the affected member's ledger history.

### 6.2 Export & Compliance Guardrails
* **Shareable Exports:** Admins can export individual Session Summaries and Period Club Ledgers as formatted **PNG summary cards** or **CSV files** for offline community record-keeping.
* **Virtual-Chip Terminology Policy:** All ledgers display pure integer chip counts (`+2,500`, `-1,200`). Fiat currency symbols (`₹`, `$`, `€`, `£`), UPI/payment handles, "debt," "owe," "payout," "rake," or "settlement transfer" wording are excluded across UI and exports.

---

## 7. Monetization & Dual-Currency Architecture

### 7.1 Currency Separation
* **Hosting Credits (Paid Utility):** Consumable digital credits purchased exclusively by Club Owners / Standalone Hosts via Google Play Billing, Apple IAP, or synced web checkout. Used solely to launch and run tables. Non-transferable between accounts, non-redeemable for cash, and not wagered in gameplay.
* **Table & Club Chips (Free Virtual Counters):** Arbitrary play-money counters issued by Club Admins/Hosts with no monetary value.

### 7.2 Metered Table-Time Billing & India Launch Pricing
Creating and managing a Club is **free**; revenue scales directly with active table runtime. *(Burn rates and INR pack pricing below are illustrative launch assumptions to tune against infrastructure costs, GST, and store commissions.)*

| Table Tier | Illustrative Burn Rate | Included Capabilities |
| :--- | :--- | :--- |
| **Standard Table** | **1 Credit / hour** | 2–6 seats, NLH, standard blinds/antes, action clock, disconnect protection, Session & Club Ledger logging, **Hand History & Visual Replayer**. |
| **Pro Table** | **2 Credits / hour** | 2–9 seats, NLH + PLO4, Straddles, Bomb Pots (Single/Double Board), Run It Twice, Rabbit Hunting, Session & Club Ledger logging, **Hand History & Visual Replayer**. |
| **New Host Starter Grant** | **4 Free Credits** *(one-time)* | Allows new Club Owners or Hosts to run 1–2 full game nights before purchasing. |

* **Metering Granularity:** Credits deduct in **15-minute increments** (0.25 or 0.50 credits per block) per active table, starting only once **at least 2 players are seated and the first hand is dealt**.
* **Shared Owner Wallet (v1.4):** Multiple concurrent tables within a Club draw independently on their own 15-minute billing ticks from the Club Owner's single Hosting Credit wallet, with no per-table credit reservation/locking complexity.
* **Manager Spend Caps:** Club Owners can define a daily or per-table credit cap when granting Managers permission to open tables from the Owner's credit wallet.
* **Illustrative India Consumable Packs (INR):**
  * Starter Pack: **10 Credits — ₹199**
  * Regular Pack: **45 Credits — ₹799**
  * Club Pack: **125 Credits — ₹1,999**
  *(Multi-currency store SKU pricing enabled cleanly via Play Console / App Store Connect for future global expansion.)*
* **Platform Billing Compliance:** Mobile credit purchases use native **Google Play Billing** (supporting UPI, cards, and net banking in India) and **Apple IAP**. Cross-platform web top-ups sync to the same host balance, subject to verification against applicable storefront rules prior to submission.

### 7.3 Billing Edge Cases & Host Protections
* **Pre-Flight Balance Check:** Opening a table requires at least 1 hour of credits in the funding wallet.
* **Low-Balance Warnings:** Funding Owner (and active table Manager) receive non-intrusive toast notifications when remaining wallet runway drops to **15 minutes** and **5 minutes** remaining across active tables.
* **Graceful Hand Completion on Zero Balance:** If the shared Owner wallet reaches zero mid-hand across one or more concurrent tables, each active table completes its current hand cleanly to showdown/award, then **auto-pauses for up to 10 minutes** so the Owner can top up without losing stacks, seats, or button order.
* **Idle Table Auto-Pause:** If fewer than 2 active players remain seated at a table for 15 consecutive minutes, billing automatically pauses and notifies the host.

---

## 8. Table Rules Engine, Gameplay & Live Controls

### 8.1 Configurable Table Parameters

| Category | Configurable Parameters (v1.4) |
| :--- | :--- |
| **Game Variant** | No-Limit Texas Hold'em (NLH), Pot-Limit Omaha 4-Card (PLO4) |
| **Table Size** | 2 to 9 seats (Heads-Up, 6-Max, Full Ring) |
| **Stakes & Blinds** | Small Blind, Big Blind, optional Ante / Big Blind Ante (integer chip values) |
| **Stack Bounds** | Minimum and maximum virtual stack request limits |
| **Pacing & Clocks** | Turn action clock (10s, 15s, 20s, 30s, or Unlimited), personal Timebank (30s–60s, replenishing every N hands) |
| **Action Modifiers (Pro)** | UTG Straddle, Mississippi (Button) Straddle, Run It Twice (mutual all-in consent), Bomb Pots (manual or every N hands; Single or Double Board), Rabbit Hunting |
| **Region Pinning** | Automatic lowest-latency region selection (Mumbai primary for India launch), with extensible multi-region override architecture (e.g., Singapore, Frankfurt, US-East) |

### 8.2 Live Gameplay UX & Baseline Table Confidentiality
* **Authoritative Poker Engine:** Exact multi-way side-pot calculation, dead-button/moving-button rules, odd-chip distribution (left of dealer), and exact PLO pot-size bet limits.
* **Baseline Game Confidentiality:** All dealing uses server-side CSPRNG, and private hole cards are transmitted exclusively to the owning player's active connection. Club Owners, Managers, and spectators have no visibility into active hole cards, mucked hands, or undealt deck order.
* **Action Controls:** Crisp Fold / Check-Call / Bet-Raise buttons, customizable quick-bet presets (33%, 50%, 75%, Pot, All-In), precision slider, direct numeric keypad, and smart pre-action toggles that auto-cancel if facing escalated betting action.
* **Card Interactions:** Fast default tap-to-act controls, optional tactile swipe-to-peek hole cards, and post-hand Show One / Show Both / Muck options.
* **Waitlist Queue:** Ordered waitlist with push/in-app alert and a 45-second window to claim an opening seat.

### 8.3 In-Table Floor Controls (Host / Club Manager Drawer)
* **Seat & Buy-In Queue:** One-tap Approve / Reject for virtual chip requests exceeding a member's pre-approved stack limit.
* **Mid-Session Stack Adjustments:** Add/deduct virtual chips between hands with an immutable public system notice posted to the table feed.
* **Table Flow:** Pause/Resume clock immediately, queue a next-hand Bomb Pot, force sit-out, kick from table, or apply a Club Ban (Owner or permitted Manager).

---

## 9. Hand History & Visual Replayer (Core MVP Feature)

Hand History and Visual Replay are included across **all Standard and Pro tables** (Club and Standalone) as a foundational engagement, transparency, and group-sharing loop.

### 9.1 Access Points & Discovery
* **Live In-Table Drawer:** One-tap `"Last Hand"` shortcut and scrollable session hand list accessible without leaving an active seat. If it becomes the player's turn while reviewing a hand, an instant banner/vibration prompts them back to live action.
* **Post-Session & Club History Tab:** Authenticated players browse past hands from any session they participated in, grouped by session date and table name.
* **Quick Filters & Bookmarks:** Filter by **Starred / Bookmarked**, **Largest Pots**, **Won / Lost**, or **Showdowns**.

### 9.2 Structured Hand Record Data
Each completed hand generates an immutable, compact hand record containing:
* **Metadata:** Unique `hand_id`, timestamp, table ID/name, Club ID (if applicable), variant (NLH/PLO4), blinds/antes, straddle/bomb-pot flags, and dealer button seat.
* **Participants:** Seated players, seat positions, starting virtual stacks, ending virtual stacks, and net chip delta for the hand.
* **Street-by-Street Action Timeline:** Ordered log of every posted blind/ante, check, bet, raise, call, fold, disconnect auto-action, side-pot formation, Run It Twice / Double Board runouts, showdown evaluations, and pot distributions (including odd-chip splits).
* **Text Summary View:** Scannable street-by-street breakdown (Preflop, Flop, Turn, River, Summary) alongside the visual replayer.

### 9.3 Interactive Visual Replayer
Reuses the native/web table rendering layer so replays match live gameplay visuals:
* **Playback Controls:** Play / Pause, Step Forward / Step Backward (single-action granularity), Playback Speed (`1x`, `1.5x`, `2x`), and direct Street Jump buttons (`Pre`, `Flop`, `Turn`, `River`, `Showdown`).
* **Visual Clarity:** Running pot size (plus separated side pots), live remaining stacks, action badges, winning hand rank highlight (e.g., *Full House, Aces full of Tens*), and pot sweep animations.
* **Dual-Board / Run It Twice Support:** Cleanly renders split community boards and independent pot awards on Pro tables.

### 9.4 Card Confidentiality in History & Replays
* **Personal View Only:** Players see their own dealt hole cards across every hand they played, including folded preflop and mucked showdown hands.
* **Opponent Visibility:** Opponent hole cards appear in hand history *only* if revealed at showdown or voluntarily exposed via **Show One / Show Both**. Folded and mucked opponent hands remain face-down (`??`) in projections and replays.
* **Rabbit-Hunt Handling:** Peeked post-hand community cards are explicitly tagged as *Rabbit Hunt (Not Dealt)* rather than active board cards.
* **No Admin Backdoor:** Club Owners and Managers have zero visibility into other players' mucked or folded hole cards.

### 9.5 Sharing & Retention
* **One-Tap Shareable Replay Links:** Any participant can generate a lightweight, read-only web replay link (`app.domain/h/XXXXXXXX`) to post in WhatsApp, Telegram, or Discord—playable immediately in any mobile browser without login.
* **Share Privacy Controls:** Before generating a share link, the sharer can toggle:
  * **Show My Hole Cards** (On/Off — defaults to On for the sharer's own cards; other players' hidden cards remain masked).
  * **Anonymize Player Names** (replaces nicknames with seat labels like *Hero / Seat 2 / Seat 5*).
* **MVP Retention Policy (Illustrative Baseline):**
  * **Active Session:** Every hand dealt in the current session accessible immediately in the table drawer.
  * **Historical Archive:** Retained for **30 days** (or last **500 hands per player / club**), with Starred/Bookmarked hands pinned from rolling eviction (up to 50 bookmarks per user in MVP).

---

## 10. Poor Network Optimization & Connection Recovery UX

Engineered as a primary product differentiator for Indian 4G/5G cellular networks and global mobile play:
* **Seat-Level Connection Indicators:** Subtle color-coded signal quality icons (Good / Fair / Poor) on every player avatar so the table sees connection degradation immediately instead of assuming the app froze.
* **Automatic Disconnect Timebank:** If an active player drops during their turn, standard countdown expiry pauses and activates a dedicated **Disconnect Grace Timer** (default 20–30 seconds, configurable by Club/Host) displaying `"Reconnecting... 24s"` on their seat before executing an auto-check or auto-fold.
* **Seamless State Hydration:** When a client reconnects after a tunnel drop, elevator, or Wi-Fi-to-5G handoff, it silently replays missed sequence events (or hydrates a compact table snapshot) in place—without booting the player to the Club Lobby or requiring an app restart.
* **Optimistic Action Feedback & Deduplication:** Tapping an action button enters a clear `"Sending..."` pending state backed by client idempotency keys, preventing double-bets or accidental misclicks on high-jitter links.
* **Multi-Device Seat Takeover:** Signing into the same authenticated account on a second device (e.g., Web Client when a phone battery dies) cleanly takes over the active seat and disconnects the stale session.

---

## 11. Non-Functional Requirements (India-First, Globally Extensible)

* **Primary Regional Deployment & DR:** Initial table worker clusters pinned to **Mumbai** (`ap-south-1` / `asia-south1`) with disaster-recovery / regional failover capacity in **Hyderabad** (`ap-south-2`) or **Delhi** (`asia-south2`), built on a region-agnostic routing layer ready to add Singapore, EU, and US clusters without code rewrites.
* **Android-First Hardware Efficiency:** Smooth 60 FPS native table rendering, lean APK/AAB download footprint, and disciplined battery/thermal consumption benchmarked on mid-range Android devices during 3–5 hour sessions.
* **Low-Bandwidth Resilience:** Full gameplay responsiveness over degraded cellular networks (packet loss, high jitter, and 300–500 ms RTT) via compact binary payloads and incremental delta sync.
* **High Availability & Mid-Hand Failover:** Backend worker failures recover active table state and turn timers within a few seconds without voiding pots, exposing hidden hole cards, or forcing players to rejoin.
* **Off-Path Hand History Persistence:** Persisting hand records and indexing replays runs asynchronously off the hot betting loop so storage I/O avoids delaying the next hand.

---

## 12. Regulatory Compliance, Safety & App Store Readiness (India 2026)

### 12.1 India Online Gaming Regulatory Alignment
* **Online Social Game (OSG) Classification:** Structured as an Online Social Game under India's *Promotion and Regulation of Online Gaming Act, 2025* and *Online Gaming Rules, 2026*—zero real-money stakes, zero monetary prizes or redemption paths, and zero facilitation of cash wagering. Monetization is a non-wagered software utility fee paid by hosts to run private rooms.
* **Mandatory User Safety & Governance Controls:**
  * **18+ Age Gate:** Enforced during initial onboarding.
  * **Session Play-Time Reminders:** Lightweight configurable play-time alerts (e.g., periodic break reminders after 2–3 hours of continuous play).
  * **Tier-1 Grievance Redressal:** In-app Grievance / Support ticket flow, published Grievance Officer contact details (name, email, address), and acknowledgement/resolution tracking aligned with Indian IT and Online Gaming rules.
  * **Audit & Registration Readiness:** Maintain corporate entity records, ledger/hand audit logs, and statutory data retention readiness in case Online Gaming Authority of India (OGAI) registration or categorization review applies. *(Final Terms of Service, host disclaimers, and OGAI applicability to be reviewed by Indian gaming counsel prior to public launch.)*

### 12.2 App Store, Google Play & Telecom Readiness
* **True Native Mobile Clients:** Android and iOS apps built natively rather than thin WebView wrappers (preventing Apple Guideline 4.2 rejection).
* **Indian DLT SMS Registration:** Register company entity, sender headers, and OTP SMS templates on Indian telecom DLT portals ahead of beta launch.
* **Zero Fiat Terminology:** Copy audit excluding currency symbols, "cash-out," "rake," "deposit," "withdraw," or "debt settlement" across tables, club lobbies, hand histories, and exported ledgers.
* **UGC Moderation:** Profanity filters on Club names, announcements, nicknames, and optional table text chat, alongside one-tap Mute, Block, and Report controls.
* **App Review Sandbox Package:** Dedicated test credentials pre-loaded with Hosting Credits, an active sample Club, and a second authenticated test account so Google Play and Apple reviewers can verify sign-in, invite acceptance, table launch, live gameplay, and hand replay end-to-end.

---

## 13. Final MVP Scope Matrix (v1.4 vs. v2.0+)

| Feature Area | In Scope — MVP v1.4 (Frozen) | Deferred — v2.0+ |
| :--- | :--- | :--- |
| **Auth & Access** | Mandatory Phone OTP (DLT), Google & Apple Sign-In; 18+ age gate; no guest sessions | Passkeys / SSO enterprise leagues |
| **Community Layer** | Invite-Only Clubs, Owner/Manager/Member roles, Club Lobby, Reusable Templates (5), Concurrent Tables (5), Account-Level Club Bans, Nickname Lock | Multi-tier Agent hierarchies, Cross-Club Unions, Custom Club Branding/Felt Logos |
| **Ledger & Accounting** | Session Chip Summary + Persistent Multi-Session Club Ledger, Member-self vs. Admin-full visibility, Period Reset/Archive (90d), Auto-Approve Limits, Audit Trail, PNG/CSV Export | Lifetime Player HUDs (VPIP/PFR/3-Bet%), Club Leaderboards & Season Trophies |
| **Hand History & Replay** | **All Tables:** In-table drawer, street-by-street text view, interactive visual replayer (play/step/speed/street jump/dual-board), bookmarks/filters, read-only web replay links with anonymization, 30-day archive | All-in equity % overlays in replayer, PokerTracker/HM `.txt` bulk export, MP4 social video export |
| **Game Variants & Formats** | NLH & PLO4 (2–9 seats); Private Cash-Style Tables (Club & Standalone) | PLO5/6, Short Deck (6+), Mixed Games (HORSE), MTTs & Sit & Go (SNG) |
| **Monetization** | Consumable Hosting Credits (Shared Owner Wallet, 15-min ticks, INR IAP packs + Web sync, Manager Spend Caps, 4-credit starter grant) | Host Subscriptions, Creator VIP Passes, Cosmetics |
| **Action Rules** | Straddles (UTG/Mississippi), Bomb Pots (single/double board), Run It Twice, Rabbit Hunt | Run It Three Times, 7-2 Bounty Automation, Stand-Up / Squid Games |
| **Anti-Collusion & Integrity** | *Excluded from MVP* *(baseline server-authoritative CSPRNG dealing & per-socket hole-card isolation only)* | GPS proximity + OS anti-spoofing, IP/Subnet/VPN alerts, Device binding, Random seat draw, Delayed name visibility, Provably Fair RNG verifier UI, Async ML collusion/RTA telemetry |
| **Safety & Compliance** | India OSG posture (18+ gate, session reminders, Tier-1 Grievance Redressal, UGC moderation, zero fiat copy) | Multi-region localized regulatory modules as new markets launch |
| **Social Layer** | Club announcements, quick preset reactions, mutable table text chat | Integrated WebRTC voice/video bubbles |
