//! End-to-end integration tests for Stage 1 Player & Opponent Stats ("Table Intel & Smart HUD"):
//! 1. Extraction from real played hands (multi-street)
//! 2. Free-tier server-side redaction (Pro fields completely absent)
//! 3. `allow_opponent_hud = false` club guardrail enforcement
//! 4. 7-day trial activation (idempotent / cannot be reused)
//! 5. Credit pass atomic debit (`402 insufficient_credits` when short, `200` + unlock when funded)
//! 6. Notes CRUD (Free vs Pro gating)
//! 7. `stats.enabled = false` returns `stats_disabled` on all 7 endpoints

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService, InviteApprovalMode};
use poker_core::{BetAction, EngineCommand, TableConfig, TableId, TablePhase, UserId, Variant};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_server::{
    block_on, LaunchClubTableRequest, PokerServer, ProductionExtras, ServerConfig, ServerHandle,
    ServerServices,
};
use poker_wal::{InMemoryWalStore, WalStore};
use serde_json::{json, Value};

const ADMIN_SECRET: &str = "stats-test-admin-secret";

fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let body_bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&body_bytes).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let parsed = serde_json::from_str(resp_body.trim()).unwrap_or(Value::Null);
    (status, parsed)
}

struct TestEnv {
    addr: SocketAddr,
    handle: ServerHandle,
    auth: Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    clubs: Arc<poker_server::server::DefaultClubService>,
    sms: Arc<MockSmsProvider>,
    billing: Arc<InMemoryBillingService>,
    history: Arc<InMemoryHistoryStore>,
}

impl TestEnv {
    fn start() -> Self {
        let sms = Arc::new(MockSmsProvider::default());
        let oidc = Arc::new(MockOidcVerifier::default());
        let auth = Arc::new(InMemoryAuthService::new(
            Arc::clone(&sms),
            oidc,
            AuthServiceConfig::default(),
        ));
        let clubs = Arc::new(InMemoryClubService::new(
            Arc::clone(&auth),
            ClubLimitsConfig::default(),
        ));
        let ledger = Arc::new(InMemoryClubLedger::default());
        let billing = Arc::new(InMemoryBillingService::new());
        let wal = Arc::new(InMemoryWalStore::default());
        let history = Arc::new(InMemoryHistoryStore::default());

        let services = ServerServices::from_concrete(
            Arc::clone(&auth) as Arc<dyn AuthPort>,
            Arc::clone(&clubs) as Arc<dyn ClubPort>,
            ledger,
            Arc::clone(&billing) as Arc<dyn BillingPort>,
            wal as Arc<dyn WalStore>,
            Arc::clone(&history),
        );
        let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
        cfg.promo_admin_secret = Some(ADMIN_SECRET.to_owned());
        cfg.rate_limit_rpm = 10_000;
        let handle =
            PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
        let addr = handle.local_addr();
        Self {
            addr,
            handle,
            auth,
            clubs,
            sms,
            billing,
            history,
        }
    }

    fn login(&self, phone: &str, name: &str, ip: &str) -> (u64, String) {
        block_on(self.auth.request_phone_otp(phone, ip)).unwrap();
        let code = self.sms.last_otp_for(phone).unwrap();
        let sess = self.auth.verify_phone_otp(phone, &code, None).unwrap();
        let uid = sess.account.user_id;
        self.auth.confirm_age_18_plus(uid).unwrap();
        let _ = self.auth.update_display_name(uid, name);
        let refreshed = self.auth.refresh_session(&sess.tokens.refresh_token).unwrap();
        (uid.0, refreshed.access_token)
    }

    fn seed_credits(&self, user_id: u64, centi: u64) {
        self.billing
            .seed_balance(poker_billing::UserId::from(user_id.to_string()), centi);
    }

    fn enable_stats(&self) {
        let (st, doc) = http_json(
            self.addr,
            "PUT",
            "/v1/admin/config",
            None,
            &[("x-admin-secret", ADMIN_SECRET)],
            Some(json!({
                "patch": {
                    "stats": {
                        "enabled": true,
                        "opponent_hud_enabled": true,
                        "min_hands_for_archetype": 1,
                        "min_hands_for_reliable": 100,
                        "pro_trial_days": 7,
                        "credit_pass_24h_cost_centi": 200,
                        "credit_pass_7d_cost_centi": 500,
                        "credit_pass_30d_cost_centi": 1500
                    }
                },
                "updated_by": "stats-test"
            })),
        );
        assert_eq!(st, 200, "enable stats failed: {doc}");
        assert_eq!(doc["stats"]["enabled"], true);
    }

    fn create_club(&self, owner_uid: u64, name: &str) -> (u64, String) {
        let (info, _inv) =
            block_on(self.clubs.create_club(poker_auth::UserId(owner_uid), name, "Owner"))
                .expect("create club");
        let auto_inv = self
            .clubs
            .create_invite_link(
                info.club_id,
                poker_auth::UserId(owner_uid),
                InviteApprovalMode::AutoApprove {
                    expires_at: None,
                    max_uses: None,
                },
            )
            .expect("create invite");
        (info.club_id.0, auto_inv.code)
    }

    fn add_member(&self, invite_code: &str, member_uid: u64, name: &str) {
        let _ = block_on(self.clubs.redeem_invite(
            invite_code,
            poker_auth::UserId(member_uid),
            name,
        ))
        .expect("redeem invite");
    }

    fn launch_club_table(&self, club_id: u64, owner_uid: u64) -> TableId {
        self.seed_credits(owner_uid, 2_000);
        let cfg = TableConfig {
            variant: Variant::Nlh,
            max_seats: 6,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 400,
            max_buyin: 4_000,
            action_clock_ms: None,
            timebank_initial_ms: 0,
            timebank_max_chips: 0,
            timebank_replenish_hands: 0,
            disconnect_grace_ms: 30_000,
            allow_utg_straddle: false,
            allow_mississippi_straddle: false,
            bomb_pot_rule: None,
            allow_run_it_twice: false,
            allow_rabbit_hunt: true,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        };
        block_on(self.handle.launch_club_table_async(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club_id),
            actor_id: UserId(owner_uid),
            owner_id: UserId(owner_uid),
            table_name: "Intel Table".to_owned(),
            tier: poker_billing::TableTier::Standard,
            config: cfg,
            region: None,
        }))
        .expect("launch club table")
    }

    fn play_multi_street_hand(&self, tid: TableId, hero_uid: u64, villain_uid: u64) {
        let actor = self.handle.get_table_actor(tid).expect("table actor");
        let mut now = 1_700_000_000_000u64;
        block_on(actor.apply_command_async(
            EngineCommand::SeatPlayer {
                player_id: UserId(hero_uid),
                display_name: "Hero".to_owned(),
                seat: 0,
                buyin: 2_000,
                now_ms: now,
            },
            now,
        ))
        .expect("seat hero");
        now += 100;
        block_on(actor.apply_command_async(
            EngineCommand::SeatPlayer {
                player_id: UserId(villain_uid),
                display_name: "Villain".to_owned(),
                seat: 1,
                buyin: 2_000,
                now_ms: now,
            },
            now,
        ))
        .expect("seat villain");

        now += 100;
        let _ = block_on(actor.apply_command_async(
            EngineCommand::StartHand {
                rng_seed: [7u8; 32],
                force_bomb_pot: false,
                now_ms: now,
            },
            now,
        ))
        .expect("start hand");

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut preflop_raised = false;
        let mut flop_bet = false;
        let mut turn_bet = false;
        while Instant::now() < deadline {
            let view = block_on(actor.project_view_async(None)).expect("view");
            if view.phase != TablePhase::Betting {
                break;
            }
            let Some(acting_seat) = view.acting_seat else {
                break;
            };
            let seat_view = view.seats[usize::from(acting_seat)]
                .as_ref()
                .expect("acting player");
            let acting_uid = seat_view.player_id;
            let to_call = view.current_bet.saturating_sub(seat_view.street_bet);
            let turn_token = view.turn_token.unwrap_or(0);
            let action = match view.street {
                Some(poker_core::Street::Preflop) => {
                    if !preflop_raised {
                        preflop_raised = true;
                        BetAction::RaiseTo(60)
                    } else if to_call > 0 {
                        BetAction::Call
                    } else {
                        BetAction::Check
                    }
                }
                Some(poker_core::Street::Flop) => {
                    if view.current_bet == 0 && !flop_bet {
                        flop_bet = true;
                        BetAction::Bet(60)
                    } else if to_call > 0 {
                        BetAction::Call
                    } else {
                        BetAction::Check
                    }
                }
                Some(poker_core::Street::Turn) => {
                    if view.current_bet == 0 && !turn_bet {
                        turn_bet = true;
                        BetAction::Bet(120)
                    } else if to_call > 0 {
                        BetAction::Call
                    } else {
                        BetAction::Check
                    }
                }
                _ => {
                    if to_call > 0 {
                        BetAction::Call
                    } else {
                        BetAction::Check
                    }
                }
            };
            now += 100;
            let _ = block_on(actor.apply_command_async(
                EngineCommand::PlayerAction {
                    player_id: acting_uid,
                    turn_token,
                    action,
                    now_ms: now,
                },
                now,
            ))
            .expect("player action");
        }
        block_on(poker_history::HistoryQueryPort::flush_pending(
            self.history.as_ref(),
        ));
    }
}

#[test]
fn stats_disabled_by_default_returns_stats_disabled_on_all_endpoints() {
    let env = TestEnv::start();
    let (uid, jwt) = env.login("+15550001001", "Alice", "10.0.0.1");

    // Verify remote config exposes stats.enabled = false by default.
    let (rc_st, rc_doc) = http_json(env.addr, "GET", "/v1/config", None, &[], None);
    assert_eq!(rc_st, 200);
    assert_eq!(rc_doc["stats"]["enabled"], false);
    assert_eq!(rc_doc["stats"]["credit_pass_24h_cost_centi"], 200);
    assert_eq!(rc_doc["stats"]["credit_pass_7d_cost_centi"], 500);
    assert_eq!(rc_doc["stats"]["credit_pass_30d_cost_centi"], 1500);

    let checks: Vec<(&str, String, Option<Value>)> = vec![
        ("GET", "/v1/stats/entitlement".to_owned(), None),
        ("POST", "/v1/stats/trial".to_owned(), None),
        (
            "POST",
            "/v1/stats/redeem-pass".to_owned(),
            Some(json!({"pass_kind": "24h"})),
        ),
        ("GET", "/v1/stats/me".to_owned(), None),
        ("GET", "/v1/stats/table/1/hud".to_owned(), None),
        ("GET", format!("/v1/stats/players/{uid}"), None),
        (
            "PUT",
            format!("/v1/stats/notes/{uid}"),
            Some(json!({"color_tag": "red"})),
        ),
    ];
    for (method, path, body) in checks {
        let (st, doc) = http_json(env.addr, method, &path, Some(&jwt), &[], body);
        assert_eq!(st, 403, "{method} {path} expected 403, got {st}: {doc}");
        assert_eq!(doc["error"], "stats_disabled", "{method} {path}: {doc}");
    }
}

#[test]
fn real_hand_extraction_free_redaction_trial_credit_pass_guardrail_and_notes() {
    let env = TestEnv::start();
    env.enable_stats();

    let (owner_uid, owner_jwt) = env.login("+15550002001", "Hero", "10.0.1.1");
    let (villain_uid, villain_jwt) = env.login("+15550002002", "Villain", "10.0.1.2");
    let (club_id, invite_code) = env.create_club(owner_uid, "Intel Club");
    env.add_member(&invite_code, villain_uid, "Villain");

    let tid = env.launch_club_table(club_id, owner_uid);
    env.play_multi_street_hand(tid, owner_uid, villain_uid);

    // 1. Free-tier /v1/stats/me: basic stats present, Pro fields completely ABSENT.
    let (st, me_free) = http_json(env.addr, "GET", "/v1/stats/me", Some(&owner_jwt), &[], None);
    assert_eq!(st, 200, "stats/me free: {me_free}");
    assert_eq!(me_free["is_pro"], false);
    assert_eq!(me_free["pro_locked"], true);
    assert_eq!(me_free["hands_dealt"], 1);
    assert!(me_free["basics"]["vpip"].is_number());
    assert!(me_free["basics"]["pfr"].is_number());
    assert!(me_free["basics"]["bb_per_100"].is_number());
    assert!(me_free["archetype"]["key"].is_string());
    assert!(me_free["tournament_career"].is_object());
    let me_obj = me_free.as_object().unwrap();
    for locked_key in [
        "advanced",
        "by_position",
        "by_stack",
        "sizing",
        "profit_split",
        "leaks",
        "showdowns",
    ] {
        assert!(
            !me_obj.contains_key(locked_key),
            "Free /v1/stats/me leaked locked field `{locked_key}`: {me_free}"
        );
    }

    // 2. Free-tier /v1/stats/table/{tid}/hud: opponent basic stats visible, Pro stats omitted.
    let (st, hud_free) = http_json(
        env.addr,
        "GET",
        &format!("/v1/stats/table/{}/hud", tid.0),
        Some(&owner_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200, "hud free: {hud_free}");
    assert_eq!(hud_free["hud_allowed"], true);
    assert_eq!(hud_free["is_pro"], false);
    let opp_free = hud_free["players"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["user_id"] == villain_uid)
        .expect("villain in hud");
    assert_eq!(opp_free["stats_suppressed"], false);
    assert_eq!(opp_free["hands_dealt"], 1);
    assert!(opp_free["vpip"].is_number());
    assert!(opp_free.as_object().unwrap().get("cbet_flop_pct").is_none());
    assert!(opp_free.as_object().unwrap().get("threebet_pct").is_none());
    assert!(opp_free.as_object().unwrap().get("af").is_none());

    // 3. Free-tier notes gating: red/green/blue allowed; yellow/purple/text rejected 403 pro_required.
    let (st, note_ok) = http_json(
        env.addr,
        "PUT",
        &format!("/v1/stats/notes/{villain_uid}"),
        Some(&owner_jwt),
        &[],
        Some(json!({"color_tag": "red"})),
    );
    assert_eq!(st, 200, "free note color failed: {note_ok}");
    assert_eq!(note_ok["color_tag"], "red");
    assert!(note_ok.as_object().unwrap().get("note_text").is_none());

    let (st, note_yellow) = http_json(
        env.addr,
        "PUT",
        &format!("/v1/stats/notes/{villain_uid}"),
        Some(&owner_jwt),
        &[],
        Some(json!({"color_tag": "yellow"})),
    );
    assert_eq!(st, 403, "expected 403 for yellow tag on Free: {note_yellow}");
    assert_eq!(note_yellow["error"], "pro_required");

    let (st, note_txt) = http_json(
        env.addr,
        "PUT",
        &format!("/v1/stats/notes/{villain_uid}"),
        Some(&owner_jwt),
        &[],
        Some(json!({"color_tag": "green", "note_text": "Calls too wide"})),
    );
    assert_eq!(st, 403, "expected 403 for note_text on Free: {note_txt}");
    assert_eq!(note_txt["error"], "pro_required");

    // 4. Club guardrail allow_opponent_hud = false suppresses opponent stats, preserves self & notes.
    let (st, settings_upd) = http_json(
        env.addr,
        "PATCH",
        &format!("/v1/clubs/{club_id}/settings"),
        Some(&owner_jwt),
        &[],
        Some(json!({"allow_opponent_hud": false})),
    );
    assert_eq!(st, 200, "patch settings failed: {settings_upd}");
    assert_eq!(settings_upd["allow_opponent_hud"], false);

    let (st, hud_off) = http_json(
        env.addr,
        "GET",
        &format!("/v1/stats/table/{}/hud", tid.0),
        Some(&owner_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200, "hud off: {hud_off}");
    assert_eq!(hud_off["hud_allowed"], false);
    let opp_off = hud_off["players"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["user_id"] == villain_uid)
        .unwrap();
    assert_eq!(opp_off["stats_suppressed"], true);
    assert!(opp_off.as_object().unwrap().get("vpip").is_none());
    assert!(opp_off.as_object().unwrap().get("hands_dealt").is_none());
    assert_eq!(opp_off["note"]["color_tag"], "red");
    let self_off = hud_off["players"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["user_id"] == owner_uid)
        .unwrap();
    assert_eq!(self_off["is_self"], true);
    assert_eq!(self_off["hands_dealt"], 1);

    let (st, scout_off) = http_json(
        env.addr,
        "GET",
        &format!("/v1/stats/players/{villain_uid}?club_id={club_id}"),
        Some(&owner_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200, "scout off: {scout_off}");
    assert_eq!(scout_off["stats_suppressed"], true);
    assert_eq!(scout_off["hud_allowed"], false);
    assert!(scout_off.as_object().unwrap().get("basics").is_none());
    assert!(scout_off.as_object().unwrap().get("exploit_tips").is_none());
    assert_eq!(scout_off["note"]["color_tag"], "red");

    // Re-enable allow_opponent_hud via PUT to verify both PUT and PATCH work.
    let (st, settings_on) = http_json(
        env.addr,
        "PUT",
        &format!("/v1/clubs/{club_id}/settings"),
        Some(&owner_jwt),
        &[],
        Some(json!({"allow_opponent_hud": true})),
    );
    assert_eq!(st, 200, "put settings failed: {settings_on}");
    assert_eq!(settings_on["allow_opponent_hud"], true);

    // 5. 7-day trial activation (idempotent, cannot be reused to extend).
    let (st, trial1) = http_json(env.addr, "POST", "/v1/stats/trial", Some(&owner_jwt), &[], None);
    assert_eq!(st, 200, "trial1: {trial1}");
    assert_eq!(trial1["activated"], true);
    assert_eq!(trial1["is_pro"], true);
    assert_eq!(trial1["trial_active"], true);
    let first_exp = trial1["expires_at_secs"].as_u64().unwrap();

    let (st, trial2) = http_json(env.addr, "POST", "/v1/stats/trial", Some(&owner_jwt), &[], None);
    assert_eq!(st, 200, "trial2: {trial2}");
    assert_eq!(trial2["activated"], false);
    assert_eq!(trial2["expires_at_secs"].as_u64().unwrap(), first_exp);

    // Pro /v1/stats/me now unlocks all advanced fields!
    let (st, me_pro) = http_json(env.addr, "GET", "/v1/stats/me", Some(&owner_jwt), &[], None);
    assert_eq!(st, 200, "stats/me pro: {me_pro}");
    assert_eq!(me_pro["is_pro"], true);
    assert_eq!(me_pro["pro_locked"], false);
    assert!(me_pro["advanced"].is_object());
    assert!(me_pro["by_position"].is_array());
    assert!(me_pro["by_stack"].is_array());
    assert!(me_pro["sizing"].is_object());
    assert!(me_pro["profit_split"].is_object());
    assert!(me_pro["leaks"].is_array());
    assert!(me_pro["showdowns"].is_array());

    // Pro scouting profile unlocks H2H + exploit tips + sizing + showdowns!
    let (st, scout_pro) = http_json(
        env.addr,
        "GET",
        &format!("/v1/stats/players/{villain_uid}?club_id={club_id}"),
        Some(&owner_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200, "scout pro: {scout_pro}");
    assert_eq!(scout_pro["is_pro"], true);
    assert_eq!(scout_pro["h2h"]["hands_together"], 1);
    assert!(scout_pro["advanced"].is_object());
    assert!(scout_pro["exploit_tips"].is_array());
    assert!(scout_pro["showdowns"].is_array());

    // Pro note allows yellow/purple + text up to 280 chars (rejects > 280).
    let (st, note_pro) = http_json(
        env.addr,
        "PUT",
        &format!("/v1/stats/notes/{villain_uid}"),
        Some(&owner_jwt),
        &[],
        Some(json!({"color_tag": "purple", "note_text": "Likes to check-call multi-street"})),
    );
    assert_eq!(st, 200, "pro note failed: {note_pro}");
    assert_eq!(note_pro["color_tag"], "purple");
    assert_eq!(note_pro["note_text"], "Likes to check-call multi-street");

    let too_long = "a".repeat(281);
    let (st, note_err) = http_json(
        env.addr,
        "PUT",
        &format!("/v1/stats/notes/{villain_uid}"),
        Some(&owner_jwt),
        &[],
        Some(json!({"color_tag": "purple", "note_text": too_long})),
    );
    assert_eq!(st, 400, "expected 400 for >280 char note: {note_err}");

    // 6. Credit-wallet pass atomic debit for Villain (402 when short, 200 + wallet debit when funded).
    env.seed_credits(villain_uid, 100);
    let (st, pass_short) = http_json(
        env.addr,
        "POST",
        "/v1/stats/redeem-pass",
        Some(&villain_jwt),
        &[],
        Some(json!({"pass_kind": "24h", "idempotency_key": "idem-pass-1"})),
    );
    assert_eq!(st, 402, "expected 402 insufficient credits: {pass_short}");
    assert_eq!(pass_short["error"], "insufficient_credits");

    env.seed_credits(villain_uid, 700);
    let (st, pass_ok) = http_json(
        env.addr,
        "POST",
        "/v1/stats/redeem-pass",
        Some(&villain_jwt),
        &[],
        Some(json!({"pass_kind": "7d", "idempotency_key": "idem-pass-7d"})),
    );
    assert_eq!(st, 200, "expected 200 pass unlock: {pass_ok}");
    assert_eq!(pass_ok["charged_centi"], 500);
    assert_eq!(pass_ok["balance_after_centi"], 200);
    assert_eq!(pass_ok["idempotent_replay"], false);
    assert_eq!(pass_ok["entitlement"]["is_pro"], true);
    assert_eq!(pass_ok["entitlement"]["source"], "credit_pass");

    // Replaying same idempotency key does NOT double-charge.
    let (st, pass_replay) = http_json(
        env.addr,
        "POST",
        "/v1/stats/redeem-pass",
        Some(&villain_jwt),
        &[],
        Some(json!({"pass_kind": "7d", "idempotency_key": "idem-pass-7d"})),
    );
    assert_eq!(st, 200, "replay pass: {pass_replay}");
    assert_eq!(pass_replay["charged_centi"], 0);
    assert_eq!(pass_replay["balance_after_centi"], 200);
    assert_eq!(pass_replay["idempotent_replay"], true);

    // Confirm billing wallet actually dropped to 200.
    let (st, wallet) = http_json(env.addr, "GET", "/v1/billing/wallet", Some(&villain_jwt), &[], None);
    assert_eq!(st, 200, "wallet: {wallet}");
    assert_eq!(wallet["balance_centi_credits"], 200);
}

#[test]
fn subscription_entitlement_grant_is_idempotent_and_validates_skus_and_ownership() {
    let svc = poker_server::StatsService::new(None);
    let now = 1_750_000_000u64;
    let empty_cfg = poker_server::remote_config::RemoteStatsConfig::default();
    let cfg = poker_server::remote_config::RemoteStatsConfig {
        enabled: true,
        pro_monthly_sku: "com.acekicker.stats.pro.monthly".to_owned(),
        pro_annual_sku: "com.acekicker.stats.pro.annual".to_owned(),
        ..poker_server::remote_config::RemoteStatsConfig::default()
    };

    // Unconfigured SKUs and invalid provider/tx are rejected.
    let err_unconfigured = block_on(svc.grant_subscription_entitlement(
        101,
        "apple_sub",
        "com.acekicker.stats.pro.monthly",
        "orig-tx-1",
        now + 30 * 86_400,
        "active",
        &empty_cfg,
        now,
    ));
    assert!(matches!(
        err_unconfigured,
        Err(poker_server::StatsServiceError::BadRequest(_))
    ));
    let err_unknown_sku = block_on(svc.grant_subscription_entitlement(
        101,
        "apple_sub",
        "com.acekicker.unknown",
        "orig-tx-1",
        now + 30 * 86_400,
        "active",
        &cfg,
        now,
    ));
    assert!(matches!(
        err_unknown_sku,
        Err(poker_server::StatsServiceError::BadRequest(_))
    ));
    let err_bad_provider = block_on(svc.grant_subscription_entitlement(
        101,
        "stripe",
        "com.acekicker.stats.pro.monthly",
        "orig-tx-1",
        now + 30 * 86_400,
        "active",
        &cfg,
        now,
    ));
    assert!(matches!(
        err_bad_provider,
        Err(poker_server::StatsServiceError::BadRequest(_))
    ));
    let err_empty_tx = block_on(svc.grant_subscription_entitlement(
        101,
        "apple_sub",
        "com.acekicker.stats.pro.monthly",
        "   ",
        now + 30 * 86_400,
        "active",
        &cfg,
        now,
    ));
    assert!(matches!(
        err_empty_tx,
        Err(poker_server::StatsServiceError::BadRequest(_))
    ));

    // First valid monthly grant activates Pro.
    let exp1 = now + 30 * 86_400;
    let g1 = block_on(svc.grant_subscription_entitlement(
        101,
        "apple_sub",
        "com.acekicker.stats.pro.monthly",
        "orig-tx-1",
        exp1,
        "active",
        &cfg,
        now,
    ))
    .expect("first grant");
    assert!(g1.applied);
    assert!(!g1.idempotent_replay);
    assert!(g1.entitlement.is_pro);
    assert_eq!(g1.entitlement.source, "apple_sub");
    assert_eq!(g1.entitlement.expires_at_secs, Some(exp1));

    // Exact replay and stale earlier expiry are idempotent no-ops.
    let replay = block_on(svc.grant_subscription_entitlement(
        101,
        "apple_sub",
        "com.acekicker.stats.pro.monthly",
        "orig-tx-1",
        exp1,
        "active",
        &cfg,
        now + 10,
    ))
    .expect("exact replay");
    assert!(!replay.applied);
    assert!(replay.idempotent_replay);
    assert_eq!(replay.entitlement.expires_at_secs, Some(exp1));

    let stale = block_on(svc.grant_subscription_entitlement(
        101,
        "apple_sub",
        "com.acekicker.stats.pro.monthly",
        "orig-tx-1",
        exp1 - 100,
        "active",
        &cfg,
        now + 20,
    ))
    .expect("stale renewal");
    assert!(!stale.applied);
    assert!(stale.idempotent_replay);
    assert_eq!(stale.entitlement.expires_at_secs, Some(exp1));

    // Different user cannot claim the same original_tx_id.
    let hijack = block_on(svc.grant_subscription_entitlement(
        202,
        "apple_sub",
        "com.acekicker.stats.pro.monthly",
        "orig-tx-1",
        exp1 + 86_400,
        "active",
        &cfg,
        now + 30,
    ));
    assert!(matches!(
        hijack,
        Err(poker_server::StatsServiceError::BadRequest(_))
    ));

    // Upgrade to annual SKU with later expiry applies cleanly.
    let exp2 = now + 365 * 86_400;
    let upgraded = block_on(svc.grant_subscription_entitlement(
        101,
        "apple_sub",
        "com.acekicker.stats.pro.annual",
        "orig-tx-1",
        exp2,
        "active",
        &cfg,
        now + 40,
    ))
    .expect("upgrade annual");
    assert!(upgraded.applied);
    assert!(!upgraded.idempotent_replay);
    assert!(upgraded.entitlement.is_pro);
    assert_eq!(upgraded.entitlement.expires_at_secs, Some(exp2));

    // Revocation deactivates Pro access.
    let revoked = block_on(svc.grant_subscription_entitlement(
        101,
        "apple_sub",
        "com.acekicker.stats.pro.annual",
        "orig-tx-1",
        exp2,
        "revoked",
        &cfg,
        now + 50,
    ))
    .expect("revoke");
    assert!(revoked.applied);
    assert!(!revoked.entitlement.is_pro);
    assert_eq!(revoked.entitlement.sub_status.as_deref(), Some("revoked"));
    assert_eq!(revoked.entitlement.source, "free");
}
