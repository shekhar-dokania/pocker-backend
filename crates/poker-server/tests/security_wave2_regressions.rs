//! Exploit regression tests for Backend Security Wave 2
//! (`SEC-12`..`SEC-22`, `SEC-24`, `SEC-26`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use poker_auth::{
    AuthPort, AuthServiceConfig, ConnId, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService, TableTier};
use poker_clubs::{ClubLimitsConfig, InMemoryClubService};
use poker_core::types::{
    DISCONNECT_GRACE_WINDOW_MS, MAX_CHIPS, MAX_DISCONNECT_GRACES_PER_WINDOW,
    RECONNECT_ACTION_WINDOW_MS,
};
use poker_core::{
    apply, BombPotRule, EngineCommand, EngineError, TableConfig, TableId, TableState, UserId,
    Variant,
};
use poker_history::InMemoryHistoryStore;
use poker_infra::{expected_android_obfuscated_account_id, expected_ios_app_account_token};
use poker_ledger::InMemoryClubLedger;
use poker_server::{
    block_on, now_ms, BoundedWsOutbound, LaunchClubTableRequest, LaunchStandaloneTableRequest,
    PokerServer, ProductionExtras, ServerConfig, ServerServices,
};
use poker_wal::{InMemoryWalStore, WalStore};
use serde_json::{json, Value};

struct TestEnv {
    addr: SocketAddr,
    auth: Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    sms: Arc<MockSmsProvider>,
    clubs: Arc<InMemoryClubService<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>>,
    billing: Arc<InMemoryBillingService>,
    handle: poker_server::ServerHandle,
}

impl TestEnv {
    fn new(customize_cfg: impl FnOnce(&mut ServerConfig)) -> Self {
        let sms = Arc::new(MockSmsProvider::default());
        let oidc = Arc::new(MockOidcVerifier::default());
        let auth = Arc::new(InMemoryAuthService::new(
            Arc::clone(&sms),
            Arc::clone(&oidc),
            AuthServiceConfig::default(),
        ));
        let clubs = Arc::new(InMemoryClubService::new(
            Arc::clone(&auth),
            ClubLimitsConfig::default(),
        ));
        let ledger = Arc::new(InMemoryClubLedger::default());
        let billing = Arc::new(InMemoryBillingService::new());
        let wal = Arc::new(InMemoryWalStore::new());
        let history = Arc::new(InMemoryHistoryStore::default());
        let stats = Arc::new(poker_server::stats::StatsService::new(None));

        let services = ServerServices::from_concrete(
            Arc::clone(&auth) as Arc<dyn AuthPort>,
            Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
            ledger,
            Arc::clone(&billing) as Arc<dyn BillingPort>,
            wal as Arc<dyn WalStore>,
            history,
        );
        let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
        cfg.rate_limit_rpm = 1_000;
        cfg.allow_dev_login = true;
        cfg.promo_admin_secret = Some("wave2-admin-secret".to_owned());
        customize_cfg(&mut cfg);
        let extras = ProductionExtras {
            stats_service: Some(Arc::clone(&stats)),
            ..ProductionExtras::default()
        };
        let handle = PokerServer::start_production(cfg, services, extras).unwrap();
        let addr = handle.local_addr();
        Self {
            addr,
            auth,
            sms,
            clubs,
            billing,
            handle,
        }
    }

    fn create_user(&self, phone: &str, name: &str) -> (poker_auth::UserId, String) {
        block_on(self.auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
        let code = self.sms.last_otp_for(phone).unwrap();
        let res = self.auth.verify_phone_otp(phone, &code, Some(name)).unwrap();
        let uid = res.account.user_id;
        self.auth.confirm_age_18_plus(uid).unwrap();
        block_on(self.billing.grant_starter_credits(
            poker_billing::UserId::from(uid.0.to_string()),
            1_700_000_000,
        ))
        .unwrap();
        (uid, res.tokens.access_token)
    }

    fn raw_http(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (u16, Vec<(String, String)>, String) {
        let mut stream = TcpStream::connect(self.addr).expect("connect");
        let payload = body.map(|v| v.to_string()).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        );
        if let Some(tok) = bearer {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&payload);
        stream.write_all(req.as_bytes()).unwrap();

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        let mut body_buf = String::new();
        reader.read_to_string(&mut body_buf).unwrap();
        (status, headers, body_buf)
    }

    fn http(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (u16, Value) {
        let (status, _, body_buf) = self.raw_http(method, path, bearer, extra_headers, body);
        let val = serde_json::from_str(&body_buf).unwrap_or_else(|_| json!({ "raw": body_buf }));
        (status, val)
    }
}

fn base_cash_config() -> TableConfig {
    TableConfig {
        variant: Variant::Nlh,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 400,
        max_buyin: 2_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 10_000,
        timebank_max_chips: 4,
        timebank_replenish_hands: 0,
        disconnect_grace_ms: 20_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: false,
        bomb_pot_rule: None,
        allow_rabbit_hunt: false,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    }
}

#[test]
fn sec13_disconnect_grace_budget_cooldown_and_timebank_caps() {
    let mut state = TableState::new(TableId(1), None, base_cash_config()).unwrap();
    let p1 = UserId(1);
    let p2 = UserId(2);
    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: p1,
            display_name: "Alice".into(),
            seat: 0,
            buyin: 1_000,
            now_ms: 0,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: p2,
            display_name: "Bob".into(),
            seat: 1,
            buyin: 1_000,
            now_ms: 0,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: [7u8; 32],
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    let acting_seat = state.hand.as_ref().unwrap().acting_seat.unwrap();
    let acting_uid = state.seats[acting_seat as usize].as_ref().unwrap().player_id;
    let hand_id = state.hand.as_ref().unwrap().hand_id.0;
    let turn_token = state.hand.as_ref().unwrap().turn_token;

    // 1. Timebank rejects post-deadline activation.
    let action_dl = state.hand.as_ref().unwrap().timers.action_deadline_ms.unwrap();
    let late = apply(
        &mut state,
        EngineCommand::ActivateTimebank {
            player_id: acting_uid,
            hand_id,
            turn_token,
            now_ms: action_dl,
        },
    );
    assert!(matches!(late, Err(EngineError::StaleTurn)));

    // 2. Timebank preserves consecutive_timeouts and caps at 2 chips per turn.
    state.seats[acting_seat as usize]
        .as_mut()
        .unwrap()
        .consecutive_timeouts = 2;
    apply(
        &mut state,
        EngineCommand::ActivateTimebank {
            player_id: acting_uid,
            hand_id,
            turn_token,
            now_ms: 2_000,
        },
    )
    .unwrap();
    assert_eq!(
        state.seats[acting_seat as usize]
            .as_ref()
            .unwrap()
            .consecutive_timeouts,
        2
    );
    apply(
        &mut state,
        EngineCommand::ActivateTimebank {
            player_id: acting_uid,
            hand_id,
            turn_token,
            now_ms: 2_100,
        },
    )
    .unwrap();
    let third = apply(
        &mut state,
        EngineCommand::ActivateTimebank {
            player_id: acting_uid,
            hand_id,
            turn_token,
            now_ms: 2_200,
        },
    );
    assert!(matches!(third, Err(EngineError::InvalidAction(_))));
    assert_eq!(
        state.seats[acting_seat as usize]
            .as_ref()
            .unwrap()
            .timebank_chips,
        2
    );

    // 3. Normal clock runs first on disconnect; grace activates ONLY on action-clock expiry while still offline,
    // is capped at MAX_DISCONNECT_GRACES_PER_WINDOW (2) per rolling DISCONNECT_GRACE_WINDOW_MS (15m),
    // cannot re-trigger on the same turn, and reconnect restores a bounded decision window (<= 10s).
    let turn_dl = state.hand.as_ref().unwrap().timers.action_deadline_ms.unwrap();
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_uid,
            connected: false,
            now_ms: 3_000,
        },
    )
    .unwrap();
    assert!(state.hand.as_ref().unwrap().timers.grace_deadline_ms.is_none());
    assert_eq!(
        state.hand.as_ref().unwrap().timers.action_deadline_ms,
        Some(turn_dl)
    );
    // Returning before action clock expires consumes 0 graces.
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_uid,
            connected: true,
            now_ms: 4_000,
        },
    )
    .unwrap();
    assert!(state
        .disconnect_grace_history
        .get(&acting_uid)
        .map_or(true, Vec::is_empty));

    // Disconnect and let action clock expire -> Grace #1 starts (20_000ms).
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_uid,
            connected: false,
            now_ms: 5_000,
        },
    )
    .unwrap();
    apply(&mut state, EngineCommand::Tick { now_ms: turn_dl }).unwrap();
    assert_eq!(
        state.hand.as_ref().unwrap().timers.grace_deadline_ms,
        Some(turn_dl + 20_000)
    );
    assert_eq!(
        state
            .disconnect_grace_history
            .get(&acting_uid)
            .map(Vec::len),
        Some(1)
    );
    // Reconnect after 2s -> bounded decision window (<= RECONNECT_ACTION_WINDOW_MS = 10s).
    let reconn_t = turn_dl + 2_000;
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_uid,
            connected: true,
            now_ms: reconn_t,
        },
    )
    .unwrap();
    assert!(state.hand.as_ref().unwrap().timers.grace_deadline_ms.is_none());
    let resumed_dl = state.hand.as_ref().unwrap().timers.action_deadline_ms.unwrap();
    assert_eq!(resumed_dl, reconn_t + RECONNECT_ACTION_WINDOW_MS);

    // Re-disconnect on the SAME turn and expire resumed clock -> NO second grace; auto-acts & sits out!
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_uid,
            connected: false,
            now_ms: reconn_t + 1_000,
        },
    )
    .unwrap();
    apply(&mut state, EngineCommand::Tick { now_ms: resumed_dl }).unwrap();
    assert!(state.hand.is_none()); // Heads-up fold ends hand
    assert!(state.seats[acting_seat as usize].as_ref().unwrap().sitting_out);
    assert_eq!(
        state
            .disconnect_grace_history
            .get(&acting_uid)
            .map(Vec::len),
        Some(1)
    );

    // Re-sit after standing up does NOT reset rolling grace history.
    let mut cap_state = TableState::new(TableId(3), None, base_cash_config()).unwrap();
    for i in 0..MAX_DISCONNECT_GRACES_PER_WINDOW {
        let t_start = 1_000 + (i as u64) * 60_000;
        if i == 0 {
            apply(
                &mut cap_state,
                EngineCommand::SeatPlayer {
                    player_id: p1,
                    display_name: "Alice".into(),
                    seat: 0,
                    buyin: 1_000,
                    now_ms: 0,
                },
            )
            .unwrap();
            apply(
                &mut cap_state,
                EngineCommand::SeatPlayer {
                    player_id: p2,
                    display_name: "Bob".into(),
                    seat: 1,
                    buyin: 1_000,
                    now_ms: 0,
                },
            )
            .unwrap();
        }
        apply(
            &mut cap_state,
            EngineCommand::StartHand {
                rng_seed: [(i as u8) + 10; 32],
                force_bomb_pot: false,
                now_ms: t_start,
            },
        )
        .unwrap();
        let a_seat = cap_state.hand.as_ref().unwrap().acting_seat.unwrap();
        let a_uid = cap_state.seats[a_seat as usize].as_ref().unwrap().player_id;
        // Force p1 to act if needed by having p2 call/fold; in HU SB acts first preflop.
        if a_uid != p1 {
            let tok = cap_state.hand.as_ref().unwrap().turn_token;
            apply(
                &mut cap_state,
                EngineCommand::PlayerAction {
                    player_id: a_uid,
                    turn_token: tok,
                    action: poker_core::BetAction::Call,
                    now_ms: t_start + 500,
                },
            )
            .unwrap();
        }
        let dl = cap_state
            .hand
            .as_ref()
            .unwrap()
            .timers
            .action_deadline_ms
            .unwrap();
        apply(
            &mut cap_state,
            EngineCommand::SetConnectionState {
                player_id: p1,
                connected: false,
                now_ms: t_start + 1_000,
            },
        )
        .unwrap();
        apply(&mut cap_state, EngineCommand::Tick { now_ms: dl }).unwrap();
        assert!(cap_state.hand.as_ref().unwrap().timers.grace_deadline_ms.is_some());
        let gdl = cap_state
            .hand
            .as_ref()
            .unwrap()
            .timers
            .grace_deadline_ms
            .unwrap();
        apply(&mut cap_state, EngineCommand::Tick { now_ms: gdl }).unwrap();
        // If auto-check kept the hand alive (e.g. BB facing limp), end the hand cleanly.
        if cap_state.hand.is_some() {
            let rem_seat = cap_state.hand.as_ref().unwrap().acting_seat.unwrap();
            let rem_uid = cap_state.seats[rem_seat as usize].as_ref().unwrap().player_id;
            let rem_tok = cap_state.hand.as_ref().unwrap().turn_token;
            apply(
                &mut cap_state,
                EngineCommand::PlayerAction {
                    player_id: rem_uid,
                    turn_token: rem_tok,
                    action: poker_core::BetAction::Fold,
                    now_ms: gdl + 500,
                },
            )
            .unwrap();
        }
        apply(
            &mut cap_state,
            EngineCommand::SetSitOut {
                player_id: p1,
                sitting_out: false,
                now_ms: gdl + 1_000,
            },
        )
        .unwrap();
        apply(
            &mut cap_state,
            EngineCommand::SetConnectionState {
                player_id: p1,
                connected: true,
                now_ms: gdl + 1_000,
            },
        )
        .unwrap();
    }
    // 3rd disconnect within 15m -> NO grace granted, immediate auto-fold & sit out!
    let t3 = 1_000 + 2 * 60_000;
    apply(
        &mut cap_state,
        EngineCommand::StartHand {
            rng_seed: [99u8; 32],
            force_bomb_pot: false,
            now_ms: t3,
        },
    )
    .unwrap();
    let a_seat3 = cap_state.hand.as_ref().unwrap().acting_seat.unwrap();
    if cap_state.seats[a_seat3 as usize].as_ref().unwrap().player_id != p1 {
        let tok = cap_state.hand.as_ref().unwrap().turn_token;
        apply(
            &mut cap_state,
            EngineCommand::PlayerAction {
                player_id: p2,
                turn_token: tok,
                action: poker_core::BetAction::Call,
                now_ms: t3 + 500,
            },
        )
        .unwrap();
    }
    let dl3 = cap_state
        .hand
        .as_ref()
        .unwrap()
        .timers
        .action_deadline_ms
        .unwrap();
    apply(
        &mut cap_state,
        EngineCommand::SetConnectionState {
            player_id: p1,
            connected: false,
            now_ms: t3 + 1_000,
        },
    )
    .unwrap();
    apply(&mut cap_state, EngineCommand::Tick { now_ms: dl3 }).unwrap();
    assert!(cap_state.hand.is_none()); // Exhausted 2/2 graces in 15m window -> immediate fold!

    // After rolling 15m window expires, grace protection resets cleanly.
    let t_after = 1_000 + DISCONNECT_GRACE_WINDOW_MS + 10_000;
    let p1_seat = cap_state
        .seats
        .iter()
        .position(|s| s.as_ref().is_some_and(|x| x.player_id == p1))
        .unwrap();
    apply(
        &mut cap_state,
        EngineCommand::SetConnectionState {
            player_id: p1,
            connected: true,
            now_ms: t_after,
        },
    )
    .unwrap();
    apply(
        &mut cap_state,
        EngineCommand::SetSitOut {
            player_id: p1,
            sitting_out: false,
            now_ms: t_after,
        },
    )
    .unwrap();
    apply(
        &mut cap_state,
        EngineCommand::StartHand {
            rng_seed: [100u8; 32],
            force_bomb_pot: false,
            now_ms: t_after,
        },
    )
    .unwrap();
    apply(
        &mut cap_state,
        EngineCommand::SetConnectionState {
            player_id: p1,
            connected: false,
            now_ms: t_after + 100,
        },
    )
    .unwrap();
    let a_seat4 = cap_state.hand.as_ref().unwrap().acting_seat.unwrap();
    if cap_state.seats[a_seat4 as usize].as_ref().unwrap().player_id != p1 {
        let tok = cap_state.hand.as_ref().unwrap().turn_token;
        apply(
            &mut cap_state,
            EngineCommand::PlayerAction {
                player_id: p2,
                turn_token: tok,
                action: poker_core::BetAction::Call,
                now_ms: t_after + 500,
            },
        )
        .unwrap();
    }
    let dl4 = cap_state
        .hand
        .as_ref()
        .unwrap()
        .timers
        .action_deadline_ms
        .unwrap();
    apply(&mut cap_state, EngineCommand::Tick { now_ms: dl4 }).unwrap();
    assert!(cap_state.hand.as_ref().unwrap().timers.grace_deadline_ms.is_some());
    assert!(!cap_state.seats[p1_seat].as_ref().unwrap().sitting_out);

    // 4. Timebank persists across stand-up and re-sit.
    let mut tb_state = TableState::new(TableId(2), None, base_cash_config()).unwrap();
    tb_state
        .saved_timebanks
        .insert(p1, (1, 10_000));
    apply(
        &mut tb_state,
        EngineCommand::SeatPlayer {
            player_id: p1,
            display_name: "Alice".into(),
            seat: 0,
            buyin: 1_000,
            now_ms: 50_000,
        },
    )
    .unwrap();
    assert_eq!(tb_state.seats[0].as_ref().unwrap().timebank_chips, 1);
    apply(
        &mut tb_state,
        EngineCommand::StandUp {
            player_id: p1,
            now_ms: 51_000,
        },
    )
    .unwrap();
    apply(
        &mut tb_state,
        EngineCommand::SeatPlayer {
            player_id: p1,
            display_name: "Alice".into(),
            seat: 0,
            buyin: 1_000,
            now_ms: 52_000,
        },
    )
    .unwrap();
    assert_eq!(tb_state.seats[0].as_ref().unwrap().timebank_chips, 1);
}

#[test]
fn sec19_table_config_ceilings_and_bomb_pot_ante_cap() {
    let mut cfg = base_cash_config();
    cfg.max_buyin = MAX_CHIPS + 1;
    assert!(cfg.validate().is_err());

    let mut cfg2 = base_cash_config();
    cfg2.big_blind = MAX_CHIPS + 1;
    assert!(cfg2.validate().is_err());

    let mut cfg3 = base_cash_config();
    cfg3.bomb_pot_rule = Some(BombPotRule::Manual {
        ante: MAX_CHIPS + 1,
        double_board: false,
    });
    assert!(cfg3.validate().is_err());

    let mut cfg4 = base_cash_config();
    cfg4.club_pool_bps = 500;
    cfg4.club_pool_cap_chips = MAX_CHIPS + 1;
    assert!(cfg4.validate().is_err());

    let mut state = TableState::new(TableId(9), None, base_cash_config()).unwrap();
    let res = apply(
        &mut state,
        EngineCommand::QueueBombPot {
            ante: Some(u64::MAX),
            double_board: Some(false),
            now_ms: 1_000,
        },
    );
    assert!(matches!(res, Err(EngineError::InvalidAmount(_))));
}

#[test]
fn sec15_sec17_sec18_club_pool_ledger_standalone_idor_and_csprng_codes() {
    let env = TestEnv::new(|_| {});
    let (owner_id, owner_tok) = env.create_user("+919900001001", "Owner");
    let (member_id, member_tok) = env.create_user("+919900001002", "Member");
    let (_outsider_id, outsider_tok) = env.create_user("+919900001003", "Outsider");

    let (club, invite) =
        block_on(env.clubs.create_club(owner_id, "Private Pool Club", "Owner")).unwrap();
    block_on(env.clubs.redeem_invite(&invite.code, member_id, "Member")).unwrap();
    env.clubs
        .approve_member(club.club_id, owner_id, member_id)
        .unwrap();

    // Launch a club table with Club Pool enabled.
    let mut club_cfg = base_cash_config();
    club_cfg.club_pool_bps = 500;
    club_cfg.club_pool_cap_chips = 100;
    let club_tid = env
        .handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club.club_id.0),
            actor_id: UserId(owner_id.0),
            owner_id: UserId(owner_id.0),
            table_name: "Pool Game".into(),
            config: club_cfg,
            tier: TableTier::Standard,
            region: None,
        })
        .unwrap();
    // Standalone table verifies 8-char CSPRNG room code and room_code gating.

    // SEC-15 / SEC-18: Member is blocked from ledger and leaderboard while show_ledger_to_all = false.
    let (st_mem_denied, _) = env.http(
        "GET",
        &format!("/v1/tables/{}/ledger", club_tid.0),
        Some(&member_tok),
        &[],
        None,
    );
    assert_eq!(st_mem_denied, 403);
    let (st_lb_denied, _) = env.http(
        "GET",
        &format!("/v1/clubs/{}/leaderboard", club.club_id.0),
        Some(&member_tok),
        &[],
        None,
    );
    assert_eq!(st_lb_denied, 403);

    // Enable show_ledger_to_all so member can view ledger, then verify Club Pool aggregates are stripped.
    let gr = poker_clubs::ClubGuardrails {
        show_ledger_to_all: true,
        ..poker_clubs::ClubGuardrails::default()
    };
    env.clubs
        .update_guardrails(club.club_id, owner_id, gr)
        .unwrap();

    // SEC-15: Member sees stripped ledger (no show_summary_totals oracle or aggregate buy-in/out totals).
    let (st_mem, mem_ledger) = env.http(
        "GET",
        &format!("/v1/tables/{}/ledger", club_tid.0),
        Some(&member_tok),
        &[],
        None,
    );
    assert_eq!(st_mem, 200);
    assert!(mem_ledger.get("show_summary_totals").is_none());
    assert!(mem_ledger.get("total_buy_in").is_none());
    assert!(mem_ledger.get("total_chips_out").is_none());
    assert!(mem_ledger.get("total_club_pool_chips").is_none());

    // Owner still sees totals and Club Pool chips.
    let (st_own, own_ledger) = env.http(
        "GET",
        &format!("/v1/tables/{}/ledger", club_tid.0),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st_own, 200);
    assert!(own_ledger.get("total_buy_in").is_some());
    assert!(own_ledger.get("total_club_pool_chips").is_some());

    // SEC-17: Unauthenticated numeric /t/{numeric_id} returns 404 (no room_code leak).
    let (st_num, _) = env.http("GET", &format!("/t/{}", club_tid.0), None, &[], None);
    assert_eq!(st_num, 404);

    // SEC-18: Standalone table denies outsider via numeric table_id, allows via room_code.
    let (solo_tid, solo_code) = env
        .handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(owner_id.0),
            table_name: "Home Game".into(),
            config: base_cash_config(),
            tier: TableTier::Standard,
            region: None,
        })
        .unwrap();
    assert!(solo_code.len() >= 8);

    let (st_view_deny, _) = env.http(
        "GET",
        &format!("/v1/tables/{}", solo_tid.0),
        Some(&outsider_tok),
        &[],
        None,
    );
    assert_eq!(st_view_deny, 403);

    let (st_view_ok, _) = env.http(
        "GET",
        &format!("/v1/tables/{solo_code}"),
        Some(&outsider_tok),
        &[],
        None,
    );
    assert_eq!(st_view_ok, 200);

    let (st_start_deny, _) = env.http(
        "POST",
        &format!("/v1/tables/{solo_code}/start-hand"),
        Some(&outsider_tok),
        &[],
        Some(json!({})),
    );
    assert_eq!(st_start_deny, 403);

    let (st_hud_cfg, _) = env.http(
        "PUT",
        "/v1/admin/config",
        None,
        &[("x-admin-secret", "wave2-admin-secret")],
        Some(json!({ "patch": { "stats": { "enabled": true, "opponent_hud_enabled": true } } })),
    );
    assert_eq!(st_hud_cfg, 200);
    // SEC-16: Unseated club member denied /v1/stats/table/{id}/hud.
    let (st_hud_deny, hud_err) = env.http(
        "GET",
        &format!("/v1/stats/table/{}/hud", club_tid.0),
        Some(&member_tok),
        &[],
        None,
    );
    assert_eq!(st_hud_deny, 403, "hud_err={hud_err}");
    assert_eq!(hud_err["error"], "forbidden");
}

#[test]
fn sec16_stats_scraping_shared_hand_witness_filter_and_rate_limit() {
    let env = TestEnv::new(|_| {});
    let (owner_id, owner_tok) = env.create_user("+919900002001", "Owner");
    let (target_id, _target_tok) = env.create_user("+919900002002", "Target");
    let (_outsider_id, _outsider_tok) = env.create_user("+919900002003", "Outsider");

    let (club, invite) =
        block_on(env.clubs.create_club(owner_id, "Stats Club", "Owner")).unwrap();
    block_on(env.clubs.redeem_invite(&invite.code, target_id, "Target")).unwrap();
    env.clubs
        .approve_member(club.club_id, owner_id, target_id)
        .unwrap();

    let (st_enable, _) = env.http(
        "PUT",
        "/v1/admin/config",
        None,
        &[("x-admin-secret", "wave2-admin-secret")],
        Some(json!({ "patch": { "stats": { "enabled": true, "opponent_hud_enabled": true } } })),
    );
    assert_eq!(st_enable, 200);

    // No shared hands -> 403 shared_hand_required.
    let (st_no_shared, no_shared_body) = env.http(
        "GET",
        &format!("/v1/stats/players/{}?club_id={}", target_id.0, club.club_id.0),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st_no_shared, 403, "body={no_shared_body}");
    assert_eq!(no_shared_body["error"], "shared_hand_required");

    // Non-member target -> 404.
    let (st_non_member, _) = env.http(
        "GET",
        &format!("/v1/stats/players/{}?club_id={}", _outsider_id.0, club.club_id.0),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st_non_member, 404);

    // Hit per-user 15 rpm limiter on /v1/stats/players/*.
    let mut saw_429 = false;
    for _ in 0..16 {
        let (st, _) = env.http(
            "GET",
            &format!("/v1/stats/players/{}?club_id={}", owner_id.0, club.club_id.0),
            Some(&owner_tok),
            &[],
            None,
        );
        if st == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected 429 after 15 requests/min on /v1/stats/players/*");
}

#[test]
fn sec21_revoked_sub_cannot_launder_credit_pass() {
    let svc = poker_server::stats::StatsService::new(None);
    let billing = InMemoryBillingService::new();
    let cfg = poker_server::remote_config::RemoteStatsConfig {
        pro_annual_sku: "pro_annual".to_owned(),
        ..poker_server::remote_config::RemoteStatsConfig::default()
    };
    let now_secs = 1_700_000_000u64;
    let uid = 999u64;
    block_on(billing.grant_starter_credits(poker_billing::UserId::from(uid.to_string()), now_secs))
        .unwrap();

    // Seed a revoked annual subscription expiring far in the future.
    let pro_annual_sku = cfg.pro_annual_sku.clone();
    block_on(svc.grant_subscription_entitlement(
        uid,
        "apple_sub",
        &pro_annual_sku,
        "orig-tx-1",
        now_secs + 365 * 86_400,
        "revoked",
        &cfg,
        now_secs,
    ))
    .unwrap();

    let resp = block_on(svc.redeem_credit_pass(
        &billing,
        uid,
        "24h",
        Some("idem-sec21".to_owned()),
        &cfg,
        now_secs,
    ))
    .unwrap();
    assert_eq!(
        resp.entitlement.pass_expires_at_secs,
        Some(now_secs + 86_400),
        "24h pass must extend from now_secs, never from a revoked subscription expiry"
    );
}

#[test]
fn sec22_iap_account_token_helpers_match_mobile_spec() {
    let ios_tok = expected_ios_app_account_token("42");
    assert_eq!(ios_tok.len(), 36);
    assert_eq!(ios_tok.chars().nth(14), Some('5'), "UUIDv5 version nibble");
    let variant = ios_tok.chars().nth(19).unwrap();
    assert!(matches!(variant, '8' | '9' | 'a' | 'b'), "RFC 4122 variant");
    assert_eq!(ios_tok, expected_ios_app_account_token("42"));
    assert_ne!(ios_tok, expected_ios_app_account_token("43"));

    let android_id = expected_android_obfuscated_account_id("42");
    assert_eq!(android_id.len(), 64);
    assert!(android_id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_eq!(android_id, expected_android_obfuscated_account_id("42"));
    assert_ne!(android_id, expected_android_obfuscated_account_id("43"));
}

#[test]
fn sec24_metrics_auth_security_headers_admin_secret_and_remote_config() {
    let env = TestEnv::new(|cfg| {
        cfg.allow_dev_login = true;
        cfg.promo_admin_secret = None;
        cfg.metrics_token = Some("scrape-secret-123".to_owned());
    });

    // /metrics requires bearer token when POKER_METRICS_TOKEN is set.
    let (st_unauth, hdrs, _) = env.raw_http("GET", "/metrics", None, &[], None);
    assert_eq!(st_unauth, 401);
    assert!(hdrs.iter().any(|(k, v)| k == "strict-transport-security" && v.contains("max-age")));
    assert!(hdrs.iter().any(|(k, v)| k == "x-content-type-options" && v == "nosniff"));
    assert!(hdrs.iter().any(|(k, v)| k == "x-frame-options" && v == "DENY"));
    assert!(hdrs.iter().any(|(k, v)| k == "referrer-policy" && v == "no-referrer"));

    let (st_ok, _, _) = env.raw_http("GET", "/metrics", Some("scrape-secret-123"), &[], None);
    assert_eq!(st_ok, 200);

    // HTML landing page emits Content-Security-Policy.
    let (st_html, html_hdrs, _) = env.raw_http("GET", "/", None, &[], None);
    assert_eq!(st_html, 200);
    assert!(html_hdrs.iter().any(|(k, _)| k == "content-security-policy"));

    // Admin endpoints NEVER allow unauthenticated fallback when promo_admin_secret is None.
    let (st_promo, _) = env.http(
        "POST",
        "/v1/billing/promo-codes",
        None,
        &[],
        Some(json!({ "code": "BADPROMO", "amount_centi_credits": 100 })),
    );
    assert_eq!(st_promo, 403);

    let (st_cfg, _) = env.http(
        "PUT",
        "/v1/admin/config",
        None,
        &[],
        Some(json!({ "patch": { "urls": { "terms_url": "https://acekicker.app/terms" } } })),
    );
    assert_eq!(st_cfg, 403);

    // Remote config validation rejects non-allowlisted URL and bad numeric bounds.
    let env_admin = TestEnv::new(|cfg| {
        cfg.promo_admin_secret = Some("adm-sec".to_owned());
    });
    let (st_bad_url, _) = env_admin.http(
        "PUT",
        "/v1/admin/config",
        None,
        &[("x-admin-secret", "adm-sec")],
        Some(json!({ "patch": { "urls": { "terms_url": "https://evil.example/phish" } } })),
    );
    assert_eq!(st_bad_url, 400);

    let (st_bad_price, _) = env_admin.http(
        "PUT",
        "/v1/admin/config",
        None,
        &[("x-admin-secret", "adm-sec")],
        Some(json!({ "patch": { "stats": { "credit_pass_24h_cost_centi": 0 } } })),
    );
    assert_eq!(st_bad_price, 400);

    // Admin throttle rejects after 5 req/min per IP.
    let mut hit_429 = false;
    for _ in 0..6 {
        let (st, _) = env_admin.http(
            "PUT",
            "/v1/admin/config",
            None,
            &[("x-admin-secret", "wrong")],
            Some(json!({ "patch": {} })),
        );
        if st == 429 {
            hit_429 = true;
            break;
        }
    }
    assert!(hit_429, "admin endpoints must throttle at 5 req/min per IP");
}

#[test]
fn sec26_ipv6_prefix_rate_limit_proxy_header_and_actor_bounds() {
    let env = TestEnv::new(|cfg| {
        cfg.tls_mode = poker_server::config::TlsMode::Proxy;
        cfg.rate_limit_rpm = 2;
    });

    // Two distinct IPv6 addresses in the same /64 share the rate-limit bucket.
    let (s1, _) = env.http(
        "GET",
        "/v1/config",
        None,
        &[("fly-client-ip", "2001:db8:abcd:1::1")],
        None,
    );
    let (s2, _) = env.http(
        "GET",
        "/v1/config",
        None,
        &[("fly-client-ip", "2001:db8:abcd:1::2")],
        None,
    );
    let (s3, _) = env.http(
        "GET",
        "/v1/config",
        None,
        &[
            ("fly-client-ip", "2001:db8:abcd:1::3"),
            ("x-forwarded-for", "198.51.100.7"),
        ],
        None,
    );
    assert_eq!(s1, 200);
    assert_eq!(s2, 200);
    assert_eq!(s3, 429, "IPv6 /64 rotation and spoofed XFF must not bypass limit");

    // Verify bounded TableActorHandle mailbox capacity == 1024.
    let (uid, _) = env.create_user("+919900003001", "Host");
    let (tid, _) = env
        .handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(uid.0),
            table_name: "Bounded".into(),
            config: base_cash_config(),
            tier: TableTier::Standard,
            region: None,
        })
        .unwrap();
    let actor = env.handle.get_table_actor(tid).unwrap();
    assert_eq!(actor.tx.max_capacity(), 1024);

    // Verify observer cap <= 2 per user per tournament.
    let tm = poker_server::tournament::TournamentManager::new(
        env.handle.clone(),
        Arc::new(ServerConfig::local_dev("127.0.0.1:0")),
        Arc::new(poker_server::remote_config::RemoteConfigService::new(None)),
        Arc::new(poker_server::notifications::NotificationHub::in_memory()),
        None,
        None,
    );
    assert!(block_on(tm.register_observer(
        1,
        ConnId(1),
        Some(77),
        BoundedWsOutbound::new()
    )));
    assert!(block_on(tm.register_observer(
        1,
        ConnId(2),
        Some(77),
        BoundedWsOutbound::new()
    )));
    assert!(!block_on(tm.register_observer(
        1,
        ConnId(3),
        Some(77),
        BoundedWsOutbound::new()
    )));
    let _ = now_ms();
}

#[test]
fn sec24_non_dev_metrics_fails_closed_and_cors_rejects_untrusted_origin() {
    let env = TestEnv::new(|cfg| {
        cfg.tls_mode = poker_server::config::TlsMode::Proxy;
        cfg.allow_dev_login = false;
        cfg.allow_insecure_plaintext = false;
        cfg.metrics_token = None;
        cfg.cors_allowed_origins = vec![
            "https://acekicker.app".to_owned(),
            "https://www.acekicker.app".to_owned(),
            "https://staging.acekicker.app".to_owned(),
        ];
    });

    // Non-dev `/metrics` without `POKER_METRICS_TOKEN` must fail closed with 401.
    let (st_metrics, _, body_metrics) = env.raw_http("GET", "/metrics", None, &[], None);
    assert_eq!(st_metrics, 401, "expected fail-closed 401: {body_metrics}");
    assert!(body_metrics.contains("POKER_METRICS_TOKEN"));

    // Untrusted origin does NOT receive wildcard or echoed Access-Control-Allow-Origin.
    let (st_evil, evil_hdrs, _) = env.raw_http(
        "OPTIONS",
        "/v1/config",
        None,
        &[
            ("Origin", "https://evil.example"),
            ("Access-Control-Request-Method", "GET"),
        ],
        None,
    );
    assert!(st_evil == 200 || st_evil == 204);
    assert!(
        !evil_hdrs
            .iter()
            .any(|(k, _)| k == "access-control-allow-origin"),
        "untrusted origin must not receive ACAO header: {evil_hdrs:?}"
    );

    // Allowed origin receives exact origin echo and supports `x-app-platform`.
    let (st_ok, ok_hdrs, _) = env.raw_http(
        "OPTIONS",
        "/v1/config",
        None,
        &[
            ("Origin", "https://acekicker.app"),
            ("Access-Control-Request-Method", "GET"),
            ("Access-Control-Request-Headers", "authorization, x-app-platform"),
        ],
        None,
    );
    assert!(st_ok == 200 || st_ok == 204);
    assert!(
        ok_hdrs
            .iter()
            .any(|(k, v)| k == "access-control-allow-origin" && v == "https://acekicker.app"),
        "trusted origin must receive exact ACAO: {ok_hdrs:?}"
    );
    assert!(
        ok_hdrs
            .iter()
            .any(|(k, v)| k == "access-control-allow-headers"
                && v.to_ascii_lowercase().contains("x-app-platform")),
        "CORS must allow x-app-platform header: {ok_hdrs:?}"
    );
}
