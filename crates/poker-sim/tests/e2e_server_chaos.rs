//! End-to-end integration tests wiring `poker-sim` (`ChaosProxy`, `ResilientWsClient`,
//! `PokerBot`, `http_request`, `render_ascii_table`) against a live `PokerServer`.

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use poker_auth::{InMemoryAuthService, MockOidcVerifier, MockSmsProvider};
use poker_billing::{BillingPort, TableTier, TickOutcome, UserId as BillingUserId};
use poker_clubs::InviteApprovalMode;
use poker_core::{
    BombPotRule, ClubId, EngineCommand, HandId, ProjectedHoleCards, TableConfig, UserId, Variant,
};
use poker_history::{HistoryQueryPort, ShareOptions};
use poker_ledger::{assert_zero_fiat_copy, LedgerRole};
use poker_proto::{ActionKind, ClientPayload, GameVariant, PlayerAction, Street};
use poker_server::{
    now_ms, LaunchClubTableRequest, LaunchStandaloneTableRequest, PokerServer, ServerServices,
    REGION_MUMBAI,
};
use poker_sim::{
    block_on, http_request, render_ascii_table, ChaosConfig, ChaosProxy, PokerBot,
    ResilientWsClient,
};

fn create_otp_user(
    auth: &InMemoryAuthService<MockSmsProvider, MockOidcVerifier>,
    sms: &MockSmsProvider,
    phone: &str,
) -> (poker_auth::UserId, String) {
    block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
    let code = sms.last_otp_for(phone).unwrap();
    let sess = auth.verify_phone_otp(phone, &code, None).unwrap();
    auth.confirm_age_18_plus(sess.account.user_id).unwrap();
    let refreshed = auth.refresh_session(&sess.tokens.refresh_token).unwrap();
    (sess.account.user_id, refreshed.access_token)
}

fn plo_bomb_pot_config() -> TableConfig {
    TableConfig {
        variant: Variant::Plo4,
        max_seats: 6,
        small_blind: 50,
        big_blind: 100,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 1_000,
        max_buyin: 20_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
        allow_utg_straddle: true,
        allow_mississippi_straddle: false,
        allow_run_it_twice: true,
        bomb_pot_rule: Some(BombPotRule::Manual {
            ante: 100,
            double_board: true,
        }),
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    }
}

fn drain_client(client: &mut ResilientWsClient) {
    let _ = client.set_read_timeout(Some(Duration::from_millis(40)));
    while client.recv_and_apply().is_ok() {}
    let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
}

#[test]
fn e2e_club_pro_plo4_bomb_pot_ws_csv_export_and_share_replay() {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        oidc,
        poker_auth::AuthServiceConfig::default(),
    ));
    let clubs = Arc::new(poker_clubs::InMemoryClubService::new(
        Arc::clone(&auth),
        poker_clubs::ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(poker_ledger::InMemoryClubLedger::default());
    let billing = Arc::new(poker_billing::InMemoryBillingService::new());
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(poker_history::InMemoryHistoryStore::default());

    let (owner_uid, owner_jwt) = create_otp_user(&auth, &sms, "+919811111101");
    let (member_uid, member_jwt) = create_otp_user(&auth, &sms, "+919811111102");

    // Claim 400-centi starter grant (4.00 Credits, covers Pro 200/hr preflight).
    let bal = block_on(billing.grant_starter_credits(
        BillingUserId::from(owner_uid.0.to_string()),
        1_000,
    ))
    .unwrap();
    assert_eq!(bal, 400);

    // Create Club, invite Member, save Pro PLO4 Double-Board Bomb Pot template.
    let (club_info, _) = block_on(clubs.create_club(owner_uid, "Mumbai High Rollers", "Host"))
        .unwrap();
    let invite = clubs
        .create_invite_link(
            club_info.club_id,
            owner_uid,
            InviteApprovalMode::AutoApprove {
                max_uses: None,
                expires_at: None,
            },
        )
        .unwrap();
    block_on(clubs.redeem_invite(&invite.code, member_uid, "Shark")).unwrap();

    let cfg = plo_bomb_pot_config();
    let _tmpl = clubs
        .save_table_template(club_info.club_id, owner_uid, "PLO4 Bomb", cfg.clone())
        .unwrap();

    ledger.set_member_role(
        poker_ledger::ClubId::new(club_info.club_id.0),
        poker_ledger::UserId::new(owner_uid.0),
        LedgerRole::Owner,
    );
    ledger.set_member_role(
        poker_ledger::ClubId::new(club_info.club_id.0),
        poker_ledger::UserId::new(member_uid.0),
        LedgerRole::Member,
    );

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn poker_auth::AuthPort>,
        Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn poker_wal::WalStore>,
        Arc::clone(&history),
    );
    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();

    let table_id = handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: ClubId(club_info.club_id.0),
            actor_id: UserId(owner_uid.0),
            owner_id: UserId(owner_uid.0),
            table_name: "Pro PLO4 Bomb".to_owned(),
            tier: TableTier::Pro,
            config: cfg,
            region: Some(REGION_MUMBAI.to_owned()),
        })
        .unwrap();

    let t0 = now_ms();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(owner_uid.0),
                display_name: "Host".to_owned(),
                seat: 0,
                buyin: 5_000,
                now_ms: t0,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(member_uid.0),
                display_name: "Shark".to_owned(),
                seat: 1,
                buyin: 5_000,
                now_ms: t0 + 10,
            },
        )
        .unwrap();

    // Connect both clients over ChaosProxy (zero drops so hand completes deterministically).
    let proxy = ChaosProxy::start(
        handle.local_addr(),
        ChaosConfig {
            packet_drop_pct: 0,
            min_rtt_ms: 4,
            max_rtt_ms: 10,
            jitter_ms: 2,
            duplicate_action_burst: 1,
            force_disconnect_every_n_frames: None,
            seed: 9001,
        },
    )
    .unwrap();

    let mut c_owner = ResilientWsClient::connect_and_join(
        proxy.local_addr(),
        "/ws",
        &proxy.local_addr().to_string(),
        owner_uid.0,
        table_id.0.to_string(),
        owner_jwt,
        false,
    )
    .unwrap();
    let mut c_member = ResilientWsClient::connect_and_join(
        proxy.local_addr(),
        "/ws",
        &proxy.local_addr().to_string(),
        member_uid.0,
        table_id.0.to_string(),
        member_jwt,
        false,
    )
    .unwrap();
    c_owner
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    c_member
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();

    let _ = c_owner.recv_and_apply().unwrap();
    let _ = c_member.recv_and_apply().unwrap();

    // Start a Pro PLO4 Double-Board Bomb Pot hand.
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x33; 32],
                force_bomb_pot: true,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    // Verify neither client's initial view ever contains the opponent's hidden hole cards.
    let owner_view = handle
        .project_table_view(table_id, Some(UserId(owner_uid.0)))
        .unwrap();
    let member_view = handle
        .project_table_view(table_id, Some(UserId(member_uid.0)))
        .unwrap();
    assert!(matches!(
        &owner_view.seats[1].as_ref().unwrap().hole_cards,
        ProjectedHoleCards::Cards(cards) if cards.iter().all(|c| c.is_none())
    ));
    assert!(matches!(
        &member_view.seats[0].as_ref().unwrap().hole_cards,
        ProjectedHoleCards::Cards(cards) if cards.iter().all(|c| c.is_none())
    ));

    // Drive the hand to completion over real binary WebSocket using PokerBots.
    let mut bot_owner = PokerBot::new(owner_uid.0, [11u8; 32]);
    let mut bot_member = PokerBot::new(member_uid.0, [22u8; 32]);
    let mut hand_id = 0u64;

    for _ in 0..40 {
        drain_client(&mut c_owner);
        drain_client(&mut c_member);

        let view = handle
            .project_table_view(table_id, None)
            .unwrap();
        if let Some(hid) = view.current_hand_id {
            hand_id = hid.0;
        }
        if view.acting_seat.is_none() && view.rit_deadline_ms.is_none() {
            break;
        }

        if let Some(acting) = view.acting_seat {
            let tok = view.turn_token.unwrap();
            let snap_owner = c_owner.mirror.snapshot.as_ref().unwrap();
            let snap_member = c_member.mirror.snapshot.as_ref().unwrap();
            if acting == 0 {
                let mut act = bot_owner
                    .decide_wire_action(snap_owner, 0)
                    .unwrap_or(PlayerAction {
                        hand_id,
                        turn_token: tok,
                        action_kind: ActionKind::Check,
                        amount: 0,
                    });
                act.hand_id = hand_id;
                act.turn_token = tok;
                c_owner.send_payload(ClientPayload::Action(act)).unwrap();
            } else {
                let mut act = bot_member
                    .decide_wire_action(snap_member, 1)
                    .unwrap_or(PlayerAction {
                        hand_id,
                        turn_token: tok,
                        action_kind: ActionKind::Check,
                        amount: 0,
                    });
                act.hand_id = hand_id;
                act.turn_token = tok;
                c_member.send_payload(ClientPayload::Action(act)).unwrap();
            }
            thread::sleep(Duration::from_millis(30));
        }
    }

    // Verify hand history ingested and share link works over HTTP /h/{slug}.
    history.flush();
    let slug = block_on(history.create_share_link(
        HandId(hand_id),
        UserId(owner_uid.0),
        ShareOptions {
            show_sharer_hole_cards: true,
            anonymize_names: true,
        },
    ))
    .unwrap();
    let share_resp = http_request(
        handle.local_addr(),
        "GET",
        &format!("/h/{}", slug.0.trim_start_matches("/h/")),
        None,
    )
    .unwrap();
    assert_eq!(share_resp.status_code, 200);
    assert!(share_resp.body_text().contains("Plo4"));

    // Stand up Member to record session close into Club Ledger, then export CSV over HTTP!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StandUp {
                player_id: UserId(member_uid.0),
                now_ms: 9_000,
            },
        )
        .unwrap();

    let csv_resp = http_request(
        handle.local_addr(),
        "GET",
        &format!("/clubs/{}/ledger.csv?viewer={}", club_info.club_id.0, owner_uid.0),
        None,
    )
    .unwrap();
    assert_eq!(csv_resp.status_code, 200);
    let csv_text = csv_resp.body_text();
    assert_zero_fiat_copy(&csv_text).unwrap();
    assert!(csv_text.contains("Chips In"));

    let _ = c_owner.close();
    let _ = c_member.close();
    proxy.shutdown();
    handle.shutdown();
}

#[test]
fn e2e_chaos_proxy_duplicate_bursts_takeover_and_worker_failover() {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        oidc,
        poker_auth::AuthServiceConfig::default(),
    ));
    let clubs = Arc::new(poker_clubs::InMemoryClubService::new(
        Arc::clone(&auth),
        poker_clubs::ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(poker_ledger::InMemoryClubLedger::default());
    let billing = Arc::new(poker_billing::InMemoryBillingService::new());
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(poker_history::InMemoryHistoryStore::default());

    let (u1, jwt1) = create_otp_user(&auth, &sms, "+919822222201");
    let (u2, jwt2) = create_otp_user(&auth, &sms, "+919822222202");
    billing.seed_balance(BillingUserId::from(u1.0.to_string()), 500);

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn poker_auth::AuthPort>,
        Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );
    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();

    let (table_id, room_code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Chaos Failover Table".to_owned(),
            tier: TableTier::Pro,
            config: plo_bomb_pot_config(),
            region: Some(REGION_MUMBAI.to_owned()),
        })
        .unwrap();

    // Verify /tables/{room_code} resolves cleanly.
    let room_resp = http_request(
        handle.local_addr(),
        "GET",
        &format!("/tables/{room_code}"),
        None,
    )
    .unwrap();
    assert_eq!(room_resp.status_code, 200);

    let t0 = now_ms();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Alice".to_owned(),
                seat: 0,
                buyin: 3_000,
                now_ms: t0,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Bob".to_owned(),
                seat: 1,
                buyin: 3_000,
                now_ms: t0 + 10,
            },
        )
        .unwrap();

    let proxy = ChaosProxy::start(
        handle.local_addr(),
        ChaosConfig {
            packet_drop_pct: 0,
            min_rtt_ms: 2,
            max_rtt_ms: 6,
            jitter_ms: 2,
            duplicate_action_burst: 2, // 3 identical PlayerAction frames per action
            force_disconnect_every_n_frames: None,
            seed: 777,
        },
    )
    .unwrap();

    let mut c1 = ResilientWsClient::connect_and_join(
        proxy.local_addr(),
        "/ws",
        &proxy.local_addr().to_string(),
        u1.0,
        room_code.clone(),
        jwt1.clone(),
        false,
    )
    .unwrap();
    let mut c2 = ResilientWsClient::connect_and_join(
        proxy.local_addr(),
        "/ws",
        &proxy.local_addr().to_string(),
        u2.0,
        room_code.clone(),
        jwt2,
        false,
    )
    .unwrap();

    let _ = c1.recv_and_apply().unwrap();
    let _ = c2.recv_and_apply().unwrap();

    // Start Bomb Pot hand and render live ASCII table!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x88; 32],
                force_bomb_pot: true,
                now_ms: now_ms(),
            },
        )
        .unwrap();
    drain_client(&mut c1);
    drain_client(&mut c2);

    let rendered = render_ascii_table(
        c1.mirror.snapshot.as_ref().unwrap(),
        c1.mirror.viewer_seat,
        None,
    );
    assert!(rendered.contains("Chaos Failover Table"));
    assert!(rendered.contains("PLO4"));

    // Mid-hand device takeover for user 1 from a second device connection!
    let mut c1_device2 = ResilientWsClient::connect_and_join(
        proxy.local_addr(),
        "/ws",
        &proxy.local_addr().to_string(),
        u1.0,
        room_code,
        jwt1,
        true,
    )
    .unwrap();
    let _ = c1_device2.recv_and_apply().unwrap();
    drain_client(&mut c1);
    assert!(c1.mirror.taken_over);

    // Charge billing tick 0 before failover (500 -> 475 at flat 25/tick).
    let tick0 = handle.trigger_billing_tick(table_id, 0, 10_000).unwrap();
    assert!(matches!(
        tick0,
        TickOutcome::Charged {
            remaining_balance: 475,
            ..
        }
    ));

    // Mid-hand worker crash & Mumbai -> Hyderabad DR failover (downtime 3_500ms).
    let pre_view = handle.project_table_view(table_id, None).unwrap();
    let _downtime = handle
        .simulate_worker_crash_and_failover(table_id, "hyderabad-dr-1", 3_500)
        .unwrap();
    let lease = handle.region_directory().get_lease(table_id).unwrap();
    assert_eq!(lease.home_region, REGION_MUMBAI);
    assert_eq!(lease.owner_node_id, "hyderabad-dr-1");
    assert_eq!(lease.epoch, 2);

    // Replaying tick 0 after failover must NOT double-bill.
    let tick0_replay = handle.trigger_billing_tick(table_id, 0, 10_005).unwrap();
    assert!(matches!(
        tick0_replay,
        TickOutcome::Charged {
            remaining_balance: 475,
            idempotent_replay: true,
            ..
        }
    ));

    let post_view = handle.project_table_view(table_id, None).unwrap();
    assert_eq!(post_view.board_a, pre_view.board_a);
    assert_eq!(post_view.board_b, pre_view.board_b);
    assert!(post_view.action_deadline_ms.unwrap() > pre_view.action_deadline_ms.unwrap());

    // After worker node crash & failover, clients reconnect seamlessly via JoinOrResume!
    c1_device2.reconnect_and_resume(false).unwrap();
    c2.reconnect_and_resume(false).unwrap();
    drain_client(&mut c1_device2);
    drain_client(&mut c2);

    // Submit acting player's action through ChaosProxy (with 2x duplicate burst):
    // server must accept first copy and ack duplicates with duplicate=true!
    let acting = post_view.acting_seat.unwrap();
    let tok = post_view.turn_token.unwrap();
    let hid = post_view.current_hand_id.unwrap().0;
    let acting_client = if acting == 0 {
        &mut c1_device2
    } else {
        &mut c2
    };
    acting_client
        .send_payload(ClientPayload::Action(PlayerAction {
            hand_id: hid,
            turn_token: tok,
            action_kind: ActionKind::Check,
            amount: 0,
        }))
        .unwrap();

    thread::sleep(Duration::from_millis(80));
    drain_client(&mut c1_device2);
    drain_client(&mut c2);
    let checked_client = if acting == 0 { &c1_device2 } else { &c2 };
    assert!(checked_client.mirror.acks.iter().any(|a| a.accepted && !a.duplicate));
    assert!(checked_client.mirror.acks.iter().any(|a| a.accepted && a.duplicate));

    // Verify snapshot invariant & ChaosProxy duplicate telemetry.
    assert!(proxy.stats().duplicate_actions_injected >= 2);
    let snap = c1_device2.mirror.snapshot.as_ref().unwrap();
    assert_eq!(snap.variant, GameVariant::Plo4);
    assert_eq!(snap.street, Street::Flop);

    let _ = c1_device2.close();
    let _ = c2.close();
    proxy.shutdown();
    handle.shutdown();
}

#[test]
fn e2e_plo5_table_deals_five_cards_redacts_opponents_and_renders() {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        oidc,
        poker_auth::AuthServiceConfig::default(),
    ));
    let clubs = Arc::new(poker_clubs::InMemoryClubService::new(
        Arc::clone(&auth),
        poker_clubs::ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(poker_ledger::InMemoryClubLedger::default());
    let billing = Arc::new(poker_billing::InMemoryBillingService::new());
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(poker_history::InMemoryHistoryStore::default());

    let (alice_id, alice_tok) = create_otp_user(&auth, &sms, "+919855555501");
    let (bob_id, bob_tok) = create_otp_user(&auth, &sms, "+919855555502");
    billing.seed_balance(BillingUserId::from(alice_id.0.to_string()), 500);

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn poker_auth::AuthPort>,
        Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );
    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();

    let mut cfg = plo_bomb_pot_config();
    cfg.variant = Variant::Plo5;
    cfg.bomb_pot_rule = None;
    let (table_id, room_code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(alice_id.0),
            table_name: "PLO5 Cash Test".to_owned(),
            tier: TableTier::Pro,
            config: cfg,
            region: Some(REGION_MUMBAI.to_owned()),
        })
        .unwrap();

    let t0 = now_ms();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(alice_id.0),
                display_name: "Alice5".to_owned(),
                seat: 0,
                buyin: 2_000,
                now_ms: t0,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(bob_id.0),
                display_name: "Bob5".to_owned(),
                seat: 1,
                buyin: 2_000,
                now_ms: t0 + 10,
            },
        )
        .unwrap();

    let proxy = ChaosProxy::start(
        handle.local_addr(),
        ChaosConfig {
            packet_drop_pct: 0,
            min_rtt_ms: 1,
            max_rtt_ms: 2,
            jitter_ms: 1,
            duplicate_action_burst: 0,
            force_disconnect_every_n_frames: None,
            seed: 0x5555_1234,
        },
    )
    .unwrap();

    let mut c1 = ResilientWsClient::connect_and_join(
        proxy.local_addr(),
        "/ws",
        &proxy.local_addr().to_string(),
        alice_id.0,
        room_code.clone(),
        alice_tok,
        false,
    )
    .unwrap();
    let mut c2 = ResilientWsClient::connect_and_join(
        proxy.local_addr(),
        "/ws",
        &proxy.local_addr().to_string(),
        bob_id.0,
        room_code,
        bob_tok,
        false,
    )
    .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x42; 32],
                force_bomb_pot: false,
                now_ms: t0 + 20,
            },
        )
        .unwrap();

    thread::sleep(Duration::from_millis(60));
    drain_client(&mut c1);
    drain_client(&mut c2);

    let snap = c1.mirror.snapshot.as_ref().expect("alice snapshot");
    assert_eq!(snap.variant, GameVariant::Plo5);
    let alice_seat = snap.seats.iter().find(|s| s.seat == 0).unwrap();
    let bob_seat = snap.seats.iter().find(|s| s.seat == 1).unwrap();
    assert_eq!(alice_seat.hole_cards.len(), 5);
    assert_eq!(alice_seat.hole_card_count, 5);
    assert!(bob_seat.hole_cards.is_empty());
    assert_eq!(bob_seat.hole_card_count, 5);

    let rendered = render_ascii_table(snap, Some(0), None);
    assert!(rendered.contains("PLO5"));

    let _ = c1.close();
    let _ = c2.close();
    proxy.shutdown();
    handle.shutdown();
}
