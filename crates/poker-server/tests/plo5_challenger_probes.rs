//! Gate 2 Challenger empirical probes for 5-card Pot-Limit Omaha (`PLO5`).
//!
//! Probes:
//! 1. Reference-differential & combinatorial edge cases for `eval_plo5` (independent oracle,
//!    3+ hole cards matching flush/straight, counterfeited two-pairs, wheel, broadway,
//!    quads on board, duplicate/out-of-range cards) + `compute_all_in_equity_bps` bounds.
//! 2. 9-max deck boundary & RIT / Double-Board Bomb Pot interactions (accepting RIT on
//!    9-max flop/turn and 8-max preflop, 9-max DB bomb pot on PLO5 server table with
//!    fairness verification and zero card leaks).
//! 3. WAL V1..V7 backward compatibility + `Variant::Plo5` mid-hand encrypted crash recovery
//!    and `scrub_superseded_entries`.
//! 4. Club/tournament tenant isolation on PLO5 routes & NLH-only club `update_table_rules`
//!    guardrail check.
//! 5. Pot-limit math & side-pot splitting (4-way side pots with odd chips, 2-of-5 split pots,
//!    UTG & Mississippi straddle pot-limit raise-to caps).

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService, TableTier};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService, InviteApprovalMode};
use poker_core::{
    apply, BetAction, BombPotRule, ClubId, EngineCommand, TableConfig, TableId, TablePhase,
    TableState, UserId, Variant,
};
use poker_eval::{
    compute_all_in_equity_bps, eval_plo4, eval_plo5, plo_max_street_bet, Card, ChaCha20Rng, Deck,
    EquityVariant, EvalError, HandCategory,
};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_proto::{
    ClientEnvelope, ClientPayload, JoinOrResume, ProtoMessage, SeedCeremonyEvent,
    SeedCeremonyPhase, SeedCommitCmd, SeedRevealCmd, ServerEnvelope, ServerPayload, TableDeltaKind,
};
use poker_server::fairness::sha256;
use poker_server::{
    block_on, compute_ws_accept_key, now_ms, read_ws_message, LaunchClubTableRequest, PokerServer,
    ProductionExtras, ServerConfig, ServerHandle, ServerServices, WsMessage, WsOpcode,
};
use poker_wal::{
    decode_sealed_snapshot, decode_wal_frames, rehydrate_encrypted, ChaCha20HmacCipher,
    InMemoryKmsKeyProvider, InMemoryWalStore, KeyId, SnapshotPolicy, WalPayload, WalStore,
    WalTableSession,
};
use serde_json::{json, Value};

const ADMIN_SECRET: &str = "plo5-challenger-admin-secret";

fn c(s: &str) -> Card {
    s.parse::<Card>().unwrap()
}

/// Completely independent 5-card poker hand evaluator oracle (no shared code with `eval_5`).
/// Returns a lexicographically comparable `(category_u8, tiebreakers: [u8; 5])`.
fn independent_eval_5(cards: [Card; 5]) -> (u8, [u8; 5]) {
    let mut ranks = [0u8; 5];
    let mut suits = [0u8; 5];
    for i in 0..5 {
        ranks[i] = cards[i].rank_idx();
        suits[i] = cards[i].suit_idx();
    }
    let is_flush = suits.iter().all(|&s| s == suits[0]);

    let mut counts = [0u8; 13];
    for &r in &ranks {
        counts[r as usize] += 1;
    }

    let distinct = counts.iter().filter(|&&cnt| cnt > 0).count();
    let straight_high: Option<u8> = if distinct == 5 {
        let mut sorted = ranks;
        sorted.sort_unstable();
        if sorted[4] - sorted[0] == 4 {
            Some(sorted[4])
        } else if sorted == [0, 1, 2, 3, 12] {
            Some(3)
        } else {
            None
        }
    } else {
        None
    };

    if is_flush {
        if let Some(hi) = straight_high {
            return (8, [hi, 0, 0, 0, 0]);
        }
    }

    let mut groups: Vec<(u8, u8)> = counts
        .iter()
        .enumerate()
        .filter(|(_, &cnt)| cnt > 0)
        .map(|(r, &cnt)| (cnt, r as u8))
        .collect();
    groups.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let pattern: Vec<u8> = groups.iter().map(|g| g.0).collect();
    let mut tb = [0u8; 5];
    for (i, &(_, r)) in groups.iter().enumerate() {
        tb[i] = r;
    }

    match pattern.as_slice() {
        [4, 1] => (7, tb),
        [3, 2] => (6, tb),
        _ if is_flush => {
            let mut sorted_desc = ranks;
            sorted_desc.sort_unstable_by(|a, b| b.cmp(a));
            (5, sorted_desc)
        }
        _ if straight_high.is_some() => (4, [straight_high.unwrap(), 0, 0, 0, 0]),
        [3, 1, 1] => (3, tb),
        [2, 2, 1] => (2, tb),
        [2, 1, 1, 1] => (1, tb),
        _ => (0, tb),
    }
}

fn independent_plo5_best(hole: [Card; 5], board: [Card; 5]) -> (u8, [u8; 5]) {
    let mut best = (0u8, [0u8; 5]);
    let mut init = false;
    for h0 in 0..5 {
        for h1 in (h0 + 1)..5 {
            for b0 in 0..5 {
                for b1 in (b0 + 1)..5 {
                    for b2 in (b1 + 1)..5 {
                        let s = independent_eval_5([
                            hole[h0], hole[h1], board[b0], board[b1], board[b2],
                        ]);
                        if !init || s > best {
                            best = s;
                            init = true;
                        }
                    }
                }
            }
        }
    }
    best
}

fn acting_tuple(st: &TableState) -> (UserId, u64, BetAction, BetAction) {
    let h = st.hand.as_ref().unwrap();
    let seat = h.acting_seat.unwrap();
    let s = st.seats[seat as usize].as_ref().unwrap();
    let call_or_check = if h.current_bet > s.street_bet {
        BetAction::Call
    } else {
        BetAction::Check
    };
    let other_active_with_chips = st
        .seats
        .iter()
        .enumerate()
        .filter(|(idx, slot)| {
            *idx != seat as usize
                && slot
                    .as_ref()
                    .is_some_and(|x| x.in_hand && !x.folded && !x.all_in && x.stack > 0)
        })
        .count();
    let max_target = s.street_bet + s.stack;
    let shove_or_call = if other_active_with_chips == 0 {
        call_or_check
    } else if h.current_bet == 0 {
        let pot: u64 = h.pots.iter().map(|p| p.amount).sum::<u64>()
            + st.seats.iter().flatten().map(|x| x.street_bet).sum::<u64>();
        let allowed = plo_max_street_bet(0, s.street_bet, pot).min(s.stack);
        if allowed > 0 {
            BetAction::Bet(allowed)
        } else {
            BetAction::Check
        }
    } else if max_target > h.current_bet && !s.acted_on_full_raise {
        let pot: u64 = h.pots.iter().map(|p| p.amount).sum::<u64>()
            + st.seats.iter().flatten().map(|x| x.street_bet).sum::<u64>();
        let allowed = plo_max_street_bet(h.current_bet, s.street_bet, pot).min(max_target);
        if allowed > h.current_bet {
            BetAction::RaiseTo(allowed)
        } else {
            BetAction::Call
        }
    } else {
        BetAction::Call
    };
    (s.player_id, h.turn_token, call_or_check, shove_or_call)
}

// ============================================================================
// Probe 1: Reference-Differential & Combinatorial Edge Cases
// ============================================================================

#[test]
fn probe_1_eval_plo5_combinatorial_edge_cases_and_independent_oracle() {
    // 1a. 4 spades in hole + 4 spades on board -> 2 hole + 3 board = Ace-high Flush (not SF!)
    let sf_trap_board = [c("2s"), c("3s"), c("4s"), c("5s"), c("9d")];
    let sf_trap_hole = [c("As"), c("Ks"), c("Qs"), c("Js"), c("Th")];
    let sf_trap_eval = eval_plo5(sf_trap_hole, sf_trap_board).unwrap();
    assert_eq!(sf_trap_eval.category, HandCategory::Flush);
    assert_eq!(sf_trap_eval.description().to_string(), "Flush, Ace high");

    // 1b. 5 spades in hole + 2 spades on board -> NO flush possible.
    let two_spade_board = [c("9s"), c("8s"), c("3d"), c("4h"), c("5c")];
    let five_spade_hole = [c("As"), c("Ks"), c("Qs"), c("Js"), c("Ts")];
    let no_flush_eval = eval_plo5(five_spade_hole, two_spade_board).unwrap();
    assert_eq!(no_flush_eval.category, HandCategory::HighCard);

    // 1c. 5-card straight in hole + 3 connected on board: must pick exact 2+3.
    let conn_board = [c("7c"), c("8d"), c("9h"), c("2s"), c("3c")];
    let broadway_hole = [c("Ts"), c("Jc"), c("Qd"), c("Kh"), c("As")];
    let j_straight = eval_plo5(broadway_hole, conn_board).unwrap();
    assert_eq!(j_straight.category, HandCategory::Straight);
    assert_eq!(j_straight.description().to_string(), "Straight, Jack high");

    // 4 to a straight on board (6c 7d 8h 9s 2c) + Ts Qd 3d 4h 5s:
    // Cannot play Ts + 9s 8h 7d 6c (1+4 = Ten-high straight). Best legal 2+3 is 4h 5s + 6c 7d 8h (8-high straight).
    let four_str_board = [c("6c"), c("7d"), c("8h"), c("9s"), c("2c")];
    let trap_str_hole = [c("Ts"), c("Qd"), c("3d"), c("4h"), c("5s")];
    let eight_str = eval_plo5(trap_str_hole, four_str_board).unwrap();
    assert_eq!(eight_str.category, HandCategory::Straight);
    assert_eq!(eight_str.description().to_string(), "Straight, Eight high");

    // 1d. Counterfeited two-pairs: Board has As Ad Ks Kd Qh.
    let double_paired_board = [c("As"), c("Ad"), c("Ks"), c("Kd"), c("Qh")];
    let eights =
        eval_plo5([c("8c"), c("8d"), c("2h"), c("3s"), c("4c")], double_paired_board).unwrap();
    let nines =
        eval_plo5([c("9c"), c("9d"), c("5h"), c("6s"), c("7c")], double_paired_board).unwrap();
    assert_eq!(eights.category, HandCategory::TwoPair);
    assert_eq!(nines.category, HandCategory::TwoPair);
    assert!(nines.rank > eights.rank);

    // 1e. Wheel straight (A2345) & Broadway (AKQJT).
    let wheel_board = [c("3h"), c("4s"), c("5c"), c("Kd"), c("Qh")];
    let wheel_hole = [c("Ac"), c("2d"), c("Kh"), c("Qc"), c("Js")];
    let wheel_eval = eval_plo5(wheel_hole, wheel_board).unwrap();
    assert_eq!(wheel_eval.category, HandCategory::Straight);
    assert_eq!(wheel_eval.description().to_string(), "Straight, Five high");

    let broad_board = [c("Qd"), c("Jh"), c("Tc"), c("9s"), c("8d")];
    let broad_hole = [c("As"), c("Kc"), c("2d"), c("3h"), c("4s")];
    let broad_eval = eval_plo5(broad_hole, broad_board).unwrap();
    assert_eq!(broad_eval.category, HandCategory::Straight);
    assert_eq!(broad_eval.description().to_string(), "Straight, Ace high");

    // 1f. Quads on board (Ac Ad Ah As 2c).
    let ace_quads_board = [c("Ac"), c("Ad"), c("Ah"), c("As"), c("2c")];
    let trips =
        eval_plo5([c("Kd"), c("Qc"), c("Jh"), c("Ts"), c("9s")], ace_quads_board).unwrap();
    let boat =
        eval_plo5([c("3c"), c("3d"), c("4h"), c("5s"), c("6c")], ace_quads_board).unwrap();
    assert_eq!(trips.category, HandCategory::ThreeOfAKind);
    assert_eq!(boat.category, HandCategory::FullHouse);
    assert!(boat.rank > trips.rank);

    // 1g. Duplicate & out-of-range cards rejected cleanly.
    assert_eq!(
        eval_plo5(
            [c("As"), c("Ks"), c("Qs"), c("Js"), c("Ts")],
            [c("2d"), c("3d"), c("4d"), c("5d"), c("5d")],
        )
        .unwrap_err(),
        EvalError::DuplicateCard(c("5d"))
    );
    assert_eq!(
        eval_plo5(
            [c("As"), c("Ks"), c("Qs"), c("Js"), Card(255)],
            [c("2d"), c("3d"), c("4d"), c("5d"), c("6d")],
        )
        .unwrap_err(),
        EvalError::InvalidCardByte(255)
    );

    // 1h. Reference-differential test against independent 5-card evaluator over 2,000 deals.
    let mut rng = ChaCha20Rng::from_seed([0xD1; 32]);
    for trial in 0..2_000u32 {
        let mut seed = [0u8; 32];
        for chunk in seed.as_chunks_mut::<4>().0 {
            *chunk = rng.next_u32().to_le_bytes();
        }
        let mut deck = Deck::new_shuffled(seed);
        let h1 = deck.deal::<5>().unwrap();
        let h2 = deck.deal::<5>().unwrap();
        let board = deck.deal::<5>().unwrap();

        let e1 = eval_plo5(h1, board).unwrap();
        let e2 = eval_plo5(h2, board).unwrap();
        let o1 = independent_plo5_best(h1, board);
        let o2 = independent_plo5_best(h2, board);

        assert_eq!(
            e1.rank.cmp(&e2.rank),
            o1.cmp(&o2),
            "ordering divergence on trial {trial}"
        );
        assert_eq!(e1.category as u8, o1.0);
        assert_eq!(e2.category as u8, o2.0);

        let h1_set: HashSet<Card> = h1.into_iter().collect();
        let b_set: HashSet<Card> = board.into_iter().collect();
        assert_eq!(e1.best_five.iter().filter(|c| h1_set.contains(c)).count(), 2);
        assert_eq!(e1.best_five.iter().filter(|c| b_set.contains(c)).count(), 3);
    }

    // 1i. Equity exact tie splits in PLO5.
    let tie_h1 = [c("2c"), c("3d"), c("4h"), c("5s"), c("6c")];
    let tie_h2 = [c("2d"), c("3h"), c("4s"), c("5c"), c("6d")];
    let tie_h3 = [c("2h"), c("3s"), c("4c"), c("5d"), c("6h")];
    let tie_board = [c("As"), c("Ks"), c("Qs"), c("Js"), c("Td")];
    let mut out3 = [0u32; 3];
    compute_all_in_equity_bps(
        EquityVariant::Plo5,
        &[&tie_h1, &tie_h2, &tie_h3],
        &tie_board,
        &[],
        1,
        &mut out3,
    )
    .unwrap();
    assert_eq!(out3, [3334, 3333, 3333]);

    // 1j. Regression: `compute_all_in_equity_bps` rejects out-of-range cards (>= 52, >= 64) cleanly.
    for bad in [Card(52), Card(64), Card(255)] {
        let bad_h = [bad, c("3d"), c("4h"), c("5s"), c("6c")];
        let mut out = [0u32; 2];
        assert_eq!(
            compute_all_in_equity_bps(
                EquityVariant::Plo5,
                &[&bad_h, &tie_h2],
                &tie_board,
                &[],
                1,
                &mut out,
            ),
            Err(EvalError::InvalidCardByte(bad.0))
        );
        assert_eq!(
            compute_all_in_equity_bps(
                EquityVariant::Plo5,
                &[&tie_h1, &tie_h2],
                &[c("As"), c("Ks"), c("Qs"), c("Js"), bad],
                &[],
                1,
                &mut out,
            ),
            Err(EvalError::InvalidCardByte(bad.0))
        );
        assert_eq!(
            compute_all_in_equity_bps(
                EquityVariant::Plo5,
                &[&tie_h1, &tie_h2],
                &tie_board,
                &[bad],
                1,
                &mut out,
            ),
            Err(EvalError::InvalidCardByte(bad.0))
        );
    }
}

// ============================================================================
// Probe 2: 9-Max Deck Boundary, Complete RIT Acceptance & 9-Max Server Bomb Pot
// ============================================================================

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
        let wal = Arc::new(InMemoryWalStore::new());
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
        cfg.allow_dev_login = true;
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

    fn create_user(&self, phone: &str, name: &str, ip: &str) -> (u64, String) {
        block_on(self.auth.request_phone_otp(phone, ip)).unwrap();
        let code = self.sms.last_otp_for(phone).unwrap();
        let res = self.auth.verify_phone_otp(phone, &code, Some(name)).unwrap();
        let uid = res.account.user_id;
        self.auth.confirm_age_18_plus(uid).unwrap();
        let _ = self.auth.update_display_name(uid, name);
        let refreshed = self.auth.refresh_session(&res.tokens.refresh_token).unwrap();
        (uid.0, refreshed.access_token)
    }

    fn fund_credits(&self, user_id: u64) {
        let buid = poker_billing::UserId::from(user_id.to_string());
        let _ = block_on(self.billing.grant_starter_credits(buid, 1_700_000_000));
    }

    fn create_club(&self, owner_uid: u64, name: &str) -> (u64, String) {
        let (info, _) = block_on(self.clubs.create_club(
            poker_auth::UserId(owner_uid),
            name,
            "Host",
        ))
        .unwrap();
        let inv = self
            .clubs
            .create_invite_link(
                info.club_id,
                poker_auth::UserId(owner_uid),
                InviteApprovalMode::AutoApprove {
                    expires_at: None,
                    max_uses: None,
                },
            )
            .unwrap();
        (info.club_id.0, inv.code)
    }

    fn add_member(&self, invite_code: &str, member_uid: u64, name: &str) {
        let _ = block_on(self.clubs.redeem_invite(
            invite_code,
            poker_auth::UserId(member_uid),
            name,
        ))
        .unwrap();
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let body_bytes = body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default();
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
    let mut wire = req.into_bytes();
    wire.extend_from_slice(&body_bytes);
    stream.write_all(&wire).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let parsed = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
    (status, parsed)
}

struct WsClient {
    stream: TcpStream,
    next_msg_id: u64,
}

impl WsClient {
    fn connect(addr: SocketAddr) -> Self {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        assert!(status.contains("101"));
        let expected_accept = compute_ws_accept_key(key);
        let mut got_accept = false;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            if line.to_ascii_lowercase().starts_with("sec-websocket-accept:")
                && line.contains(&expected_accept)
            {
                got_accept = true;
            }
        }
        assert!(got_accept);
        Self { stream, next_msg_id: 1 }
    }

    fn send_masked_frame(&mut self, opcode: WsOpcode, payload: &[u8]) {
        let mask = [0x21u8, 0x43, 0x65, 0x87];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode as u8));
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).unwrap();
        self.stream.flush().unwrap();
    }

    fn send_envelope(&mut self, payload: ClientPayload) {
        let id = self.next_msg_id;
        self.next_msg_id += 1;
        let env = ClientEnvelope::new(id, payload);
        self.send_masked_frame(WsOpcode::Binary, &env.encode_to_vec());
    }

    fn join_table(&mut self, table_id: &str, jwt: &str) {
        self.send_envelope(ClientPayload::Join(JoinOrResume {
            table_id: table_id.to_owned(),
            auth_jwt: jwt.to_owned(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }));
        let _ = self.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    }

    fn recv_until<F>(&mut self, mut pred: F) -> ServerEnvelope
    where
        F: FnMut(&ServerEnvelope) -> bool,
    {
        for _ in 0..160 {
            let msg: WsMessage = read_ws_message(&mut self.stream).unwrap().unwrap();
            match msg.opcode {
                WsOpcode::Ping => self.send_masked_frame(WsOpcode::Pong, &msg.payload),
                WsOpcode::Binary => {
                    let env = ServerEnvelope::decode(&msg.payload).unwrap();
                    if pred(&env) {
                        return env;
                    }
                }
                _ => {}
            }
        }
        panic!("timed out waiting for expected ServerEnvelope");
    }

    fn recv_seed_ceremony(&mut self, phase: SeedCeremonyPhase) -> SeedCeremonyEvent {
        let env = self.recv_until(|e| {
            matches!(
                &e.payload,
                Some(ServerPayload::SeedCeremony(ev)) if ev.phase == phase
            )
        });
        match env.payload {
            Some(ServerPayload::SeedCeremony(ev)) => ev,
            _ => unreachable!(),
        }
    }
}

#[test]
fn probe_2_nine_max_rit_acceptance_flop_turn_and_eight_max_preflop() {
    let mut cfg = TableConfig {
        variant: Variant::Plo5,
        max_seats: 9,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 100,
        max_buyin: 10_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 0,
        timebank_max_chips: 0,
        timebank_replenish_hands: 0,
        disconnect_grace_ms: 30_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: true,
        bomb_pot_rule: None,
        allow_rabbit_hunt: false,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    };

    // 2a. 9-max PLO5 flop all-in RIT -> ACCEPT by all 9 contenders -> 4 remaining -> 0 remaining!
    {
        let mut st = TableState::new(TableId(9101), None, cfg.clone()).unwrap();
        for seat in 0..9u8 {
            apply(
                &mut st,
                EngineCommand::SeatPlayer {
                    player_id: UserId(u64::from(seat) + 1),
                    display_name: format!("S{seat}"),
                    seat,
                    buyin: 200,
                    now_ms: 10,
                },
            )
            .unwrap();
        }
        apply(
            &mut st,
            EngineCommand::StartHand {
                rng_seed: [0xA1; 32],
                force_bomb_pot: false,
                now_ms: 100,
            },
        )
        .unwrap();
        while st.phase == TablePhase::Betting
            && st.hand.as_ref().unwrap().street == poker_core::Street::Preflop
        {
            let (pid, tok, call_or_check, _) = acting_tuple(&st);
            apply(
                &mut st,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: call_or_check,
                    now_ms: 150,
                },
            )
            .unwrap();
        }
        assert_eq!(st.hand.as_ref().unwrap().deck.remaining_len(), 4);
        while st.phase == TablePhase::Betting {
            let (pid, tok, call_or_check, _) = acting_tuple(&st);
            let h = st.hand.as_ref().unwrap();
            let seat = h.acting_seat.unwrap();
            let s = st.seats[seat as usize].as_ref().unwrap();
            let action = if h.current_bet == 0 {
                BetAction::Bet(s.stack)
            } else {
                call_or_check
            };
            apply(
                &mut st,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action,
                    now_ms: 200,
                },
            )
            .unwrap();
        }
        assert_eq!(st.phase, TablePhase::AwaitingRitConsent);
        let contenders = st
            .hand
            .as_ref()
            .unwrap()
            .rit_offer
            .as_ref()
            .unwrap()
            .contenders
            .clone();
        assert_eq!(contenders.len(), 9);
        for seat in contenders {
            let pid = st.seats[seat as usize].as_ref().unwrap().player_id;
            apply(
                &mut st,
                EngineCommand::RespondRunItTwice {
                    player_id: pid,
                    accept: true,
                    now_ms: 250,
                },
            )
            .unwrap();
        }
        assert_eq!(st.phase, TablePhase::BetweenHands);
        assert!(st.is_chip_conserved());
        let rec = st.last_hand_record().unwrap();
        assert!(rec.is_run_it_twice);
        assert_eq!(rec.board_a.len(), 5);
        let b2 = rec.board_b.as_ref().unwrap();
        assert_eq!(b2.len(), 5);
        assert_eq!(&b2[..3], &rec.board_a[..3]);
        assert_ne!(b2[3], rec.board_a[3]);
        assert_ne!(b2[4], rec.board_a[4]);
    }

    // 2b. 9-max PLO5 turn all-in RIT -> ACCEPT by all 9 contenders -> 3 remaining -> 1 remaining!
    {
        let mut st = TableState::new(TableId(9102), None, cfg.clone()).unwrap();
        for seat in 0..9u8 {
            apply(
                &mut st,
                EngineCommand::SeatPlayer {
                    player_id: UserId(u64::from(seat) + 1),
                    display_name: format!("S{seat}"),
                    seat,
                    buyin: 200,
                    now_ms: 10,
                },
            )
            .unwrap();
        }
        apply(
            &mut st,
            EngineCommand::StartHand {
                rng_seed: [0xA2; 32],
                force_bomb_pot: false,
                now_ms: 100,
            },
        )
        .unwrap();
        while st.phase == TablePhase::Betting
            && matches!(
                st.hand.as_ref().unwrap().street,
                poker_core::Street::Preflop | poker_core::Street::Flop
            )
        {
            let (pid, tok, call_or_check, _) = acting_tuple(&st);
            apply(
                &mut st,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: call_or_check,
                    now_ms: 150,
                },
            )
            .unwrap();
        }
        assert_eq!(st.hand.as_ref().unwrap().deck.remaining_len(), 3);
        while st.phase == TablePhase::Betting {
            let (pid, tok, call_or_check, _) = acting_tuple(&st);
            let h = st.hand.as_ref().unwrap();
            let seat = h.acting_seat.unwrap();
            let s = st.seats[seat as usize].as_ref().unwrap();
            let action = if h.current_bet == 0 {
                BetAction::Bet(s.stack)
            } else {
                call_or_check
            };
            apply(
                &mut st,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action,
                    now_ms: 200,
                },
            )
            .unwrap();
        }
        assert_eq!(st.phase, TablePhase::AwaitingRitConsent);
        let contenders = st
            .hand
            .as_ref()
            .unwrap()
            .rit_offer
            .as_ref()
            .unwrap()
            .contenders
            .clone();
        for seat in contenders {
            let pid = st.seats[seat as usize].as_ref().unwrap().player_id;
            apply(
                &mut st,
                EngineCommand::RespondRunItTwice {
                    player_id: pid,
                    accept: true,
                    now_ms: 250,
                },
            )
            .unwrap();
        }
        assert_eq!(st.phase, TablePhase::BetweenHands);
        assert!(st.is_chip_conserved());
        let rec = st.last_hand_record().unwrap();
        assert!(rec.is_run_it_twice);
        let b2 = rec.board_b.as_ref().unwrap();
        assert_eq!(&b2[..4], &rec.board_a[..4]);
        assert_ne!(b2[4], rec.board_a[4]);
    }

    // 2c. 8-max PLO5 preflop all-in RIT -> ACCEPT -> 12 remaining -> 2 remaining!
    {
        cfg.max_seats = 8;
        let mut st = TableState::new(TableId(9103), None, cfg).unwrap();
        for seat in 0..8u8 {
            apply(
                &mut st,
                EngineCommand::SeatPlayer {
                    player_id: UserId(u64::from(seat) + 1),
                    display_name: format!("S{seat}"),
                    seat,
                    buyin: 100,
                    now_ms: 10,
                },
            )
            .unwrap();
        }
        apply(
            &mut st,
            EngineCommand::StartHand {
                rng_seed: [0xA3; 32],
                force_bomb_pot: false,
                now_ms: 100,
            },
        )
        .unwrap();
        while st.phase == TablePhase::Betting {
            let (pid, tok, _, shove_or_call) = acting_tuple(&st);
            apply(
                &mut st,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: shove_or_call,
                    now_ms: 200,
                },
            )
            .unwrap();
        }
        assert_eq!(st.phase, TablePhase::AwaitingRitConsent);
        let contenders = st
            .hand
            .as_ref()
            .unwrap()
            .rit_offer
            .as_ref()
            .unwrap()
            .contenders
            .clone();
        for seat in contenders {
            let pid = st.seats[seat as usize].as_ref().unwrap().player_id;
            apply(
                &mut st,
                EngineCommand::RespondRunItTwice {
                    player_id: pid,
                    accept: true,
                    now_ms: 250,
                },
            )
            .unwrap();
        }
        assert_eq!(st.phase, TablePhase::BetweenHands);
        assert!(st.is_chip_conserved());
        let rec = st.last_hand_record().unwrap();
        assert!(rec.is_run_it_twice);
        let b2 = rec.board_b.as_ref().unwrap();
        for i in 0..5 {
            assert!(!rec.board_a.contains(&b2[i]));
        }
    }
}

#[test]
fn probe_2d_nine_max_plo5_double_board_bomb_pot_server_fairness_and_zero_leaks() {
    let env = TestEnv::start();
    let (owner_uid, owner_tok) = env.create_user("+15558000001", "P9Host", "10.80.0.1");
    env.fund_credits(owner_uid);
    let (club_id, invite_code) = env.create_club(owner_uid, "9Max PLO5 BombPot");

    let mut players = vec![(owner_uid, owner_tok.clone())];
    for i in 2..=9u64 {
        let (uid, tok) = env.create_user(
            &format!("+1555800000{i}"),
            &format!("P9Player{i}"),
            &format!("10.80.0.{i}"),
        );
        env.add_member(&invite_code, uid, &format!("P9Player{i}"));
        players.push((uid, tok));
    }

    let cfg = TableConfig {
        variant: Variant::Plo5,
        max_seats: 9,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 100,
        max_buyin: 10_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 0,
        timebank_max_chips: 0,
        timebank_replenish_hands: 0,
        disconnect_grace_ms: 30_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: false,
        bomb_pot_rule: Some(BombPotRule::Manual {
            ante: 40,
            double_board: true,
        }),
        allow_rabbit_hunt: false,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    };
    let table_id = env
        .handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: ClubId(club_id),
            actor_id: UserId(owner_uid),
            owner_id: UserId(owner_uid),
            table_name: "9Max PLO5 BP".to_owned(),
            tier: TableTier::Standard,
            config: cfg,
            region: None,
        })
        .unwrap();

    let t0 = now_ms();
    for (seat, (uid, _)) in players.iter().enumerate() {
        env.handle
            .apply_table_command(
                table_id,
                EngineCommand::SeatPlayer {
                    player_id: UserId(*uid),
                    display_name: format!("P9Player{}", seat + 1),
                    seat: seat as u8,
                    buyin: 2_000,
                    now_ms: t0,
                },
            )
            .unwrap();
    }

    let mut ws_clients: Vec<WsClient> = players
        .iter()
        .map(|(_, tok)| {
            let mut c = WsClient::connect(env.addr);
            c.join_table(&table_id.0.to_string(), tok);
            c
        })
        .collect();

    let h_clone = env.handle.clone();
    let starter = std::thread::spawn(move || {
        block_on(h_clone.start_hand_with_ceremony_async(table_id, true)).unwrap()
    });
    for (idx, client) in ws_clients.iter_mut().enumerate() {
        let _ = client.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);
        let secret = [0x10u8 + idx as u8; 32];
        client.send_envelope(ClientPayload::SeedCommit(SeedCommitCmd {
            hand_id: 1,
            client_commit: sha256(&secret).to_vec(),
        }));
    }
    for (idx, client) in ws_clients.iter_mut().enumerate() {
        let _ = client.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyReveal);
        let secret = [0x10u8 + idx as u8; 32];
        client.send_envelope(ClientPayload::SeedReveal(SeedRevealCmd {
            hand_id: 1,
            client_secret: secret.to_vec(),
        }));
    }
    let _ = starter.join().unwrap();

    let mut all_hole4: Vec<[Card; 4]> = Vec::with_capacity(9);
    for (viewer_idx, (viewer_uid, _)) in players.iter().enumerate() {
        let view = env
            .handle
            .project_table_view(table_id, Some(UserId(*viewer_uid)))
            .unwrap();
        assert_eq!(view.active_variant, Variant::Plo4);
        for (seat_idx, slot) in view.seats.iter().enumerate() {
            let sv = slot.as_ref().unwrap();
            match &sv.hole_cards {
                poker_core::ProjectedHoleCards::Cards(cards) => {
                    assert_eq!(cards.len(), 4);
                    if seat_idx == viewer_idx {
                        let own: [Card; 4] = cards
                            .iter()
                            .map(|opt| opt.expect("own card visible"))
                            .collect::<Vec<_>>()
                            .try_into()
                            .unwrap();
                        all_hole4.push(own);
                    } else {
                        assert!(cards.iter().all(Option::is_none), "opponent card leaked!");
                    }
                }
                poker_core::ProjectedHoleCards::NotDealt => panic!("expected 4 cards"),
            }
        }
    }
    let spec_view = env.handle.project_table_view(table_id, None).unwrap();
    for slot in &spec_view.seats {
        let sv = slot.as_ref().unwrap();
        if let poker_core::ProjectedHoleCards::Cards(cards) = &sv.hole_cards {
            assert!(cards.iter().all(Option::is_none), "spectator leak!");
        }
    }

    // Play Turn & River checks to Double-Board Showdown.
    let mut ts = now_ms();
    while let Some(v) = env
        .handle
        .project_table_view(table_id, None)
        .ok()
        .filter(|v| v.current_hand_id == Some(poker_core::HandId(1)))
    {
        let Some(act_seat) = v.acting_seat else {
            break;
        };
        let pid = v.seats[act_seat as usize].as_ref().unwrap().player_id;
        env.handle
            .apply_table_command(
                table_id,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: v.turn_token.unwrap(),
                    action: BetAction::Check,
                    now_ms: ts,
                },
            )
            .unwrap();
        ts += 20;
    }

    let award_env = ws_clients[0].recv_until(|e| {
        matches!(
            &e.payload,
            Some(ServerPayload::Delta(d))
                if d.hand_id == 1 && matches!(d.kind, Some(TableDeltaKind::DoubleBoardAward(_)))
        )
    });
    let award_ev = match award_env.payload {
        Some(ServerPayload::Delta(d)) => match d.kind {
            Some(TableDeltaKind::DoubleBoardAward(ev)) => ev,
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };
    assert!(award_ev.awards.len() >= 2);
    for a in &award_ev.awards {
        assert!(!a.hand_description.is_empty());
        assert_eq!(a.winning_cards.len(), 5);
    }

    env.history.flush();
    let (st_rep, replay) = http_json(
        env.addr,
        "GET",
        "/v1/hands/1/replay",
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st_rep, 200);
    assert_eq!(replay["variant"], "Plo5");
    assert_ne!(replay["winning_hand"], "Showdown");
    assert_ne!(replay["winning_hand_b"], "Showdown");
    assert_eq!(replay["seed_ceremony"]["verification"]["verified"], true);
    assert_eq!(
        replay["seed_ceremony"]["verification"]["hole_cards_match"],
        true
    );
    assert_eq!(replay["seed_ceremony"]["verification"]["board_match"], true);

    let board_a: [Card; 5] = replay["board_a"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| Card(v.as_u64().unwrap() as u8))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let mut best_a = None;
    for hole in &all_hole4 {
        let ev = eval_plo4(*hole, board_a).unwrap();
        if best_a
            .as_ref()
            .is_none_or(|b: &poker_eval::EvaluatedHand| ev.rank > b.rank)
        {
            best_a = Some(ev);
        }
    }
    assert_eq!(
        replay["winning_hand"],
        best_a.unwrap().description().to_string()
    );
}

// ============================================================================
// Probe 3: WAL Encrypted Mid-Hand Crash Recovery & Scrubbing for PLO5
// ============================================================================

#[test]
fn probe_3_plo5_wal_mid_hand_encrypted_snapshot_and_scrub() {
    let store = InMemoryWalStore::new();
    let cipher = ChaCha20HmacCipher::new(InMemoryKmsKeyProvider::new(KeyId(7), [0x3C; 32]));
    let cfg = TableConfig {
        variant: Variant::Plo5,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 100,
        max_buyin: 10_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 10_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 30_000,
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
    };
    let policy = SnapshotPolicy {
        every_n_hands: 0,
        interval_ms: 0,
    };
    let mut session = block_on(WalTableSession::create(
        store.clone(),
        TableId(555),
        None,
        cfg,
        1_000,
        policy,
    ))
    .unwrap();
    for seat in 0..3u8 {
        block_on(session.apply_command(
            EngineCommand::SeatPlayer {
                player_id: UserId(u64::from(seat) + 1),
                display_name: format!("W{seat}"),
                seat,
                buyin: 2_000,
                now_ms: 1_010,
            },
            1_010,
        ))
        .unwrap();
    }
    block_on(session.apply_command(
        EngineCommand::StartHand {
            rng_seed: [0xEE; 32],
            force_bomb_pot: false,
            now_ms: 2_000,
        },
        2_000,
    ))
    .unwrap();

    while session.state().hand.as_ref().unwrap().street == poker_core::Street::Preflop {
        let (pid, tok, call_or_check, _) = acting_tuple(session.state());
        block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: call_or_check,
                now_ms: 2_100,
            },
            2_100,
        ))
        .unwrap();
    }
    assert_eq!(
        session.state().hand.as_ref().unwrap().street,
        poker_core::Street::Flop
    );

    block_on(session.save_snapshot(2_200, Some(&cipher))).unwrap();
    let scrubbed = block_on(session.scrub_superseded_entries()).unwrap();
    assert!(scrubbed >= 1);

    let raw_entries = store.all_entries(TableId(555)).unwrap();
    assert!(!raw_entries.iter().any(|e| matches!(
        e.payload,
        WalPayload::CommandWithSeed(EngineCommand::StartHand { .. })
    )));

    let bundle = block_on(store.load_recovery_stream(TableId(555))).unwrap();
    let snap_rec = bundle.snapshot.as_ref().unwrap();
    assert!(poker_wal::decode_snapshot(&snap_rec.data).is_err());
    let decoded_snap =
        decode_sealed_snapshot(TableId(555), snap_rec.wal_seq, &snap_rec.data, &cipher).unwrap();
    assert_eq!(decoded_snap.base_state.config.variant, Variant::Plo5);

    let frame = poker_wal::encode_wal_frame(&raw_entries[0]);
    let decoded_frames = decode_wal_frames(&frame, false).unwrap();
    assert_eq!(decoded_frames.len(), 1);

    let rec_meta = rehydrate_encrypted(&bundle, 3_000, &cipher).unwrap();
    assert_eq!(rec_meta.state.config.variant, Variant::Plo5);
    let (mut rec_session, _) = block_on(WalTableSession::recover(
        store,
        TableId(555),
        3_000,
        policy,
        Some(&cipher),
    ))
    .unwrap();
    while rec_session.state().hand.is_some() {
        let (pid, tok, call_or_check, _) = acting_tuple(rec_session.state());
        block_on(rec_session.apply_command(
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: call_or_check,
                now_ms: 3_100,
            },
            3_100,
        ))
        .unwrap();
    }
    let final_rec = rec_session.state().last_hand_record().unwrap();
    assert_eq!(final_rec.variant, Variant::Plo5);
    assert_eq!(final_rec.board_a.len(), 5);
    assert!(rec_session.state().is_chip_conserved());
}

// ============================================================================
// Probe 4: Tenant Isolation & NLH-Only Club Guardrail Bypass Check
// ============================================================================

#[test]
fn probe_4_tenant_isolation_and_guardrail_check_on_plo5_routes() {
    let env = TestEnv::start();
    let (st_adm, _) = http_json(
        env.addr,
        "PUT",
        "/v1/admin/config",
        None,
        &[("x-admin-secret", ADMIN_SECRET)],
        Some(json!({
            "patch": {
                "tournaments": { "enabled": true, "max_players": 90, "max_tables_per_tournament": 10 }
            },
            "updated_by": "challenger"
        })),
    );
    assert_eq!(st_adm, 200);

    let (u_a, tok_a) = env.create_user("+15558000101", "ClubAOwner", "10.80.1.1");
    let (u_b, tok_b) = env.create_user("+15558000102", "ClubBOwner", "10.80.1.2");
    env.fund_credits(u_a);
    env.fund_credits(u_b);
    let (club_a, _) = env.create_club(u_a, "Club A");
    let (club_b, _) = env.create_club(u_b, "Club B");

    // 4a. Non-member of Club A cannot launch PLO5 table in Club A.
    let (st_xclub, _) = http_json(
        env.addr,
        "POST",
        "/v1/tables/club",
        Some(&tok_b),
        &[],
        Some(json!({
            "club_id": club_a,
            "variant": "PLO5",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 200,
            "max_buyin": 2000
        })),
    );
    assert_eq!(st_xclub, 403);

    // 4b. Cross-club schedule isolation.
    let future_ms = now_ms() as i64 + 3_600_000;
    let (st_sched, sched_a) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_a}/schedules"),
        Some(&tok_a),
        &[],
        Some(json!({
            "title": "Club A PLO5",
            "variant": "PLO5",
            "small_blind": 10,
            "big_blind": 20,
            "max_seats": 6,
            "scheduled_start_ms": future_ms,
            "recurrence": "once"
        })),
    );
    assert_eq!(st_sched, 201);
    let sched_a_id = sched_a["schedule"]["id"].as_i64().unwrap();

    let (st_cross_upd, _) = http_json(
        env.addr,
        "PUT",
        &format!("/v1/clubs/{club_b}/schedules/{sched_a_id}"),
        Some(&tok_b),
        &[],
        Some(json!({
            "title": "Hijacked",
            "variant": "PLO5",
            "small_blind": 10,
            "big_blind": 20,
            "max_seats": 6,
            "scheduled_start_ms": future_ms,
            "recurrence": "once"
        })),
    );
    assert_eq!(st_cross_upd, 404);
    let (st_cross_del, _) = http_json(
        env.addr,
        "DELETE",
        &format!("/v1/clubs/{club_b}/schedules/{sched_a_id}"),
        Some(&tok_b),
        &[],
        None,
    );
    assert_eq!(st_cross_del, 404);

    // 4c. Cross-club tournament tenant isolation on PLO5 tournament routes.
    let (st_t, t_created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_a}/tournaments"),
        Some(&tok_a),
        &[],
        Some(json!({
            "name": "Club A PLO5 SNG",
            "config": {
                "variant": "Plo5",
                "table_size": 6,
                "min_players": 2,
                "max_players": 6,
                "starting_stack": 1000,
                "buyin_chips": 100,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Hyper",
                "late_reg_levels": 0,
                "payout_scheme": "WinnerTakeAll",
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": false,
                "club_pool_entry_bps": 0,
                "allow_guest_link": false
            }
        })),
    );
    assert_eq!(st_t, 201);
    let tid = t_created["id"].as_i64().unwrap();
    let (st_xtourney_get, _) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_b}/tournaments/{tid}"),
        Some(&tok_b),
        &[],
        None,
    );
    assert_eq!(st_xtourney_get, 404);
    let (st_xtourney_dir, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_b}/tournaments/{tid}/director"),
        Some(&tok_b),
        &[],
        Some(json!({ "action": "cancel" })),
    );
    assert_eq!(st_xtourney_dir, 404);

    // 4d. Lock Club A guardrails to NLH-only (`allowed_variants = [Nlh]`), verify launch PLO5 fails,
    // AND probe whether `POST /v1/tables/{id}/rules` enforces ClubGuardrails when switching an NLH table to PLO5!
    let mut nlh_only = poker_clubs::ClubGuardrails::default();
    nlh_only.allowed_variants = vec![Variant::Nlh];
    env.clubs
        .update_guardrails(
            poker_auth::ClubId(club_a),
            poker_auth::UserId(u_a),
            nlh_only,
        )
        .unwrap();

    let (st_blocked, _) = http_json(
        env.addr,
        "POST",
        "/v1/tables/club",
        Some(&tok_a),
        &[],
        Some(json!({
            "club_id": club_a,
            "variant": "PLO5",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 200,
            "max_buyin": 2000
        })),
    );
    assert_eq!(st_blocked, 403, "NLH-only club must reject PLO5 launch");

    // Regression: switching an existing NLH club table to PLO5 via POST /v1/tables/{id}/rules
    // must also be rejected by ClubGuardrails (400 guardrail_violation) and leave variant at NLH.
    let (st_ok, nlh_tbl) = http_json(
        env.addr,
        "POST",
        "/v1/tables/club",
        Some(&tok_a),
        &[],
        Some(json!({
            "club_id": club_a,
            "variant": "NLH",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 200,
            "max_buyin": 2000
        })),
    );
    assert_eq!(st_ok, 201);
    let nlh_tid = nlh_tbl["table_id"].as_u64().unwrap();
    let (st_rules_rej, rej_body) = http_json(
        env.addr,
        "POST",
        &format!("/v1/tables/{nlh_tid}/rules"),
        Some(&tok_a),
        &[],
        Some(json!({ "variant": "plo5" })),
    );
    assert_eq!(
        st_rules_rej, 400,
        "NLH-only club must reject switching to PLO5 via /rules: {rej_body}"
    );
    assert_eq!(rej_body["error"], "guardrail_violation");
    let (_, nlh_view) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tables/{nlh_tid}"),
        Some(&tok_a),
        &[],
        None,
    );
    assert_eq!(nlh_view["variant"], "NLH");
}

// ============================================================================
// Probe 5: Pot-Limit Math, Side-Pot Splitting & Straddle Caps on PLO5
// ============================================================================

#[test]
fn probe_5_plo5_side_pots_odd_chips_ties_and_straddle_pot_limit_caps() {
    let mut cfg = TableConfig {
        variant: Variant::Plo5,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 10,
        max_buyin: 10_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 0,
        timebank_max_chips: 0,
        timebank_replenish_hands: 0,
        disconnect_grace_ms: 30_000,
        allow_utg_straddle: true,
        allow_mississippi_straddle: true,
        allow_run_it_twice: false,
        bomb_pot_rule: None,
        allow_rabbit_hunt: false,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    };

    // 5a. Multi-way all-in side pots with odd stacks [35, 101, 205, 500].
    let mut st = TableState::new(TableId(9501), None, cfg.clone()).unwrap();
    for (seat, buyin) in [(0u8, 35u64), (1, 101), (2, 205), (3, 500)] {
        apply(
            &mut st,
            EngineCommand::SeatPlayer {
                player_id: UserId(u64::from(seat) + 1),
                display_name: format!("P{seat}"),
                seat,
                buyin,
                now_ms: 10,
            },
        )
        .unwrap();
    }
    apply(
        &mut st,
        EngineCommand::StartHand {
            rng_seed: [0x5B; 32],
            force_bomb_pot: false,
            now_ms: 100,
        },
    )
    .unwrap();

    let mut steps = 0usize;
    while st.phase == TablePhase::Betting {
        steps += 1;
        assert!(steps < 100);
        let (pid, tok, _, shove_or_call) = acting_tuple(&st);
        apply(
            &mut st,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: shove_or_call,
                now_ms: 200 + steps as u64,
            },
        )
        .unwrap();
    }
    assert_eq!(st.phase, TablePhase::BetweenHands);
    assert!(st.is_chip_conserved());
    assert_eq!(st.total_chips_on_table(), 35 + 101 + 205 + 500);

    // 5b. UTG straddle pot-limit cap: 4-handed 10/20, Dealer=0, SB=1(10), BB=2(20), UTG=3(40).
    // Next actor = seat 0 (BTN, street_bet=0). Total pot = 70, call=40, pot_after_call=110 -> max=150.
    let mut st_utg = TableState::new(TableId(9502), None, cfg.clone()).unwrap();
    for seat in 0..4u8 {
        apply(
            &mut st_utg,
            EngineCommand::SeatPlayer {
                player_id: UserId(u64::from(seat) + 1),
                display_name: format!("U{seat}"),
                seat,
                buyin: 1_000,
                now_ms: 10,
            },
        )
        .unwrap();
    }
    apply(
        &mut st_utg,
        EngineCommand::SetStraddle {
            player_id: UserId(4),
            enabled: true,
            now_ms: 20,
        },
    )
    .unwrap();
    apply(
        &mut st_utg,
        EngineCommand::StartHand {
            rng_seed: [0x5C; 32],
            force_bomb_pot: false,
            now_ms: 100,
        },
    )
    .unwrap();
    let h_utg = st_utg.hand.as_ref().unwrap();
    assert_eq!(h_utg.straddle, Some((3, poker_core::StraddleKind::Utg)));
    assert_eq!(h_utg.acting_seat, Some(0));
    let tok = h_utg.turn_token;
    assert!(apply(
        &mut st_utg,
        EngineCommand::PlayerAction {
            player_id: UserId(1),
            turn_token: tok,
            action: BetAction::RaiseTo(151),
            now_ms: 120,
        },
    )
    .is_err());
    apply(
        &mut st_utg,
        EngineCommand::PlayerAction {
            player_id: UserId(1),
            turn_token: tok,
            action: BetAction::RaiseTo(150),
            now_ms: 130,
        },
    )
    .unwrap();
    assert_eq!(st_utg.hand.as_ref().unwrap().current_bet, 150);

    // 5c. Mississippi (BTN) straddle pot-limit cap: 4-handed, BTN=0 straddles 40.
    cfg.allow_utg_straddle = false;
    let mut st_ms = TableState::new(TableId(9503), None, cfg.clone()).unwrap();
    for seat in 0..4u8 {
        apply(
            &mut st_ms,
            EngineCommand::SeatPlayer {
                player_id: UserId(u64::from(seat) + 1),
                display_name: format!("M{seat}"),
                seat,
                buyin: 1_000,
                now_ms: 10,
            },
        )
        .unwrap();
    }
    apply(
        &mut st_ms,
        EngineCommand::SetStraddle {
            player_id: UserId(1),
            enabled: true,
            now_ms: 20,
        },
    )
    .unwrap();
    apply(
        &mut st_ms,
        EngineCommand::StartHand {
            rng_seed: [0x5D; 32],
            force_bomb_pot: false,
            now_ms: 100,
        },
    )
    .unwrap();
    let h_ms = st_ms.hand.as_ref().unwrap();
    assert_eq!(
        h_ms.straddle,
        Some((0, poker_core::StraddleKind::Mississippi))
    );
    assert_eq!(h_ms.acting_seat, Some(3));
    let tok_ms = h_ms.turn_token;
    assert!(apply(
        &mut st_ms,
        EngineCommand::PlayerAction {
            player_id: UserId(4),
            turn_token: tok_ms,
            action: BetAction::RaiseTo(151),
            now_ms: 120,
        },
    )
    .is_err());
    apply(
        &mut st_ms,
        EngineCommand::PlayerAction {
            player_id: UserId(4),
            turn_token: tok_ms,
            action: BetAction::RaiseTo(150),
            now_ms: 130,
        },
    )
    .unwrap();
    assert_eq!(st_ms.hand.as_ref().unwrap().current_bet, 150);

    // 5d. PLO5 split pot with odd chip via natural board tie (searching deterministic seed).
    cfg.allow_utg_straddle = false;
    cfg.allow_mississippi_straddle = false;
    cfg.small_blind = 5;
    cfg.big_blind = 11;
    let mut found_tie = false;
    for seed_byte in 0u8..=255 {
        let mut tie_st = TableState::new(TableId(9504), None, cfg.clone()).unwrap();
        for seat in 0..3u8 {
            apply(
                &mut tie_st,
                EngineCommand::SeatPlayer {
                    player_id: UserId(u64::from(seat) + 1),
                    display_name: format!("T{seat}"),
                    seat,
                    buyin: 1_000,
                    now_ms: 10,
                },
            )
            .unwrap();
        }
        apply(
            &mut tie_st,
            EngineCommand::StartHand {
                rng_seed: [seed_byte; 32],
                force_bomb_pot: false,
                now_ms: 100,
            },
        )
        .unwrap();
        while tie_st.phase == TablePhase::Betting {
            let (pid, tok, call_or_check, _) = acting_tuple(&tie_st);
            apply(
                &mut tie_st,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: call_or_check,
                    now_ms: 150,
                },
            )
            .unwrap();
        }
        let rec = tie_st.last_hand_record().unwrap();
        let positive_winners: Vec<_> = rec
            .participants
            .iter()
            .filter(|p| p.net_delta > 0)
            .collect();
        if positive_winners.len() >= 2 {
            // Total pot = 3 * 11 = 33 (odd across 2 winners -> 17 + 16, i.e., net +6 and +5).
            assert!(tie_st.is_chip_conserved());
            assert_eq!(tie_st.total_chips_on_table(), 3_000);
            found_tie = true;
            break;
        }
    }
    assert!(found_tie, "expected at least one PLO5 tie split across 256 seeds");
}
