//! Server-side SHA-256 hashing (`ring::digest::SHA256`) and multi-party deal verification.

use poker_core::{Card, CompletedHandRecord, Variant};
use poker_eval::{
    compute_final_seed_with, compute_hand_fairness_with, derive_fairness_salt,
    extract_fairness_runout, hex_decode_32, hex_encode, verify_hand_fairness_with, Deck,
    HandFairnessCommitment,
};
use poker_history::RedactedHandReplay;
use ring::digest;
use serde::Serialize;

/// Computes raw 32-byte SHA-256 digest using `ring::digest::SHA256`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes lowercase 64-char hex SHA-256 digest using `ring::digest::SHA256`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Computes the [`HandFairnessCommitment`] for a hand using `ring::digest::SHA256`.
#[must_use]
pub fn compute_hand_fairness(
    rng_seed: [u8; 32],
    remaining_deck: &[Card],
) -> HandFairnessCommitment {
    compute_hand_fairness_with(rng_seed, remaining_deck, sha256)
}

/// Verifies a revealed runout + salt against `expected_hash` using `ring::digest::SHA256`.
#[must_use]
pub fn verify_hand_fairness(runout: &[Card], salt: &str, expected_hash: &str) -> bool {
    verify_hand_fairness_with(runout, salt, expected_hash, sha256)
}

/// Derives the final 32-byte hand seed:
/// `SHA-256("CP_SEED_V1" || server_seed || client_secret_1 || ... || client_secret_n)`.
#[must_use]
pub fn compute_final_seed(server_seed: [u8; 32], sorted_client_secrets: &[[u8; 32]]) -> [u8; 32] {
    compute_final_seed_with(server_seed, sorted_client_secrets, sha256)
}

/// Per-seat verification outcome for a hand's seed commit-reveal contribution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SeatContributionCheck {
    /// Seat index (`0..max_seats`).
    pub seat: u8,
    /// Whether `SHA-256(client_secret) == client_commit` succeeded (`false` if missing or mismatched).
    pub hash_valid: bool,
    /// Whether a `client_secret` was present in the proof.
    pub secret_present: bool,
    /// Whether the recorded `verified` boolean matches the recomputed SHA-256 check.
    pub verified_flag_matches: bool,
}

/// Complete independent cryptographic verification report for a dealt hand.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SeedDealVerification {
    /// `true` iff every check below succeeded.
    pub verified: bool,
    /// `SHA-256(server_seed) == server_commit`.
    pub server_commit_valid: bool,
    /// Recomputed `CP_SEED_V1` hash equals `proof.final_seed` and contribution flags are honest.
    pub final_seed_valid: bool,
    /// Dealt hole cards from `Deck::new_shuffled(final_seed)` match every visible participant card.
    pub hole_cards_match: bool,
    /// Dealt `board_a` (and `board_b` if present) match the post-hole remaining deck order.
    pub board_match: bool,
    /// Existing runout commitment (`v1:runout=...:salt=...`) and salt derivation match `final_seed`.
    pub runout_commitment_valid: bool,
    /// Per-contributor verification breakdown ordered ascending by seat.
    pub contribution_results: Vec<SeatContributionCheck>,
    /// Optional human-readable reason for the first failed check.
    pub failure_reason: Option<String>,
}

struct VerifiableSeat<'a> {
    seat: u8,
    hole_card_count: usize,
    visible_cards: Vec<(usize, Card)>,
    _marker: std::marker::PhantomData<&'a ()>,
}

/// Independently recomputes `final_seed`, rebuilds `Deck::new_shuffled(final_seed)`,
/// and verifies all dealt hole cards, community boards, and runout commitments for a
/// completed authoritative hand record.
#[must_use]
pub fn verify_completed_hand_deal(record: &CompletedHandRecord) -> Option<SeedDealVerification> {
    let proof = record.seed_proof.as_ref()?;
    let default_holes = if record.is_bomb_pot {
        4
    } else {
        match record.variant {
            Variant::Plo5 => 5,
            Variant::Plo4 => 4,
            Variant::Nlh | Variant::Roe => 2,
        }
    };
    let seats: Vec<VerifiableSeat<'_>> = record
        .participants
        .iter()
        .map(|p| {
            let hole_card_count = if p.dealt_hole_cards.is_empty() {
                default_holes
            } else {
                p.dealt_hole_cards.len()
            };
            let visible_cards = p.dealt_hole_cards.iter().copied().enumerate().collect();
            VerifiableSeat {
                seat: p.seat,
                hole_card_count,
                visible_cards,
                _marker: std::marker::PhantomData,
            }
        })
        .collect();

    Some(verify_deal_internal(
        proof,
        record.dealer_seat,
        record.is_double_board,
        record.is_run_it_twice,
        &record.board_a,
        record.board_b.as_deref(),
        record.fairness_hash.as_deref(),
        &record.fairness_runout,
        record.fairness_salt.as_deref(),
        &seats,
    ))
}

/// Independently recomputes `final_seed`, rebuilds `Deck::new_shuffled(final_seed)`,
/// and verifies all *visible* hole cards (plus boards and runout commitment) in a
/// [`RedactedHandReplay`].
#[must_use]
pub fn verify_redacted_replay_deal(replay: &RedactedHandReplay) -> Option<SeedDealVerification> {
    let proof = replay.seed_proof.as_ref()?;
    let default_holes = if replay.is_bomb_pot {
        4
    } else {
        match replay.variant {
            Variant::Plo5 => 5,
            Variant::Plo4 => 4,
            Variant::Nlh | Variant::Roe => 2,
        }
    };
    let seats: Vec<VerifiableSeat<'_>> = replay
        .participants
        .iter()
        .map(|p| {
            let hole_card_count = if p.hole_cards.is_empty() {
                default_holes
            } else {
                p.hole_cards.len()
            };
            let visible_cards = p
                .hole_cards
                .iter()
                .enumerate()
                .filter_map(|(idx, opt)| opt.map(|c| (idx, c)))
                .collect();
            VerifiableSeat {
                seat: p.seat,
                hole_card_count,
                visible_cards,
                _marker: std::marker::PhantomData,
            }
        })
        .collect();

    Some(verify_deal_internal(
        proof,
        replay.dealer_seat,
        replay.is_double_board,
        replay.is_run_it_twice,
        &replay.board_a,
        replay.board_b.as_deref(),
        replay.fairness_hash.as_deref(),
        &replay.fairness_runout,
        replay.fairness_salt.as_deref(),
        &seats,
    ))
}

#[allow(clippy::too_many_arguments)]
fn verify_deal_internal(
    proof: &poker_core::HandSeedProof,
    dealer_seat: u8,
    is_double_board: bool,
    is_run_it_twice: bool,
    board_a: &[Card],
    board_b: Option<&[Card]>,
    fairness_hash: Option<&str>,
    fairness_runout: &[Card],
    fairness_salt: Option<&str>,
    seats: &[VerifiableSeat<'_>],
) -> SeedDealVerification {
    let mut contribution_results = Vec::with_capacity(proof.contributions.len());
    let mut sorted_contribs: Vec<&poker_core::SeedContribution> =
        proof.contributions.iter().collect();
    sorted_contribs.sort_by_key(|c| c.seat);

    let mut verified_secrets: Vec<[u8; 32]> = Vec::new();
    let mut all_flags_honest = true;
    for c in sorted_contribs {
        let commit_opt = hex_decode_32(&c.client_commit);
        let secret_opt = c.client_secret.as_deref().and_then(hex_decode_32);
        let hash_valid = match (commit_opt, secret_opt) {
            (Some(commit_bytes), Some(secret_bytes)) => sha256(&secret_bytes) == commit_bytes,
            _ => false,
        };
        if hash_valid {
            if let Some(secret_bytes) = secret_opt {
                verified_secrets.push(secret_bytes);
            }
        }
        let verified_flag_matches = c.verified == hash_valid;
        if !verified_flag_matches {
            all_flags_honest = false;
        }
        contribution_results.push(SeatContributionCheck {
            seat: c.seat,
            hash_valid,
            secret_present: c.client_secret.is_some(),
            verified_flag_matches,
        });
    }

    let Some(server_seed_bytes) = hex_decode_32(&proof.server_seed) else {
        return SeedDealVerification {
            verified: false,
            server_commit_valid: false,
            final_seed_valid: false,
            hole_cards_match: false,
            board_match: false,
            runout_commitment_valid: false,
            contribution_results,
            failure_reason: Some("invalid server_seed hex".to_owned()),
        };
    };
    let Some(server_commit_bytes) = hex_decode_32(&proof.server_commit) else {
        return SeedDealVerification {
            verified: false,
            server_commit_valid: false,
            final_seed_valid: false,
            hole_cards_match: false,
            board_match: false,
            runout_commitment_valid: false,
            contribution_results,
            failure_reason: Some("invalid server_commit hex".to_owned()),
        };
    };
    let Some(recorded_final_seed) = hex_decode_32(&proof.final_seed) else {
        return SeedDealVerification {
            verified: false,
            server_commit_valid: sha256(&server_seed_bytes) == server_commit_bytes,
            final_seed_valid: false,
            hole_cards_match: false,
            board_match: false,
            runout_commitment_valid: false,
            contribution_results,
            failure_reason: Some("invalid final_seed hex".to_owned()),
        };
    };

    let server_commit_valid = sha256(&server_seed_bytes) == server_commit_bytes;
    let computed_final_seed = compute_final_seed(server_seed_bytes, &verified_secrets);
    let final_seed_valid =
        server_commit_valid && all_flags_honest && computed_final_seed == recorded_final_seed;

    // Deal hole cards in exact clockwise order left of `dealer_seat` (matches `engine::clockwise_from`).
    let mut cw_indices: Vec<usize> = (0..seats.len()).collect();
    cw_indices.sort_by_key(|&idx| {
        let s = seats[idx].seat;
        if s > dealer_seat {
            (0u8, s)
        } else {
            (1u8, s)
        }
    });

    let mut deck = Deck::new_shuffled(computed_final_seed);
    let mut hole_cards_match = final_seed_valid;
    for &idx in &cw_indices {
        let participant = &seats[idx];
        let mut dealt = Vec::with_capacity(participant.hole_card_count);
        for _ in 0..participant.hole_card_count {
            match deck.deal_one() {
                Some(c) => dealt.push(c),
                None => {
                    hole_cards_match = false;
                    break;
                }
            }
        }
        for &(card_idx, expected_card) in &participant.visible_cards {
            if dealt.get(card_idx).copied() != Some(expected_card) {
                hole_cards_match = false;
            }
        }
    }

    let remaining = deck.remaining();
    let board_match = final_seed_valid
        && verify_boards_against_remaining(
            remaining,
            is_double_board,
            is_run_it_twice,
            board_a,
            board_b,
        );

    let runout_commitment_valid = match (fairness_hash, fairness_salt) {
        (Some(hash), Some(salt)) if !hash.is_empty() && !salt.is_empty() => {
            let expected_salt = derive_fairness_salt(computed_final_seed);
            let expected_runout = extract_fairness_runout(remaining);
            final_seed_valid
                && expected_salt.eq_ignore_ascii_case(salt.trim())
                && fairness_runout == expected_runout.as_slice()
                && verify_hand_fairness(fairness_runout, salt, hash)
        }
        // If replay lacked fairness metadata (legacy records), mark false unless verified below.
        _ => false,
    };

    let verified = server_commit_valid
        && final_seed_valid
        && hole_cards_match
        && board_match
        && runout_commitment_valid;

    let failure_reason = if verified {
        None
    } else if !server_commit_valid {
        Some("server_seed does not match server_commit".to_owned())
    } else if !final_seed_valid {
        Some("recomputed CP_SEED_V1 final_seed mismatch".to_owned())
    } else if !hole_cards_match {
        Some("dealt hole cards do not match shuffled deck".to_owned())
    } else if !board_match {
        Some("dealt board cards do not match shuffled deck".to_owned())
    } else {
        Some("runout commitment hash/salt mismatch".to_owned())
    };

    SeedDealVerification {
        verified,
        server_commit_valid,
        final_seed_valid,
        hole_cards_match,
        board_match,
        runout_commitment_valid,
        contribution_results,
        failure_reason,
    }
}

fn verify_boards_against_remaining(
    remaining: &[Card],
    is_double_board: bool,
    is_run_it_twice: bool,
    board_a: &[Card],
    board_b: Option<&[Card]>,
) -> bool {
    match board_b {
        None => remaining.get(..board_a.len()) == Some(board_a),
        Some(b2) if is_double_board && !is_run_it_twice => {
            // Double-board bomb pot deals:
            // flop A (3), flop B (3), turn A (1), turn B (1), river A (1), river B (1).
            if board_a.len() != b2.len() || board_a.len() < 3 || board_a.len() > 5 {
                return false;
            }
            if remaining.len() < board_a.len() * 2 {
                return false;
            }
            if remaining[..3] != board_a[..3] || remaining[3..6] != b2[..3] {
                return false;
            }
            let mut offset = 6usize;
            for street_idx in 3..board_a.len() {
                if remaining[offset] != board_a[street_idx]
                    || remaining[offset + 1] != b2[street_idx]
                {
                    return false;
                }
                offset += 2;
            }
            true
        }
        Some(b2) if is_run_it_twice => {
            // Run-It-Twice completes board A first (`remaining[0..5]`),
            // then shares prefix `0..k` (`k` in `{0, 3, 4}`) and deals remaining `5 - k` for board B.
            if board_a.len() != 5 || b2.len() != 5 || remaining.get(..5) != Some(board_a) {
                return false;
            }
            [0usize, 3, 4].iter().any(|&prefix_len| {
                let fresh = 5 - prefix_len;
                b2[..prefix_len] == board_a[..prefix_len]
                    && remaining.get(5..5 + fresh) == Some(&b2[prefix_len..])
            })
        }
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use poker_core::{
        apply, BetAction, EngineCommand, HandSeedProof, SeedContribution, TableConfig, TableId,
        TableState, UserId,
    };
    use poker_history::project_hand;

    #[test]
    fn ring_sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn final_seed_deterministic_excludes_tampered_or_missing_and_verifies_deal() {
        let server_seed = [0x91u8; 32];
        let s0 = [0x12u8; 32];
        let s1 = [0x34u8; 32];
        let s2_tampered = [0x56u8; 32];

        let seed_a = compute_final_seed(server_seed, &[s0, s1]);
        let seed_b = compute_final_seed(server_seed, &[s0, s1]);
        assert_eq!(seed_a, seed_b);
        assert_eq!(
            Deck::new_shuffled(seed_a).remaining(),
            Deck::new_shuffled(seed_b).remaining()
        );

        // Seat 2 has invalid reveal -> excluded; seat 3 has missing reveal -> excluded;
        // final seed must match computing solely from verified [s0, s1].
        let proof = HandSeedProof {
            server_seed: hex_encode(&server_seed),
            server_commit: sha256_hex(&server_seed),
            final_seed: hex_encode(&seed_a),
            contributions: vec![
                SeedContribution {
                    player_id: UserId(10),
                    seat: 0,
                    client_commit: sha256_hex(&s0),
                    client_secret: Some(hex_encode(&s0)),
                    verified: true,
                },
                SeedContribution {
                    player_id: UserId(20),
                    seat: 1,
                    client_commit: sha256_hex(&s1),
                    client_secret: Some(hex_encode(&s1)),
                    verified: true,
                },
                SeedContribution {
                    player_id: UserId(30),
                    seat: 2,
                    client_commit: sha256_hex(&[0x99u8; 32]),
                    client_secret: Some(hex_encode(&s2_tampered)),
                    verified: false,
                },
                SeedContribution {
                    player_id: UserId(40),
                    seat: 3,
                    client_commit: sha256_hex(&[0x77u8; 32]),
                    client_secret: None,
                    verified: false,
                },
            ],
        };

        for variant in [Variant::Nlh, Variant::Plo4, Variant::Plo5] {
            let mut cfg = TableConfig {
                variant,
                max_seats: 6,
                small_blind: 10,
                big_blind: 20,
                ante: 0,
                big_blind_ante: false,
                min_buyin: 400,
                max_buyin: 2_000,
                action_clock_ms: Some(15_000),
                timebank_initial_ms: 10_000,
                timebank_max_chips: 2,
                timebank_replenish_hands: 10,
                disconnect_grace_ms: 30_000,
                allow_utg_straddle: false,
                allow_mississippi_straddle: false,
                allow_run_it_twice: false,
                allow_rabbit_hunt: true,
                require_buyin_approval: false,
                club_pool_bps: 0,
                club_pool_cap_chips: 0,
                club_pool_no_flop_no_drop: true,
                tournament_mode: false,
                bomb_pot_rule: None,
            };
            let _ = &mut cfg;
            let mut state = TableState::new(TableId(7), None, cfg).unwrap();
            for seat_idx in 0..4u8 {
                apply(
                    &mut state,
                    EngineCommand::SeatPlayer {
                        player_id: UserId((seat_idx as u64 + 1) * 10),
                        display_name: format!("P{seat_idx}"),
                        seat: seat_idx,
                        buyin: 1_000,
                        now_ms: 100,
                    },
                )
                .unwrap();
            }

            apply(
                &mut state,
                EngineCommand::StartHand {
                    rng_seed: seed_a,
                    force_bomb_pot: false,
                    now_ms: 200,
                },
            )
            .unwrap();
            let preimage = state.active_fairness_preimage().unwrap();
            let fhash = sha256_hex(preimage.as_bytes());
            state.set_active_fairness_hash(fhash.clone());

            let mut ts = 300;
            while let Some(hand) = state.hand.as_ref() {
                let acting = hand.acting_seat.unwrap();
                let pid = state.seats[acting as usize].as_ref().unwrap().player_id;
                let tok = hand.turn_token;
                let cur_bet = hand.current_bet;
                let s_bet = state.seats[acting as usize].as_ref().unwrap().street_bet;
                let action = if s_bet < cur_bet {
                    BetAction::Call
                } else {
                    BetAction::Check
                };
                apply(
                    &mut state,
                    EngineCommand::PlayerAction {
                        player_id: pid,
                        turn_token: tok,
                        action,
                        now_ms: ts,
                    },
                )
                .unwrap();
                ts += 50;
            }

            state.enrich_last_hand_fairness(Some(fhash), Some(proof.clone()));
            let record = &state.last_hand.as_ref().unwrap().record;
            let report = verify_completed_hand_deal(record).expect("proof present");
            assert!(report.verified, "failed verification: {report:?}");
            assert!(report.server_commit_valid);
            assert!(report.final_seed_valid);
            assert!(report.hole_cards_match);
            assert!(report.board_match);
            assert!(report.runout_commitment_valid);
            assert_eq!(report.contribution_results.len(), 4);
            assert!(report.contribution_results[0].hash_valid);
            assert!(report.contribution_results[1].hash_valid);
            assert!(!report.contribution_results[2].hash_valid);
            assert!(!report.contribution_results[3].secret_present);

            // Redacted replay verification succeeds too.
            let replay = project_hand(record, Some(UserId(10)));
            let replay_report = verify_redacted_replay_deal(&replay).unwrap();
            assert!(replay_report.verified);

            // Tampered board card fails verification.
            let mut bad_record = record.clone();
            bad_record.board_a[0] = Card((bad_record.board_a[0].0 + 1) % 52);
            let bad_report = verify_completed_hand_deal(&bad_record).unwrap();
            assert!(!bad_report.verified);
            assert!(!bad_report.board_match);

            // Tampered server_commit fails verification.
            let mut bad_commit = record.clone();
            bad_commit.seed_proof.as_mut().unwrap().server_commit = "00".repeat(32);
            let bad_commit_rep = verify_completed_hand_deal(&bad_commit).unwrap();
            assert!(!bad_commit_rep.verified);
            assert!(!bad_commit_rep.server_commit_valid);
        }
    }
}
