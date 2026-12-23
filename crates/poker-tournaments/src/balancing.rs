//! Deterministic TDA-style multi-table seat draw, auto-balancer, and table breaker.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};

use poker_core::{TableId, UserId};
use poker_eval::ChaCha20Rng;

use crate::types::{BalanceMove, TournamentTableState};

/// Returns `true` when exactly one active table has remaining seated players.
#[inline]
pub fn is_final_table(active_tables: &[TournamentTableState]) -> bool {
    active_tables.iter().filter(|t| t.seated_count() > 0).count() == 1
}

/// Deterministically shuffles `player_ids` using `seed` and deals them evenly across
/// `ceil(player_ids.len() / table_size)` tables.
pub fn initial_seat_draw(
    player_ids: &[UserId],
    table_size: u8,
    seed: u64,
) -> Vec<TournamentTableState> {
    if player_ids.is_empty() || table_size == 0 {
        return Vec::new();
    }

    let mut shuffled = player_ids.to_vec();
    let mut seed_bytes = [0u8; 32];
    seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
    seed_bytes[8..16].copy_from_slice(&(seed ^ 0xA5A5_5A5A_9E37_79B9).to_le_bytes());
    let mut rng = ChaCha20Rng::from_seed(seed_bytes);
    if shuffled.len() > 1 {
        for i in (1..shuffled.len()).rev() {
            let j = rng.gen_range_u32((i + 1) as u32) as usize;
            shuffled.swap(i, j);
        }
    }

    let num_tables = shuffled.len().div_ceil(usize::from(table_size));
    let mut tables: Vec<TournamentTableState> = (0..num_tables)
        .map(|idx| TournamentTableState {
            table_id: TableId((idx as u64) + 1),
            table_number: (idx as u32) + 1,
            table_size,
            seats: BTreeMap::new(),
            current_bb_seat: None,
            hand_in_progress: false,
        })
        .collect();

    for (idx, player_id) in shuffled.into_iter().enumerate() {
        let table_idx = idx % num_tables;
        let seat_idx = (idx / num_tables) as u8;
        tables[table_idx].seats.insert(seat_idx, player_id);
    }

    tables
}

/// Plans breaking one table when `total_remaining <= (active_tables.len() - 1) * table_size`.
///
/// Picks the smallest table (fewest seated players), breaking ties by highest `table_number`
/// (TDA convention), and assigns every remaining player evenly to open seats across the
/// remaining tables (preferring open next-BB seats).
pub fn plan_table_break(
    active_tables: &[TournamentTableState],
    table_size: u8,
    last_moved_user_ids: &[UserId],
) -> Option<Vec<BalanceMove>> {
    if active_tables.len() <= 1 || table_size == 0 {
        return None;
    }

    let total_remaining: usize = active_tables.iter().map(TournamentTableState::seated_count).sum();
    let max_capacity_after_break = (active_tables.len() - 1) * usize::from(table_size);
    if total_remaining > max_capacity_after_break {
        return None;
    }

    // Choose fewest seated players; break ties by highest table_number.
    let (break_idx, _) = active_tables
        .iter()
        .enumerate()
        .min_by_key(|(_, t)| (t.seated_count(), Reverse(t.table_number)))?;

    let broken = &active_tables[break_idx];
    let mut remaining: Vec<TournamentTableState> = active_tables
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != break_idx)
        .map(|(_, t)| t.clone())
        .collect();

    let recently_moved: HashSet<UserId> = last_moved_user_ids.iter().copied().collect();

    // Stable player ordering: non-recently-moved players first, then seat index ascending.
    let mut players_to_move: Vec<(u8, UserId)> =
        broken.seats.iter().map(|(&seat, &uid)| (seat, uid)).collect();
    players_to_move.sort_by_key(|&(seat, uid)| (recently_moved.contains(&uid), seat));

    let mut moves = Vec::with_capacity(players_to_move.len());
    for (from_seat, user_id) in players_to_move {
        let dest_idx = remaining
            .iter()
            .enumerate()
            .filter(|(_, t)| t.seated_count() < usize::from(t.table_size))
            .min_by_key(|(_, t)| (t.seated_count(), t.table_number))
            .map(|(idx, _)| idx)?;

        let dest = &mut remaining[dest_idx];
        let to_seat = pick_open_destination_seat(dest)?;
        dest.seats.insert(to_seat, user_id);
        moves.push(BalanceMove {
            user_id,
            from_table_id: broken.table_id,
            from_seat,
            to_table_id: dest.table_id,
            to_seat,
        });
    }

    Some(moves)
}

/// Plans balancing moves across active tables while `max_seated - min_seated >= 2`.
///
/// Moves player(s) from the fullest table (preferring next-BB seat while avoiding
/// `last_moved_user_ids` when possible) to the least-full table (preferring an open
/// seat closest to the upcoming big blind).
pub fn plan_balance_moves(
    active_tables: &[TournamentTableState],
    last_moved_user_ids: &[UserId],
) -> Vec<BalanceMove> {
    if active_tables.len() <= 1 {
        return Vec::new();
    }

    let mut tables = active_tables.to_vec();
    let mut avoid: HashSet<UserId> = last_moved_user_ids.iter().copied().collect();
    let mut moves = Vec::new();

    while let Some((from_idx, _)) = tables
        .iter()
        .enumerate()
        .max_by_key(|(_, t)| (t.seated_count(), t.table_number))
    {
        let Some((to_idx, _)) = tables
            .iter()
            .enumerate()
            .min_by_key(|(_, t)| (t.seated_count(), t.table_number))
        else {
            break;
        };

        let max_seated = tables[from_idx].seated_count();
        let min_seated = tables[to_idx].seated_count();
        if from_idx == to_idx || max_seated.saturating_sub(min_seated) < 2 {
            break;
        }
        if tables[to_idx].seated_count() >= usize::from(tables[to_idx].table_size) {
            break;
        }

        let Some((from_seat, user_id)) = pick_player_to_move(&tables[from_idx], &avoid) else {
            break;
        };
        let Some(to_seat) = pick_open_destination_seat(&tables[to_idx]) else {
            break;
        };

        let from_table_id = tables[from_idx].table_id;
        let to_table_id = tables[to_idx].table_id;
        tables[from_idx].seats.remove(&from_seat);
        tables[to_idx].seats.insert(to_seat, user_id);
        avoid.insert(user_id);

        moves.push(BalanceMove {
            user_id,
            from_table_id,
            from_seat,
            to_table_id,
            to_seat,
        });
    }

    moves
}

fn pick_player_to_move(
    table: &TournamentTableState,
    avoid: &HashSet<UserId>,
) -> Option<(u8, UserId)> {
    let ordered_seats = seats_clockwise_from_bb(table);
    // First pass: prefer next-BB player not in `avoid`.
    for seat in &ordered_seats {
        if let Some(&uid) = table.seats.get(seat) {
            if !avoid.contains(&uid) {
                return Some((*seat, uid));
            }
        }
    }
    // Fallback: everyone on the table was recently moved; pick next-BB player.
    ordered_seats
        .first()
        .and_then(|seat| table.seats.get(seat).map(|&uid| (*seat, uid)))
}

fn seats_clockwise_from_bb(table: &TournamentTableState) -> Vec<u8> {
    if let Some(bb) = table.current_bb_seat {
        let mut out = Vec::with_capacity(table.seats.len());
        for offset in 1..=table.table_size {
            let cand = (bb + offset) % table.table_size;
            if table.seats.contains_key(&cand) {
                out.push(cand);
            }
        }
        out
    } else {
        table.seats.keys().copied().collect()
    }
}

fn pick_open_destination_seat(table: &TournamentTableState) -> Option<u8> {
    if let Some(bb) = table.current_bb_seat {
        for offset in 1..=table.table_size {
            let cand = (bb + offset) % table.table_size;
            if !table.seats.contains_key(&cand) {
                return Some(cand);
            }
        }
        None
    } else {
        table.open_seats().into_iter().next()
    }
}

/// Cryptographically strong unbiased seat draw using a full 256-bit seed (`ChaCha20Rng` +
/// Lemire rejection sampling). Preferred over [`initial_seat_draw`] for live tournaments.
pub fn initial_seat_draw_with_seed(
    player_ids: &[UserId],
    table_size: u8,
    seed_256: [u8; 32],
) -> Vec<TournamentTableState> {
    if player_ids.is_empty() || table_size == 0 {
        return Vec::new();
    }

    let mut shuffled = player_ids.to_vec();
    let mut rng = ChaCha20Rng::from_seed(seed_256);
    if shuffled.len() > 1 {
        for i in (1..shuffled.len()).rev() {
            let j = rng.gen_range_u32((i + 1) as u32) as usize;
            shuffled.swap(i, j);
        }
    }

    let num_tables = shuffled.len().div_ceil(usize::from(table_size));
    let mut tables: Vec<TournamentTableState> = (0..num_tables)
        .map(|idx| TournamentTableState {
            table_id: TableId((idx as u64) + 1),
            table_number: (idx as u32) + 1,
            table_size,
            seats: BTreeMap::new(),
            current_bb_seat: None,
            hand_in_progress: false,
        })
        .collect();

    for (idx, player_id) in shuffled.into_iter().enumerate() {
        let table_idx = idx % num_tables;
        let seat_idx = (idx / num_tables) as u8;
        tables[table_idx].seats.insert(seat_idx, player_id);
    }

    tables
}
