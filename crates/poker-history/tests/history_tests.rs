//! Integration tests for `poker-history`.

#![forbid(unsafe_code)]

use std::future::Future;
use std::task::{Context, Poll, Waker};

use poker_core::{
    BetAction, Card, ClubId, CompletedHandRecord, HandCategory, HandId, HandParticipantRecord,
    HandTimelineEntry, Rank, ShowMask, StraddleKind, Street, Suit, TableId, TimelineEventKind,
    UserId, Variant,
};
use poker_history::{
    project_hand, EvictionReport, HistoryError, HistoryFilter, HistoryQueryPort, HistorySink,
    InMemoryHistoryStore, RetentionPolicy, ShareOptions, DEFAULT_RETENTION_MS,
    MAX_BOOKMARKS_PER_USER,
};

fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn c(rank: Rank, suit: Suit) -> Card {
    Card::new(rank, suit)
}

fn sample_hand(
    hand_id: u64,
    timestamp_ms: u64,
    table_id: u64,
    club_id: Option<u64>,
) -> CompletedHandRecord {
    let p1_cards = vec![c(Rank::Ace, Suit::Spades), c(Rank::Ace, Suit::Hearts)];
    let p2_cards = vec![c(Rank::King, Suit::Diamonds), c(Rank::Queen, Suit::Clubs)];
    let p3_cards = vec![c(Rank::Seven, Suit::Clubs), c(Rank::Two, Suit::Diamonds)];

    CompletedHandRecord {
        hand_id: HandId(hand_id),
        timestamp_ms,
        table_id: TableId(table_id),
        club_id: club_id.map(ClubId),
        variant: Variant::Nlh,
        small_blind: 50,
        big_blind: 100,
        ante: 0,
        big_blind_ante: false,
        straddle: Some((3, StraddleKind::Utg)),
        is_bomb_pot: false,
        is_double_board: false,
        is_run_it_twice: false,
        dealer_seat: 0,
        board_a: vec![
            c(Rank::Ace, Suit::Clubs),
            c(Rank::Ten, Suit::Diamonds),
            c(Rank::Four, Suit::Spades),
            c(Rank::Nine, Suit::Hearts),
            c(Rank::Three, Suit::Clubs),
        ],
        board_b: None,
        participants: vec![
            HandParticipantRecord {
                seat: 0,
                player_id: UserId(101),
                display_name: "Alice".to_owned(),
                starting_stack: 5_000,
                ending_stack: 6_200,
                net_delta: 1_200,
                dealt_hole_cards: p1_cards,
                // Alice showed only first card (Show One)
                revealed_mask: ShowMask::First.to_bits(2),
            },
            HandParticipantRecord {
                seat: 1,
                player_id: UserId(102),
                display_name: "Bob".to_owned(),
                starting_stack: 5_000,
                ending_stack: 3_900,
                net_delta: -1_100,
                dealt_hole_cards: p2_cards,
                // Bob mucked at showdown -> 0 revealed
                revealed_mask: ShowMask::None.to_bits(2),
            },
            HandParticipantRecord {
                seat: 4,
                player_id: UserId(103),
                display_name: "Charlie".to_owned(),
                starting_stack: 4_000,
                ending_stack: 3_900,
                net_delta: -100,
                dealt_hole_cards: p3_cards,
                // Charlie folded preflop -> 0 revealed
                revealed_mask: ShowMask::None.to_bits(2),
            },
        ],
        timeline: vec![
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::PostBlind {
                    seat: 1,
                    amount: 50,
                    is_small_blind: true,
                },
            },
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::PostBlind {
                    seat: 4,
                    amount: 100,
                    is_small_blind: false,
                },
            },
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::RaiseTo {
                    seat: 0,
                    amount: 300,
                },
            },
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::Call {
                    seat: 1,
                    amount: 250,
                },
            },
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::DisconnectAutoAction {
                    seat: 4,
                    action: BetAction::Fold,
                },
            },
            HandTimelineEntry {
                street: Street::Flop,
                kind: TimelineEventKind::BoardDealt {
                    board_index: 0,
                    cards: vec![
                        c(Rank::Ace, Suit::Clubs),
                        c(Rank::Ten, Suit::Diamonds),
                        c(Rank::Four, Suit::Spades),
                    ],
                },
            },
            HandTimelineEntry {
                street: Street::River,
                kind: TimelineEventKind::PotAward {
                    pot_index: 0,
                    board_index: 0,
                    seat: 0,
                    amount: 2_300,
                },
            },
        ],
        fairness_hash: None,
        fairness_runout: Vec::new(),
        fairness_salt: None,
        seed_proof: None,
    }
}

#[test]
fn confidentiality_audit_blocks_owner_and_manager_from_hidden_hole_cards() {
    let store = InMemoryHistoryStore::default();
    let hand = sample_hand(1, 10_000, 7, Some(99));
    store.enqueue_hand_record(hand.clone());
    assert_eq!(store.pending_count(), 1);

    // Club Owner / Manager (UserId 1, not in hand) views hand replay:
    // Alice showed 1st card (As); 2nd card (Ah) is hidden.
    // Bob mucked (both hidden). Charlie folded (both hidden).
    let admin_viewer = UserId(1);
    let admin_view = block_on(store.get_hand_replay(HandId(1), admin_viewer)).unwrap();
    assert_eq!(store.pending_count(), 0);

    assert_eq!(
        admin_view.participants[0].hole_cards,
        vec![Some(c(Rank::Ace, Suit::Spades)), None]
    );
    assert_eq!(admin_view.participants[1].hole_cards, vec![None, None]);
    assert_eq!(admin_view.participants[2].hole_cards, vec![None, None]);
    assert!(!admin_view.text_summary.contains("Kd"));
    assert!(!admin_view.text_summary.contains("Qc"));
    assert!(!admin_view.text_summary.contains("7c"));
    assert!(!admin_view.text_summary.contains("2d"));

    // Charlie (folded preflop) sees his OWN cards, but NOT Bob's mucked cards or Alice's 2nd card
    let charlie_view = block_on(store.get_hand_replay(HandId(1), UserId(103))).unwrap();
    assert_eq!(
        charlie_view.participants[2].hole_cards,
        vec![
            Some(c(Rank::Seven, Suit::Clubs)),
            Some(c(Rank::Two, Suit::Diamonds))
        ]
    );
    assert_eq!(
        charlie_view.participants[0].hole_cards,
        vec![Some(c(Rank::Ace, Suit::Spades)), None]
    );
    assert_eq!(charlie_view.participants[1].hole_cards, vec![None, None]);

    // Anonymous projection (`viewer = None`) hides all unrevealed cards
    let anon = project_hand(&hand, None);
    assert_eq!(
        anon.participants[0].hole_cards,
        vec![Some(c(Rank::Ace, Suit::Spades)), None]
    );
    assert_eq!(anon.participants[1].hole_cards, vec![None, None]);
    assert_eq!(anon.participants[2].hole_cards, vec![None, None]);
}

#[test]
fn dual_board_rit_and_rabbit_hunt_records_deserialize_and_render() {
    let store = InMemoryHistoryStore::default();
    let mut hand = sample_hand(42, 50_000, 9, Some(5));
    hand.variant = Variant::Plo4;
    hand.is_bomb_pot = true;
    hand.is_double_board = true;
    hand.is_run_it_twice = true;
    hand.board_b = Some(vec![
        c(Rank::King, Suit::Spades),
        c(Rank::King, Suit::Hearts),
        c(Rank::Five, Suit::Clubs),
        c(Rank::Eight, Suit::Diamonds),
        c(Rank::Two, Suit::Spades),
    ]);
    hand.participants[0].dealt_hole_cards = vec![
        c(Rank::Ace, Suit::Spades),
        c(Rank::Ace, Suit::Hearts),
        c(Rank::King, Suit::Clubs),
        c(Rank::Queen, Suit::Diamonds),
    ];
    hand.participants[0].revealed_mask = ShowMask::Both.to_bits(4);
    hand.timeline.push(HandTimelineEntry {
        street: Street::Flop,
        kind: TimelineEventKind::BoardDealt {
            board_index: 1,
            cards: vec![
                c(Rank::King, Suit::Spades),
                c(Rank::King, Suit::Hearts),
                c(Rank::Five, Suit::Clubs),
            ],
        },
    });
    hand.timeline.push(HandTimelineEntry {
        street: Street::River,
        kind: TimelineEventKind::ShowdownEval {
            board_index: 0,
            seat: 0,
            category: HandCategory::ThreeOfAKind,
            best_five: [
                c(Rank::Ace, Suit::Spades),
                c(Rank::Ace, Suit::Hearts),
                c(Rank::Ace, Suit::Clubs),
                c(Rank::Ten, Suit::Diamonds),
                c(Rank::Nine, Suit::Hearts),
            ],
        },
    });
    hand.timeline.push(HandTimelineEntry {
        street: Street::River,
        kind: TimelineEventKind::PotAward {
            pot_index: 0,
            board_index: 1,
            seat: 0,
            amount: 1_150,
        },
    });
    hand.timeline.push(HandTimelineEntry {
        street: Street::River,
        kind: TimelineEventKind::RabbitHuntPeek {
            cards: vec![c(Rank::Jack, Suit::Spades), c(Rank::Ten, Suit::Clubs)],
            not_dealt: true,
        },
    });

    store.enqueue_hand_record(hand);
    let replay = block_on(store.get_hand_replay(HandId(42), UserId(101))).unwrap();
    assert!(replay.is_double_board);
    assert!(replay.is_run_it_twice);
    assert!(replay.board_b.is_some());
    assert!(replay.rabbit_hunt_not_dealt);
    assert_eq!(
        replay.rabbit_hunt_cards,
        vec![c(Rank::Jack, Suit::Spades), c(Rank::Ten, Suit::Clubs)]
    );
    assert_eq!(replay.total_pot, 3_450);
    assert!(replay.text_summary.contains("Double Board"));
    assert!(replay.text_summary.contains("Run It Twice"));
    assert!(replay.text_summary.contains("RABBIT HUNT (NOT DEALT)"));
    assert!(replay.text_summary.contains("Board B"));
}

#[test]
fn share_link_privacy_toggles_and_unauthenticated_lookup() {
    let store = InMemoryHistoryStore::default();
    let hand = sample_hand(10, 20_000, 3, None);
    store.enqueue_hand_record(hand);

    // Non-participant cannot create share link
    assert_eq!(
        block_on(store.create_share_link(
            HandId(10),
            UserId(999),
            ShareOptions::default(),
        ))
        .unwrap_err(),
        HistoryError::NotParticipant
    );

    // Bob shares with show_sharer_hole_cards=true, anonymize_names=true
    let slug_anon = block_on(store.create_share_link(
        HandId(10),
        UserId(102),
        ShareOptions {
            show_sharer_hole_cards: true,
            anonymize_names: true,
        },
    ))
    .unwrap();
    assert_eq!(slug_anon.code().len(), 8);
    assert!(slug_anon.path().starts_with("/h/"));

    // Public lookup works with raw slug, /h/slug, or full URL
    let pub_replay = block_on(store.get_public_share_replay(&slug_anon.url("https://app.domain")))
        .unwrap();
    assert!(pub_replay.anonymized);
    assert!(pub_replay.participants.iter().all(|p| p.user_id.is_none()));
    assert_eq!(pub_replay.participants[0].display_name, "Seat 1");
    assert_eq!(pub_replay.participants[1].display_name, "Hero");
    assert_eq!(pub_replay.participants[2].display_name, "Seat 5");
    assert!(!pub_replay.text_summary.contains("Alice"));
    assert!(!pub_replay.text_summary.contains("Bob"));
    assert!(!pub_replay.text_summary.contains("Charlie"));

    // Bob's own cards are visible, Charlie's remain hidden, Alice's 2nd card remains hidden
    assert_eq!(
        pub_replay.participants[1].hole_cards,
        vec![
            Some(c(Rank::King, Suit::Diamonds)),
            Some(c(Rank::Queen, Suit::Clubs))
        ]
    );
    assert_eq!(pub_replay.participants[2].hole_cards, vec![None, None]);
    assert_eq!(
        pub_replay.participants[0].hole_cards,
        vec![Some(c(Rank::Ace, Suit::Spades)), None]
    );

    // Share with show_sharer_hole_cards=false masks sharer's own unrevealed cards too
    let slug_hidden = block_on(store.create_share_link(
        HandId(10),
        UserId(102),
        ShareOptions {
            show_sharer_hole_cards: false,
            anonymize_names: false,
        },
    ))
    .unwrap();
    let hidden_replay = block_on(store.get_public_share_replay(&slug_hidden.path())).unwrap();
    assert_eq!(hidden_replay.participants[1].hole_cards, vec![None, None]);
    assert_eq!(hidden_replay.participants[1].display_name, "Bob");
}

#[test]
fn session_drawer_cursor_and_quick_filters() {
    let store = InMemoryHistoryStore::default();

    // Hand 1: Alice wins 2300, no showdown
    store.enqueue_hand_record(sample_hand(1, 1_000, 5, Some(1)));

    // Hand 2: Alice loses, Bob wins 5000 pot, reaches showdown
    let mut h2 = sample_hand(2, 2_000, 5, Some(1));
    h2.participants[0].net_delta = -2_500;
    h2.participants[1].net_delta = 2_500;
    h2.timeline = vec![
        HandTimelineEntry {
            street: Street::River,
            kind: TimelineEventKind::ShowdownEval {
                board_index: 0,
                seat: 1,
                category: HandCategory::FullHouse,
                best_five: [
                    c(Rank::King, Suit::Diamonds),
                    c(Rank::King, Suit::Clubs),
                    c(Rank::King, Suit::Spades),
                    c(Rank::Queen, Suit::Clubs),
                    c(Rank::Queen, Suit::Hearts),
                ],
            },
        },
        HandTimelineEntry {
            street: Street::River,
            kind: TimelineEventKind::PotAward {
                pot_index: 0,
                board_index: 0,
                seat: 1,
                amount: 5_000,
            },
        },
    ];
    store.enqueue_hand_record(h2);

    // Hand 3: Alice wins 1000
    store.enqueue_hand_record(sample_hand(3, 3_000, 5, Some(1)));

    // Last Hand shortcut returns Hand 3
    let last = store.last_hand_for_table(TableId(5), UserId(101)).unwrap().unwrap();
    assert_eq!(last.hand_id, HandId(3));

    // list_session_hands with cursor pagination
    let all_session = block_on(store.list_session_hands(TableId(5), UserId(101), None)).unwrap();
    assert_eq!(
        all_session.iter().map(|h| h.hand_id).collect::<Vec<_>>(),
        vec![HandId(3), HandId(2), HandId(1)]
    );
    let after_3 = block_on(store.list_session_hands(TableId(5), UserId(101), Some(3))).unwrap();
    assert_eq!(
        after_3.iter().map(|h| h.hand_id).collect::<Vec<_>>(),
        vec![HandId(2), HandId(1)]
    );

    store.bookmark_hand(UserId(101), HandId(2)).unwrap();

    // Quick filters
    let bookmarked = store
        .query_user_hands(UserId(101), HistoryFilter::Bookmarked, None, None)
        .unwrap();
    assert_eq!(bookmarked.len(), 1);
    assert_eq!(bookmarked[0].hand_id, HandId(2));

    let largest = store
        .query_user_hands(UserId(101), HistoryFilter::LargestPots, None, None)
        .unwrap();
    assert_eq!(largest[0].hand_id, HandId(2));
    assert_eq!(largest[0].total_pot, 5_000);

    let won = store
        .query_user_hands(UserId(101), HistoryFilter::Won, None, None)
        .unwrap();
    assert_eq!(won.len(), 2);

    let lost = store
        .query_user_hands(UserId(101), HistoryFilter::Lost, None, None)
        .unwrap();
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].hand_id, HandId(2));

    let showdowns = store
        .query_user_hands(UserId(101), HistoryFilter::Showdowns, None, None)
        .unwrap();
    assert_eq!(showdowns.len(), 1);
    assert_eq!(showdowns[0].hand_id, HandId(2));
}

#[test]
fn retention_eviction_preserves_pinned_bookmarks_and_enforces_50_bookmark_cap() {
    let store = InMemoryHistoryStore::new(RetentionPolicy::default());
    let alice = UserId(101);

    // Insert 600 hands; star 10 of the oldest ones (hands 1..=10)
    for i in 1..=600u64 {
        let hand = sample_hand(i, 1_000_000 + i * 1_000, 1, Some(10));
        store.enqueue_hand_record(hand);
    }
    assert_eq!(store.stored_hand_count(), 600);

    for i in 1..=10u64 {
        store.bookmark_hand(alice, HandId(i)).unwrap();
    }

    // Run eviction within 30d window: 600 total (10 pinned + 590 unpinned) -> 500 unpinned + 10 pinned remain
    let report = store.run_eviction(2_000_000);
    assert_eq!(
        report,
        EvictionReport {
            evicted_unpinned: 90,
            remaining_unpinned: 500,
            preserved_pinned: 10,
        }
    );
    assert_eq!(store.stored_hand_count(), 510);

    // All 10 pinned hands are still retrievable
    for i in 1..=10u64 {
        assert!(block_on(store.get_hand_replay(HandId(i), alice)).is_ok());
    }
    // Oldest unpinned hands (11..=100) were evicted, newest 500 (101..=600) remain
    assert_eq!(
        block_on(store.get_hand_replay(HandId(11), alice)).unwrap_err(),
        HistoryError::NotFound
    );
    assert!(block_on(store.get_hand_replay(HandId(101), alice)).is_ok());

    // Bookmark up to 50 total (40 more), then 51st fails with BookmarkLimitReached
    for i in 101..=140u64 {
        store.bookmark_hand(alice, HandId(i)).unwrap();
    }
    assert_eq!(store.bookmarked_hand_ids(alice).len(), MAX_BOOKMARKS_PER_USER);
    assert_eq!(
        store.bookmark_hand(alice, HandId(141)).unwrap_err(),
        HistoryError::BookmarkLimitReached {
            limit: MAX_BOOKMARKS_PER_USER
        }
    );

    // Unbookmarking frees a slot
    store.unbookmark_hand(alice, HandId(140)).unwrap();
    store.bookmark_hand(alice, HandId(141)).unwrap();

    // Age-based eviction (> 30 days): unpinned hands expire, 50 pinned bookmarks survive
    let past_30_days = 2_000_000 + DEFAULT_RETENTION_MS + 1;
    let age_report = store.run_eviction(past_30_days);
    assert_eq!(age_report.remaining_unpinned, 0);
    assert_eq!(age_report.preserved_pinned, 50);
    assert_eq!(store.stored_hand_count(), 50);
}

#[test]
fn plo5_replay_projection_and_stats_extraction_preserve_five_cards_and_variant() {
    let mut hand = sample_hand(99, 90_000, 12, Some(7));
    hand.variant = Variant::Plo5;
    hand.participants[0].dealt_hole_cards = vec![
        c(Rank::Ace, Suit::Spades),
        c(Rank::Ace, Suit::Hearts),
        c(Rank::King, Suit::Clubs),
        c(Rank::Queen, Suit::Diamonds),
        c(Rank::Jack, Suit::Spades),
    ];
    hand.participants[0].revealed_mask = ShowMask::Both.to_bits(5);
    hand.participants[1].dealt_hole_cards = vec![
        c(Rank::Ten, Suit::Spades),
        c(Rank::Nine, Suit::Hearts),
        c(Rank::Eight, Suit::Clubs),
        c(Rank::Seven, Suit::Diamonds),
        c(Rank::Six, Suit::Spades),
    ];
    hand.participants[1].revealed_mask = 0;

    let bob = hand.participants[1].player_id;
    let replay_bob = project_hand(&hand, Some(bob));
    assert!(replay_bob.text_summary.contains("PLO5"));
    assert_eq!(replay_bob.participants[0].hole_cards.len(), 5);
    assert!(replay_bob.participants[0]
        .hole_cards
        .iter()
        .all(Option::is_some));
    assert_eq!(replay_bob.participants[1].hole_cards.len(), 5);
    assert!(replay_bob.participants[1]
        .hole_cards
        .iter()
        .all(Option::is_some));

    let anon = project_hand(&hand, None);
    assert_eq!(anon.participants[1].hole_cards, vec![None; 5]);

    let stats = poker_history::extract_hand_stats(&hand, "cash");
    assert_eq!(stats.variant, "Plo5");
    assert!(stats
        .player_deltas
        .iter()
        .all(|d| d.variant == "Plo5"));
}
