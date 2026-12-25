//! Integration tests covering all Module 06 (`poker-clubs`) RBAC, invite, ban,
//! guardrail, soft-limit, nickname-lock, and Club Lobby flows.

#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use poker_auth::{
    AuthError, AuthPort, AuthServiceConfig, Clock, ConnId, InMemoryAuthService, MockClock,
    MockOidcVerifier, MockSmsProvider, OidcClaims, OidcProvider, TableId, UserId,
};
use poker_clubs::{
    BombPotRule, ClubError, ClubGuardrails, ClubLimitsConfig, ClubPort, ClubRole, FloorPermission,
    InMemoryClubService, InviteApprovalMode, ManagerPermissions, MembershipStatus, TableConfig,
    Variant,
};

fn run_async<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Box::pin(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn default_nlh_config() -> TableConfig {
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
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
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

struct TestEnv {
    clock: Arc<MockClock>,
    oidc: Arc<MockOidcVerifier>,
    auth: Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    clubs: InMemoryClubService<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
}

impl TestEnv {
    fn new(limits: ClubLimitsConfig) -> Self {
        let clock = Arc::new(MockClock::new(10_000_000));
        let sms = Arc::new(MockSmsProvider::new(Box::new(MockClock::new(10_000_000))));
        let oidc = Arc::new(MockOidcVerifier::new());
        let auth = Arc::new(InMemoryAuthService::with_clock(
            sms,
            Arc::clone(&oidc),
            Arc::clone(&clock) as Arc<dyn Clock>,
            AuthServiceConfig::default(),
        ));
        let clubs = InMemoryClubService::with_clock(
            Arc::clone(&auth),
            Arc::clone(&clock) as Arc<dyn Clock>,
            limits,
        );
        Self {
            clock,
            oidc,
            auth,
            clubs,
        }
    }

    fn create_user(&self, sub: &str, name: &str, verify_18: bool) -> UserId {
        let tok = format!("tok-{sub}");
        self.oidc.register_token(
            &tok,
            OidcClaims {
                provider: OidcProvider::Google,
                subject: sub.to_owned(),
                email: None,
                email_verified: true,
                display_name: Some(name.to_owned()),
                is_private_relay: false,
            },
        );
        let res = run_async(self.auth.sign_in_with_oidc(OidcProvider::Google, &tok, None))
            .expect("sign in");
        if verify_18 {
            self.auth
                .confirm_age_18_plus(res.account.user_id)
                .expect("18+");
        }
        res.account.user_id
    }
}

#[test]
fn full_rbac_matrix_owner_manager_toggles_and_member() {
    let env = TestEnv::new(ClubLimitsConfig::default());
    let owner = env.create_user("owner", "OwnerRaj", true);
    let mgr_restricted = env.create_user("mgr1", "FloorDev", true);
    let mgr_full = env.create_user("mgr2", "CoHostPriya", true);
    let member = env.create_user("mem1", "PlayerSam", true);

    let (club, invite) = run_async(env.clubs.create_club(owner, "Mumbai Holdem", "OwnerRaj"))
        .expect("create club");

    for (uid, nick) in [
        (mgr_restricted, "FloorDev"),
        (mgr_full, "CoHostPriya"),
        (member, "PlayerSam"),
    ] {
        let m = run_async(env.clubs.redeem_invite(&invite.code, uid, nick)).expect("redeem");
        assert_eq!(m.status, MembershipStatus::Pending);
        env.clubs
            .approve_member(club.club_id, owner, uid)
            .expect("approve");
    }

    env.clubs
        .appoint_manager(
            club.club_id,
            owner,
            mgr_restricted,
            ManagerPermissions {
                can_manage_members: false,
                can_view_full_ledger: false,
                daily_credit_spend_cap: Some(8),
                per_table_credit_cap: Some(4),
            },
        )
        .expect("appoint restricted mgr");

    env.clubs
        .appoint_manager(
            club.club_id,
            owner,
            mgr_full,
            ManagerPermissions {
                can_manage_members: true,
                can_view_full_ledger: true,
                daily_credit_spend_cap: Some(20),
                per_table_credit_cap: None,
            },
        )
        .expect("appoint full mgr");

    let all_perms = [
        FloorPermission::FundHostingCredits,
        FloorPermission::EditClubRulesAndTemplates,
        FloorPermission::ManageMembers,
        FloorPermission::AppointOrRevokeManagers,
        FloorPermission::LaunchOrCloseTable,
        FloorPermission::ManageTableFloor,
        FloorPermission::ViewFullLedger,
        FloorPermission::ResetAndArchiveLedger,
        FloorPermission::ManageAnnouncements,
        FloorPermission::ManageInvites,
    ];

    // Owner has every permission.
    for perm in all_perms {
        run_async(env.clubs.authorize_floor_action(club.club_id, owner, perm))
            .expect("owner allowed");
    }

    // Member is denied every admin/floor permission.
    for perm in all_perms {
        assert!(matches!(
            run_async(env.clubs.authorize_floor_action(club.club_id, member, perm)),
            Err(ClubError::Unauthorized(_))
        ));
    }

    // Restricted Manager: Launch/Floor/Announcements allowed; ManageMembers/Ledger/Owner-only denied.
    for perm in [
        FloorPermission::LaunchOrCloseTable,
        FloorPermission::ManageTableFloor,
        FloorPermission::ManageAnnouncements,
    ] {
        run_async(
            env.clubs
                .authorize_floor_action(club.club_id, mgr_restricted, perm),
        )
        .expect("restricted manager floor ok");
    }
    for perm in [
        FloorPermission::ManageMembers,
        FloorPermission::ManageInvites,
        FloorPermission::ViewFullLedger,
        FloorPermission::FundHostingCredits,
        FloorPermission::EditClubRulesAndTemplates,
        FloorPermission::AppointOrRevokeManagers,
        FloorPermission::ResetAndArchiveLedger,
    ] {
        assert!(matches!(
            run_async(
                env.clubs
                    .authorize_floor_action(club.club_id, mgr_restricted, perm)
            ),
            Err(ClubError::Unauthorized(_))
        ));
    }

    // Full Manager: ManageMembers, ManageInvites, ViewFullLedger unlocked by Owner toggles;
    // Owner-only permissions still denied.
    for perm in [
        FloorPermission::ManageMembers,
        FloorPermission::ManageInvites,
        FloorPermission::ViewFullLedger,
    ] {
        run_async(env.clubs.authorize_floor_action(club.club_id, mgr_full, perm))
            .expect("toggled manager ok");
    }
    for perm in [
        FloorPermission::FundHostingCredits,
        FloorPermission::EditClubRulesAndTemplates,
        FloorPermission::AppointOrRevokeManagers,
        FloorPermission::ResetAndArchiveLedger,
    ] {
        assert!(matches!(
            run_async(env.clubs.authorize_floor_action(club.club_id, mgr_full, perm)),
            Err(ClubError::Unauthorized(_))
        ));
    }

    // Table launch permit carries Owner funding wallet & Manager spend caps.
    let permit = run_async(env.clubs.authorize_table_launch(
        club.club_id,
        mgr_restricted,
        &default_nlh_config(),
    ))
    .expect("mgr launch permit");
    assert_eq!(permit.funding_owner_id, owner);
    assert_eq!(permit.manager_daily_credit_cap, Some(8));
    assert_eq!(permit.manager_per_table_credit_cap, Some(4));

    // Revoking Manager demotes back to Member.
    let revoked = env
        .clubs
        .revoke_manager(club.club_id, owner, mgr_restricted)
        .expect("revoke mgr");
    assert_eq!(revoked.role, ClubRole::Member);
    assert!(matches!(
        run_async(env.clubs.authorize_floor_action(
            club.club_id,
            mgr_restricted,
            FloorPermission::LaunchOrCloseTable
        )),
        Err(ClubError::Unauthorized(_))
    ));
}

#[test]
fn invite_links_approval_queue_single_use_expiry_and_revocation() {
    let env = TestEnv::new(ClubLimitsConfig::default());
    let owner = env.create_user("o", "Owner", true);
    let u1 = env.create_user("u1", "UserOne", true);
    let u2 = env.create_user("u2", "UserTwo", true);
    let u3 = env.create_user("u3", "UserThree", true);
    let u4 = env.create_user("u4", "UserFour", true);

    let (club, queue_inv) =
        run_async(env.clubs.create_club(owner, "Weekend Club", "Owner")).expect("club");

    // 1. Approval queue -> reject -> re-apply -> approve.
    let pending = run_async(env.clubs.redeem_invite(&queue_inv.code, u1, "U1Nick")).expect("queue");
    assert_eq!(pending.status, MembershipStatus::Pending);
    assert_eq!(
        run_async(env.clubs.verify_table_join_eligible(club.club_id, u1)),
        Err(ClubError::MembershipPending(u1))
    );
    env.clubs
        .reject_member(club.club_id, owner, u1)
        .expect("reject");
    let pending2 =
        run_async(env.clubs.redeem_invite(&queue_inv.deep_link_path(), u1, "U1Nick")).expect("re");
    assert_eq!(pending2.status, MembershipStatus::Pending);
    let active = env
        .clubs
        .approve_member(club.club_id, owner, u1)
        .expect("approve");
    assert_eq!(active.status, MembershipStatus::Active);

    // 2. Single-use AutoApprove token.
    let single_inv = env
        .clubs
        .create_invite_link(
            club.club_id,
            owner,
            InviteApprovalMode::AutoApprove {
                expires_at: Some(env.clock.now().saturating_add_secs(3600)),
                max_uses: Some(1),
            },
        )
        .expect("single use");
    let auto_joined =
        run_async(env.clubs.redeem_invite(&single_inv.code, u2, "U2Nick")).expect("auto");
    assert_eq!(auto_joined.status, MembershipStatus::Active);
    assert_eq!(
        run_async(env.clubs.redeem_invite(&single_inv.code, u3, "U3Nick")),
        Err(ClubError::InviteExhausted)
    );

    // 3. Time-limited AutoApprove expiry.
    let timed_inv = env
        .clubs
        .create_invite_link(
            club.club_id,
            owner,
            InviteApprovalMode::AutoApprove {
                expires_at: Some(env.clock.now().saturating_add_secs(60)),
                max_uses: None,
            },
        )
        .expect("timed");
    env.clock.advance(60);
    assert_eq!(
        run_async(env.clubs.redeem_invite(&timed_inv.code, u3, "U3Nick")),
        Err(ClubError::InviteExpired)
    );

    // 4. Revocation & rotation invalidate old codes.
    let new_inv = env
        .clubs
        .rotate_club_invites(club.club_id, owner, InviteApprovalMode::ApprovalQueue)
        .expect("rotate");
    assert_eq!(
        run_async(env.clubs.redeem_invite(&queue_inv.code, u4, "U4Nick")),
        Err(ClubError::InviteRevoked)
    );
    assert!(run_async(env.clubs.redeem_invite(&new_inv.code, u4, "U4Nick")).is_ok());
}

#[test]
fn club_wide_ban_cascade_blocks_table_join_lobby_and_reentry() {
    let env = TestEnv::new(ClubLimitsConfig::default());
    let owner = env.create_user("o", "Owner", true);
    let bad_player = env.create_user("bad", "BadActor", true);

    let (club, inv) = run_async(env.clubs.create_club(owner, "Safe Club", "Owner")).expect("club");
    let auto_inv = env
        .clubs
        .create_invite_link(
            club.club_id,
            owner,
            InviteApprovalMode::AutoApprove {
                expires_at: None,
                max_uses: None,
            },
        )
        .expect("auto");

    run_async(env.clubs.redeem_invite(&auto_inv.code, bad_player, "BadActor")).expect("join");
    run_async(env.clubs.verify_table_join_eligible(club.club_id, bad_player)).expect("eligible");

    // Cannot ban the Owner.
    assert!(matches!(
        env.clubs.ban_member(club.club_id, owner, owner, "nope"),
        Err(ClubError::Unauthorized(_))
    ));

    // Ban emits ClubMemberBanned event for active TableActors.
    let ban_evt = env
        .clubs
        .ban_member(
            club.club_id,
            owner,
            bad_player,
            "Abusive behavior in club table",
        )
        .expect("banned");
    assert_eq!(ban_evt.club_id, club.club_id);
    assert_eq!(ban_evt.user_id, bad_player);
    assert_eq!(env.clubs.drain_ban_events().expect("drain").len(), 1);

    // Immediately blocked from table join, lobby, and re-entry via any valid invite code.
    assert_eq!(
        run_async(env.clubs.verify_table_join_eligible(club.club_id, bad_player)),
        Err(ClubError::MemberBanned(bad_player))
    );
    assert_eq!(
        env.clubs.get_club_lobby(club.club_id, bad_player),
        Err(ClubError::MemberBanned(bad_player))
    );
    assert_eq!(
        run_async(env.clubs.redeem_invite(&inv.code, bad_player, "NewNick")),
        Err(ClubError::MemberBanned(bad_player))
    );
    assert_eq!(
        run_async(env.clubs.redeem_invite(&auto_inv.code, bad_player, "NewNick")),
        Err(ClubError::MemberBanned(bad_player))
    );

    // Owner unbanning clears the block.
    env.clubs
        .unban_member(club.club_id, owner, bad_player)
        .expect("unban");
    assert!(run_async(env.clubs.redeem_invite(&auto_inv.code, bad_player, "Reformed")).is_ok());
}

#[test]
fn guardrails_templates_and_concurrent_table_limits() {
    let env = TestEnv::new(ClubLimitsConfig::default());
    let owner = env.create_user("o", "Owner", true);
    let mgr = env.create_user("m", "Manager", true);

    let (club, inv) = run_async(env.clubs.create_club(owner, "Grinders", "Owner")).expect("club");
    run_async(env.clubs.redeem_invite(&inv.code, mgr, "Manager")).expect("redeem");
    env.clubs
        .approve_member(club.club_id, owner, mgr)
        .expect("approve");
    env.clubs
        .appoint_manager(club.club_id, owner, mgr, ManagerPermissions::default())
        .expect("mgr");

    // Lock strict guardrails: NLH only, 6-max, 15s-20s clock, no straddles, no bomb pots.
    env.clubs
        .update_guardrails(
            club.club_id,
            owner,
            ClubGuardrails {
                allowed_variants: vec![Variant::Nlh],
                min_seats: 6,
                max_seats: 6,
                min_small_blind: 10,
                max_big_blind: 100,
                min_buyin_floor: 200,
                max_buyin_ceiling: 10_000,
                min_action_clock_ms: Some(15_000),
                max_action_clock_ms: Some(20_000),
                allow_unlimited_clock: false,
                min_disconnect_grace_ms: 20_000,
                max_disconnect_grace_ms: 30_000,
                allow_straddles: false,
                allow_bomb_pots: false,
                allow_run_it_twice: false,
                allow_rabbit_hunt: false,
                ..ClubGuardrails::default()
            },
        )
        .expect("update guardrails");

    // Manager trying PLO4 fails guardrail.
    let mut bad_plo = default_nlh_config();
    bad_plo.variant = Variant::Plo4;
    assert!(matches!(
        run_async(env.clubs.authorize_table_launch(club.club_id, mgr, &bad_plo)),
        Err(ClubError::GuardrailViolation(_))
    ));

    // Manager trying Unlimited clock fails guardrail.
    let mut bad_clock = default_nlh_config();
    bad_clock.action_clock_ms = None;
    assert!(matches!(
        run_async(
            env.clubs
                .authorize_table_launch(club.club_id, mgr, &bad_clock)
        ),
        Err(ClubError::GuardrailViolation(_))
    ));

    // Manager trying Bomb Pot fails guardrail.
    let mut bad_bomb = default_nlh_config();
    bad_bomb.bomb_pot_rule = Some(BombPotRule::Manual {
        ante: 20,
        double_board: true,
    });
    assert!(matches!(
        run_async(env.clubs.authorize_table_launch(club.club_id, mgr, &bad_bomb)),
        Err(ClubError::GuardrailViolation(_))
    ));

    // Save up to 5 templates (6th rejected).
    let good_cfg = default_nlh_config();
    for i in 1..=5 {
        env.clubs
            .save_table_template(club.club_id, owner, &format!("Preset {i}"), good_cfg.clone())
            .expect("template saved");
    }
    assert_eq!(
        env.clubs
            .save_table_template(club.club_id, owner, "Preset 6", good_cfg.clone()),
        Err(ClubError::TemplateLimitReached { limit: 5 })
    );

    // Launch up to 5 concurrent tables (6th rejected); closing one frees a slot.
    for i in 1..=5 {
        env.clubs
            .register_active_table(
                club.club_id,
                mgr,
                TableId(i),
                &format!("Table {i}"),
                &good_cfg,
            )
            .expect("active table registered");
    }
    assert_eq!(
        env.clubs
            .register_active_table(club.club_id, mgr, TableId(6), "Table 6", &good_cfg),
        Err(ClubError::ConcurrentTableLimitReached { limit: 5 })
    );
    env.clubs
        .close_active_table(club.club_id, mgr, TableId(1))
        .expect("closed");
    env.clubs
        .register_active_table(club.club_id, mgr, TableId(6), "Table 6", &good_cfg)
        .expect("slot freed");
}

#[test]
fn nickname_lock_admin_alias_redaction_lobby_view_and_18_plus_gate() {
    let env = TestEnv::new(ClubLimitsConfig::default());
    let owner = env.create_user("o", "Owner", true);
    let member = env.create_user("m", "Rohan", true);
    let underage = env.create_user("u17", "YoungUser", false);

    // Unverified 18+ user is blocked from club creation and invite redemption.
    assert_eq!(
        run_async(env.clubs.create_club(underage, "Denied Club", "Young")),
        Err(ClubError::Auth(AuthError::AgeVerificationRequired))
    );

    let (club, inv) = run_async(env.clubs.create_club(owner, "BKC Poker", "Owner")).expect("club");
    assert_eq!(
        run_async(env.clubs.redeem_invite(&inv.code, underage, "Young")),
        Err(ClubError::Auth(AuthError::AgeVerificationRequired))
    );

    run_async(env.clubs.redeem_invite(&inv.code, member, "Rohan")).expect("redeem");
    env.clubs
        .approve_member(club.club_id, owner, member)
        .expect("approve");

    // Lock nicknames & set private admin alias.
    env.clubs
        .set_club_nickname_lock(club.club_id, owner, true)
        .expect("lock nicks");
    assert_eq!(
        env.clubs
            .update_club_nickname(club.club_id, member, member, "NewNick"),
        Err(ClubError::NicknameLocked)
    );
    // Admin can still update locked nickname on member's behalf.
    let updated = env
        .clubs
        .update_club_nickname(club.club_id, owner, member, "RohanBKC")
        .expect("admin override");
    assert_eq!(updated.club_nickname, "RohanBKC");

    // Admin alias is visible to Owner, stripped for Member.
    env.clubs
        .set_admin_alias_note(
            club.club_id,
            owner,
            member,
            Some("College friend - verified"),
        )
        .expect("set alias");
    let owner_view = env
        .clubs
        .get_member_profile_for_viewer(club.club_id, owner, member)
        .expect("owner view");
    assert_eq!(
        owner_view.admin_alias_note.as_deref(),
        Some("College friend - verified")
    );
    let member_view = env
        .clubs
        .get_member_profile_for_viewer(club.club_id, member, member)
        .expect("member view");
    assert_eq!(member_view.admin_alias_note, None);

    // Lobby read model: Owner sees templates; Member sees announcements & tables without templates.
    env.clubs
        .save_table_template(club.club_id, owner, "Friday NLH", default_nlh_config())
        .expect("tpl");
    env.clubs
        .post_announcement(club.club_id, owner, "Friday 9 PM NLH")
        .expect("ann");
    env.clubs
        .register_active_table(
            club.club_id,
            owner,
            TableId(55),
            "Friday 9 PM",
            &default_nlh_config(),
        )
        .expect("table");
    env.clubs
        .update_active_table_counts(club.club_id, TableId(55), 4, 1)
        .expect("counts");

    let owner_lobby = env
        .clubs
        .get_club_lobby(club.club_id, owner)
        .expect("owner lobby");
    assert_eq!(owner_lobby.templates.len(), 1);
    assert_eq!(owner_lobby.pinned_announcements.len(), 1);
    assert_eq!(owner_lobby.active_tables[0].seated_count, 4);
    assert_eq!(owner_lobby.active_tables[0].waitlist_count, 1);

    let member_lobby = env
        .clubs
        .get_club_lobby(club.club_id, member)
        .expect("member lobby");
    assert!(member_lobby.templates.is_empty());
    assert_eq!(member_lobby.pinned_announcements.len(), 1);
    assert_eq!(member_lobby.active_tables.len(), 1);

    // Silence unused ConnId import warning if unused, or exercise AuthPort seat binding alongside ClubPort.
    let _ = run_async(
        env.auth
            .register_active_table_device(member, TableId(55), ConnId(9001)),
    )
    .expect("seat device bound");
}

#[test]
fn soft_limits_owned_clubs_and_members_per_club() {
    let env = TestEnv::new(ClubLimitsConfig {
        max_owned_clubs_per_account: 3,
        max_members_per_club: 4,
        ..ClubLimitsConfig::default()
    });
    let owner = env.create_user("owner", "MultiOwner", true);

    let (c1, _) = run_async(env.clubs.create_club(owner, "Club One", "Owner")).expect("c1");
    let _ = run_async(env.clubs.create_club(owner, "Club Two", "Owner")).expect("c2");
    let _ = run_async(env.clubs.create_club(owner, "Club Three", "Owner")).expect("c3");
    assert_eq!(
        run_async(env.clubs.create_club(owner, "Club Four", "Owner")),
        Err(ClubError::OwnedClubLimitReached { limit: 3 })
    );

    // Club 1 already has 1 member (owner), so 3 more fill max_members_per_club = 4.
    let inv = env
        .clubs
        .create_invite_link(
            c1.club_id,
            owner,
            InviteApprovalMode::AutoApprove {
                expires_at: None,
                max_uses: None,
            },
        )
        .expect("inv");

    for i in 1..=3 {
        let uid = env.create_user(&format!("p{i}"), &format!("Player{i}"), true);
        run_async(env.clubs.redeem_invite(&inv.code, uid, &format!("Nick{i}"))).expect("join");
    }
    let extra = env.create_user("p4", "Player4", true);
    assert_eq!(
        run_async(env.clubs.redeem_invite(&inv.code, extra, "Nick4")),
        Err(ClubError::MemberLimitReached { limit: 4 })
    );
}

#[test]
fn legacy_guardrails_with_nlh_and_plo4_permit_roe_while_single_variant_rejects_roe() {
    let mut roe_cfg = default_nlh_config();
    roe_cfg.variant = Variant::Roe;

    let legacy_both = ClubGuardrails {
        allowed_variants: vec![Variant::Nlh, Variant::Plo4],
        ..ClubGuardrails::default()
    };
    assert!(legacy_both.validate_table_config(&roe_cfg).is_ok());

    let nlh_only = ClubGuardrails {
        allowed_variants: vec![Variant::Nlh],
        ..ClubGuardrails::default()
    };
    assert!(matches!(
        nlh_only.validate_table_config(&roe_cfg),
        Err(ClubError::GuardrailViolation(_))
    ));
}

#[test]
fn default_guardrails_permit_plo5_while_nlh_only_rejects_plo5() {
    let mut plo5_cfg = default_nlh_config();
    plo5_cfg.variant = Variant::Plo5;

    assert!(ClubGuardrails::default()
        .validate_table_config(&plo5_cfg)
        .is_ok());

    let nlh_only = ClubGuardrails {
        allowed_variants: vec![Variant::Nlh],
        ..ClubGuardrails::default()
    };
    assert!(matches!(
        nlh_only.validate_table_config(&plo5_cfg),
        Err(ClubError::GuardrailViolation(_))
    ));
}
