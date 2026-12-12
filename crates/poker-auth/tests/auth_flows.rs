//! Integration tests covering all Module 05 (`poker-auth`) flows and edge cases.

#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use poker_auth::{
    sign_jwt, AbuseCategory, AppleRevocationEvent, AppleRevocationEventType, AuthBinding,
    AuthClaims, AuthError, AuthPort, AuthScope, AuthServiceConfig, Clock, ConnId,
    DeepLinkTarget, DltConfig, GrievanceCategory, GrievanceSlaStatus, InMemoryAuthService,
    MockClock, MockOidcVerifier, MockSmsProvider, ModerationContext, ModerationFilter, OidcClaims,
    OidcProvider, ReportAbuseRequest, SubmitGrievanceRequest, TableId, UserId,
    GRIEVANCE_ACK_SLA_SECS, GRIEVANCE_RESOLUTION_SLA_SECS,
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

fn setup_service(
    start_secs: u64,
) -> (
    Arc<MockClock>,
    Arc<MockSmsProvider>,
    Arc<MockOidcVerifier>,
    InMemoryAuthService<MockSmsProvider, MockOidcVerifier>,
) {
    let clock = Arc::new(MockClock::new(start_secs));
    let sms_clock: Box<dyn Clock> = Box::new(MockClock::new(start_secs));
    let sms = Arc::new(MockSmsProvider::new(sms_clock));
    let oidc = Arc::new(MockOidcVerifier::new());
    let svc = InMemoryAuthService::with_clock(
        Arc::clone(&sms),
        Arc::clone(&oidc),
        Arc::clone(&clock) as Arc<dyn Clock>,
        AuthServiceConfig::default(),
    );
    (clock, sms, oidc, svc)
}

#[test]
fn mandatory_auth_rejects_anonymous_or_zero_user_tokens() {
    let (clock, _sms, _oidc, svc) = setup_service(1_000_000);
    assert!(matches!(
        run_async(svc.verify_jwt("")),
        Err(AuthError::Unauthenticated(_))
    ));
    assert!(matches!(
        run_async(svc.verify_jwt("not.a.jwt")),
        Err(AuthError::InvalidToken(_))
    ));

    // Even a validly signed token with user_id 0 (anonymous placeholder) is rejected.
    let zero_claims = AuthClaims::for_user(
        UserId(0),
        "poker-auth",
        clock.now(),
        900,
        "jti-0",
        "sess-0",
        true,
    );
    let token = sign_jwt(&zero_claims, &AuthServiceConfig::default().jwt.secret).expect("sign");
    assert!(matches!(
        run_async(svc.verify_jwt(&token)),
        Err(AuthError::Unauthenticated(_))
    ));
}

#[test]
fn india_phone_otp_dlt_and_18_plus_gate_flow() {
    let (_clock, sms, _oidc, svc) = setup_service(2_000_000);
    let phone = "+919876543210";

    let dispatch = run_async(svc.request_phone_otp(phone, "103.21.10.5")).expect("otp sent");
    assert_eq!(dispatch.e164, phone);
    let sent = sms.sent_messages();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].dlt_config.is_some());
    assert!(sent[0].body.contains(&sent[0].code));

    let code = sms.last_otp_for(phone).expect("otp recorded");
    let session = svc
        .verify_phone_otp(phone, &code, Some("Arjun"))
        .expect("verified login");
    assert!(session.is_new_user);
    assert!(!session.account.age_verified_18_plus);
    assert!(session.account.age_verified_at.is_none());
    assert!(matches!(
        session.account.auth_providers.as_slice(),
        [AuthBinding::PhoneE164 { e164, dlt_config: Some(_) }] if e164 == phone
    ));

    // Initial JWT must NOT carry Gameplay scope before 18+ verification.
    let claims = run_async(svc.verify_jwt(&session.tokens.access_token)).expect("jwt valid");
    assert!(!claims.has_gameplay_scope());
    assert!(claims.scopes.contains(&AuthScope::Account));

    // Club join / Table seat must fail with 403 AgeVerificationRequired.
    let gate_err = run_async(svc.require_gameplay_eligible(session.account.user_id)).unwrap_err();
    assert_eq!(gate_err, AuthError::AgeVerificationRequired);
    assert_eq!(gate_err.http_status(), 403);
    assert_eq!(gate_err.error_code(), "AgeVerificationRequired");

    let seat_err = run_async(svc.register_active_table_device(
        session.account.user_id,
        TableId(101),
        ConnId(1),
    ))
    .unwrap_err();
    assert_eq!(seat_err, AuthError::AgeVerificationRequired);

    // Confirm 18+ age gate.
    let updated = svc
        .confirm_age_18_plus(session.account.user_id)
        .expect("confirm 18+");
    assert!(updated.age_verified_18_plus);
    assert!(updated.age_verified_at.is_some());

    // Now gameplay eligibility passes and refreshed JWT carries Gameplay scope.
    run_async(svc.require_gameplay_eligible(session.account.user_id)).expect("eligible");
    let refreshed = svc
        .refresh_session(&session.tokens.refresh_token)
        .expect("refresh");
    let refreshed_claims = run_async(svc.verify_jwt(&refreshed.access_token)).expect("jwt");
    assert!(refreshed_claims.has_gameplay_scope());
}

#[test]
fn india_phone_requires_dlt_config_while_international_works_without_it() {
    let clock = Arc::new(MockClock::new(1_000));
    let sms = Arc::new(MockSmsProvider::new(Box::new(MockClock::new(1_000))));
    let oidc = Arc::new(MockOidcVerifier::new());
    let cfg = AuthServiceConfig {
        india_dlt: None,
        ..Default::default()
    };
    let svc = InMemoryAuthService::with_clock(
        Arc::clone(&sms),
        oidc,
        clock as Arc<dyn Clock>,
        cfg,
    );

    assert!(matches!(
        run_async(svc.request_phone_otp("+919876543210", "1.1.1.1")),
        Err(AuthError::DltConfigurationMissing(_))
    ));

    run_async(svc.request_phone_otp("+14155550199", "1.1.1.1")).expect("US E164 ok");
    let code = sms.last_otp_for("+14155550199").expect("code");
    let res = svc
        .verify_phone_otp("+14155550199", &code, None)
        .expect("login ok");
    assert_eq!(res.account.display_name, "Player1");
}

#[test]
fn otp_rate_limit_brute_force_lockout_and_provider_rollback() {
    let (clock, sms, _oidc, svc) = setup_service(3_000_000);
    let phone = "+919988776655";

    // SMS provider failure does not consume a rate-limit slot.
    sms.fail_next_with("upstream timeout");
    assert!(matches!(
        run_async(svc.request_phone_otp(phone, "192.168.1.10")),
        Err(AuthError::SmsDeliveryFailed(_))
    ));

    // 3 OTPs in 10 minutes succeed.
    for _ in 0..3 {
        run_async(svc.request_phone_otp(phone, "192.168.1.10")).expect("within limit");
        clock.advance(60);
    }

    // 4th send is rate-limited.
    assert!(matches!(
        run_async(svc.request_phone_otp(phone, "192.168.1.99")),
        Err(AuthError::OtpRateLimited { .. })
    ));

    // 5 failed verifies trigger 15-minute cooldown lockout.
    for _ in 0..4 {
        assert_eq!(
            svc.verify_phone_otp(phone, "000000", None),
            Err(AuthError::InvalidOtpCode)
        );
    }
    assert_eq!(
        svc.verify_phone_otp(phone, "000000", None),
        Err(AuthError::OtpLockedOut {
            retry_after_secs: 900
        })
    );

    // Real OTP is blocked during lockout.
    let real_code = sms.last_otp_for(phone).expect("code");
    assert!(matches!(
        svc.verify_phone_otp(phone, &real_code, None),
        Err(AuthError::OtpLockedOut { .. })
    ));

    // Advance past 15-min lockout & 10-min send window; request fresh OTP and verify.
    clock.advance(901);
    run_async(svc.request_phone_otp(phone, "192.168.1.10")).expect("unlocked");
    let fresh_code = sms.last_otp_for(phone).expect("fresh code");
    svc.verify_phone_otp(phone, &fresh_code, Some("Vikram"))
        .expect("login succeeds after cooldown");
}

#[test]
fn google_apple_oidc_linking_and_apple_revocation_webhook() {
    let (clock, _sms, oidc, svc) = setup_service(4_000_000);

    oidc.register_token(
        "google-tok-1",
        OidcClaims {
            provider: OidcProvider::Google,
            subject: "g-sub-123".to_owned(),
            email: Some("player@gmail.com".to_owned()),
            email_verified: true,
            display_name: Some("Rohan".to_owned()),
            is_private_relay: false,
        },
    );
    oidc.register_token(
        "apple-tok-1",
        OidcClaims {
            provider: OidcProvider::Apple,
            subject: "a-sub-999".to_owned(),
            email: Some("priv@privaterelay.appleid.com".to_owned()),
            email_verified: true,
            display_name: None,
            is_private_relay: true,
        },
    );
    oidc.register_token(
        "google-tok-2",
        OidcClaims {
            provider: OidcProvider::Google,
            subject: "g-sub-other".to_owned(),
            email: None,
            email_verified: false,
            display_name: Some("Meera".to_owned()),
            is_private_relay: false,
        },
    );

    let apple_login = run_async(svc.sign_in_with_oidc(OidcProvider::Apple, "apple-tok-1", None))
        .expect("apple login");
    let uid = apple_login.account.user_id;

    // Link Google to the same account.
    let linked = run_async(svc.link_oidc_provider(uid, OidcProvider::Google, "google-tok-1"))
        .expect("linked google");
    assert_eq!(linked.auth_providers.len(), 2);

    // Another user signing in with google-tok-2 cannot steal google-tok-1.
    let other_login =
        run_async(svc.sign_in_with_oidc(OidcProvider::Google, "google-tok-2", None))
            .expect("other login");
    assert_eq!(
        run_async(svc.link_oidc_provider(
            other_login.account.user_id,
            OidcProvider::Google,
            "google-tok-1"
        )),
        Err(AuthError::ProviderAlreadyBound)
    );

    // Apple ConsentRevoked webhook removes Apple binding and revokes active sessions.
    let revoked_uid = svc
        .handle_apple_revocation(AppleRevocationEvent {
            subject: "a-sub-999".to_owned(),
            event_type: AppleRevocationEventType::ConsentRevoked,
            event_time: clock.now(),
        })
        .expect("webhook processed");
    assert_eq!(revoked_uid, Some(uid));

    let acc_after = svc.get_account(uid).expect("account exists");
    assert_eq!(acc_after.auth_providers.len(), 1);
    assert!(matches!(
        acc_after.auth_providers[0],
        AuthBinding::GoogleSub { .. }
    ));

    // Existing access token and refresh token for revoked Apple session are invalidated.
    assert!(matches!(
        run_async(svc.verify_jwt(&apple_login.tokens.access_token)),
        Err(AuthError::InvalidToken(_))
    ));
    assert_eq!(
        svc.refresh_session(&apple_login.tokens.refresh_token),
        Err(AuthError::RefreshTokenReused)
    );
}

#[test]
fn refresh_token_rotation_and_replay_reuse_revocation() {
    let (_clock, sms, _oidc, svc) = setup_service(5_000_000);
    run_async(svc.request_phone_otp("+919123456789", "10.0.0.1")).expect("otp");
    let code = sms.last_otp_for("+919123456789").expect("code");
    let s1 = svc
        .verify_phone_otp("+919123456789", &code, Some("Neha"))
        .expect("login");

    // Normal rotation succeeds.
    let s2 = svc
        .refresh_session(&s1.tokens.refresh_token)
        .expect("first refresh");
    assert_ne!(s1.tokens.refresh_token, s2.refresh_token);

    // Replaying s1's already-used refresh token triggers reuse detection and revokes s2 too!
    assert_eq!(
        svc.refresh_session(&s1.tokens.refresh_token),
        Err(AuthError::RefreshTokenReused)
    );
    assert_eq!(
        svc.refresh_session(&s2.refresh_token),
        Err(AuthError::RefreshTokenReused)
    );
    assert!(matches!(
        run_async(svc.verify_jwt(&s2.access_token)),
        Err(AuthError::InvalidToken(_))
    ));
}

#[test]
fn deferred_deep_link_continuity_and_active_seat_takeover() {
    let (clock, sms, _oidc, svc) = setup_service(6_000_000);

    // User taps Club Invite link before installing / logging in.
    let club_intent = svc
        .create_deferred_deep_link("https://app.domain/c/CLB12345?ref=wa")
        .expect("intent created");
    let table_intent = svc
        .create_deferred_deep_link("app.domain/t/TBL999")
        .expect("table intent");

    // Authenticate and complete 18+ gate.
    run_async(svc.request_phone_otp("+919811122233", "10.0.0.2")).expect("otp");
    let code = sms.last_otp_for("+919811122233").expect("code");
    let session = svc
        .verify_phone_otp("+919811122233", &code, Some("Kabir"))
        .expect("login");
    let uid = session.account.user_id;
    svc.confirm_age_18_plus(uid).expect("18+");

    // Resolve deferred deep link after login.
    let target = svc
        .resolve_deferred_deep_link(&club_intent.intent_token, uid)
        .expect("resolved");
    assert_eq!(
        target,
        DeepLinkTarget::ClubInvite {
            club_code: "CLB12345".to_owned()
        }
    );
    assert_eq!(
        svc.resolve_deferred_deep_link(&club_intent.intent_token, uid),
        Err(AuthError::DeepLinkAlreadyConsumed)
    );

    // Expired deep link fails cleanly.
    clock.advance(8 * 24 * 3600);
    assert_eq!(
        svc.resolve_deferred_deep_link(&table_intent.intent_token, uid),
        Err(AuthError::DeepLinkExpired)
    );

    // Active seat / device takeover registry:
    let table = TableId(77);
    let phone_conn = ConnId(1001);
    let web_conn = ConnId(2002);

    assert_eq!(
        run_async(svc.register_active_table_device(uid, table, phone_conn)).expect("first bind"),
        None
    );
    // Idempotent re-registration on same ConnId returns None.
    assert_eq!(
        run_async(svc.register_active_table_device(uid, table, phone_conn)).expect("same conn"),
        None
    );
    // Second device takes over and returns prior ConnId for clean disconnect.
    assert_eq!(
        run_async(svc.register_active_table_device(uid, table, web_conn)).expect("takeover"),
        Some(phone_conn)
    );
    // Stale disconnect from phone_conn must NOT clear web_conn's binding.
    assert!(!svc
        .unregister_active_table_device(uid, table, phone_conn)
        .expect("stale unreg"));
    assert_eq!(
        svc.get_active_table_device(uid, table)
            .expect("get")
            .map(|d| d.conn_id),
        Some(web_conn)
    );
    // Active device disconnect clears binding.
    assert!(svc
        .unregister_active_table_device(uid, table, web_conn)
        .expect("active unreg"));
    assert!(svc
        .get_active_table_device(uid, table)
        .expect("get")
        .is_none());
}

#[test]
fn ugc_moderation_mute_block_report_play_reminders_and_grievance() {
    let (clock, _sms, oidc, svc) = setup_service(7_000_000);
    oidc.register_token(
        "tok-u1",
        OidcClaims {
            provider: OidcProvider::Google,
            subject: "u1".to_owned(),
            email: None,
            email_verified: true,
            display_name: Some("Alice".to_owned()),
            is_private_relay: false,
        },
    );
    oidc.register_token(
        "tok-u2",
        OidcClaims {
            provider: OidcProvider::Google,
            subject: "u2".to_owned(),
            email: None,
            email_verified: true,
            display_name: Some("Bob".to_owned()),
            is_private_relay: false,
        },
    );

    let u1 = run_async(svc.sign_in_with_oidc(OidcProvider::Google, "tok-u1", None))
        .expect("u1")
        .account
        .user_id;
    let u2 = run_async(svc.sign_in_with_oidc(OidcProvider::Google, "tok-u2", None))
        .expect("u2")
        .account
        .user_id;

    // Profanity filter across surfaces.
    assert!(matches!(
        ModerationFilter::sanitize_or_reject_default("bitch please"),
        Err(AuthError::ModerationRejected { .. })
    ));
    assert!(matches!(
        svc.moderate_ugc("Chutiya Club", ModerationContext::ClubName),
        Err(AuthError::ModerationRejected { .. })
    ));
    assert_eq!(
        svc.moderate_ugc("Friday 9 PM NLH", ModerationContext::Announcement)
            .expect("clean"),
        "Friday 9 PM NLH"
    );

    // Mute, Block, and Abuse Report.
    assert!(!svc.should_hide_ugc(u1, u2).expect("visible"));
    svc.mute_user(u1, u2).expect("mute");
    assert!(svc.should_hide_ugc(u1, u2).expect("muted"));
    svc.unmute_user(u1, u2).expect("unmute");
    assert!(!svc.should_hide_ugc(u1, u2).expect("visible again"));

    svc.block_user(u1, u2).expect("block");
    assert!(svc.get_account(u1).expect("acc").blocked_user_ids.contains(&u2));
    assert!(svc.should_hide_ugc(u1, u2).expect("blocked"));

    let report = svc
        .report_abuse(ReportAbuseRequest {
            reporter_id: u1,
            target_user_id: u2,
            table_id: Some(TableId(9)),
            club_id: None,
            category: AbuseCategory::Harassment,
            description: "Repeated abusive chat messages during hand #42.".to_owned(),
            evidence_message_ids: vec!["msg-421".to_owned()],
        })
        .expect("report filed");
    assert!(report.report_id.starts_with("ABR-"));
    assert_eq!(
        svc.list_abuse_reports_against(u2).expect("reports").len(),
        1
    );

    // Session play-time reminders (2 hr default, periodic heartbeats < 15m idle gap).
    let st0 = svc.record_play_heartbeat(u1).expect("hb0");
    assert!(!st0.reminder_due);
    for _ in 0..12 {
        clock.advance(600);
        let _ = svc.record_play_heartbeat(u1).expect("hb");
    }
    let st1 = svc.record_play_heartbeat(u1).expect("hb1");
    assert!(st1.reminder_due);
    assert_eq!(st1.reminders_emitted, 1);
    svc.acknowledge_play_reminder(u1).expect("ack");

    // Tier-1 Grievance Redressal record & SLA tracking.
    let officer = svc.grievance_officer_contact().expect("officer");
    assert!(!officer.email.is_empty());

    let ticket = svc
        .submit_grievance(SubmitGrievanceRequest {
            user_id: u1,
            category: GrievanceCategory::AbuseOrSafety,
            subject: "Appeal for chat filter false positive".to_owned(),
            description: "My club announcement was flagged incorrectly yesterday.".to_owned(),
        })
        .expect("submit grievance");
    assert_eq!(ticket.status, GrievanceSlaStatus::Submitted);
    assert_eq!(
        ticket.ack_due_at,
        ticket.created_at.saturating_add_secs(GRIEVANCE_ACK_SLA_SECS)
    );
    assert_eq!(
        ticket.resolution_due_at,
        ticket
            .created_at
            .saturating_add_secs(GRIEVANCE_RESOLUTION_SLA_SECS)
    );

    let acked = svc
        .acknowledge_grievance(&ticket.ticket_id)
        .expect("ack grievance");
    assert_eq!(acked.status, GrievanceSlaStatus::Acknowledged);

    let resolved = svc
        .resolve_grievance(&ticket.ticket_id, "Reviewed and whitelisted announcement phrase.")
        .expect("resolve grievance");
    assert_eq!(resolved.status, GrievanceSlaStatus::Resolved);
    assert_eq!(svc.list_user_grievances(u1).expect("list").len(), 1);

    // Global suspension blocks gameplay & invalidates tokens.
    let s_u2 = run_async(svc.sign_in_with_oidc(OidcProvider::Google, "tok-u2", None)).expect("s");
    svc.confirm_age_18_plus(u2).expect("18+");
    svc.suspend_user(u2, "Confirmed severe Terms of Service violation")
        .expect("suspend");
    assert!(matches!(
        run_async(svc.require_gameplay_eligible(u2)),
        Err(AuthError::AccountSuspended { .. })
    ));
    assert!(matches!(
        run_async(svc.verify_jwt(&s_u2.tokens.access_token)),
        Err(AuthError::InvalidToken(_))
    ));
}

#[test]
fn dlt_config_validation_rejects_incomplete_metadata() {
    let bad_dlt = DltConfig {
        entity_id: "".to_owned(),
        sender_id: "TBLFUL".to_owned(),
        otp_template_id: "123".to_owned(),
        template_text: "OTP {#var#}".to_owned(),
    };
    assert!(matches!(
        bad_dlt.validate(),
        Err(AuthError::DltConfigurationMissing(_))
    ));
}

#[test]
fn facebook_oidc_signin_and_linking_works() {
    let (_clock, _sms, oidc, svc) = setup_service(8_000_000);
    oidc.register_token(
        "fb-tok-1",
        OidcClaims {
            provider: OidcProvider::Facebook,
            subject: "fb-sub-777".to_owned(),
            email: Some("fbplayer@example.com".to_owned()),
            email_verified: true,
            display_name: Some("Maya".to_owned()),
            is_private_relay: false,
        },
    );
    oidc.register_token(
        "google-tok-fb",
        OidcClaims {
            provider: OidcProvider::Google,
            subject: "g-sub-fb".to_owned(),
            email: Some("gplayer@example.com".to_owned()),
            email_verified: true,
            display_name: Some("MayaG".to_owned()),
            is_private_relay: false,
        },
    );

    let session = run_async(svc.sign_in_with_oidc(OidcProvider::Facebook, "fb-tok-1", None))
        .expect("facebook login");
    assert!(session.is_new_user);
    assert_eq!(session.account.display_name, "Maya");
    assert!(matches!(
        session.account.auth_providers.as_slice(),
        [AuthBinding::FacebookSub { subject, .. }] if subject == "fb-sub-777"
    ));

    let linked = run_async(svc.link_oidc_provider(
        session.account.user_id,
        OidcProvider::Google,
        "google-tok-fb",
    ))
    .expect("link google to facebook account");
    assert_eq!(linked.auth_providers.len(), 2);
}
