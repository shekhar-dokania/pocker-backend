//! PostgreSQL integration tests for `PgAuthRepo`: concurrent advisory-locked user allocation,
//! rotating refresh tokens, replay reuse detection, logout, suspension, and Apple S2S revocation.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use poker_auth::{
    AppleRevocationEvent, AppleRevocationEventType, AuthError, AuthPort, JwtConfig, Timestamp,
};
use poker_pg::{connect_and_migrate, PgAuthRepo, PgPoolConfig};
use sqlx::PgPool;
use tokio::sync::Barrier;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_sub(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("pgauth-{label}-{nanos}-{seq}")
}

fn now_secs() -> Timestamp {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Timestamp::from_secs(secs)
}

async fn setup_auth_repo() -> Option<(PgPool, Arc<PgAuthRepo>)> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "DATABASE_URL must be set when CI is set (poker-pg auth_pg_tests cannot skip in CI)"
                );
            }
            eprintln!("skipping poker-pg auth_pg_tests: DATABASE_URL is not set");
            return None;
        }
    };
    let pool = connect_and_migrate(&PgPoolConfig::new(database_url))
        .await
        .expect("connect_and_migrate");
    let jwt = JwtConfig {
        issuer: "poker-auth-pg-test".to_owned(),
        secret: b"pg-auth-test-secret-key-32-bytes!!".to_vec(),
        access_ttl_secs: 900,
        refresh_ttl_secs: 3600,
    };
    Some((pool.clone(), Arc::new(PgAuthRepo::new(pool, jwt))))
}

#[tokio::test]
async fn concurrent_first_time_social_logins_do_not_collide() {
    let Some((_pool, repo)) = setup_auth_repo().await else {
        return;
    };

    let now = now_secs();
    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::new();
    for i in 0..10 {
        let r = Arc::clone(&repo);
        let b = Arc::clone(&barrier);
        let sub = unique_sub(&format!("conc-{i}"));
        let email = format!("{sub}@example.com");
        handles.push(tokio::spawn(async move {
            b.wait().await;
            r.upsert_social_binding(
                "google",
                &sub,
                &format!("Player{i}"),
                Some(&email),
                true,
                false,
                now,
            )
            .await
        }));
    }

    let mut uids = HashSet::new();
    for h in handles {
        let (uid, is_new) = h.await.unwrap().expect("concurrent upsert succeeds");
        assert!(is_new);
        assert!(uids.insert(uid), "duplicate user_id allocated");
    }
    assert_eq!(uids.len(), 10);

    // Same-subject concurrent race: 6 tasks race on the exact same Apple subject.
    let shared_sub = unique_sub("same-apple");
    let barrier2 = Arc::new(Barrier::new(6));
    let mut handles2 = Vec::new();
    for _ in 0..6 {
        let r = Arc::clone(&repo);
        let b = Arc::clone(&barrier2);
        let s = shared_sub.clone();
        handles2.push(tokio::spawn(async move {
            b.wait().await;
            r.upsert_social_binding(
                "apple",
                &s,
                "OriginalName",
                Some("relay@privaterelay.appleid.com"),
                true,
                true,
                now,
            )
            .await
        }));
    }
    let mut new_count = 0usize;
    let mut seen_uid = None;
    for h in handles2 {
        let (uid, is_new) = h.await.unwrap().expect("same-subject race succeeds");
        if is_new {
            new_count += 1;
        }
        if let Some(prev) = seen_uid {
            assert_eq!(uid, prev);
        } else {
            seen_uid = Some(uid);
        }
    }
    assert_eq!(new_count, 1);

    // Subsequent login does not overwrite existing display_name.
    let (uid_again, is_new_again) = repo
        .upsert_social_binding(
            "apple",
            &shared_sub,
            "AttemptOverwrite",
            None,
            false,
            false,
            now,
        )
        .await
        .unwrap();
    assert_eq!(uid_again, seen_uid.unwrap());
    assert!(!is_new_again);
    let profile = repo.get_user_auth_profile(uid_again).await.unwrap();
    assert_eq!(profile.display_name, "OriginalName");
}

#[tokio::test]
async fn refresh_token_rotation_replay_reuse_detection_and_age_upgrade() {
    let Some((_pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let now = now_secs();
    let sub = unique_sub("refresh");
    let (uid, is_new) = repo
        .upsert_social_binding("google", &sub, "RefreshTester", None, false, false, now)
        .await
        .unwrap();
    assert!(is_new);

    let pair1 = repo
        .issue_session_tokens(uid, false, "google", now)
        .await
        .unwrap();
    let claims1 = repo.verify_jwt(&pair1.access_token).await.unwrap();
    assert!(!claims1.has_gameplay_scope());

    // Confirm 18+ age gate, then refresh -> upgraded access_token has Gameplay scope.
    repo.confirm_age_18_plus(uid, now).await.unwrap();
    let outcome2 = repo
        .refresh_session(&pair1.refresh_token, now.saturating_add_secs(5))
        .await
        .unwrap();
    assert_ne!(outcome2.tokens.refresh_token, pair1.refresh_token);
    assert_eq!(outcome2.tokens.session_id, pair1.session_id);
    assert!(outcome2.age_verified_18_plus);
    let claims2 = repo
        .verify_jwt(&outcome2.tokens.access_token)
        .await
        .unwrap();
    assert!(claims2.has_gameplay_scope());

    // Retrying pair1.refresh_token within the 30s grace window while outcome2's token is unused
    // succeeds (handles dropped HTTP responses on mobile networks).
    let outcome3 = repo
        .refresh_session(&pair1.refresh_token, now.saturating_add_secs(6))
        .await
        .unwrap();
    assert_ne!(outcome3.tokens.refresh_token, outcome2.tokens.refresh_token);

    // Once the child token is used, or outside the 30s grace window, replaying pair1 triggers
    // reuse detection & revokes the entire session family.
    let _outcome4 = repo
        .refresh_session(&outcome3.tokens.refresh_token, now.saturating_add_secs(7))
        .await
        .unwrap();
    let err = repo
        .refresh_session(&pair1.refresh_token, now.saturating_add_secs(8))
        .await
        .unwrap_err();
    assert_eq!(err, AuthError::RefreshTokenReused);

    // The latest rotated refresh token AND access token are now revoked too.
    assert_eq!(
        repo.refresh_session(&outcome3.tokens.refresh_token, now.saturating_add_secs(9))
            .await
            .unwrap_err(),
        AuthError::RefreshTokenReused
    );
    assert!(matches!(
        repo.verify_jwt(&outcome3.tokens.access_token).await,
        Err(AuthError::InvalidToken(_))
    ));
}

#[tokio::test]
async fn logout_single_and_all_sessions_revocation() {
    let Some((_pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let now = now_secs();
    let sub = unique_sub("logout");
    let (uid, _) = repo
        .upsert_social_binding("facebook", &sub, "LogoutTester", None, false, false, now)
        .await
        .unwrap();

    let sess1 = repo
        .issue_session_tokens(uid, false, "facebook", now)
        .await
        .unwrap();
    let sess2 = repo
        .issue_session_tokens(uid, false, "facebook", now)
        .await
        .unwrap();

    // Logout sess1 using ONLY refresh_token (simulating expired/absent Bearer header).
    let revoked1 = repo
        .logout_session(None, Some(&sess1.refresh_token), false, now)
        .await
        .unwrap();
    assert_eq!(revoked1, 1);

    assert!(matches!(
        repo.verify_jwt(&sess1.access_token).await,
        Err(AuthError::InvalidToken(_))
    ));
    assert_eq!(
        repo.refresh_session(&sess1.refresh_token, now)
            .await
            .unwrap_err(),
        AuthError::RefreshTokenReused
    );
    // sess2 remains active.
    assert!(repo.verify_jwt(&sess2.access_token).await.is_ok());

    // Logout all_sessions using sess2's Bearer claims.
    let claims2 = repo.verify_jwt(&sess2.access_token).await.unwrap();
    let revoked_all = repo
        .logout_session(Some(&claims2), None, true, now)
        .await
        .unwrap();
    assert!(revoked_all >= 1);
    assert!(matches!(
        repo.verify_jwt(&sess2.access_token).await,
        Err(AuthError::InvalidToken(_))
    ));
}

#[tokio::test]
async fn apple_revocation_and_suspended_refresh_revoke_sessions() {
    let Some((pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let now = now_secs();
    let apple_sub = unique_sub("apple-rev");
    let (uid, _) = repo
        .upsert_social_binding(
            "apple",
            &apple_sub,
            "ApplePlayer",
            Some("priv@privaterelay.appleid.com"),
            true,
            false,
            now,
        )
        .await
        .unwrap();
    let sess = repo
        .issue_session_tokens(uid, false, "apple", now)
        .await
        .unwrap();

    // EmailDisabled updates is_private_relay without revoking sessions.
    let res_email = repo
        .handle_apple_revocation(
            &AppleRevocationEvent {
                subject: apple_sub.clone(),
                event_type: AppleRevocationEventType::EmailDisabled,
                event_time: now,
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(res_email, Some(uid));
    let is_relay: bool = sqlx::query_scalar(
        "SELECT is_private_relay FROM auth_bindings WHERE provider = 'apple' AND provider_subject = $1",
    )
    .bind(&apple_sub)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(is_relay);
    assert!(repo.verify_jwt(&sess.access_token).await.is_ok());

    // ConsentRevoked unbinds Apple subject and revokes all user sessions.
    let res_rev = repo
        .handle_apple_revocation(
            &AppleRevocationEvent {
                subject: apple_sub.clone(),
                event_type: AppleRevocationEventType::ConsentRevoked,
                event_time: now,
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(res_rev, Some(uid));
    assert!(matches!(
        repo.verify_jwt(&sess.access_token).await,
        Err(AuthError::InvalidToken(_))
    ));

    // Unknown subject is idempotent Ok(None).
    assert_eq!(
        repo.handle_apple_revocation(
            &AppleRevocationEvent {
                subject: "unknown-apple-sub".to_owned(),
                event_type: AppleRevocationEventType::AccountDelete,
                event_time: now,
            },
            now,
        )
        .await
        .unwrap(),
        None
    );

    // Suspended user attempting refresh gets AccountSuspended and session revocation.
    let g_sub = unique_sub("susp");
    let (uid2, _) = repo
        .upsert_social_binding("google", &g_sub, "SuspUser", None, false, false, now)
        .await
        .unwrap();
    let sess2 = repo
        .issue_session_tokens(uid2, false, "google", now)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET globally_suspended = TRUE WHERE user_id = $1")
        .bind(uid2.0 as i64)
        .execute(&pool)
        .await
        .unwrap();
    let susp_err = repo
        .refresh_session(&sess2.refresh_token, now)
        .await
        .unwrap_err();
    assert!(matches!(susp_err, AuthError::AccountSuspended { .. }));
    assert!(matches!(
        repo.verify_jwt(&sess2.access_token).await,
        Err(AuthError::InvalidToken(_))
    ));
}

#[tokio::test]
async fn set_user_suspended_immediately_revokes_active_sessions_and_jwts() {
    let Some((_pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let now = now_secs();
    let sub = unique_sub("set-susp");
    let (uid, _) = repo
        .upsert_social_binding("google", &sub, "SuspendTarget", None, false, false, now)
        .await
        .unwrap();

    let sess1 = repo
        .issue_session_tokens(uid, false, "google", now)
        .await
        .unwrap();
    let sess2 = repo
        .issue_session_tokens(uid, true, "google", now)
        .await
        .unwrap();
    let standalone_jwt = repo.issue_access_token(uid, true).unwrap();

    assert!(repo.verify_jwt(&sess1.access_token).await.is_ok());
    assert!(repo.verify_jwt(&sess2.access_token).await.is_ok());
    assert!(repo.verify_jwt(&standalone_jwt).await.is_ok());

    repo.set_user_suspended(uid, true).await.unwrap();

    // All existing session JWTs are immediately revoked and refresh tokens fail.
    assert!(matches!(
        repo.verify_jwt(&sess1.access_token).await,
        Err(AuthError::InvalidToken(_))
    ));
    assert!(matches!(
        repo.verify_jwt(&sess2.access_token).await,
        Err(AuthError::InvalidToken(_))
    ));
    assert_eq!(
        repo.refresh_session(&sess1.refresh_token, now)
            .await
            .unwrap_err(),
        AuthError::RefreshTokenReused
    );
    // Even a standalone JWT without a refresh_tokens row is rejected while suspended.
    assert!(matches!(
        repo.verify_jwt(&standalone_jwt).await,
        Err(AuthError::AccountSuspended { .. })
    ));
}

#[tokio::test]
async fn social_login_merges_accounts_with_same_verified_email() {
    let Some((_pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let now = now_secs();
    let tag = unique_sub("merge");
    let shared_email_upper = format!("  {tag}@Example.COM ");
    let shared_email_lower = format!("{tag}@example.com");

    // 1. First login via Google creates a new user.
    let g_sub = unique_sub("merge-google");
    let (google_uid, google_is_new) = repo
        .upsert_social_binding(
            "google",
            &g_sub,
            "Google Primary",
            Some(&shared_email_upper),
            true,
            false,
            now,
        )
        .await
        .unwrap();
    assert!(google_is_new);

    // 2. Subsequent login via Facebook with the same verified email links to the same user_id.
    let fb_sub = unique_sub("merge-fb");
    let (fb_uid, fb_is_new) = repo
        .upsert_social_binding(
            "facebook",
            &fb_sub,
            "Facebook Secondary",
            Some(&shared_email_lower),
            true,
            false,
            now,
        )
        .await
        .unwrap();
    assert_eq!(fb_uid, google_uid);
    assert!(!fb_is_new);

    // Display name stays the original user's display name.
    let profile = repo.get_user_auth_profile(google_uid).await.unwrap();
    assert_eq!(profile.display_name, "Google Primary");

    // 3. Re-logging in via Facebook hits the linked binding directly.
    let (fb_uid_again, fb_is_new_again) = repo
        .upsert_social_binding(
            "facebook",
            &fb_sub,
            "Facebook Again",
            Some(&shared_email_lower),
            true,
            false,
            now,
        )
        .await
        .unwrap();
    assert_eq!(fb_uid_again, google_uid);
    assert!(!fb_is_new_again);

    // 4. An unverified email does NOT merge into the existing account.
    let unverified_sub = unique_sub("merge-unverified");
    let (unverified_uid, unverified_is_new) = repo
        .upsert_social_binding(
            "apple",
            &unverified_sub,
            "Unverified User",
            Some(&shared_email_lower),
            false,
            false,
            now,
        )
        .await
        .unwrap();
    assert!(unverified_is_new);
    assert_ne!(unverified_uid, google_uid);

    // 5. An Apple private-relay email does NOT merge into the existing account.
    let relay_sub = unique_sub("merge-relay");
    let (relay_uid, relay_is_new) = repo
        .upsert_social_binding(
            "apple",
            &relay_sub,
            "Relay User",
            Some(&shared_email_lower),
            true,
            true,
            now,
        )
        .await
        .unwrap();
    assert!(relay_is_new);
    assert_ne!(relay_uid, google_uid);
}

#[tokio::test]
async fn cross_table_name_uniqueness_and_club_nickname_editing() {
    let Some((pool, auth_repo)) = setup_auth_repo().await else {
        return;
    };
    let club_repo = poker_pg::PgClubRepo::new(pool.clone(), auth_repo.clone());
    let now = Timestamp::from_secs(1_700_000_200);
    let tag = unique_sub("nick").replace('-', "");
    let base_a = format!("ShekA{tag}").chars().take(18).collect::<String>();
    let base_b = format!("ShekB{tag}").chars().take(20).collect::<String>();
    let club_only_nick = format!("ClubX{tag}").chars().take(20).collect::<String>();

    let (u1, _) = auth_repo
        .upsert_user_binding("google", &format!("nick-u1-{tag}"), &base_a, None, None, now)
        .await
        .unwrap();
    let (u2, _) = auth_repo
        .upsert_user_binding("google", &format!("nick-u2-{tag}"), &base_b, None, None, now)
        .await
        .unwrap();
    let (u3, _) = auth_repo
        .upsert_user_binding(
            "google",
            &format!("nick-u3-{tag}"),
            &format!("Mgr{tag}").chars().take(18).collect::<String>(),
            None,
            None,
            now,
        )
        .await
        .unwrap();

    for u in [u1, u2, u3] {
        auth_repo.confirm_age_18_plus(u, now).await.unwrap();
    }

    let club_id = poker_auth::ClubId(u1.0.saturating_mul(100).saturating_add(77));
    club_repo
        .create_club(club_id, u1, "Cross Unique Club", &base_a, now, None)
        .await
        .unwrap();
    club_repo
        .join_club(club_id, u2, Some(&club_only_nick), now)
        .await
        .unwrap();
    club_repo
        .join_club(club_id, u3, None, now)
        .await
        .unwrap();
    club_repo
        .decide_join_request(club_id, u1, u2, true)
        .await
        .unwrap();
    club_repo
        .decide_join_request(club_id, u1, u3, true)
        .await
        .unwrap();
    // Make u3 a Manager (with ManageMembers perm by default).
    club_repo
        .appoint_manager(club_id, u1, u3)
        .await
        .unwrap();

    // 1. Global rename to another user's global display_name is rejected with suggestions.
    let err = auth_repo
        .update_user_profile(u1, Some(&base_b), false, None)
        .await
        .unwrap_err();
    match err {
        poker_auth::AuthError::DisplayNameTaken { suggestions } => {
            assert!(!suggestions.is_empty(), "expected suggestions for taken global name");
        }
        other => panic!("expected DisplayNameTaken for global name clash, got {other:?}"),
    }

    // 2. Global rename to another user's active club_nickname is also rejected!
    let err = auth_repo
        .update_user_profile(u1, Some(&club_only_nick), false, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, poker_auth::AuthError::DisplayNameTaken { .. }),
        "expected DisplayNameTaken for cross-table club_nickname clash, got {err:?}"
    );
    let chk = auth_repo
        .check_display_name_availability_pg(u1, &club_only_nick)
        .await
        .unwrap();
    assert!(!chk.available);
    assert!(!chk.suggestions.is_empty());

    // 3. Global rename does NOT overwrite u2's custom club_nickname (`club_only_nick`).
    let new_u2_global = format!("GlobU2{tag}").chars().take(20).collect::<String>();
    let updated_u2_prof = auth_repo
        .update_user_profile(u2, Some(&new_u2_global), false, None)
        .await
        .unwrap();
    assert_eq!(updated_u2_prof.display_name, new_u2_global);
    let (u2_club_nick, _, _, _) = club_repo.get_member_nickname_info(club_id, u2).await.unwrap();
    assert_eq!(
        u2_club_nick, club_only_nick,
        "propagate_user_display_name must preserve intentional custom club nicknames"
    );

    // 4. u2 can polish casing of their own club nickname.
    let polished = format!("{} ", club_only_nick.to_lowercase());
    let res = club_repo
        .update_club_nickname(club_id, u2, u2, &polished)
        .await
        .unwrap();
    assert_eq!(
        poker_auth::canonical_player_name_key(&res.nickname),
        poker_auth::canonical_player_name_key(&club_only_nick)
    );

    // 5. u2 cannot set club nickname to u1's global display_name.
    let err = club_repo
        .update_club_nickname(club_id, u2, u2, &base_a)
        .await
        .unwrap_err();
    match err {
        poker_pg::UpdateClubNicknameError::NicknameTaken { suggestions } => {
            assert!(!suggestions.is_empty());
        }
        other => panic!("expected NicknameTaken for global impersonation, got {other:?}"),
    }

    // 6. Manager u3 cannot rename Owner u1, but CAN rename regular Member u2.
    let mgr_err = club_repo
        .update_club_nickname(club_id, u3, u1, &format!("BadRen{tag}").chars().take(18).collect::<String>())
        .await
        .unwrap_err();
    assert!(
        matches!(mgr_err, poker_pg::UpdateClubNicknameError::Club(poker_clubs::ClubError::Unauthorized(_))),
        "manager must not rename owner, got {mgr_err:?}"
    );

    let member_renamed = format!("MemRen{tag}").chars().take(18).collect::<String>();
    let ok = club_repo
        .update_club_nickname(club_id, u3, u2, &member_renamed)
        .await
        .unwrap();
    assert_eq!(ok.nickname, member_renamed);

    // 7. Nickname lock blocks member self-rename, while owner override succeeds.
    sqlx::query("UPDATE club_memberships SET nickname_locked = TRUE WHERE club_id = $1 AND user_id = $2")
        .bind(club_id.0 as i64)
        .bind(u2.0 as i64)
        .execute(&pool)
        .await
        .unwrap();
    let lock_err = club_repo
        .update_club_nickname(club_id, u2, u2, &format!("TryLk{tag}").chars().take(18).collect::<String>())
        .await
        .unwrap_err();
    assert_eq!(lock_err, poker_pg::UpdateClubNicknameError::NicknameLocked);

    let owner_override = format!("OwnOv{tag}").chars().take(18).collect::<String>();
    let ov = club_repo
        .update_club_nickname(club_id, u1, u2, &owner_override)
        .await
        .unwrap();
    assert_eq!(ov.nickname, owner_override);
    assert!(ov.nickname_locked);
}

fn unique_nanpa_phone() -> String {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos()
        % 10_000;
    // Valid +1 NANPA: +1 (415) <2..=9>XX XXXX
    let tail = (nanos as u64 * 1000 + (seq % 1000)) % 10_000_000;
    let first = 2 + ((seq % 8) as u64);
    format!("+1415{first}{:06}", tail % 1_000_000)
}

fn unique_ip_prefix() -> String {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("10.{}.{}.{}", (seq >> 16) & 0xff, (seq >> 8) & 0xff, seq & 0xff)
}

#[tokio::test]
async fn phone_otp_lifecycle_pii_isolation_and_concurrent_single_use() {
    let Some((pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let t0 = now_secs();
    let phone = unique_nanpa_phone();
    let ip = unique_ip_prefix();

    let issued = repo
        .issue_phone_otp_challenge(&phone, &ip, t0)
        .await
        .expect("issue otp");
    assert_eq!(issued.code.len(), 6);
    assert!(issued.code.bytes().all(|b| b.is_ascii_digit()));

    // Verify zero raw phone PII or plaintext OTP is stored in phone_otp_challenges / rate_limits.
    let raw_challenge_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM phone_otp_challenges WHERE phone_hmac = $1 OR challenge_id = $2",
    )
    .bind(&phone)
    .bind(&issued.code)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(raw_challenge_count, 0);

    let raw_limit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM phone_otp_rate_limits WHERE scope_key LIKE '%' || $1 || '%' OR scope_key LIKE '%' || $2 || '%'",
    )
    .bind(&phone)
    .bind(&ip)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(raw_limit_count, 0);

    // Concurrent verify race: 8 tasks race with the valid code; exactly 1 consumes it.
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let r = Arc::clone(&repo);
        let b = Arc::clone(&barrier);
        let p = phone.clone();
        let ip_c = ip.clone();
        let code = issued.code.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            r.verify_and_consume_phone_otp(&p, &ip_c, &code, t0.saturating_add_secs(5))
                .await
        }));
    }
    let mut ok_count = 0usize;
    let mut expired_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(()) => ok_count += 1,
            Err(AuthError::OtpChallengeExpired) => expired_count += 1,
            Err(other) => panic!("unexpected concurrent verify error: {other:?}"),
        }
    }
    assert_eq!(ok_count, 1, "exactly one verify may consume the OTP");
    assert_eq!(expired_count, 7);

    // Single-active-challenge upsert replaces old code; expired challenge returns OtpChallengeExpired.
    let ch2 = repo
        .issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(65))
        .await
        .expect("re-issue after cooldown");
    let ch3 = repo
        .issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(130))
        .await
        .expect("upsert replaces ch2");
    if ch2.code != ch3.code {
        assert_eq!(
            repo.verify_and_consume_phone_otp(&phone, &ip, &ch2.code, t0.saturating_add_secs(135))
                .await
                .unwrap_err(),
            AuthError::InvalidOtpCode
        );
    }
    assert_eq!(
        repo.verify_and_consume_phone_otp(&phone, &ip, &ch3.code, t0.saturating_add_secs(430))
            .await
            .unwrap_err(),
        AuthError::OtpChallengeExpired
    );
}

#[tokio::test]
async fn phone_otp_rate_limits_lockout_and_ip_policies() {
    let Some((_pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let t0 = now_secs();
    let phone = unique_nanpa_phone();
    let ip = unique_ip_prefix();

    // 1. 60s phone cooldown enforced; 3/600s phone cap enforced.
    let _c1 = repo.issue_phone_otp_challenge(&phone, &ip, t0).await.unwrap();
    let cooldown_err = repo
        .issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(30))
        .await
        .unwrap_err();
    assert_eq!(
        cooldown_err,
        AuthError::OtpRateLimited {
            retry_after_secs: 30
        }
    );

    let _c2 = repo
        .issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(60))
        .await
        .unwrap();
    let c3 = repo
        .issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(120))
        .await
        .unwrap();

    // 4th send within 600s fails even after 60s cooldown and from a different IP.
    let cap_err = repo
        .issue_phone_otp_challenge(&phone, &unique_ip_prefix(), t0.saturating_add_secs(180))
        .await
        .unwrap_err();
    assert_eq!(
        cap_err,
        AuthError::OtpRateLimited {
            retry_after_secs: 420
        }
    );

    // 2. 5 failed verifies trigger 900s phone lockout; blocks valid code and new sends.
    for _ in 0..4 {
        assert_eq!(
            repo.verify_and_consume_phone_otp(&phone, &ip, "999999", t0.saturating_add_secs(185))
                .await
                .unwrap_err(),
            AuthError::InvalidOtpCode
        );
    }
    assert_eq!(
        repo.verify_and_consume_phone_otp(&phone, &ip, "999999", t0.saturating_add_secs(190))
            .await
            .unwrap_err(),
        AuthError::OtpLockedOut {
            retry_after_secs: 900
        }
    );
    assert!(matches!(
        repo.verify_and_consume_phone_otp(&phone, &ip, &c3.code, t0.saturating_add_secs(200))
            .await,
        Err(AuthError::OtpLockedOut { .. })
    ));
    assert!(matches!(
        repo.issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(700))
            .await,
        Err(AuthError::OtpLockedOut { .. })
    ));

    // After 900s lockout expires, issuing and verifying succeed again.
    let c4 = repo
        .issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(1091))
        .await
        .expect("unlocked after 900s");
    repo.verify_and_consume_phone_otp(&phone, &ip, &c4.code, t0.saturating_add_secs(1095))
        .await
        .expect("verify succeeds after lockout");

    // 3. Per-IP has NO 60s cooldown and allows 20 sends/600s across distinct phones; 21st blocked.
    let shared_ip = unique_ip_prefix();
    let mut ip_phones = Vec::new();
    for _ in 0..20 {
        let p = unique_nanpa_phone();
        repo.issue_phone_otp_challenge(&p, &shared_ip, t0)
            .await
            .expect("within 20/600s IP send cap without 60s IP cooldown");
        ip_phones.push(p);
    }
    let ip_cap_err = repo
        .issue_phone_otp_challenge(&unique_nanpa_phone(), &shared_ip, t0.saturating_add_secs(1))
        .await
        .unwrap_err();
    assert!(matches!(ip_cap_err, AuthError::OtpRateLimited { .. }));

    // 4. Per-IP has NO 5-fail lockout; 30 failures across 10 phones hits 30/900s IP abuse cap.
    let abuse_ip = unique_ip_prefix();
    for i in 0..10 {
        let p = unique_nanpa_phone();
        let _ = repo
            .issue_phone_otp_challenge(&p, &abuse_ip, t0)
            .await
            .unwrap();
        for j in 0..3 {
            let res = repo
                .verify_and_consume_phone_otp(
                    &p,
                    &abuse_ip,
                    "000000",
                    t0.saturating_add_secs(1 + (i as u64) * 3 + (j as u64)),
                )
                .await
                .unwrap_err();
            if i == 9 && j == 2 {
                assert!(
                    matches!(res, AuthError::OtpLockedOut { .. }),
                    "30th failure on IP must trigger IP abuse lockout, got {res:?}"
                );
            } else {
                assert_eq!(res, AuthError::InvalidOtpCode);
            }
        }
    }
    assert!(matches!(
        repo.issue_phone_otp_challenge(&unique_nanpa_phone(), &abuse_ip, t0.saturating_add_secs(50))
            .await,
        Err(AuthError::OtpLockedOut { .. })
    ));
}

#[tokio::test]
async fn phone_otp_conditional_rollback_preserves_newer_challenges() {
    let Some((_pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let t0 = now_secs();
    let phone = unique_nanpa_phone();
    let ip = unique_ip_prefix();

    // Issue and immediately roll back: last_send_at_secs reverts to NULL, allowing immediate resend.
    let c1 = repo.issue_phone_otp_challenge(&phone, &ip, t0).await.unwrap();
    repo.rollback_phone_otp_challenge(&phone, &ip, &c1.challenge_id, c1.created_at, t0)
        .await
        .unwrap();

    // Old rolled-back challenge is gone.
    assert_eq!(
        repo.verify_and_consume_phone_otp(&phone, &ip, &c1.code, t0.saturating_add_secs(1))
            .await
            .unwrap_err(),
        AuthError::OtpChallengeExpired
    );

    // Immediate resend succeeds because c1 was rolled back.
    let c2 = repo
        .issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(2))
        .await
        .expect("immediate resend after rollback");
    let c3 = repo
        .issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(62))
        .await
        .expect("c3 replaces c2");

    // Conditional rollback of stale c2 must NOT delete c3 or clear c3's cooldown.
    repo.rollback_phone_otp_challenge(&phone, &ip, &c2.challenge_id, c2.created_at, t0.saturating_add_secs(63))
        .await
        .unwrap();

    assert!(matches!(
        repo.issue_phone_otp_challenge(&phone, &ip, t0.saturating_add_secs(70))
            .await,
        Err(AuthError::OtpRateLimited { .. })
    ));
    repo.verify_and_consume_phone_otp(&phone, &ip, &c3.code, t0.saturating_add_secs(75))
        .await
        .expect("c3 remains valid after stale c2 rollback");
}

#[tokio::test]
async fn phone_linking_conflicts_and_delete_erasure_with_tombstone_and_rate_limit_preservation() {
    let Some((pool, repo)) = setup_auth_repo().await else {
        return;
    };
    let t0 = now_secs();
    let phone1 = unique_nanpa_phone();
    let phone2 = unique_nanpa_phone();
    let ip = unique_ip_prefix();

    // Create two social users.
    let (u1, _) = repo
        .upsert_social_binding("google", &unique_sub("ph-link-1"), "LinkOne", None, false, false, t0)
        .await
        .unwrap();
    let (u2, _) = repo
        .upsert_social_binding("apple", &unique_sub("ph-link-2"), "LinkTwo", None, false, false, t0)
        .await
        .unwrap();

    assert_eq!(repo.get_linked_phone_masked(u1).await.unwrap(), None);

    // Link phone1 to u1; idempotent on repeat; 409 for u2 or a second phone on u1.
    repo.link_phone_binding(u1, &phone1, None, None, t0)
        .await
        .expect("link phone1 to u1");
    repo.link_phone_binding(u1, &phone1, None, None, t0)
        .await
        .expect("idempotent re-link");
    let masked = repo.get_linked_phone_masked(u1).await.unwrap().expect("masked");
    assert!(masked.starts_with("+1••••••"));
    assert!(masked.ends_with(&phone1[phone1.len() - 4..]));

    assert_eq!(
        repo.link_phone_binding(u2, &phone1, None, None, t0)
            .await
            .unwrap_err(),
        AuthError::ProviderAlreadyBound
    );
    assert_eq!(
        repo.link_phone_binding(u1, &phone2, None, None, t0)
            .await
            .unwrap_err(),
        AuthError::ProviderAlreadyBound
    );

    // Issue an OTP challenge for phone1 (which creates both challenge and cooldown rate-limit rows),
    // then delete u1's account.
    let ch = repo
        .issue_phone_otp_challenge(&phone1, &ip, t0)
        .await
        .unwrap();
    repo.delete_user_account(u1, None, t0.saturating_add_secs(5))
        .await
        .unwrap();

    // Challenge row is erased on account deletion, while rate limit row is preserved!
    let challenges_left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM phone_otp_challenges WHERE challenge_id = $1",
    )
    .bind(&ch.challenge_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(challenges_left, 0);

    let cooldown_still_active = repo
        .issue_phone_otp_challenge(&phone1, &ip, t0.saturating_add_secs(10))
        .await
        .unwrap_err();
    assert!(
        matches!(cooldown_still_active, AuthError::OtpRateLimited { .. }),
        "delete_user_account must preserve phone_otp_rate_limits, got {cooldown_still_active:?}"
    );

    // Linking previously deleted phone1 to u2 propagates identity_tombstoned = TRUE (SEC-08).
    repo.link_phone_binding(u2, &phone1, None, None, t0.saturating_add_secs(70))
        .await
        .expect("re-link deleted phone to u2");
    assert!(
        repo.is_identity_tombstoned(u2).await.unwrap(),
        "linking a deleted phone must mark target user identity_tombstoned"
    );

    // Deleting u2 and re-registering with phone1 via upsert_user_binding also sets identity_tombstoned.
    repo.delete_user_account(u2, None, t0.saturating_add_secs(75))
        .await
        .unwrap();
    let (u3, is_new) = repo
        .upsert_user_binding(
            "phone_e164",
            &phone1,
            "FreshAlias",
            None,
            None,
            t0.saturating_add_secs(80),
        )
        .await
        .unwrap();
    assert!(is_new);
    assert!(repo.is_identity_tombstoned(u3).await.unwrap());
}
