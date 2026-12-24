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
