//! `poker-serverd`: Production binary entrypoint for Club Poker regional nodes.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use poker_auth::{SmsProviderPort, SocialAuthVerifierPort};
use poker_billing::InMemoryBillingService;
use poker_history::{InMemoryHistoryStore, RetentionPolicy};
use poker_infra::{
    ApnsFcmPushDispatcher, EnvMasterKeyProvider, JwksOidcVerifier, NatsWalConfig, NatsWalStore,
    ProductionReceiptVerifier, PushConfig, RedisLeaseCoordinator, StubIndiaDltSmsProvider,
    TwilioSmsProvider,
};
use poker_ledger::InMemoryClubLedger;
use poker_pg::{
    connect_and_migrate, PgAuthRepo, PgBillingRepo, PgClubRepo, PgHistoryRepo, PgLedgerRepo,
    PgNotificationRepo, PgPoolConfig, PgRemoteConfigRepo, PgStatsRepo, PgTableRepo, PgWalStore,
};
use poker_server::{
    init_prometheus, init_tracing, now_ms, now_secs, InMemoryNotificationStore, NotificationHub,
    NotificationStore, PgNotificationStore, PgPoolStatsProbe, PokerServer, ProductionExtras,
    ReadinessProbe, RegionDirectory, ServerConfig, ServerServices, TableNotificationEvent,
    TableNotificationHook,
};
use poker_wal::{
    ChaCha20HmacCipher, InMemoryWalStore, KeyId, KmsKeyProvider, WalCipher, WalStore,
};

fn main() {
    let _sentry_guard = init_sentry();

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all().max_blocking_threads(32);
    if let Ok(raw) = std::env::var("POKER_TOKIO_WORKER_THREADS") {
        if let Ok(n) = raw.trim().parse::<usize>() {
            rt_builder.worker_threads(n.clamp(1, 32));
        }
    }
    let rt = rt_builder.build().expect("failed to build Tokio runtime");
    rt.block_on(async_main());
}

fn init_sentry() -> sentry::ClientInitGuard {
    let dsn = std::env::var("SENTRY_DSN")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let environment = std::env::var("SENTRY_ENVIRONMENT")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let dev_login = std::env::var("POKER_ALLOW_DEV_LOGIN")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false);
            if dev_login {
                "sandbox".to_owned()
            } else {
                "production".to_owned()
            }
        });
    sentry::init(sentry::ClientOptions {
        dsn: dsn.and_then(|raw| raw.parse().ok()),
        environment: Some(environment.into()),
        release: sentry::release_name!(),
        traces_sample_rate: 0.0,
        send_default_pii: false,
        before_send: Some(Arc::new(poker_server::scrub_sentry_event)),
        before_breadcrumb: Some(Arc::new(poker_server::scrub_sentry_breadcrumb)),
        ..Default::default()
    })
}

async fn async_main() {
    let config = match ServerConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("fatal configuration error: {e}");
            std::process::exit(2);
        }
    };

    init_tracing(config.json_logs);
    let prometheus = init_prometheus();

    tracing::info!(
        region = %config.region,
        node_id = %config.node_id,
        bind_addr = %config.bind_addr,
        tls_mode = config.tls_mode.as_str(),
        tls = config.tls_enabled(),
        "starting poker-serverd"
    );
    if !config.allow_dev_login
        && !config.allow_insecure_plaintext
        && config.metrics_token.is_none()
    {
        tracing::warn!(
            "POKER_METRICS_TOKEN is unset in non-dev mode; GET /metrics will fail closed (401) until configured"
        );
    }

    let (services, mut extras) = match build_production_services(&config).await {
        Ok(pair) => pair,
        Err(e) => {
            tracing::error!(error = %e, "failed to initialize backing infrastructure");
            std::process::exit(1);
        }
    };
    extras.prometheus = Some(prometheus);
    if let Some(llm) = &services.quick_seat_llm {
        tracing::info!(model = %llm.model(), "quick seat organic llm chat enabled");
    } else {
        tracing::info!("quick seat organic llm chat disabled (GEMINI_API_KEY not set)");
    }

    let pg_tables_for_restore = extras.pg_tables.clone();
    let pg_tournaments_for_restore = extras.pg_tournaments.clone();
    let pg_club_for_restore = extras.pg_club.clone();
    let pg_remote_config_for_restore = extras.pg_remote_config.clone();
    let notification_hub_for_restore = extras.notification_hub.clone();
    let club_schedule_service_for_loop = extras.club_schedule_service.clone();
    let config_for_tournaments = Arc::new(config.clone());
    let grace_secs = config.shutdown_grace_secs;
    let (handle, mut runner) = match PokerServer::prepare_production(config, services, extras) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::error!(error = %e, "failed to prepare PokerServer");
            std::process::exit(1);
        }
    };

    if let Some(pg_tables) = pg_tables_for_restore {
        match pg_tables.list_tables().await {
            Ok(records) => {
                let mut restored = 0usize;
                for rec in records {
                    let tid = rec.table_id.0;
                    let mut last_err = None;
                    for attempt in 1..=3 {
                        match handle.restore_persisted_table(rec.clone()) {
                            Ok(()) => {
                                restored += 1;
                                last_err = None;
                                break;
                            }
                            Err(e) => {
                                tracing::warn!(
                                    table_id = tid,
                                    attempt,
                                    error = %e,
                                    "retrying persisted table restore"
                                );
                                last_err = Some(e);
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                        }
                    }
                    if let Some(e) = last_err {
                        tracing::error!(
                            table_id = tid,
                            error = %e,
                            "failed to restore persisted active table after retries; aborting boot"
                        );
                        std::process::exit(1);
                    }
                }
                if restored > 0 {
                    tracing::info!(restored, "restored persisted active tables from PostgreSQL");
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to load persisted active tables; aborting boot");
                std::process::exit(1);
            }
        }
    }

    if let Some(pg_tournaments) = pg_tournaments_for_restore {
        let rc = Arc::new(poker_server::remote_config::RemoteConfigService::new(
            pg_remote_config_for_restore,
        ));
        let cached_rc = rc.get_cached(&config_for_tournaments).await;
        poker_server::telemetry::tag_sentry_remote_config_bytes(&cached_rc.json_bytes);
        let hub = notification_hub_for_restore
            .clone()
            .unwrap_or_else(|| Arc::new(NotificationHub::in_memory()));
        let tm = Arc::new(poker_server::TournamentManager::new(
            handle.clone(),
            config_for_tournaments,
            rc,
            hub,
            Some(pg_tournaments),
            pg_club_for_restore,
        ));
        match tm.recover_from_pg().await {
            Ok(count) if count > 0 => {
                tracing::info!(count, "recovered active club tournaments from PostgreSQL");
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "failed to recover active club tournaments");
            }
        }
        runner.set_tournament_manager(tm);
    }

    let handle = match runner.spawn() {
        Ok(h) => h,
        Err(e) => {
            tracing::error!(error = %e, "failed to bind PokerServer listener");
            std::process::exit(1);
        }
    };

    tracing::info!(http = %handle.http_url(), ws = %handle.ws_url(), "poker-serverd listening");

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let watchdog_path = if std::env::var("POKER_PG_MIN_CONNECTIONS")
        .ok()
        .as_deref()
        .map(str::trim)
        == Some("0")
    {
        "/healthz"
    } else {
        "/readyz"
    };
    let _watchdog = spawn_health_watchdog(
        &handle.http_url(),
        watchdog_path,
        Arc::clone(&shutdown_flag),
    );

    if let (Some(club_schedules), Some(notify_hub)) = (
        club_schedule_service_for_loop,
        notification_hub_for_restore,
    ) {
        let stop = Arc::clone(&shutdown_flag);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let (reminders, rolled) = club_schedules
                    .run_reminder_and_rollover_tick(&notify_hub, now_ms() as i64)
                    .await;
                if reminders > 0 || rolled > 0 {
                    tracing::info!(reminders, rolled, "club game schedule tick completed");
                }
            }
        });
    }

    wait_for_shutdown_signal().await;
    shutdown_flag.store(true, Ordering::Release);
    tracing::info!(grace_secs, "shutdown signal received; draining tables");
    handle
        .shutdown_gracefully(Duration::from_secs(grace_secs))
        .await;
    tracing::info!("poker-serverd shutdown complete");
}

async fn build_production_services(
    config: &ServerConfig,
) -> Result<(ServerServices, ProductionExtras), String> {
    let directory = Arc::new(RegionDirectory::default());
    directory.register_node(&config.node_id, &config.region, now_ms());

    let wal_cipher: Option<Arc<dyn WalCipher>> = if let Some(ring) = &config.wal_keyring_hex {
        let kms = EnvMasterKeyProvider::from_keyring_str(ring)
            .map_err(|e| format!("WAL keyring: {e}"))?;
        let (active_id, _) = kms
            .active_key()
            .map_err(|e| format!("WAL keyring active key: {e}"))?;
        tracing::info!(
            active_key_id = active_id.0,
            "WAL encryption enabled from keyring (ChaCha20-HMAC-SHA256)"
        );
        Some(Arc::new(ChaCha20HmacCipher::new(kms)) as Arc<dyn WalCipher>)
    } else if let Some(hex) = &config.wal_master_key_hex {
        let kms = EnvMasterKeyProvider::from_hex(KeyId(config.wal_key_id), hex)
            .map_err(|e| format!("WAL master key: {e}"))?;
        tracing::info!(
            key_id = config.wal_key_id,
            "WAL encryption enabled (ChaCha20-HMAC-SHA256)"
        );
        Some(Arc::new(ChaCha20HmacCipher::new(kms)) as Arc<dyn WalCipher>)
    } else {
        config.require_wal_key_in_non_dev()?;
        tracing::warn!("WAL encryption disabled (POKER_WAL_MASTER_KEY_HEX not set)");
        None
    };

    let nats_wal_opt: Option<Arc<dyn WalStore>> = match &config.nats_url {
        Some(nats_url) => {
            let nats_wal = NatsWalStore::connect(nats_url, NatsWalConfig::default())
                .await
                .map_err(|e| format!("NATS JetStream WAL connect failed: {e:?}"))?
                .with_cipher_opt(wal_cipher.clone());
            Some(Arc::new(nats_wal))
        }
        None => None,
    };

    let redis_leases = if let Some(redis_url) = &config.redis_url {
        let coord = RedisLeaseCoordinator::connect(redis_url, 15_000)
            .await
            .map_err(|e| format!("Redis coordinator connect failed: {e}"))?;
        tracing::info!("connected Redis distributed lease coordinator");
        Some(Arc::new(coord))
    } else {
        None
    };

    let verifier = Arc::new(ProductionReceiptVerifier::new(
        config.receipt_verifier_config(),
    ));
    let social_verifier: Arc<dyn SocialAuthVerifierPort> =
        Arc::new(JwksOidcVerifier::new(config.oidc_verifier_config()));
    let sms_provider: Option<Arc<dyn SmsProviderPort>> =
        if let Some(twilio_cfg) = config.twilio_sms_config() {
            tracing::info!(
                from_number = ?twilio_cfg.from_number,
                messaging_service_sid = ?twilio_cfg.messaging_service_sid,
                india_dlt_enabled = config.india_dlt_config().is_some(),
                "Twilio SMS OTP provider enabled"
            );
            Some(Arc::new(TwilioSmsProvider::new(twilio_cfg)))
        } else if config.allow_dev_login && config.allow_dev_sms_stub {
            tracing::warn!(
                "Dev SMS stub provider enabled (POKER_ALLOW_DEV_SMS_STUB=true); OTP delivery is stubbed"
            );
            Some(Arc::new(StubIndiaDltSmsProvider))
        } else {
            None
        };

    if let Some(db_url) = &config.database_url {
        let pg_cfg = PgPoolConfig::from_env_with_url(db_url);
        let pool = connect_and_migrate(&pg_cfg)
            .await
            .map_err(|e| format!("PostgreSQL connect/migrate failed: {e}"))?;

        let wal: Arc<dyn WalStore> = match nats_wal_opt {
            Some(w) => w,
            None => {
                tracing::info!("using PostgreSQL-backed durable WAL store");
                Arc::new(PgWalStore::new(pool.clone()).with_cipher_opt(wal_cipher.clone()))
            }
        };

        let jwt_cfg = config.jwt_config();
        let pg_auth = {
            let repo = PgAuthRepo::new(pool.clone(), jwt_cfg);
            let repo = if let Some(secret) = &config.tombstone_hmac_key {
                repo.with_tombstone_hmac_key(PgAuthRepo::derive_tombstone_key(secret))
            } else {
                repo
            };
            let repo = if let Some(secret) = &config.otp_hmac_key {
                repo.with_otp_hmac_key(PgAuthRepo::derive_otp_key(secret))
            } else {
                repo
            };
            Arc::new(repo)
        };
        let pg_club = Arc::new(PgClubRepo::new(pool.clone(), pg_auth.clone()));
        let pg_tables = Arc::new(PgTableRepo::new(pool.clone()));
        let pg_ledger = Arc::new(PgLedgerRepo::new(pool.clone()));
        let pg_billing = Arc::new(PgBillingRepo::new(pool.clone(), Arc::clone(&verifier) as _));
        let pg_stats = Arc::new(PgStatsRepo::new(pool.clone()));
        let pg_history = Arc::new(PgHistoryRepo::with_stats(
            pool.clone(),
            RetentionPolicy::default(),
            Arc::clone(&pg_stats),
        ));
        let backfill_stats = Arc::clone(&pg_stats);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let mut total = 0usize;
            loop {
                match backfill_stats.backfill_unprocessed_hands(200).await {
                    Ok(0) => {
                        if total > 0 {
                            tracing::info!(total, "completed player stats backfill");
                        }
                        break;
                    }
                    Ok(n) => {
                        total += n;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "player stats backfill paused after error");
                        break;
                    }
                }
            }
        });
        let retention_repo = Arc::clone(&pg_history);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let mut interval = tokio::time::interval(Duration::from_secs(21_600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if let Ok(deleted) = retention_repo.run_retention_cleanup(now_ms()).await {
                    if deleted > 0 {
                        tracing::info!(deleted, "ran periodic hand history retention cleanup");
                    }
                }
            }
        });
        let qs_ttl_repo = Arc::clone(&pg_tables);
        let qs_ttl_ms: u64 = std::env::var("QUICK_SEAT_DB_TTL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|s| s.max(60))
            .unwrap_or(21_600)
            .saturating_mul(1_000);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(90)).await;
            let mut interval = tokio::time::interval(Duration::from_secs(900));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let cur = now_ms();
                let term_cutoff = cur.saturating_sub(qs_ttl_ms);
                let active_orphan_cutoff = cur.saturating_sub(qs_ttl_ms.max(86_400_000));
                match qs_ttl_repo
                    .purge_expired_quick_seat_data(term_cutoff, active_orphan_cutoff)
                    .await
                {
                    Ok(deleted) if deleted > 0 => {
                        tracing::info!(deleted, "purged expired quick seat tables from database");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(error = %err, "quick seat TTL purge failed");
                    }
                }
            }
        });
        let pg_notifications = Arc::new(PgNotificationRepo::new(pool.clone()));
        let push_dispatcher = Arc::new(ApnsFcmPushDispatcher::new(PushConfig::from_env()));
        let notification_hub = Arc::new(NotificationHub::new(
            Arc::new(PgNotificationStore::new(pg_notifications)) as Arc<dyn NotificationStore>,
            push_dispatcher,
        ));
        let notify_hub_for_actor = Arc::clone(&notification_hub);
        let pg_club_for_notify = Arc::clone(&pg_club);
        let notify_hook: TableNotificationHook = Arc::new(move |ev: TableNotificationEvent| {
            let hub = Arc::clone(&notify_hub_for_actor);
            let pg_club = Arc::clone(&pg_club_for_notify);
            tokio::spawn(async move {
                let mut recipients = ev.recipient_user_ids;
                if ev.kind == "TABLE_RESUMED" {
                    if let Some(cid) = ev.club_id {
                        if let Ok(members) = pg_club
                            .list_active_member_ids(poker_auth::ClubId(cid))
                            .await
                        {
                            recipients.extend(members.into_iter().map(|u| u.0));
                        }
                    }
                } else if ev.kind == "TABLE_BUYIN_REQUEST" {
                    if let Some(cid) = ev.club_id {
                        if let Ok(admins) =
                            pg_club.list_club_admin_ids(poker_auth::ClubId(cid)).await
                        {
                            recipients.extend(admins.into_iter().map(|u| u.0));
                        }
                    }
                }
                if ev.kind == "TABLE_BUYIN_DECISION" {
                    if let Some(tid) = ev.table_id {
                        let label = if ev.title.ends_with("Approved") {
                            "Approved"
                        } else {
                            "Rejected"
                        };
                        let _ = hub
                            .resolve_by_table(
                                tid,
                                &["TABLE_BUYIN_REQUEST"],
                                None,
                                label,
                                now_secs() as i64,
                            )
                            .await;
                        if ev.title.starts_with("Buy-In Approved") {
                            if let Some(&seated_uid) = recipients.first() {
                                let _ = hub
                                    .resolve_by_table(
                                        tid,
                                        &["CLUB_TABLE_STARTED"],
                                        Some(seated_uid),
                                        "Seated",
                                        now_secs() as i64,
                                    )
                                    .await;
                            }
                        }
                    }
                }
                if let Some(excluded) = ev.exclude_user_id {
                    recipients.retain(|&uid| uid != excluded);
                }
                hub.notify_users(
                    recipients,
                    &ev.kind,
                    ev.club_id,
                    ev.table_id,
                    ev.title,
                    ev.body,
                    serde_json::json!({}),
                )
                .await;
            });
        });

        let mut services = ServerServices::from_ports(
            pg_auth.clone(),
            pg_club.clone(),
            pg_ledger.clone(),
            Some(pg_ledger.clone()),
            pg_billing,
            wal,
            pg_history.clone(),
            pg_history,
            directory,
            config.region.clone(),
            config.node_id.clone(),
        );
        services.wal_cipher = wal_cipher;
        services.on_notify = Some(notify_hook);

        if let Ok(saved_avatars) = pg_auth.list_user_avatars().await {
            if let Ok(mut map) = services.avatars.write() {
                for (uid, avatar) in saved_avatars {
                    map.insert(poker_core::UserId(uid.0), avatar);
                }
            }
        }

        let readiness_pool = pool.clone();
        let readiness: ReadinessProbe = Arc::new(move || {
            let p = readiness_pool.clone();
            Box::pin(async move { p.acquire().await.is_ok() })
        });
        let pool_for_metrics = pool.clone();
        let max_pg_conns = pg_cfg.max_connections;
        let pg_pool_stats: PgPoolStatsProbe = Arc::new(move || {
            (
                pool_for_metrics.size(),
                pool_for_metrics.num_idle(),
                max_pg_conns,
            )
        });

        let pg_remote_config = Arc::new(PgRemoteConfigRepo::new(pool.clone()));
        let pg_tournaments = Arc::new(poker_pg::PgTournamentRepo::new(pool.clone()));
        let pg_club_schedules = Arc::new(poker_pg::PgClubScheduleRepo::new(pool.clone()));
        let club_schedule_service = Arc::new(poker_server::club_schedules::ClubScheduleService::new(
            Some(Arc::clone(&pg_club_schedules)),
        ));
        let extras = ProductionExtras {
            prometheus: None,
            pg_auth: Some(pg_auth),
            pg_club: Some(pg_club),
            pg_tables: Some(pg_tables),
            pg_ledger: Some(pg_ledger),
            pg_remote_config: Some(pg_remote_config),
            pg_tournaments: Some(pg_tournaments),
            tournament_manager: None,
            pg_stats: Some(pg_stats),
            pg_club_schedules: Some(pg_club_schedules),
            club_schedule_service: Some(club_schedule_service),
            stats_service: None,
            readiness_probe: Some(readiness),
            pg_pool_stats: Some(pg_pool_stats),
            redis_leases,
            receipt_verifier: Some(verifier),
            social_verifier: Some(social_verifier),
            sms_provider,
            notification_hub: Some(notification_hub),
        };
        Ok((services, extras))
    } else {
        let wal: Arc<dyn WalStore> =
            nats_wal_opt.unwrap_or_else(|| Arc::new(InMemoryWalStore::new()));
        let (mut services, _, _, _, _, _, _) = ServerServices::in_memory();
        let notification_hub = Arc::new(NotificationHub::new(
            Arc::new(InMemoryNotificationStore::default()),
            Arc::new(ApnsFcmPushDispatcher::new(PushConfig::from_env())),
        ));
        let notify_hub_for_actor = Arc::clone(&notification_hub);
        services.on_notify = Some(Arc::new(move |ev: TableNotificationEvent| {
            let hub = Arc::clone(&notify_hub_for_actor);
            tokio::spawn(async move {
                let mut recipients = ev.recipient_user_ids;
                if ev.kind == "TABLE_BUYIN_DECISION" {
                    if let Some(tid) = ev.table_id {
                        let label = if ev.title.ends_with("Approved") {
                            "Approved"
                        } else {
                            "Rejected"
                        };
                        let _ = hub
                            .resolve_by_table(
                                tid,
                                &["TABLE_BUYIN_REQUEST"],
                                None,
                                label,
                                now_secs() as i64,
                            )
                            .await;
                        if ev.title.starts_with("Buy-In Approved") {
                            if let Some(&seated_uid) = recipients.first() {
                                let _ = hub
                                    .resolve_by_table(
                                        tid,
                                        &["CLUB_TABLE_STARTED"],
                                        Some(seated_uid),
                                        "Seated",
                                        now_secs() as i64,
                                    )
                                    .await;
                            }
                        }
                    }
                }
                if let Some(excluded) = ev.exclude_user_id {
                    recipients.retain(|&uid| uid != excluded);
                }
                hub.notify_users(
                    recipients,
                    &ev.kind,
                    ev.club_id,
                    ev.table_id,
                    ev.title,
                    ev.body,
                    serde_json::json!({}),
                )
                .await;
            });
        }));
        services.wal = poker_server::SharedWalStore(wal);
        services.wal_cipher = wal_cipher;
        services.billing = Arc::new(InMemoryBillingService::with_verifier(
            Arc::clone(&verifier) as _
        ));
        services.default_region = config.region.clone();
        services.primary_node_id = config.node_id.clone();
        services
            .directory
            .register_node(&config.node_id, &config.region, now_ms());
        // If PostgreSQL is omitted (local smoke mode), fall back to InMemory services with WAL override.
        let _unused = (
            std::any::type_name::<InMemoryBillingService>(),
            std::any::type_name::<InMemoryClubLedger>(),
            std::any::type_name::<InMemoryHistoryStore>(),
        );
        let extras = ProductionExtras {
            redis_leases,
            receipt_verifier: Some(verifier),
            social_verifier: Some(social_verifier),
            sms_provider,
            notification_hub: Some(notification_hub),
            ..ProductionExtras::default()
        };
        Ok((services, extras))
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

const WATCHDOG_GRACE_SECS: u64 = 30;
const WATCHDOG_INTERVAL_SECS: u64 = 15;
const WATCHDOG_TIMEOUT_SECS: u64 = 3;
const WATCHDOG_MAX_FAILURES: u32 = 8;

fn parse_loopback_target(http_url: &str) -> Option<SocketAddr> {
    let rest = http_url.strip_prefix("http://")?;
    let host_port = rest.split('/').next()?;
    let addr: SocketAddr = host_port.parse().ok()?;
    let ip = if addr.ip().is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        addr.ip()
    };
    Some(SocketAddr::new(ip, addr.port()))
}

fn probe_local_http(addr: SocketAddr, path: &str, timeout: Duration) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let status_line = std::str::from_utf8(&buf[..n]).unwrap_or("");
    status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")
}

fn evaluate_probe(consecutive_failures: &mut u32, max_failures: u32, ok: bool) -> bool {
    if ok {
        *consecutive_failures = 0;
        false
    } else {
        *consecutive_failures = consecutive_failures.saturating_add(1);
        *consecutive_failures >= max_failures
    }
}

fn spawn_health_watchdog(
    http_url: &str,
    path: &'static str,
    shutdown_flag: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let addr = parse_loopback_target(http_url)?;
    std::thread::Builder::new()
        .name("health-watchdog".to_owned())
        .spawn(move || {
            for _ in 0..WATCHDOG_GRACE_SECS {
                if shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            let mut consecutive_failures = 0u32;
            let timeout = Duration::from_secs(WATCHDOG_TIMEOUT_SECS);
            loop {
                if shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                let ok = probe_local_http(addr, path, timeout);
                if evaluate_probe(&mut consecutive_failures, WATCHDOG_MAX_FAILURES, ok) {
                    if shutdown_flag.load(Ordering::Acquire) {
                        return;
                    }
                    tracing::error!(
                        %addr,
                        path,
                        consecutive_failures,
                        "health watchdog detected sustained failure; exiting for Fly restart"
                    );
                    if let Some(client) = sentry::Hub::current().client() {
                        client.flush(Some(Duration::from_secs(2)));
                    }
                    std::process::exit(1);
                } else if !ok {
                    tracing::warn!(
                        %addr,
                        path,
                        consecutive_failures,
                        max_failures = WATCHDOG_MAX_FAILURES,
                        "health watchdog probe failed"
                    );
                }
                for _ in 0..WATCHDOG_INTERVAL_SECS {
                    if shutdown_flag.load(Ordering::Acquire) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parse_loopback_target_maps_unspecified_and_skips_https() {
        assert_eq!(
            parse_loopback_target("http://0.0.0.0:8443"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443))
        );
        assert_eq!(parse_loopback_target("https://0.0.0.0:8443"), None);
    }

    #[test]
    fn evaluate_probe_resets_on_success_and_triggers_at_threshold() {
        let mut failures = 0;
        for _ in 0..7 {
            assert!(!evaluate_probe(&mut failures, 8, false));
        }
        assert_eq!(failures, 7);
        assert!(!evaluate_probe(&mut failures, 8, true));
        assert_eq!(failures, 0);
        for _ in 0..7 {
            assert!(!evaluate_probe(&mut failures, 8, false));
        }
        assert!(evaluate_probe(&mut failures, 8, false));
    }

    #[test]
    fn probe_local_http_checks_200_status() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            for status in ["200 OK", "503 Service Unavailable"] {
                let (mut sock, _) = listener.accept().expect("accept");
                let mut req = [0u8; 256];
                let _ = sock.read(&mut req);
                let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                sock.write_all(resp.as_bytes()).expect("write");
            }
        });

        assert!(probe_local_http(addr, "/readyz", Duration::from_secs(2)));
        assert!(!probe_local_http(addr, "/readyz", Duration::from_secs(2)));
        server.join().expect("join");
    }
}
