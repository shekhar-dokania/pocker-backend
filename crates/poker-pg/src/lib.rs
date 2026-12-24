//! Durable PostgreSQL (`sqlx`) repository implementations for Modules 05–09.
//!
//! Implements [`poker_auth::AuthPort`], [`poker_clubs::ClubPort`],
//! [`poker_ledger::LedgerPort`], [`poker_ledger::LedgerExportPort`],
//! [`poker_billing::BillingPort`], [`poker_history::HistorySink`], and
//! [`poker_history::HistoryQueryPort`] with ACID transactions and idempotent
//! unique constraints.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth_repo;
pub mod billing_repo;
pub mod club_repo;
pub mod club_schedules;
pub mod codec;
pub mod history_repo;
pub mod ledger_repo;
pub mod notification_repo;
pub mod pool;
pub mod remote_config_repo;
pub mod stats_repo;
pub mod table_repo;
pub mod tournament_repo;
pub mod wal_repo;

pub use auth_repo::PgAuthRepo;
pub use billing_repo::PgBillingRepo;
pub use club_repo::{
    ClubInvitePreview, ClubInviteSummary, ClubMemberEntry, ClubSettingsView, PgClubRepo,
    UpdateClubNicknameError, UpdateClubSettingsPatch, UpdatedClubNickname, UserClubSummary,
};
pub use club_schedules::{
    format_timestamp_in_tz, format_utc_offset_label, short_tz_label_for_offset,
    validate_iana_timezone, ClubGameScheduleRow, ClubGameScheduleView, CreateClubScheduleParams,
    PgClubScheduleRepo, UpdateClubScheduleParams, UpdatedScheduleResult,
};
pub use history_repo::PgHistoryRepo;
pub use ledger_repo::{
    ClubCycleTableEntry, ClubLeaderboardRow, ClubLeaderboardSummary, ClubLedgerCycleSummary,
    LeaderboardWindow, PgLedgerRepo,
};
pub use notification_repo::{
    is_action_required_kind, is_ephemeral_fyi_kind, DeviceTokenRecord, NewNotification,
    NotificationPreferences, NotificationRecord, PgNotificationRepo, EPHEMERAL_FYI_BADGE_TTL_SECS,
    EPHEMERAL_FYI_KINDS,
};
pub use pool::{connect_and_migrate, run_migrations, PgPoolConfig};
pub use remote_config_repo::PgRemoteConfigRepo;
pub use stats_repo::{
    PgStatsRepo, PlayerBucketRow, PlayerNoteRecord, RedeemCreditPassOutcome,
    StatsEntitlementRecord, StatsRepoError, TournamentCareerSummary,
    MAX_SHOWDOWN_SAMPLES_PER_USER_CLUB,
};
pub use table_repo::{
    ClubTableStatsRow, PersistedTableRecord, PgTableRepo, TableLedgerSessionRecord,
};
pub use tournament_repo::{
    PersistedTournament, PersistedTournamentEntry, PersistedTournamentEvent,
    PersistedTournamentTable, PgTournamentRepo,
};
pub use wal_repo::PgWalStore;
