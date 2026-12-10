//! Redis-backed distributed table lease coordinator, atomic OTP rate limiter, and active device registry.

use poker_auth::{AuthError, ConnId, TableId as AuthTableId, UserId as AuthUserId};
use poker_core::TableId;
use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Script};

/// Distributed table ownership lease coordinator stored in Redis with monotonic epoch fencing.
#[derive(Clone)]
pub struct RedisLeaseCoordinator {
    conn: ConnectionManager,
    lease_ttl_ms: u64,
}

impl RedisLeaseCoordinator {
    /// Connect to `redis_url` and return a [`RedisLeaseCoordinator`].
    pub async fn connect(redis_url: &str, lease_ttl_ms: u64) -> Result<Self, String> {
        let client =
            redis::Client::open(redis_url).map_err(|e| format!("redis client open: {e}"))?;
        let conn = ConnectionManager::new(client)
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        Ok(Self {
            conn,
            lease_ttl_ms: lease_ttl_ms.max(1_000),
        })
    }

    /// Wrap an existing [`ConnectionManager`].
    pub fn from_manager(conn: ConnectionManager, lease_ttl_ms: u64) -> Self {
        Self {
            conn,
            lease_ttl_ms: lease_ttl_ms.max(1_000),
        }
    }

    fn lease_key(table_id: TableId) -> String {
        format!("poker:lease:{}", table_id.0)
    }

    fn epoch_key(table_id: TableId) -> String {
        format!("poker:lease_epoch:{}", table_id.0)
    }

    /// Acquire or take over an expired table lease, returning the monotonic fencing `epoch`.
    pub async fn acquire_lease(
        &self,
        table_id: TableId,
        node_id: &str,
    ) -> Result<Option<u64>, String> {
        const LUA_ACQUIRE: &str = r#"
            local cur = redis.call('GET', KEYS[1])
            if (not cur) or (cur == ARGV[1]) then
                redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
                local epoch = redis.call('INCR', KEYS[2])
                return epoch
            end
            return 0
        "#;
        let mut conn = self.conn.clone();
        let script = Script::new(LUA_ACQUIRE);
        let epoch: i64 = script
            .key(Self::lease_key(table_id))
            .key(Self::epoch_key(table_id))
            .arg(node_id)
            .arg(self.lease_ttl_ms)
            .invoke_async(&mut conn)
            .await
            .map_err(|e| format!("redis acquire lease: {e}"))?;
        if epoch > 0 {
            Ok(Some(epoch as u64))
        } else {
            Ok(None)
        }
    }

    /// Renew an existing lease only if `node_id` still owns it.
    pub async fn renew_lease(&self, table_id: TableId, node_id: &str) -> Result<bool, String> {
        const LUA_RENEW: &str = r#"
            if redis.call('GET', KEYS[1]) == ARGV[1] then
                redis.call('PEXPIRE', KEYS[1], ARGV[2])
                return 1
            end
            return 0
        "#;
        let mut conn = self.conn.clone();
        let script = Script::new(LUA_RENEW);
        let ok: i64 = script
            .key(Self::lease_key(table_id))
            .arg(node_id)
            .arg(self.lease_ttl_ms)
            .invoke_async(&mut conn)
            .await
            .map_err(|e| format!("redis renew lease: {e}"))?;
        Ok(ok == 1)
    }

    /// Fetch the current owning `node_id` for `table_id`.
    pub async fn current_owner(&self, table_id: TableId) -> Result<Option<String>, String> {
        let mut conn = self.conn.clone();
        conn.get(Self::lease_key(table_id))
            .await
            .map_err(|e| format!("redis get owner: {e}"))
    }

    fn room_code_key(code: &str) -> String {
        format!("poker:room_code:{}", code.trim().to_ascii_uppercase())
    }

    /// Persist a shared 6-character room code -> `table_id` mapping (24h TTL) for cross-node routing.
    pub async fn register_room_code(&self, code: &str, table_id: TableId) -> Result<(), String> {
        let mut conn = self.conn.clone();
        let _: () = conn
            .set_ex(Self::room_code_key(code), table_id.0, 86_400)
            .await
            .map_err(|e| format!("redis set room code: {e}"))?;
        Ok(())
    }

    /// Resolve a shared room code to its `TableId`.
    pub async fn resolve_room_code(&self, code: &str) -> Result<Option<TableId>, String> {
        let mut conn = self.conn.clone();
        let val: Option<u64> = conn
            .get(Self::room_code_key(code))
            .await
            .map_err(|e| format!("redis get room code: {e}"))?;
        Ok(val.map(TableId))
    }
}

/// Atomic Redis sliding-window OTP rate limiter (`3` requests / `10 min`, `5` failed verifies -> `15 min` lockout).
#[derive(Clone)]
pub struct RedisOtpRateLimiter {
    conn: ConnectionManager,
    max_requests: i64,
    window_secs: i64,
    max_failed_attempts: i64,
    lockout_secs: i64,
}

impl RedisOtpRateLimiter {
    /// Wrap an existing [`ConnectionManager`] with PRD default limits.
    pub fn new(conn: ConnectionManager) -> Self {
        Self {
            conn,
            max_requests: 3,
            window_secs: 600,
            max_failed_attempts: 5,
            lockout_secs: 900,
        }
    }

    /// Check and record an OTP send request for `phone` and `ip`.
    pub async fn check_and_record_send(&self, phone: &str, ip: &str) -> Result<(), AuthError> {
        const LUA_INCR_CAP: &str = r#"
            local cnt = redis.call('INCR', KEYS[1])
            if cnt == 1 then
                redis.call('EXPIRE', KEYS[1], ARGV[1])
            end
            if cnt > tonumber(ARGV[2]) then
                return 0
            end
            return 1
        "#;
        let mut conn = self.conn.clone();
        let script = Script::new(LUA_INCR_CAP);

        for key in [
            format!("poker:otp:send:phone:{phone}"),
            format!("poker:otp:send:ip:{ip}"),
        ] {
            let allowed: i64 = script
                .key(key)
                .arg(self.window_secs)
                .arg(self.max_requests)
                .invoke_async(&mut conn)
                .await
                .map_err(|e| AuthError::SmsDeliveryFailed(format!("redis otp rate limit: {e}")))?;
            if allowed == 0 {
                return Err(AuthError::OtpRateLimited {
                    retry_after_secs: self.window_secs as u64,
                });
            }
        }
        Ok(())
    }

    /// Check lockout or increment failed OTP verification attempts.
    pub async fn record_failed_verify(&self, phone: &str) -> Result<(), AuthError> {
        let mut conn = self.conn.clone();
        let lock_key = format!("poker:otp:lock:{phone}");
        let fail_key = format!("poker:otp:fail:{phone}");

        let locked: bool = conn
            .exists(&lock_key)
            .await
            .map_err(|e| AuthError::SmsDeliveryFailed(format!("redis lock check: {e}")))?;
        if locked {
            return Err(AuthError::OtpLockedOut {
                retry_after_secs: self.lockout_secs as u64,
            });
        }

        let fails: i64 = conn
            .incr(&fail_key, 1)
            .await
            .map_err(|e| AuthError::SmsDeliveryFailed(format!("redis fail incr: {e}")))?;
        if fails == 1 {
            let _: bool = conn
                .expire(&fail_key, self.window_secs)
                .await
                .unwrap_or(false);
        }
        if fails >= self.max_failed_attempts {
            let _: () = conn
                .set_ex(&lock_key, 1, self.lockout_secs as u64)
                .await
                .map_err(|e| AuthError::SmsDeliveryFailed(format!("redis set lockout: {e}")))?;
            return Err(AuthError::OtpLockedOut {
                retry_after_secs: self.lockout_secs as u64,
            });
        }
        Ok(())
    }
}

/// Distributed `(user_id, table_id) -> conn_id` registry in Redis for multi-device seat takeover.
#[derive(Clone)]
pub struct RedisDeviceRegistry {
    conn: ConnectionManager,
}

impl RedisDeviceRegistry {
    /// Wrap an existing [`ConnectionManager`].
    pub fn new(conn: ConnectionManager) -> Self {
        Self { conn }
    }

    /// Atomically bind `(user_id, table_id)` to `conn_id`, returning the superseded `ConnId` if any.
    pub async fn register_active_device(
        &self,
        user_id: AuthUserId,
        table_id: AuthTableId,
        conn_id: ConnId,
    ) -> Result<Option<ConnId>, AuthError> {
        const LUA_SWAP_CONN: &str = r#"
            local prev = redis.call('GET', KEYS[1])
            redis.call('SET', KEYS[1], ARGV[1], 'EX', 86400)
            return prev
        "#;
        let mut conn = self.conn.clone();
        let key = format!("poker:device:{}:{}", user_id.0, table_id.0);
        let prev: Option<String> = Script::new(LUA_SWAP_CONN)
            .key(key)
            .arg(conn_id.0.to_string())
            .invoke_async(&mut conn)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("redis swap device: {e}")))?;
        Ok(prev.and_then(|s| s.parse::<u64>().ok()).map(ConnId))
    }
}
