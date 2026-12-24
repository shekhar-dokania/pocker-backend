//! `SEC-27` Phase 1 table-level anti-collusion presence tracker.
//!
//! Tracks active WebSocket players per table using privacy-preserving network prefixes
//! (IPv4 `/24`, IPv6 `/64`, with IPv4-mapped IPv6 unwrapped to IPv4 `/24`) and SHA-256
//! digests of validated `X-Device-Id` headers salted with a per-process CSPRNG secret.
//! Raw IP addresses and raw device IDs are never stored or logged.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};

/// Default maximum number of concurrent tables tracked in memory.
pub const DEFAULT_MAX_TRACKED_TABLES: usize = 4096;

/// Minimum length accepted for an `X-Device-Id` header.
pub const MIN_DEVICE_ID_LEN: usize = 16;

/// Maximum length accepted for an `X-Device-Id` header.
pub const MAX_DEVICE_ID_LEN: usize = 64;

/// Prometheus signal label for multiple distinct users sharing a subnet prefix at a table.
pub const SIGNAL_SAME_SUBNET: &str = "same_subnet";

/// Prometheus signal label for multiple distinct users sharing a hashed device ID at a table.
pub const SIGNAL_SAME_DEVICE: &str = "same_device";

/// Coarse subnet prefix used for anti-collusion grouping without retaining raw IP addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubnetPrefix {
    /// IPv4 `/24` prefix (`a.b.c.0/24`).
    V4([u8; 3]),
    /// IPv6 `/64` prefix (`s0:s1:s2:s3::/64`).
    V6([u16; 4]),
}

/// Normalize an IP address to its anti-collusion subnet prefix.
///
/// - IPv4 addresses are masked to `/24`.
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are unwrapped to IPv4 `/24`.
/// - Native IPv6 addresses are masked to `/64`.
#[must_use]
pub fn normalize_subnet(ip: IpAddr) -> SubnetPrefix {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            SubnetPrefix::V4([octets[0], octets[1], octets[2]])
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                let octets = mapped.octets();
                SubnetPrefix::V4([octets[0], octets[1], octets[2]])
            } else {
                let segs = v6.segments();
                SubnetPrefix::V6([segs[0], segs[1], segs[2], segs[3]])
            }
        }
    }
}

/// Validate an optional `X-Device-Id` header value.
///
/// Accepts `16..=64` ASCII hexadecimal or hyphen (`-`) characters after trimming whitespace.
/// Malformed, empty, too-short, or too-long values are rejected cleanly as `None`.
#[must_use]
pub fn validate_device_id(raw: Option<&str>) -> Option<&str> {
    let trimmed = raw?.trim();
    let len = trimmed.len();
    if !(MIN_DEVICE_ID_LEN..=MAX_DEVICE_ID_LEN).contains(&len) {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        Some(trimmed)
    } else {
        None
    }
}

/// Per-process salted SHA-256 hasher for validated `X-Device-Id` values.
#[derive(Debug, Clone)]
pub struct DeviceIdHasher {
    salt: [u8; 32],
}

impl Default for DeviceIdHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceIdHasher {
    /// Construct a new hasher with a fresh 256-bit OS CSPRNG salt.
    #[must_use]
    pub fn new() -> Self {
        let mut salt = [0u8; 32];
        let rng = SystemRandom::new();
        if rng.fill(&mut salt).is_err() {
            // Fallback should never occur on supported OSes, but avoid panicking.
            salt = [0xA5; 32];
        }
        Self { salt }
    }

    /// Construct a hasher with an explicit salt (primarily for deterministic unit tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_salt(salt: [u8; 32]) -> Self {
        Self { salt }
    }

    /// Validate and hash a raw `X-Device-Id` header into a 32-byte salted SHA-256 digest.
    #[must_use]
    pub fn hash_device_id(&self, raw: Option<&str>) -> Option<[u8; 32]> {
        let valid = validate_device_id(raw)?;
        let normalized = valid.to_ascii_lowercase();
        let mut buf = Vec::with_capacity(self.salt.len() + 1 + normalized.len());
        buf.extend_from_slice(&self.salt);
        buf.push(b':');
        buf.extend_from_slice(normalized.as_bytes());
        let d = digest(&SHA256, &buf);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        Some(out)
    }
}

/// Structured anti-collusion alert produced when distinct users share a signal at a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollusionAlert {
    /// Table identifier where the overlap occurred.
    pub table_id: u64,
    /// Bounded signal identifier (`"same_subnet"` or `"same_device"`).
    pub signal: &'static str,
    /// Number of distinct `user_id`s sharing the signal at this table.
    pub distinct_users: usize,
}

struct PresenceEntry {
    user_id: u64,
    subnet: SubnetPrefix,
    device_hash: Option<[u8; 32]>,
}

struct TrackerInner {
    device_hasher: DeviceIdHasher,
    max_tables: usize,
    tables: Mutex<HashMap<u64, HashMap<u64, PresenceEntry>>>,
}

/// Bounded in-memory tracker detecting potential multi-accounting/collusion per table.
///
/// Uses a `std::sync::Mutex` that is never held across `.await`.
#[derive(Clone)]
pub struct TableCollusionTracker {
    inner: Arc<TrackerInner>,
}

impl Default for TableCollusionTracker {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TRACKED_TABLES)
    }
}

impl TableCollusionTracker {
    /// Create a tracker bounded to at most `max_tables` concurrently tracked tables.
    #[must_use]
    pub fn new(max_tables: usize) -> Self {
        Self {
            inner: Arc::new(TrackerInner {
                device_hasher: DeviceIdHasher::new(),
                max_tables,
                tables: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Hash an optional raw `X-Device-Id` value using this tracker's per-process salt.
    #[must_use]
    pub fn hash_device_id(&self, raw: Option<&str>) -> Option<[u8; 32]> {
        self.inner.device_hasher.hash_device_id(raw)
    }

    /// Register a WebSocket connection at `table_id`, emit structured `WARN` logs and
    /// Prometheus counters for any detected overlap, and return an RAII cleanup guard.
    #[must_use]
    pub fn register(
        &self,
        table_id: u64,
        conn_id: u64,
        user_id: u64,
        ip: IpAddr,
        raw_device_id: Option<&str>,
    ) -> TablePresenceGuard {
        let (guard, alerts) =
            self.register_with_alerts(table_id, conn_id, user_id, ip, raw_device_id);
        for alert in alerts {
            tracing::warn!(
                table_id = alert.table_id,
                signal = alert.signal,
                distinct_users = alert.distinct_users,
                "anti-collusion signal detected"
            );
            crate::telemetry::inc_anti_collusion_signal(alert.signal);
        }
        guard
    }

    /// Register a WebSocket connection at `table_id` and return both the RAII cleanup guard
    /// and any triggered [`CollusionAlert`]s without holding the mutex after return.
    #[must_use]
    pub fn register_with_alerts(
        &self,
        table_id: u64,
        conn_id: u64,
        user_id: u64,
        ip: IpAddr,
        raw_device_id: Option<&str>,
    ) -> (TablePresenceGuard, Vec<CollusionAlert>) {
        let subnet = normalize_subnet(ip);
        let device_hash = self.inner.device_hasher.hash_device_id(raw_device_id);

        let mut alerts = Vec::new();
        let active = {
            let mut tables = self
                .inner
                .tables
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !tables.contains_key(&table_id) && tables.len() >= self.inner.max_tables {
                false
            } else {
                let table = tables.entry(table_id).or_default();
                table.insert(
                    conn_id,
                    PresenceEntry {
                        user_id,
                        subnet,
                        device_hash,
                    },
                );

                let mut subnet_users = HashSet::new();
                let mut device_users = HashSet::new();
                for entry in table.values() {
                    if entry.subnet == subnet {
                        subnet_users.insert(entry.user_id);
                    }
                    if let Some(dh) = device_hash {
                        if entry.device_hash == Some(dh) {
                            device_users.insert(entry.user_id);
                        }
                    }
                }

                if subnet_users.len() >= 2 {
                    alerts.push(CollusionAlert {
                        table_id,
                        signal: SIGNAL_SAME_SUBNET,
                        distinct_users: subnet_users.len(),
                    });
                }
                if device_users.len() >= 2 {
                    alerts.push(CollusionAlert {
                        table_id,
                        signal: SIGNAL_SAME_DEVICE,
                        distinct_users: device_users.len(),
                    });
                }
                true
            }
        };

        let guard = TablePresenceGuard {
            inner: Arc::clone(&self.inner),
            table_id,
            conn_id,
            active,
        };
        (guard, alerts)
    }

    /// Number of tables currently tracked in memory.
    #[must_use]
    pub fn active_table_count(&self) -> usize {
        self.inner
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Number of active tracked connections at `table_id`.
    #[must_use]
    pub fn connection_count(&self, table_id: u64) -> usize {
        self.inner
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&table_id)
            .map_or(0, HashMap::len)
    }
}

/// RAII guard removing a WebSocket connection's presence entry when dropped.
pub struct TablePresenceGuard {
    inner: Arc<TrackerInner>,
    table_id: u64,
    conn_id: u64,
    active: bool,
}

impl Drop for TablePresenceGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut tables = self
            .inner
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(table) = tables.get_mut(&self.table_id) {
            table.remove(&self.conn_id);
            if table.is_empty() {
                tables.remove(&self.table_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn normalize_subnet_ipv4_uses_slash_24() {
        let a = normalize_subnet(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
        let b = normalize_subnet(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 254)));
        let c = normalize_subnet(IpAddr::V4(Ipv4Addr::new(203, 0, 114, 1)));
        assert_eq!(a, SubnetPrefix::V4([203, 0, 113]));
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn normalize_subnet_ipv6_uses_slash_64() {
        let a = normalize_subnet(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0012, 0, 0, 0, 1,
        )));
        let b = normalize_subnet(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0012, 0xffff, 0xffff, 0xffff, 0xffff,
        )));
        let c = normalize_subnet(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0013, 0, 0, 0, 1,
        )));
        assert_eq!(a, SubnetPrefix::V6([0x2001, 0x0db8, 0xabcd, 0x0012]));
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn normalize_subnet_unwraps_ipv4_mapped_ipv6_to_slash_24() {
        let mapped_a = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 10).to_ipv6_mapped());
        let mapped_b = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 200).to_ipv6_mapped());
        let plain_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        assert_eq!(normalize_subnet(mapped_a), SubnetPrefix::V4([198, 51, 100]));
        assert_eq!(normalize_subnet(mapped_a), normalize_subnet(mapped_b));
        assert_eq!(normalize_subnet(mapped_a), normalize_subnet(plain_v4));
    }

    #[test]
    fn validate_device_id_rejects_malformed_values() {
        assert_eq!(validate_device_id(None), None);
        assert_eq!(validate_device_id(Some("")), None);
        assert_eq!(validate_device_id(Some("   ")), None);
        assert_eq!(validate_device_id(Some("0123456789abcde")), None); // 15 chars
        assert_eq!(validate_device_id(Some(&"a".repeat(65))), None); // 65 chars
        assert_eq!(validate_device_id(Some("0123456789abcdeg")), None); // 'g' invalid
        assert_eq!(validate_device_id(Some("01234567 89abcdef")), None); // space invalid
        assert_eq!(
            validate_device_id(Some("  550e8400-e29b-41d4-a716-446655440000  ")),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(
            validate_device_id(Some("0123456789ABCDEF")),
            Some("0123456789ABCDEF")
        );
    }

    #[test]
    fn device_id_hasher_salts_and_normalizes_case() {
        let hasher_a = DeviceIdHasher::with_salt([1u8; 32]);
        let hasher_b = DeviceIdHasher::with_salt([2u8; 32]);
        let h_lower = hasher_a.hash_device_id(Some("550e8400-e29b-41d4-a716-446655440000"));
        let h_upper = hasher_a.hash_device_id(Some("550E8400-E29B-41D4-A716-446655440000"));
        let h_other_salt = hasher_b.hash_device_id(Some("550e8400-e29b-41d4-a716-446655440000"));
        assert!(h_lower.is_some());
        assert_eq!(h_lower, h_upper);
        assert_ne!(h_lower, h_other_salt);
        assert_eq!(hasher_a.hash_device_id(Some("bad")), None);
    }

    #[test]
    fn same_user_multi_tab_does_not_alert() {
        let tracker = TableCollusionTracker::new(16);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let dev = Some("550e8400-e29b-41d4-a716-446655440000");
        let (_g1, alerts1) = tracker.register_with_alerts(10, 1, 100, ip, dev);
        let (_g2, alerts2) = tracker.register_with_alerts(10, 2, 100, ip, dev);
        assert!(alerts1.is_empty());
        assert!(alerts2.is_empty());
        assert_eq!(tracker.connection_count(10), 2);
    }

    #[test]
    fn distinct_users_same_subnet_alerts() {
        let tracker = TableCollusionTracker::new(16);
        let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200));
        let (_g1, alerts1) = tracker.register_with_alerts(42, 1, 101, ip1, None);
        let (_g2, alerts2) = tracker.register_with_alerts(42, 2, 102, ip2, None);
        assert!(alerts1.is_empty());
        assert_eq!(
            alerts2,
            vec![CollusionAlert {
                table_id: 42,
                signal: SIGNAL_SAME_SUBNET,
                distinct_users: 2,
            }]
        );
    }

    #[test]
    fn distinct_users_same_device_alerts_across_subnets() {
        let tracker = TableCollusionTracker::new(16);
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let dev = Some("deadbeef-dead-beef-dead-beefdeadbeef");
        let (_g1, alerts1) = tracker.register_with_alerts(99, 1, 201, ip1, dev);
        let (_g2, alerts2) = tracker.register_with_alerts(99, 2, 202, ip2, dev);
        assert!(alerts1.is_empty());
        assert_eq!(
            alerts2,
            vec![CollusionAlert {
                table_id: 99,
                signal: SIGNAL_SAME_DEVICE,
                distinct_users: 2,
            }]
        );
    }

    #[test]
    fn raii_guard_cleans_up_on_disconnect_and_respects_table_cap() {
        let tracker = TableCollusionTracker::new(1);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

        let (g1, _) = tracker.register_with_alerts(1, 10, 100, ip, None);
        assert_eq!(tracker.active_table_count(), 1);
        assert_eq!(tracker.connection_count(1), 1);

        // Second table exceeds cap of 1 and is not tracked.
        let (g2, alerts2) = tracker.register_with_alerts(2, 20, 200, ip, None);
        assert!(alerts2.is_empty());
        assert_eq!(tracker.active_table_count(), 1);
        assert_eq!(tracker.connection_count(2), 0);

        drop(g2);
        assert_eq!(tracker.active_table_count(), 1);

        // Dropping g1 frees table 1 entry.
        drop(g1);
        assert_eq!(tracker.active_table_count(), 0);
        assert_eq!(tracker.connection_count(1), 0);

        // Next user joining table 1 alone must not alert.
        let (_g3, alerts3) = tracker.register_with_alerts(1, 30, 300, ip, None);
        assert!(alerts3.is_empty());
    }
}
