//! Region directory, engine node leases, and mid-hand failover coordination.

use std::collections::HashMap;
use std::sync::RwLock;

use poker_core::TableId;

/// Primary India launch region (`Mumbai`).
pub const REGION_MUMBAI: &str = "ap-south-1";

/// India DR / standby region (`Hyderabad`).
pub const REGION_HYDERABAD: &str = "ap-south-2";

/// Southeast Asia region (`Singapore`).
pub const REGION_SINGAPORE: &str = "ap-southeast-1";

/// Europe region (`Frankfurt`).
pub const REGION_FRANKFURT: &str = "eu-central-1";

/// North America region (`US East`).
pub const REGION_US_EAST: &str = "us-east-1";

/// Default table lease TTL in milliseconds (`10s`).
pub const DEFAULT_LEASE_TTL_MS: u64 = 10_000;

/// Default lease heartbeat interval in milliseconds (`3s`).
pub const DEFAULT_LEASE_HEARTBEAT_MS: u64 = 3_000;

/// Registered engine worker node metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EngineNodeInfo {
    /// Unique worker node identifier (e.g., `"mumbai-node-1"`).
    pub node_id: String,
    /// Region identifier (e.g., `"ap-south-1"`).
    pub region: String,
    /// Whether the node is currently healthy.
    pub healthy: bool,
    /// Last heartbeat timestamp in milliseconds.
    pub last_heartbeat_ms: u64,
}

/// Active lease binding a `TableId` to an `EngineNodeInfo`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TableLease {
    /// Table identifier.
    pub table_id: TableId,
    /// Home region configured for the table.
    pub home_region: String,
    /// Node currently owning the single-writer `TableActor`.
    pub owner_node_id: String,
    /// Monotonic lease epoch (incremented on every acquisition/failover).
    pub epoch: u64,
    /// Timestamp when the lease expires if not renewed.
    pub lease_expires_ms: u64,
    /// Latest known WAL sequence persisted by the lease holder.
    pub last_wal_seq: u64,
}

/// Routing and lease errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoutingError {
    /// Target node is not registered.
    UnknownNode(String),
    /// Target node is marked unhealthy.
    UnhealthyNode(String),
    /// Table has no registered lease.
    TableNotFound(TableId),
    /// Lease is currently held by another healthy node and has not expired.
    LeaseHeldByOther {
        /// Current owner node ID.
        owner_node_id: String,
        /// Lease expiration timestamp in milliseconds.
        lease_expires_ms: u64,
    },
}

impl std::fmt::Display for RoutingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RoutingError {}

#[derive(Default)]
struct DirectoryState {
    nodes: HashMap<String, EngineNodeInfo>,
    leases: HashMap<TableId, TableLease>,
    room_codes: HashMap<String, TableId>,
}

/// Thread-safe directory mapping `TableId -> home_region + active EngineNode lease`.
pub struct RegionDirectory {
    state: RwLock<DirectoryState>,
    lease_ttl_ms: u64,
}

impl Default for RegionDirectory {
    fn default() -> Self {
        Self::new(DEFAULT_LEASE_TTL_MS)
    }
}

impl RegionDirectory {
    /// Create a new [`RegionDirectory`] with the given lease TTL in milliseconds.
    pub fn new(lease_ttl_ms: u64) -> Self {
        Self {
            state: RwLock::new(DirectoryState::default()),
            lease_ttl_ms: lease_ttl_ms.max(1_000),
        }
    }

    /// Register or refresh an engine worker node in a region.
    pub fn register_node(
        &self,
        node_id: impl Into<String>,
        region: impl Into<String>,
        now_ms: u64,
    ) {
        let node_id = node_id.into();
        let region = region.into();
        let mut guard = self.state.write().expect("directory rwlock poisoned");
        guard.nodes.insert(
            node_id.clone(),
            EngineNodeInfo {
                node_id,
                region,
                healthy: true,
                last_heartbeat_ms: now_ms,
            },
        );
    }

    /// Mark an engine worker node crashed/unhealthy (used for DR/standby failover).
    pub fn mark_node_unhealthy(&self, node_id: &str) {
        let mut guard = self.state.write().expect("directory rwlock poisoned");
        if let Some(n) = guard.nodes.get_mut(node_id) {
            n.healthy = false;
        }
    }

    /// Acquire an initial lease for `table_id` on `node_id` in `home_region`.
    pub fn acquire_lease(
        &self,
        table_id: TableId,
        home_region: impl Into<String>,
        node_id: &str,
        now_ms: u64,
    ) -> Result<TableLease, RoutingError> {
        let mut guard = self.state.write().expect("directory rwlock poisoned");
        let node = guard
            .nodes
            .get(node_id)
            .ok_or_else(|| RoutingError::UnknownNode(node_id.to_owned()))?;
        if !node.healthy {
            return Err(RoutingError::UnhealthyNode(node_id.to_owned()));
        }
        let home_region = home_region.into();
        let epoch = if let Some(existing) = guard.leases.get(&table_id) {
            let owner_healthy = guard
                .nodes
                .get(&existing.owner_node_id)
                .is_some_and(|n| n.healthy);
            if existing.owner_node_id != node_id
                && owner_healthy
                && now_ms < existing.lease_expires_ms
            {
                return Err(RoutingError::LeaseHeldByOther {
                    owner_node_id: existing.owner_node_id.clone(),
                    lease_expires_ms: existing.lease_expires_ms,
                });
            }
            existing.epoch + 1
        } else {
            1
        };

        let lease = TableLease {
            table_id,
            home_region,
            owner_node_id: node_id.to_owned(),
            epoch,
            lease_expires_ms: now_ms.saturating_add(self.lease_ttl_ms),
            last_wal_seq: guard.leases.get(&table_id).map_or(0, |l| l.last_wal_seq),
        };
        guard.leases.insert(table_id, lease.clone());
        Ok(lease)
    }

    /// Renew an active lease via heartbeat and record the latest `wal_seq`.
    pub fn renew_lease(
        &self,
        table_id: TableId,
        node_id: &str,
        wal_seq: u64,
        now_ms: u64,
    ) -> Result<TableLease, RoutingError> {
        let mut guard = self.state.write().expect("directory rwlock poisoned");
        if let Some(node) = guard.nodes.get_mut(node_id) {
            node.last_heartbeat_ms = now_ms;
        }
        let lease = guard
            .leases
            .get_mut(&table_id)
            .ok_or(RoutingError::TableNotFound(table_id))?;
        if lease.owner_node_id != node_id {
            return Err(RoutingError::LeaseHeldByOther {
                owner_node_id: lease.owner_node_id.clone(),
                lease_expires_ms: lease.lease_expires_ms,
            });
        }
        lease.lease_expires_ms = now_ms.saturating_add(self.lease_ttl_ms);
        lease.last_wal_seq = lease.last_wal_seq.max(wal_seq);
        Ok(lease.clone())
    }

    /// Fail over `table_id` to `standby_node_id` when the prior owner is unhealthy or lease-expired.
    pub fn failover_to_standby(
        &self,
        table_id: TableId,
        standby_node_id: &str,
        now_ms: u64,
    ) -> Result<TableLease, RoutingError> {
        let mut guard = self.state.write().expect("directory rwlock poisoned");
        let standby = guard
            .nodes
            .get(standby_node_id)
            .ok_or_else(|| RoutingError::UnknownNode(standby_node_id.to_owned()))?;
        if !standby.healthy {
            return Err(RoutingError::UnhealthyNode(standby_node_id.to_owned()));
        }

        let current = guard
            .leases
            .get(&table_id)
            .ok_or(RoutingError::TableNotFound(table_id))?
            .clone();

        let owner_healthy = guard
            .nodes
            .get(&current.owner_node_id)
            .is_some_and(|n| n.healthy);

        if owner_healthy && now_ms < current.lease_expires_ms {
            return Err(RoutingError::LeaseHeldByOther {
                owner_node_id: current.owner_node_id,
                lease_expires_ms: current.lease_expires_ms,
            });
        }

        let new_lease = TableLease {
            table_id,
            home_region: current.home_region,
            owner_node_id: standby_node_id.to_owned(),
            epoch: current.epoch + 1,
            lease_expires_ms: now_ms.saturating_add(self.lease_ttl_ms),
            last_wal_seq: current.last_wal_seq,
        };
        guard.leases.insert(table_id, new_lease.clone());
        Ok(new_lease)
    }

    /// Return the current lease for `table_id`.
    pub fn get_lease(&self, table_id: TableId) -> Option<TableLease> {
        self.state
            .read()
            .expect("directory rwlock poisoned")
            .leases
            .get(&table_id)
            .cloned()
    }

    /// Remove any active lease for `table_id` (e.g. after table termination).
    pub fn remove_lease(&self, table_id: TableId) -> Option<TableLease> {
        self.state
            .write()
            .expect("directory rwlock poisoned")
            .leases
            .remove(&table_id)
    }

    /// Register a room code -> `table_id` mapping in the regional directory.
    pub fn register_room_code(&self, code: &str, table_id: TableId) {
        let normalized = code.trim().trim_start_matches("/t/").to_ascii_uppercase();
        if !normalized.is_empty() {
            self.state
                .write()
                .expect("directory rwlock poisoned")
                .room_codes
                .insert(normalized, table_id);
        }
    }

    /// Resolve a room code -> `table_id` mapping from the regional directory.
    pub fn resolve_room_code(&self, code: &str) -> Option<TableId> {
        let normalized = code.trim().trim_start_matches("/t/").to_ascii_uppercase();
        self.state
            .read()
            .expect("directory rwlock poisoned")
            .room_codes
            .get(&normalized)
            .copied()
    }

    /// Remove a room code mapping if it still points to `table_id`.
    pub fn unregister_room_code(&self, code: &str, table_id: TableId) {
        let normalized = code.trim().trim_start_matches("/t/").to_ascii_uppercase();
        if normalized.is_empty() {
            return;
        }
        let mut guard = self.state.write().expect("directory rwlock poisoned");
        if guard.room_codes.get(&normalized).copied() == Some(table_id) {
            guard.room_codes.remove(&normalized);
        }
    }

    /// Return all registered engine nodes.
    pub fn list_nodes(&self) -> Vec<EngineNodeInfo> {
        self.state
            .read()
            .expect("directory rwlock poisoned")
            .nodes
            .values()
            .cloned()
            .collect()
    }

    /// Select the lowest-latency healthy node in `preferred_region` (or any healthy standby).
    pub fn pick_standby_node(&self, preferred_region: &str, exclude_node: &str) -> Option<String> {
        let guard = self.state.read().expect("directory rwlock poisoned");
        guard
            .nodes
            .values()
            .find(|n| n.healthy && n.node_id != exclude_node && n.region == preferred_region)
            .or_else(|| {
                guard
                    .nodes
                    .values()
                    .find(|n| n.healthy && n.node_id != exclude_node)
            })
            .map(|n| n.node_id.clone())
    }
}
