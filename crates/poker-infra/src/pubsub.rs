//! NATS Core pub/sub bus for real-time cross-node `ClubMemberBanned` and `SessionSuperseded` events.

use async_nats::{Client, Subscriber};
use serde::{Deserialize, Serialize};

/// Real-time cluster control event broadcast across engine & edge nodes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ClusterEvent {
    /// A Club member was banned and must be evicted from Club lobbies and tables on all nodes.
    ClubMemberBanned {
        /// Club identifier.
        club_id: u64,
        /// Banned user identifier.
        user_id: u64,
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
    },
    /// A user signed in and took over an active seat from another node/device.
    SessionSuperseded {
        /// Authenticated user identifier.
        user_id: u64,
        /// Table identifier.
        table_id: u64,
        /// Winning connection identifier.
        new_conn_id: u64,
    },
}

/// NATS Core pub/sub wrapper for broadcasting [`ClusterEvent`]s.
#[derive(Clone)]
pub struct NatsClusterBus {
    client: Client,
    subject: String,
}

impl NatsClusterBus {
    /// Connect to `nats_url` and bind to the cluster event subject (e.g. `"poker.cluster.events"`).
    pub async fn connect(nats_url: &str, subject: impl Into<String>) -> Result<Self, String> {
        let client = async_nats::connect(nats_url)
            .await
            .map_err(|e| format!("nats connect: {e}"))?;
        Ok(Self {
            client,
            subject: subject.into(),
        })
    }

    /// Wrap an existing NATS [`Client`].
    pub fn from_client(client: Client, subject: impl Into<String>) -> Self {
        Self {
            client,
            subject: subject.into(),
        }
    }

    /// Publish a [`ClusterEvent`] to all connected engine nodes.
    pub async fn publish(&self, event: &ClusterEvent) -> Result<(), String> {
        let payload =
            serde_json::to_vec(event).map_err(|e| format!("serialize cluster event: {e}"))?;
        self.client
            .publish(self.subject.clone(), payload.into())
            .await
            .map_err(|e| format!("nats publish: {e}"))?;
        Ok(())
    }

    /// Subscribe to incoming [`ClusterEvent`] messages.
    pub async fn subscribe(&self) -> Result<Subscriber, String> {
        self.client
            .subscribe(self.subject.clone())
            .await
            .map_err(|e| format!("nats subscribe: {e}"))
    }
}
