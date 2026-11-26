use super::{MAX_DISCOVER_WAIT_MS, hex32_serde, validate_node_id};
use crate::{
    agent::{AgentStatus, NodeState},
    replication::{
        AuthorityTerm, ErasureScheme, MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId,
        ReplicaRole,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Registered `gamja-agent` node entry tracked in controller quorum state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecord {
    pub replica_id: ReplicaId,
    pub pool_id: String,
    pub node_id: String,
    #[serde(default)]
    pub rack: String,
    pub rpc_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_addr: Option<String>,
    pub role: ReplicaRole,
    pub node_state: NodeState,
    pub last_heartbeat_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<AgentStatus>,
}

impl AgentRecord {
    pub fn validate(&self) -> Result<()> {
        self.replica_id.validate()?;
        validate_node_id(&self.node_id)?;
        if self.pool_id.is_empty()
            || self.pool_id.len() > 128
            || self.rpc_addr.is_empty()
            || self.rpc_addr.len() > 256
            || self.rack.len() > 128
        {
            return Err(Error::InvalidArgument("invalid agent topology record"));
        }
        Ok(())
    }
}

/// Quorum-tracked Tier 1 replication group membership and leadership record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaGroupRecord {
    pub group_id: ReplicaGroupId,
    pub leader_replica: ReplicaId,
    pub term: AuthorityTerm,
    pub members: Vec<ReplicaId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erasure: Option<ErasureScheme>,
    pub last_promotion_ms: u64,
    #[serde(default)]
    pub sub_quorum_fail_closed: bool,
}

impl ReplicaGroupRecord {
    pub fn validate(&self) -> Result<()> {
        self.group_id.validate()?;
        self.leader_replica.validate()?;
        self.term.validate()?;
        if self.members.is_empty() || self.members.len() > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "replica group member count out of bounds",
            ));
        }
        for member in &self.members {
            member.validate()?;
        }
        if !self.members.contains(&self.leader_replica) {
            return Err(Error::InvalidArgument(
                "replica group leader must be listed in members",
            ));
        }
        if let Some(erasure) = self.erasure {
            erasure.validate()?;
        }
        Ok(())
    }
}

/// Dynamic topology discovery request supporting bounded long-polling (`POST /v1/ctrl/discover`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    pub since_revision: u64,
    #[serde(default)]
    pub wait_timeout_ms: u64,
}

impl DiscoverRequest {
    pub fn validate(&self) -> Result<()> {
        if self.wait_timeout_ms > MAX_DISCOVER_WAIT_MS {
            return Err(Error::InvalidArgument(
                "discover wait_timeout_ms exceeds 15s bound",
            ));
        }
        Ok(())
    }
}

/// Current agent & controller topology returned by `POST /v1/ctrl/discover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverReply {
    pub revision: u64,
    pub leader_id: ReplicaId,
    pub leader_addr: String,
    #[serde(default)]
    pub controller_seeds: Vec<String>,
    #[serde(default)]
    pub agents: Vec<AgentRecord>,
    #[serde(default)]
    pub replica_groups: Vec<ReplicaGroupRecord>,
}

/// Periodic agent liveness & status report (`POST /v1/ctrl/heartbeat`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub status: AgentStatus,
}

impl HeartbeatRequest {
    pub fn validate(&self) -> Result<()> {
        self.status.replica_id.validate()?;
        validate_node_id(&self.status.node_id)?;
        if self.status.rpc_addr.is_empty() || self.status.rpc_addr.len() > 256 {
            return Err(Error::InvalidArgument("invalid agent heartbeat rpc_addr"));
        }
        Ok(())
    }
}

/// Controller acknowledgment returned to `POST /v1/ctrl/heartbeat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatReply {
    pub revision: u64,
    pub server_time_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_state: Option<NodeState>,
}

/// Health and replication progress of one controller replica in the quorum ensemble.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerPeerStatus {
    pub replica_id: ReplicaId,
    pub node_id: String,
    pub addr: String,
    pub is_leader: bool,
    pub reachable: bool,
    pub durable_order: u64,
}

/// Full cluster-wide control-plane snapshot returned by `POST /v1/ctrl/cluster/snapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterSnapshot {
    pub cluster_id: String,
    pub revision: u64,
    pub term: AuthorityTerm,
    pub committed_order: u64,
    pub applied_order: u64,
    pub leader_id: ReplicaId,
    pub leader_addr: String,
    pub quorum_size: usize,
    #[serde(default)]
    pub controllers: Vec<ControllerPeerStatus>,
    #[serde(default)]
    pub agents: Vec<AgentRecord>,
    #[serde(default)]
    pub replica_groups: Vec<ReplicaGroupRecord>,
    #[serde(with = "hex32_serde")]
    pub ca_sha256_pin: [u8; 32],
    pub active_join_tokens: usize,
    pub issued_certs_count: usize,
    pub audit_head_seq: u64,
    #[serde(with = "hex32_serde")]
    pub audit_head_hash: [u8; 32],
    pub captured_at_ms: u64,
}
