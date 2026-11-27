//! Agent observability, node lifecycle, and operator control-plane RPC contracts.
//!
//! Shared by `gamja-agent` (`/v1/agent/*`), `gamja-controller`, `gamja-console`,
//! `crates/dashboard`, and the `gamja` CLI. Pure POD types + `AgentAdmin` trait.

use crate::replication::{
    AuthorityTerm, ErasureScheme, MAX_REPLICAS_PER_GROUP, ReconcileReport, ReplicaGroupId,
    ReplicaId, ReplicaRole, ReplicationStatus, SegmentId, valid_domain_id,
};
use model::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser::SerializeTuple};
use std::{fmt, sync::Arc};

/// Maximum `mark_timeout_ms` accepted for an online GC trigger (10 minutes).
pub const MAX_ONLINE_GC_TIMEOUT_MS: u64 = 600_000;

/// Maximum `drain_timeout_ms` accepted for planned primary step-down (5 minutes).
pub const MAX_STEP_DOWN_TIMEOUT_MS: u64 = 300_000;

/// Maximum length of operator reason/detail text fields in agent RPC DTOs.
pub const MAX_AGENT_REASON_BYTES: usize = 512;

/// Operational lifecycle state of one `gamja-agent` storage node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeState {
    #[default]
    Active,
    Degraded,
    Cordoned,
    Draining,
    Maintenance,
    Fenced,
}

impl NodeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Degraded => "degraded",
            Self::Cordoned => "cordoned",
            Self::Draining => "draining",
            Self::Maintenance => "maintenance",
            Self::Fenced => "fenced",
        }
    }

    /// Stable numeric gauge encoding for Prometheus `gamja_agent_node_state`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Cordoned => 1,
            Self::Draining => 2,
            Self::Maintenance => 3,
            Self::Fenced => 4,
            Self::Degraded => 5,
        }
    }
}

impl fmt::Display for NodeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Active background maintenance task kind reported by an agent to guard against conflicting work.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceKind {
    AutoSealer,
    Rebalance,
    Scrub,
    OnlineGc,
    VectorCompact,
}

impl MaintenanceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoSealer => "auto_sealer",
            Self::Rebalance => "rebalance",
            Self::Scrub => "scrub",
            Self::OnlineGc => "online_gc",
            Self::VectorCompact => "vector_compact",
        }
    }
}

impl fmt::Display for MaintenanceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded disk capacity and segment-GC observability counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskGcStats {
    pub capacity_bytes: u64,
    pub committed_bytes: u64,
    pub reusable_bytes: u64,
    pub unallocated_bytes: u64,
    pub append_only: bool,
    pub oldest_pinned_snapshot_age_secs: u64,
    pub pending_free_segments: u64,
    pub gc_runs_total: u64,
    pub gc_reclaimed_bytes_total: u64,
    #[serde(default)]
    pub gc_adaptive_threshold_percent: u8,
}

/// Bounded memory accounting, S3-FIFO page cache, and elastic reclaim telemetry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElasticMemoryStats {
    pub budget_bytes: u64,
    pub used_bytes: u64,
    pub peak_bytes: u64,
    pub cache_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_bytes: Option<u64>,
    pub s3_fifo_small_entries: u64,
    pub s3_fifo_main_entries: u64,
    pub s3_fifo_ghost_entries: u64,
    pub s3_fifo_hits_total: u64,
    pub s3_fifo_misses_total: u64,
    pub s3_fifo_promotions_total: u64,
    pub elastic_reclaims_total: u64,
    pub elastic_reclaimed_bytes_total: u64,
    pub memory_denials_total: u64,
}

/// Constant-space store I/O counters and power-of-two nanosecond latency histogram.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoTelemetryCounters {
    pub reads: u64,
    pub writes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub errors: u64,
    #[serde(with = "latency_histogram_serde")]
    pub latency: [u64; 64],
}

impl Default for IoTelemetryCounters {
    fn default() -> Self {
        Self {
            reads: 0,
            writes: 0,
            read_bytes: 0,
            write_bytes: 0,
            errors: 0,
            latency: [0; 64],
        }
    }
}

/// Live store concurrency and drain state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreActivity {
    pub transactions: usize,
    pub journal_appends: usize,
    pub journal_waiters: usize,
    pub read_views: usize,
    pub write_waiters: usize,
    pub draining: bool,
}

/// Bounded per-device geometry and health snapshot reported by an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceTelemetry {
    pub id: u32,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub kind: String,
    pub state: String,
    pub capacity_bytes: u64,
    pub observed_capacity_bytes: u64,
    pub committed_bytes: u64,
    pub pending_bytes: u64,
    pub logical_sector_bytes: u32,
    pub physical_sector_bytes: u32,
}

/// Lightweight heartbeat and cluster-topology status snapshot for one `gamja-agent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStatus {
    pub replica_id: ReplicaId,
    pub pool_id: String,
    pub node_id: String,
    #[serde(default)]
    pub rack: String,
    pub node_state: NodeState,
    pub role: ReplicaRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<ReplicaGroupId>,
    pub last_term: AuthorityTerm,
    pub last_order: u64,
    pub committed_order: u64,
    pub applied_order: u64,
    pub generation: u64,
    pub uptime_secs: u64,
    pub version: String,
    pub disk: DiskGcStats,
    pub memory: ElasticMemoryStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication: Option<ReplicationStatus>,
    pub activity: StoreActivity,
    pub rpc_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_addr: Option<String>,
    #[serde(default)]
    pub in_flight_maintenance: Vec<MaintenanceKind>,
}

/// Full read-only telemetry payload returned by `/v1/agent/telemetry` for Console & Prometheus.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTelemetry {
    pub status: AgentStatus,
    pub io: IoTelemetryCounters,
    #[serde(default)]
    pub devices: Vec<DeviceTelemetry>,
}

/// Request to execute a bounded online segment-GC sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnlineGcRequest {
    #[serde(default = "default_online_gc_timeout_ms")]
    pub mark_timeout_ms: u64,
    #[serde(default)]
    pub dry_run: bool,
}

const fn default_online_gc_timeout_ms() -> u64 {
    5_000
}

impl Default for OnlineGcRequest {
    fn default() -> Self {
        Self {
            mark_timeout_ms: default_online_gc_timeout_ms(),
            dry_run: false,
        }
    }
}

impl OnlineGcRequest {
    pub fn validate(&self) -> Result<()> {
        if self.mark_timeout_ms == 0 || self.mark_timeout_ms > MAX_ONLINE_GC_TIMEOUT_MS {
            return Err(Error::InvalidArgument(
                "online GC mark_timeout_ms outside allowed bounds",
            ));
        }
        Ok(())
    }
}

/// Outcome of an online GC trigger.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnlineGcReport {
    pub ran: bool,
    pub generation: u64,
    pub free_segments: u64,
    pub retained_segments: u64,
    pub reclaimed_bytes: u64,
    #[serde(default)]
    pub detail: String,
}

/// Request to transition a node's lifecycle state (cordon, uncordon, drain, maintenance).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeStateRequest {
    pub state: NodeState,
    #[serde(default)]
    pub reason: String,
}

impl NodeStateRequest {
    pub fn validate(&self) -> Result<()> {
        if self.reason.len() > MAX_AGENT_REASON_BYTES {
            return Err(Error::InvalidArgument(
                "node state change reason exceeds maximum length",
            ));
        }
        Ok(())
    }
}

/// Planned Primary step-down request for zero-data-loss authority handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepDownRequest {
    pub group: ReplicaGroupId,
    pub expected_term: AuthorityTerm,
    #[serde(default = "default_step_down_timeout_ms")]
    pub drain_timeout_ms: u64,
}

const fn default_step_down_timeout_ms() -> u64 {
    10_000
}

impl StepDownRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.expected_term.validate()?;
        if self.drain_timeout_ms == 0 || self.drain_timeout_ms > MAX_STEP_DOWN_TIMEOUT_MS {
            return Err(Error::InvalidArgument(
                "step-down drain_timeout_ms outside allowed bounds",
            ));
        }
        Ok(())
    }
}

/// Confirmation returned after the Primary stops admitting batches and fences its term.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepDownReply {
    pub fenced_term: AuthorityTerm,
    pub final_order: u64,
}

/// Peer endpoint descriptor passed during term promotion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotePeer {
    pub replica: ReplicaId,
    pub node: String,
    pub rpc_addr: String,
}

impl PromotePeer {
    pub fn validate(&self) -> Result<()> {
        self.replica.validate()?;
        if !valid_domain_id(&self.node) || self.rpc_addr.is_empty() || self.rpc_addr.len() > 256 {
            return Err(Error::InvalidArgument("invalid promote peer descriptor"));
        }
        Ok(())
    }
}

/// Request to promote a caught-up Follower to Primary at `new_term`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteTermRequest {
    pub group: ReplicaGroupId,
    pub new_term: AuthorityTerm,
    pub min_required_order: u64,
    #[serde(default)]
    pub peers: Vec<PromotePeer>,
    #[serde(default)]
    pub force_subquorum: bool,
}

impl PromoteTermRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.new_term.validate()?;
        if 1 + self.peers.len() > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "promote peer list exceeds MAX_REPLICAS_PER_GROUP",
            ));
        }
        for peer in &self.peers {
            peer.validate()?;
        }
        Ok(())
    }
}

/// Confirmation returned after a replica persists `new_term` and verifies caught-up order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteTermReply {
    pub term: AuthorityTerm,
    pub leader: ReplicaId,
    pub durable_order: u64,
}

/// Request to seal immutable segment(s) into Tier 2 erasure-coded stripes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealSegmentRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<SegmentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<ErasureScheme>,
    #[serde(default)]
    pub dry_run: bool,
}

impl SealSegmentRequest {
    pub fn validate(&self) -> Result<()> {
        if let Some(segment) = self.segment {
            segment.validate()?;
        }
        if let Some(scheme) = self.scheme {
            scheme.validate()?;
        }
        Ok(())
    }
}

/// Outcome of a `seal_segment` RPC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealSegmentReport {
    pub segments_sealed: u64,
    pub bytes_sealed: u64,
    #[serde(default)]
    pub detail: String,
}

/// Bounded capacity and logical deduplication/compression analysis payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityAnalysisDto {
    pub allocated_extent_bytes: u64,
    pub reusable_extent_bytes: u64,
    pub unallocated_extent_bytes: u64,
    pub reserved_bytes: u64,
    pub captured_at_ms: u64,
    pub generation: u64,
    pub unique_logical_bytes: u64,
    pub stored_payload_bytes: u64,
    pub manifest_references: u64,
    pub unique_chunks: u64,
    pub referenced_logical_bytes: u64,
    pub metadata_record_bytes: u64,
}

/// Operator device lifecycle command routed to an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceOpRequest {
    Grow {
        device: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capacity_bytes: Option<u64>,
    },
    Join {
        candidate: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capacity_bytes: Option<u64>,
    },
    Replace {
        device: u32,
        candidate: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capacity_bytes: Option<u64>,
    },
    Remove {
        device: u32,
    },
    Drain {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
}

/// Outcome of an agent device lifecycle command.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceOpOutcome {
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<CapacityAnalysisDto>,
    #[serde(default)]
    pub submitted: bool,
}

/// Synchronous agent observability and operator-admin RPC port (`/v1/agent/*`).
pub trait AgentAdmin: Send + Sync {
    fn status(&self) -> Result<AgentStatus>;
    fn telemetry(&self) -> Result<AgentTelemetry>;
    fn replication_status(&self) -> Result<Option<ReplicationStatus>>;
    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport>;
    fn trigger_reconcile(&self) -> Result<ReconcileReport>;
    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState>;
    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply>;
    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply>;
    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport>;
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto>;
    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome>;
}

impl<T: AgentAdmin + ?Sized> AgentAdmin for Arc<T> {
    fn status(&self) -> Result<AgentStatus> {
        (**self).status()
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        (**self).telemetry()
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        (**self).replication_status()
    }
    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        (**self).trigger_online_gc(request)
    }
    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        (**self).trigger_reconcile()
    }
    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        (**self).set_node_state(request)
    }
    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        (**self).planned_step_down(request)
    }
    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        (**self).promote_term(request)
    }
    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        (**self).seal_segment(request)
    }
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        (**self).analyze_capacity()
    }
    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        (**self).device_op(request)
    }
}

mod latency_histogram_serde {
    use super::*;

    pub fn serialize<S: Serializer>(
        buckets: &[u64; 64],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let mut tup = serializer.serialize_tuple(64)?;
        for &count in buckets {
            tup.serialize_element(&count)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u64; 64], D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = [u64; 64];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 64-element latency histogram array of u64")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = [0u64; 64];
                for (index, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(index, &self))?;
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(65, &self));
                }
                Ok(out)
            }
        }

        deserializer.deserialize_tuple(64, Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_dto_validation_enforces_bounds() -> Result<()> {
        assert_eq!(NodeState::Active.code(), 0);
        assert_eq!(NodeState::Fenced.as_str(), "fenced");
        assert_eq!(NodeState::Degraded.code(), 5);
        assert_eq!(NodeState::Degraded.as_str(), "degraded");
        assert_eq!(MaintenanceKind::AutoSealer.as_str(), "auto_sealer");
        assert_eq!(MaintenanceKind::VectorCompact.to_string(), "vector_compact");

        OnlineGcRequest::default().validate()?;
        assert!(
            OnlineGcRequest {
                mark_timeout_ms: 0,
                dry_run: false,
            }
            .validate()
            .is_err()
        );
        assert!(
            OnlineGcRequest {
                mark_timeout_ms: MAX_ONLINE_GC_TIMEOUT_MS + 1,
                dry_run: false,
            }
            .validate()
            .is_err()
        );

        let group = ReplicaGroupId([1u8; 16]);
        let replica = ReplicaId([2u8; 16]);
        StepDownRequest {
            group,
            expected_term: AuthorityTerm(2),
            drain_timeout_ms: 5_000,
        }
        .validate()?;
        assert!(
            StepDownRequest {
                group,
                expected_term: AuthorityTerm::ZERO,
                drain_timeout_ms: 5_000,
            }
            .validate()
            .is_err()
        );

        PromoteTermRequest {
            group,
            new_term: AuthorityTerm(3),
            min_required_order: 42,
            peers: vec![PromotePeer {
                replica,
                node: "node-b".into(),
                rpc_addr: "10.0.0.2:7000".into(),
            }],
            force_subquorum: false,
        }
        .validate()?;

        NodeStateRequest {
            state: NodeState::Cordoned,
            reason: "planned upgrade".into(),
        }
        .validate()?;
        assert!(
            NodeStateRequest {
                state: NodeState::Draining,
                reason: "x".repeat(MAX_AGENT_REASON_BYTES + 1),
            }
            .validate()
            .is_err()
        );
        Ok(())
    }
}
