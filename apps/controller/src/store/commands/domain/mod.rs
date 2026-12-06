//! Logical command domains and the replicated [`ControllerCommand`] state-machine enum.

mod metadata;

#[cfg(test)]
pub use metadata::{CommandAuditMode, CommandMetadata};

use super::types::{
    AdvanceClusterEpochCmd, AgentRoleUpdate, DeduplicatedCommand, RecordPromotionAuditCmd,
    ReplayAutoRagDlqCmd, RestoreWormSnapshotCmd, RotateScimTokenCmd, StoredExternalAuthConfig,
};
use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    agent::NodeState,
    auto_rag::{AutoRagDlqEntry, AutoRagStats, CreateAutoRagPolicyReq},
    branch::{CreateBranchReq, DeleteBranchReq, MergeBranchReq},
    controller::{PlacementPolicyRecord, ReplicaGroupRecord},
    events::{CloudEvent, HookDlqEntry, HookUpsertRequest},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
    unified_view::{CreateProjectionReq, DeleteProjectionReq},
};
use serde::{Deserialize, Serialize};
use std::fmt;
use transport::control::{Owner, Placement, RebalanceThrottleRecord, ScrubIopsLimitRecord};

/// Logical ownership domain of a [`ControllerCommand`].
///
/// Groups the 49 state-machine variants by subsystem so dispatch, pre-execution
/// validation, and metadata queries stay cohesive without altering the on-disk
/// Raft JSON wire representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommandDomain {
    /// Leader barrier (`Noop`) and coalesced group-commit `Batch`.
    Control,
    /// Cluster Root CA, join tokens, certificate lifecycle, and expired PKI GC.
    Pki,
    /// Agent heartbeats, replica groups, owners, placements, failover, and cluster epoch.
    Topology,
    /// Table schemas and partition directory epochs.
    Tables,
    /// Outbox events, webhooks/DLQ, quotas, ILM, snapshots, feature gates, external auth, throttles.
    Ops,
    /// Copy-on-Write cluster branches.
    Branches,
    /// Unified zero-copy view projections.
    Projections,
    /// Auto-RAG indexing policies, status updates, and DLQ replay.
    AutoRag,
    /// Ransomware Shield policy, immutable WORM locks, and principal quarantine.
    Shield,
}

impl CommandDomain {
    /// All controller command domains in canonical order.
    pub const ALL: [Self; 9] = [
        Self::Control,
        Self::Pki,
        Self::Topology,
        Self::Tables,
        Self::Ops,
        Self::Branches,
        Self::Projections,
        Self::AutoRag,
        Self::Shield,
    ];

    /// Stable lowercase identifier for metrics, logs, and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Pki => "pki",
            Self::Topology => "topology",
            Self::Tables => "tables",
            Self::Ops => "ops",
            Self::Branches => "branches",
            Self::Projections => "projections",
            Self::AutoRag => "autorag",
            Self::Shield => "shield",
        }
    }
}

impl fmt::Display for CommandDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic state-machine command replicated inside `ReplicatedBatch`.
///
/// Oversized payloads and `AuditInput` fields are heap-boxed to keep `size_of::<ControllerCommand>()`
/// within a single 64-byte cache line across group-commit queues and `Batch` vectors while preserving
/// byte-for-byte identical internally tagged (`cmd`) JSON wire format.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControllerCommand {
    /// No-op barrier entry committed when a new leader takes office.
    Noop,
    /// Deduplicate execution of `command` by client `request_id` inside `ControllerStore` apply.
    Deduplicated(Box<DeduplicatedCommand>),
    /// Idempotently initialize the cluster Root CA in quorum KV state.
    InitCa { root: Box<CaRootRecord> },
    /// Persist a newly issued join token and append an audit entry.
    IssueJoinToken {
        record: Box<JoinTokenRecord>,
        audit: Box<AuditInput>,
    },
    /// Revoke an existing join token by ID and append an audit entry.
    RevokeJoinToken {
        token_id: [u8; 16],
        audit: Box<AuditInput>,
    },
    /// Atomically consume one use of a join token, advance `ca_state.next_serial`,
    /// record the issued certificate, and append an audit entry.
    EnrollCert {
        token_id: [u8; 16],
        now_ms: u64,
        cert_record: Box<IssuedCertRecord>,
        audit: Box<AuditInput>,
    },
    /// Atomically advance `ca_state.next_serial`, record a renewed cert, and append an audit entry.
    RenewCert {
        cert_record: Box<IssuedCertRecord>,
        audit: Box<AuditInput>,
    },
    /// Upsert an agent's heartbeat/topology record and bump discovery revision.
    UpsertAgent {
        record: Box<contracts::controller::AgentRecord>,
    },
    /// Upsert a Tier 1 replica group record and bump discovery revision.
    UpsertReplicaGroup { record: Box<ReplicaGroupRecord> },
    /// Owner registration with immutable audit entry.
    RegisterOwner {
        owner: Box<Owner>,
        audit: Box<AuditInput>,
    },
    /// Placement binding with immutable audit entry.
    CreatePlacement {
        placement: Box<Placement>,
        audit: Box<AuditInput>,
    },
    /// Record an audited administrative action plus optional agent state / group updates.
    AdminAuditAndState {
        audit: Box<AuditInput>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_state_update: Option<(contracts::replication::ReplicaId, NodeState)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_update: Option<Box<ReplicaGroupRecord>>,
    },
    /// Atomically commit Tier 1 failover/recovery group metadata, agent role/state flips,
    /// and an optional immutable BLAKE3 audit entry, bumping discovery revision.
    CommitFailoverUpdate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_update: Option<Box<ReplicaGroupRecord>>,
        #[serde(default)]
        agent_updates: Vec<AgentRoleUpdate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Atomically create a table schema and its initial single-partition directory snapshot.
    CreateTable {
        schema: Box<TableSchema>,
        directory: Box<PartitionDirectorySnapshot>,
        #[serde(default)]
        replica_groups: Vec<ReplicaGroupRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Atomically delete a table schema and its partition directory snapshot.
    DeleteTable {
        table_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Atomically flip a table's partition directory epoch (e.g., after online partition split).
    FlipPartitionDirectory {
        table_id: TableId,
        expected_epoch: u64,
        directory: Box<PartitionDirectorySnapshot>,
        #[serde(default)]
        replica_groups: Vec<ReplicaGroupRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Coalesced group-commit batch executed inside a single Raft replication + single KV commit.
    Batch { commands: Vec<ControllerCommand> },
    /// 1-commit ClusterMap Epoch advancement (`E -> E+1`, `min_term = E+1`) fencing failed nodes
    /// and updating affected replica groups for parallel RPO=0 agent self-promotion.
    AdvanceClusterEpoch(Box<AdvanceClusterEpochCmd>),
    /// Record async batch RPO=0 quorum promotion results from surviving agents after epoch advance.
    RecordPromotionAudit(Box<RecordPromotionAuditCmd>),
    /// Persist or update a cluster placement and erasure policy record.
    UpsertPlacementPolicy {
        policy: Box<PlacementPolicyRecord>,
        audit: Box<AuditInput>,
    },
    /// Atomically transition one or more agents' durable `NodeState` (e.g. Active <-> Degraded/Maintenance).
    SetAgentsState {
        updates: Vec<(contracts::replication::ReplicaId, NodeState)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Online garbage collection of expired join tokens and expired issued certificates.
    GcExpiredState { now_ms: u64 },
    /// Append a CloudEvent to the persisted transactional outbox (`OUTBOX_EVENTS`).
    RecordOutboxEvent {
        event: Box<CloudEvent>,
        created_at_ms: u64,
    },
    /// Monotonically advance the persisted webhook outbox dispatch cursor (`RAFT_META`).
    SetOutboxDispatchCursor { seq: u64 },
    /// Persist or update a webhook configuration (`HOOK_CONFIGS`) with audit trail.
    UpsertHook {
        hook: Box<HookUpsertRequest>,
        audit: Box<AuditInput>,
    },
    /// Delete a webhook configuration (`HOOK_CONFIGS`) with audit trail.
    DeleteHook {
        hook_id: String,
        audit: Box<AuditInput>,
    },
    /// Persist a dead-letter queue entry (`HOOK_DLQ`) after failed hook delivery.
    UpsertHookDlq { entry: Box<HookDlqEntry> },
    /// Remove a dead-letter queue entry (`HOOK_DLQ`) after successful replay.
    RemoveHookDlq { entry_id: String },
    /// Persist or update a tenant quota (`TENANT_QUOTAS`).
    UpsertTenantQuota {
        quota: Box<TenantQuota>,
        audit: Box<AuditInput>,
    },
    /// Persist or update an ILM lifecycle policy (`ILM_POLICIES`).
    UpsertIlmPolicy {
        policy: Box<IlmPolicy>,
        audit: Box<AuditInput>,
    },
    /// Persist or update a snapshot backup schedule (`SNAPSHOT_SCHEDULES`).
    UpsertSnapshotSchedule {
        schedule: Box<SnapshotSchedule>,
        audit: Box<AuditInput>,
    },
    /// Update cluster-wide mixed-version protocol feature gate (`OPS_STATE`) and emit outbox event.
    UpdateFeatureGate {
        gate: Box<contracts::ops::ClusterFeatureGate>,
        audit: Box<AuditInput>,
    },
    /// Persist or update live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) settings (`OPS_STATE`).
    UpsertExternalAuth {
        config: Box<StoredExternalAuthConfig>,
        audit: Box<AuditInput>,
    },
    /// Persist rotated hashed SCIM 2.0 bearer token (`OPS_STATE`) with masked preview and audit trail.
    RotateScimToken(Box<RotateScimTokenCmd>),
    /// Atomically create a COW branch metadata entry in `OPS_STATE`.
    CreateBranch {
        req: Box<CreateBranchReq>,
        now_ms: u64,
        audit: Box<AuditInput>,
    },
    /// Atomically mark a COW branch merged in `OPS_STATE`.
    MergeBranch {
        req: Box<MergeBranchReq>,
        now_ms: u64,
        audit: Box<AuditInput>,
    },
    /// Atomically remove a COW branch entry from `OPS_STATE`.
    DeleteBranch {
        req: DeleteBranchReq,
        audit: Box<AuditInput>,
    },
    /// Atomically create a zero-copy unified projection catalog entry in `OPS_STATE`.
    CreateProjection {
        req: Box<CreateProjectionReq>,
        now_ms: u64,
        audit: Box<AuditInput>,
    },
    /// Atomically remove a zero-copy unified projection catalog entry from `OPS_STATE`.
    DeleteProjection {
        req: DeleteProjectionReq,
        audit: Box<AuditInput>,
    },
    /// Atomically upsert an Auto-RAG indexing policy (and initialize stats) in `OPS_STATE`.
    UpsertAutoRagPolicy {
        req: Box<CreateAutoRagPolicyReq>,
        now_ms: u64,
        audit: Box<AuditInput>,
    },
    /// Atomically remove an Auto-RAG indexing policy, its stats, and its DLQ entries from `OPS_STATE`.
    DeleteAutoRagPolicy {
        policy_id: String,
        audit: Box<AuditInput>,
    },
    /// Atomically record Auto-RAG cumulative stats and/or pending DLQ entries in `OPS_STATE`.
    RecordAutoRagStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stats: Option<Box<AutoRagStats>>,
        #[serde(default)]
        upsert_dlq: Vec<AutoRagDlqEntry>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Atomically replay/clear pending Auto-RAG DLQ entries in `OPS_STATE`.
    ReplayAutoRagDlq(Box<ReplayAutoRagDlqCmd>),
    /// Persist or update the cluster Ransomware Shield policy in `OPS_STATE`.
    UpsertShieldPolicy {
        policy: Box<ShieldPolicy>,
        audit: Box<AuditInput>,
    },
    /// Seal a fail-closed immutable WORM snapshot lock (`\x82worm_lock/<lock_id>`) in `OPS_STATE`.
    SealWormSnapshot {
        lock: Box<WormLockRecord>,
        audit: Box<AuditInput>,
    },
    /// Delete/expire an immutable WORM snapshot lock ONLY when `now_ms >= retain_until_ms`.
    DeleteWormSnapshot {
        lock_id: String,
        now_ms: u64,
        audit: Box<AuditInput>,
    },
    /// Record an audited human-approved restoration from a verified WORM snapshot lock.
    RestoreWormSnapshot(Box<RestoreWormSnapshotCmd>),
    /// Quarantine an offending principal (`\x82quarantine/<principal_id>`) in `OPS_STATE`.
    QuarantinePrincipal {
        record: Box<QuarantinedPrincipal>,
        audit: Box<AuditInput>,
    },
    /// Release a quarantined principal from `\x82quarantine/<principal_id>` in `OPS_STATE`.
    UnquarantinePrincipal {
        principal_id: String,
        now_ms: u64,
        audit: Box<AuditInput>,
    },
    /// Persist per-node scrub IOPS limit in `OPS_STATE` with BLAKE3 audit trail.
    SetScrubIops {
        config: ScrubIopsLimitRecord,
        audit: Box<AuditInput>,
    },
    /// Persist rebalance throttle bandwidth limit in `OPS_STATE` with BLAKE3 audit trail.
    SetRebalanceThrottle {
        config: RebalanceThrottleRecord,
        audit: Box<AuditInput>,
    },
}
