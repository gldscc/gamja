use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    agent::NodeState,
    auto_rag::{AutoRagDlqEntry, AutoRagStats, CreateAutoRagPolicyReq},
    branch::{CreateBranchReq, DeleteBranchReq, MergeBranchReq},
    controller::{PlacementPolicyRecord, ReplicaGroupRecord},
    events::{CloudEvent, HookDlqEntry},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
    unified_view::{CreateProjectionReq, DeleteProjectionReq},
};
use serde::{Deserialize, Serialize};
use std::fmt;
use transport::control::{
    GroupPromotionResult, Owner, Placement, RebalanceThrottleRecord, ScrubIopsLimitRecord,
};

use super::types::{AgentRoleUpdate, StoredExternalAuthConfig, StoredHookConfig};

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
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControllerCommand {
    /// No-op barrier entry committed when a new leader takes office.
    Noop,
    /// Idempotently initialize the cluster Root CA in quorum KV state.
    InitCa { root: CaRootRecord },
    /// Persist a newly issued join token and append an audit entry.
    IssueJoinToken {
        record: JoinTokenRecord,
        audit: AuditInput,
    },
    /// Revoke an existing join token by ID and append an audit entry.
    RevokeJoinToken {
        token_id: [u8; 16],
        audit: AuditInput,
    },
    /// Atomically consume one use of a join token, advance `ca_state.next_serial`,
    /// record the issued certificate, and append an audit entry.
    EnrollCert {
        token_id: [u8; 16],
        now_ms: u64,
        cert_record: IssuedCertRecord,
        audit: AuditInput,
    },
    /// Atomically advance `ca_state.next_serial`, record a renewed cert, and append an audit entry.
    RenewCert {
        cert_record: IssuedCertRecord,
        audit: AuditInput,
    },
    /// Upsert an agent's heartbeat/topology record and bump discovery revision.
    UpsertAgent {
        record: Box<contracts::controller::AgentRecord>,
    },
    /// Upsert a Tier 1 replica group record and bump discovery revision.
    UpsertReplicaGroup { record: ReplicaGroupRecord },
    /// Owner registration with immutable audit entry.
    RegisterOwner { owner: Owner, audit: AuditInput },
    /// Placement binding with immutable audit entry.
    CreatePlacement {
        placement: Placement,
        audit: AuditInput,
    },
    /// Record an audited administrative action plus optional agent state / group updates.
    AdminAuditAndState {
        audit: AuditInput,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_state_update: Option<(contracts::replication::ReplicaId, NodeState)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_update: Option<ReplicaGroupRecord>,
    },
    /// Atomically commit Tier 1 failover/recovery group metadata, agent role/state flips,
    /// and an optional immutable BLAKE3 audit entry, bumping discovery revision.
    CommitFailoverUpdate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_update: Option<ReplicaGroupRecord>,
        #[serde(default)]
        agent_updates: Vec<AgentRoleUpdate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditInput>,
    },
    /// Atomically create a table schema and its initial single-partition directory snapshot.
    CreateTable {
        schema: Box<TableSchema>,
        directory: PartitionDirectorySnapshot,
        #[serde(default)]
        replica_groups: Vec<ReplicaGroupRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditInput>,
    },
    /// Atomically delete a table schema and its partition directory snapshot.
    DeleteTable {
        table_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditInput>,
    },
    /// Atomically flip a table's partition directory epoch (e.g., after online partition split).
    FlipPartitionDirectory {
        table_id: TableId,
        expected_epoch: u64,
        directory: PartitionDirectorySnapshot,
        #[serde(default)]
        replica_groups: Vec<ReplicaGroupRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditInput>,
    },
    /// Coalesced group-commit batch executed inside a single Raft replication + single KV commit.
    Batch { commands: Vec<ControllerCommand> },
    /// 1-commit ClusterMap Epoch advancement (`E -> E+1`, `min_term = E+1`) fencing failed nodes
    /// and updating affected replica groups for parallel RPO=0 agent self-promotion.
    AdvanceClusterEpoch {
        failed_agents: Vec<contracts::replication::ReplicaId>,
        reason: String,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Record async batch RPO=0 quorum promotion results from surviving agents after epoch advance.
    RecordPromotionAudit {
        epoch: u64,
        reporter_node_id: String,
        promotions: Vec<GroupPromotionResult>,
        reported_at_ms: u64,
        audit: AuditInput,
    },
    /// Persist or update a cluster placement and erasure policy record.
    UpsertPlacementPolicy {
        policy: PlacementPolicyRecord,
        audit: AuditInput,
    },
    /// Atomically transition one or more agents' durable `NodeState` (e.g. Active <-> Degraded/Maintenance).
    SetAgentsState {
        updates: Vec<(contracts::replication::ReplicaId, NodeState)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditInput>,
    },
    /// Online garbage collection of expired join tokens and expired issued certificates.
    GcExpiredState { now_ms: u64 },
    /// Append a CloudEvent to the persisted transactional outbox (`OUTBOX_EVENTS`).
    RecordOutboxEvent {
        event: CloudEvent,
        created_at_ms: u64,
    },
    /// Persist or update a webhook configuration (`HOOK_CONFIGS`) with audit trail.
    UpsertHook {
        hook: StoredHookConfig,
        audit: AuditInput,
    },
    /// Delete a webhook configuration (`HOOK_CONFIGS`) with audit trail.
    DeleteHook { hook_id: String, audit: AuditInput },
    /// Persist a dead-letter queue entry (`HOOK_DLQ`) after failed hook delivery.
    UpsertHookDlq { entry: HookDlqEntry },
    /// Remove a dead-letter queue entry (`HOOK_DLQ`) after successful replay.
    RemoveHookDlq { entry_id: String },
    /// Persist or update a tenant quota (`TENANT_QUOTAS`).
    UpsertTenantQuota {
        quota: TenantQuota,
        audit: AuditInput,
    },
    /// Persist or update an ILM lifecycle policy (`ILM_POLICIES`).
    UpsertIlmPolicy {
        policy: IlmPolicy,
        audit: AuditInput,
    },
    /// Persist or update a snapshot backup schedule (`SNAPSHOT_SCHEDULES`).
    UpsertSnapshotSchedule {
        schedule: SnapshotSchedule,
        audit: AuditInput,
    },
    /// Update cluster-wide mixed-version protocol feature gate (`OPS_STATE`) and emit outbox event.
    UpdateFeatureGate {
        gate: contracts::ops::ClusterFeatureGate,
        audit: AuditInput,
    },
    /// Persist or update live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) settings (`OPS_STATE`).
    UpsertExternalAuth {
        config: StoredExternalAuthConfig,
        audit: AuditInput,
    },
    /// Persist rotated hashed SCIM 2.0 bearer token (`OPS_STATE`) with masked preview and audit trail.
    RotateScimToken {
        token_hash: String,
        token_masked: String,
        updated_at_ms: u64,
        audit: AuditInput,
    },
    /// Atomically create a COW branch metadata entry in `OPS_STATE`.
    CreateBranch {
        req: CreateBranchReq,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Atomically mark a COW branch merged in `OPS_STATE`.
    MergeBranch {
        req: MergeBranchReq,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Atomically remove a COW branch entry from `OPS_STATE`.
    DeleteBranch {
        req: DeleteBranchReq,
        audit: AuditInput,
    },
    /// Atomically create a zero-copy unified projection catalog entry in `OPS_STATE`.
    CreateProjection {
        req: CreateProjectionReq,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Atomically remove a zero-copy unified projection catalog entry from `OPS_STATE`.
    DeleteProjection {
        req: DeleteProjectionReq,
        audit: AuditInput,
    },
    /// Atomically upsert an Auto-RAG indexing policy (and initialize stats) in `OPS_STATE`.
    UpsertAutoRagPolicy {
        req: CreateAutoRagPolicyReq,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Atomically remove an Auto-RAG indexing policy, its stats, and its DLQ entries from `OPS_STATE`.
    DeleteAutoRagPolicy {
        policy_id: String,
        audit: AuditInput,
    },
    /// Atomically record Auto-RAG cumulative stats and/or pending DLQ entries in `OPS_STATE`.
    RecordAutoRagStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stats: Option<AutoRagStats>,
        #[serde(default)]
        upsert_dlq: Vec<AutoRagDlqEntry>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditInput>,
    },
    /// Atomically replay/clear pending Auto-RAG DLQ entries in `OPS_STATE`.
    ReplayAutoRagDlq {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry_id: Option<String>,
        limit: usize,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Persist or update the cluster Ransomware Shield policy in `OPS_STATE`.
    UpsertShieldPolicy {
        policy: Box<ShieldPolicy>,
        audit: AuditInput,
    },
    /// Seal a fail-closed immutable WORM snapshot lock (`\x82worm_lock/<lock_id>`) in `OPS_STATE`.
    SealWormSnapshot {
        lock: Box<WormLockRecord>,
        audit: AuditInput,
    },
    /// Delete/expire an immutable WORM snapshot lock ONLY when `now_ms >= retain_until_ms`.
    DeleteWormSnapshot {
        lock_id: String,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Record an audited human-approved restoration from a verified WORM snapshot lock.
    RestoreWormSnapshot {
        lock_id: String,
        target_scope: String,
        target_generation: u64,
        reason: String,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Quarantine an offending principal (`\x82quarantine/<principal_id>`) in `OPS_STATE`.
    QuarantinePrincipal {
        record: Box<QuarantinedPrincipal>,
        audit: AuditInput,
    },
    /// Release a quarantined principal from `\x82quarantine/<principal_id>` in `OPS_STATE`.
    UnquarantinePrincipal {
        principal_id: String,
        now_ms: u64,
        audit: AuditInput,
    },
    /// Persist per-node scrub IOPS limit in `OPS_STATE` with BLAKE3 audit trail.
    SetScrubIops {
        config: ScrubIopsLimitRecord,
        audit: AuditInput,
    },
    /// Persist rebalance throttle bandwidth limit in `OPS_STATE` with BLAKE3 audit trail.
    SetRebalanceThrottle {
        config: RebalanceThrottleRecord,
        audit: AuditInput,
    },
}

impl ControllerCommand {
    /// Return the logical [`CommandDomain`] that owns this command.
    pub const fn domain(&self) -> CommandDomain {
        match self {
            Self::Noop | Self::Batch { .. } => CommandDomain::Control,
            Self::InitCa { .. }
            | Self::IssueJoinToken { .. }
            | Self::RevokeJoinToken { .. }
            | Self::EnrollCert { .. }
            | Self::RenewCert { .. }
            | Self::GcExpiredState { .. } => CommandDomain::Pki,
            Self::UpsertAgent { .. }
            | Self::UpsertReplicaGroup { .. }
            | Self::RegisterOwner { .. }
            | Self::CreatePlacement { .. }
            | Self::AdminAuditAndState { .. }
            | Self::CommitFailoverUpdate { .. }
            | Self::AdvanceClusterEpoch { .. }
            | Self::RecordPromotionAudit { .. }
            | Self::UpsertPlacementPolicy { .. }
            | Self::SetAgentsState { .. } => CommandDomain::Topology,
            Self::CreateTable { .. }
            | Self::DeleteTable { .. }
            | Self::FlipPartitionDirectory { .. } => CommandDomain::Tables,
            Self::RecordOutboxEvent { .. }
            | Self::UpsertHook { .. }
            | Self::DeleteHook { .. }
            | Self::UpsertHookDlq { .. }
            | Self::RemoveHookDlq { .. }
            | Self::UpsertTenantQuota { .. }
            | Self::UpsertIlmPolicy { .. }
            | Self::UpsertSnapshotSchedule { .. }
            | Self::UpdateFeatureGate { .. }
            | Self::UpsertExternalAuth { .. }
            | Self::RotateScimToken { .. }
            | Self::SetScrubIops { .. }
            | Self::SetRebalanceThrottle { .. } => CommandDomain::Ops,
            Self::CreateBranch { .. } | Self::MergeBranch { .. } | Self::DeleteBranch { .. } => {
                CommandDomain::Branches
            }
            Self::CreateProjection { .. } | Self::DeleteProjection { .. } => {
                CommandDomain::Projections
            }
            Self::UpsertAutoRagPolicy { .. }
            | Self::DeleteAutoRagPolicy { .. }
            | Self::RecordAutoRagStatus { .. }
            | Self::ReplayAutoRagDlq { .. } => CommandDomain::AutoRag,
            Self::UpsertShieldPolicy { .. }
            | Self::SealWormSnapshot { .. }
            | Self::DeleteWormSnapshot { .. }
            | Self::RestoreWormSnapshot { .. }
            | Self::QuarantinePrincipal { .. }
            | Self::UnquarantinePrincipal { .. } => CommandDomain::Shield,
        }
    }

    /// Return the exact snake_case Raft wire `cmd` tag name for this command.
    pub const fn cmd_name(&self) -> &'static str {
        match self {
            Self::Noop => "noop",
            Self::InitCa { .. } => "init_ca",
            Self::IssueJoinToken { .. } => "issue_join_token",
            Self::RevokeJoinToken { .. } => "revoke_join_token",
            Self::EnrollCert { .. } => "enroll_cert",
            Self::RenewCert { .. } => "renew_cert",
            Self::UpsertAgent { .. } => "upsert_agent",
            Self::UpsertReplicaGroup { .. } => "upsert_replica_group",
            Self::RegisterOwner { .. } => "register_owner",
            Self::CreatePlacement { .. } => "create_placement",
            Self::AdminAuditAndState { .. } => "admin_audit_and_state",
            Self::CommitFailoverUpdate { .. } => "commit_failover_update",
            Self::CreateTable { .. } => "create_table",
            Self::DeleteTable { .. } => "delete_table",
            Self::FlipPartitionDirectory { .. } => "flip_partition_directory",
            Self::Batch { .. } => "batch",
            Self::AdvanceClusterEpoch { .. } => "advance_cluster_epoch",
            Self::RecordPromotionAudit { .. } => "record_promotion_audit",
            Self::UpsertPlacementPolicy { .. } => "upsert_placement_policy",
            Self::SetAgentsState { .. } => "set_agents_state",
            Self::GcExpiredState { .. } => "gc_expired_state",
            Self::RecordOutboxEvent { .. } => "record_outbox_event",
            Self::UpsertHook { .. } => "upsert_hook",
            Self::DeleteHook { .. } => "delete_hook",
            Self::UpsertHookDlq { .. } => "upsert_hook_dlq",
            Self::RemoveHookDlq { .. } => "remove_hook_dlq",
            Self::UpsertTenantQuota { .. } => "upsert_tenant_quota",
            Self::UpsertIlmPolicy { .. } => "upsert_ilm_policy",
            Self::UpsertSnapshotSchedule { .. } => "upsert_snapshot_schedule",
            Self::UpdateFeatureGate { .. } => "update_feature_gate",
            Self::UpsertExternalAuth { .. } => "upsert_external_auth",
            Self::RotateScimToken { .. } => "rotate_scim_token",
            Self::CreateBranch { .. } => "create_branch",
            Self::MergeBranch { .. } => "merge_branch",
            Self::DeleteBranch { .. } => "delete_branch",
            Self::CreateProjection { .. } => "create_projection",
            Self::DeleteProjection { .. } => "delete_projection",
            Self::UpsertAutoRagPolicy { .. } => "upsert_auto_rag_policy",
            Self::DeleteAutoRagPolicy { .. } => "delete_auto_rag_policy",
            Self::RecordAutoRagStatus { .. } => "record_auto_rag_status",
            Self::ReplayAutoRagDlq { .. } => "replay_auto_rag_dlq",
            Self::UpsertShieldPolicy { .. } => "upsert_shield_policy",
            Self::SealWormSnapshot { .. } => "seal_worm_snapshot",
            Self::DeleteWormSnapshot { .. } => "delete_worm_snapshot",
            Self::RestoreWormSnapshot { .. } => "restore_worm_snapshot",
            Self::QuarantinePrincipal { .. } => "quarantine_principal",
            Self::UnquarantinePrincipal { .. } => "unquarantine_principal",
            Self::SetScrubIops { .. } => "set_scrub_iops",
            Self::SetRebalanceThrottle { .. } => "set_rebalance_throttle",
        }
    }

    /// Whether this command carries an audit record (or at least one audited sub-command).
    pub fn has_audit(&self) -> bool {
        match self {
            Self::Noop
            | Self::InitCa { .. }
            | Self::UpsertAgent { .. }
            | Self::UpsertReplicaGroup { .. }
            | Self::GcExpiredState { .. }
            | Self::RecordOutboxEvent { .. }
            | Self::UpsertHookDlq { .. }
            | Self::RemoveHookDlq { .. } => false,
            Self::Batch { commands } => commands.iter().any(Self::has_audit),
            Self::CommitFailoverUpdate { audit, .. }
            | Self::CreateTable { audit, .. }
            | Self::DeleteTable { audit, .. }
            | Self::FlipPartitionDirectory { audit, .. }
            | Self::SetAgentsState { audit, .. }
            | Self::RecordAutoRagStatus { audit, .. } => audit.is_some(),
            _ => true,
        }
    }
}
