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

/// Audit payload requirement for a [`ControllerCommand`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandAuditMode {
    /// Command carries no audit record.
    None,
    /// Command carries an optional `audit: Option<AuditInput>` field.
    Optional,
    /// Command always carries a required `audit: AuditInput` field.
    Required,
    /// Coalesced batch whose audit presence is delegated to its nested commands.
    Batch,
}

/// Static single-source-of-truth metadata entry for one [`ControllerCommand`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandMetadata {
    /// Exact snake_case Raft wire `cmd` tag name.
    pub cmd_name: &'static str,
    /// Logical ownership domain of this command.
    pub domain: CommandDomain,
    /// Audit payload classification for this command.
    pub audit_mode: CommandAuditMode,
}

macro_rules! register_controller_commands {
    (
        $(
            $domain:ident => {
                $( $variant:ident $( ($kind:ident) )? => ($cmd_name:literal, $audit:ident) ),* $(,)?
            }
        ),* $(,)?
    ) => {
        impl ControllerCommand {
            /// Complete static metadata table for all [`ControllerCommand`] variants.
            pub const METADATA: &'static [CommandMetadata] = &[
                $(
                    $(
                        CommandMetadata {
                            cmd_name: $cmd_name,
                            domain: CommandDomain::$domain,
                            audit_mode: register_controller_commands!(@audit_mode $audit),
                        },
                    )*
                )*
            ];

            /// Look up static metadata by the exact snake_case Raft wire `cmd` tag name.
            pub fn metadata_by_name(cmd_name: &str) -> Option<CommandMetadata> {
                Self::METADATA
                    .iter()
                    .copied()
                    .find(|meta| meta.cmd_name == cmd_name)
            }

            /// Return the static [`CommandMetadata`] for this command.
            pub const fn metadata(&self) -> CommandMetadata {
                register_controller_commands!(
                    @match_meta self; []
                    $( $( ($domain, $variant $( ($kind) )?, $cmd_name, $audit), )* )*
                )
            }

            /// Return the logical [`CommandDomain`] that owns this command.
            pub const fn domain(&self) -> CommandDomain {
                self.metadata().domain
            }

            /// Return the exact snake_case Raft wire `cmd` tag name for this command.
            pub const fn cmd_name(&self) -> &'static str {
                self.metadata().cmd_name
            }

            /// Whether this command carries an audit record (or at least one audited sub-command).
            pub fn has_audit(&self) -> bool {
                register_controller_commands!(
                    @match_audit self; []
                    $( $( ($variant $( ($kind) )?, $audit), )* )*
                )
            }
        }
    };

    (@audit_mode none) => { CommandAuditMode::None };
    (@audit_mode optional) => { CommandAuditMode::Optional };
    (@audit_mode required) => { CommandAuditMode::Required };
    (@audit_mode batch) => { CommandAuditMode::Batch };

    (@build_match $target:expr; $( $pat:pat => $body:expr, )*) => {
        match $target {
            $( $pat => $body, )*
        }
    };

    (@match_meta $target:expr; [ $( $acc:tt )* ] ($domain:ident, $variant:ident (unit), $cmd_name:literal, $audit:ident), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_meta $target;
            [
                $( $acc )*
                Self::$variant => CommandMetadata {
                    cmd_name: $cmd_name,
                    domain: CommandDomain::$domain,
                    audit_mode: register_controller_commands!(@audit_mode $audit),
                },
            ]
            $( $rest )*
        )
    };
    (@match_meta $target:expr; [ $( $acc:tt )* ] ($domain:ident, $variant:ident, $cmd_name:literal, $audit:ident), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_meta $target;
            [
                $( $acc )*
                Self::$variant { .. } => CommandMetadata {
                    cmd_name: $cmd_name,
                    domain: CommandDomain::$domain,
                    audit_mode: register_controller_commands!(@audit_mode $audit),
                },
            ]
            $( $rest )*
        )
    };
    (@match_meta $target:expr; [ $( $acc:tt )* ]) => {
        register_controller_commands!(@build_match $target; $( $acc )*)
    };

    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident (unit), none), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant => false, ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident, none), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant { .. } => false, ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident, required), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [
                $( $acc )*
                Self::$variant { audit, .. } => {
                    let _: &AuditInput = audit;
                    true
                },
            ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident, optional), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant { audit, .. } => audit.is_some(), ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident, batch), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant { commands } => commands.iter().any(Self::has_audit), ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ]) => {
        register_controller_commands!(@build_match $target; $( $acc )*)
    };
}

register_controller_commands! {
    Control => {
        Noop(unit) => ("noop", none),
        Batch => ("batch", batch),
    },
    Pki => {
        InitCa => ("init_ca", none),
        IssueJoinToken => ("issue_join_token", required),
        RevokeJoinToken => ("revoke_join_token", required),
        EnrollCert => ("enroll_cert", required),
        RenewCert => ("renew_cert", required),
        GcExpiredState => ("gc_expired_state", none),
    },
    Topology => {
        UpsertAgent => ("upsert_agent", none),
        UpsertReplicaGroup => ("upsert_replica_group", none),
        RegisterOwner => ("register_owner", required),
        CreatePlacement => ("create_placement", required),
        AdminAuditAndState => ("admin_audit_and_state", required),
        CommitFailoverUpdate => ("commit_failover_update", optional),
        AdvanceClusterEpoch => ("advance_cluster_epoch", required),
        RecordPromotionAudit => ("record_promotion_audit", required),
        UpsertPlacementPolicy => ("upsert_placement_policy", required),
        SetAgentsState => ("set_agents_state", optional),
    },
    Tables => {
        CreateTable => ("create_table", optional),
        DeleteTable => ("delete_table", optional),
        FlipPartitionDirectory => ("flip_partition_directory", optional),
    },
    Ops => {
        RecordOutboxEvent => ("record_outbox_event", none),
        UpsertHook => ("upsert_hook", required),
        DeleteHook => ("delete_hook", required),
        UpsertHookDlq => ("upsert_hook_dlq", none),
        RemoveHookDlq => ("remove_hook_dlq", none),
        UpsertTenantQuota => ("upsert_tenant_quota", required),
        UpsertIlmPolicy => ("upsert_ilm_policy", required),
        UpsertSnapshotSchedule => ("upsert_snapshot_schedule", required),
        UpdateFeatureGate => ("update_feature_gate", required),
        UpsertExternalAuth => ("upsert_external_auth", required),
        RotateScimToken => ("rotate_scim_token", required),
        SetScrubIops => ("set_scrub_iops", required),
        SetRebalanceThrottle => ("set_rebalance_throttle", required),
    },
    Branches => {
        CreateBranch => ("create_branch", required),
        MergeBranch => ("merge_branch", required),
        DeleteBranch => ("delete_branch", required),
    },
    Projections => {
        CreateProjection => ("create_projection", required),
        DeleteProjection => ("delete_projection", required),
    },
    AutoRag => {
        UpsertAutoRagPolicy => ("upsert_auto_rag_policy", required),
        DeleteAutoRagPolicy => ("delete_auto_rag_policy", required),
        RecordAutoRagStatus => ("record_auto_rag_status", optional),
        ReplayAutoRagDlq => ("replay_auto_rag_dlq", required),
    },
    Shield => {
        UpsertShieldPolicy => ("upsert_shield_policy", required),
        SealWormSnapshot => ("seal_worm_snapshot", required),
        DeleteWormSnapshot => ("delete_worm_snapshot", required),
        RestoreWormSnapshot => ("restore_worm_snapshot", required),
        QuarantinePrincipal => ("quarantine_principal", required),
        UnquarantinePrincipal => ("unquarantine_principal", required),
    },
}
