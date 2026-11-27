use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, AuditEntry, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{
        CloudEvent, HookConfig, HookDlqEntry, HookEventFilter, HookTargetPreset, HookUpsertRequest,
        mask_secret,
    },
    ops::{ClusterFeatureGate, IlmPolicy, SnapshotSchedule, TenantQuota},
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use transport::control::{GroupPromotionResult, Owner, Placement};

const fn default_cluster_epoch() -> u64 {
    1
}

const fn default_true() -> bool {
    true
}

/// Persisted webhook target configuration (`HOOK_CONFIGS` table); `Debug` redacts `secret`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredHookConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub preset: HookTargetPreset,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub dedup_window_secs: u64,
    #[serde(default)]
    pub filter: HookEventFilter,
}

impl StoredHookConfig {
    pub fn from_upsert(req: &HookUpsertRequest) -> Self {
        Self {
            id: req.id.clone(),
            name: req.name.clone(),
            preset: req.preset,
            url: req.url.clone(),
            secret: req.secret.clone(),
            enabled: req.enabled,
            dedup_window_secs: req.dedup_window_secs,
            filter: req.filter.clone(),
        }
    }

    pub fn to_upsert_request(&self) -> HookUpsertRequest {
        HookUpsertRequest {
            id: self.id.clone(),
            name: self.name.clone(),
            preset: self.preset,
            url: self.url.clone(),
            secret: self.secret.clone(),
            enabled: self.enabled,
            dedup_window_secs: self.dedup_window_secs,
            filter: self.filter.clone(),
        }
    }

    pub fn to_masked_config(&self) -> HookConfig {
        HookConfig {
            id: self.id.clone(),
            name: self.name.clone(),
            preset: self.preset,
            url: self.url.clone(),
            secret_masked: self.secret.as_deref().map(mask_secret),
            enabled: self.enabled,
            dedup_window_secs: self.dedup_window_secs,
            filter: self.filter.clone(),
        }
    }
}

impl fmt::Debug for StoredHookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredHookConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("preset", &self.preset)
            .field("url", &self.url)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("enabled", &self.enabled)
            .field("dedup_window_secs", &self.dedup_window_secs)
            .field("filter", &self.filter)
            .finish()
    }
}

/// Durable consensus, discovery revision, and audit-chain cursor persisted in `raft_meta`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaftMeta {
    pub current_term: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voted_for: Option<ReplicaId>,
    pub committed_order: u64,
    pub applied_order: u64,
    pub applied_term: u64,
    pub revision: u64,
    pub audit_head_seq: u64,
    pub audit_head_hash: [u8; 32],
    #[serde(default)]
    pub next_table_id: u64,
    #[serde(default)]
    pub next_partition_id: u64,
    #[serde(default = "default_cluster_epoch")]
    pub cluster_epoch: u64,
    #[serde(default)]
    pub outbox_head_seq: u64,
}

impl Default for RaftMeta {
    fn default() -> Self {
        Self {
            current_term: 0,
            voted_for: None,
            committed_order: 0,
            applied_order: 0,
            applied_term: 0,
            revision: 0,
            audit_head_seq: 0,
            audit_head_hash: [0; 32],
            next_table_id: 0,
            next_partition_id: 0,
            cluster_epoch: default_cluster_epoch(),
            outbox_head_seq: 0,
        }
    }
}

/// Atomic per-agent role/state update applied alongside a Tier 1 failover or recovery commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRoleUpdate {
    pub replica_id: ReplicaId,
    pub role: ReplicaRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_state: Option<NodeState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<AuthorityTerm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_order: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ms: Option<u64>,
}

/// Deterministic state-machine command replicated inside `ReplicatedBatch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    UpsertAgent { record: Box<AgentRecord> },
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
        agent_state_update: Option<(ReplicaId, NodeState)>,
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
        failed_agents: Vec<ReplicaId>,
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
        updates: Vec<(ReplicaId, NodeState)>,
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
        gate: ClusterFeatureGate,
        audit: AuditInput,
    },
}

/// Result produced by deterministically applying one `ControllerCommand`.
#[derive(Clone, Debug)]
pub enum ApplyOutcome {
    Ok {
        revision: u64,
        audit: Option<Box<AuditEntry>>,
    },
    Rejected {
        kind: RejectedKind,
        message: String,
    },
    Batch(Vec<ApplyOutcome>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectedKind {
    NotFound,
    Unauthorized,
    Conflict,
    InvalidArgument,
    ResourceExhausted,
}

impl ApplyOutcome {
    pub fn into_result(self) -> Result<(u64, Option<AuditEntry>)> {
        match self {
            Self::Ok { revision, audit } => Ok((revision, audit.map(|b| *b))),
            Self::Rejected { kind, message } => Err(match kind {
                RejectedKind::NotFound => Error::NotFound,
                RejectedKind::Unauthorized => Error::Unauthorized,
                RejectedKind::Conflict => Error::Conflict(message),
                RejectedKind::InvalidArgument => {
                    Error::InvalidArgument("controller state transition rejected")
                }
                RejectedKind::ResourceExhausted => Error::ResourceExhausted(message),
            }),
            Self::Batch(items) => match items.into_iter().last() {
                Some(last) => last.into_result(),
                None => Ok((0, None)),
            },
        }
    }
}
