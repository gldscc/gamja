use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    agent::NodeState,
    auto_rag::{AutoRagDlqEntry, AutoRagStats, CreateAutoRagPolicyReq, MAX_AUTO_RAG_ID_BYTES},
    branch::{CreateBranchReq, DeleteBranchReq, MergeBranchReq},
    controller::{AdminOpKind, AgentRecord, AuditEntry, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{
        CloudEvent, HookConfig, HookDlqEntry, HookEventFilter, HookTargetPreset, HookUpsertRequest,
        mask_secret,
    },
    ops::{
        ClusterFeatureGate, ExternalAuthConfig, ExternalAuthUpsertReq, IlmPolicy,
        OidcExternalAuthConfig, OidcPreset, SamlExternalAuthConfig, ScimExternalAuthConfig,
        SnapshotSchedule, TenantQuota,
    },
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
    unified_view::{CreateProjectionReq, DeleteProjectionReq},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use transport::control::{
    GroupPromotionResult, Owner, Placement, RebalanceThrottleRecord, ScrubIopsLimitRecord,
};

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

/// Persisted OIDC configuration with unmasked secret redacted in `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredOidcAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub preset: OidcPreset,
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub admin_claim: String,
    #[serde(default)]
    pub admin_value: String,
}

impl fmt::Debug for StoredOidcAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredOidcAuthConfig")
            .field("enabled", &self.enabled)
            .field("preset", &self.preset)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("admin_claim", &self.admin_claim)
            .field("admin_value", &self.admin_value)
            .finish()
    }
}

/// Persisted SCIM 2.0 auth configuration holding only a BLAKE3 token hash + masked preview.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredScimAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_masked: Option<String>,
}

impl fmt::Debug for StoredScimAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredScimAuthConfig")
            .field("enabled", &self.enabled)
            .field("token_hash", &self.token_hash.as_ref().map(|_| "[HASH]"))
            .field("token_masked", &self.token_masked)
            .finish()
    }
}

/// Durable External Auth configuration (`OPS_STATE` table); secrets never appear in `Debug` or API getters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredExternalAuthConfig {
    #[serde(default)]
    pub oidc: StoredOidcAuthConfig,
    #[serde(default)]
    pub saml: SamlExternalAuthConfig,
    #[serde(default)]
    pub scim: StoredScimAuthConfig,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl StoredExternalAuthConfig {
    pub fn from_upsert(req: &ExternalAuthUpsertReq, prev: &Self, now_ms: u64) -> Self {
        let secret = match &req.oidc.client_secret {
            Some(s) if !s.is_empty() => Some(s.clone()),
            _ => prev.oidc.client_secret.clone(),
        };
        Self {
            oidc: StoredOidcAuthConfig {
                enabled: req.oidc.enabled,
                preset: req.oidc.preset,
                issuer_url: req.oidc.issuer_url.trim().to_owned(),
                client_id: req.oidc.client_id.trim().to_owned(),
                client_secret: secret,
                admin_claim: req.oidc.admin_claim.trim().to_owned(),
                admin_value: req.oidc.admin_value.trim().to_owned(),
            },
            saml: SamlExternalAuthConfig {
                enabled: req.saml.enabled,
                idp_metadata_url: req
                    .saml
                    .idp_metadata_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                idp_metadata_xml: req
                    .saml
                    .idp_metadata_xml
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                sp_entity_id: req
                    .saml
                    .sp_entity_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                acs_url: None,
            },
            scim: StoredScimAuthConfig {
                enabled: req.scim.enabled,
                token_hash: prev.scim.token_hash.clone(),
                token_masked: prev.scim.token_masked.clone(),
            },
            updated_at_ms: now_ms,
        }
    }

    pub fn to_masked_config(&self) -> ExternalAuthConfig {
        ExternalAuthConfig {
            oidc: OidcExternalAuthConfig {
                enabled: self.oidc.enabled,
                preset: self.oidc.preset,
                issuer_url: self.oidc.issuer_url.clone(),
                client_id: self.oidc.client_id.clone(),
                client_secret_masked: self.oidc.client_secret.as_deref().map(mask_secret),
                admin_claim: self.oidc.admin_claim.clone(),
                admin_value: self.oidc.admin_value.clone(),
            },
            saml: self.saml.clone(),
            scim: ScimExternalAuthConfig {
                enabled: self.scim.enabled,
                token_masked: self.scim.token_masked.clone(),
                scim_endpoint: None,
            },
            updated_at_ms: self.updated_at_ms,
        }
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

/// Validate an Auto-RAG identifier (`policy_id` or `entry_id`).
pub(in crate::store) fn validate_autorag_id(id: &str) -> std::result::Result<(), &'static str> {
    if id.is_empty()
        || id.len() > MAX_AUTO_RAG_ID_BYTES
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("invalid Auto-RAG policy_id");
    }
    Ok(())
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

    /// Validate stateless command invariants, returning a structured rejection reason on failure.
    pub(in crate::store) fn validate_payload(
        &self,
    ) -> std::result::Result<(), (RejectedKind, String)> {
        match self.domain() {
            CommandDomain::Control => self.validate_control(),
            CommandDomain::Pki => self.validate_pki(),
            CommandDomain::Topology => self.validate_topology(),
            CommandDomain::Tables => self.validate_tables(),
            CommandDomain::Ops => self.validate_ops(),
            CommandDomain::Branches => self.validate_branches(),
            CommandDomain::Projections => self.validate_projections(),
            CommandDomain::AutoRag => self.validate_autorag(),
            CommandDomain::Shield => self.validate_shield(),
        }
    }

    /// Public validation entrypoint returning `model::Result<()>`.
    pub fn validate(&self) -> Result<()> {
        self.validate_payload()
            .map_err(|(kind, message)| match kind {
                RejectedKind::NotFound => Error::NotFound,
                RejectedKind::Unauthorized => Error::Unauthorized,
                RejectedKind::Conflict => Error::Conflict(message),
                RejectedKind::InvalidArgument => {
                    Error::InvalidArgument("controller command validation failed")
                }
                RejectedKind::ResourceExhausted => Error::ResourceExhausted(message),
            })
    }

    fn validate_control(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::Noop => Ok(()),
            Self::Batch { commands } => {
                for cmd in commands {
                    cmd.validate_payload()?;
                }
                Ok(())
            }
            _ => Err(invalid_domain_arg("unexpected non-control command")),
        }
    }

    fn validate_pki(&self) -> std::result::Result<(), (RejectedKind, String)> {
        let _ = self;
        Ok(())
    }

    fn validate_topology(&self) -> std::result::Result<(), (RejectedKind, String)> {
        if let Self::UpsertPlacementPolicy { policy, .. } = self {
            policy.validate().map_err(map_invalid_arg)?;
        }
        Ok(())
    }

    fn validate_tables(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::CreateTable {
                schema,
                directory,
                replica_groups,
                ..
            } => {
                schema.validate().map_err(map_invalid_arg)?;
                directory.validate().map_err(map_invalid_arg)?;
                if directory.table_id != schema.id {
                    return Err(invalid_domain_arg(
                        "partition directory table_id mismatches table schema id",
                    ));
                }
                for group in replica_groups {
                    group.validate().map_err(map_invalid_arg)?;
                }
                Ok(())
            }
            Self::FlipPartitionDirectory {
                table_id,
                directory,
                replica_groups,
                ..
            } => {
                table_id.validate().map_err(map_invalid_arg)?;
                directory.validate().map_err(map_invalid_arg)?;
                if directory.table_id != *table_id {
                    return Err(invalid_domain_arg(
                        "partition directory table_id mismatches target table_id",
                    ));
                }
                for group in replica_groups {
                    group.validate().map_err(map_invalid_arg)?;
                }
                Ok(())
            }
            Self::DeleteTable { .. } => Ok(()),
            _ => Err(invalid_domain_arg("unexpected non-tables command")),
        }
    }

    fn validate_ops(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::RecordOutboxEvent { event, .. } => event.validate().map_err(map_invalid_arg),
            Self::UpsertHook { hook, .. } => {
                hook.to_upsert_request().validate().map_err(map_invalid_arg)
            }
            Self::UpsertTenantQuota { quota, .. } => quota.validate().map_err(map_invalid_arg),
            Self::UpsertIlmPolicy { policy, .. } => policy.validate().map_err(map_invalid_arg),
            Self::UpsertSnapshotSchedule { schedule, .. } => {
                schedule.validate().map_err(map_invalid_arg)
            }
            Self::SetScrubIops { config, .. } => (AdminOpKind::AdjustScrubIops {
                target_node_id: config.target_node_id.clone(),
                iops_limit: config.iops_limit,
            })
            .validate()
            .map_err(map_invalid_arg),
            Self::SetRebalanceThrottle { config, .. } => (AdminOpKind::SetRebalanceThrottle {
                target: config.target.clone(),
                mbps: config.mbps,
            })
            .validate()
            .map_err(map_invalid_arg),
            _ => Ok(()),
        }
    }

    fn validate_branches(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::CreateBranch { req, .. } => req.validate().map_err(map_invalid_arg),
            Self::MergeBranch { req, .. } => req.validate().map_err(map_invalid_arg),
            Self::DeleteBranch { req, .. } => req.validate().map_err(map_invalid_arg),
            _ => Err(invalid_domain_arg("unexpected non-branches command")),
        }
    }

    fn validate_projections(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::CreateProjection { req, .. } => req.validate().map_err(map_invalid_arg),
            Self::DeleteProjection { req, .. } => req.validate().map_err(map_invalid_arg),
            _ => Err(invalid_domain_arg("unexpected non-projections command")),
        }
    }

    fn validate_autorag(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::UpsertAutoRagPolicy { req, now_ms, .. } => {
                let policy = req.clone().into_policy(*now_ms).map_err(map_invalid_arg)?;
                policy.validate().map_err(map_invalid_arg)
            }
            Self::DeleteAutoRagPolicy { policy_id, .. } => {
                validate_autorag_id(policy_id).map_err(invalid_domain_arg)
            }
            Self::RecordAutoRagStatus {
                stats, upsert_dlq, ..
            } => {
                if let Some(s) = stats {
                    validate_autorag_id(&s.policy_id).map_err(invalid_domain_arg)?;
                }
                for entry in upsert_dlq {
                    validate_autorag_id(&entry.policy_id).map_err(invalid_domain_arg)?;
                    validate_autorag_id(&entry.entry_id).map_err(invalid_domain_arg)?;
                }
                Ok(())
            }
            Self::ReplayAutoRagDlq {
                policy_id,
                entry_id,
                ..
            } => {
                if let Some(pid) = policy_id.as_deref() {
                    validate_autorag_id(pid).map_err(invalid_domain_arg)?;
                }
                if let Some(eid) = entry_id.as_deref() {
                    validate_autorag_id(eid).map_err(invalid_domain_arg)?;
                }
                Ok(())
            }
            _ => Err(invalid_domain_arg("unexpected non-autorag command")),
        }
    }

    fn validate_shield(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::UpsertShieldPolicy { policy, .. } => policy.validate().map_err(map_invalid_arg),
            Self::SealWormSnapshot { lock, .. } => lock.validate().map_err(map_invalid_arg),
            Self::DeleteWormSnapshot { .. } => Ok(()),
            Self::RestoreWormSnapshot {
                target_scope,
                reason,
                ..
            } => {
                if target_scope.trim().is_empty() || reason.trim().is_empty() {
                    return Err(invalid_domain_arg(
                        "restore target_scope and reason must be non-empty",
                    ));
                }
                Ok(())
            }
            Self::QuarantinePrincipal { record, .. } => record.validate().map_err(map_invalid_arg),
            Self::UnquarantinePrincipal { principal_id, .. } => {
                if principal_id.trim().is_empty() {
                    return Err(invalid_domain_arg("principal_id must be non-empty"));
                }
                Ok(())
            }
            _ => Err(invalid_domain_arg("unexpected non-shield command")),
        }
    }
}

fn invalid_domain_arg(message: impl Into<String>) -> (RejectedKind, String) {
    (RejectedKind::InvalidArgument, message.into())
}

fn map_invalid_arg(err: impl fmt::Display) -> (RejectedKind, String) {
    (RejectedKind::InvalidArgument, err.to_string())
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        branch::{BranchId, BranchScope},
        controller::PeerRole,
        events::EventSeverity,
        replication::ReplicaGroupId,
        security_shield::ShieldPolicy,
        table::{
            AttributeType, KeyAttribute, KeySchema, PartitionId, PartitionRange,
            ProvisionedThroughput,
        },
        unified_view::{
            MountProjectionSpec, ProjectionId, ProjectionMode, ProjectionRbacScope,
            ProjectionSource,
        },
    };
    use std::collections::HashSet;

    fn test_audit(action: &str) -> AuditInput {
        AuditInput {
            timestamp_ms: 1_700_000_000_000,
            actor: "admin".into(),
            actor_role: PeerRole::CliAdmin,
            action: action.into(),
            target: "target-1".into(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: "test audit".into(),
        }
    }

    fn representative_commands() -> Vec<(CommandDomain, &'static str, ControllerCommand)> {
        let tid = TableId(42);
        let dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([9; 16]),
                epoch: 1,
            }],
        };
        let schema = TableSchema {
            id: tid,
            name: "docs".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_000,
        };

        vec![
            (CommandDomain::Control, "noop", ControllerCommand::Noop),
            (
                CommandDomain::Control,
                "batch",
                ControllerCommand::Batch {
                    commands: vec![
                        ControllerCommand::Noop,
                        ControllerCommand::GcExpiredState { now_ms: 999 },
                    ],
                },
            ),
            (
                CommandDomain::Pki,
                "init_ca",
                ControllerCommand::InitCa {
                    root: CaRootRecord {
                        cluster_id: "c1".into(),
                        root_cert_pem: "pem".into(),
                        root_key_pkcs8_der: vec![1, 2, 3],
                        ski: [4; 20],
                        ca_sha256_pin: [5; 32],
                        next_serial: 1,
                    },
                },
            ),
            (
                CommandDomain::Pki,
                "gc_expired_state",
                ControllerCommand::GcExpiredState { now_ms: 5_000 },
            ),
            (
                CommandDomain::Topology,
                "set_agents_state",
                ControllerCommand::SetAgentsState {
                    updates: vec![(ReplicaId([1; 16]), NodeState::Maintenance)],
                    audit: Some(test_audit("set_agents_state")),
                },
            ),
            (
                CommandDomain::Topology,
                "upsert_placement_policy",
                ControllerCommand::UpsertPlacementPolicy {
                    policy: PlacementPolicyRecord {
                        policy_id: "default".into(),
                        ..PlacementPolicyRecord::default()
                    },
                    audit: test_audit("upsert_placement_policy"),
                },
            ),
            (
                CommandDomain::Tables,
                "create_table",
                ControllerCommand::CreateTable {
                    schema: Box::new(schema),
                    directory: dir,
                    replica_groups: Vec::new(),
                    audit: Some(test_audit("create_table")),
                },
            ),
            (
                CommandDomain::Tables,
                "delete_table",
                ControllerCommand::DeleteTable {
                    table_name: "docs".into(),
                    audit: None,
                },
            ),
            (
                CommandDomain::Ops,
                "record_outbox_event",
                ControllerCommand::RecordOutboxEvent {
                    event: CloudEvent::new(
                        "evt-1",
                        "gamja-controller/admin",
                        "io.gamja.ops.test",
                        1_700_000_000_000,
                        "subj",
                        EventSeverity::Info,
                        serde_json::json!({"ok": true}),
                    ),
                    created_at_ms: 1_700_000_000_000,
                },
            ),
            (
                CommandDomain::Ops,
                "set_scrub_iops",
                ControllerCommand::SetScrubIops {
                    config: ScrubIopsLimitRecord {
                        target_node_id: "node-1".into(),
                        iops_limit: 500,
                        updated_at_ms: 1_000,
                    },
                    audit: test_audit("set_scrub_iops"),
                },
            ),
            (
                CommandDomain::Branches,
                "create_branch",
                ControllerCommand::CreateBranch {
                    req: CreateBranchReq {
                        branch_id: BranchId::parse("exp/test").expect("branch id"),
                        parent_branch: None,
                        scope: BranchScope::Table("docs".into()),
                        as_of: None,
                    },
                    now_ms: 1_000,
                    audit: test_audit("create_branch"),
                },
            ),
            (
                CommandDomain::Projections,
                "create_projection",
                ControllerCommand::CreateProjection {
                    req: CreateProjectionReq::new(MountProjectionSpec {
                        projection_id: ProjectionId::parse("proj-1").expect("proj id"),
                        export_path: "/lake/test".into(),
                        source: ProjectionSource::S3Bucket {
                            bucket: "bucket-a".into(),
                            prefix: String::new(),
                        },
                        mode: ProjectionMode::ReadOnly,
                        rbac: ProjectionRbacScope {
                            owner_principal: "alice".into(),
                            allowed_principals: Vec::new(),
                            allow_read_roles: vec!["reader".into()],
                            allow_write_roles: Vec::new(),
                            read_only_for_non_owners: true,
                        },
                        entries: Vec::new(),
                    }),
                    now_ms: 1_000,
                    audit: test_audit("create_projection"),
                },
            ),
            (
                CommandDomain::AutoRag,
                "upsert_auto_rag_policy",
                ControllerCommand::UpsertAutoRagPolicy {
                    req: CreateAutoRagPolicyReq {
                        policy_id: "rag-docs".into(),
                        source_bucket: "bucket-a".into(),
                        prefix_filter: String::new(),
                        target_table: "docs_chunks".into(),
                        vector_index_name: None,
                        sparse_index_name: None,
                        chunk_tokens: 512,
                        chunk_overlap: 64,
                        sparse_bm25: true,
                        dense_embed: None,
                        max_object_bytes: 1_048_576,
                        enabled: true,
                    },
                    now_ms: 1_000,
                    audit: test_audit("upsert_auto_rag_policy"),
                },
            ),
            (
                CommandDomain::Shield,
                "upsert_shield_policy",
                ControllerCommand::UpsertShieldPolicy {
                    policy: Box::new(ShieldPolicy {
                        enabled: true,
                        ..ShieldPolicy::default()
                    }),
                    audit: test_audit("upsert_shield_policy"),
                },
            ),
        ]
    }

    #[test]
    fn serde_round_trip_and_domain_classification_cover_all_domains() {
        let samples = representative_commands();
        let mut seen_domains = HashSet::new();

        for (expected_domain, expected_tag, cmd) in samples {
            seen_domains.insert(expected_domain);
            assert_eq!(cmd.domain(), expected_domain);
            assert_eq!(cmd.cmd_name(), expected_tag);
            assert!(
                cmd.validate().is_ok(),
                "expected valid command {expected_tag}"
            );

            let bytes = serde_json::to_vec(&cmd).expect("serialize command");
            let value: serde_json::Value =
                serde_json::from_slice(&bytes).expect("decode json value");
            assert_eq!(
                value.get("cmd").and_then(|v| v.as_str()),
                Some(expected_tag),
                "wire cmd tag mismatch for {expected_tag}"
            );

            let decoded: ControllerCommand =
                serde_json::from_slice(&bytes).expect("round-trip deserialize");
            assert_eq!(decoded, cmd, "round-trip mismatch for {expected_tag}");
        }

        for domain in CommandDomain::ALL {
            assert!(
                seen_domains.contains(&domain),
                "missing representative test command for domain {domain}"
            );
        }
    }

    #[test]
    fn raft_on_disk_wire_format_and_deny_unknown_fields_remain_strict() {
        let raw_noop = r#"{"cmd":"noop"}"#;
        let noop: ControllerCommand = serde_json::from_str(raw_noop).expect("decode noop");
        assert_eq!(noop, ControllerCommand::Noop);
        assert!(!noop.has_audit());

        let raw_gc = r#"{"cmd":"gc_expired_state","now_ms":12345}"#;
        let gc: ControllerCommand = serde_json::from_str(raw_gc).expect("decode gc");
        assert_eq!(gc, ControllerCommand::GcExpiredState { now_ms: 12345 });
        assert_eq!(gc.domain(), CommandDomain::Pki);

        let raw_delete_table = r#"{"cmd":"delete_table","table_name":"users"}"#;
        let del: ControllerCommand =
            serde_json::from_str(raw_delete_table).expect("decode legacy delete_table");
        assert_eq!(
            del,
            ControllerCommand::DeleteTable {
                table_name: "users".into(),
                audit: None,
            }
        );

        let unknown_field = r#"{"cmd":"gc_expired_state","now_ms":1,"unexpected":true}"#;
        assert!(serde_json::from_str::<ControllerCommand>(unknown_field).is_err());
    }

    #[test]
    fn per_domain_validation_rejects_invalid_payloads_including_nested_batch() {
        let bad_autorag = ControllerCommand::DeleteAutoRagPolicy {
            policy_id: "../escape".into(),
            audit: test_audit("delete_autorag"),
        };
        assert_eq!(bad_autorag.domain(), CommandDomain::AutoRag);
        assert!(matches!(
            bad_autorag.validate_payload(),
            Err((RejectedKind::InvalidArgument, _))
        ));

        let bad_shield = ControllerCommand::UnquarantinePrincipal {
            principal_id: "   ".into(),
            now_ms: 10,
            audit: test_audit("unquarantine"),
        };
        assert_eq!(bad_shield.domain(), CommandDomain::Shield);
        assert!(matches!(
            bad_shield.validate_payload(),
            Err((RejectedKind::InvalidArgument, _))
        ));

        let batch = ControllerCommand::Batch {
            commands: vec![ControllerCommand::Noop, bad_shield],
        };
        assert!(batch.has_audit());
        assert!(batch.validate().is_err());
    }
}
