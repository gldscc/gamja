use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    agent::NodeState,
    auto_rag::{AutoRagDlqEntry, AutoRagStats, CreateAutoRagPolicyReq},
    branch::{CreateBranchReq, DeleteBranchReq, MergeBranchReq},
    controller::{AgentRecord, AuditEntry, PlacementPolicyRecord, ReplicaGroupRecord},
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
