//! Layers 3 & 4 of 4-Layer Guarded Admin Ops:
//! - Layer 3: 2-step confirmation (`POST /console/api/admin/ops/preview` returns an HMAC-SHA256
//!   60s `confirmation_token` bound to `(session_id, actor, canonical_command)` + impact summary;
//!   `POST /console/api/admin/ops` verifies token signature, expiry, and typed target confirmation).
//! - Layer 4: Immutable BLAKE3 hash-chained audit log via `gamja-controller:7443/v1/ctrl/admin/execute`
//!   (or explicit `allow_direct_admin` direct-agent execution with local hash-chained audit ring).

use crate::{decode_hex, encode_hex, table_admin};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::{
    agent::{
        AgentAdmin, DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcRequest, PromotePeer,
        PromoteTermRequest, SealSegmentRequest, StepDownRequest,
    },
    controller::{
        AdminOpKind, AdminOpReply, AdminOpRequest, AuditEntry, AuditListReply, AuditListRequest,
        JoinTokenSpec, PeerRole, validate_node_id,
    },
    replication::{AuthorityTerm, ReplicaGroupId, SegmentId},
};
use hmac::{Hmac, Mac};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use transport::{AgentPool, ControllerClient};
use zeroize::Zeroizing;

pub const CONFIRMATION_TTL_SECS: u64 = 60;
const MAX_DIRECT_AUDIT_RING: usize = 1024;

const fn default_join_ttl() -> u64 {
    3_600
}
const fn default_join_uses() -> u32 {
    1
}
const fn default_gc_timeout_ms() -> u64 {
    5_000
}
const fn default_step_down_timeout_ms() -> u64 {
    10_000
}

/// Canonical console administrative operation payload accepted by preview & execute endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConsoleAdminOp {
    JoinTokenIssue {
        role: PeerRole,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_hint: Option<String>,
        #[serde(default = "default_join_ttl")]
        ttl_secs: u64,
        #[serde(default = "default_join_uses")]
        max_uses: u32,
    },
    JoinTokenRevoke {
        token_id: String,
    },
    NodeCordon {
        target_node_id: String,
        #[serde(default)]
        reason: String,
    },
    NodeUncordon {
        target_node_id: String,
        #[serde(default)]
        reason: String,
    },
    NodeDrain {
        target_node_id: String,
        #[serde(default)]
        reason: String,
    },
    NodeMaintenance {
        target_node_id: String,
        #[serde(default)]
        reason: String,
    },
    ReplStepDown {
        target_node_id: String,
        group: String,
        expected_term: u64,
        #[serde(default = "default_step_down_timeout_ms")]
        drain_timeout_ms: u64,
    },
    ReplPromote {
        target_node_id: String,
        group: String,
        new_term: u64,
        min_required_order: u64,
        #[serde(default)]
        peers: Vec<PromotePeer>,
    },
    ReplReconcile {
        target_node_id: String,
    },
    GcTrigger {
        target_node_id: String,
        #[serde(default = "default_gc_timeout_ms")]
        mark_timeout_ms: u64,
        #[serde(default)]
        dry_run: bool,
    },
    SealSegment {
        target_node_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        segment: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    DeviceOp {
        target_node_id: String,
        request: DeviceOpRequest,
    },
    TableSplitPartition {
        table: String,
        partition_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        split_key_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_epoch: Option<u64>,
    },
    TableCompactVectors {
        table: String,
        index_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partition_id: Option<u64>,
    },
}

impl ConsoleAdminOp {
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::JoinTokenIssue { .. } => "join_token_issue",
            Self::JoinTokenRevoke { .. } => "join_token_revoke",
            Self::NodeCordon { .. } => "node_cordon",
            Self::NodeUncordon { .. } => "node_uncordon",
            Self::NodeDrain { .. } => "node_drain",
            Self::NodeMaintenance { .. } => "node_maintenance",
            Self::ReplStepDown { .. } => "repl_step_down",
            Self::ReplPromote { .. } => "repl_promote",
            Self::ReplReconcile { .. } => "repl_reconcile",
            Self::GcTrigger { .. } => "gc_trigger",
            Self::SealSegment { .. } => "seal_segment",
            Self::DeviceOp { .. } => "device_op",
            Self::TableSplitPartition { .. } => "table_split_partition",
            Self::TableCompactVectors { .. } => "table_compact_vectors",
        }
    }

    pub fn target_label(&self) -> String {
        match self {
            Self::JoinTokenIssue {
                role, node_hint, ..
            } => node_hint
                .clone()
                .unwrap_or_else(|| format!("role:{}", role.as_str())),
            Self::JoinTokenRevoke { token_id } => token_id.clone(),
            Self::TableSplitPartition {
                table,
                partition_id,
                ..
            } => format!("{table}:p{partition_id}"),
            Self::TableCompactVectors {
                table,
                index_name,
                partition_id,
            } => partition_id.map_or_else(
                || format!("{table}:{index_name}"),
                |pid| format!("{table}:{index_name}:p{pid}"),
            ),
            Self::NodeCordon { target_node_id, .. }
            | Self::NodeUncordon { target_node_id, .. }
            | Self::NodeDrain { target_node_id, .. }
            | Self::NodeMaintenance { target_node_id, .. }
            | Self::ReplStepDown { target_node_id, .. }
            | Self::ReplPromote { target_node_id, .. }
            | Self::ReplReconcile { target_node_id }
            | Self::GcTrigger { target_node_id, .. }
            | Self::SealSegment { target_node_id, .. }
            | Self::DeviceOp { target_node_id, .. } => target_node_id.clone(),
        }
    }

    pub fn impact_summary(&self) -> String {
        match self {
            Self::JoinTokenIssue {
                role,
                ttl_secs,
                max_uses,
                ..
            } => format!(
                "Issue join token for role={} (max_uses={}, ttl={}s) via controller CA.",
                role.as_str(),
                max_uses,
                ttl_secs
            ),
            Self::JoinTokenRevoke { token_id } => {
                format!("Permanently revoke join token {token_id} in controller quorum state.")
            }
            Self::NodeCordon { target_node_id, .. } => {
                format!("Cordon agent {target_node_id}: stop placing new workloads on this node.")
            }
            Self::NodeUncordon { target_node_id, .. } => {
                format!("Return agent {target_node_id} to active schedulable state.")
            }
            Self::NodeDrain { target_node_id, .. } => {
                format!("Transition agent {target_node_id} to draining state for maintenance.")
            }
            Self::NodeMaintenance { target_node_id, .. } => format!(
                "Enter maintenance mode on agent {target_node_id} (/readyz will return 503)."
            ),
            Self::ReplStepDown {
                target_node_id,
                expected_term,
                ..
            } => format!(
                "Step down primary agent {target_node_id} from term {expected_term} and fence writes."
            ),
            Self::ReplPromote {
                target_node_id,
                new_term,
                min_required_order,
                ..
            } => format!(
                "Promote agent {target_node_id} to authority term {new_term} (min order {min_required_order})."
            ),
            Self::ReplReconcile { target_node_id } => {
                format!("Run Tier-2 erasure reconciliation sweep on agent {target_node_id}.")
            }
            Self::GcTrigger {
                target_node_id,
                dry_run,
                ..
            } => format!(
                "Run bounded online segment-GC sweep on agent {target_node_id} (dry_run={dry_run})."
            ),
            Self::SealSegment {
                target_node_id,
                dry_run,
                ..
            } => format!(
                "Seal immutable segment(s) into Tier-2 EC stripes on agent {target_node_id} (dry_run={dry_run})."
            ),
            Self::DeviceOp { target_node_id, .. } => {
                format!("Execute device lifecycle operation on agent {target_node_id}.")
            }
            Self::TableSplitPartition {
                table,
                partition_id,
                ..
            } => format!(
                "Online-split partition {partition_id} of table {table} and rebalance upper range."
            ),
            Self::TableCompactVectors {
                table,
                index_name,
                partition_id,
            } => match partition_id {
                Some(pid) => format!(
                    "Compact hot vec_delta embeddings into sealed IVF segments for {table}.{index_name} (partition {pid})."
                ),
                None => format!(
                    "Compact hot vec_delta embeddings into sealed IVF segments across all partitions of {table}.{index_name}."
                ),
            },
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::TableSplitPartition {
                table,
                partition_id,
                split_key_hex,
                expected_epoch,
            } => table_admin::validate_split_args(
                table,
                *partition_id,
                split_key_hex.as_deref(),
                *expected_epoch,
            ),
            Self::TableCompactVectors {
                table,
                index_name,
                partition_id,
            } => table_admin::validate_compact_args(table, index_name, *partition_id),
            _ => {
                let _ = self.to_controller_op()?;
                Ok(())
            }
        }
    }

    pub fn to_controller_op(&self) -> Result<AdminOpKind> {
        let op = match self {
            Self::JoinTokenIssue {
                role,
                node_hint,
                ttl_secs,
                max_uses,
            } => AdminOpKind::IssueJoinToken(JoinTokenSpec {
                role: *role,
                node_hint: node_hint.clone(),
                ttl_secs: *ttl_secs,
                max_uses: *max_uses,
            }),
            Self::JoinTokenRevoke { token_id } => AdminOpKind::RevokeJoinToken {
                token_id: decode_hex::<16>(token_id, "token_id must be 32 lowercase hex digits")?,
            },
            Self::NodeCordon {
                target_node_id,
                reason,
            } => AdminOpKind::SetNodeState {
                target_node_id: target_node_id.clone(),
                request: NodeStateRequest {
                    state: NodeState::Cordoned,
                    reason: reason.clone(),
                },
            },
            Self::NodeUncordon {
                target_node_id,
                reason,
            } => AdminOpKind::SetNodeState {
                target_node_id: target_node_id.clone(),
                request: NodeStateRequest {
                    state: NodeState::Active,
                    reason: reason.clone(),
                },
            },
            Self::NodeDrain {
                target_node_id,
                reason,
            } => AdminOpKind::SetNodeState {
                target_node_id: target_node_id.clone(),
                request: NodeStateRequest {
                    state: NodeState::Draining,
                    reason: reason.clone(),
                },
            },
            Self::NodeMaintenance {
                target_node_id,
                reason,
            } => AdminOpKind::SetNodeState {
                target_node_id: target_node_id.clone(),
                request: NodeStateRequest {
                    state: NodeState::Maintenance,
                    reason: reason.clone(),
                },
            },
            Self::ReplStepDown {
                target_node_id,
                group,
                expected_term,
                drain_timeout_ms,
            } => AdminOpKind::PlannedStepDown {
                target_node_id: target_node_id.clone(),
                request: StepDownRequest {
                    group: ReplicaGroupId(decode_hex::<16>(
                        group,
                        "group must be 32 lowercase hex digits",
                    )?),
                    expected_term: AuthorityTerm(*expected_term),
                    drain_timeout_ms: *drain_timeout_ms,
                },
            },
            Self::ReplPromote {
                target_node_id,
                group,
                new_term,
                min_required_order,
                peers,
            } => AdminOpKind::PromoteTerm {
                target_node_id: target_node_id.clone(),
                request: PromoteTermRequest {
                    group: ReplicaGroupId(decode_hex::<16>(
                        group,
                        "group must be 32 lowercase hex digits",
                    )?),
                    new_term: AuthorityTerm(*new_term),
                    min_required_order: *min_required_order,
                    peers: peers.clone(),
                    force_subquorum: false,
                },
            },
            Self::ReplReconcile { target_node_id } => AdminOpKind::TriggerReconcile {
                target_node_id: target_node_id.clone(),
            },
            Self::GcTrigger {
                target_node_id,
                mark_timeout_ms,
                dry_run,
            } => AdminOpKind::TriggerOnlineGc {
                target_node_id: target_node_id.clone(),
                request: OnlineGcRequest {
                    mark_timeout_ms: *mark_timeout_ms,
                    dry_run: *dry_run,
                },
            },
            Self::SealSegment {
                target_node_id,
                segment,
                dry_run,
            } => AdminOpKind::SealSegment {
                target_node_id: target_node_id.clone(),
                request: SealSegmentRequest {
                    segment: segment
                        .as_deref()
                        .map(|s| {
                            Ok::<_, Error>(SegmentId(decode_hex::<16>(
                                s,
                                "segment must be 32 lowercase hex digits",
                            )?))
                        })
                        .transpose()?,
                    scheme: None,
                    dry_run: *dry_run,
                },
            },
            Self::DeviceOp {
                target_node_id,
                request,
            } => AdminOpKind::DeviceOp {
                target_node_id: target_node_id.clone(),
                request: request.clone(),
            },
            Self::TableSplitPartition { .. } | Self::TableCompactVectors { .. } => {
                return Err(Error::InvalidArgument(
                    "table operations dispatch directly via controller table API",
                ));
            }
        };
        op.validate()?;
        Ok(op)
    }

    fn canonical_sha256_hex(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self).map_err(|e| Error::Backend(Box::new(e)))?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        Ok(encode_hex(&digest))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpPreviewRequest {
    pub op: ConsoleAdminOp,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpPreviewReply {
    pub action: String,
    pub target: String,
    pub expected_confirmation: String,
    pub impact: String,
    pub confirmation_token: String,
    pub confirmation_digest: String,
    pub expires_at: u64,
    pub ttl_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOpExecuteRequest {
    pub op: ConsoleAdminOp,
    pub confirmation_token: String,
    pub confirm_target: String,
}

#[derive(Default)]
struct DirectAuditRing {
    next_seq: u64,
    head_hash: [u8; 32],
    entries: VecDeque<AuditEntry>,
}

impl DirectAuditRing {
    fn append(
        &mut self,
        actor: String,
        action: String,
        target: String,
        confirmation_digest: String,
        outcome: String,
        detail: String,
    ) -> AuditEntry {
        self.next_seq = self.next_seq.saturating_add(1);
        let mut entry = AuditEntry {
            seq: self.next_seq,
            timestamp_ms: unix_now_ms(),
            actor,
            actor_role: PeerRole::Console,
            action,
            target,
            confirmation_digest: Some(confirmation_digest),
            outcome,
            detail,
            prev_hash: self.head_hash,
            entry_hash: [0; 32],
        };
        entry.entry_hash = entry.compute_hash();
        self.head_hash = entry.entry_hash;
        if self.entries.len() >= MAX_DIRECT_AUDIT_RING {
            self.entries.pop_front();
        }
        self.entries.push_back(entry.clone());
        entry
    }

    fn list(&self, after_seq: u64, limit: usize) -> AuditListReply {
        let mut matched: Vec<AuditEntry> = self
            .entries
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = matched.len() > limit;
        if has_more {
            matched.truncate(limit);
        }
        AuditListReply {
            entries: matched,
            head_seq: self.next_seq,
            head_hash: self.head_hash,
            has_more,
        }
    }
}

/// 2-step confirmation signer/verifier and audited admin executor for `gamja-console`.
pub struct AdminGuard {
    hmac_key: Zeroizing<[u8; 32]>,
    pool: AgentPool,
    controller: Option<ControllerClient>,
    allow_direct_admin: bool,
    direct_audit: Mutex<DirectAuditRing>,
}

impl AdminGuard {
    pub fn new(
        pool: AgentPool,
        controller: Option<ControllerClient>,
        allow_direct_admin: bool,
    ) -> Result<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|e| Error::Backend(Box::new(e)))?;
        Ok(Self {
            hmac_key: Zeroizing::new(key),
            pool,
            controller,
            allow_direct_admin,
            direct_audit: Mutex::new(DirectAuditRing::default()),
        })
    }

    /// Step 1 (`POST /console/api/admin/ops/preview`): validate command, summarize impact, and
    /// mint a 60s HMAC-SHA256 `confirmation_token` bound to `(session_id, actor, canonical_command)`.
    pub fn preview(
        &self,
        actor: &str,
        session_id: &str,
        req: AdminOpPreviewRequest,
    ) -> Result<AdminOpPreviewReply> {
        req.op.validate()?;
        let now = unix_now_secs();
        let expires_at = now.saturating_add(CONFIRMATION_TTL_SECS);
        let cmd_hash = req.op.canonical_sha256_hex()?;
        let token = self.sign_confirmation(session_id, actor, &cmd_hash, expires_at);
        let target = req.op.target_label();
        Ok(AdminOpPreviewReply {
            action: req.op.action_name().to_owned(),
            target: target.clone(),
            expected_confirmation: target,
            impact: req.op.impact_summary(),
            confirmation_token: token,
            confirmation_digest: cmd_hash,
            expires_at,
            ttl_seconds: CONFIRMATION_TTL_SECS,
        })
    }

    /// Step 2 (`POST /console/api/admin/ops`): verify HMAC token, expiry, and typed target
    /// confirmation, then execute via `gamja-controller` (or direct `AgentAdmin` when enabled).
    pub fn execute(
        &self,
        actor: &str,
        session_id: &str,
        req: AdminOpExecuteRequest,
    ) -> Result<AdminOpReply> {
        req.op.validate()?;
        let expected_target = req.op.target_label();
        if req.confirm_target != expected_target {
            return Err(Error::InvalidArgument(
                "confirmation target does not match requested administrative operation",
            ));
        }
        let cmd_hash = req.op.canonical_sha256_hex()?;
        self.verify_confirmation(session_id, actor, &cmd_hash, &req.confirmation_token)?;

        match &req.op {
            ConsoleAdminOp::TableSplitPartition {
                table,
                partition_id,
                split_key_hex,
                expected_epoch,
            } => {
                if self.controller.is_none() && !self.allow_direct_admin {
                    return Err(Error::Unauthorized);
                }
                return table_admin::execute_split(
                    self.controller.as_ref(),
                    table,
                    *partition_id,
                    split_key_hex.as_deref(),
                    *expected_epoch,
                );
            }
            ConsoleAdminOp::TableCompactVectors {
                table,
                index_name,
                partition_id,
            } => {
                let res = table_admin::execute_compact(
                    self.controller.as_ref(),
                    &self.pool,
                    self.allow_direct_admin,
                    table,
                    index_name,
                    *partition_id,
                )?;
                let (audit_seq, audit_hash) = if let Some(head) = res.controller_audit_head {
                    head
                } else {
                    let entry = self
                        .direct_audit
                        .lock()
                        .map_err(|_| {
                            Error::ResourceExhausted("direct audit log unavailable".into())
                        })?
                        .append(
                            actor.to_owned(),
                            req.op.action_name().to_owned(),
                            expected_target,
                            cmd_hash,
                            res.outcome.clone(),
                            res.detail.clone(),
                        );
                    (entry.seq, entry.entry_hash)
                };
                return Ok(AdminOpReply {
                    ok: res.ok,
                    audit_seq,
                    audit_hash,
                    outcome: res.outcome,
                    detail: res.detail,
                    payload_json: res.payload_json,
                });
            }
            _ => {}
        }

        let controller_op = req.op.to_controller_op()?;
        if let Some(controller) = &self.controller {
            return controller.admin_execute(&AdminOpRequest {
                actor: actor.to_owned(),
                confirmation_digest: cmd_hash,
                op: controller_op,
            });
        }

        if !self.allow_direct_admin {
            return Err(Error::Unauthorized);
        }
        self.execute_direct(actor, cmd_hash, controller_op)
    }

    pub fn list_audit(&self, after_seq: u64, limit: usize) -> Result<AuditListReply> {
        let req = AuditListRequest { after_seq, limit };
        req.validate()?;
        if let Some(controller) = &self.controller {
            return controller.list_audit(&req);
        }
        let guard = self
            .direct_audit
            .lock()
            .map_err(|_| Error::ResourceExhausted("direct audit log unavailable".into()))?;
        Ok(guard.list(after_seq, limit))
    }

    fn execute_direct(
        &self,
        actor: &str,
        confirmation_digest: String,
        op: AdminOpKind,
    ) -> Result<AdminOpReply> {
        let action = op.action_name().to_owned();
        let target = op.target_label();
        let (ok, outcome, detail, payload_json) = match op {
            AdminOpKind::IssueJoinToken(_) | AdminOpKind::RevokeJoinToken { .. } => {
                return Err(Error::InvalidArgument(
                    "join token management requires gamja-controller",
                ));
            }
            AdminOpKind::SetNodeState {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                match client.set_node_state(request) {
                    Ok(state) => (
                        true,
                        "ok".to_owned(),
                        format!("node state transitioned to {}", state.as_str()),
                        serde_json::to_string(&state).ok(),
                    ),
                    Err(e) => (false, "failed".to_owned(), e.to_string(), None),
                }
            }
            AdminOpKind::TriggerOnlineGc {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                match client.trigger_online_gc(request) {
                    Ok(report) => (
                        true,
                        "ok".to_owned(),
                        format!(
                            "online gc ran={} reclaimed_bytes={}",
                            report.ran, report.reclaimed_bytes
                        ),
                        serde_json::to_string(&report).ok(),
                    ),
                    Err(e) => (false, "failed".to_owned(), e.to_string(), None),
                }
            }
            AdminOpKind::TriggerReconcile { target_node_id } => {
                let client = self.direct_agent_client(&target_node_id)?;
                match client.trigger_reconcile() {
                    Ok(report) => (
                        true,
                        "ok".to_owned(),
                        format!(
                            "reconcile scanned={} repaired={}",
                            report.stripes_scanned, report.stripes_repaired
                        ),
                        serde_json::to_string(&report).ok(),
                    ),
                    Err(e) => (false, "failed".to_owned(), e.to_string(), None),
                }
            }
            AdminOpKind::PlannedStepDown {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                match client.planned_step_down(request) {
                    Ok(reply) => (
                        true,
                        "ok".to_owned(),
                        format!(
                            "fenced_term={} final_order={}",
                            reply.fenced_term, reply.final_order
                        ),
                        serde_json::to_string(&reply).ok(),
                    ),
                    Err(e) => (false, "failed".to_owned(), e.to_string(), None),
                }
            }
            AdminOpKind::PromoteTerm {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                match client.promote_term(request) {
                    Ok(reply) => (
                        true,
                        "ok".to_owned(),
                        format!(
                            "promoted leader={} term={} durable_order={}",
                            reply.leader, reply.term, reply.durable_order
                        ),
                        serde_json::to_string(&reply).ok(),
                    ),
                    Err(e) => (false, "failed".to_owned(), e.to_string(), None),
                }
            }
            AdminOpKind::SealSegment {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                match client.seal_segment(request) {
                    Ok(report) => (
                        true,
                        "ok".to_owned(),
                        format!("sealed segments={}", report.segments_sealed),
                        serde_json::to_string(&report).ok(),
                    ),
                    Err(e) => (false, "failed".to_owned(), e.to_string(), None),
                }
            }
            AdminOpKind::DeviceOp {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                match client.device_op(request) {
                    Ok(res) => (
                        true,
                        "ok".to_owned(),
                        res.detail.clone(),
                        serde_json::to_string(&res).ok(),
                    ),
                    Err(e) => (false, "failed".to_owned(), e.to_string(), None),
                }
            }
        };

        let entry = self
            .direct_audit
            .lock()
            .map_err(|_| Error::ResourceExhausted("direct audit log unavailable".into()))?
            .append(
                actor.to_owned(),
                action,
                target,
                confirmation_digest,
                outcome.clone(),
                detail.clone(),
            );
        Ok(AdminOpReply {
            ok,
            audit_seq: entry.seq,
            audit_hash: entry.entry_hash,
            outcome,
            detail,
            payload_json,
        })
    }

    fn direct_agent_client(&self, target_node_id: &str) -> Result<transport::AgentClient> {
        validate_node_id(target_node_id)?;
        match self.pool.agent_client_for(target_node_id) {
            Ok(client) => Ok(client),
            Err(Error::NotFound) => {
                let client = self.pool.agent_client()?;
                let status = client.status()?;
                if status.node_id == target_node_id {
                    Ok(client)
                } else {
                    Err(Error::NotFound)
                }
            }
            Err(err) => Err(err),
        }
    }

    fn sign_confirmation(
        &self,
        session_id: &str,
        actor: &str,
        cmd_hash: &str,
        expires_at: u64,
    ) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.hmac_key.as_ref())
            .expect("HMAC accepts 32-byte key");
        mac.update(b"gamja-admin-confirm-v1\0");
        mac.update(session_id.as_bytes());
        mac.update(b"\0");
        mac.update(actor.as_bytes());
        mac.update(b"\0");
        mac.update(cmd_hash.as_bytes());
        mac.update(b"\0");
        mac.update(&expires_at.to_be_bytes());
        let tag = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("v1.{expires_at}.{cmd_hash}.{tag}")
    }

    fn verify_confirmation(
        &self,
        session_id: &str,
        actor: &str,
        cmd_hash: &str,
        token: &str,
    ) -> Result<()> {
        if token.len() > 256 {
            return Err(Error::Unauthorized);
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 4 || parts[0] != "v1" || parts[2] != cmd_hash {
            return Err(Error::Unauthorized);
        }
        let expires_at = parts[1].parse::<u64>().map_err(|_| Error::Unauthorized)?;
        let now = unix_now_secs();
        if expires_at < now || expires_at.saturating_sub(now) > CONFIRMATION_TTL_SECS {
            return Err(Error::Unauthorized);
        }
        let tag = URL_SAFE_NO_PAD
            .decode(parts[3])
            .map_err(|_| Error::Unauthorized)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(self.hmac_key.as_ref())
            .expect("HMAC accepts 32-byte key");
        mac.update(b"gamja-admin-confirm-v1\0");
        mac.update(session_id.as_bytes());
        mac.update(b"\0");
        mac.update(actor.as_bytes());
        mac.update(b"\0");
        mac.update(cmd_hash.as_bytes());
        mac.update(b"\0");
        mac.update(&expires_at.to_be_bytes());
        mac.verify_slice(&tag).map_err(|_| Error::Unauthorized)
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}
