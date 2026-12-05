//! Canonical administrative operation payloads, validation, and controller conversion.

use crate::{decode_hex, encode_hex, table_admin};
use contracts::{
    agent::{
        DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcRequest, PromotePeer,
        PromoteTermRequest, SealSegmentRequest, StepDownRequest,
    },
    controller::{AdminOpKind, JoinTokenSpec, PeerRole},
    replication::{AuthorityTerm, ReplicaGroupId, SegmentId},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CONFIRMATION_TTL_SECS: u64 = 60;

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
    ScrubIopsSet {
        target_node_id: String,
        iops_limit: u32,
    },
    RebalanceThrottleSet {
        target: String,
        mbps: u32,
    },
    RackDrain {
        rack_id: String,
        #[serde(default)]
        reason: String,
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
            Self::ScrubIopsSet { .. } => "scrub_iops_set",
            Self::RebalanceThrottleSet { .. } => "rebalance_throttle_set",
            Self::RackDrain { .. } => "rack_drain",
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
            Self::RebalanceThrottleSet { target, .. } => target.clone(),
            Self::RackDrain { rack_id, .. } => rack_id.clone(),
            Self::NodeCordon { target_node_id, .. }
            | Self::NodeUncordon { target_node_id, .. }
            | Self::NodeDrain { target_node_id, .. }
            | Self::NodeMaintenance { target_node_id, .. }
            | Self::ReplStepDown { target_node_id, .. }
            | Self::ReplPromote { target_node_id, .. }
            | Self::ReplReconcile { target_node_id }
            | Self::GcTrigger { target_node_id, .. }
            | Self::SealSegment { target_node_id, .. }
            | Self::DeviceOp { target_node_id, .. }
            | Self::ScrubIopsSet { target_node_id, .. } => target_node_id.clone(),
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
            Self::ScrubIopsSet {
                target_node_id,
                iops_limit,
            } => format!(
                "Set background scrub IOPS limit on agent {target_node_id} to {iops_limit} IOPS."
            ),
            Self::RebalanceThrottleSet { target, mbps } => {
                format!("Set rebalance bandwidth throttle for {target} to {mbps} MiB/s.")
            }
            Self::RackDrain { rack_id, reason } => {
                if reason.trim().is_empty() {
                    format!("Drain all agents in rack {rack_id} for safe maintenance.")
                } else {
                    format!("Drain all agents in rack {rack_id} ({reason}).")
                }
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
            } => join_token_issue_op(*role, node_hint, *ttl_secs, *max_uses),
            Self::JoinTokenRevoke { token_id } => join_token_revoke_op(token_id)?,
            Self::NodeCordon {
                target_node_id,
                reason,
            } => node_state_op(target_node_id, NodeState::Cordoned, reason),
            Self::NodeUncordon {
                target_node_id,
                reason,
            } => node_state_op(target_node_id, NodeState::Active, reason),
            Self::NodeDrain {
                target_node_id,
                reason,
            } => node_state_op(target_node_id, NodeState::Draining, reason),
            Self::NodeMaintenance {
                target_node_id,
                reason,
            } => node_state_op(target_node_id, NodeState::Maintenance, reason),
            Self::ReplStepDown {
                target_node_id,
                group,
                expected_term,
                drain_timeout_ms,
            } => repl_step_down_op(target_node_id, group, *expected_term, *drain_timeout_ms)?,
            Self::ReplPromote {
                target_node_id,
                group,
                new_term,
                min_required_order,
                peers,
            } => repl_promote_op(target_node_id, group, *new_term, *min_required_order, peers)?,
            Self::ReplReconcile { target_node_id } => AdminOpKind::TriggerReconcile {
                target_node_id: target_node_id.clone(),
            },
            Self::GcTrigger {
                target_node_id,
                mark_timeout_ms,
                dry_run,
            } => gc_trigger_op(target_node_id, *mark_timeout_ms, *dry_run),
            Self::SealSegment {
                target_node_id,
                segment,
                dry_run,
            } => seal_segment_op(target_node_id, segment.as_deref(), *dry_run)?,
            Self::DeviceOp {
                target_node_id,
                request,
            } => device_admin_op(target_node_id, request),
            Self::ScrubIopsSet {
                target_node_id,
                iops_limit,
            } => AdminOpKind::AdjustScrubIops {
                target_node_id: target_node_id.clone(),
                iops_limit: *iops_limit,
            },
            Self::RebalanceThrottleSet { target, mbps } => rebalance_throttle_op(target, *mbps),
            Self::RackDrain { rack_id, reason } => rack_drain_op(rack_id, reason),
            Self::TableSplitPartition { .. } | Self::TableCompactVectors { .. } => {
                return Err(Error::InvalidArgument(
                    "table operations dispatch directly via controller table API".into(),
                ));
            }
        };
        op.validate()?;
        Ok(op)
    }

    pub(crate) fn canonical_sha256_hex(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self).map_err(Error::backend)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        Ok(encode_hex(&digest))
    }
}

fn join_token_issue_op(
    role: PeerRole,
    node_hint: &Option<String>,
    ttl_secs: u64,
    max_uses: u32,
) -> AdminOpKind {
    AdminOpKind::IssueJoinToken(JoinTokenSpec {
        role,
        node_hint: node_hint.clone(),
        ttl_secs,
        max_uses,
    })
}

fn join_token_revoke_op(token_id: &str) -> Result<AdminOpKind> {
    Ok(AdminOpKind::RevokeJoinToken {
        token_id: decode_hex::<16>(token_id, "token_id must be 32 lowercase hex digits")?,
    })
}

fn device_admin_op(target_node_id: &str, request: &DeviceOpRequest) -> AdminOpKind {
    AdminOpKind::DeviceOp {
        target_node_id: target_node_id.to_owned(),
        request: request.clone(),
    }
}

fn rebalance_throttle_op(target: &str, mbps: u32) -> AdminOpKind {
    AdminOpKind::SetRebalanceThrottle {
        target: target.to_owned(),
        mbps,
    }
}

fn rack_drain_op(rack_id: &str, reason: &str) -> AdminOpKind {
    AdminOpKind::DrainRack {
        rack_id: rack_id.to_owned(),
        reason: reason.to_owned(),
    }
}

fn node_state_op(target_node_id: &str, state: NodeState, reason: &str) -> AdminOpKind {
    AdminOpKind::SetNodeState {
        target_node_id: target_node_id.to_owned(),
        request: NodeStateRequest {
            state,
            reason: reason.to_owned(),
        },
    }
}

fn decode_group_id(group: &str) -> Result<ReplicaGroupId> {
    Ok(ReplicaGroupId(decode_hex::<16>(
        group,
        "group must be 32 lowercase hex digits",
    )?))
}

fn repl_step_down_op(
    target_node_id: &str,
    group: &str,
    expected_term: u64,
    drain_timeout_ms: u64,
) -> Result<AdminOpKind> {
    Ok(AdminOpKind::PlannedStepDown {
        target_node_id: target_node_id.to_owned(),
        request: StepDownRequest {
            group: decode_group_id(group)?,
            expected_term: AuthorityTerm(expected_term),
            drain_timeout_ms,
        },
    })
}

fn repl_promote_op(
    target_node_id: &str,
    group: &str,
    new_term: u64,
    min_required_order: u64,
    peers: &[PromotePeer],
) -> Result<AdminOpKind> {
    Ok(AdminOpKind::PromoteTerm {
        target_node_id: target_node_id.to_owned(),
        request: PromoteTermRequest {
            group: decode_group_id(group)?,
            new_term: AuthorityTerm(new_term),
            min_required_order,
            peers: peers.to_vec(),
            force_subquorum: false,
        },
    })
}

fn gc_trigger_op(target_node_id: &str, mark_timeout_ms: u64, dry_run: bool) -> AdminOpKind {
    AdminOpKind::TriggerOnlineGc {
        target_node_id: target_node_id.to_owned(),
        request: OnlineGcRequest {
            mark_timeout_ms,
            dry_run,
        },
    }
}

fn seal_segment_op(
    target_node_id: &str,
    segment: Option<&str>,
    dry_run: bool,
) -> Result<AdminOpKind> {
    let segment = segment
        .map(|s| {
            Ok::<_, Error>(SegmentId(decode_hex::<16>(
                s,
                "segment must be 32 lowercase hex digits",
            )?))
        })
        .transpose()?;
    Ok(AdminOpKind::SealSegment {
        target_node_id: target_node_id.to_owned(),
        request: SealSegmentRequest {
            segment,
            scheme: None,
            dry_run,
        },
    })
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
