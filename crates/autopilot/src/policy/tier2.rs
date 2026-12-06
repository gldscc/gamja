//! Tier-2 high-impact actions and human-in-the-loop approval card contracts.

use serde::{Deserialize, Serialize};

/// Tier-2 high-impact actions that ALWAYS require human approval and NEVER auto-execute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier2Action {
    DecommissionNode {
        node_id: String,
        reason: String,
    },
    ForceFailover {
        group_id: String,
        target_replica_id: String,
        reason: String,
    },
    DeleteBucketOrVolume {
        target: String,
        reason: String,
    },
    ChangeErasurePolicy {
        target: String,
        policy: String,
        reason: String,
    },
    DrainRack {
        rack_id: String,
        reason: String,
    },
    UpgradeCommit {
        target_version: String,
        reason: String,
    },
    RestoreWormSnapshot {
        lock_id: String,
        target_scope: String,
        target_generation: u64,
        reason: String,
    },
    UnrecognizedAction {
        raw_name: String,
        raw_args: serde_json::Value,
    },
}

impl Tier2Action {
    pub fn name(&self) -> &str {
        match self {
            Self::DecommissionNode { .. } => "DecommissionNode",
            Self::ForceFailover { .. } => "ForceFailover",
            Self::DeleteBucketOrVolume { .. } => "DeleteBucketOrVolume",
            Self::ChangeErasurePolicy { .. } => "ChangeErasurePolicy",
            Self::DrainRack { .. } => "DrainRack",
            Self::UpgradeCommit { .. } => "UpgradeCommit",
            Self::RestoreWormSnapshot { .. } => "RestoreWormSnapshot",
            Self::UnrecognizedAction { raw_name, .. } => raw_name.as_str(),
        }
    }

    pub fn blast_radius(&self) -> String {
        match self {
            Self::DecommissionNode { node_id, .. } => {
                format!("Permanent node removal and data evacuation for '{node_id}'")
            }
            Self::ForceFailover {
                group_id,
                target_replica_id,
                ..
            } => format!(
                "Forced Raft leadership/authority override on group '{group_id}' -> '{target_replica_id}'"
            ),
            Self::DeleteBucketOrVolume { target, .. } => {
                format!("Irreversible namespace/volume deletion on '{target}'")
            }
            Self::ChangeErasurePolicy { target, policy, .. } => {
                format!("Cluster erasure encoding policy change on '{target}' -> '{policy}'")
            }
            Self::DrainRack { rack_id, .. } => {
                format!("Multi-node rack-wide evacuation for rack '{rack_id}'")
            }
            Self::UpgradeCommit { target_version, .. } => {
                format!("Irreversible cluster feature-gate commit to '{target_version}'")
            }
            Self::RestoreWormSnapshot {
                lock_id,
                target_scope,
                target_generation,
                ..
            } => format!(
                "Rollback '{target_scope}' to pre-infection WORM lock '{lock_id}' (generation {target_generation})"
            ),
            Self::UnrecognizedAction { raw_name, .. } => {
                format!("Unrecognized/malformed action '{raw_name}' escalated fail-closed")
            }
        }
    }

    pub fn rollback_hint(&self) -> String {
        match self {
            Self::DecommissionNode { node_id, .. } => {
                format!("Re-join '{node_id}' with fresh join token before shard GC completes")
            }
            Self::ForceFailover { group_id, .. } => {
                format!("Step down leader on '{group_id}' and restore original replica set")
            }
            Self::DeleteBucketOrVolume { .. } => {
                "No automatic rollback; restore from verified backup snapshot".to_owned()
            }
            Self::ChangeErasurePolicy { target, .. } => {
                format!("Revert placement/erasure policy on '{target}' before background restripe")
            }
            Self::DrainRack { rack_id, .. } => {
                format!("Uncordon nodes in rack '{rack_id}' and cancel pending evacuations")
            }
            Self::UpgradeCommit { .. } => {
                "Feature-gate commit is one-way; restore control-plane snapshot if required"
                    .to_owned()
            }
            Self::RestoreWormSnapshot { lock_id, .. } => {
                format!(
                    "Take a safety snapshot of current state before restoring WORM lock '{lock_id}'"
                )
            }
            Self::UnrecognizedAction { .. } => {
                "Inspect raw tool call parameters and reject if unexpected".to_owned()
            }
        }
    }
}

/// Lifecycle state of a [`HumanApprovalCard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCardStatus {
    Pending,
    InFlight,
    Approved,
    Rejected,
}

/// Human-in-the-loop approval request emitted whenever a Tier-2 or unknown action is proposed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanApprovalCard {
    pub card_id: String,
    pub incident_id: Option<String>,
    pub action: Tier2Action,
    pub action_name: String,
    pub blast_radius: String,
    pub rollback_hint: String,
    pub evidence_summary: String,
    pub status: ApprovalCardStatus,
    pub created_at_ms: u64,
    pub decided_at_ms: Option<u64>,
    pub decided_by: Option<String>,
    pub decision_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dossier: Option<crate::decision::Tier2EvidenceDossier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_review: Option<crate::decision::Tier2AiReview>,
}
