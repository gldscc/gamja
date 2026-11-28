//! Hard Rust-enforced 3-Tier Policy Gate & Tool Registry for Autopilot.

mod registry;
#[cfg(test)]
mod tests;

pub use registry::{FunctionSchema, ToolDefinition, ToolRegistry};

use serde::{Deserialize, Serialize};
use std::fmt;

/// Minimum allowed scrub IOPS limit for autonomous adjustment.
pub const MIN_SCRUB_IOPS: u32 = 100;
/// Maximum allowed scrub IOPS limit for autonomous adjustment.
pub const MAX_SCRUB_IOPS: u32 = 50_000;
/// Minimum allowed rebalance throttle (MB/s).
pub const MIN_REBALANCE_MBPS: u32 = 10;
/// Maximum allowed rebalance throttle (MB/s).
pub const MAX_REBALANCE_MBPS: u32 = 1_000;
/// Default WORM retention seconds for autonomous ransomware freeze (24h).
pub const DEFAULT_WORM_RETAIN_SECS: u64 = 86_400;

/// Strict 3-tier execution policy enforced in Rust before any action executes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionTier {
    Tier0ReadOnly,
    Tier1SafeAutonomous,
    Tier2HumanApprovalRequired,
}

impl ActionTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0ReadOnly => "tier0_read_only",
            Self::Tier1SafeAutonomous => "tier1_safe_autonomous",
            Self::Tier2HumanApprovalRequired => "tier2_human_approval_required",
        }
    }
}

impl fmt::Display for ActionTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tier-0 read-only metadata tools. Zero user data/object/block/table payload reads exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum Tier0Tool {
    GetClusterHealth,
    GetNodeMetrics {
        #[serde(default)]
        node_id: Option<String>,
    },
    GetScrubStatus {
        #[serde(default)]
        target: Option<String>,
    },
    ExplainPlacement {
        key_or_group: String,
    },
    ListLogMetadata {
        #[serde(default)]
        node_id: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
}

impl Tier0Tool {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::GetClusterHealth => "get_cluster_health",
            Self::GetNodeMetrics { .. } => "get_node_metrics",
            Self::GetScrubStatus { .. } => "get_scrub_status",
            Self::ExplainPlacement { .. } => "explain_placement",
            Self::ListLogMetadata { .. } => "list_log_metadata",
        }
    }
}

/// Tier-1 bounded safe autonomous operational actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier1Action {
    AdjustScrubIops {
        node_id: String,
        iops_limit: u32,
    },
    SetRebalanceThrottle {
        target: String,
        mbps: u32,
    },
    PromoteHealthyStandby {
        group_id: String,
        standby_replica_id: String,
    },
    AcknowledgeResolvedAlert {
        incident_id: String,
        reason: String,
    },
    SealWormSnapshot {
        scope: String,
        snapshot_id: String,
        base_generation: u64,
        retain_secs: u64,
        principal_id: String,
        reason: String,
    },
    QuarantinePrincipal {
        principal_id: String,
        incident_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        worm_lock_id: Option<String>,
        reason: String,
    },
}

impl Tier1Action {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::AdjustScrubIops { .. } => "AdjustScrubIops",
            Self::SetRebalanceThrottle { .. } => "SetRebalanceThrottle",
            Self::PromoteHealthyStandby { .. } => "PromoteHealthyStandby",
            Self::AcknowledgeResolvedAlert { .. } => "AcknowledgeResolvedAlert",
            Self::SealWormSnapshot { .. } => "SealWormSnapshot",
            Self::QuarantinePrincipal { .. } => "QuarantinePrincipal",
        }
    }

    pub const fn is_mutating_cluster_op(&self) -> bool {
        !matches!(self, Self::AcknowledgeResolvedAlert { .. })
    }

    pub const fn is_security_containment(&self) -> bool {
        matches!(
            self,
            Self::SealWormSnapshot { .. } | Self::QuarantinePrincipal { .. }
        )
    }

    pub fn validate_bounds(&self) -> Result<(), String> {
        match self {
            Self::AdjustScrubIops {
                node_id,
                iops_limit,
            } => {
                if node_id.trim().is_empty() {
                    return Err("AdjustScrubIops requires non-empty node_id".to_owned());
                }
                if !(MIN_SCRUB_IOPS..=MAX_SCRUB_IOPS).contains(iops_limit) {
                    return Err(format!(
                        "AdjustScrubIops iops_limit {iops_limit} out of bounds {MIN_SCRUB_IOPS}..={MAX_SCRUB_IOPS}"
                    ));
                }
            }
            Self::SetRebalanceThrottle { target, mbps } => {
                if target.trim().is_empty() {
                    return Err("SetRebalanceThrottle requires non-empty target".to_owned());
                }
                if !(MIN_REBALANCE_MBPS..=MAX_REBALANCE_MBPS).contains(mbps) {
                    return Err(format!(
                        "SetRebalanceThrottle mbps {mbps} out of bounds {MIN_REBALANCE_MBPS}..={MAX_REBALANCE_MBPS}"
                    ));
                }
            }
            Self::PromoteHealthyStandby {
                group_id,
                standby_replica_id,
            } => {
                if group_id.trim().is_empty() || standby_replica_id.trim().is_empty() {
                    return Err(
                        "PromoteHealthyStandby requires non-empty group_id and standby_replica_id"
                            .to_owned(),
                    );
                }
            }
            Self::AcknowledgeResolvedAlert { incident_id, .. } => {
                if incident_id.trim().is_empty() {
                    return Err(
                        "AcknowledgeResolvedAlert requires non-empty incident_id".to_owned()
                    );
                }
            }
            Self::SealWormSnapshot {
                scope,
                snapshot_id,
                retain_secs,
                principal_id,
                ..
            } => {
                if scope.trim().is_empty()
                    || snapshot_id.trim().is_empty()
                    || principal_id.trim().is_empty()
                {
                    return Err(
                        "SealWormSnapshot requires non-empty scope, snapshot_id, and principal_id"
                            .to_owned(),
                    );
                }
                if *retain_secs == 0
                    || *retain_secs > contracts::security_shield::MAX_WORM_RETAIN_SECS
                {
                    return Err(format!(
                        "SealWormSnapshot retain_secs {retain_secs} out of bounds 1..={}",
                        contracts::security_shield::MAX_WORM_RETAIN_SECS
                    ));
                }
            }
            Self::QuarantinePrincipal {
                principal_id,
                incident_id,
                ..
            } => {
                if principal_id.trim().is_empty() || incident_id.trim().is_empty() {
                    return Err(
                        "QuarantinePrincipal requires non-empty principal_id and incident_id"
                            .to_owned(),
                    );
                }
            }
        }
        Ok(())
    }
}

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

/// Result of evaluating a proposed LLM tool call through [`PolicyGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    ExecuteTier0(Tier0Tool),
    ExecuteTier1(Tier1Action),
    SuppressedByMaintenance {
        action_name: String,
        reason: String,
    },
    DeniedBounds {
        action_name: String,
        reason: String,
    },
    ForbiddenDataRead {
        tool_name: String,
        reason: String,
    },
    RequiresHumanApproval {
        action: Tier2Action,
        blast_radius: String,
        rollback_hint: String,
    },
}

/// Hard Rust-enforced 3-Tier Policy Gate (`Forbidden -> Tier 0 -> Tier 1 -> Tier 2 fail-closed`).
pub struct PolicyGate;

impl PolicyGate {
    /// Classify and validate an LLM tool call before any runtime execution can happen.
    pub fn evaluate(
        name: &str,
        args: &serde_json::Value,
        maintenance_active: bool,
    ) -> PolicyDecision {
        let norm = normalize_name(name);
        if ToolRegistry::is_forbidden_normalized(&norm) {
            return PolicyDecision::ForbiddenDataRead {
                tool_name: name.to_owned(),
                reason: format!(
                    "data-body read tool '{name}' is explicitly forbidden at the tool registry level"
                ),
            };
        }

        if let Some(t0) = try_parse_tier0(&norm, args) {
            return PolicyDecision::ExecuteTier0(t0);
        }

        if let Some(t1) = try_parse_tier1(&norm, args) {
            return gate_tier1(t1, maintenance_active);
        }

        let tier2 = parse_tier2_or_unrecognized(name, &norm, args);
        PolicyDecision::RequiresHumanApproval {
            blast_radius: tier2.blast_radius(),
            rollback_hint: tier2.rollback_hint(),
            action: tier2,
        }
    }
}

fn try_parse_tier0(norm: &str, args: &serde_json::Value) -> Option<Tier0Tool> {
    match norm {
        "get_cluster_health" => Some(Tier0Tool::GetClusterHealth),
        "get_node_metrics" => Some(Tier0Tool::GetNodeMetrics {
            node_id: opt_str(args, "node_id"),
        }),
        "get_scrub_status" => Some(Tier0Tool::GetScrubStatus {
            target: opt_str(args, "target").or_else(|| opt_str(args, "pool_or_node")),
        }),
        "explain_placement" => req_str(args, "key_or_group")
            .map(|key_or_group| Tier0Tool::ExplainPlacement { key_or_group }),
        "list_log_metadata" => Some(Tier0Tool::ListLogMetadata {
            node_id: opt_str(args, "node_id"),
            limit: args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(1, 100)),
        }),
        _ => None,
    }
}

fn try_parse_tier1(norm: &str, args: &serde_json::Value) -> Option<Tier1Action> {
    match norm {
        "adjust_scrub_iops" => {
            let node_id = req_str(args, "node_id")?;
            let iops_limit = args.get("iops_limit").and_then(|v| v.as_u64())?;
            Some(Tier1Action::AdjustScrubIops {
                node_id,
                iops_limit: u32::try_from(iops_limit).unwrap_or(u32::MAX),
            })
        }
        "set_rebalance_throttle" => {
            let target = req_str(args, "target").or_else(|| req_str(args, "cluster_or_zone"))?;
            let mbps = args.get("mbps").and_then(|v| v.as_u64())?;
            Some(Tier1Action::SetRebalanceThrottle {
                target,
                mbps: u32::try_from(mbps).unwrap_or(u32::MAX),
            })
        }
        "promote_healthy_standby" => Some(Tier1Action::PromoteHealthyStandby {
            group_id: req_str(args, "group_id")?,
            standby_replica_id: req_str(args, "standby_replica_id")?,
        }),
        "acknowledge_resolved_alert" => Some(Tier1Action::AcknowledgeResolvedAlert {
            incident_id: req_str(args, "incident_id")?,
            reason: opt_str(args, "reason").unwrap_or_default(),
        }),
        "seal_worm_snapshot" => Some(Tier1Action::SealWormSnapshot {
            scope: req_str(args, "scope")?,
            snapshot_id: req_str(args, "snapshot_id")?,
            base_generation: args
                .get("base_generation")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            retain_secs: args
                .get("retain_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_WORM_RETAIN_SECS),
            principal_id: req_str(args, "principal_id")?,
            reason: opt_str(args, "reason").unwrap_or_else(|| "ransomware suspected".to_owned()),
        }),
        "quarantine_principal" => Some(Tier1Action::QuarantinePrincipal {
            principal_id: req_str(args, "principal_id")?,
            incident_id: req_str(args, "incident_id")?,
            worm_lock_id: opt_str(args, "worm_lock_id"),
            reason: opt_str(args, "reason").unwrap_or_else(|| "ransomware suspected".to_owned()),
        }),
        _ => None,
    }
}

fn gate_tier1(action: Tier1Action, maintenance_active: bool) -> PolicyDecision {
    if let Err(reason) = action.validate_bounds() {
        return PolicyDecision::DeniedBounds {
            action_name: action.name().to_owned(),
            reason,
        };
    }
    if maintenance_active && action.is_mutating_cluster_op() && !action.is_security_containment() {
        return PolicyDecision::SuppressedByMaintenance {
            action_name: action.name().to_owned(),
            reason: "autonomous mutating action suppressed during active maintenance window"
                .to_owned(),
        };
    }
    PolicyDecision::ExecuteTier1(action)
}

fn parse_tier2_or_unrecognized(
    raw_name: &str,
    norm: &str,
    args: &serde_json::Value,
) -> Tier2Action {
    let reason = opt_str(args, "reason").unwrap_or_else(|| "proposed by autopilot".to_owned());
    match norm {
        "decommission_node" => Tier2Action::DecommissionNode {
            node_id: opt_str(args, "node_id").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "force_failover" => Tier2Action::ForceFailover {
            group_id: opt_str(args, "group_id").unwrap_or_else(|| "unspecified".to_owned()),
            target_replica_id: opt_str(args, "target_replica_id")
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "delete_bucket_or_volume" => Tier2Action::DeleteBucketOrVolume {
            target: opt_str(args, "target")
                .or_else(|| opt_str(args, "bucket"))
                .or_else(|| opt_str(args, "volume"))
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "change_erasure_policy" => Tier2Action::ChangeErasurePolicy {
            target: opt_str(args, "target").unwrap_or_else(|| "cluster".to_owned()),
            policy: opt_str(args, "policy").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "drain_rack" => Tier2Action::DrainRack {
            rack_id: opt_str(args, "rack_id").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "upgrade_commit" => Tier2Action::UpgradeCommit {
            target_version: opt_str(args, "target_version")
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "restore_worm_snapshot" => Tier2Action::RestoreWormSnapshot {
            lock_id: opt_str(args, "lock_id").unwrap_or_else(|| "unspecified".to_owned()),
            target_scope: opt_str(args, "target_scope").unwrap_or_else(|| "unspecified".to_owned()),
            target_generation: args
                .get("target_generation")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            reason,
        },
        _ => Tier2Action::UnrecognizedAction {
            raw_name: raw_name.to_owned(),
            raw_args: args.clone(),
        },
    }
}

pub(crate) fn normalize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.trim().chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' {
            out.push('_');
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn opt_str(args: &serde_json::Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn req_str(args: &serde_json::Value, key: &str) -> Option<String> {
    opt_str(args, key)
}
