//! Hard Rust-enforced 3-Tier Policy Gate evaluation and tool-call parsing.

use super::{
    DEFAULT_WORM_RETAIN_SECS, Tier0Tool, Tier1Action, Tier2Action, registry::ToolRegistry,
};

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
        "explain_placement" => opt_str(args, "key_or_group")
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
            let node_id = opt_str(args, "node_id")?;
            let iops_limit = args.get("iops_limit").and_then(|v| v.as_u64())?;
            Some(Tier1Action::AdjustScrubIops {
                node_id,
                iops_limit: u32::try_from(iops_limit).unwrap_or(u32::MAX),
            })
        }
        "set_rebalance_throttle" => {
            let target = opt_str(args, "target").or_else(|| opt_str(args, "cluster_or_zone"))?;
            let mbps = args.get("mbps").and_then(|v| v.as_u64())?;
            Some(Tier1Action::SetRebalanceThrottle {
                target,
                mbps: u32::try_from(mbps).unwrap_or(u32::MAX),
            })
        }
        "promote_healthy_standby" => Some(Tier1Action::PromoteHealthyStandby {
            group_id: opt_str(args, "group_id")?,
            standby_replica_id: opt_str(args, "standby_replica_id")?,
        }),
        "acknowledge_resolved_alert" => Some(Tier1Action::AcknowledgeResolvedAlert {
            incident_id: opt_str(args, "incident_id")?,
            reason: opt_str(args, "reason").unwrap_or_default(),
        }),
        "seal_worm_snapshot" => Some(Tier1Action::SealWormSnapshot {
            scope: opt_str(args, "scope")?,
            snapshot_id: opt_str(args, "snapshot_id")?,
            base_generation: args
                .get("base_generation")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            retain_secs: args
                .get("retain_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_WORM_RETAIN_SECS),
            principal_id: opt_str(args, "principal_id")?,
            reason: opt_str(args, "reason").unwrap_or_else(|| "ransomware suspected".to_owned()),
        }),
        "quarantine_principal" => Some(Tier1Action::QuarantinePrincipal {
            principal_id: opt_str(args, "principal_id")?,
            incident_id: opt_str(args, "incident_id")?,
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
