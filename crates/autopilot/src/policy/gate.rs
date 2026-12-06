//! Hard Rust-enforced 3-Tier Policy Gate evaluation and tool-call parsing.

use super::{
    ActionDescriptor, ActionId, ActionTier, DEFAULT_WORM_RETAIN_SECS, Tier0Tool, Tier1Action,
    Tier2Action, lookup_descriptor_by_normalized, registry::ToolRegistry,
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

/// Single fail-closed maintenance-conflict gate driven by [`ActionDescriptor::requires_maintenance_guard`].
pub fn check_maintenance_gate(
    desc: &ActionDescriptor,
    action_name: &str,
    maintenance_active: bool,
) -> Result<(), String> {
    if maintenance_active && desc.requires_maintenance_guard {
        return Err(format!(
            "action '{action_name}' suppressed during active maintenance window"
        ));
    }
    Ok(())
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

        let Some(desc) = lookup_descriptor_by_normalized(&norm) else {
            return gate_tier2(
                Tier2Action::UnrecognizedAction {
                    raw_name: name.to_owned(),
                    raw_args: args.clone(),
                },
                maintenance_active,
            );
        };

        match desc.tier {
            ActionTier::Tier0ReadOnly => match try_parse_tier0(desc.id, args) {
                Some(t0) => PolicyDecision::ExecuteTier0(t0),
                None => gate_tier2(
                    Tier2Action::UnrecognizedAction {
                        raw_name: name.to_owned(),
                        raw_args: args.clone(),
                    },
                    maintenance_active,
                ),
            },
            ActionTier::Tier1SafeAutonomous => match try_parse_tier1(desc.id, args) {
                Some(t1) => gate_tier1(t1, maintenance_active),
                None => gate_tier2(
                    Tier2Action::UnrecognizedAction {
                        raw_name: name.to_owned(),
                        raw_args: args.clone(),
                    },
                    maintenance_active,
                ),
            },
            ActionTier::Tier2HumanApprovalRequired => {
                let tier2 = parse_tier2(desc.id, name, args);
                gate_tier2(tier2, maintenance_active)
            }
        }
    }
}

fn try_parse_tier0(id: ActionId, args: &serde_json::Value) -> Option<Tier0Tool> {
    match id {
        ActionId::GetClusterHealth => Some(Tier0Tool::GetClusterHealth),
        ActionId::GetNodeMetrics => Some(Tier0Tool::GetNodeMetrics {
            node_id: opt_str(args, "node_id"),
        }),
        ActionId::GetScrubStatus => Some(Tier0Tool::GetScrubStatus {
            target: opt_str(args, "target").or_else(|| opt_str(args, "pool_or_node")),
        }),
        ActionId::ExplainPlacement => opt_str(args, "key_or_group")
            .map(|key_or_group| Tier0Tool::ExplainPlacement { key_or_group }),
        ActionId::ListLogMetadata => Some(Tier0Tool::ListLogMetadata {
            node_id: opt_str(args, "node_id"),
            limit: args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(1, 100)),
        }),
        _ => None,
    }
}

fn try_parse_tier1(id: ActionId, args: &serde_json::Value) -> Option<Tier1Action> {
    match id {
        ActionId::AdjustScrubIops => {
            let node_id = opt_str(args, "node_id")?;
            let iops_limit = args.get("iops_limit").and_then(|v| v.as_u64())?;
            Some(Tier1Action::AdjustScrubIops {
                node_id,
                iops_limit: u32::try_from(iops_limit).unwrap_or(u32::MAX),
            })
        }
        ActionId::SetRebalanceThrottle => {
            let target = opt_str(args, "target").or_else(|| opt_str(args, "cluster_or_zone"))?;
            let mbps = args.get("mbps").and_then(|v| v.as_u64())?;
            Some(Tier1Action::SetRebalanceThrottle {
                target,
                mbps: u32::try_from(mbps).unwrap_or(u32::MAX),
            })
        }
        ActionId::PromoteHealthyStandby => Some(Tier1Action::PromoteHealthyStandby {
            group_id: opt_str(args, "group_id")?,
            standby_replica_id: opt_str(args, "standby_replica_id")?,
        }),
        ActionId::AcknowledgeResolvedAlert => Some(Tier1Action::AcknowledgeResolvedAlert {
            incident_id: opt_str(args, "incident_id")?,
            reason: opt_str(args, "reason").unwrap_or_default(),
        }),
        ActionId::SealWormSnapshot => Some(Tier1Action::SealWormSnapshot {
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
        ActionId::QuarantinePrincipal => Some(Tier1Action::QuarantinePrincipal {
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
    if let Err(reason) =
        check_maintenance_gate(action.descriptor(), action.name(), maintenance_active)
    {
        return PolicyDecision::SuppressedByMaintenance {
            action_name: action.name().to_owned(),
            reason,
        };
    }
    PolicyDecision::ExecuteTier1(action)
}

fn gate_tier2(action: Tier2Action, maintenance_active: bool) -> PolicyDecision {
    if let Err(reason) =
        check_maintenance_gate(action.descriptor(), action.name(), maintenance_active)
    {
        return PolicyDecision::SuppressedByMaintenance {
            action_name: action.name().to_owned(),
            reason,
        };
    }
    PolicyDecision::RequiresHumanApproval {
        blast_radius: action.blast_radius(),
        rollback_hint: action.rollback_hint(),
        action,
    }
}

fn parse_tier2(id: ActionId, raw_name: &str, args: &serde_json::Value) -> Tier2Action {
    let reason = opt_str(args, "reason").unwrap_or_else(|| "proposed by autopilot".to_owned());
    match id {
        ActionId::DecommissionNode => Tier2Action::DecommissionNode {
            node_id: opt_str(args, "node_id").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        ActionId::ForceFailover => Tier2Action::ForceFailover {
            group_id: opt_str(args, "group_id").unwrap_or_else(|| "unspecified".to_owned()),
            target_replica_id: opt_str(args, "target_replica_id")
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        ActionId::DeleteBucketOrVolume => Tier2Action::DeleteBucketOrVolume {
            target: opt_str(args, "target")
                .or_else(|| opt_str(args, "bucket"))
                .or_else(|| opt_str(args, "volume"))
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        ActionId::ChangeErasurePolicy => Tier2Action::ChangeErasurePolicy {
            target: opt_str(args, "target").unwrap_or_else(|| "cluster".to_owned()),
            policy: opt_str(args, "policy").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        ActionId::DrainRack => Tier2Action::DrainRack {
            rack_id: opt_str(args, "rack_id").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        ActionId::UpgradeCommit => Tier2Action::UpgradeCommit {
            target_version: opt_str(args, "target_version")
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        ActionId::RestoreWormSnapshot => Tier2Action::RestoreWormSnapshot {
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
