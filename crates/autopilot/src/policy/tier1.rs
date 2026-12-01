//! Action tier classification, Tier-0 read-only tools, and bounded Tier-1 autonomous actions.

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
