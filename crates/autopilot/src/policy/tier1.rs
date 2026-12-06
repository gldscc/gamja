//! Action tier classification, Tier-0 read-only tools, and bounded Tier-1 autonomous actions.

use super::{
    ActionDescriptor, ActionId, BackendDispatchKind, descriptor, extract_enum_payload_json,
};
use crate::playbooks::{BoxFuture, ClusterBackend, ExecutionContext};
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
    pub const fn action_id(&self) -> ActionId {
        match self {
            Self::GetClusterHealth => ActionId::GetClusterHealth,
            Self::GetNodeMetrics { .. } => ActionId::GetNodeMetrics,
            Self::GetScrubStatus { .. } => ActionId::GetScrubStatus,
            Self::ExplainPlacement { .. } => ActionId::ExplainPlacement,
            Self::ListLogMetadata { .. } => ActionId::ListLogMetadata,
        }
    }

    pub const fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(self.action_id())
    }

    pub const fn name(&self) -> &'static str {
        self.descriptor().wire_name
    }
}

/// Tier-1 bounded safe autonomous operational actions.
///
/// Parameterized over target-slot representation `S`:
/// - `Tier1Action` (`S = String`): concrete resolved action ready for [`super::PolicyGate`] and backend execution.
/// - `Tier1Action<Option<String>>`: declarative rule template whose omitted (`None`) slots are
///   materialized from [`crate::decision::ClusterFeatureVector`] and the active incident ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier1Action<S = String> {
    AdjustScrubIops {
        #[serde(default)]
        node_id: S,
        iops_limit: u32,
    },
    SetRebalanceThrottle {
        #[serde(default)]
        target: S,
        mbps: u32,
    },
    PromoteHealthyStandby {
        #[serde(default)]
        group_id: S,
        #[serde(default)]
        standby_replica_id: S,
    },
    AcknowledgeResolvedAlert {
        #[serde(default)]
        incident_id: S,
        reason: String,
    },
    SealWormSnapshot {
        #[serde(default)]
        scope: S,
        #[serde(default)]
        snapshot_id: S,
        #[serde(default)]
        base_generation: u64,
        #[serde(default = "default_worm_retain_secs")]
        retain_secs: u64,
        #[serde(default)]
        principal_id: S,
        reason: String,
    },
    QuarantinePrincipal {
        #[serde(default)]
        principal_id: S,
        #[serde(default)]
        incident_id: S,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        worm_lock_id: Option<String>,
        reason: String,
    },
}

const fn default_worm_retain_secs() -> u64 {
    DEFAULT_WORM_RETAIN_SECS
}

impl<S> Tier1Action<S> {
    pub const fn action_id(&self) -> ActionId {
        match self {
            Self::AdjustScrubIops { .. } => ActionId::AdjustScrubIops,
            Self::SetRebalanceThrottle { .. } => ActionId::SetRebalanceThrottle,
            Self::PromoteHealthyStandby { .. } => ActionId::PromoteHealthyStandby,
            Self::AcknowledgeResolvedAlert { .. } => ActionId::AcknowledgeResolvedAlert,
            Self::SealWormSnapshot { .. } => ActionId::SealWormSnapshot,
            Self::QuarantinePrincipal { .. } => ActionId::QuarantinePrincipal,
        }
    }

    pub const fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(self.action_id())
    }

    pub const fn name(&self) -> &'static str {
        self.descriptor().wire_name
    }

    pub const fn is_mutating_cluster_op(&self) -> bool {
        self.descriptor().is_mutating_cluster_op
    }

    pub const fn is_security_containment(&self) -> bool {
        self.descriptor().is_security_containment
    }

    pub const fn requires_maintenance_guard(&self) -> bool {
        self.descriptor().requires_maintenance_guard
    }

    pub fn clamp_bounds(&mut self) {
        match self {
            Self::AdjustScrubIops { iops_limit, .. } => {
                *iops_limit = (*iops_limit).clamp(MIN_SCRUB_IOPS, MAX_SCRUB_IOPS);
            }
            Self::SetRebalanceThrottle { mbps, .. } => {
                *mbps = (*mbps).clamp(MIN_REBALANCE_MBPS, MAX_REBALANCE_MBPS);
            }
            Self::SealWormSnapshot { retain_secs, .. } => {
                *retain_secs =
                    (*retain_secs).clamp(1, contracts::security_shield::MAX_WORM_RETAIN_SECS);
            }
            Self::PromoteHealthyStandby { .. }
            | Self::AcknowledgeResolvedAlert { .. }
            | Self::QuarantinePrincipal { .. } => {}
        }
    }
}

impl Tier1Action {
    /// Target node/scope identifier for `TargetNode`-scoped maintenance checks and telemetry verification.
    pub fn target_node(&self) -> Option<&str> {
        match self {
            Self::AdjustScrubIops { node_id, .. } => Some(node_id.as_str()),
            Self::SetRebalanceThrottle { target, .. } => Some(target.as_str()),
            Self::PromoteHealthyStandby { .. }
            | Self::AcknowledgeResolvedAlert { .. }
            | Self::SealWormSnapshot { .. }
            | Self::QuarantinePrincipal { .. } => None,
        }
    }

    /// Serialize this action's argument payload as a JSON object for `PolicyGate`.
    pub fn to_args_json(&self) -> serde_json::Value {
        extract_enum_payload_json(self)
    }

    /// Format a concise human-readable prescription summary string.
    pub fn format_summary(&self) -> String {
        match self {
            Self::AdjustScrubIops {
                node_id,
                iops_limit,
            } => format!("AdjustScrubIops(node={node_id}, iops_limit={iops_limit})"),
            Self::SetRebalanceThrottle { target, mbps } => {
                format!("SetRebalanceThrottle(target={target}, mbps={mbps})")
            }
            Self::PromoteHealthyStandby {
                group_id,
                standby_replica_id,
            } => format!("PromoteHealthyStandby(group={group_id}, standby={standby_replica_id})"),
            Self::AcknowledgeResolvedAlert {
                incident_id,
                reason,
            } => format!("AcknowledgeResolvedAlert(incident={incident_id}, reason={reason})"),
            Self::SealWormSnapshot {
                scope,
                snapshot_id,
                base_generation,
                ..
            } => format!(
                "SealWormSnapshot(scope={scope}, snapshot={snapshot_id}, gen={base_generation})"
            ),
            Self::QuarantinePrincipal {
                principal_id,
                incident_id,
                ..
            } => format!("QuarantinePrincipal(principal={principal_id}, incident={incident_id})"),
        }
    }

    /// Dispatch this Tier-1 action to the backend port indicated by its [`ActionDescriptor`].
    pub fn dispatch_backend<'a>(
        &'a self,
        backend: &'a dyn ClusterBackend,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        match self.descriptor().backend_dispatch {
            BackendDispatchKind::Tier1SealWorm => backend.seal_worm_snapshot(self, exec_ctx),
            BackendDispatchKind::Tier1QuarantinePrincipal => {
                backend.quarantine_principal(self, exec_ctx)
            }
            BackendDispatchKind::Tier1Generic => backend.execute_tier1(self, exec_ctx),
            other => {
                let name = self.name();
                Box::pin(async move {
                    Err(format!(
                        "invalid Tier-1 backend dispatch {other:?} for {name}"
                    ))
                })
            }
        }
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
