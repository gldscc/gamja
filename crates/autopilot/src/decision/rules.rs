//! Reloadable declarative JSON decision rules with bounds validation for Plane 1 Decision AI.

use super::features::ClusterFeatureVector;
use crate::policy::{
    ActionTier, DEFAULT_WORM_RETAIN_SECS, MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS, MIN_REBALANCE_MBPS,
    MIN_SCRUB_IOPS, Tier1Action, Tier2Action,
};
use contracts::events::EventSeverity;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs, path::Path};

/// Numeric feature metrics inspectable by [`RuleCondition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureMetric {
    DegradedNodes,
    OfflineNodes,
    MaxDiskPressurePct,
    MaxMemPressurePct,
    P99LatencyMs,
    CreditStalls,
    SubQuorumGroups,
    ScrubLagPct,
    ObservedRatioPct,
    BurstOps,
    DefiniteRansomwareSignal,
}

impl FeatureMetric {
    pub fn value(self, features: &ClusterFeatureVector) -> u64 {
        match self {
            Self::DegradedNodes => u64::from(features.degraded_nodes),
            Self::OfflineNodes => u64::from(features.offline_nodes),
            Self::MaxDiskPressurePct => u64::from(features.max_disk_pressure_pct),
            Self::MaxMemPressurePct => u64::from(features.max_mem_pressure_pct),
            Self::P99LatencyMs => features.p99_latency_ms,
            Self::CreditStalls => features.credit_stalls,
            Self::SubQuorumGroups => u64::from(features.sub_quorum_groups),
            Self::ScrubLagPct => u64::from(features.scrub_lag_pct),
            Self::ObservedRatioPct => u64::from(features.observed_ratio_pct),
            Self::BurstOps => u64::from(features.burst_ops),
            Self::DefiniteRansomwareSignal => u64::from(features.definite_ransomware_signal),
        }
    }
}

/// Comparison operators for numeric thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    #[serde(alias = ">=")]
    Gte,
    #[serde(alias = ">")]
    Gt,
    #[serde(alias = "<=")]
    Lte,
    #[serde(alias = "<")]
    Lt,
    #[serde(alias = "==")]
    Eq,
}

impl CompareOp {
    pub const fn eval(self, lhs: u64, rhs: u64) -> bool {
        match self {
            Self::Gte => lhs >= rhs,
            Self::Gt => lhs > rhs,
            Self::Lte => lhs <= rhs,
            Self::Lt => lhs < rhs,
            Self::Eq => lhs == rhs,
        }
    }
}

/// Composable deterministic predicate evaluated against a [`ClusterFeatureVector`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RuleCondition {
    KindContains {
        value: String,
    },
    MinSeverity {
        severity: EventSeverity,
    },
    MetricThreshold {
        metric: FeatureMetric,
        cmp: CompareOp,
        value: u64,
    },
    All {
        conditions: Vec<RuleCondition>,
    },
    Any {
        conditions: Vec<RuleCondition>,
    },
}

impl RuleCondition {
    pub fn matches(&self, features: &ClusterFeatureVector) -> bool {
        match self {
            Self::KindContains { value } => {
                let needle = value.trim().to_ascii_lowercase();
                !needle.is_empty() && features.kind.contains(&needle)
            }
            Self::MinSeverity { severity } => features.severity >= *severity,
            Self::MetricThreshold { metric, cmp, value } => {
                cmp.eval(metric.value(features), *value)
            }
            Self::All { conditions } => conditions.iter().all(|c| c.matches(features)),
            Self::Any { conditions } => conditions.iter().any(|c| c.matches(features)),
        }
    }

    fn validate(&self) -> Result<(), String> {
        match self {
            Self::KindContains { value } => {
                if value.trim().is_empty() {
                    return Err("KindContains value must not be empty".to_owned());
                }
            }
            Self::MinSeverity { .. } | Self::MetricThreshold { .. } => {}
            Self::All { conditions } | Self::Any { conditions } => {
                if conditions.is_empty() {
                    return Err("composite rule condition must not be empty".to_owned());
                }
                for cond in conditions {
                    cond.validate()?;
                }
            }
        }
        Ok(())
    }
}

/// Template for bounded Tier-1 autonomous actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Tier1Template {
    AdjustScrubIops {
        #[serde(default)]
        node_id: Option<String>,
        iops_limit: u32,
    },
    SetRebalanceThrottle {
        #[serde(default)]
        target: Option<String>,
        mbps: u32,
    },
    PromoteHealthyStandby {
        #[serde(default)]
        group_id: Option<String>,
        #[serde(default)]
        standby_replica_id: Option<String>,
    },
    AcknowledgeResolvedAlert {
        reason: String,
    },
    SealWormSnapshot {
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        snapshot_id: Option<String>,
        #[serde(default = "default_worm_retain_secs")]
        retain_secs: u64,
        reason: String,
    },
    QuarantinePrincipal {
        #[serde(default)]
        principal_id: Option<String>,
        #[serde(default)]
        worm_lock_id: Option<String>,
        reason: String,
    },
}

const fn default_worm_retain_secs() -> u64 {
    DEFAULT_WORM_RETAIN_SECS
}

impl Tier1Template {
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

    pub fn materialize(&self, features: &ClusterFeatureVector, incident_id: &str) -> Tier1Action {
        let subject = fallback_non_empty(&features.subject, "cluster");
        match self {
            Self::AdjustScrubIops {
                node_id,
                iops_limit,
            } => Tier1Action::AdjustScrubIops {
                node_id: node_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(subject)
                    .to_owned(),
                iops_limit: (*iops_limit).clamp(MIN_SCRUB_IOPS, MAX_SCRUB_IOPS),
            },
            Self::SetRebalanceThrottle { target, mbps } => Tier1Action::SetRebalanceThrottle {
                target: target
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(subject)
                    .to_owned(),
                mbps: (*mbps).clamp(MIN_REBALANCE_MBPS, MAX_REBALANCE_MBPS),
            },
            Self::PromoteHealthyStandby {
                group_id,
                standby_replica_id,
            } => Tier1Action::PromoteHealthyStandby {
                group_id: group_id
                    .as_deref()
                    .or(features.group_id.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                standby_replica_id: standby_replica_id
                    .as_deref()
                    .or(features.standby_replica_id.as_deref())
                    .unwrap_or("standby-auto")
                    .to_owned(),
            },
            Self::AcknowledgeResolvedAlert { reason } => Tier1Action::AcknowledgeResolvedAlert {
                incident_id: incident_id.to_owned(),
                reason: reason.clone(),
            },
            Self::SealWormSnapshot {
                scope,
                snapshot_id,
                retain_secs,
                reason,
            } => Tier1Action::SealWormSnapshot {
                scope: scope
                    .as_deref()
                    .or(features.bucket.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                snapshot_id: snapshot_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("worm-snap-{incident_id}")),
                base_generation: features.pre_infection_generation,
                retain_secs: (*retain_secs)
                    .clamp(1, contracts::security_shield::MAX_WORM_RETAIN_SECS),
                principal_id: features
                    .principal_id
                    .as_deref()
                    .unwrap_or(subject)
                    .to_owned(),
                reason: reason.clone(),
            },
            Self::QuarantinePrincipal {
                principal_id,
                worm_lock_id,
                reason,
            } => Tier1Action::QuarantinePrincipal {
                principal_id: principal_id
                    .as_deref()
                    .or(features.principal_id.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                incident_id: incident_id.to_owned(),
                worm_lock_id: worm_lock_id
                    .clone()
                    .or_else(|| Some(format!("worm-{incident_id}"))),
                reason: reason.clone(),
            },
        }
    }
}

/// Template for Tier-2 high-impact actions requiring human approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Tier2Template {
    DecommissionNode {
        #[serde(default)]
        node_id: Option<String>,
        reason: String,
    },
    ForceFailover {
        #[serde(default)]
        group_id: Option<String>,
        #[serde(default)]
        target_replica_id: Option<String>,
        reason: String,
    },
    DrainRack {
        #[serde(default)]
        rack_id: Option<String>,
        reason: String,
    },
    ChangeErasurePolicy {
        #[serde(default)]
        target: Option<String>,
        policy: String,
        reason: String,
    },
    DeleteBucketOrVolume {
        #[serde(default)]
        target: Option<String>,
        reason: String,
    },
    UpgradeCommit {
        target_version: String,
        reason: String,
    },
    RestoreWormSnapshot {
        #[serde(default)]
        lock_id: Option<String>,
        #[serde(default)]
        target_scope: Option<String>,
        reason: String,
    },
}

impl Tier2Template {
    pub fn materialize(&self, features: &ClusterFeatureVector) -> Tier2Action {
        let subject = fallback_non_empty(&features.subject, "unspecified");
        match self {
            Self::DecommissionNode { node_id, reason } => Tier2Action::DecommissionNode {
                node_id: node_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(subject)
                    .to_owned(),
                reason: reason.clone(),
            },
            Self::ForceFailover {
                group_id,
                target_replica_id,
                reason,
            } => Tier2Action::ForceFailover {
                group_id: group_id
                    .as_deref()
                    .or(features.group_id.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                target_replica_id: target_replica_id
                    .as_deref()
                    .or(features.standby_replica_id.as_deref())
                    .unwrap_or("healthy-replica")
                    .to_owned(),
                reason: reason.clone(),
            },
            Self::DrainRack { rack_id, reason } => Tier2Action::DrainRack {
                rack_id: rack_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(subject)
                    .to_owned(),
                reason: reason.clone(),
            },
            Self::ChangeErasurePolicy {
                target,
                policy,
                reason,
            } => Tier2Action::ChangeErasurePolicy {
                target: target
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(subject)
                    .to_owned(),
                policy: policy.clone(),
                reason: reason.clone(),
            },
            Self::DeleteBucketOrVolume { target, reason } => Tier2Action::DeleteBucketOrVolume {
                target: target
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(subject)
                    .to_owned(),
                reason: reason.clone(),
            },
            Self::UpgradeCommit {
                target_version,
                reason,
            } => Tier2Action::UpgradeCommit {
                target_version: target_version.clone(),
                reason: reason.clone(),
            },
            Self::RestoreWormSnapshot {
                lock_id,
                target_scope,
                reason,
            } => Tier2Action::RestoreWormSnapshot {
                lock_id: lock_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("worm-latest")
                    .to_owned(),
                target_scope: target_scope
                    .as_deref()
                    .or(features.bucket.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                target_generation: features.pre_infection_generation,
                reason: reason.clone(),
            },
        }
    }
}

/// Action specification attached to a [`DecisionRule`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum RuleActionSpec {
    Tier1 {
        action: Tier1Template,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rollback_action: Option<Tier1Template>,
        #[serde(default = "default_true")]
        verify_after_exec: bool,
    },
    Tier2 {
        action: Tier2Template,
    },
    Tier1AndTier2 {
        tier1_actions: Vec<Tier1Template>,
        tier2_action: Tier2Template,
        #[serde(default = "default_true")]
        verify_after_exec: bool,
    },
    Advisory {
        recommendation: String,
    },
}

const fn default_true() -> bool {
    true
}

impl RuleActionSpec {
    pub const fn action_tier(&self) -> ActionTier {
        match self {
            Self::Tier1 { .. } => ActionTier::Tier1SafeAutonomous,
            Self::Tier2 { .. } | Self::Tier1AndTier2 { .. } => {
                ActionTier::Tier2HumanApprovalRequired
            }
            Self::Advisory { .. } => ActionTier::Tier0ReadOnly,
        }
    }

    fn clamp_and_validate(&mut self) -> Result<(), String> {
        match self {
            Self::Tier1 {
                action,
                rollback_action,
                ..
            } => {
                action.clamp_bounds();
                if let Some(rb) = rollback_action {
                    rb.clamp_bounds();
                }
            }
            Self::Tier2 { .. } => {}
            Self::Tier1AndTier2 { tier1_actions, .. } => {
                if tier1_actions.is_empty() {
                    return Err("Tier1AndTier2 requires at least one Tier-1 action".to_owned());
                }
                for act in tier1_actions {
                    act.clamp_bounds();
                }
            }
            Self::Advisory { recommendation } => {
                if recommendation.trim().is_empty() {
                    return Err("Advisory recommendation must not be empty".to_owned());
                }
            }
        }
        Ok(())
    }
}

/// One deterministic storage decision rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRule {
    pub rule_id: String,
    pub title: String,
    pub root_cause: String,
    pub priority: u32,
    pub confidence_pct: u8,
    pub condition: RuleCondition,
    pub action: RuleActionSpec,
    #[serde(default)]
    pub rollback_hint: String,
}

impl DecisionRule {
    pub fn matches(&self, features: &ClusterFeatureVector) -> bool {
        self.condition.matches(features)
    }

    fn validate_and_clamp(&mut self) -> Result<(), String> {
        if self.rule_id.trim().is_empty() {
            return Err("DecisionRule rule_id must not be empty".to_owned());
        }
        if self.title.trim().is_empty() {
            return Err(format!(
                "DecisionRule '{}' title must not be empty",
                self.rule_id
            ));
        }
        if self.confidence_pct == 0 || self.confidence_pct > 100 {
            return Err(format!(
                "DecisionRule '{}' confidence_pct must be in 1..=100",
                self.rule_id
            ));
        }
        self.condition.validate()?;
        self.action.clamp_and_validate()?;
        Ok(())
    }
}

/// Ordered, hot-reloadable collection of [`DecisionRule`]s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    pub version: u32,
    pub rules: Vec<DecisionRule>,
}

impl Default for RuleSet {
    fn default() -> Self {
        Self::default_builtin()
    }
}

impl RuleSet {
    /// Built-in storage operational rules for scrub/GC lag, rebalance throttling,
    /// node degradation/sub-quorum failover, and tail-latency diagnostics.
    pub fn default_builtin() -> Self {
        let mut set = Self {
            version: 1,
            rules: super::builtin::builtin_rules(),
        };
        set.sort_by_priority();
        set
    }

    /// Parse, validate, and clamp bounds on a JSON [`RuleSet`].
    pub fn from_json_str(json: &str) -> Result<Self, String> {
        let mut parsed: Self =
            serde_json::from_str(json).map_err(|e| format!("invalid decision rules JSON: {e}"))?;
        parsed.validate_and_clamp()?;
        Ok(parsed)
    }

    /// Load, validate, and clamp bounds on a JSON [`RuleSet`] file from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read decision rules '{}': {e}", path.display()))?;
        Self::from_json_str(&raw)
    }

    /// Validate all rule fields and clamp Tier-1 parameters via policy constants.
    pub fn validate_and_clamp(&mut self) -> Result<(), String> {
        if self.version == 0 {
            return Err("RuleSet version must be >= 1".to_owned());
        }
        let mut seen_ids = HashSet::with_capacity(self.rules.len());
        for rule in &mut self.rules {
            rule.validate_and_clamp()?;
            if !seen_ids.insert(rule.rule_id.clone()) {
                return Err(format!("duplicate DecisionRule id '{}'", rule.rule_id));
            }
        }
        self.sort_by_priority();
        Ok(())
    }

    /// Select the highest-priority rule matching `features`.
    pub fn match_rule(&self, features: &ClusterFeatureVector) -> Option<&DecisionRule> {
        self.rules.iter().find(|r| r.matches(features))
    }

    fn sort_by_priority(&mut self) {
        self.rules.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
    }
}

fn fallback_non_empty<'a>(val: &'a str, fallback: &'a str) -> &'a str {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_reload_clamps_bounds_and_sorts_priority() {
        let raw = serde_json::json!({
            "version": 1,
            "rules": [
                {
                    "rule_id": "low-pri-rebalance",
                    "title": "Throttle rebalance",
                    "root_cause": "high disk pressure",
                    "priority": 10,
                    "confidence_pct": 85,
                    "condition": { "op": "metric_threshold", "metric": "max_disk_pressure_pct", "cmp": "gte", "value": 80 },
                    "action": {
                        "tier": "tier1",
                        "action": { "kind": "set_rebalance_throttle", "mbps": 99999 },
                        "verify_after_exec": true
                    }
                },
                {
                    "rule_id": "high-pri-scrub",
                    "title": "Scrub clamp",
                    "root_cause": "scrub lag",
                    "priority": 90,
                    "confidence_pct": 95,
                    "condition": { "op": "metric_threshold", "metric": "scrub_lag_pct", "cmp": ">=", "value": 20 },
                    "action": {
                        "tier": "tier1",
                        "action": { "kind": "adjust_scrub_iops", "iops_limit": 1 },
                        "verify_after_exec": true
                    }
                }
            ]
        })
        .to_string();

        let rs = RuleSet::from_json_str(&raw).unwrap();
        assert_eq!(rs.rules[0].rule_id, "high-pri-scrub");
        assert_eq!(rs.rules[1].rule_id, "low-pri-rebalance");
        match &rs.rules[0].action {
            RuleActionSpec::Tier1 {
                action: Tier1Template::AdjustScrubIops { iops_limit, .. },
                ..
            } => assert_eq!(*iops_limit, MIN_SCRUB_IOPS),
            other => panic!("unexpected action: {other:?}"),
        }
        match &rs.rules[1].action {
            RuleActionSpec::Tier1 {
                action: Tier1Template::SetRebalanceThrottle { mbps, .. },
                ..
            } => assert_eq!(*mbps, MAX_REBALANCE_MBPS),
            other => panic!("unexpected action: {other:?}"),
        }
    }
}
