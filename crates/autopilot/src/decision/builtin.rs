//! Built-in storage decision rules for Plane 1 Decision AI.

use super::rules::{
    CompareOp, DecisionRule, FeatureMetric, RuleActionSpec, RuleCondition, Tier1Template,
    Tier2Template,
};
use contracts::events::EventSeverity;

pub(super) fn builtin_rules() -> Vec<DecisionRule> {
    vec![
        DecisionRule {
            rule_id: "builtin-ransomware-kill-switch".to_owned(),
            title: "Ransomware burst detected: freeze WORM snapshot, quarantine principal, and prescribe rollback"
                .to_owned(),
            root_cause: "Sustained high-entropy write burst with definite ransomware signal (ransom note or overwrite/delete + extension mutation) matched io.gamja.security.ransomware_suspected"
                .to_owned(),
            priority: 200,
            confidence_pct: 98,
            condition: RuleCondition::All {
                conditions: vec![
                    RuleCondition::Any {
                        conditions: vec![
                            RuleCondition::KindContains {
                                value: contracts::security_shield::RANSOMWARE_SUSPECTED_EVENT_TYPE
                                    .to_owned(),
                            },
                            RuleCondition::KindContains {
                                value: "ransomware_suspected".to_owned(),
                            },
                        ],
                    },
                    RuleCondition::MetricThreshold {
                        metric: FeatureMetric::DefiniteRansomwareSignal,
                        cmp: CompareOp::Gte,
                        value: 1,
                    },
                ],
            },
            action: RuleActionSpec::Tier1AndTier2 {
                tier1_actions: vec![
                    Tier1Template::SealWormSnapshot {
                        scope: None,
                        snapshot_id: None,
                        retain_secs: crate::policy::DEFAULT_WORM_RETAIN_SECS,
                        reason: "Auto-freeze immutable WORM snapshot on ransomware burst"
                            .to_owned(),
                    },
                    Tier1Template::QuarantinePrincipal {
                        principal_id: None,
                        worm_lock_id: None,
                        reason: "Auto-quarantine principal on ransomware burst".to_owned(),
                    },
                ],
                tier2_action: Tier2Template::RestoreWormSnapshot {
                    lock_id: None,
                    target_scope: None,
                    reason: "Approve one-click lossless rollback to sealed pre-infection WORM snapshot"
                        .to_owned(),
                },
                verify_after_exec: true,
            },
            rollback_hint: "Approve Tier-2 RestoreWormSnapshot card to recover pre-infection data"
                .to_owned(),
        },
        DecisionRule {
            rule_id: "builtin-ransomware-unconfirmed-advisory".to_owned(),
            title: "Unconfirmed high-entropy burst: advisory only (auto-quarantine and WORM freeze withheld)"
                .to_owned(),
            root_cause: "High-entropy burst alert lacked definite ransomware signal (no ransom note or overwrite/delete + extension mutation)"
                .to_owned(),
            priority: 190,
            confidence_pct: 85,
            condition: RuleCondition::Any {
                conditions: vec![
                    RuleCondition::KindContains {
                        value: contracts::security_shield::RANSOMWARE_SUSPECTED_EVENT_TYPE
                            .to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "ransomware_suspected".to_owned(),
                    },
                ],
            },
            action: RuleActionSpec::Advisory {
                recommendation: "Monitor high-entropy workload; definite ransomware signal (ransom note or overwrite/delete with extension mutation) was not present, so auto-403 quarantine and WORM freeze were not triggered."
                    .to_owned(),
            },
            rollback_hint: "Read-only advisory; no quarantine or WORM freeze applied".to_owned(),
        },
        DecisionRule {
            rule_id: "builtin-sub-quorum-failover".to_owned(),
            title: "Sub-quorum Raft group requires operator failover approval".to_owned(),
            root_cause: "Replica group fell below quorum or reported partition/fail-closed"
                .to_owned(),
            priority: 100,
            confidence_pct: 94,
            condition: RuleCondition::Any {
                conditions: vec![
                    RuleCondition::MetricThreshold {
                        metric: FeatureMetric::SubQuorumGroups,
                        cmp: CompareOp::Gte,
                        value: 1,
                    },
                    RuleCondition::KindContains {
                        value: "quorum".to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "raft".to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "partition".to_owned(),
                    },
                ],
            },
            action: RuleActionSpec::Tier2 {
                action: Tier2Template::ForceFailover {
                    group_id: None,
                    target_replica_id: None,
                    reason: "Sub-quorum replica group detected; human approval required for forced failover"
                        .to_owned(),
                },
            },
            rollback_hint: "Step down forced leader and restore original replica membership"
                .to_owned(),
        },
        DecisionRule {
            rule_id: "builtin-rack-drain-approval".to_owned(),
            title: "Rack-wide degradation requires operator drain approval".to_owned(),
            root_cause: "Critical rack-level connectivity or power fault detected".to_owned(),
            priority: 95,
            confidence_pct: 90,
            condition: RuleCondition::All {
                conditions: vec![
                    RuleCondition::KindContains {
                        value: "rack".to_owned(),
                    },
                    RuleCondition::MinSeverity {
                        severity: EventSeverity::Critical,
                    },
                ],
            },
            action: RuleActionSpec::Tier2 {
                action: Tier2Template::DrainRack {
                    rack_id: None,
                    reason: "Rack fault reported at critical severity; operator approval required"
                        .to_owned(),
                },
            },
            rollback_hint: "Uncordon nodes in rack and cancel pending evacuations".to_owned(),
        },
        DecisionRule {
            rule_id: "builtin-node-degraded-failover".to_owned(),
            title: "Offline or degraded node escalation requires operator approval".to_owned(),
            root_cause: "Storage node offline or degraded beyond autonomous recovery threshold"
                .to_owned(),
            priority: 90,
            confidence_pct: 88,
            condition: RuleCondition::Any {
                conditions: vec![
                    RuleCondition::MetricThreshold {
                        metric: FeatureMetric::OfflineNodes,
                        cmp: CompareOp::Gte,
                        value: 1,
                    },
                    RuleCondition::MetricThreshold {
                        metric: FeatureMetric::DegradedNodes,
                        cmp: CompareOp::Gte,
                        value: 1,
                    },
                    RuleCondition::KindContains {
                        value: "node_degraded".to_owned(),
                    },
                ],
            },
            action: RuleActionSpec::Tier2 {
                action: Tier2Template::DecommissionNode {
                    node_id: None,
                    reason: "Node offline/degraded; human approval required before drain/decommission"
                        .to_owned(),
                },
            },
            rollback_hint: "Re-join node before shard garbage collection completes".to_owned(),
        },
        DecisionRule {
            rule_id: "builtin-scrub-lag-remediation".to_owned(),
            title: "Adjust background scrub IOPS for scrub/GC lag".to_owned(),
            root_cause: "Background bit-rot scrub or GC verification is lagging behind target SLA"
                .to_owned(),
            priority: 80,
            confidence_pct: 90,
            condition: RuleCondition::Any {
                conditions: vec![
                    RuleCondition::MetricThreshold {
                        metric: FeatureMetric::ScrubLagPct,
                        cmp: CompareOp::Gte,
                        value: 15,
                    },
                    RuleCondition::KindContains {
                        value: "scrub".to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "checksum".to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "bit_rot".to_owned(),
                    },
                ],
            },
            action: RuleActionSpec::Tier1 {
                action: Tier1Template::AdjustScrubIops {
                    node_id: None,
                    iops_limit: 5_000,
                },
                rollback_action: Some(Tier1Template::AdjustScrubIops {
                    node_id: None,
                    iops_limit: 1_000,
                }),
                verify_after_exec: true,
            },
            rollback_hint: "Restore scrub IOPS limit to 1000 IOPS baseline if latency regresses"
                .to_owned(),
        },
        DecisionRule {
            rule_id: "builtin-rebalance-throttle".to_owned(),
            title: "Throttle background rebalance bandwidth under disk/I/O pressure".to_owned(),
            root_cause: "Rebalance or capacity pressure contending with foreground storage I/O"
                .to_owned(),
            priority: 75,
            confidence_pct: 87,
            condition: RuleCondition::Any {
                conditions: vec![
                    RuleCondition::KindContains {
                        value: "rebalance".to_owned(),
                    },
                    RuleCondition::MetricThreshold {
                        metric: FeatureMetric::MaxDiskPressurePct,
                        cmp: CompareOp::Gte,
                        value: 80,
                    },
                    RuleCondition::KindContains {
                        value: "capacity".to_owned(),
                    },
                ],
            },
            action: RuleActionSpec::Tier1 {
                action: Tier1Template::SetRebalanceThrottle {
                    target: None,
                    mbps: 50,
                },
                rollback_action: Some(Tier1Template::SetRebalanceThrottle {
                    target: None,
                    mbps: 250,
                }),
                verify_after_exec: true,
            },
            rollback_hint: "Restore rebalance throttle to 250 MB/s baseline".to_owned(),
        },
        DecisionRule {
            rule_id: "builtin-disk-io-slow-scrub-throttle".to_owned(),
            title: "Throttle background scrub IOPS during NVMe tail-latency spike".to_owned(),
            root_cause: "Disk I/O contention or NVMe gray failure causing elevated p99 latency"
                .to_owned(),
            priority: 70,
            confidence_pct: 85,
            condition: RuleCondition::Any {
                conditions: vec![
                    RuleCondition::KindContains {
                        value: "disk_io_slow".to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "io_slow".to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "nvme".to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "gray_failure".to_owned(),
                    },
                ],
            },
            action: RuleActionSpec::Tier1 {
                action: Tier1Template::AdjustScrubIops {
                    node_id: None,
                    iops_limit: 500,
                },
                rollback_action: Some(Tier1Template::AdjustScrubIops {
                    node_id: None,
                    iops_limit: 2_000,
                }),
                verify_after_exec: true,
            },
            rollback_hint: "Restore scrub IOPS to 2000 IOPS if tail latency worsens".to_owned(),
        },
        DecisionRule {
            rule_id: "builtin-high-tail-latency-diagnostics".to_owned(),
            title: "High tail-latency diagnostic advisory".to_owned(),
            root_cause: "Foreground tail latency or credit stalls exceeded diagnostic threshold"
                .to_owned(),
            priority: 50,
            confidence_pct: 80,
            condition: RuleCondition::Any {
                conditions: vec![
                    RuleCondition::MetricThreshold {
                        metric: FeatureMetric::P99LatencyMs,
                        cmp: CompareOp::Gte,
                        value: 100,
                    },
                    RuleCondition::MetricThreshold {
                        metric: FeatureMetric::CreditStalls,
                        cmp: CompareOp::Gte,
                        value: 1,
                    },
                    RuleCondition::KindContains {
                        value: "tail_latency".to_owned(),
                    },
                    RuleCondition::KindContains {
                        value: "latency".to_owned(),
                    },
                ],
            },
            action: RuleActionSpec::Advisory {
                recommendation: "Inspect NVMe queue depth, credit stalls, and hot placement groups with Tier-0 diagnostics."
                    .to_owned(),
            },
            rollback_hint: "Read-only diagnostic prescription; no cluster mutation applied"
                .to_owned(),
        },
    ]
}
