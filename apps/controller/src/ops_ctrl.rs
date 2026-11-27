//! Operability handlers: cluster telemetry summary, doctor, preflight, topology planner,
//! and rolling upgrade `ClusterFeatureGate` planning/verification.

use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::ControllerCommand,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, PlacementPolicyRecord, ReplicaGroupRecord},
    ops::{
        ClusterTelemetrySummary, DoctorCheckItem, DoctorCheckStatus, DoctorReport, MetricSample,
        NodeTelemetrySnapshot, PlacementPolicySummary, PreflightReport, RollupWindow,
        TopologyPlanReport, UpgradePlanReport, UpgradeVerifyReport, compute_zero_knob_limits,
    },
    replication::{ErasurePolicy, ReplicaRole, quorum_size, resolve_auto_erasure_scheme},
};
use model::Result;
use std::collections::{BTreeMap, BTreeSet};
use transport::pki::{PeerPrincipal, unix_now_ms};

pub(crate) fn build_cluster_telemetry(
    consensus: &ConsensusEngine,
    window: RollupWindow,
) -> Result<ClusterTelemetrySummary> {
    let store = consensus.store();
    let agents = consensus.liveness().merge_agents(store.list_agents()?);
    let now_ms = unix_now_ms();

    let mut healthy_nodes = 0usize;
    let mut degraded_nodes = 0usize;
    let mut total_capacity_bytes = 0u64;
    let mut used_capacity_bytes = 0u64;
    let mut nodes = Vec::with_capacity(agents.len());

    for agent in &agents {
        if matches!(agent.node_state, NodeState::Active | NodeState::Cordoned) {
            healthy_nodes += 1;
        } else {
            degraded_nodes += 1;
        }
        let (mem_used, mem_total, disk_used, disk_total, tx_count, cache_hits) =
            if let Some(st) = &agent.last_status {
                (
                    st.memory.used_bytes,
                    st.memory.budget_bytes,
                    st.disk.committed_bytes,
                    st.disk.capacity_bytes,
                    st.activity.transactions as u64,
                    st.memory.s3_fifo_hits_total,
                )
            } else {
                (0, 0, 0, 0, 0, 0)
            };
        total_capacity_bytes = total_capacity_bytes.saturating_add(disk_total);
        used_capacity_bytes = used_capacity_bytes.saturating_add(disk_used);
        nodes.push(NodeTelemetrySnapshot {
            node_id: agent.node_id.clone(),
            captured_at_ms: agent.last_heartbeat_ms.max(now_ms),
            window,
            cpu_usage_pct: 0.0,
            memory_used_bytes: mem_used,
            memory_total_bytes: mem_total,
            disk_used_bytes: disk_used,
            disk_total_bytes: disk_total,
            iops_read: 0,
            iops_write: tx_count,
            throughput_read_bps: 0,
            throughput_write_bps: 0,
            p99_latency_us: 0,
            samples: vec![
                MetricSample {
                    name: "agent.activity.transactions".into(),
                    timestamp_ms: now_ms,
                    value: tx_count as f64,
                    p50: None,
                    p95: None,
                    p99: None,
                    labels: BTreeMap::from([("window".into(), window.as_str().into())]),
                },
                MetricSample {
                    name: "agent.cache.s3_fifo_hits_total".into(),
                    timestamp_ms: now_ms,
                    value: cache_hits as f64,
                    p50: None,
                    p95: None,
                    p99: None,
                    labels: BTreeMap::from([("window".into(), window.as_str().into())]),
                },
            ],
        });
    }

    Ok(ClusterTelemetrySummary {
        captured_at_ms: now_ms,
        window,
        total_nodes: agents.len(),
        healthy_nodes,
        degraded_nodes,
        total_capacity_bytes,
        used_capacity_bytes,
        total_iops: nodes.iter().map(|n| n.iops_read + n.iops_write).sum(),
        total_bandwidth_bps: nodes
            .iter()
            .map(|n| n.throughput_read_bps + n.throughput_write_bps)
            .sum(),
        p99_latency_us: nodes.iter().map(|n| n.p99_latency_us).max().unwrap_or(0),
        nodes,
    })
}

pub(crate) fn build_doctor_report(consensus: &ConsensusEngine) -> Result<DoctorReport> {
    let now_ms = unix_now_ms();
    let store = consensus.store();
    let meta = store.raft_meta();
    let agents = consensus.liveness().merge_agents(store.list_agents()?);
    let groups = store.list_replica_groups()?;
    let dlq = store.list_hook_dlq()?;
    let mut checks = Vec::new();

    let quorum_ok = consensus.has_active_quorum();
    checks.push(DoctorCheckItem {
        id: "controller.quorum".into(),
        category: "consensus".into(),
        status: if quorum_ok {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        summary: format!(
            "quorum_ok={quorum_ok} applied_order={} committed_order={} epoch={}",
            meta.applied_order, meta.committed_order, meta.cluster_epoch
        ),
        remediation: (!quorum_ok)
            .then(|| "Restore majority of gamja-controller replicas".to_owned()),
    });

    let ca_ok = store.get_ca_root()?.is_some();
    checks.push(DoctorCheckItem {
        id: "security.ca_root".into(),
        category: "security".into(),
        status: if ca_ok {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        summary: if ca_ok {
            "Cluster Root CA initialized".into()
        } else {
            "Cluster Root CA missing".into()
        },
        remediation: (!ca_ok).then(|| "Run gamja-controller init".to_owned()),
    });

    match store.verify_full_audit_chain() {
        Ok(entries) => checks.push(DoctorCheckItem {
            id: "security.audit_chain".into(),
            category: "security".into(),
            status: DoctorCheckStatus::Pass,
            summary: format!("Verified {entries} BLAKE3 audit log entries"),
            remediation: None,
        }),
        Err(err) => checks.push(DoctorCheckItem {
            id: "security.audit_chain".into(),
            category: "security".into(),
            status: DoctorCheckStatus::Fail,
            summary: format!("Audit chain verification failed: {err}"),
            remediation: Some("Inspect controller state store for tampering or corruption".into()),
        }),
    }

    let degraded_or_fenced = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .count();
    let agent_status = if agents.is_empty() {
        DoctorCheckStatus::Warn
    } else if degraded_or_fenced == 0 {
        DoctorCheckStatus::Pass
    } else if degraded_or_fenced == agents.len() {
        DoctorCheckStatus::Fail
    } else {
        DoctorCheckStatus::Warn
    };
    checks.push(DoctorCheckItem {
        id: "cluster.agents".into(),
        category: "cluster".into(),
        status: agent_status,
        summary: format!(
            "total={} unhealthy_or_draining={degraded_or_fenced}",
            agents.len()
        ),
        remediation: (degraded_or_fenced > 0)
            .then(|| "Inspect degraded/fenced nodes and restore connectivity".to_owned()),
    });

    let fail_closed = groups.iter().filter(|g| g.sub_quorum_fail_closed).count();
    checks.push(DoctorCheckItem {
        id: "replication.groups".into(),
        category: "replication".into(),
        status: if fail_closed == 0 {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        summary: format!(
            "groups={} sub_quorum_fail_closed={fail_closed}",
            groups.len()
        ),
        remediation: (fail_closed > 0)
            .then(|| "Restore quorum peers or run break-glass force-recover".to_owned()),
    });

    checks.push(DoctorCheckItem {
        id: "events.hook_dlq".into(),
        category: "events".into(),
        status: if dlq.is_empty() {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Warn
        },
        summary: format!("dlq_entries={}", dlq.len()),
        remediation: (!dlq.is_empty())
            .then(|| "Replay failed webhook deliveries via /v1/ctrl/hooks/dlq/replay".to_owned()),
    });

    Ok(DoctorReport::from_checks(now_ms, checks))
}

pub(crate) fn build_preflight_report(consensus: &ConsensusEngine) -> Result<PreflightReport> {
    let now_ms = unix_now_ms();
    let sys_mem = volume::Limits::detect_system_memory();
    let host_ram = sys_mem.host_memory_bytes.unwrap_or(0);
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let limits = compute_zero_knob_limits(host_ram, cores, 1, sys_mem.cgroup_limit_bytes);

    let quorum_ok = consensus.has_active_quorum();
    let state_ok = consensus.config().state_dir.is_dir();
    let ca_ok = consensus.store().get_ca_root()?.is_some();

    let checks = vec![
        DoctorCheckItem {
            id: "preflight.quorum".into(),
            category: "consensus".into(),
            status: if quorum_ok {
                DoctorCheckStatus::Pass
            } else {
                DoctorCheckStatus::Fail
            },
            summary: format!("controller quorum active={quorum_ok}"),
            remediation: (!quorum_ok)
                .then(|| "Ensure controller ensemble quorum is healthy".into()),
        },
        DoctorCheckItem {
            id: "preflight.state_dir".into(),
            category: "storage".into(),
            status: if state_ok {
                DoctorCheckStatus::Pass
            } else {
                DoctorCheckStatus::Fail
            },
            summary: format!("state_dir={}", consensus.config().state_dir.display()),
            remediation: (!state_ok).then(|| "Ensure state_dir exists and is writable".into()),
        },
        DoctorCheckItem {
            id: "preflight.ca_root".into(),
            category: "security".into(),
            status: if ca_ok {
                DoctorCheckStatus::Pass
            } else {
                DoctorCheckStatus::Fail
            },
            summary: format!("ca_initialized={ca_ok}"),
            remediation: (!ca_ok).then(|| "Initialize Root CA before admitting nodes".into()),
        },
        DoctorCheckItem {
            id: "preflight.zero_knob".into(),
            category: "resources".into(),
            status: DoctorCheckStatus::Pass,
            summary: format!(
                "effective_ram={}B worker_threads={} max_open_files={}",
                limits.effective_ram_bytes, limits.worker_threads, limits.max_open_files
            ),
            remediation: None,
        },
    ];
    let ready = checks.iter().all(|c| c.status != DoctorCheckStatus::Fail);

    Ok(PreflightReport {
        generated_at_ms: now_ms,
        ready,
        checks,
        limits: Some(limits),
    })
}

pub(crate) fn build_topology_plan(consensus: &ConsensusEngine) -> Result<TopologyPlanReport> {
    let store = consensus.store();
    let meta = store.raft_meta();
    let agents = consensus.liveness().merge_agents(store.list_agents()?);
    let groups = store.list_replica_groups()?;
    let raw_policies = store.list_placement_policies()?;

    let active_set: BTreeSet<_> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    let active_nodes = active_set.len();

    let under_replicated_groups = groups
        .iter()
        .filter(|g| {
            g.sub_quorum_fail_closed
                || g.members
                    .iter()
                    .filter(|id| active_set.contains(id))
                    .count()
                    < g.members.len()
        })
        .count();

    let policies_vec = if raw_policies.is_empty() {
        vec![PlacementPolicyRecord {
            policy_id: "default".into(),
            erasure_policy: ErasurePolicy::Auto,
            ..PlacementPolicyRecord::default()
        }]
    } else {
        raw_policies
    };
    let policies: Vec<PlacementPolicySummary> = policies_vec
        .iter()
        .map(|p| PlacementPolicySummary {
            policy_id: p.policy_id.clone(),
            erasure_policy: format!("{:?}", p.erasure_policy),
            failure_domain: p.failure_domain.clone(),
            required_zone: p.required_zone.clone(),
            preferred_media_class: p.preferred_media_class.clone(),
            single_node_disk_ec: p.single_node_disk_ec,
        })
        .collect();

    let mut recommendations = Vec::new();
    let distinct_racks: BTreeSet<&str> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.rack.as_str())
        .filter(|r| !r.is_empty())
        .collect();
    if active_nodes >= 3 && distinct_racks.len() < 3 {
        recommendations.push(format!(
            "Spread {active_nodes} active nodes across >= 3 distinct racks (currently {}) for quorum and stripe fault-domain safety",
            distinct_racks.len()
        ));
    }
    if active_nodes < 3 {
        recommendations.push(format!(
            "Cluster has {active_nodes} active node(s); >= 3 nodes across disjoint racks required for multi-node quorum & Tier 2 EC"
        ));
    }
    if under_replicated_groups > 0 {
        recommendations.push(format!(
            "{under_replicated_groups} replica group(s) have degraded or missing members; heal or replace replicas"
        ));
    }
    let primary_policy = &policies_vec[0];
    let current_floor = groups
        .iter()
        .filter_map(|g| g.erasure)
        .max_by_key(|s| (s.guaranteed_tolerable_losses(), s.parity_shards()));
    let resolution = resolve_auto_erasure_scheme(
        primary_policy.erasure_policy,
        active_nodes,
        usize::from(active_nodes == 1),
        primary_policy.single_node_disk_ec,
        current_floor,
    );
    let tier2_desc = resolution
        .tier2_scheme
        .map_or_else(|| "none".to_owned(), |s| format!("{s:?}"));
    recommendations.push(format!(
        "Recommended placement: tier1_replicas={} tier2_scheme={} ({})",
        resolution.tier1_replicas, tier2_desc, resolution.next_upgrade_hint
    ));

    Ok(TopologyPlanReport {
        epoch: meta.cluster_epoch.max(1),
        total_nodes: agents.len(),
        active_nodes,
        total_groups: groups.len(),
        under_replicated_groups,
        policies,
        recommendations,
    })
}

pub(crate) fn build_upgrade_plan(
    consensus: &ConsensusEngine,
    target_version: &str,
) -> Result<UpgradePlanReport> {
    let store = consensus.store();
    let gate = store.feature_gate();
    let agents = consensus.liveness().merge_agents(store.list_agents()?);
    let groups = store.list_replica_groups()?;

    let mut versions: Vec<&str> = agents
        .iter()
        .filter_map(|a| a.last_status.as_ref().map(|s| s.version.as_str()))
        .filter(|v| !v.is_empty())
        .collect();
    versions.sort_by(|a, b| compare_semver(a, b));
    let current_min_version = versions
        .first()
        .copied()
        .unwrap_or(&gate.min_node_version)
        .to_owned();

    let mut followers: Vec<&AgentRecord> = agents
        .iter()
        .filter(|a| a.role != ReplicaRole::Primary)
        .collect();
    followers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    let mut primaries: Vec<&AgentRecord> = agents
        .iter()
        .filter(|a| a.role == ReplicaRole::Primary)
        .collect();
    primaries.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    let node_order: Vec<String> = followers
        .into_iter()
        .chain(primaries)
        .map(|a| a.node_id.clone())
        .collect();

    let mut warnings = Vec::new();
    let mut blockers = Vec::new();
    if !consensus.has_active_quorum() {
        blockers.push("controller quorum is not healthy".into());
    }
    if compare_semver(target_version, &current_min_version).is_lt() {
        blockers.push(format!(
            "target_version {target_version} is older than current_min_version {current_min_version}"
        ));
    }
    for grp in &groups {
        if grp.sub_quorum_fail_closed {
            blockers.push(format!(
                "replica group {} is sub-quorum fail-closed",
                grp.group_id
            ));
        }
    }
    for agent in &agents {
        if matches!(agent.node_state, NodeState::Fenced | NodeState::Degraded) {
            warnings.push(format!(
                "agent {} is currently {}",
                agent.node_id,
                agent.node_state.as_str()
            ));
        }
    }
    if has_group_without_spare_quorum(&agents, &groups) {
        warnings.push(
            "one or more groups have no spare replica above quorum during rolling drain".into(),
        );
    }

    Ok(UpgradePlanReport {
        target_version: target_version.to_owned(),
        can_proceed: blockers.is_empty(),
        current_min_version,
        feature_gate: gate,
        node_order,
        warnings,
        blockers,
    })
}

pub(crate) fn verify_and_activate_upgrade(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    target_version: &str,
) -> std::result::Result<UpgradeVerifyReport, ProposeError> {
    let _ = consensus.require_leader()?;
    let store = consensus.store();
    let mut gate = store.feature_gate();
    let agents = consensus.liveness().merge_agents(store.list_agents()?);
    let groups = store.list_replica_groups()?;

    let mut issues = Vec::new();
    if !consensus.has_active_quorum() {
        issues.push("controller quorum is not healthy".into());
    }

    let mut nodes_at_target = 0usize;
    let mut nodes_remaining = 0usize;
    for agent in &agents {
        if !matches!(agent.node_state, NodeState::Active | NodeState::Cordoned) {
            issues.push(format!(
                "agent {} is in state {} (expected active)",
                agent.node_id,
                agent.node_state.as_str()
            ));
        }
        let ver = agent
            .last_status
            .as_ref()
            .map(|s| s.version.as_str())
            .unwrap_or("");
        if ver.is_empty() || compare_semver(ver, target_version).is_lt() {
            nodes_remaining += 1;
            issues.push(format!(
                "agent {} version {:?} < target_version {}",
                agent.node_id, ver, target_version
            ));
        } else {
            nodes_at_target += 1;
        }
    }

    let healthy_ids: BTreeSet<_> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    for grp in &groups {
        let quorum = quorum_size(grp.members.len());
        let healthy = grp
            .members
            .iter()
            .filter(|id| healthy_ids.contains(id))
            .count();
        if grp.sub_quorum_fail_closed || healthy < quorum {
            issues.push(format!(
                "replica group {} violates quorum ({healthy}/{quorum})",
                grp.group_id
            ));
        }
    }

    let verified = issues.is_empty();
    if verified {
        if compare_semver(&gate.min_node_version, target_version).is_lt() {
            gate.min_node_version = target_version.to_owned();
        }
        gate.active_features = gate.supported_features.clone();
        let now_ms = unix_now_ms();
        let audit = AuditInput {
            timestamp_ms: now_ms,
            actor: peer.node_id.clone(),
            actor_role: peer.role,
            action: "upgrade_feature_gate_activate".into(),
            target: target_version.to_owned(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!(
                "min_node_version={} active_features={}",
                gate.min_node_version,
                gate.active_features.join(",")
            ),
        };
        let committed = consensus.propose(ControllerCommand::UpdateFeatureGate {
            gate: gate.clone(),
            audit,
        })?;
        let _ = committed.into_result()?;
    }

    Ok(UpgradeVerifyReport {
        target_version: target_version.to_owned(),
        verified,
        nodes_at_target,
        nodes_remaining,
        feature_gate: gate,
        issues,
    })
}

fn has_group_without_spare_quorum(agents: &[AgentRecord], groups: &[ReplicaGroupRecord]) -> bool {
    let healthy: BTreeSet<_> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    groups.iter().any(|g| {
        if g.members.len() <= 1 {
            return false;
        }
        let count = g.members.iter().filter(|id| healthy.contains(id)).count();
        count <= quorum_size(g.members.len())
    })
}

fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    match (parse_semver(a), parse_semver(b)) {
        (Some(pa), Some(pb)) => pa.cmp(&pb),
        _ => a.cmp(b),
    }
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}
