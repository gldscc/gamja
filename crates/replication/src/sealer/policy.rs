use contracts::{
    events::{CloudEvent, EventSeverity},
    replication::{
        AutoSchemeResolution, ErasurePolicy, ErasureScheme, resolve_auto_erasure_scheme,
    },
};
use placement::replication::ReplicaTarget;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static SEAL_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Serialize)]
struct SchemeUpgradeBlockedPayload<'a> {
    healthy_nodes: usize,
    single_node_backing_devices: usize,
    single_node_disk_ec: bool,
    current_tier2_floor: Option<ErasureScheme>,
    reason: &'a str,
    next_upgrade_hint: &'a str,
}

#[derive(Serialize)]
struct SchemeUpgradedPayload<'a> {
    healthy_nodes: usize,
    single_node_backing_devices: usize,
    single_node_disk_ec: bool,
    previous_floor: Option<ErasureScheme>,
    new_scheme: ErasureScheme,
    tier1_replicas: usize,
    next_upgrade_hint: &'a str,
}

/// Result of resolving [`ErasurePolicy`] against current cluster targets, including any emitted
/// CloudEvents for scheme upgrades or fail-closed downgrade guard blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoSealDecision {
    pub resolution: AutoSchemeResolution,
    pub events: Vec<CloudEvent>,
}

/// Resolve Tier 1 replication factor and Tier 2 erasure scheme under [`ErasurePolicy`]
/// without manual tuning knobs, enforcing the fail-closed downgrade guard and emitting
/// canonical CloudEvents on tier upgrades or blocked downgrades.
pub(super) fn resolve_auto_seal_scheme(
    policy: ErasurePolicy,
    targets: &[ReplicaTarget],
    single_node_disk_ec: bool,
    current_tier2_floor: Option<ErasureScheme>,
) -> AutoSealDecision {
    let healthy_targets: Vec<&ReplicaTarget> = targets
        .iter()
        .filter(|t| !t.unhealthy && !t.draining)
        .collect();
    let healthy_nodes = healthy_targets
        .iter()
        .map(|t| t.node.as_str())
        .collect::<BTreeSet<_>>()
        .len();
    let single_node_backing_devices = if healthy_nodes == 1 && single_node_disk_ec {
        healthy_targets
            .iter()
            .flat_map(|t| t.backing_devices.iter().map(String::as_str))
            .collect::<BTreeSet<_>>()
            .len()
    } else {
        0
    };

    let resolution = resolve_auto_erasure_scheme(
        policy,
        healthy_nodes,
        single_node_backing_devices,
        single_node_disk_ec,
        current_tier2_floor,
    );

    let events = build_resolution_events(
        &resolution,
        healthy_nodes,
        single_node_backing_devices,
        single_node_disk_ec,
        current_tier2_floor,
    );

    AutoSealDecision { resolution, events }
}

fn build_resolution_events(
    resolution: &AutoSchemeResolution,
    healthy_nodes: usize,
    single_node_backing_devices: usize,
    single_node_disk_ec: bool,
    current_tier2_floor: Option<ErasureScheme>,
) -> Vec<CloudEvent> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    let mut events = Vec::new();
    if let Some(reason) = &resolution.upgrade_blocked_reason {
        let seq = SEAL_EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let payload = SchemeUpgradeBlockedPayload {
            healthy_nodes,
            single_node_backing_devices,
            single_node_disk_ec,
            current_tier2_floor,
            reason: reason.as_str(),
            next_upgrade_hint: resolution.next_upgrade_hint.as_str(),
        };
        events.push(CloudEvent::new(
            format!("sealer-{now_ms}-{seq}"),
            "gamja-pool/sealer",
            "placement.scheme_upgrade_blocked",
            now_ms,
            "tier2-erasure-policy",
            EventSeverity::Warning,
            serde_json::to_value(payload).unwrap_or(serde_json::Value::Null),
        ));
    } else if let Some(new_scheme) = resolution.tier2_scheme
        && Some(new_scheme) != current_tier2_floor
    {
        let seq = SEAL_EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let payload = SchemeUpgradedPayload {
            healthy_nodes,
            single_node_backing_devices,
            single_node_disk_ec: resolution.single_node_disk_ec,
            previous_floor: current_tier2_floor,
            new_scheme,
            tier1_replicas: resolution.tier1_replicas,
            next_upgrade_hint: resolution.next_upgrade_hint.as_str(),
        };
        events.push(CloudEvent::new(
            format!("sealer-{now_ms}-{seq}"),
            "gamja-pool/sealer",
            "placement.scheme_upgraded",
            now_ms,
            "tier2-erasure-policy",
            EventSeverity::Info,
            serde_json::to_value(payload).unwrap_or(serde_json::Value::Null),
        ));
    }
    events
}
