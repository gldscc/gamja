//! Failure-domain-aware Tier 1 Quorum and Tier 2 Erasure stripe placement planning.
//!
//! Guarantees strict host (`node`), `replica`, and physical `backing_devices` disjointness
//! across all selected members, with soft rack spreading and deterministic weighted rendezvous
//! ranking (`rank::score`) independent of input ordering.

use crate::{pool_id, rank, valid_id};
use contracts::replication::{
    ErasureScheme, MAX_REPLICAS_PER_GROUP, MAX_SEGMENT_BYTES, ReplicaGroupId, ReplicaId, SegmentId,
    StripeManifest, quorum_size,
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
};

/// Upper bound on candidate storage targets accepted by one replication placement call.
pub const MAX_REPLICATION_TARGETS: usize = 512;

/// Maximum JSON inventory size accepted by CLI replication planners (2 MiB).
pub const MAX_REPLICATION_INPUT_BYTES: usize = 2 * 1024 * 1024;

const MAX_BACKING_DEVICES_PER_TARGET: usize = 64;

const fn default_weight() -> u8 {
    1
}

/// Candidate storage replica participating in Tier 1 Quorum or Tier 2 Erasure placement.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaTarget {
    pub replica: ReplicaId,
    /// Backing Pool UUID (32 lowercase hex digits, nonzero).
    pub pool: String,
    /// Host/node failure-domain identifier (strictly disjoint across members).
    pub node: String,
    /// Optional rack/availability-zone failure domain (soft spread -> strict when enough racks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    /// Physical backing device identities (strictly disjoint across members when declared).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_devices: Vec<String>,
    pub capacity_bytes: u64,
    #[serde(default)]
    pub unavailable_bytes: u64,
    #[serde(default = "default_weight")]
    pub weight: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unhealthy: bool,
}

impl ReplicaTarget {
    pub fn free_bytes(&self) -> u64 {
        self.capacity_bytes.saturating_sub(self.unavailable_bytes)
    }

    pub fn validate(&self) -> Result<()> {
        self.replica.validate()?;
        pool_id(&self.pool)?;
        if !valid_id(&self.node)
            || self.rack.as_deref().is_some_and(|rack| !valid_id(rack))
            || self.backing_devices.len() > MAX_BACKING_DEVICES_PER_TARGET
            || self.backing_devices.iter().enumerate().any(|(idx, dev)| {
                !valid_id(dev) || self.backing_devices[..idx].iter().any(|prev| prev == dev)
            })
            || self.capacity_bytes == 0
            || self.unavailable_bytes > self.capacity_bytes
            || !(1..=rank::MAX_WEIGHT).contains(&self.weight)
        {
            return Err(Error::InvalidArgument(
                "invalid replication placement target",
            ));
        }
        Ok(())
    }
}

/// Planned Tier 1 Quorum group membership.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuorumPlan {
    pub group: ReplicaGroupId,
    pub primary: ReplicaId,
    pub quorum_size: usize,
    pub members: Vec<ReplicaTarget>,
}

/// One planned shard inside a Tier 2 erasure stripe.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlannedShard {
    pub shard_index: u8,
    pub target: ReplicaTarget,
}

/// Planned Tier 2 erasure stripe assignment (`0..scheme.total_shards()`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StripePlan {
    pub segment: SegmentId,
    pub scheme: ErasureScheme,
    pub shard_bytes: u64,
    pub placements: Vec<PlannedShard>,
}

/// JSON request payload for `plan_quorum_bytes` / `control-plane plan-quorum`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumPlanRequest {
    pub group: ReplicaGroupId,
    pub replica_count: usize,
    pub required_bytes: u64,
    pub targets: Vec<ReplicaTarget>,
}

/// JSON request payload for `plan_stripe_bytes` / `control-plane plan-stripe`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StripePlanRequest {
    pub segment: SegmentId,
    pub scheme: ErasureScheme,
    pub segment_bytes: u64,
    pub targets: Vec<ReplicaTarget>,
    #[serde(default)]
    pub exclude_replicas: BTreeSet<ReplicaId>,
}

/// Deterministically plan a Tier 1 Quorum group (`r >= 1`, `q = r / 2 + 1`).
///
/// Every selected member is strictly disjoint by `replica`, `node`, and `backing_devices`,
/// and prefers spreading across distinct racks when declared.
pub fn plan_quorum_group(
    group: ReplicaGroupId,
    replica_count: usize,
    required_bytes: u64,
    targets: &[ReplicaTarget],
) -> Result<QuorumPlan> {
    group.validate()?;
    if replica_count == 0 || replica_count > MAX_REPLICAS_PER_GROUP || required_bytes == 0 {
        return Err(Error::InvalidArgument(
            "invalid Tier 1 quorum replica count or capacity requirement",
        ));
    }
    validate_targets(targets)?;

    let key = quorum_key(group);
    let members = select_disjoint(
        key,
        replica_count,
        required_bytes,
        targets,
        &BTreeSet::new(),
        &mut BTreeSet::new(),
        &mut BTreeSet::new(),
        &mut BTreeMap::new(),
    )?;
    let primary = members[0].replica;
    Ok(QuorumPlan {
        group,
        primary,
        quorum_size: quorum_size(replica_count),
        members,
    })
}

/// Deterministically plan a Tier 2 erasure stripe (`RS(k, m)` or `LRC(k, l, r)`).
///
/// Every selected shard is strictly disjoint by `replica`, `node`, and `backing_devices`,
/// and prefers spreading across distinct racks when declared.
pub fn plan_erasure_stripe(
    segment: SegmentId,
    scheme: ErasureScheme,
    shard_bytes: u64,
    targets: &[ReplicaTarget],
    exclude_replicas: &BTreeSet<ReplicaId>,
) -> Result<StripePlan> {
    segment.validate()?;
    scheme.validate()?;
    if shard_bytes == 0 || shard_bytes > MAX_SEGMENT_BYTES {
        return Err(Error::InvalidArgument(
            "erasure stripe shard_bytes must be within 1..=MAX_SEGMENT_BYTES",
        ));
    }
    validate_targets(targets)?;

    let key = stripe_key(segment);
    let chosen = select_disjoint(
        key,
        scheme.total_shards(),
        shard_bytes,
        targets,
        exclude_replicas,
        &mut BTreeSet::new(),
        &mut BTreeSet::new(),
        &mut BTreeMap::new(),
    )?;
    let placements = chosen
        .into_iter()
        .enumerate()
        .map(|(idx, target)| PlannedShard {
            shard_index: idx as u8,
            target,
        })
        .collect();
    Ok(StripePlan {
        segment,
        scheme,
        shard_bytes,
        placements,
    })
}

/// Deterministically select replacement targets for `missing_indices` in an existing
/// [`StripeManifest`], preserving strict `replica`, `node`, and `backing_devices`
/// disjointness with all surviving shards in the stripe.
pub fn plan_shard_replacement(
    manifest: &StripeManifest,
    missing_indices: &[u8],
    targets: &[ReplicaTarget],
    exclude_replicas: &BTreeSet<ReplicaId>,
) -> Result<Vec<PlannedShard>> {
    manifest.validate()?;
    validate_targets(targets)?;
    if missing_indices.is_empty() {
        return Err(Error::InvalidArgument(
            "shard replacement requires at least one missing shard index",
        ));
    }
    let total = manifest.scheme.total_shards();
    let mut missing = BTreeSet::new();
    for &idx in missing_indices {
        if usize::from(idx) >= total || !missing.insert(idx) {
            return Err(Error::InvalidArgument(
                "invalid or duplicate missing shard index for replacement",
            ));
        }
    }

    let target_by_replica: BTreeMap<ReplicaId, &ReplicaTarget> =
        targets.iter().map(|t| (t.replica, t)).collect();

    let mut excluded = exclude_replicas.clone();
    let mut used_nodes = BTreeSet::<String>::new();
    let mut used_devices = BTreeSet::<String>::new();
    let mut used_racks = BTreeMap::<String, usize>::new();

    for placement in &manifest.shards {
        if missing.contains(&placement.shard_index) {
            continue;
        }
        excluded.insert(placement.replica);
        used_nodes.insert(placement.node.clone());
        if let Some(target) = target_by_replica.get(&placement.replica) {
            for dev in &target.backing_devices {
                used_devices.insert(dev.clone());
            }
            if let Some(rack) = &target.rack {
                *used_racks.entry(rack.clone()).or_default() += 1;
            }
        }
    }

    let key = replacement_key(manifest.segment, manifest.manifest_epoch);
    let chosen = select_disjoint(
        key,
        missing.len(),
        manifest.shard_bytes,
        targets,
        &excluded,
        &mut used_nodes,
        &mut used_devices,
        &mut used_racks,
    )?;

    Ok(missing
        .into_iter()
        .zip(chosen)
        .map(|(shard_index, target)| PlannedShard {
            shard_index,
            target,
        })
        .collect())
}

pub fn plan_quorum_bytes(bytes: &[u8]) -> Result<QuorumPlan> {
    if bytes.len() > MAX_REPLICATION_INPUT_BYTES {
        return Err(Error::InvalidArgument(
            "quorum placement inventory exceeds 2 MiB",
        ));
    }
    let request: QuorumPlanRequest = serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid quorum placement inventory JSON"))?;
    plan_quorum_group(
        request.group,
        request.replica_count,
        request.required_bytes,
        &request.targets,
    )
}

pub fn plan_quorum_file(path: &Path) -> Result<QuorumPlan> {
    plan_quorum_bytes(&read_bounded_file(path)?)
}

pub fn plan_quorum_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_quorum_file(path)?)
        .map_err(|error| Error::Backend(Box::new(error)))
}

pub fn plan_stripe_bytes(bytes: &[u8]) -> Result<StripePlan> {
    if bytes.len() > MAX_REPLICATION_INPUT_BYTES {
        return Err(Error::InvalidArgument(
            "stripe placement inventory exceeds 2 MiB",
        ));
    }
    let request: StripePlanRequest = serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid stripe placement inventory JSON"))?;
    let shard_bytes = request.scheme.shard_bytes_for(request.segment_bytes)?;
    plan_erasure_stripe(
        request.segment,
        request.scheme,
        shard_bytes,
        &request.targets,
        &request.exclude_replicas,
    )
}

pub fn plan_stripe_file(path: &Path) -> Result<StripePlan> {
    plan_stripe_bytes(&read_bounded_file(path)?)
}

pub fn plan_stripe_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_stripe_file(path)?)
        .map_err(|error| Error::Backend(Box::new(error)))
}

fn read_bounded_file(path: &Path) -> Result<Vec<u8>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take((MAX_REPLICATION_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn validate_targets(targets: &[ReplicaTarget]) -> Result<()> {
    if targets.is_empty() || targets.len() > MAX_REPLICATION_TARGETS {
        return Err(Error::InvalidArgument(
            "invalid replication target inventory bounds",
        ));
    }
    let mut seen_replicas = BTreeSet::new();
    let mut seen_pools = BTreeSet::new();
    for target in targets {
        target.validate()?;
        if !seen_replicas.insert(target.replica) || !seen_pools.insert(target.pool.as_str()) {
            return Err(Error::InvalidArgument(
                "duplicate replica or Pool in replication target inventory",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn select_disjoint(
    placement_key: ChunkId,
    count: usize,
    required_bytes: u64,
    targets: &[ReplicaTarget],
    exclude_replicas: &BTreeSet<ReplicaId>,
    used_nodes: &mut BTreeSet<String>,
    used_devices: &mut BTreeSet<String>,
    used_racks: &mut BTreeMap<String, usize>,
) -> Result<Vec<ReplicaTarget>> {
    // Score and sort all individually eligible candidates in a strict total order
    // independent of input order: highest weighted rendezvous score, tie-broken by ReplicaId.
    let mut ranked: Vec<(u64, &ReplicaTarget)> = targets
        .iter()
        .filter(|t| {
            !t.draining
                && !t.unhealthy
                && !exclude_replicas.contains(&t.replica)
                && t.free_bytes() >= required_bytes
        })
        .map(|t| (rank::score(placement_key, t.replica.0, t.weight), t))
        .collect();

    ranked.sort_unstable_by(|(sa, a), (sb, b)| sb.cmp(sa).then_with(|| b.replica.cmp(&a.replica)));

    let mut chosen = Vec::with_capacity(count);
    let mut chosen_replicas = BTreeSet::new();

    for _ in 0..count {
        // Hard invariant: strictly disjoint replica, node, and backing_devices.
        // Soft preference: pick the least-populated rack, breaking ties by rendezvous rank.
        let mut best_pos: Option<(usize, usize)> = None; // (rack_load, ranked_index)
        for (idx, (_, candidate)) in ranked.iter().enumerate() {
            if chosen_replicas.contains(&candidate.replica)
                || used_nodes.contains(candidate.node.as_str())
                || candidate
                    .backing_devices
                    .iter()
                    .any(|dev| used_devices.contains(dev.as_str()))
            {
                continue;
            }
            let rack_load = candidate
                .rack
                .as_deref()
                .map_or(0, |rack| used_racks.get(rack).copied().unwrap_or(0));
            let better = match best_pos {
                None => true,
                Some((best_load, _)) => rack_load < best_load,
            };
            if better {
                best_pos = Some((rack_load, idx));
                if rack_load == 0 {
                    // `ranked` is already sorted descending by (score, replica); first load-0
                    // feasible candidate is optimal.
                    break;
                }
            }
        }

        let Some((_, idx)) = best_pos else {
            return Err(Error::ResourceExhausted(format!(
                "insufficient disjoint failure domains to place {count} replication members (placed {})",
                chosen.len()
            )));
        };

        let (_, selected) = ranked[idx];
        chosen_replicas.insert(selected.replica);
        used_nodes.insert(selected.node.clone());
        for dev in &selected.backing_devices {
            used_devices.insert(dev.clone());
        }
        if let Some(rack) = &selected.rack {
            *used_racks.entry(rack.clone()).or_default() += 1;
        }
        chosen.push(selected.clone());
    }

    Ok(chosen)
}

fn quorum_key(group: ReplicaGroupId) -> ChunkId {
    let mut input = [0u8; 35];
    input[..19].copy_from_slice(b"gamja/repl/tier1/v1");
    input[19..].copy_from_slice(&group.0);
    ChunkId::from_bytes(&input)
}

fn stripe_key(segment: SegmentId) -> ChunkId {
    let mut input = [0u8; 35];
    input[..19].copy_from_slice(b"gamja/repl/tier2/v1");
    input[19..].copy_from_slice(&segment.0);
    ChunkId::from_bytes(&input)
}

fn replacement_key(segment: SegmentId, manifest_epoch: u64) -> ChunkId {
    let mut input = [0u8; 43];
    input[..19].copy_from_slice(b"gamja/repl/heal1/v1");
    input[19..35].copy_from_slice(&segment.0);
    input[35..].copy_from_slice(&manifest_epoch.to_be_bytes());
    ChunkId::from_bytes(&input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::replication::{ShardDigest, ShardPlacement, StripeState};

    fn replica(n: u8) -> ReplicaId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaId(b)
    }

    fn group(n: u8) -> ReplicaGroupId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaGroupId(b)
    }

    fn segment(n: u8) -> SegmentId {
        let mut b = [0u8; 16];
        b[15] = n;
        SegmentId(b)
    }

    fn target(id: u8, node: &str, rack: Option<&str>, devices: &[&str]) -> ReplicaTarget {
        ReplicaTarget {
            replica: replica(id),
            pool: format!("{id:032x}"),
            node: node.to_owned(),
            rack: rack.map(str::to_owned),
            backing_devices: devices.iter().map(|s| (*s).to_owned()).collect(),
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            draining: false,
            unhealthy: false,
        }
    }

    #[test]
    fn quorum_placement_enforces_strict_node_and_device_disjointness_and_order_independence()
    -> Result<()> {
        let targets = vec![
            target(1, "node-a", Some("rack-1"), &["nvme-1"]),
            target(2, "node-a", Some("rack-1"), &["nvme-2"]), // same node as 1
            target(3, "node-b", Some("rack-2"), &["shared-san"]),
            target(4, "node-c", Some("rack-3"), &["shared-san"]), // shares backing device with 3!
            target(5, "node-d", Some("rack-3"), &["nvme-5"]),
        ];
        let plan = plan_quorum_group(group(7), 3, 1 << 30, &targets)?;
        assert_eq!(plan.quorum_size, 2);
        assert_eq!(plan.members.len(), 3);
        assert_eq!(plan.primary, plan.members[0].replica);

        let nodes: BTreeSet<_> = plan.members.iter().map(|m| m.node.as_str()).collect();
        let devices: Vec<_> = plan
            .members
            .iter()
            .flat_map(|m| m.backing_devices.iter().map(String::as_str))
            .collect();
        let unique_devices: BTreeSet<_> = devices.iter().copied().collect();
        assert_eq!(nodes.len(), 3);
        assert_eq!(devices.len(), unique_devices.len());

        // Order independence: reversing input yields identical plan.
        let mut reversed = targets.clone();
        reversed.reverse();
        assert_eq!(plan_quorum_group(group(7), 3, 1 << 30, &reversed)?, plan);

        // Removing node-d leaves only 2 disjoint device sets (node-a + one of {node-b, node-c}) -> fail closed!
        let insufficient = targets[..4].to_vec();
        assert!(matches!(
            plan_quorum_group(group(7), 3, 1 << 30, &insufficient),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    }

    #[test]
    fn stripe_placement_spreads_across_racks_and_excludes_unhealthy_and_draining() -> Result<()> {
        let mut targets = Vec::new();
        for i in 1..=18u8 {
            let rack = format!("rack-{}", (i - 1) % 4);
            let mut t = target(i, &format!("node-{i}"), Some(&rack), &[&format!("dev-{i}")]);
            if i == 17 {
                t.unhealthy = true;
            }
            if i == 18 {
                t.draining = true;
            }
            targets.push(t);
        }

        let plan = plan_erasure_stripe(
            segment(42),
            ErasureScheme::LRC_12_2_2,
            4 << 20,
            &targets,
            &BTreeSet::new(),
        )?;
        assert_eq!(plan.placements.len(), 16);
        assert!(
            plan.placements
                .iter()
                .all(|p| p.target.replica != replica(17) && p.target.replica != replica(18))
        );

        let mut rack_counts = BTreeMap::<&str, usize>::new();
        let mut nodes = BTreeSet::new();
        for (idx, p) in plan.placements.iter().enumerate() {
            assert_eq!(usize::from(p.shard_index), idx);
            assert!(nodes.insert(p.target.node.as_str()));
            *rack_counts
                .entry(p.target.rack.as_deref().unwrap())
                .or_default() += 1;
        }
        // 16 shards across 4 racks -> balanced 4 per rack!
        assert_eq!(rack_counts.len(), 4);
        assert!(rack_counts.values().all(|&c| c == 4));
        Ok(())
    }

    #[test]
    fn shard_replacement_preserves_surviving_node_and_device_disjointness() -> Result<()> {
        let mut targets = vec![
            target(1, "node-a", Some("rack-1"), &["dev-a"]),
            target(2, "node-b", Some("rack-2"), &["dev-b"]),
            target(3, "node-c", Some("rack-3"), &["dev-c"]),
            target(4, "node-a", Some("rack-1"), &["dev-a2"]), // collides on node-a with surviving shard 0
            target(5, "node-e", Some("rack-4"), &["dev-b"]), // collides on dev-b with surviving shard 1
            target(6, "node-f", Some("rack-4"), &["dev-f"]), // only fully disjoint healthy replacement
        ];
        targets[2].unhealthy = true; // node-c is down

        let d = ShardDigest::from_bytes(b"data");
        let manifest = StripeManifest {
            version: StripeManifest::VERSION,
            segment: segment(11),
            group: group(1),
            manifest_epoch: 1,
            scheme: ErasureScheme::RS_2_1,
            segment_bytes: 8192,
            shard_bytes: 4096,
            segment_digest: d,
            shards: vec![
                ShardPlacement {
                    shard_index: 0,
                    replica: replica(1),
                    node: "node-a".into(),
                    digest: d,
                },
                ShardPlacement {
                    shard_index: 1,
                    replica: replica(2),
                    node: "node-b".into(),
                    digest: d,
                },
                ShardPlacement {
                    shard_index: 2,
                    replica: replica(3),
                    node: "node-c".into(),
                    digest: d,
                },
            ],
            state: StripeState::Sealed,
            hot_local_released: true,
        };

        let replacements = plan_shard_replacement(&manifest, &[2], &targets, &BTreeSet::new())?;
        assert_eq!(replacements.len(), 1);
        assert_eq!(replacements[0].shard_index, 2);
        assert_eq!(replacements[0].target.replica, replica(6));
        assert_eq!(replacements[0].target.node, "node-f");

        // Remove node-f -> fails closed instead of violating node-a or dev-b disjointness!
        targets.pop();
        assert!(matches!(
            plan_shard_replacement(&manifest, &[2], &targets, &BTreeSet::new()),
            Err(Error::ResourceExhausted(_))
        ));

        // JSON entrypoints roundtrip quorum and stripe plans cleanly.
        let json_targets = vec![
            target(1, "node-a", Some("rack-1"), &["d1"]),
            target(2, "node-b", Some("rack-2"), &["d2"]),
            target(3, "node-c", Some("rack-3"), &["d3"]),
        ];
        let quorum_plan = plan_quorum_bytes(
            &serde_json::to_vec(&QuorumPlanRequest {
                group: group(1),
                replica_count: 3,
                required_bytes: 1024,
                targets: json_targets.clone(),
            })
            .unwrap(),
        )?;
        assert_eq!((quorum_plan.members.len(), quorum_plan.quorum_size), (3, 2));
        let stripe_plan = plan_stripe_bytes(
            &serde_json::to_vec(&StripePlanRequest {
                segment: segment(2),
                scheme: ErasureScheme::RS_2_1,
                segment_bytes: 64 << 20,
                targets: json_targets,
                exclude_replicas: BTreeSet::new(),
            })
            .unwrap(),
        )?;
        assert_eq!(
            (stripe_plan.placements.len(), stripe_plan.shard_bytes),
            (3, 32 << 20)
        );
        Ok(())
    }
}
