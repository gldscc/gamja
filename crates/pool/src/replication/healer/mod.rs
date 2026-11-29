//! Tier 2 goal-state self-healing reconciler with 3 explicit safety brakes:
//!
//! 1. **Max Down-Node Ratio Circuit Breaker** (`max_unhealthy_node_bps`): aborts the sweep
//!    immediately before any repair traffic if cluster unhealthy node ratio exceeds the limit.
//! 2. **Grace Window** (`grace_window_secs`): suppresses replacement of unreachable/missing
//!    shards until the window elapses, while healing confirmed online BLAKE3 bit-rot IMMEDIATELY.
//! 3. **Repair Bandwidth Throttle** (`max_repair_bytes_per_sec`): token-bucket byte ceiling
//!    preserving foreground p99 latency isolation.

mod probe;

use super::{
    ErasureReader, ManifestStore, OrphanReason, PendingShardDelete, ReplState,
    reader::is_recoverable,
};
use contracts::replication::{
    BrakeReason, ReconcilePolicy, ReconcileReport, ReplicaId, SegmentId, ShardKey, ShardMeta,
    ShardPlacement, ShardStore, StripeHealth, StripeManifest, StripeState,
};
use model::{Error, Result};
use placement::{ClusterMap, PlacementPolicy, replication::ReplicaTarget};
use probe::{
    HealBuffer, can_spend_tokens, count_cluster_nodes, probe_stripe, refill_tokens, spend_tokens,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use volume::Store;

const MAX_TRACKED_UNHEALTHY: usize = 4096;
const MAX_IN_MEMORY_HEAL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ORPHAN_DELETE_GRACE_MS: u64 = 86_400_000;

/// Default grace window before deleting relocated obsolete shards (`5 minutes = 300_000 ms`).
pub const DEFAULT_ORPHAN_DELETE_GRACE_MS: u64 = 300_000;

/// Injectable monotonic millisecond clock enabling deterministic grace-window and
/// token-bucket tests without wall-clock sleeps.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Production monotonic clock anchored to Unix epoch milliseconds at startup.
///
/// Advances strictly monotonically via [`Instant::elapsed`] (immune to NTP backward steps)
/// while remaining comparable to persisted `PendingShardDelete` timestamps and local shard
/// file modification times across process restarts.
pub struct SystemClock {
    base_unix_ms: u64,
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        let base_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        Self {
            base_unix_ms,
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.base_unix_ms.saturating_add(elapsed)
    }
}

/// Current cluster placement inventory and reachable [`ShardStore`] endpoints for a sweep.
#[derive(Clone)]
pub struct ClusterSnapshot {
    pub targets: Vec<ReplicaTarget>,
    pub stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
}

pub(super) struct HealerState {
    first_unhealthy_seen: BTreeMap<ShardKey, u64>,
    pub(super) tokens_bytes: u64,
    pub(super) last_refill_ms: u64,
    scan_cursor: Option<SegmentId>,
    last_report: Option<ReconcileReport>,
}

/// Bounded Tier 2 self-healing reconciler enforcing all 3 operational safety brakes.
pub struct SelfHealer {
    store: Arc<Store>,
    policy: ReconcilePolicy,
    clock: Arc<dyn Clock>,
    orphan_delete_grace_ms: u64,
    state: Mutex<HealerState>,
}

impl SelfHealer {
    pub fn new(store: Arc<Store>, policy: ReconcilePolicy, clock: Arc<dyn Clock>) -> Result<Self> {
        policy.validate()?;
        let now_ms = clock.now_ms();
        Ok(Self {
            store,
            policy: policy.clone(),
            clock,
            orphan_delete_grace_ms: DEFAULT_ORPHAN_DELETE_GRACE_MS,
            state: Mutex::new(HealerState {
                first_unhealthy_seen: BTreeMap::new(),
                tokens_bytes: policy.max_repair_bytes_per_sec,
                last_refill_ms: now_ms,
                scan_cursor: None,
                last_report: None,
            }),
        })
    }

    pub fn with_system_clock(store: Arc<Store>, policy: ReconcilePolicy) -> Result<Self> {
        Self::new(store, policy, Arc::new(SystemClock::new()))
    }

    /// Configure the grace window (in milliseconds) before relocated obsolete shards become
    /// eligible for remote `DeleteShard` execution (default: `300_000 ms` = 5 minutes).
    pub fn with_orphan_delete_grace_ms(mut self, grace_ms: u64) -> Result<Self> {
        if grace_ms > MAX_ORPHAN_DELETE_GRACE_MS {
            return Err(Error::InvalidArgument(
                "orphan shard delete grace window exceeds 24 hours",
            ));
        }
        self.orphan_delete_grace_ms = grace_ms;
        Ok(self)
    }

    pub fn orphan_delete_grace_ms(&self) -> u64 {
        self.orphan_delete_grace_ms
    }

    pub fn policy(&self) -> &ReconcilePolicy {
        &self.policy
    }

    pub fn last_report(&self) -> Option<ReconcileReport> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_report
            .clone()
    }

    /// Inspect one stripe's current shard health without modifying any state.
    pub fn inspect_stripe_health(
        &self,
        manifest: &StripeManifest,
        cluster: &ClusterSnapshot,
    ) -> Result<StripeHealth> {
        manifest.validate()?;
        let probe = probe_stripe(manifest, cluster, self.policy.verify_checksums_on_scrub);
        if probe.corrupt_online.is_empty() && probe.missing_or_unreachable.is_empty() {
            return Ok(StripeHealth::Healthy);
        }
        let recoverable = is_recoverable(manifest.scheme, &probe.present)?;
        if recoverable {
            Ok(StripeHealth::Degraded {
                missing_shards: probe.missing_or_unreachable,
                corrupt_shards: probe.corrupt_online,
                recoverable: true,
            })
        } else {
            Ok(StripeHealth::Unrecoverable {
                missing_shards: probe.missing_or_unreachable,
                corrupt_shards: probe.corrupt_online,
            })
        }
    }

    /// Execute one bounded self-healing sweep tick against `manifests` and `cluster`.
    pub fn sweep(
        &self,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
    ) -> Result<ReconcileReport> {
        let mut report = ReconcileReport::default();

        // -----------------------------------------------------------------
        // Safety Brake #1: Max Down-Node Ratio Circuit Breaker
        // Evaluated BEFORE any shard reads or repair traffic!
        // -----------------------------------------------------------------
        let (unhealthy_nodes, total_nodes) = count_cluster_nodes(&cluster.targets);
        if self
            .policy
            .exceeds_unhealthy_ratio(unhealthy_nodes, total_nodes)
        {
            report.brake_triggered = Some(BrakeReason::ClusterUnhealthyRatioExceeded {
                unhealthy_nodes,
                total_nodes,
                limit_bps: self.policy.max_unhealthy_node_bps,
            });
            self.record_last_report(&report);
            return Ok(report);
        }

        let now_ms = self.clock.now_ms();
        let scan_after = {
            let mut state = self.state.lock().map_err(|_| poisoned())?;
            refill_tokens(&mut state, now_ms, self.policy.max_repair_bytes_per_sec);
            state.scan_cursor
        };

        let mut batch = manifests.list_manifests(scan_after, self.policy.max_stripes_per_sweep)?;
        if batch.is_empty() && scan_after.is_some() {
            batch = manifests.list_manifests(None, self.policy.max_stripes_per_sweep)?;
        }
        let next_cursor = if batch.len() < self.policy.max_stripes_per_sweep {
            None
        } else {
            batch.last().map(|m| m.segment)
        };
        {
            let mut state = self.state.lock().map_err(|_| poisoned())?;
            state.scan_cursor = next_cursor;
        }

        let target_by_replica: BTreeMap<ReplicaId, &ReplicaTarget> =
            cluster.targets.iter().map(|t| (t.replica, t)).collect();
        let reader = ErasureReader::borrowed(self.store.clone(), &cluster.stores);
        let mut cluster_map: Option<ClusterMap> = None;
        let placement_policy = PlacementPolicy::default();

        for manifest in batch {
            if manifest.state == StripeState::Retired {
                continue;
            }
            report.stripes_scanned += 1;

            let probe = probe_stripe(&manifest, cluster, self.policy.verify_checksums_on_scrub);

            // Clear grace-window tracking for all currently healthy shards.
            {
                let mut state = self.state.lock().map_err(|_| poisoned())?;
                for idx in 0..manifest.scheme.total_shards() {
                    if probe.present[idx] {
                        state.first_unhealthy_seen.remove(&ShardKey {
                            segment: manifest.segment,
                            shard_index: idx as u8,
                        });
                    }
                }
            }

            if probe.corrupt_online.is_empty() && probe.missing_or_unreachable.is_empty() {
                report.stripes_healthy += 1;
                continue;
            }

            if !is_recoverable(manifest.scheme, &probe.present)? {
                report.stripes_unrecoverable += 1;
                continue;
            }

            report.stripes_degraded += 1;

            // -----------------------------------------------------------------
            // Safety Brake #2: Grace Window (bypassed for confirmed online BLAKE3 bit-rot!)
            // -----------------------------------------------------------------
            let mut eligible_corrupt = probe.corrupt_online.clone();
            let mut eligible_missing = Vec::new();
            let mut grace_suppressed = false;
            {
                let mut state = self.state.lock().map_err(|_| poisoned())?;
                for &idx in &probe.missing_or_unreachable {
                    let key = ShardKey {
                        segment: manifest.segment,
                        shard_index: idx,
                    };
                    let first_seen = if let Some(&ts) = state.first_unhealthy_seen.get(&key) {
                        ts
                    } else {
                        if state.first_unhealthy_seen.len() < MAX_TRACKED_UNHEALTHY {
                            state.first_unhealthy_seen.insert(key, now_ms);
                        }
                        now_ms
                    };
                    let elapsed_secs = now_ms.saturating_sub(first_seen) / 1000;
                    if elapsed_secs >= self.policy.grace_window_secs {
                        eligible_missing.push(idx);
                    } else {
                        grace_suppressed = true;
                    }
                }
            }

            if eligible_corrupt.is_empty() && eligible_missing.is_empty() {
                if grace_suppressed && report.brake_triggered.is_none() {
                    report.brake_triggered = Some(BrakeReason::GraceWindowPending);
                }
                continue;
            }

            // -----------------------------------------------------------------
            // Safety Brake #3: Repair Bandwidth Token Bucket
            // -----------------------------------------------------------------
            let total_eligible = eligible_corrupt.len() + eligible_missing.len();
            let needed_bytes = (total_eligible as u64).saturating_mul(manifest.shard_bytes);
            let allowed = {
                let state = self.state.lock().map_err(|_| poisoned())?;
                can_spend_tokens(
                    state.tokens_bytes,
                    needed_bytes,
                    self.policy.max_repair_bytes_per_sec,
                )
            };
            if !allowed {
                report.brake_triggered = Some(BrakeReason::BandwidthBudgetExhausted);
                break;
            }

            // Decide destinations for corrupt (prefer in-place on online healthy target) vs missing.
            let mut assignments = Vec::<(u8, ReplicaId, String, bool)>::new();
            let mut need_relocation = Vec::<u8>::new();

            for idx in eligible_corrupt.drain(..) {
                let placement = &manifest.shards[usize::from(idx)];
                let online_healthy = target_by_replica
                    .get(&placement.replica)
                    .is_some_and(|t| !t.unhealthy && !t.draining)
                    && cluster.stores.contains_key(&placement.replica);
                if online_healthy {
                    assignments.push((idx, placement.replica, placement.node.clone(), true));
                } else {
                    need_relocation.push(idx);
                }
            }
            need_relocation.extend_from_slice(&eligible_missing);

            if !need_relocation.is_empty() {
                let mut exclude = BTreeSet::new();
                for &idx in &need_relocation {
                    exclude.insert(manifest.shards[usize::from(idx)].replica);
                }
                let cached_map = get_or_build_cluster_map(&mut cluster_map, &cluster.targets)?;
                match cached_map.plan_replacement(
                    &manifest,
                    &need_relocation,
                    &placement_policy,
                    &exclude,
                ) {
                    Ok(planned) => {
                        let mut missing_client = false;
                        for p in &planned {
                            if !cluster.stores.contains_key(&p.target.replica) {
                                missing_client = true;
                                break;
                            }
                        }
                        if missing_client {
                            if report.brake_triggered.is_none() {
                                report.brake_triggered =
                                    Some(BrakeReason::InsufficientHealthyTargets);
                            }
                            continue;
                        }
                        for p in planned {
                            let was_corrupt = probe.corrupt_online.contains(&p.shard_index);
                            assignments.push((
                                p.shard_index,
                                p.target.replica,
                                p.target.node,
                                was_corrupt,
                            ));
                        }
                    }
                    Err(Error::ResourceExhausted(_)) => {
                        // If zero disjoint spare nodes exist, allow in-place rebuild ONLY if every
                        // target is currently healthy, non-draining, and online (e.g. wiped disk on
                        // a minimal 3-node RS(2,1) cluster) — preserving strict node disjointness.
                        let all_online_inplace = need_relocation.iter().all(|&idx| {
                            let placement = &manifest.shards[usize::from(idx)];
                            target_by_replica
                                .get(&placement.replica)
                                .is_some_and(|t| !t.unhealthy && !t.draining)
                                && cluster.stores.contains_key(&placement.replica)
                                && probe.not_found_online.contains(&idx)
                        });
                        if all_online_inplace {
                            for idx in need_relocation {
                                let placement = &manifest.shards[usize::from(idx)];
                                let was_corrupt = probe.corrupt_online.contains(&idx);
                                assignments.push((
                                    idx,
                                    placement.replica,
                                    placement.node.clone(),
                                    was_corrupt,
                                ));
                            }
                        } else {
                            if report.brake_triggered.is_none() {
                                report.brake_triggered =
                                    Some(BrakeReason::InsufficientHealthyTargets);
                            }
                            continue;
                        }
                    }
                    Err(error) => return Err(error),
                }
            }

            if assignments.is_empty() {
                continue;
            }

            // Reconstruct, verify BLAKE3, push via PutShard, scrub via HeadShard(verify=true),
            // and atomically CAS-update the StripeManifest at `manifest_epoch + 1`.
            let next_epoch = manifest
                .manifest_epoch
                .checked_add(1)
                .ok_or_else(|| Error::Conflict("stripe manifest epoch exhausted".into()))?;
            let mut updated_manifest = manifest.clone();
            updated_manifest.manifest_epoch = next_epoch;
            updated_manifest.state = StripeState::Sealed;

            let excluded_bad: BTreeSet<u8> = probe
                .corrupt_online
                .iter()
                .chain(probe.missing_or_unreachable.iter())
                .copied()
                .collect();

            let mut repaired_shards = 0u64;
            let mut corrupt_healed = 0u64;
            let mut repaired_bytes = 0u64;
            let mut all_pushed = true;

            for (shard_idx, dst_replica, dst_node, was_corrupt) in &assignments {
                let Some(dst_store) = cluster.stores.get(dst_replica) else {
                    all_pushed = false;
                    break;
                };
                let mut buf = HealBuffer::new(&self.store, manifest.shard_bytes)?;
                if reader
                    .read_shard_repaired_excluding(&manifest, *shard_idx, &excluded_bad, &mut buf)
                    .is_err()
                {
                    all_pushed = false;
                    break;
                }
                let expected_digest = manifest.shards[usize::from(*shard_idx)].digest;
                let meta = ShardMeta {
                    key: ShardKey {
                        segment: manifest.segment,
                        shard_index: *shard_idx,
                    },
                    len: manifest.shard_bytes,
                    digest: expected_digest,
                    manifest_epoch: next_epoch,
                };
                let mut reader_view = buf.into_reader()?;
                if dst_store.put_shard(meta, &mut reader_view).is_err() {
                    all_pushed = false;
                    break;
                }
                // Confirm durability and BLAKE3 integrity on the destination before updating Tier 1.
                match dst_store.head_shard(meta.key, true) {
                    Ok(verified)
                        if verified.len == meta.len
                            && verified.digest == meta.digest
                            && verified.manifest_epoch == meta.manifest_epoch => {}
                    _ => {
                        all_pushed = false;
                        break;
                    }
                }
                updated_manifest.shards[usize::from(*shard_idx)] = ShardPlacement {
                    shard_index: *shard_idx,
                    replica: *dst_replica,
                    node: dst_node.clone(),
                    digest: expected_digest,
                };
                repaired_shards += 1;
                if *was_corrupt {
                    corrupt_healed += 1;
                }
                repaired_bytes = repaired_bytes.saturating_add(manifest.shard_bytes);
            }

            if !all_pushed || repaired_shards == 0 {
                continue;
            }

            updated_manifest.validate()?;
            manifests.commit_manifest(&updated_manifest, Some(manifest.manifest_epoch))?;

            // Durably record relocated obsolete `(ShardKey, old_replica)` copies into
            // `\x80repl/pending-shard-delete/v1/` with the configured grace window so
            // in-flight readers referencing prior manifest epochs complete cleanly.
            let enqueue_ms = self.clock.now_ms();
            let grace_until_ms = enqueue_ms.saturating_add(self.orphan_delete_grace_ms);
            let mut relocated = Vec::new();
            for (shard_idx, dst_replica, _, _) in &assignments {
                let old_replica = manifest.shards[usize::from(*shard_idx)].replica;
                if *dst_replica != old_replica {
                    relocated.push((
                        PendingShardDelete {
                            key: ShardKey {
                                segment: manifest.segment,
                                shard_index: *shard_idx,
                            },
                            target_replica: old_replica,
                            enqueued_at_ms: enqueue_ms,
                            grace_until_ms,
                            reason: OrphanReason::HealerRelocated,
                        },
                        manifest.shard_bytes,
                    ));
                }
            }
            if !relocated.is_empty() {
                ReplState::new(self.store.clone())
                    .enqueue_pending_shard_deletes_with_bytes(&relocated)?;
            }

            {
                let mut state = self.state.lock().map_err(|_| poisoned())?;
                spend_tokens(
                    &mut state,
                    repaired_bytes,
                    self.policy.max_repair_bytes_per_sec,
                );
                for (shard_idx, ..) in &assignments {
                    state.first_unhealthy_seen.remove(&ShardKey {
                        segment: manifest.segment,
                        shard_index: *shard_idx,
                    });
                }
            }

            report.stripes_repaired += 1;
            report.shards_repaired += repaired_shards;
            report.corrupt_shards_healed += corrupt_healed;
            report.bytes_repaired = report.bytes_repaired.saturating_add(repaired_bytes);
        }

        self.record_last_report(&report);
        Ok(report)
    }

    fn record_last_report(&self, report: &ReconcileReport) {
        if let Ok(mut state) = self.state.lock() {
            state.last_report = Some(report.clone());
        }
    }
}

fn get_or_build_cluster_map<'a>(
    cached: &'a mut Option<ClusterMap>,
    targets: &[ReplicaTarget],
) -> Result<&'a ClusterMap> {
    if cached.is_none() {
        *cached = Some(ClusterMap::build(1, targets.to_vec(), BTreeMap::new())?);
    }
    cached
        .as_ref()
        .ok_or_else(|| Error::OutcomeUnknown("cluster map cache missing after build".into()))
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("self-healer state mutex poisoned".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::replication::{ErasureScheme, ReplicaGroupId, ShardDigest};
    use placement::{
        MediaClass, TierRole, default_primary_affinity, replication::plan_shard_replacement,
    };

    fn id_replica(n: u8) -> ReplicaId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaId(b)
    }

    fn id_group(n: u8) -> ReplicaGroupId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaGroupId(b)
    }

    fn id_segment(n: u8) -> SegmentId {
        let mut b = [0u8; 16];
        b[15] = n;
        SegmentId(b)
    }

    fn make_target(idx: u8, rack: &str) -> ReplicaTarget {
        ReplicaTarget {
            replica: id_replica(idx),
            pool: format!("{idx:032x}"),
            node: format!("node-{idx:02}"),
            zone: None,
            rack: Some(rack.to_owned()),
            backing_devices: vec![format!("nvme-{idx:02}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: TierRole::default(),
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        }
    }

    fn make_manifest(seg: u8, targets: &[ReplicaTarget], epoch: u64) -> Result<StripeManifest> {
        let scheme = ErasureScheme::RS_2_1;
        let segment_bytes = 64 * 1024;
        let shard_bytes = scheme.shard_bytes_for(segment_bytes)?;
        let digest = ShardDigest::from_bytes(b"healer-test-shard");
        let shards = targets[..scheme.total_shards()]
            .iter()
            .enumerate()
            .map(|(idx, target)| ShardPlacement {
                shard_index: idx as u8,
                replica: target.replica,
                node: target.node.clone(),
                digest,
            })
            .collect();
        let manifest = StripeManifest {
            version: StripeManifest::VERSION,
            segment: id_segment(seg),
            group: id_group(1),
            manifest_epoch: epoch,
            scheme,
            segment_bytes,
            shard_bytes,
            segment_digest: ShardDigest::from_bytes(b"healer-test-segment"),
            shards,
            state: StripeState::Sealed,
            hot_local_released: false,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    #[test]
    fn lazy_cluster_map_reuses_tree_and_matches_plan_shard_replacement() -> Result<()> {
        let mut targets: Vec<ReplicaTarget> = (1..=6u8)
            .map(|idx| make_target(idx, &format!("rack-{idx}")))
            .collect();
        targets[0].unhealthy = true;

        let mut cached: Option<ClusterMap> = None;
        let policy = PlacementPolicy::default();

        let first_tree_ptr = {
            let map = get_or_build_cluster_map(&mut cached, &targets)?;
            Arc::clone(map.tree())
        };
        assert!(cached.is_some());

        for seg_idx in 1..=5u8 {
            let manifest = make_manifest(seg_idx, &targets, u64::from(seg_idx))?;
            let missing = [0u8];
            let mut exclude = BTreeSet::new();
            exclude.insert(manifest.shards[0].replica);

            let map = get_or_build_cluster_map(&mut cached, &targets)?;
            assert!(
                Arc::ptr_eq(map.tree(), &first_tree_ptr),
                "ClusterMap tree must be built once and reused across stripes"
            );

            let reused = map.plan_replacement(&manifest, &missing, &policy, &exclude)?;
            let direct = plan_shard_replacement(&manifest, &missing, &targets, &exclude)?;
            assert_eq!(reused, direct);
        }

        let mut empty_cache: Option<ClusterMap> = None;
        let err = get_or_build_cluster_map(&mut empty_cache, &[]);
        assert!(matches!(err, Err(Error::InvalidArgument(_))));
        assert!(empty_cache.is_none());
        Ok(())
    }
}
