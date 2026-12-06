//! Tier 2 goal-state self-healing reconciler with 3 explicit safety brakes:
//!
//! 1. **Max Down-Node Ratio Circuit Breaker** (`max_unhealthy_node_bps`): aborts the sweep
//!    immediately before any repair traffic if cluster unhealthy node ratio exceeds the limit.
//! 2. **Grace Window** (`grace_window_secs`): suppresses replacement of unreachable/missing
//!    shards until the window elapses, while healing confirmed online BLAKE3 bit-rot IMMEDIATELY.
//! 3. **Repair Bandwidth Throttle** (`max_repair_bytes_per_sec`): token-bucket byte ceiling
//!    preserving foreground p99 latency isolation.

#[cfg(test)]
pub(crate) mod probe;
#[cfg(not(test))]
mod probe;
mod repair;
mod throttle;

use super::{
    ErasureReader, ManifestStore, OrphanShardGc, OrphanShardGcConfig, ReplState,
    reader::is_recoverable,
};
use arc_swap::ArcSwap;
use contracts::replication::{
    BrakeReason, ReconcilePolicy, ReconcileReport, ReplicaId, SegmentId, ShardKey, ShardStore,
    StripeHealth, StripeManifest, StripeState,
};
use model::{BandwidthBucket, Result};
use parking_lot::Mutex;
use placement::{PlacementPolicy, replication::ReplicaTarget};
use probe::{StripeProbe, count_cluster_nodes, probe_stripe};
use repair::{HealAssignment, PushedStripe, SweepContext, plan_assignments, reconstruct_and_push};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU32},
};
use volume::Store;

const MAX_TRACKED_UNHEALTHY: usize = 4096;
const MAX_IN_MEMORY_HEAL_BYTES: u64 = 2 * 1024 * 1024;

pub use model::time::{Clock, SystemClock};
pub use throttle::{REBALANCE_BYTES_PER_MBPS, RebalanceThrottle};

/// Current cluster placement inventory and reachable [`ShardStore`] endpoints for a sweep.
#[derive(Clone)]
pub struct ClusterSnapshot {
    pub targets: Vec<ReplicaTarget>,
    pub stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
}

#[derive(Clone, Copy, Debug)]
struct GraceObservation {
    first_seen_ms: u64,
    last_seen_ms: u64,
    epoch: u64,
}

pub(super) struct HealerState {
    first_unhealthy_seen: BTreeMap<ShardKey, GraceObservation>,
    sweep_epoch: u64,
    pass_clean_from_start: bool,
    bucket: BandwidthBucket,
    scan_cursor: Option<SegmentId>,
    last_report: Option<ReconcileReport>,
}

/// Bounded Tier 2 self-healing reconciler enforcing all 3 operational safety brakes.
pub struct SelfHealer {
    store: Arc<Store>,
    policy: ReconcilePolicy,
    clock: Arc<dyn Clock>,
    orphan_gc: Arc<OrphanShardGc>,
    placement_policy: Arc<ArcSwap<PlacementPolicy>>,
    rebalance_throttle: RebalanceThrottle,
    state: Mutex<HealerState>,
}

impl SelfHealer {
    pub fn new(store: Arc<Store>, policy: ReconcilePolicy, clock: Arc<dyn Clock>) -> Result<Self> {
        policy.validate()?;
        let bucket = BandwidthBucket::with_clock(
            policy.max_repair_bytes_per_sec,
            policy.max_repair_bytes_per_sec,
            Arc::clone(&clock),
        );
        let rebalance_throttle = RebalanceThrottle::uncapped(Arc::clone(&clock));
        let orphan_gc = Arc::new(OrphanShardGc::new(
            Arc::new(ReplState::new(Arc::clone(&store))),
            OrphanShardGcConfig::default(),
        )?);
        Ok(Self {
            store,
            policy,
            clock,
            orphan_gc,
            placement_policy: Arc::new(ArcSwap::from_pointee(PlacementPolicy::default())),
            rebalance_throttle,
            state: Mutex::new(HealerState {
                first_unhealthy_seen: BTreeMap::new(),
                sweep_epoch: 0,
                pass_clean_from_start: false,
                bucket,
                scan_cursor: None,
                last_report: None,
            }),
        })
    }

    pub fn with_system_clock(store: Arc<Store>, policy: ReconcilePolicy) -> Result<Self> {
        Self::new(store, policy, Arc::new(SystemClock))
    }

    /// Inject the canonical [`OrphanShardGc`] authority used to schedule relocated orphan deletes.
    pub fn with_orphan_gc(mut self, orphan_gc: Arc<OrphanShardGc>) -> Self {
        self.orphan_gc = orphan_gc;
        self
    }

    /// Configure the grace window (in milliseconds) on the owned [`OrphanShardGc`] instance.
    pub fn with_orphan_delete_grace_ms(mut self, grace_ms: u64) -> Result<Self> {
        let mut cfg = self.orphan_gc.config();
        cfg.grace_window_ms = grace_ms;
        self.orphan_gc = Arc::new(OrphanShardGc::new(Arc::clone(self.orphan_gc.state()), cfg)?);
        Ok(self)
    }

    /// Attach a live shared [`PlacementPolicy`] slot refreshed from Controller policy updates.
    pub fn with_placement_policy(mut self, policy: Arc<ArcSwap<PlacementPolicy>>) -> Self {
        self.placement_policy = policy;
        self
    }

    /// Load the current live [`PlacementPolicy`] snapshot.
    pub fn placement_policy(&self) -> Arc<PlacementPolicy> {
        self.placement_policy.load_full()
    }

    /// Attach a live dynamic rebalance throttle cap in MB/s (`0` = uncapped).
    pub fn with_rebalance_throttle(mut self, limit_mbps: Arc<AtomicU32>) -> Self {
        self.rebalance_throttle = RebalanceThrottle::new(limit_mbps, Arc::clone(&self.clock));
        self
    }

    pub fn orphan_delete_grace_ms(&self) -> u64 {
        self.orphan_gc.config().grace_window_ms
    }

    pub fn orphan_gc(&self) -> &Arc<OrphanShardGc> {
        &self.orphan_gc
    }

    pub fn policy(&self) -> &ReconcilePolicy {
        &self.policy
    }

    pub fn last_report(&self) -> Option<ReconcileReport> {
        self.state.lock().last_report.clone()
    }

    #[cfg(test)]
    pub(crate) fn tracked_grace_count(&self) -> usize {
        self.state.lock().first_unhealthy_seen.len()
    }

    #[cfg(test)]
    pub(crate) fn seed_stale_grace_entries_for_test(&self, count: usize, ts_ms: u64) {
        let mut state = self.state.lock();
        let epoch = state.sweep_epoch;
        for i in 0..count {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            state.first_unhealthy_seen.insert(
                ShardKey {
                    segment: SegmentId(raw),
                    shard_index: 0,
                },
                GraceObservation {
                    first_seen_ms: ts_ms,
                    last_seen_ms: ts_ms,
                    epoch,
                },
            );
        }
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

        // Safety Brake #1: Max Down-Node Ratio Circuit Breaker (before any shard reads).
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
        let (batch, pass_completed_epoch) = self.fetch_next_manifest_batch(manifests)?;
        let mut ctx = SweepContext {
            cluster,
            target_by_replica: cluster.targets.iter().map(|t| (t.replica, t)).collect(),
            reader: ErasureReader::borrowed(self.store.clone(), &cluster.stores),
            cluster_map: None,
            placement_policy: self.placement_policy.load_full(),
            now_ms,
        };

        for manifest in batch {
            if manifest.state == StripeState::Retired {
                self.clear_segment_grace_windows(manifest.segment);
                continue;
            }
            if self.reconcile_stripe(&mut ctx, manifests, manifest, &mut report)? {
                break;
            }
        }
        if let Some(completed_epoch) = pass_completed_epoch {
            self.prune_unseen_grace_windows(completed_epoch);
        }

        self.record_last_report(&report);
        Ok(report)
    }

    fn fetch_next_manifest_batch(
        &self,
        manifests: &dyn ManifestStore,
    ) -> Result<(Vec<StripeManifest>, Option<u64>)> {
        let (scan_after, mut sweep_epoch, mut pass_clean_from_start) = {
            let mut state = self.state.lock();
            state.bucket.refill();
            self.rebalance_throttle.refill();
            if state.scan_cursor.is_none() {
                state.sweep_epoch = state.sweep_epoch.saturating_add(1);
                state.pass_clean_from_start = true;
            }
            (
                state.scan_cursor,
                state.sweep_epoch,
                state.pass_clean_from_start,
            )
        };

        let mut batch = manifests.list_manifests(scan_after, self.policy.max_stripes_per_sweep)?;
        if batch.is_empty() && scan_after.is_some() {
            sweep_epoch = sweep_epoch.saturating_add(1);
            pass_clean_from_start = true;
            self.state.lock().sweep_epoch = sweep_epoch;
            batch = manifests.list_manifests(None, self.policy.max_stripes_per_sweep)?;
        }
        let next_cursor = if batch.len() < self.policy.max_stripes_per_sweep {
            None
        } else {
            batch.last().map(|m| m.segment)
        };
        let mut state = self.state.lock();
        state.scan_cursor = next_cursor;
        state.pass_clean_from_start = pass_clean_from_start && next_cursor.is_some();
        let completed_epoch =
            (next_cursor.is_none() && pass_clean_from_start).then_some(sweep_epoch);
        Ok((batch, completed_epoch))
    }

    fn reconcile_stripe(
        &self,
        ctx: &mut SweepContext<'_>,
        manifests: &dyn ManifestStore,
        manifest: StripeManifest,
        report: &mut ReconcileReport,
    ) -> Result<bool> {
        report.stripes_scanned += 1;
        let probe = probe_stripe(
            &manifest,
            ctx.cluster,
            self.policy.verify_checksums_on_scrub,
        );
        self.clear_healthy_grace_windows(&manifest, &probe)?;

        if probe.corrupt_online.is_empty() && probe.missing_or_unreachable.is_empty() {
            report.stripes_healthy += 1;
            return Ok(false);
        }
        if !is_recoverable(manifest.scheme, &probe.present)? {
            report.stripes_unrecoverable += 1;
            return Ok(false);
        }
        report.stripes_degraded += 1;

        // Safety Brake #2: Grace Window (bypassed for confirmed online BLAKE3 bit-rot).
        let (eligible_missing, grace_suppressed) =
            self.filter_grace_window(&manifest, &probe.missing_or_unreachable, ctx.now_ms)?;
        if probe.corrupt_online.is_empty() && eligible_missing.is_empty() {
            if grace_suppressed && report.brake_triggered.is_none() {
                report.brake_triggered = Some(BrakeReason::GraceWindowPending);
            }
            return Ok(false);
        }

        // Safety Brake #3: Repair Bandwidth Token Bucket.
        let total_eligible = probe.corrupt_online.len() + eligible_missing.len();
        let needed_bytes = (total_eligible as u64).saturating_mul(manifest.shard_bytes);
        if !self.has_bandwidth_budget(needed_bytes)? {
            report.brake_triggered = Some(BrakeReason::BandwidthBudgetExhausted);
            return Ok(true);
        }

        let assignments = match plan_assignments(ctx, &manifest, &probe, &eligible_missing)? {
            Ok(plan) => plan,
            Err(brake) => {
                if report.brake_triggered.is_none() {
                    report.brake_triggered = Some(brake);
                }
                return Ok(false);
            }
        };
        if assignments.is_empty() {
            return Ok(false);
        }

        let Some(pushed) = reconstruct_and_push(&self.store, ctx, &manifest, &probe, &assignments)?
        else {
            return Ok(false);
        };
        let repaired_shards = pushed.repaired_shards;
        let corrupt_healed = pushed.corrupt_healed;
        let repaired_bytes = pushed.repaired_bytes;

        self.commit_repaired_stripe(manifests, &manifest, &assignments, pushed)?;
        report.stripes_repaired += 1;
        report.shards_repaired += repaired_shards;
        report.corrupt_shards_healed += corrupt_healed;
        report.bytes_repaired = report.bytes_repaired.saturating_add(repaired_bytes);
        Ok(false)
    }

    fn clear_segment_grace_windows(&self, segment: SegmentId) {
        self.state
            .lock()
            .first_unhealthy_seen
            .retain(|key, _| key.segment != segment);
    }

    fn prune_unseen_grace_windows(&self, completed_epoch: u64) {
        self.state
            .lock()
            .first_unhealthy_seen
            .retain(|_, obs| obs.epoch >= completed_epoch);
    }

    fn clear_healthy_grace_windows(
        &self,
        manifest: &StripeManifest,
        probe: &StripeProbe,
    ) -> Result<()> {
        let mut state = self.state.lock();
        for idx in 0..manifest.scheme.total_shards() {
            if probe.present[idx] {
                state.first_unhealthy_seen.remove(&ShardKey {
                    segment: manifest.segment,
                    shard_index: idx as u8,
                });
            }
        }
        Ok(())
    }

    fn filter_grace_window(
        &self,
        manifest: &StripeManifest,
        missing_or_unreachable: &[u8],
        now_ms: u64,
    ) -> Result<(Vec<u8>, bool)> {
        let mut eligible_missing = Vec::new();
        let mut grace_suppressed = false;
        let mut state = self.state.lock();
        let epoch = state.sweep_epoch;
        for &idx in missing_or_unreachable {
            let key = ShardKey {
                segment: manifest.segment,
                shard_index: idx,
            };
            let first_seen = if let Some(obs) = state.first_unhealthy_seen.get_mut(&key) {
                obs.last_seen_ms = now_ms;
                obs.epoch = epoch;
                obs.first_seen_ms
            } else {
                if state.first_unhealthy_seen.len() >= MAX_TRACKED_UNHEALTHY {
                    state
                        .first_unhealthy_seen
                        .retain(|_, obs| obs.epoch >= epoch);
                }
                if state.first_unhealthy_seen.len() >= MAX_TRACKED_UNHEALTHY
                    && let Some(evict_key) = state
                        .first_unhealthy_seen
                        .iter()
                        .min_by_key(|(_, obs)| (obs.epoch, obs.last_seen_ms, obs.first_seen_ms))
                        .map(|(k, _)| *k)
                {
                    state.first_unhealthy_seen.remove(&evict_key);
                }
                state.first_unhealthy_seen.insert(
                    key,
                    GraceObservation {
                        first_seen_ms: now_ms,
                        last_seen_ms: now_ms,
                        epoch,
                    },
                );
                now_ms
            };
            let elapsed_secs = now_ms.saturating_sub(first_seen) / 1000;
            if elapsed_secs >= self.policy.grace_window_secs {
                eligible_missing.push(idx);
            } else {
                grace_suppressed = true;
            }
        }
        Ok((eligible_missing, grace_suppressed))
    }

    fn has_bandwidth_budget(&self, needed_bytes: u64) -> Result<bool> {
        Ok(self.state.lock().bucket.can_spend(needed_bytes)
            && self.rebalance_throttle.can_spend(needed_bytes))
    }

    fn commit_repaired_stripe(
        &self,
        manifests: &dyn ManifestStore,
        old_manifest: &StripeManifest,
        assignments: &[HealAssignment],
        pushed: PushedStripe,
    ) -> Result<()> {
        pushed.updated_manifest.validate()?;
        manifests.commit_manifest(&pushed.updated_manifest, Some(old_manifest.manifest_epoch))?;

        let relocated: Vec<(u8, ReplicaId)> = assignments
            .iter()
            .map(|a| (a.shard_idx, a.replica))
            .collect();
        self.orphan_gc
            .enqueue_relocated_shards(old_manifest, &relocated, self.clock.now_ms())?;

        let mut state = self.state.lock();
        state.bucket.spend(pushed.repaired_bytes);
        self.rebalance_throttle.spend(pushed.repaired_bytes);
        for assignment in assignments {
            state.first_unhealthy_seen.remove(&ShardKey {
                segment: old_manifest.segment,
                shard_index: assignment.shard_idx,
            });
        }
        Ok(())
    }

    fn record_last_report(&self, report: &ReconcileReport) {
        self.state.lock().last_report = Some(report.clone());
    }
}
