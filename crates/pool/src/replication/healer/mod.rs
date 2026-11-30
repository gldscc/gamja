//! Tier 2 goal-state self-healing reconciler with 3 explicit safety brakes:
//!
//! 1. **Max Down-Node Ratio Circuit Breaker** (`max_unhealthy_node_bps`): aborts the sweep
//!    immediately before any repair traffic if cluster unhealthy node ratio exceeds the limit.
//! 2. **Grace Window** (`grace_window_secs`): suppresses replacement of unreachable/missing
//!    shards until the window elapses, while healing confirmed online BLAKE3 bit-rot IMMEDIATELY.
//! 3. **Repair Bandwidth Throttle** (`max_repair_bytes_per_sec`): token-bucket byte ceiling
//!    preserving foreground p99 latency isolation.

mod orphan;
mod probe;
mod repair;

use super::{ErasureReader, ManifestStore, reader::is_recoverable};
use contracts::replication::{
    BrakeReason, ReconcilePolicy, ReconcileReport, ReplicaId, SegmentId, ShardKey, ShardStore,
    StripeHealth, StripeManifest, StripeState,
};
use model::{Error, MutexExt, Result};
use orphan::{enqueue_relocated_orphans, validate_orphan_delete_grace_ms};
use placement::{PlacementPolicy, replication::ReplicaTarget};
use probe::{
    StripeProbe, can_spend_tokens, count_cluster_nodes, probe_stripe, refill_tokens, spend_tokens,
};
use repair::{HealAssignment, PushedStripe, SweepContext, plan_assignments, reconstruct_and_push};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use volume::Store;

const MAX_TRACKED_UNHEALTHY: usize = 4096;
const MAX_IN_MEMORY_HEAL_BYTES: u64 = 2 * 1024 * 1024;

pub use model::time::{Clock, SystemClock};
pub use orphan::DEFAULT_ORPHAN_DELETE_GRACE_MS;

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
        Self::new(store, policy, Arc::new(SystemClock))
    }

    /// Configure the grace window (in milliseconds) before relocated obsolete shards become
    /// eligible for remote `DeleteShard` execution (default: `300_000 ms` = 5 minutes).
    pub fn with_orphan_delete_grace_ms(mut self, grace_ms: u64) -> Result<Self> {
        self.orphan_delete_grace_ms = validate_orphan_delete_grace_ms(grace_ms)?;
        Ok(self)
    }

    pub fn orphan_delete_grace_ms(&self) -> u64 {
        self.orphan_delete_grace_ms
    }

    pub fn policy(&self) -> &ReconcilePolicy {
        &self.policy
    }

    pub fn last_report(&self) -> Option<ReconcileReport> {
        self.state.lock_or_recover().last_report.clone()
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
        let batch = self.fetch_next_manifest_batch(manifests, now_ms)?;
        let mut ctx = SweepContext {
            cluster,
            target_by_replica: cluster.targets.iter().map(|t| (t.replica, t)).collect(),
            reader: ErasureReader::borrowed(self.store.clone(), &cluster.stores),
            cluster_map: None,
            placement_policy: PlacementPolicy::default(),
            now_ms,
        };

        for manifest in batch {
            if manifest.state == StripeState::Retired {
                continue;
            }
            if self.reconcile_stripe(&mut ctx, manifests, manifest, &mut report)? {
                break;
            }
        }

        self.record_last_report(&report);
        Ok(report)
    }

    fn fetch_next_manifest_batch(
        &self,
        manifests: &dyn ManifestStore,
        now_ms: u64,
    ) -> Result<Vec<StripeManifest>> {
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
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        state.scan_cursor = next_cursor;
        Ok(batch)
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

    fn clear_healthy_grace_windows(
        &self,
        manifest: &StripeManifest,
        probe: &StripeProbe,
    ) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| poisoned())?;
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
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        for &idx in missing_or_unreachable {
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
        Ok((eligible_missing, grace_suppressed))
    }

    fn has_bandwidth_budget(&self, needed_bytes: u64) -> Result<bool> {
        let state = self.state.lock().map_err(|_| poisoned())?;
        Ok(can_spend_tokens(
            state.tokens_bytes,
            needed_bytes,
            self.policy.max_repair_bytes_per_sec,
        ))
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

        enqueue_relocated_orphans(
            &self.store,
            old_manifest,
            assignments,
            self.clock.now_ms(),
            self.orphan_delete_grace_ms,
        )?;

        let mut state = self.state.lock().map_err(|_| poisoned())?;
        spend_tokens(
            &mut state,
            pushed.repaired_bytes,
            self.policy.max_repair_bytes_per_sec,
        );
        for assignment in assignments {
            state.first_unhealthy_seen.remove(&ShardKey {
                segment: old_manifest.segment,
                shard_index: assignment.shard_idx,
            });
        }
        Ok(())
    }

    fn record_last_report(&self, report: &ReconcileReport) {
        if let Ok(mut state) = self.state.lock() {
            state.last_report = Some(report.clone());
        }
    }
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("self-healer state mutex poisoned".into())
}
