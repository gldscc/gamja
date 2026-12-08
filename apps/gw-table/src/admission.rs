//! Per-table RCU/WCU token-bucket admission, active-request concurrency slots,
//! and aggregate in-flight HTTP request body-byte budgeting.

use crate::error::DynamoError;
use contracts::table::{ProvisionedThroughput, TableId};
use gateway_kit::http::BodyByteBudget;
use model::Error;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const SHARD_COUNT: usize = model::cache::DEFAULT_SHARDS;
const PRUNE_TARGET_BUCKETS: usize = 4096;
const MAX_DEPLETED_BUCKETS: usize = 262_144;

#[derive(Clone, Debug)]
struct TableBucket {
    rcu_rate: u64,
    wcu_rate: u64,
    rcu_tokens: f64,
    wcu_tokens: f64,
    rcu_capacity: f64,
    wcu_capacity: f64,
    last_refill: Instant,
}

impl TableBucket {
    fn new(rcu: u64, wcu: u64, burst_secs: u64, now: Instant) -> Self {
        let burst = burst_secs.max(1) as f64;
        let rcu_cap = (rcu as f64) * burst;
        let wcu_cap = (wcu as f64) * burst;
        Self {
            rcu_rate: rcu,
            wcu_rate: wcu,
            rcu_tokens: rcu_cap,
            wcu_tokens: wcu_cap,
            rcu_capacity: rcu_cap,
            wcu_capacity: wcu_cap,
            last_refill: now,
        }
    }

    fn sync_rates(&mut self, rcu: u64, wcu: u64, burst_secs: u64, now: Instant) {
        self.refill(now);
        if self.rcu_rate != rcu || self.wcu_rate != wcu {
            let burst = burst_secs.max(1) as f64;
            let prev_rcu_rate = self.rcu_rate;
            let prev_wcu_rate = self.wcu_rate;
            self.rcu_rate = rcu;
            self.wcu_rate = wcu;
            self.rcu_capacity = (rcu as f64) * burst;
            self.wcu_capacity = (wcu as f64) * burst;
            self.rcu_tokens = if prev_rcu_rate == 0 && rcu > 0 {
                self.rcu_capacity
            } else {
                self.rcu_tokens.min(self.rcu_capacity)
            };
            self.wcu_tokens = if prev_wcu_rate == 0 && wcu > 0 {
                self.wcu_capacity
            } else {
                self.wcu_tokens.min(self.wcu_capacity)
            };
        }
    }

    fn refill(&mut self, now: Instant) {
        if now <= self.last_refill {
            return;
        }
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        if self.rcu_rate > 0 {
            self.rcu_tokens =
                (self.rcu_tokens + elapsed * (self.rcu_rate as f64)).min(self.rcu_capacity);
        }
        if self.wcu_rate > 0 {
            self.wcu_tokens =
                (self.wcu_tokens + elapsed * (self.wcu_rate as f64)).min(self.wcu_capacity);
        }
    }

    fn is_full_at(&self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        let rcu_full = self.rcu_rate == 0
            || self.rcu_tokens + elapsed * (self.rcu_rate as f64) + 1e-9 >= self.rcu_capacity;
        let wcu_full = self.wcu_rate == 0
            || self.wcu_tokens + elapsed * (self.wcu_rate as f64) + 1e-9 >= self.wcu_capacity;
        rcu_full && wcu_full
    }

    fn full_at(&self) -> Instant {
        let rcu_secs = if self.rcu_rate == 0 || self.rcu_tokens + 1e-9 >= self.rcu_capacity {
            0.0
        } else {
            (self.rcu_capacity - self.rcu_tokens - 1e-9).max(0.0) / (self.rcu_rate as f64)
        };
        let wcu_secs = if self.wcu_rate == 0 || self.wcu_tokens + 1e-9 >= self.wcu_capacity {
            0.0
        } else {
            (self.wcu_capacity - self.wcu_tokens - 1e-9).max(0.0) / (self.wcu_rate as f64)
        };
        let secs = rcu_secs.max(wcu_secs);
        if secs <= 0.0 || !secs.is_finite() {
            return self.last_refill;
        }
        let candidate = self.last_refill + Duration::from_secs_f64(secs);
        if self.is_full_at(candidate) {
            candidate
        } else {
            candidate + Duration::from_nanos(1)
        }
    }

    fn try_consume(
        &mut self,
        table_id: TableId,
        limit: u64,
        cost: f64,
        is_write: bool,
    ) -> Result<(), DynamoError> {
        let tokens = if is_write {
            &mut self.wcu_tokens
        } else {
            &mut self.rcu_tokens
        };
        if *tokens + 1e-9 < cost {
            let (op, unit) = if is_write {
                ("write", "wcu")
            } else {
                ("read", "rcu")
            };
            return Err(DynamoError::throughput_exceeded(format!(
                "{op} capacity exceeded for table {table_id} ({unit}={limit})"
            )));
        }
        *tokens = (*tokens - cost).max(0.0);
        Ok(())
    }
}

struct BucketShard {
    entries: HashMap<TableId, TableBucket>,
    prune_target: usize,
    hard_cap: usize,
    next_prune_len: usize,
    last_prune: Option<Instant>,
    clock_floor: Option<Instant>,
    earliest_full_at: Option<Instant>,
    #[cfg(test)]
    prune_scans: u64,
}

impl BucketShard {
    fn new(prune_target: usize, hard_cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            prune_target,
            hard_cap,
            next_prune_len: prune_target,
            last_prune: None,
            clock_floor: None,
            earliest_full_at: None,
            #[cfg(test)]
            prune_scans: 0,
        }
    }

    fn monotonic_now(&mut self, now: Instant) -> Instant {
        let effective = self.clock_floor.map_or(now, |floor| floor.max(now));
        self.clock_floor = Some(effective);
        effective
    }

    fn note_bucket_full_at(&mut self, full_at: Instant) {
        self.earliest_full_at = Some(
            self.earliest_full_at
                .map_or(full_at, |cur| cur.min(full_at)),
        );
    }

    fn prune_full(&mut self, now: Instant) {
        #[cfg(test)]
        {
            self.prune_scans = self.prune_scans.saturating_add(1);
        }
        let mut earliest_full: Option<Instant> = None;
        self.entries.retain(|_, bucket| {
            if bucket.is_full_at(now) {
                false
            } else {
                let full_at = bucket.full_at();
                earliest_full = Some(earliest_full.map_or(full_at, |cur| cur.min(full_at)));
                true
            }
        });
        self.earliest_full_at = earliest_full;
        self.last_prune = Some(now);
        if self.entries.capacity() > self.prune_target.saturating_mul(4)
            && self.entries.len() <= self.prune_target
        {
            self.entries.shrink_to(self.prune_target);
        }
        self.next_prune_len = self
            .entries
            .len()
            .saturating_mul(2)
            .max(self.prune_target)
            .min(self.hard_cap);
    }

    fn maybe_prune_before_insert(&mut self, now: Instant, burst_dur: Duration) {
        if self.entries.len() < self.prune_target {
            return;
        }
        if self.earliest_full_at.is_some_and(|earliest| now < earliest) {
            return;
        }
        let time_due = self
            .last_prune
            .is_none_or(|last| now.saturating_duration_since(last) >= burst_dur);
        if self.entries.len() >= self.next_prune_len || time_due {
            self.prune_full(now);
        }
    }
}

#[repr(align(128))]
struct PaddedBucketShard(Mutex<BucketShard>);

/// Sharded per-table token-bucket store that only reclaims buckets once their
/// tokens have fully refilled, and fails closed if depleted tables exceed the
/// hard memory cap.
struct ShardedBucketStore {
    shards: Box<[PaddedBucketShard]>,
}

impl ShardedBucketStore {
    fn new(prune_target: usize, hard_cap: usize) -> Self {
        let per_shard_prune = prune_target.max(SHARD_COUNT).div_ceil(SHARD_COUNT);
        let per_shard_cap = hard_cap.max(prune_target).div_ceil(SHARD_COUNT);
        let shards = (0..SHARD_COUNT)
            .map(|_| {
                PaddedBucketShard(Mutex::new(BucketShard::new(per_shard_prune, per_shard_cap)))
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { shards }
    }

    #[inline]
    fn shard_for(&self, table_id: TableId) -> &Mutex<BucketShard> {
        &self.shards[(table_id.0 as usize) % self.shards.len()].0
    }

    fn remove(&self, table_id: TableId) {
        let mut shard = self.shard_for(table_id).lock();
        shard.entries.remove(&table_id);
        if shard.entries.is_empty() {
            shard.earliest_full_at = None;
        }
    }

    #[cfg(test)]
    fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards.iter().map(|s| s.0.lock().entries.len()).sum()
    }

    #[cfg(test)]
    fn prune_scans(&self) -> u64 {
        self.shards.iter().map(|s| s.0.lock().prune_scans).sum()
    }
}

/// Admission guard combining active-request concurrency permits, the single authoritative
/// process-wide [`BodyByteBudget`], and a sharded per-table RCU/WCU token-bucket store
/// that preserves depleted quota state across table churn.
pub struct TableAdmissionController {
    active_requests: Arc<Semaphore>,
    body_budget: Arc<BodyByteBudget>,
    buckets: ShardedBucketStore,
    default_rcu: u64,
    default_wcu: u64,
    burst_seconds: u64,
}

impl TableAdmissionController {
    pub fn new(
        max_active_requests: usize,
        max_total_bytes: usize,
        default_rcu: u64,
        default_wcu: u64,
        burst_seconds: u64,
    ) -> model::Result<Self> {
        Self::with_bucket_limits(
            max_active_requests,
            max_total_bytes,
            default_rcu,
            default_wcu,
            burst_seconds,
            PRUNE_TARGET_BUCKETS,
            MAX_DEPLETED_BUCKETS,
        )
    }

    fn with_bucket_limits(
        max_active_requests: usize,
        max_total_bytes: usize,
        default_rcu: u64,
        default_wcu: u64,
        burst_seconds: u64,
        prune_target: usize,
        hard_cap: usize,
    ) -> model::Result<Self> {
        if max_active_requests == 0 || max_total_bytes == 0 {
            return Err(Error::InvalidArgument(
                "table admission request and body-byte limits must be positive".into(),
            ));
        }
        Ok(Self {
            active_requests: Arc::new(Semaphore::new(max_active_requests)),
            body_budget: Arc::new(BodyByteBudget::new(max_total_bytes)),
            buckets: ShardedBucketStore::new(prune_target, hard_cap),
            default_rcu,
            default_wcu,
            burst_seconds: burst_seconds.max(1),
        })
    }

    /// Acquire an active-request concurrency slot before collecting the HTTP request body.
    pub fn try_acquire_request_slot(&self) -> Result<OwnedSemaphorePermit, DynamoError> {
        Arc::clone(&self.active_requests)
            .try_acquire_owned()
            .map_err(|_| DynamoError::throughput_exceeded("gateway active request limit reached"))
    }

    /// Single authoritative aggregate buffered-body byte budget shared across concurrent requests.
    pub fn body_budget(&self) -> &Arc<BodyByteBudget> {
        &self.body_budget
    }

    #[cfg(test)]
    pub(crate) fn available_request_slots(&self) -> usize {
        self.active_requests.available_permits()
    }

    #[cfg(test)]
    pub(crate) fn inflight_body_bytes(&self) -> usize {
        self.body_budget.in_use()
    }

    pub fn admit_read(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        rcu_cost: f64,
    ) -> Result<(), DynamoError> {
        self.admit_tokens(table_id, throughput, rcu_cost, false, None)
    }

    pub fn admit_write(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        wcu_cost: f64,
    ) -> Result<(), DynamoError> {
        self.admit_tokens(table_id, throughput, wcu_cost, true, None)
    }

    #[cfg(test)]
    pub(crate) fn admit_read_at(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        rcu_cost: f64,
        now: Instant,
    ) -> Result<(), DynamoError> {
        self.admit_tokens(table_id, throughput, rcu_cost, false, Some(now))
    }

    #[cfg(test)]
    pub(crate) fn admit_write_at(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        wcu_cost: f64,
        now: Instant,
    ) -> Result<(), DynamoError> {
        self.admit_tokens(table_id, throughput, wcu_cost, true, Some(now))
    }

    fn admit_tokens(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        cost: f64,
        is_write: bool,
        explicit_now: Option<Instant>,
    ) -> Result<(), DynamoError> {
        let rcu = effective_limit(throughput.read_capacity_units, self.default_rcu);
        let wcu = effective_limit(throughput.write_capacity_units, self.default_wcu);
        let limit = if is_write { wcu } else { rcu };
        if limit == 0 || cost <= 0.0 {
            return Ok(());
        }
        let mut shard = self.buckets.shard_for(table_id).lock();
        let now = shard.monotonic_now(explicit_now.unwrap_or_else(Instant::now));
        if let Some(bucket) = shard.entries.get_mut(&table_id) {
            bucket.sync_rates(rcu, wcu, self.burst_seconds, now);
            let res = bucket.try_consume(table_id, limit, cost, is_write);
            let full_at = bucket.full_at();
            shard.note_bucket_full_at(full_at);
            return res;
        }

        let mut bucket = TableBucket::new(rcu, wcu, self.burst_seconds, now);
        bucket.try_consume(table_id, limit, cost, is_write)?;

        shard.maybe_prune_before_insert(now, Duration::from_secs(self.burst_seconds));
        if shard.entries.len() >= shard.hard_cap {
            return Err(DynamoError::throughput_exceeded(format!(
                "admission tracker capacity exceeded for table {table_id}"
            )));
        }
        let full_at = bucket.full_at();
        shard.entries.insert(table_id, bucket);
        shard.note_bucket_full_at(full_at);
        Ok(())
    }

    pub fn invalidate(&self, table_id: TableId) {
        self.buckets.remove(table_id);
    }
}

fn effective_limit(table_limit: u64, default_limit: u64) -> u64 {
    if table_limit > 0 {
        table_limit
    } else {
        default_limit
    }
}

/// DynamoDB read capacity cost: 1 RCU per 4 KiB strongly consistent, 0.5 RCU eventual.
pub fn read_cost_rcu(consistent_read: bool, bytes: usize) -> f64 {
    let units_4k = bytes.div_ceil(4096).max(1) as f64;
    if consistent_read {
        units_4k
    } else {
        units_4k * 0.5
    }
}

/// DynamoDB write capacity cost: 1 WCU per 1 KiB.
pub fn write_cost_wcu(bytes: usize) -> f64 {
    bytes.div_ceil(1024).max(1) as f64
}

/// DynamoDB transactional read capacity cost: 2x strongly-consistent RCU per 4 KiB item.
pub fn transact_cost_rcu(items: usize) -> f64 {
    read_cost_rcu(true, 4096 * items.max(1)) * 2.0
}

/// DynamoDB transactional write capacity cost: 2x WCU per item.
pub fn transact_cost_wcu(items: usize, total_bytes: usize) -> f64 {
    let base = total_bytes.div_ceil(1024).max(items).max(1) as f64;
    base * 2.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn sharded_buckets_are_cache_line_aligned_and_isolated() {
        let controller = TableAdmissionController::new(32, 1024 * 1024, 0, 0, 1).unwrap();
        assert_eq!(
            controller.buckets.shard_count(),
            model::cache::DEFAULT_SHARDS
        );
        assert!(std::mem::align_of::<PaddedBucketShard>() >= 64);
        let tp = ProvisionedThroughput {
            read_capacity_units: 1,
            write_capacity_units: 1,
        };
        let t0 = Instant::now();

        // TableId(0) and TableId(16) map to the same shard index (0) yet stay isolated.
        controller.admit_read_at(TableId(0), tp, 1.0, t0).unwrap();
        assert!(controller.admit_read_at(TableId(0), tp, 1.0, t0).is_err());
        controller.admit_read_at(TableId(16), tp, 1.0, t0).unwrap();

        // Invalidating TableId(0) refills it on next admission without disturbing TableId(16).
        controller.invalidate(TableId(0));
        controller.admit_read_at(TableId(0), tp, 1.0, t0).unwrap();
        assert!(controller.admit_read_at(TableId(16), tp, 1.0, t0).is_err());
    }

    #[test]
    fn churn_beyond_cache_capacity_preserves_exhausted_bucket_until_refill() {
        let controller = TableAdmissionController::new(32, 1024 * 1024, 0, 0, 2).unwrap();
        let tp = ProvisionedThroughput {
            read_capacity_units: 2,
            write_capacity_units: 2,
        };
        let t0 = Instant::now();
        let victim = TableId(1);

        // Exhaust victim's full RCU and WCU bursts (2 units/s * 2s burst = 4 tokens).
        controller.admit_read_at(victim, tp, 4.0, t0).unwrap();
        controller.admit_write_at(victim, tp, 4.0, t0).unwrap();
        assert!(controller.admit_read_at(victim, tp, 1.0, t0).is_err());
        assert!(controller.admit_write_at(victim, tp, 1.0, t0).is_err());

        // Churn strictly more distinct tables than PRUNE_TARGET_BUCKETS (4,096), including
        // > 256 tables landing in the exact same shard as `victim`.
        let churn_count = (PRUNE_TARGET_BUCKETS + 1024) as u64;
        for id in 2..=(churn_count + 1) {
            controller.admit_read_at(TableId(id), tp, 1.0, t0).unwrap();
        }
        assert!(controller.buckets.len() > PRUNE_TARGET_BUCKETS);

        // Before refill time, victim must STILL be throttled (no fresh burst on churn).
        assert!(controller.admit_read_at(victim, tp, 1.0, t0).is_err());
        assert!(controller.admit_write_at(victim, tp, 1.0, t0).is_err());

        // Partial refill at +1s restores only 2 tokens (not the full 4-token burst).
        let t1 = t0 + Duration::from_secs(1);
        controller.admit_read_at(victim, tp, 2.0, t1).unwrap();
        assert!(controller.admit_read_at(victim, tp, 1.0, t1).is_err());
        controller.admit_write_at(victim, tp, 2.0, t1).unwrap();
        assert!(controller.admit_write_at(victim, tp, 1.0, t1).is_err());

        // After full refill (+3s from t0, +2s from t1), victim regains full burst and
        // refilled churn buckets are pruned on subsequent inserts.
        let t3 = t0 + Duration::from_secs(3);
        controller.admit_read_at(victim, tp, 4.0, t3).unwrap();
        controller.admit_write_at(victim, tp, 4.0, t3).unwrap();
        assert!(controller.admit_read_at(victim, tp, 1.0, t3).is_err());

        // Trigger a new table insert in every shard at t3 so all refilled churn buckets prune.
        for shard in 0..SHARD_COUNT as u64 {
            let fresh_id = TableId(100_000 + shard);
            controller.admit_read_at(fresh_id, tp, 1.0, t3).unwrap();
        }
        // Only `victim` + the 16 freshly depleted tables should remain.
        assert_eq!(controller.buckets.len(), 1 + SHARD_COUNT);
    }

    #[test]
    fn explicit_throughput_updates_and_invalidation_preserve_quota_semantics() {
        let controller = TableAdmissionController::new(32, 1024 * 1024, 0, 0, 1).unwrap();
        let tid = TableId(7);
        let peer_in_same_shard = TableId(7 + SHARD_COUNT as u64);
        let t0 = Instant::now();

        let low = ProvisionedThroughput {
            read_capacity_units: 2,
            write_capacity_units: 2,
        };
        let high = ProvisionedThroughput {
            read_capacity_units: 10,
            write_capacity_units: 10,
        };

        // Exhaust at low throughput.
        controller.admit_read_at(tid, low, 2.0, t0).unwrap();
        assert!(controller.admit_read_at(tid, low, 1.0, t0).is_err());
        controller
            .admit_read_at(peer_in_same_shard, low, 2.0, t0)
            .unwrap();

        // Increasing throughput at t0 does not instantaneously grant tokens at t0,
        // but refills at the new 10 RCU/s rate afterward.
        assert!(controller.admit_read_at(tid, high, 1.0, t0).is_err());
        let t_half = t0 + Duration::from_millis(500);
        controller.admit_read_at(tid, high, 5.0, t_half).unwrap();
        assert!(controller.admit_read_at(tid, high, 1.0, t_half).is_err());

        // Lowering throughput clamps available tokens to the new lower capacity.
        let t_full = t_half + Duration::from_secs(1);
        controller.admit_read_at(tid, low, 2.0, t_full).unwrap();
        assert!(controller.admit_read_at(tid, low, 1.0, t_full).is_err());

        // Explicit invalidation resets only `tid` without disturbing `peer_in_same_shard`.
        controller.invalidate(tid);
        controller.admit_read_at(tid, low, 2.0, t_full).unwrap();
        assert!(controller.admit_read_at(tid, low, 1.0, t_full).is_err());
        // Peer was last touched at t0 (1.5s ago), so re-exhaust it and confirm invalidating tid leaves it throttled.
        controller
            .admit_read_at(peer_in_same_shard, low, 2.0, t_full)
            .unwrap();
        controller.invalidate(tid);
        assert!(
            controller
                .admit_read_at(peer_in_same_shard, low, 1.0, t_full)
                .is_err()
        );
    }

    #[test]
    fn hard_cap_fails_closed_without_evicting_depleted_buckets() {
        // 16 shards, prune_target=16 (1/shard), hard_cap=32 (2/shard).
        let controller = TableAdmissionController::with_bucket_limits(
            32,
            1024 * 1024,
            0,
            0,
            1,
            SHARD_COUNT,
            SHARD_COUNT * 2,
        )
        .unwrap();
        let tp = ProvisionedThroughput {
            read_capacity_units: 1,
            write_capacity_units: 1,
        };
        let t0 = Instant::now();

        // Fill shard 0 to hard_cap=2 with two simultaneously depleted tables.
        let a = TableId(0);
        let b = TableId(SHARD_COUNT as u64);
        let c = TableId((SHARD_COUNT * 2) as u64);
        controller.admit_read_at(a, tp, 1.0, t0).unwrap();
        controller.admit_read_at(b, tp, 1.0, t0).unwrap();

        // A third table in shard 0 fails closed while a and b are still depleted.
        assert!(controller.admit_read_at(c, tp, 1.0, t0).is_err());
        // Neither a nor b was evicted or granted a fresh burst.
        assert!(controller.admit_read_at(a, tp, 1.0, t0).is_err());
        assert!(controller.admit_read_at(b, tp, 1.0, t0).is_err());

        // Once a and b have refilled, c prunes them and is admitted.
        let t1 = t0 + Duration::from_secs(1);
        controller.admit_read_at(c, tp, 1.0, t1).unwrap();
        assert_eq!(controller.buckets.len(), 1);
    }

    #[test]
    fn delayed_admission_after_prune_cannot_grant_second_burst() {
        let controller = TableAdmissionController::with_bucket_limits(
            32,
            1024 * 1024,
            0,
            0,
            1,
            SHARD_COUNT,
            SHARD_COUNT * 4,
        )
        .unwrap();
        let tp = ProvisionedThroughput {
            read_capacity_units: 1,
            write_capacity_units: 1,
        };
        let t0 = Instant::now();
        let a = TableId(0);
        let b = TableId(SHARD_COUNT as u64);

        // Exhaust table a's burst at t0.
        controller.admit_read_at(a, tp, 1.0, t0).unwrap();
        assert!(controller.admit_read_at(a, tp, 1.0, t0).is_err());

        // At t1, a is full and another admission in shard 0 prunes it.
        let t1 = t0 + Duration::from_secs(1);
        controller.admit_read_at(b, tp, 1.0, t1).unwrap();
        assert_eq!(controller.buckets.len(), 1);

        // A delayed admission for a with the stale timestamp t0 recreates its
        // bucket, but must not backdate last_refill before the prune at t1.
        controller.admit_read_at(a, tp, 1.0, t0).unwrap();
        assert!(controller.admit_read_at(a, tp, 1.0, t1).is_err());
        assert!(
            controller
                .admit_read_at(a, tp, 1.0, t1 + Duration::from_millis(500))
                .is_err()
        );

        // Once a full refill interval elapses after t1, a is admitted again.
        controller
            .admit_read_at(a, tp, 1.0, t1 + Duration::from_secs(1))
            .unwrap();
    }

    #[test]
    fn hard_cap_bounds_prune_scans_across_increasing_timestamps_and_recovers() {
        // 16 shards, prune_target=16 (1/shard), hard_cap=32 (2/shard).
        let controller = TableAdmissionController::with_bucket_limits(
            32,
            1024 * 1024,
            0,
            0,
            1,
            SHARD_COUNT,
            SHARD_COUNT * 2,
        )
        .unwrap();
        let tp = ProvisionedThroughput {
            read_capacity_units: 1,
            write_capacity_units: 1,
        };
        let t0 = Instant::now();
        let a = TableId(0);
        let b = TableId(SHARD_COUNT as u64);

        // Table a consumes half its burst (refills at t0 + 500ms); table b
        // consumes its full burst (refills at t0 + 1000ms).
        controller.admit_read_at(a, tp, 0.5, t0).unwrap();
        controller.admit_read_at(b, tp, 1.0, t0).unwrap();

        // At t0 + 200ms, table a consumes its remaining tokens so it now
        // refills at t0 + 1200ms while earliest_full_at is still t0 + 500ms.
        controller
            .admit_read_at(a, tp, 0.7, t0 + Duration::from_millis(200))
            .unwrap();

        // Repeated misses with strictly increasing timestamps before t0 + 500ms
        // perform zero retain scans.
        for i in 1..=20u64 {
            let tid = TableId((SHARD_COUNT as u64) * (i + 2));
            let ts = t0 + Duration::from_millis(200 + i * 10);
            assert!(controller.admit_read_at(tid, tp, 1.0, ts).is_err());
        }
        assert_eq!(controller.buckets.prune_scans(), 0);

        // At t0 + 500ms, one scan runs, retains both buckets, and advances
        // earliest_full_at to t0 + 1000ms (table b's refill instant).
        let probe_mid = TableId((SHARD_COUNT as u64) * 30);
        assert!(
            controller
                .admit_read_at(probe_mid, tp, 1.0, t0 + Duration::from_millis(500))
                .is_err()
        );
        assert_eq!(controller.buckets.prune_scans(), 1);

        // Further misses with distinct increasing timestamps before t0 + 1000ms
        // must not re-scan the shard.
        for i in 1..=40u64 {
            let tid = TableId((SHARD_COUNT as u64) * (i + 40));
            let ts = t0 + Duration::from_millis(500 + i * 10);
            assert!(controller.admit_read_at(tid, tp, 1.0, ts).is_err());
        }
        assert_eq!(controller.buckets.prune_scans(), 1);

        // At t0 + 1000ms, table b has refilled, so a single scan evicts b and
        // admits the new table while preserving depleted table a.
        let c = TableId((SHARD_COUNT as u64) * 100);
        controller
            .admit_read_at(c, tp, 1.0, t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(controller.buckets.prune_scans(), 2);
        assert_eq!(controller.buckets.len(), 2);
        assert!(
            controller
                .admit_read_at(a, tp, 1.0, t0 + Duration::from_secs(1))
                .is_err()
        );
    }

    #[test]
    fn concurrent_multi_table_admission_across_shards() {
        let controller =
            Arc::new(TableAdmissionController::new(64, 4 * 1024 * 1024, 100, 100, 1).unwrap());
        let tp = ProvisionedThroughput {
            read_capacity_units: 10,
            write_capacity_units: 10,
        };
        let barrier = Arc::new(Barrier::new(16));
        let now = Instant::now();

        std::thread::scope(|scope| {
            for shard in 0..16u64 {
                let ctrl = Arc::clone(&controller);
                let bar = Arc::clone(&barrier);
                scope.spawn(move || {
                    bar.wait();
                    let tid = TableId(shard + 1);
                    for _ in 0..10 {
                        ctrl.admit_write_at(tid, tp, 1.0, now).unwrap();
                    }
                    assert!(ctrl.admit_write_at(tid, tp, 1.0, now).is_err());
                });
            }
        });
    }
}
