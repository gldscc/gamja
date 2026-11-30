//! Per-table RCU/WCU token-bucket admission and `contracts::admission` concurrency credits.

use crate::error::DynamoError;
use contracts::{
    admission::{Credit, Credits},
    table::{ProvisionedThroughput, TableId},
};
use model::{CachePadded, MutexExt, io::Class};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Instant,
};

const ADMISSION_SHARDS: usize = 16;

type BucketShard = CachePadded<Mutex<BTreeMap<TableId, TableBucket>>>;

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
            self.rcu_rate = rcu;
            self.wcu_rate = wcu;
            self.rcu_capacity = (rcu as f64) * burst;
            self.wcu_capacity = (wcu as f64) * burst;
            self.rcu_tokens = self.rcu_tokens.min(self.rcu_capacity);
            self.wcu_tokens = self.wcu_tokens.min(self.wcu_capacity);
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        if elapsed <= 0.0 {
            return;
        }
        if self.rcu_rate > 0 {
            self.rcu_tokens =
                (self.rcu_tokens + elapsed * (self.rcu_rate as f64)).min(self.rcu_capacity);
        }
        if self.wcu_rate > 0 {
            self.wcu_tokens =
                (self.wcu_tokens + elapsed * (self.wcu_rate as f64)).min(self.wcu_capacity);
        }
    }
}

/// Admission guard combining `contracts::admission::Credits` and 16-sharded per-table RCU/WCU buckets.
pub struct TableAdmissionController {
    credits: Arc<Credits>,
    shards: [BucketShard; ADMISSION_SHARDS],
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
        let credits = Credits::new(
            max_active_requests.max(1),
            max_total_bytes.max(64 * 1024),
            64 * 1024,
            [false, true, false],
        )?;
        Ok(Self {
            credits,
            shards: std::array::from_fn(|_| CachePadded::new(Mutex::new(BTreeMap::new()))),
            default_rcu,
            default_wcu,
            burst_seconds: burst_seconds.max(1),
        })
    }

    #[inline]
    fn shard_for(&self, table_id: TableId) -> &Mutex<BTreeMap<TableId, TableBucket>> {
        &self.shards[(table_id.0 as usize) & (ADMISSION_SHARDS - 1)]
    }

    pub fn acquire_request_credit(&self, body_bytes: usize) -> Result<Credit, DynamoError> {
        self.credits
            .acquire(Class::S3, 1, body_bytes)
            .map_err(|e| DynamoError::throughput_exceeded(e.to_string()))
    }

    pub fn admit_read(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        rcu_cost: f64,
    ) -> Result<(), DynamoError> {
        self.admit_read_at(table_id, throughput, rcu_cost, Instant::now())
    }

    pub fn admit_write(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        wcu_cost: f64,
    ) -> Result<(), DynamoError> {
        self.admit_write_at(table_id, throughput, wcu_cost, Instant::now())
    }

    pub fn admit_read_at(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        rcu_cost: f64,
        now: Instant,
    ) -> Result<(), DynamoError> {
        self.admit_tokens(table_id, throughput, rcu_cost, false, now)
    }

    pub fn admit_write_at(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        wcu_cost: f64,
        now: Instant,
    ) -> Result<(), DynamoError> {
        self.admit_tokens(table_id, throughput, wcu_cost, true, now)
    }

    fn admit_tokens(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        cost: f64,
        is_write: bool,
        now: Instant,
    ) -> Result<(), DynamoError> {
        let rcu = effective_limit(throughput.read_capacity_units, self.default_rcu);
        let wcu = effective_limit(throughput.write_capacity_units, self.default_wcu);
        let limit = if is_write { wcu } else { rcu };
        if limit == 0 || cost <= 0.0 {
            return Ok(());
        }
        let mut guard = self.shard_for(table_id).lock_or_recover();
        let bucket = guard
            .entry(table_id)
            .or_insert_with(|| TableBucket::new(rcu, wcu, self.burst_seconds, now));
        bucket.sync_rates(rcu, wcu, self.burst_seconds, now);
        let tokens = if is_write {
            &mut bucket.wcu_tokens
        } else {
            &mut bucket.rcu_tokens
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

    pub fn invalidate(&self, table_id: TableId) {
        let mut guard = self.shard_for(table_id).lock_or_recover();
        guard.remove(&table_id);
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

/// DynamoDB transactional write capacity cost: 2x WCU per item.
pub fn transact_cost_wcu(items: usize, total_bytes: usize) -> f64 {
    let base = total_bytes.div_ceil(1024).max(items).max(1) as f64;
    base * 2.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        mem::{align_of, size_of},
        sync::Barrier,
    };

    #[test]
    fn sharded_buckets_are_cache_line_aligned_and_isolated() {
        assert_eq!(align_of::<BucketShard>(), model::CACHE_LINE_ALIGN);
        assert!(size_of::<BucketShard>() >= model::CACHE_LINE_ALIGN);

        let controller = TableAdmissionController::new(32, 1024 * 1024, 0, 0, 1).unwrap();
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
