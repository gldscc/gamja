//! Per-table RCU/WCU token-bucket admission, active-request concurrency slots,
//! and aggregate in-flight HTTP request body-byte budgeting.

use crate::error::DynamoError;
use contracts::table::{ProvisionedThroughput, TableId};
use gateway_kit::http::BodyByteBudget;
use model::{Error, ShardedCache};
use parking_lot::Mutex;
use std::{sync::Arc, time::Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_ADMISSION_BUCKETS: usize = 4096;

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

/// Admission guard combining active-request concurrency permits, the single authoritative
/// process-wide [`BodyByteBudget`], and a sharded bounded CLOCK cache of per-table RCU/WCU buckets.
pub struct TableAdmissionController {
    active_requests: Arc<Semaphore>,
    body_budget: Arc<BodyByteBudget>,
    buckets: ShardedCache<TableId, Arc<Mutex<TableBucket>>>,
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
        if max_active_requests == 0 || max_total_bytes == 0 {
            return Err(Error::InvalidArgument(
                "table admission request and body-byte limits must be positive".into(),
            ));
        }
        Ok(Self {
            active_requests: Arc::new(Semaphore::new(max_active_requests)),
            body_budget: Arc::new(BodyByteBudget::new(max_total_bytes)),
            buckets: ShardedCache::new(MAX_ADMISSION_BUCKETS),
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
        let bucket = self.buckets.get_or_insert_with(&table_id, || {
            Arc::new(Mutex::new(TableBucket::new(
                rcu,
                wcu,
                self.burst_seconds,
                now,
            )))
        });
        let mut guard = bucket.lock();
        guard.sync_rates(rcu, wcu, self.burst_seconds, now);
        let tokens = if is_write {
            &mut guard.wcu_tokens
        } else {
            &mut guard.rcu_tokens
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
        self.buckets.remove(&table_id);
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
        assert_eq!(controller.buckets.capacity(), MAX_ADMISSION_BUCKETS);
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
