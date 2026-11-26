//! Per-table RCU/WCU token-bucket admission and `contracts::admission` concurrency credits.

use crate::error::DynamoError;
use contracts::{
    admission::{Credit, Credits},
    table::{ProvisionedThroughput, TableId},
};
use model::io::Class;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Instant,
};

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

/// Admission guard combining `contracts::admission::Credits` and per-table RCU/WCU buckets.
pub struct TableAdmissionController {
    credits: Arc<Credits>,
    buckets: Mutex<BTreeMap<TableId, TableBucket>>,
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
            buckets: Mutex::new(BTreeMap::new()),
            default_rcu,
            default_wcu,
            burst_seconds: burst_seconds.max(1),
        })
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
        let rcu = effective_limit(throughput.read_capacity_units, self.default_rcu);
        let wcu = effective_limit(throughput.write_capacity_units, self.default_wcu);
        if rcu == 0 || rcu_cost <= 0.0 {
            return Ok(());
        }
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = guard
            .entry(table_id)
            .or_insert_with(|| TableBucket::new(rcu, wcu, self.burst_seconds, now));
        bucket.sync_rates(rcu, wcu, self.burst_seconds, now);
        if bucket.rcu_tokens + 1e-9 < rcu_cost {
            return Err(DynamoError::throughput_exceeded(format!(
                "read capacity exceeded for table {table_id} (rcu={rcu})"
            )));
        }
        bucket.rcu_tokens = (bucket.rcu_tokens - rcu_cost).max(0.0);
        Ok(())
    }

    pub fn admit_write_at(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        wcu_cost: f64,
        now: Instant,
    ) -> Result<(), DynamoError> {
        let rcu = effective_limit(throughput.read_capacity_units, self.default_rcu);
        let wcu = effective_limit(throughput.write_capacity_units, self.default_wcu);
        if wcu == 0 || wcu_cost <= 0.0 {
            return Ok(());
        }
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = guard
            .entry(table_id)
            .or_insert_with(|| TableBucket::new(rcu, wcu, self.burst_seconds, now));
        bucket.sync_rates(rcu, wcu, self.burst_seconds, now);
        if bucket.wcu_tokens + 1e-9 < wcu_cost {
            return Err(DynamoError::throughput_exceeded(format!(
                "write capacity exceeded for table {table_id} (wcu={wcu})"
            )));
        }
        bucket.wcu_tokens = (bucket.wcu_tokens - wcu_cost).max(0.0);
        Ok(())
    }

    pub fn invalidate(&self, table_id: TableId) {
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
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
