//! Bounded synchronous singleflight coalescer for table-schema mismatch refreshes.
//!
//! Coalesces concurrent schema-mismatch refreshes per table name on `spawn_blocking`
//! worker threads without holding any lock across controller RPCs. Uses a bounded
//! post-refresh cooldown cache so stale-schema callers converge on the refreshed
//! schema with zero duplicate controller RPCs while avoiding cooldown poisoning on
//! transient RPC errors or leader unwinds.

use crate::error::{DynamoError, DynamoErrorCode};
use contracts::table::TableSchema;
use parking_lot::{Condvar, Mutex};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

/// Cooldown window after a definitive schema refresh outcome (`Refreshed` or `NotFound`).
pub(crate) const SCHEMA_MISMATCH_REFRESH_COOLDOWN: Duration = Duration::from_secs(1);

/// Maximum time a follower thread waits for an in-flight leader refresh before failing open to `None`.
const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
enum CooldownOutcome {
    Refreshed(Arc<TableSchema>),
    NotFound,
}

struct CooldownEntry {
    outcome: CooldownOutcome,
    expires_at: Instant,
}

enum InflightOutcome {
    Pending,
    Refreshed(Arc<TableSchema>),
    Failed,
}

struct InflightCell {
    outcome: Mutex<InflightOutcome>,
    cv: Condvar,
}

impl InflightCell {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(InflightOutcome::Pending),
            cv: Condvar::new(),
        }
    }

    fn publish(&self, outcome: InflightOutcome) {
        let mut guard = self.outcome.lock();
        *guard = outcome;
        self.cv.notify_all();
    }
}

struct CoalescerState {
    inflight: HashMap<String, Arc<InflightCell>>,
    cooldown: HashMap<String, CooldownEntry>,
}

impl CoalescerState {
    fn new() -> Self {
        Self {
            inflight: HashMap::new(),
            cooldown: HashMap::new(),
        }
    }

    fn get_cooldown(&mut self, table_name: &str, now: Instant) -> Option<CooldownOutcome> {
        let expired = match self.cooldown.get(table_name) {
            Some(entry) if now < entry.expires_at => return Some(entry.outcome.clone()),
            Some(_) => true,
            None => false,
        };
        if expired {
            self.cooldown.remove(table_name);
        }
        None
    }

    fn insert_cooldown(
        &mut self,
        table_name: String,
        outcome: CooldownOutcome,
        now: Instant,
        ttl: Duration,
        max_entries: usize,
    ) {
        if !self.cooldown.contains_key(&table_name) && self.cooldown.len() >= max_entries {
            self.cooldown.retain(|_, entry| now < entry.expires_at);
            if self.cooldown.len() >= max_entries
                && let Some(oldest_key) = self
                    .cooldown
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone())
            {
                self.cooldown.remove(&oldest_key);
            }
        }
        self.cooldown.insert(
            table_name,
            CooldownEntry {
                outcome,
                expires_at: now + ttl,
            },
        );
    }

    fn remove_inflight_if_same(&mut self, table_name: &str, cell: &Arc<InflightCell>) {
        let matches = self
            .inflight
            .get(table_name)
            .is_some_and(|existing| Arc::ptr_eq(existing, cell));
        if matches {
            self.inflight.remove(table_name);
        }
    }
}

enum DispatchPlan {
    Wait(Arc<InflightCell>),
    CooldownHit(CooldownOutcome),
    CapacityFull,
    Leader(Arc<InflightCell>),
}

/// Bounded synchronous singleflight coalescer + TTL cooldown cache for schema refreshes.
pub(crate) struct SchemaRefreshCoalescer {
    state: Mutex<CoalescerState>,
    max_entries: usize,
    cooldown_ttl: Duration,
    wait_timeout: Duration,
}

impl SchemaRefreshCoalescer {
    pub(crate) fn new(max_entries: usize, cooldown_ttl: Duration) -> Self {
        Self::with_wait_timeout(max_entries, cooldown_ttl, DEFAULT_WAIT_TIMEOUT)
    }

    pub(crate) fn with_wait_timeout(
        max_entries: usize,
        cooldown_ttl: Duration,
        wait_timeout: Duration,
    ) -> Self {
        Self {
            state: Mutex::new(CoalescerState::new()),
            max_entries: max_entries.max(1),
            cooldown_ttl,
            wait_timeout,
        }
    }

    /// Clear any cached cooldown entry for `table_name` (e.g. after local `CreateTable`/`DeleteTable`).
    pub(crate) fn invalidate(&self, table_name: &str) {
        let mut state = self.state.lock();
        state.cooldown.remove(table_name);
    }

    /// Coalesce a schema-mismatch refresh for `table_name`, executing `fetch` with no locks held.
    pub(crate) fn refresh<F>(
        &self,
        table_name: &str,
        fetch: F,
    ) -> Result<Option<Arc<TableSchema>>, DynamoError>
    where
        F: FnOnce() -> Result<Arc<TableSchema>, DynamoError>,
    {
        let plan = {
            let mut state = self.state.lock();
            let now = Instant::now();
            if let Some(cell) = state.inflight.get(table_name) {
                DispatchPlan::Wait(Arc::clone(cell))
            } else if let Some(outcome) = state.get_cooldown(table_name, now) {
                DispatchPlan::CooldownHit(outcome)
            } else if state.inflight.len() >= self.max_entries {
                DispatchPlan::CapacityFull
            } else {
                let cell = Arc::new(InflightCell::new());
                state
                    .inflight
                    .insert(table_name.to_owned(), Arc::clone(&cell));
                DispatchPlan::Leader(cell)
            }
        };

        match plan {
            DispatchPlan::Wait(cell) => Ok(self.wait_for_leader(&cell)),
            DispatchPlan::CooldownHit(CooldownOutcome::Refreshed(schema)) => Ok(Some(schema)),
            DispatchPlan::CooldownHit(CooldownOutcome::NotFound) | DispatchPlan::CapacityFull => {
                Ok(None)
            }
            DispatchPlan::Leader(cell) => {
                let guard = LeaderGuard {
                    coalescer: self,
                    table_name: table_name.to_owned(),
                    cell,
                    completed: false,
                };
                let result = fetch();
                match &result {
                    Ok(schema) => guard.finish_ok(Arc::clone(schema)),
                    Err(err) => guard.finish_err(err),
                }
                result.map(Some)
            }
        }
    }

    #[cfg(test)]
    fn wait_for_waiters(&self, table_name: &str, expected_waiters: usize) {
        loop {
            let count = self
                .state
                .lock()
                .inflight
                .get(table_name)
                .map(Arc::strong_count)
                .unwrap_or(0);
            if count >= 2 + expected_waiters {
                break;
            }
            std::thread::yield_now();
        }
    }

    fn wait_for_leader(&self, cell: &InflightCell) -> Option<Arc<TableSchema>> {
        let deadline = Instant::now() + self.wait_timeout;
        let mut guard = cell.outcome.lock();
        loop {
            match &*guard {
                InflightOutcome::Pending => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    let res = cell.cv.wait_until(&mut guard, deadline);
                    if res.timed_out() && matches!(*guard, InflightOutcome::Pending) {
                        return None;
                    }
                }
                InflightOutcome::Refreshed(schema) => return Some(Arc::clone(schema)),
                InflightOutcome::Failed => return None,
            }
        }
    }
}

/// RAII guard guaranteeing waiters are always woken and `inflight` is cleaned up on error or unwind.
struct LeaderGuard<'a> {
    coalescer: &'a SchemaRefreshCoalescer,
    table_name: String,
    cell: Arc<InflightCell>,
    completed: bool,
}

impl LeaderGuard<'_> {
    fn finish_ok(mut self, schema: Arc<TableSchema>) {
        {
            let mut state = self.coalescer.state.lock();
            let now = Instant::now();
            state.remove_inflight_if_same(&self.table_name, &self.cell);
            state.insert_cooldown(
                self.table_name.clone(),
                CooldownOutcome::Refreshed(Arc::clone(&schema)),
                now,
                self.coalescer.cooldown_ttl,
                self.coalescer.max_entries,
            );
        }
        self.cell.publish(InflightOutcome::Refreshed(schema));
        self.completed = true;
    }

    fn finish_err(mut self, err: &DynamoError) {
        {
            let mut state = self.coalescer.state.lock();
            let now = Instant::now();
            state.remove_inflight_if_same(&self.table_name, &self.cell);
            if err.code == DynamoErrorCode::ResourceNotFoundException {
                state.insert_cooldown(
                    self.table_name.clone(),
                    CooldownOutcome::NotFound,
                    now,
                    self.coalescer.cooldown_ttl,
                    self.coalescer.max_entries,
                );
            }
        }
        self.cell.publish(InflightOutcome::Failed);
        self.completed = true;
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        {
            let mut state = self.coalescer.state.lock();
            state.remove_inflight_if_same(&self.table_name, &self.cell);
        }
        self.cell.publish(InflightOutcome::Failed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::make_schema;
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    fn test_schema(id: u64, name: &str, pk: &str) -> Arc<TableSchema> {
        let mut s = make_schema(id, name, false, 100, 100);
        s.key_schema.partition_key.name = pk.to_owned();
        Arc::new(s)
    }

    fn internal_err(msg: &str) -> DynamoError {
        DynamoError::new(DynamoErrorCode::InternalServerError, msg)
    }

    #[test]
    fn singleflight_coalesces_concurrent_refreshes_and_converges_stale_callers() {
        let coalescer = Arc::new(SchemaRefreshCoalescer::new(
            16,
            SCHEMA_MISMATCH_REFRESH_COOLDOWN,
        ));
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let v2 = test_schema(2, "orders", "user_id");

        let c_leader = Arc::clone(&coalescer);
        let calls_leader = Arc::clone(&calls);
        let entered_leader = Arc::clone(&entered);
        let release_leader = Arc::clone(&release);
        let v2_leader = Arc::clone(&v2);
        let leader_handle = std::thread::spawn(move || {
            c_leader.refresh("orders", || {
                calls_leader.fetch_add(1, Ordering::SeqCst);
                entered_leader.wait();
                release_leader.wait();
                Ok(v2_leader)
            })
        });

        // Wait until the leader is inside `fetch` with no locks held.
        entered.wait();

        let mut waiters = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&coalescer);
            let cnt = Arc::clone(&calls);
            waiters.push(std::thread::spawn(move || {
                c.refresh("orders", || {
                    cnt.fetch_add(1, Ordering::SeqCst);
                    Err(internal_err("waiter must not invoke fetch"))
                })
            }));
        }

        // Wait deterministically until all 4 waiters have attached to the in-flight cell.
        coalescer.wait_for_waiters("orders", 4);
        release.wait();

        let leader_res = leader_handle.join().unwrap().unwrap().unwrap();
        assert!(Arc::ptr_eq(&leader_res, &v2));
        for h in waiters {
            let res = h.join().unwrap().unwrap().unwrap();
            assert!(Arc::ptr_eq(&res, &v2));
        }

        // Subsequent stale-V1 caller inside the 1s cooldown window also gets V2 with 0 RPCs.
        let cooldown_res = coalescer
            .refresh("orders", || {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(internal_err("cooldown hit must not invoke fetch"))
            })
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&cooldown_res, &v2));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Local DDL invalidation clears cooldown and allows the next refresh.
        coalescer.invalidate("orders");
        let v3 = test_schema(3, "orders", "acct_id");
        let after_inv = coalescer
            .refresh("orders", || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(Arc::clone(&v3))
            })
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&after_inv, &v3));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn transient_error_does_not_poison_cooldown_and_wakes_waiters() {
        let coalescer = Arc::new(SchemaRefreshCoalescer::new(
            16,
            SCHEMA_MISMATCH_REFRESH_COOLDOWN,
        ));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        let c_leader = Arc::clone(&coalescer);
        let e_leader = Arc::clone(&entered);
        let r_leader = Arc::clone(&release);
        let leader = std::thread::spawn(move || {
            c_leader.refresh("orders", || {
                e_leader.wait();
                r_leader.wait();
                Err(internal_err("transient rpc error"))
            })
        });

        entered.wait();
        let c_waiter = Arc::clone(&coalescer);
        let waiter = std::thread::spawn(move || {
            c_waiter.refresh("orders", || unreachable!("waiter joins leader"))
        });

        coalescer.wait_for_waiters("orders", 1);
        release.wait();

        assert!(leader.join().unwrap().is_err());
        assert!(waiter.join().unwrap().unwrap().is_none());

        // Immediately after transient failure, next caller is NOT blocked by cooldown.
        let v2 = test_schema(2, "orders", "pk");
        let recovered = coalescer
            .refresh("orders", || Ok(Arc::clone(&v2)))
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&recovered, &v2));
    }

    #[test]
    fn leader_panic_wakes_waiters_and_does_not_poison_cooldown() {
        let coalescer = Arc::new(SchemaRefreshCoalescer::new(
            16,
            SCHEMA_MISMATCH_REFRESH_COOLDOWN,
        ));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        let c_leader = Arc::clone(&coalescer);
        let e_leader = Arc::clone(&entered);
        let r_leader = Arc::clone(&release);
        let leader = std::thread::spawn(move || {
            let _ = c_leader.refresh("orders", || -> Result<Arc<TableSchema>, DynamoError> {
                e_leader.wait();
                r_leader.wait();
                panic!("simulated leader panic");
            });
        });

        entered.wait();
        let c_waiter = Arc::clone(&coalescer);
        let waiter = std::thread::spawn(move || {
            c_waiter.refresh("orders", || unreachable!("waiter joins leader"))
        });

        coalescer.wait_for_waiters("orders", 1);
        release.wait();

        assert!(leader.join().is_err());
        assert!(waiter.join().unwrap().unwrap().is_none());

        // Coalescer remains healthy and unpoisoned after leader unwind.
        let v2 = test_schema(2, "orders", "pk");
        let next = coalescer
            .refresh("orders", || Ok(Arc::clone(&v2)))
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&next, &v2));
    }

    #[test]
    fn definitive_not_found_caches_cooldown_and_suppresses_repeat_rpcs() {
        let coalescer = SchemaRefreshCoalescer::new(16, SCHEMA_MISMATCH_REFRESH_COOLDOWN);
        let calls = AtomicUsize::new(0);
        let err = coalescer
            .refresh("missing", || {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(DynamoError::new(
                    DynamoErrorCode::ResourceNotFoundException,
                    "table not found",
                ))
            })
            .unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::ResourceNotFoundException);
        let second = coalescer
            .refresh("missing", || {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(internal_err("must hit NotFound cooldown"))
            })
            .unwrap();
        assert!(second.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn waiter_timeout_and_capacity_bounds_never_wedge_or_grow_unbounded() {
        let coalescer = Arc::new(SchemaRefreshCoalescer::with_wait_timeout(
            1,
            SCHEMA_MISMATCH_REFRESH_COOLDOWN,
            Duration::from_millis(25),
        ));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let v1 = test_schema(1, "t1", "pk");

        let c_leader = Arc::clone(&coalescer);
        let e_leader = Arc::clone(&entered);
        let r_leader = Arc::clone(&release);
        let v1_leader = Arc::clone(&v1);
        let leader = std::thread::spawn(move || {
            c_leader.refresh("t1", || {
                e_leader.wait();
                r_leader.wait();
                Ok(v1_leader)
            })
        });

        entered.wait();
        // Second distinct table hits max_entries == 1 capacity cap and returns Ok(None) without RPC.
        let cap_hit = coalescer
            .refresh("t2", || {
                Err(internal_err("must not invoke when inflight full"))
            })
            .unwrap();
        assert!(cap_hit.is_none());

        // Waiter on "t1" times out cleanly after 25ms without wedging.
        let timed_out = coalescer
            .refresh("t1", || Err(internal_err("waiter must not invoke")))
            .unwrap();
        assert!(timed_out.is_none());

        release.wait();
        let res = leader.join().unwrap().unwrap().unwrap();
        assert!(Arc::ptr_eq(&res, &v1));
    }
}
