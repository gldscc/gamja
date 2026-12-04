#![forbid(unsafe_code)]
//! Background Snapshot Scheduler worker for `gamja-agent`.
//!
//! Periodically fetches active `SnapshotSchedule` policies from `gamja-controller` (fail-safe on
//! transient outages by preserving last-known schedules), evaluates schedule due state and
//! retention pruning via [`pool::SnapshotScheduleEvaluator`], tracks per-schedule last-run
//! timestamps and deterministic window IDs durably in `volume::Store` (`\x82ops/snap_sched/`) so
//! restarts and failovers never double-trigger within the same interval, and creates/prunes real
//! checksum-verified snapshots via [`pool::WormLockStore`].

use super::dataset::{
    LIFECYCLE_WRITE_WAIT, ResolvedDataset, SCHEDULED_SNAPSHOT_SEALED_BY, bounded_reason,
    bounded_scope, resolve_target_datasets, scheduled_principal_id, scheduled_snapshot_id,
    snap_sched_state_key, to_pool_schedule_policy,
};
use crate::catalog::Catalog;
use arc_swap::ArcSwap;
use contracts::{
    ObjectService,
    ops::SnapshotSchedule,
    security_shield::{WormLockRecord, WormLockTarget},
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, Result, binary::read_u64_be, time::now_ms};
use pool::{
    BackupObjectInput, PoolStorageAccess, SealWormSnapshotReq, SnapshotRecord,
    SnapshotScheduleEvaluator, SnapshotSchedulePolicy, WormLockStore,
    quota_ilm::is_internal_system_key,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::ControllerClient;

const SNAP_SCHED_STATE_LEN: usize = 16;

/// Bounded per-snapshot object payload capture limits to protect data-plane memory.
const MAX_SNAPSHOT_OBJECTS: usize = 4096;
const MAX_SNAPSHOT_BYTES: u64 = 32 * 1024 * 1024;
const LIST_PAGE_LIMIT: usize = contracts::MAX_OBJECT_BATCH;

struct ScheduleEvalContext<'a> {
    worm: &'a WormLockStore,
    schedule: &'a SnapshotSchedule,
    target: &'a ResolvedDataset,
    is_wildcard: bool,
    existing_locks: &'a [WormLockRecord],
    now_ms: u64,
}

/// Durable per-schedule last-run watermark preventing duplicate runs across restarts/failovers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScheduleRunState {
    last_run_ms: u64,
    last_window_id: u64,
}

/// Outcome summary of one snapshot scheduler evaluation tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotTickReport {
    pub schedules_evaluated: usize,
    pub snapshots_created: usize,
    pub snapshots_pruned: usize,
    pub skipped_disabled: usize,
    pub skipped_not_due: usize,
    pub skipped_already_ran: usize,
    pub skipped_missing_dataset: usize,
}

/// Cumulative lock-free telemetry snapshot for [`AgentSnapshotRuntime`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotSchedulerStats {
    pub ticks_total: u64,
    pub snapshots_created_total: u64,
    pub snapshots_pruned_total: u64,
    pub controller_sync_errors_total: u64,
    pub last_sync_ok_ms: u64,
    pub last_tick_ms: u64,
}

#[derive(Default)]
struct SnapshotCounters {
    ticks_total: AtomicU64,
    snapshots_created_total: AtomicU64,
    snapshots_pruned_total: AtomicU64,
    controller_sync_errors_total: AtomicU64,
    last_sync_ok_ms: AtomicU64,
    last_tick_ms: AtomicU64,
}

impl SnapshotCounters {
    fn snapshot(&self) -> SnapshotSchedulerStats {
        SnapshotSchedulerStats {
            ticks_total: self.ticks_total.load(Ordering::Acquire),
            snapshots_created_total: self.snapshots_created_total.load(Ordering::Acquire),
            snapshots_pruned_total: self.snapshots_pruned_total.load(Ordering::Acquire),
            controller_sync_errors_total: self.controller_sync_errors_total.load(Ordering::Acquire),
            last_sync_ok_ms: self.last_sync_ok_ms.load(Ordering::Acquire),
            last_tick_ms: self.last_tick_ms.load(Ordering::Acquire),
        }
    }

    fn record_tick(&self, now_ms: u64, report: &SnapshotTickReport) {
        self.ticks_total.fetch_add(1, Ordering::AcqRel);
        self.snapshots_created_total
            .fetch_add(report.snapshots_created as u64, Ordering::AcqRel);
        self.snapshots_pruned_total
            .fetch_add(report.snapshots_pruned as u64, Ordering::AcqRel);
        self.last_tick_ms.store(now_ms, Ordering::Release);
    }
}

/// Agent-local scheduled snapshot executor backed by [`pool::SnapshotScheduleEvaluator`] and
/// [`pool::WormLockStore`].
pub struct AgentSnapshotRuntime {
    storage: Arc<dyn PoolStorageAccess>,
    pool_runtime: Arc<pool::approval::Runtime>,
    catalog: Arc<Catalog>,
    objects: Arc<dyn ObjectService>,
    schedules: ArcSwap<Vec<SnapshotSchedule>>,
    counters: SnapshotCounters,
}

impl AgentSnapshotRuntime {
    pub fn new(
        storage: Arc<dyn PoolStorageAccess>,
        pool_runtime: Arc<pool::approval::Runtime>,
        catalog: Arc<Catalog>,
        objects: Arc<dyn ObjectService>,
    ) -> Self {
        Self {
            storage,
            pool_runtime,
            catalog,
            objects,
            schedules: ArcSwap::from_pointee(Vec::new()),
            counters: SnapshotCounters::default(),
        }
    }

    pub fn stats(&self) -> SnapshotSchedulerStats {
        self.counters.snapshot()
    }

    pub fn active_schedules(&self) -> Vec<SnapshotSchedule> {
        (**self.schedules.load()).clone()
    }

    /// Atomically replace active snapshot schedules after full validation.
    pub fn sync_schedules(&self, schedules: &[SnapshotSchedule]) -> Result<usize> {
        for schedule in schedules {
            schedule.validate()?;
        }
        self.schedules.store(Arc::new(schedules.to_vec()));
        self.counters
            .last_sync_ok_ms
            .store(now_ms(), Ordering::Release);
        Ok(schedules.len())
    }

    /// Pull the latest `SnapshotSchedule` list from `gamja-controller`.
    ///
    /// Fail-safe on transient outages or invalid snapshots: preserves last-known schedules
    /// untouched and returns `false` so the caller retries on the next tick.
    pub fn sync_from_controller(&self, controller: &ControllerClient) -> bool {
        let fetched = match controller.list_snapshot_schedules() {
            Ok(list) => list,
            Err(err) => {
                self.counters
                    .controller_sync_errors_total
                    .fetch_add(1, Ordering::AcqRel);
                model::log::warn(
                    "gamja-agent",
                    "controller snapshot schedule sync failed; preserving last-known schedules",
                    &[model::log::Field::display("error", &err)],
                );
                return false;
            }
        };
        match self.sync_schedules(&fetched) {
            Ok(_) => true,
            Err(err) => {
                self.counters
                    .controller_sync_errors_total
                    .fetch_add(1, Ordering::AcqRel);
                model::log::warn(
                    "gamja-agent",
                    "controller snapshot schedule snapshot invalid; preserving last-known schedules",
                    &[model::log::Field::display("error", &err)],
                );
                false
            }
        }
    }

    /// List all persisted scheduled snapshots currently stored for `schedule_id`, sorted oldest
    /// to newest by `sealed_at_ms`.
    pub fn list_schedule_snapshots(&self, schedule_id: &str) -> Result<Vec<WormLockRecord>> {
        let principal = scheduled_principal_id(schedule_id);
        let worm = WormLockStore::new(Arc::clone(&self.storage));
        let mut locks: Vec<WormLockRecord> = worm
            .list_worm_locks()?
            .into_iter()
            .filter(|lock| {
                lock.sealed_by == SCHEDULED_SNAPSHOT_SEALED_BY
                    && lock.target.principal_id == principal
            })
            .collect();
        locks.sort_by(|a, b| {
            a.sealed_at_ms
                .cmp(&b.sealed_at_ms)
                .then_with(|| a.lock_id.cmp(&b.lock_id))
        });
        Ok(locks)
    }

    /// Execute one scheduler evaluation tick at current wall-clock time (`model::time::now_ms()`).
    pub fn tick_once(&self) -> Result<SnapshotTickReport> {
        self.tick_at(now_ms(), None)
    }

    /// Execute one deterministic scheduler evaluation tick at `now_ms`, honoring optional `signal`.
    pub fn tick_at(
        &self,
        now_ms: u64,
        signal: Option<&ShutdownSignal>,
    ) -> Result<SnapshotTickReport> {
        let mut report = SnapshotTickReport::default();
        if self.storage.is_fenced() || self.storage.is_draining() || self.pool_runtime.is_follower()
        {
            return Ok(report);
        }

        let schedules = self.schedules.load();
        if schedules.is_empty() {
            self.counters.record_tick(now_ms, &report);
            return Ok(report);
        }

        let worm = WormLockStore::new(Arc::clone(&self.storage));
        let existing_locks = worm.list_worm_locks()?;

        for schedule in schedules.iter() {
            if signal.is_some_and(ShutdownSignal::is_stopped) {
                break;
            }
            if schedule.validate().is_err() {
                continue;
            }
            if !schedule.enabled {
                report.skipped_disabled += 1;
                continue;
            }
            let targets = resolve_target_datasets(&self.catalog, &schedule.dataset);
            if targets.is_empty() {
                report.skipped_missing_dataset += 1;
                continue;
            }
            let is_wildcard = schedule.dataset.trim() == "*";
            for target in &targets {
                if signal.is_some_and(ShutdownSignal::is_stopped) {
                    break;
                }
                let ctx = ScheduleEvalContext {
                    worm: &worm,
                    schedule,
                    target,
                    is_wildcard,
                    existing_locks: &existing_locks,
                    now_ms,
                };
                self.evaluate_schedule_target(&ctx, &mut report)?;
            }
        }

        self.counters.record_tick(now_ms, &report);
        Ok(report)
    }

    fn evaluate_schedule_target(
        &self,
        ctx: &ScheduleEvalContext<'_>,
        report: &mut SnapshotTickReport,
    ) -> Result<()> {
        report.schedules_evaluated += 1;
        let sched_key = if ctx.is_wildcard {
            format!("{}#ds{}", ctx.schedule.schedule_id, ctx.target.dataset_id.0)
        } else {
            ctx.schedule.schedule_id.clone()
        };
        let principal = scheduled_principal_id(&sched_key);
        let interval_ms = ctx.schedule.interval_secs.saturating_mul(1000).max(1);
        let window_id = ctx.now_ms / interval_ms;
        let durable_state = self.load_run_state(&sched_key)?;

        let mut records: Vec<SnapshotRecord> = ctx
            .existing_locks
            .iter()
            .filter(|lock| {
                lock.sealed_by == SCHEDULED_SNAPSHOT_SEALED_BY
                    && lock.target.principal_id == principal
            })
            .map(|lock| SnapshotRecord {
                snapshot_id: lock.lock_id.clone(),
                dataset_id: ctx.target.dataset_id.0,
                created_at_ms: lock.sealed_at_ms,
                generation: lock.target.base_generation,
                size_bytes: 0,
            })
            .collect();

        let policy = to_pool_schedule_policy(ctx.schedule, ctx.target.dataset_id);
        let effective_last_ms = [
            ctx.schedule.last_run_ms,
            durable_state.map(|s| s.last_run_ms),
            records.iter().map(|r| r.created_at_ms).max(),
        ]
        .into_iter()
        .flatten()
        .max();

        let (due, _) = SnapshotScheduleEvaluator::is_due(&policy, effective_last_ms, ctx.now_ms)?;
        let snap_id = scheduled_snapshot_id(&sched_key, window_id);
        let already_ran_window = durable_state.is_some_and(|s| s.last_window_id == window_id)
            || records.iter().any(|r| r.snapshot_id == snap_id);

        if due && !already_ran_window {
            if let Some(created) = self.create_scheduled_snapshot(ctx, &snap_id, &principal)? {
                self.save_run_state(
                    &sched_key,
                    ScheduleRunState {
                        last_run_ms: ctx.now_ms,
                        last_window_id: window_id,
                    },
                )?;
                records.push(SnapshotRecord {
                    snapshot_id: created.lock_id,
                    dataset_id: ctx.target.dataset_id.0,
                    created_at_ms: created.sealed_at_ms,
                    generation: created.target.base_generation,
                    size_bytes: 0,
                });
                report.snapshots_created += 1;
            } else {
                report.skipped_already_ran += 1;
            }
        } else if already_ran_window {
            report.skipped_already_ran += 1;
        } else {
            report.skipped_not_due += 1;
        }

        self.prune_retention(ctx.worm, &policy, &records, ctx.now_ms, report)
    }

    fn create_scheduled_snapshot(
        &self,
        ctx: &ScheduleEvalContext<'_>,
        snap_id: &str,
        principal: &str,
    ) -> Result<Option<WormLockRecord>> {
        let base_generation = ctx.worm.capture_baseline_snapshot()?;
        let objects = self.collect_dataset_objects(ctx.target.dataset_id)?;
        let req = SealWormSnapshotReq {
            lock_id: snap_id.to_owned(),
            target: WormLockTarget {
                scope: bounded_scope(ctx.target),
                snapshot_id: snap_id.to_owned(),
                branch_id: None,
                base_generation,
                principal_id: principal.to_owned(),
                reason: bounded_reason(&ctx.schedule.schedule_id),
            },
            sealed_at_ms: ctx.now_ms,
            // Minimum valid retention (1s) so retention pruning (`keep_last` / `max_age_secs`)
            // can cleanly expire superseded snapshots once a newer interval arrives.
            retain_secs: 1,
            sealed_by: SCHEDULED_SNAPSHOT_SEALED_BY.to_owned(),
            objects,
            pinned_receipts: Vec::new(),
        };
        match ctx.worm.seal_worm_snapshot(&req) {
            Ok(record) => {
                model::log::info(
                    "gamja-agent",
                    "scheduled snapshot created",
                    &[
                        model::log::Field::str("schedule_id", &ctx.schedule.schedule_id),
                        model::log::Field::str("snapshot_id", &record.lock_id),
                        model::log::Field::str("dataset", &ctx.target.name),
                        model::log::Field::u64("dataset_id", ctx.target.dataset_id.0),
                        model::log::Field::u64("generation", record.target.base_generation),
                        model::log::Field::u64("sealed_at_ms", record.sealed_at_ms),
                    ],
                );
                Ok(Some(record))
            }
            Err(Error::Conflict(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn prune_retention(
        &self,
        worm: &WormLockStore,
        policy: &SnapshotSchedulePolicy,
        records: &[SnapshotRecord],
        now_ms: u64,
        report: &mut SnapshotTickReport,
    ) -> Result<()> {
        let (_, prune_ids) = SnapshotScheduleEvaluator::plan_retention(policy, records, now_ms)?;
        for prune_id in prune_ids {
            match worm.delete_or_expire_worm_lock(&prune_id, now_ms) {
                Ok(_) => {
                    report.snapshots_pruned += 1;
                    model::log::info(
                        "gamja-agent",
                        "scheduled snapshot pruned by retention policy",
                        &[
                            model::log::Field::str("schedule_id", &policy.policy_id),
                            model::log::Field::str("snapshot_id", &prune_id),
                            model::log::Field::u64("dataset_id", policy.dataset_id),
                        ],
                    );
                }
                Err(Error::NotFound) | Err(Error::Unauthorized) => {}
                Err(err) => {
                    model::log::warn(
                        "gamja-agent",
                        "scheduled snapshot retention prune skipped",
                        &[
                            model::log::Field::str("schedule_id", &policy.policy_id),
                            model::log::Field::str("snapshot_id", &prune_id),
                            model::log::Field::display("error", &err),
                        ],
                    );
                }
            }
        }
        Ok(())
    }

    fn collect_dataset_objects(&self, dataset: DatasetId) -> Result<Vec<BackupObjectInput>> {
        let mut out = Vec::new();
        let mut total_bytes = 0u64;
        let mut after: Option<String> = None;

        while out.len() < MAX_SNAPSHOT_OBJECTS {
            let page =
                match self
                    .objects
                    .list_objects(dataset, "", after.as_deref(), LIST_PAGE_LIMIT)
                {
                    Ok(page) => page,
                    Err(Error::NotFound) => break,
                    Err(err) => return Err(err),
                };
            if page.objects.is_empty() {
                break;
            }
            for obj in &page.objects {
                if out.len() >= MAX_SNAPSHOT_OBJECTS {
                    break;
                }
                if is_internal_system_key(obj.key.as_bytes()) {
                    continue;
                }
                if total_bytes.saturating_add(obj.size) > MAX_SNAPSHOT_BYTES {
                    return Ok(out);
                }
                let mut payload = Vec::with_capacity(obj.size as usize);
                match self.objects.get_range(obj, 0, obj.size, &mut payload) {
                    Ok(()) => {
                        total_bytes = total_bytes.saturating_add(payload.len() as u64);
                        out.push(BackupObjectInput {
                            dataset_id: obj.dataset_id.0,
                            key: obj.key.clone(),
                            generation: obj.generation,
                            payload,
                        });
                    }
                    Err(Error::NotFound) => continue,
                    Err(err) => return Err(err),
                }
            }
            after = page.next_cursor;
            if after.is_none() {
                break;
            }
        }
        Ok(out)
    }

    fn load_run_state(&self, schedule_key: &str) -> Result<Option<ScheduleRunState>> {
        let key = snap_sched_state_key(schedule_key);
        let Some(raw) = self.storage.get(&key)? else {
            return Ok(None);
        };
        if raw.len() != SNAP_SCHED_STATE_LEN {
            return Err(Error::Corruption(
                "corrupt snapshot schedule run state".into(),
            ));
        }
        Ok(Some(ScheduleRunState {
            last_run_ms: read_u64_be(&raw[..8])?,
            last_window_id: read_u64_be(&raw[8..16])?,
        }))
    }

    fn save_run_state(&self, schedule_key: &str, state: ScheduleRunState) -> Result<()> {
        let key = snap_sched_state_key(schedule_key);
        let mut buf = [0u8; SNAP_SCHED_STATE_LEN];
        buf[..8].copy_from_slice(&state.last_run_ms.to_be_bytes());
        buf[8..16].copy_from_slice(&state.last_window_id.to_be_bytes());
        self.storage
            .write_tx_wait(LIFECYCLE_WRITE_WAIT, &mut |tx| tx.put(&key, &buf))
    }
}

/// Periodic background snapshot scheduler loop cleanly honoring `ShutdownSignal`.
pub(crate) fn snapshot_worker_loop(
    controller: ControllerClient,
    runtime: Arc<AgentSnapshotRuntime>,
    interval: Duration,
    signal: ShutdownSignal,
) {
    while signal.wait_interval(interval) {
        if signal.is_stopped() {
            break;
        }
        let _ = runtime.sync_from_controller(&controller);
        if signal.is_stopped() {
            break;
        }
        if let Err(err) = runtime.tick_at(now_ms(), Some(&signal)) {
            model::log::warn(
                "gamja-agent",
                "background snapshot scheduler tick skipped",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
}
