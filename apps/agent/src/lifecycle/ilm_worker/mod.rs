#![forbid(unsafe_code)]
//! Background Information Lifecycle Management (ILM) execution worker for `gamja-agent`.
//!
//! Periodically fetches `IlmPolicy` definitions from `gamja-controller` (fail-safe on transient
//! controller outages by preserving last-known policies), evaluates objects per policy dataset in
//! bounded batches via [`pool::IlmEvaluator`], strictly skips internal system keys and active
//! WORM-locked objects, executes [`IlmAction::Expire`] via CAS versioned deletion, and durably
//! records [`IlmAction::TransitionCold`] storage-class markers + audit/telemetry counters.

mod eval;
mod execute;

use crate::catalog::Catalog;
use arc_swap::ArcSwap;
use contracts::{
    ObjectService,
    ops::{IlmAction as WireIlmAction, IlmPolicy, IlmRule as WireIlmRule},
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, ObjectVersion, Result, time::now_ms};
use parking_lot::Mutex;
use pool::{IlmAction, IlmRule, IntoPoolStorageAccess, MicroStoreRouter, PoolStorageAccess};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::ControllerClient;

/// Internal KV prefix (under `OPS_KEY_PREFIX = b"\x82ops/"`) recording objects transitioned to
/// cold storage class: `\x82ops/ilm/cold/<dataset_u64_be>/<key>` -> `[version:32][ts_ms:8]`.
pub(super) const ILM_COLD_MARKER_PREFIX: &[u8] = b"\x82ops/ilm/cold/";
pub(super) const COLD_MARKER_LEN: usize = 40;
pub(super) const STORAGE_CLASS_META_KEY: &str = "x-gamja-storage-class";

/// Outcome summary of one bounded ILM evaluation & execution tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IlmTickReport {
    pub policies_evaluated: usize,
    pub objects_scanned: usize,
    pub expired_objects: usize,
    pub expired_bytes: u64,
    pub transitioned_objects: usize,
    pub transitioned_bytes: u64,
    pub skipped_internal: usize,
    pub skipped_worm: usize,
    pub skipped_untracked: usize,
    pub skipped_conflict: usize,
}

/// Cumulative lock-free telemetry snapshot for [`AgentIlmRuntime`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IlmStats {
    pub ticks_total: u64,
    pub policies_evaluated_total: u64,
    pub objects_scanned_total: u64,
    pub expired_objects_total: u64,
    pub expired_bytes_total: u64,
    pub transitioned_objects_total: u64,
    pub transitioned_bytes_total: u64,
    pub skipped_internal_total: u64,
    pub skipped_worm_total: u64,
    pub controller_sync_errors_total: u64,
    pub last_sync_ok_ms: u64,
    pub last_tick_ms: u64,
}

#[derive(Default)]
pub(super) struct IlmCounters {
    pub(super) ticks_total: AtomicU64,
    pub(super) policies_evaluated_total: AtomicU64,
    pub(super) objects_scanned_total: AtomicU64,
    pub(super) expired_objects_total: AtomicU64,
    pub(super) expired_bytes_total: AtomicU64,
    pub(super) transitioned_objects_total: AtomicU64,
    pub(super) transitioned_bytes_total: AtomicU64,
    pub(super) skipped_internal_total: AtomicU64,
    pub(super) skipped_worm_total: AtomicU64,
    pub(super) controller_sync_errors_total: AtomicU64,
    pub(super) last_sync_ok_ms: AtomicU64,
    pub(super) last_tick_ms: AtomicU64,
}

impl IlmCounters {
    pub(super) fn snapshot(&self) -> IlmStats {
        IlmStats {
            ticks_total: self.ticks_total.load(Ordering::Acquire),
            policies_evaluated_total: self.policies_evaluated_total.load(Ordering::Acquire),
            objects_scanned_total: self.objects_scanned_total.load(Ordering::Acquire),
            expired_objects_total: self.expired_objects_total.load(Ordering::Acquire),
            expired_bytes_total: self.expired_bytes_total.load(Ordering::Acquire),
            transitioned_objects_total: self.transitioned_objects_total.load(Ordering::Acquire),
            transitioned_bytes_total: self.transitioned_bytes_total.load(Ordering::Acquire),
            skipped_internal_total: self.skipped_internal_total.load(Ordering::Acquire),
            skipped_worm_total: self.skipped_worm_total.load(Ordering::Acquire),
            controller_sync_errors_total: self.controller_sync_errors_total.load(Ordering::Acquire),
            last_sync_ok_ms: self.last_sync_ok_ms.load(Ordering::Acquire),
            last_tick_ms: self.last_tick_ms.load(Ordering::Acquire),
        }
    }

    pub(super) fn record_tick(&self, now_ms: u64, report: &IlmTickReport) {
        self.ticks_total.fetch_add(1, Ordering::AcqRel);
        self.policies_evaluated_total
            .fetch_add(report.policies_evaluated as u64, Ordering::AcqRel);
        self.objects_scanned_total
            .fetch_add(report.objects_scanned as u64, Ordering::AcqRel);
        self.expired_objects_total
            .fetch_add(report.expired_objects as u64, Ordering::AcqRel);
        self.expired_bytes_total
            .fetch_add(report.expired_bytes, Ordering::AcqRel);
        self.transitioned_objects_total
            .fetch_add(report.transitioned_objects as u64, Ordering::AcqRel);
        self.transitioned_bytes_total
            .fetch_add(report.transitioned_bytes, Ordering::AcqRel);
        self.skipped_internal_total
            .fetch_add(report.skipped_internal as u64, Ordering::AcqRel);
        self.skipped_worm_total
            .fetch_add(report.skipped_worm as u64, Ordering::AcqRel);
        self.last_tick_ms.store(now_ms, Ordering::Release);
    }
}

/// Agent-local ILM execution runtime backed by [`pool::IlmEvaluator`], [`MicroStoreRouter`],
/// and `ObjectService`.
pub struct AgentIlmRuntime {
    pub(super) router: Arc<MicroStoreRouter>,
    pub(super) pool_runtime: Arc<pool::approval::Runtime>,
    pub(super) catalog: Arc<Catalog>,
    pub(super) objects: Arc<dyn ObjectService>,
    pub(super) batch_size: usize,
    pub(super) policies: ArcSwap<Vec<IlmPolicy>>,
    pub(super) cursors: Mutex<BTreeMap<(String, u64), Option<String>>>,
    pub(super) counters: IlmCounters,
}

impl AgentIlmRuntime {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        pool_runtime: Arc<pool::approval::Runtime>,
        catalog: Arc<Catalog>,
        objects: Arc<dyn ObjectService>,
        batch_size: usize,
    ) -> Self {
        Self {
            router,
            pool_runtime,
            catalog,
            objects,
            batch_size: batch_size.clamp(1, 4096),
            policies: ArcSwap::from_pointee(Vec::new()),
            cursors: Mutex::new(BTreeMap::new()),
            counters: IlmCounters::default(),
        }
    }

    pub(super) fn storage_for_dataset(
        &self,
        dataset: DatasetId,
    ) -> Result<Arc<dyn PoolStorageAccess>> {
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        Ok(Arc::clone(&shard.store).into_storage_access())
    }

    pub fn stats(&self) -> IlmStats {
        self.counters.snapshot()
    }

    pub fn active_policies(&self) -> Vec<IlmPolicy> {
        (**self.policies.load()).clone()
    }

    /// Atomically replace active ILM policies after full validation.
    pub fn sync_policies(&self, policies: &[IlmPolicy]) -> Result<usize> {
        for policy in policies {
            policy.validate()?;
        }
        let active_ids: BTreeSet<&str> = policies.iter().map(|p| p.policy_id.as_str()).collect();
        self.cursors
            .lock()
            .retain(|(pid, _), _| active_ids.contains(pid.as_str()));
        self.policies.store(Arc::new(policies.to_vec()));
        self.counters
            .last_sync_ok_ms
            .store(now_ms(), Ordering::Release);
        Ok(policies.len())
    }

    /// Pull the latest `IlmPolicy` list from `gamja-controller`.
    ///
    /// Fail-safe on transient outages or invalid snapshots: preserves last-known policies
    /// untouched and returns `false` so the caller retries on the next tick.
    pub fn sync_from_controller(&self, controller: &ControllerClient) -> bool {
        let fetched = match controller.list_ilm_policies() {
            Ok(list) => list,
            Err(err) => {
                self.counters
                    .controller_sync_errors_total
                    .fetch_add(1, Ordering::AcqRel);
                model::log::warn(
                    "gamja-agent",
                    "controller ILM policy sync failed; preserving last-known policies",
                    &[model::log::Field::display("error", &err)],
                );
                return false;
            }
        };
        match self.sync_policies(&fetched) {
            Ok(_) => true,
            Err(err) => {
                self.counters
                    .controller_sync_errors_total
                    .fetch_add(1, Ordering::AcqRel);
                model::log::warn(
                    "gamja-agent",
                    "controller ILM policy snapshot invalid; preserving last-known policies",
                    &[model::log::Field::display("error", &err)],
                );
                false
            }
        }
    }

    /// Returns `true` when `(dataset, key)` at `version` has a durable cold-transition marker.
    pub fn is_marked_cold(
        &self,
        dataset: DatasetId,
        key: &str,
        version: ObjectVersion,
    ) -> Result<bool> {
        let storage = self.storage_for_dataset(dataset)?;
        let Some(raw) = storage.get(&ilm_cold_marker_key(dataset, key))? else {
            return Ok(false);
        };
        Ok(raw.len() == COLD_MARKER_LEN && raw[..32] == version.0)
    }

    /// Execute one bounded ILM sweep at current wall-clock time (`model::time::now_ms()`).
    pub fn tick_once(&self) -> Result<IlmTickReport> {
        self.tick_at(now_ms(), None)
    }
}

/// Periodic background ILM worker loop cleanly honoring `ShutdownSignal`.
pub(crate) fn ilm_worker_loop(
    controller: ControllerClient,
    runtime: Arc<AgentIlmRuntime>,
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
                "background ILM tick skipped",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
}

pub(super) fn to_pool_rule(rule: &WireIlmRule) -> IlmRule {
    let action = match rule.action {
        WireIlmAction::TransitionCold { after_days } => IlmAction::TransitionCold { after_days },
        WireIlmAction::Expire { after_days } => IlmAction::Expire { after_days },
    };
    IlmRule {
        id: rule.id.clone(),
        prefix: rule.prefix.clone(),
        action,
        enabled: rule.enabled,
    }
}

pub(super) fn ilm_cold_marker_key(dataset: DatasetId, key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ILM_COLD_MARKER_PREFIX.len() + 8 + 1 + key.len());
    out.extend_from_slice(ILM_COLD_MARKER_PREFIX);
    out.extend_from_slice(&dataset.0.to_be_bytes());
    out.push(b'/');
    out.extend_from_slice(key.as_bytes());
    out
}
