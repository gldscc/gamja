#![forbid(unsafe_code)]
//! Background Information Lifecycle Management (ILM) execution worker for `gamja-agent`.
//!
//! Periodically fetches `IlmPolicy` definitions from `gamja-controller` (fail-safe on transient
//! controller outages by preserving last-known policies), evaluates objects per policy dataset in
//! bounded batches via [`pool::IlmEvaluator`], strictly skips internal system keys and active
//! WORM-locked objects, executes [`IlmAction::Expire`] via CAS versioned deletion, and durably
//! records [`IlmAction::TransitionCold`] storage-class markers + audit/telemetry counters.

use super::{
    dataset::{LIFECYCLE_WRITE_WAIT, ResolvedDataset, resolve_target_datasets},
    worm_guard::{is_worm_protected, load_active_worm_locks, resolve_object_created_at_ms},
};
use crate::catalog::Catalog;
use arc_swap::ArcSwap;
use contracts::{
    ObjectService,
    object_meta::{self, ObjectMeta},
    ops::{IlmAction as WireIlmAction, IlmPolicy, IlmRule as WireIlmRule},
    security_shield::WormLockRecord,
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectVersion, Result, time::now_ms};
use parking_lot::Mutex;
use pool::{
    IlmAction, IlmEvaluator, IlmObject, IlmRule, IlmStorageClass, PoolStorageAccess,
    quota_ilm::is_internal_system_key,
};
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
const ILM_COLD_MARKER_PREFIX: &[u8] = b"\x82ops/ilm/cold/";
const COLD_MARKER_LEN: usize = 40;

const STORAGE_CLASS_META_KEY: &str = "x-gamja-storage-class";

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
struct IlmCounters {
    ticks_total: AtomicU64,
    policies_evaluated_total: AtomicU64,
    objects_scanned_total: AtomicU64,
    expired_objects_total: AtomicU64,
    expired_bytes_total: AtomicU64,
    transitioned_objects_total: AtomicU64,
    transitioned_bytes_total: AtomicU64,
    skipped_internal_total: AtomicU64,
    skipped_worm_total: AtomicU64,
    controller_sync_errors_total: AtomicU64,
    last_sync_ok_ms: AtomicU64,
    last_tick_ms: AtomicU64,
}

impl IlmCounters {
    fn snapshot(&self) -> IlmStats {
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

    fn record_tick(&self, now_ms: u64, report: &IlmTickReport) {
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

/// Agent-local ILM execution runtime backed by [`pool::IlmEvaluator`] and `ObjectService`.
pub struct AgentIlmRuntime {
    storage: Arc<dyn PoolStorageAccess>,
    pool_runtime: Arc<pool::approval::Runtime>,
    catalog: Arc<Catalog>,
    objects: Arc<dyn ObjectService>,
    batch_size: usize,
    policies: ArcSwap<Vec<IlmPolicy>>,
    cursors: Mutex<BTreeMap<(String, u64), Option<String>>>,
    counters: IlmCounters,
}

impl AgentIlmRuntime {
    pub fn new(
        storage: Arc<dyn PoolStorageAccess>,
        pool_runtime: Arc<pool::approval::Runtime>,
        catalog: Arc<Catalog>,
        objects: Arc<dyn ObjectService>,
        batch_size: usize,
    ) -> Self {
        Self {
            storage,
            pool_runtime,
            catalog,
            objects,
            batch_size: batch_size.clamp(1, 4096),
            policies: ArcSwap::from_pointee(Vec::new()),
            cursors: Mutex::new(BTreeMap::new()),
            counters: IlmCounters::default(),
        }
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
        let Some(raw) = self.storage.get(&ilm_cold_marker_key(dataset, key))? else {
            return Ok(false);
        };
        Ok(raw.len() == COLD_MARKER_LEN && raw[..32] == version.0)
    }

    /// Execute one bounded ILM sweep at current wall-clock time (`model::time::now_ms()`).
    pub fn tick_once(&self) -> Result<IlmTickReport> {
        self.tick_at(now_ms(), None)
    }

    /// Execute one bounded deterministic ILM sweep at `now_ms`, honoring optional `signal`.
    pub fn tick_at(&self, now_ms: u64, signal: Option<&ShutdownSignal>) -> Result<IlmTickReport> {
        let mut report = IlmTickReport::default();
        if self.storage.is_fenced() || self.storage.is_draining() || self.pool_runtime.is_follower()
        {
            return Ok(report);
        }

        let policies = self.policies.load();
        if policies.is_empty() {
            self.counters.record_tick(now_ms, &report);
            return Ok(report);
        }

        let active_worm_locks = load_active_worm_locks(&self.storage, now_ms)?;
        for policy in policies.iter() {
            if signal.is_some_and(ShutdownSignal::is_stopped) {
                break;
            }
            if policy.validate().is_err() || policy.rules.is_empty() {
                continue;
            }
            let targets = resolve_target_datasets(&self.catalog, &policy.dataset);
            if targets.is_empty() {
                continue;
            }
            report.policies_evaluated += 1;
            let pool_rules: Vec<IlmRule> = policy.rules.iter().map(to_pool_rule).collect();
            for target in &targets {
                if signal.is_some_and(ShutdownSignal::is_stopped) {
                    break;
                }
                self.evaluate_target_batch(
                    policy,
                    &pool_rules,
                    target,
                    &active_worm_locks,
                    now_ms,
                    &mut report,
                )?;
            }
        }

        self.counters.record_tick(now_ms, &report);
        Ok(report)
    }

    fn evaluate_target_batch(
        &self,
        policy: &IlmPolicy,
        pool_rules: &[IlmRule],
        target: &ResolvedDataset,
        active_worm_locks: &[WormLockRecord],
        now_ms: u64,
        report: &mut IlmTickReport,
    ) -> Result<()> {
        let cursor_key = (policy.policy_id.clone(), target.dataset_id.0);
        let mut after = self.cursors.lock().get(&cursor_key).cloned().flatten();

        let mut listed = Vec::with_capacity(self.batch_size.min(contracts::MAX_OBJECT_BATCH));
        while listed.len() < self.batch_size {
            let page_limit = (self.batch_size - listed.len()).min(contracts::MAX_OBJECT_BATCH);
            let page =
                match self
                    .objects
                    .list_objects(target.dataset_id, "", after.as_deref(), page_limit)
                {
                    Ok(page) => page,
                    Err(Error::NotFound) => return Ok(()),
                    Err(err) => return Err(err),
                };
            listed.extend(page.objects);
            after = page.next_cursor;
            if after.is_none() {
                break;
            }
        }
        self.cursors.lock().insert(cursor_key, after);

        let mut versions: BTreeMap<String, ObjectVersion> = BTreeMap::new();
        let mut candidates: Vec<IlmObject> = Vec::with_capacity(listed.len());

        for obj in &listed {
            report.objects_scanned += 1;
            if is_internal_system_key(obj.key.as_bytes()) {
                report.skipped_internal += 1;
                continue;
            }
            let decoded_meta = object_meta::decode(&obj.application_metadata)
                .ok()
                .flatten();
            if is_worm_protected(
                target,
                &obj.key,
                decoded_meta.as_ref(),
                active_worm_locks,
                now_ms,
            ) {
                report.skipped_worm += 1;
                continue;
            }
            let Some(created_at_ms) = resolve_object_created_at_ms(obj, decoded_meta.as_ref())
            else {
                report.skipped_untracked += 1;
                continue;
            };
            let storage_class = self.resolve_storage_class(obj, decoded_meta.as_ref())?;
            versions.insert(obj.key.clone(), obj.version);
            candidates.push(IlmObject {
                dataset_id: obj.dataset_id.0,
                key: obj.key.clone(),
                created_at_ms,
                size_bytes: obj.size,
                storage_class,
            });
        }

        let plan = IlmEvaluator::evaluate_for_storage(
            self.storage.as_ref(),
            pool_rules,
            &candidates,
            now_ms,
        )?;
        report.skipped_internal += plan.skipped_internal;

        self.execute_expirations(policy, target, &plan.to_expire, &versions, report);
        self.execute_transitions(policy, target, &plan.to_cold, &versions, now_ms, report);
        Ok(())
    }

    fn execute_expirations(
        &self,
        policy: &IlmPolicy,
        target: &ResolvedDataset,
        actions: &[pool::IlmPlannedAction],
        versions: &BTreeMap<String, ObjectVersion>,
        report: &mut IlmTickReport,
    ) {
        for action in actions {
            if is_internal_system_key(action.key.as_bytes()) {
                report.skipped_internal += 1;
                continue;
            }
            let Some(&version) = versions.get(&action.key) else {
                continue;
            };
            match self.objects.delete_object(
                target.dataset_id,
                &action.key,
                ObjectCondition::Version(version),
            ) {
                Ok(()) => {
                    let _ = self.delete_cold_marker(target.dataset_id, &action.key);
                    report.expired_objects += 1;
                    report.expired_bytes = report.expired_bytes.saturating_add(action.size_bytes);
                    model::log::info(
                        "gamja-agent",
                        "ilm object expired and deleted",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("rule_id", &action.rule_id),
                            model::log::Field::str("dataset", &target.name),
                            model::log::Field::u64("dataset_id", target.dataset_id.0),
                            model::log::Field::str("key", &action.key),
                            model::log::Field::u64("age_days", action.age_days),
                            model::log::Field::u64("size_bytes", action.size_bytes),
                        ],
                    );
                }
                Err(Error::Conflict(_)) | Err(Error::NotFound) => {
                    report.skipped_conflict += 1;
                }
                Err(err) => {
                    model::log::warn(
                        "gamja-agent",
                        "ilm expire deletion skipped due to storage error",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("key", &action.key),
                            model::log::Field::display("error", &err),
                        ],
                    );
                }
            }
        }
    }

    fn execute_transitions(
        &self,
        policy: &IlmPolicy,
        target: &ResolvedDataset,
        actions: &[pool::IlmPlannedAction],
        versions: &BTreeMap<String, ObjectVersion>,
        now_ms: u64,
        report: &mut IlmTickReport,
    ) {
        for action in actions {
            if is_internal_system_key(action.key.as_bytes()) {
                report.skipped_internal += 1;
                continue;
            }
            let Some(&version) = versions.get(&action.key) else {
                continue;
            };
            match self.write_cold_marker(target.dataset_id, &action.key, version, now_ms) {
                Ok(()) => {
                    report.transitioned_objects += 1;
                    report.transitioned_bytes =
                        report.transitioned_bytes.saturating_add(action.size_bytes);
                    model::log::info(
                        "gamja-agent",
                        "ilm object transitioned to cold storage class",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("rule_id", &action.rule_id),
                            model::log::Field::str("dataset", &target.name),
                            model::log::Field::u64("dataset_id", target.dataset_id.0),
                            model::log::Field::str("key", &action.key),
                            model::log::Field::u64("age_days", action.age_days),
                            model::log::Field::u64("size_bytes", action.size_bytes),
                        ],
                    );
                }
                Err(err) => {
                    model::log::warn(
                        "gamja-agent",
                        "ilm cold-tier transition marker write skipped",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("key", &action.key),
                            model::log::Field::display("error", &err),
                        ],
                    );
                }
            }
        }
    }

    fn resolve_storage_class(
        &self,
        obj: &ObjectInfo,
        meta: Option<&ObjectMeta>,
    ) -> Result<IlmStorageClass> {
        if let Some(meta) = meta
            && meta.metadata.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case(STORAGE_CLASS_META_KEY) && v.eq_ignore_ascii_case("cold")
            })
        {
            return Ok(IlmStorageClass::Cold);
        }
        if self.is_marked_cold(obj.dataset_id, &obj.key, obj.version)? {
            return Ok(IlmStorageClass::Cold);
        }
        Ok(IlmStorageClass::Hot)
    }

    fn write_cold_marker(
        &self,
        dataset: DatasetId,
        key: &str,
        version: ObjectVersion,
        now_ms: u64,
    ) -> Result<()> {
        let marker_key = ilm_cold_marker_key(dataset, key);
        let mut payload = [0u8; COLD_MARKER_LEN];
        payload[..32].copy_from_slice(&version.0);
        payload[32..40].copy_from_slice(&now_ms.to_be_bytes());
        self.storage.write_tx_wait(LIFECYCLE_WRITE_WAIT, &mut |tx| {
            tx.put(&marker_key, &payload)
        })
    }

    fn delete_cold_marker(&self, dataset: DatasetId, key: &str) -> Result<()> {
        let marker_key = ilm_cold_marker_key(dataset, key);
        self.storage
            .write_tx_wait(LIFECYCLE_WRITE_WAIT, &mut |tx| tx.delete(&marker_key))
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

fn to_pool_rule(rule: &WireIlmRule) -> IlmRule {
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

fn ilm_cold_marker_key(dataset: DatasetId, key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ILM_COLD_MARKER_PREFIX.len() + 8 + 1 + key.len());
    out.extend_from_slice(ILM_COLD_MARKER_PREFIX);
    out.extend_from_slice(&dataset.0.to_be_bytes());
    out.push(b'/');
    out.extend_from_slice(key.as_bytes());
    out
}
