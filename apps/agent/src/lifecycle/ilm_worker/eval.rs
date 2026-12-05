#![forbid(unsafe_code)]
//! Bounded batch scanning and ILM policy evaluation for [`AgentIlmRuntime`].

use super::{AgentIlmRuntime, IlmTickReport, STORAGE_CLASS_META_KEY, to_pool_rule};
use crate::lifecycle::{
    dataset::{ResolvedDataset, resolve_target_datasets},
    worm_guard::{is_worm_protected, load_active_worm_locks, resolve_object_created_at_ms},
};
use contracts::{
    object_meta::{self, ObjectMeta},
    ops::IlmPolicy,
    security_shield::WormLockRecord,
};
use gateway_kit::ShutdownSignal;
use model::{Error, ObjectInfo, ObjectVersion, Result};
use pool::{IlmEvaluator, IlmObject, IlmRule, IlmStorageClass, quota_ilm::is_internal_system_key};
use std::collections::BTreeMap;

impl AgentIlmRuntime {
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
}
