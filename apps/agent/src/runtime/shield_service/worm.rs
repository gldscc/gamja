//! WORM snapshot seal, restore, delete, and scope object collection for [`AgentShieldRpc`],
//! routed across healthy [`pool::MicroStoreShard`]s by target dataset.

use super::{super::shield::DEFAULT_AGENT_PRINCIPAL, AgentShieldRpc};
use crate::lifecycle::resolve_target_datasets;
use contracts::{
    MAX_OBJECT_BATCH,
    security_shield::{MAX_SHIELD_ID_BYTES, MAX_WORM_RETAIN_SECS, validate_path_safe_id},
};
use model::{DatasetId, Error, Result, time::now_ms};
use pool::{
    MicroStoreShard, SealWormSnapshotReq, WormCaptureBudget, WormLockStore, WormObjectInput,
    quota_ilm::is_internal_system_key,
};
use std::sync::Arc;
use transport::{RestoreWormRequest, SealWormRequest};

impl AgentShieldRpc {
    fn worm_store_for_shard(shard: &MicroStoreShard) -> WormLockStore {
        shard.worm_lock_store()
    }

    fn primary_shard(&self) -> Result<Arc<MicroStoreShard>> {
        self.runtime
            .router()
            .healthy_shards()
            .into_iter()
            .next()
            .ok_or_else(|| {
                Error::ResourceExhausted("no healthy micro-store shard available".into())
            })
    }

    fn worm_store_for_dataset(&self, dataset: DatasetId) -> Result<WormLockStore> {
        let shard = self.runtime.router().shard_for_dataset_healthy(dataset)?;
        Ok(Self::worm_store_for_shard(&shard))
    }

    /// Single authority binding a WORM `lock_id` to the one healthy shard that holds it.
    ///
    /// Lock records are keyed per shard `Store`, so an ID is only unambiguous together with its
    /// shard. Every ID-addressed WORM operation resolves through here and fails closed with
    /// [`Error::Conflict`] when the same ID is bound on more than one healthy shard, so a
    /// retention or restore decision can never silently act on an arbitrary one of them.
    pub(super) fn resolve_worm_lock_shard(&self, lock_id: &str) -> Result<Arc<MicroStoreShard>> {
        let mut owner: Option<Arc<MicroStoreShard>> = None;
        for shard in self.runtime.router().healthy_shards() {
            match Self::worm_store_for_shard(&shard).get_worm_lock(lock_id) {
                Ok(_) => {
                    if let Some(prev) = &owner {
                        return Err(Error::Conflict(
                            format!(
                                "worm lock_id '{lock_id}' is ambiguous: bound on shards {} and {}",
                                prev.shard_id, shard.shard_id
                            )
                            .into(),
                        ));
                    }
                    owner = Some(shard);
                }
                Err(Error::NotFound) => continue,
                Err(err) => return Err(err),
            }
        }
        owner.ok_or(Error::NotFound)
    }

    pub(super) fn handle_worm_seal(&self, req: &SealWormRequest) -> Result<()> {
        req.validate()?;
        let sealed_at_ms = req.sealed_at_ms.unwrap_or_else(now_ms);
        let retain_secs = match req.retain_until_ms {
            Some(ts) => {
                if ts < sealed_at_ms
                    || ts.saturating_sub(sealed_at_ms) > MAX_WORM_RETAIN_SECS * 1_000
                {
                    return Err(Error::InvalidArgument(
                        "worm retain_until_ms exceeds retention bounds".into(),
                    ));
                }
                ts.saturating_sub(sealed_at_ms).div_ceil(1_000).max(1)
            }
            None => req.retain_secs,
        };
        let lock_id = req.lock_id.clone().unwrap_or_else(|| {
            derive_worm_lock_id(req.target.base_generation, &req.target.snapshot_id)
        });
        let sealed_by = req
            .sealed_by
            .clone()
            .unwrap_or_else(|| DEFAULT_AGENT_PRINCIPAL.to_owned());
        let (selector, prefix) = split_scope_selector(&req.target.scope);
        let dataset_ids: Vec<DatasetId> =
            resolve_target_datasets(self.runtime.catalog().as_ref(), selector)?
                .into_iter()
                .map(|t| t.dataset_id)
                .collect();
        let target_shard = if dataset_ids.len() == 1 {
            self.runtime
                .router()
                .shard_for_dataset_healthy(dataset_ids[0])?
        } else {
            self.primary_shard()?
        };
        // A lock ID may only ever be bound on one shard: an idempotent retry resolves to the same
        // shard, while reusing the ID for a target routed elsewhere is rejected fail-closed.
        match self.resolve_worm_lock_shard(&lock_id) {
            Ok(owner) if owner.shard_id != target_shard.shard_id => {
                return Err(Error::Conflict(
                    format!(
                        "worm lock_id '{lock_id}' is already bound on shard {}",
                        owner.shard_id
                    )
                    .into(),
                ));
            }
            Ok(_) | Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
        let worm = Self::worm_store_for_shard(&target_shard);
        let mut capture_budget = worm.default_capture_budget();
        let (objects, pinned_receipts) =
            self.collect_scope_objects(&dataset_ids, prefix, &mut capture_budget)?;
        let seal_req = SealWormSnapshotReq {
            lock_id,
            target: req.target.clone(),
            sealed_at_ms,
            retain_secs,
            sealed_by,
            objects,
            pinned_receipts,
        };
        let seal_result = worm.seal_worm_snapshot(&seal_req);
        drop(seal_req);
        drop(capture_budget);
        let _ = seal_result?;
        Ok(())
    }

    pub(super) fn handle_worm_restore(&self, req: &RestoreWormRequest) -> Result<()> {
        req.validate()?;
        let worm = self
            .resolve_worm_lock_shard(&req.lock_id)?
            .worm_lock_store();
        if let Some(objects) = self.runtime.objects() {
            worm.restore_into_object_service(&req.lock_id, objects.as_ref())
                .map(|_| ())
        } else {
            let restored = worm.restore_from_worm_lock(&req.lock_id)?;
            if restored.objects.is_empty() {
                Ok(())
            } else {
                Err(Error::backend_message(
                    "object service unavailable for WORM restore",
                ))
            }
        }
    }

    pub(super) fn handle_worm_delete(&self, lock_id: &str) -> Result<()> {
        validate_path_safe_id(lock_id, "invalid worm lock_id")?;
        let worm = self.resolve_worm_lock_shard(lock_id)?.worm_lock_store();
        worm.delete_or_expire_worm_lock(lock_id, now_ms())
            .map(|_| ())
    }

    fn collect_scope_objects(
        &self,
        dataset_ids: &[DatasetId],
        prefix: &str,
        budget: &mut WormCaptureBudget,
    ) -> Result<(Vec<WormObjectInput>, Vec<model::PreparedReceipt>)> {
        let Some(objects_svc) = self.runtime.objects() else {
            return Ok((Vec::new(), Vec::new()));
        };
        if dataset_ids.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut objects = Vec::new();
        let mut pinned_receipts = Vec::new();

        for &dataset_id in dataset_ids {
            let worm = self.worm_store_for_dataset(dataset_id)?;
            let snap = worm.snapshot()?;
            let mut after: Option<String> = None;
            loop {
                let page = match objects_svc.list_objects(
                    dataset_id,
                    prefix,
                    after.as_deref(),
                    MAX_OBJECT_BATCH,
                ) {
                    Ok(page) => page,
                    Err(Error::NotFound) => break,
                    Err(err) => return Err(err),
                };
                if page.objects.is_empty() {
                    break;
                }
                for obj in &page.objects {
                    if is_internal_system_key(obj.key.as_bytes()) {
                        continue;
                    }
                    let captured =
                        worm.capture_object_input(&snap, objects_svc.as_ref(), obj, budget)?;
                    if let Some(ref receipt) = captured.receipt {
                        pinned_receipts.push(receipt.clone());
                    }
                    objects.push(captured);
                }
                after = page.next_cursor;
                if after.is_none() {
                    break;
                }
            }
        }
        Ok((objects, pinned_receipts))
    }
}

fn split_scope_selector(scope: &str) -> (&str, &str) {
    let trimmed = scope.trim();
    if trimmed == "*" {
        return ("*", "");
    }
    trimmed.split_once('/').unwrap_or((trimmed, ""))
}

fn derive_worm_lock_id(base_generation: u64, snapshot_id: &str) -> String {
    let raw = format!("worm-{base_generation}-{snapshot_id}");
    if raw.len() <= MAX_SHIELD_ID_BYTES {
        raw
    } else {
        raw[..MAX_SHIELD_ID_BYTES].to_owned()
    }
}
