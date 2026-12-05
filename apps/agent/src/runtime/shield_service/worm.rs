//! WORM snapshot seal, restore, delete, and scope object collection for [`ShieldStateHandler`].

use super::{super::shield::DEFAULT_AGENT_PRINCIPAL, ShieldStateHandler};
use crate::lifecycle::resolve_target_datasets;
use contracts::{
    MAX_OBJECT_BATCH,
    security_shield::{MAX_SHIELD_ID_BYTES, MAX_WORM_RETAIN_SECS, validate_path_safe_id},
};
use model::{Error, ObjectReference, PreparedReceipt, Result, time::now_ms};
use pool::{
    BackupObjectInput, SealWormSnapshotReq, WormLockStore, quota_ilm::is_internal_system_key,
};
use transport::{RestoreWormRequest, SealWormRequest};

const MAX_WORM_SEAL_OBJECTS: usize = 4096;
const MAX_WORM_SEAL_BYTES: u64 = 32 * 1024 * 1024;

impl ShieldStateHandler {
    fn worm_store(&self) -> WormLockStore {
        WormLockStore::new(self.runtime.blob().store().clone())
    }

    pub(super) fn handle_worm_seal(&self, bytes: &[u8]) -> Result<()> {
        let req: SealWormRequest = serde_json::from_slice(bytes)
            .map_err(|_| Error::InvalidArgument("invalid SealWormRequest JSON".into()))?;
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
        let (objects, pinned_receipts) = self.collect_scope_objects(&req.target.scope)?;
        let seal_req = SealWormSnapshotReq {
            lock_id,
            target: req.target,
            sealed_at_ms,
            retain_secs,
            sealed_by,
            objects,
            pinned_receipts,
        };
        let _ = self.worm_store().seal_worm_snapshot(&seal_req)?;
        Ok(())
    }

    pub(super) fn handle_worm_restore(&self, bytes: &[u8]) -> Result<()> {
        let req: RestoreWormRequest = serde_json::from_slice(bytes)
            .map_err(|_| Error::InvalidArgument("invalid RestoreWormRequest JSON".into()))?;
        req.validate()?;
        let worm = self.worm_store();
        if let Some(objects) = self.runtime.objects() {
            let _ = worm.restore_into_object_service(&req.lock_id, objects.as_ref())?;
            return Ok(());
        }
        let restored = worm.restore_from_worm_lock(&req.lock_id)?;
        if !restored.objects.is_empty() {
            return Err(Error::backend_message(
                "object service unavailable for WORM restore",
            ));
        }
        Ok(())
    }

    pub(super) fn handle_worm_delete(&self, lock_id: &str) -> Result<()> {
        validate_path_safe_id(lock_id, "invalid worm lock_id")?;
        let _ = self
            .worm_store()
            .delete_or_expire_worm_lock(lock_id, now_ms())?;
        Ok(())
    }

    fn collect_scope_objects(
        &self,
        scope: &str,
    ) -> Result<(Vec<BackupObjectInput>, Vec<PreparedReceipt>)> {
        let Some(objects_svc) = self.runtime.objects() else {
            return Ok((Vec::new(), Vec::new()));
        };
        let (selector, prefix) = split_scope_selector(scope);
        let targets = resolve_target_datasets(self.runtime.catalog(), selector);
        if targets.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut objects = Vec::new();
        let mut pinned_receipts = Vec::new();
        let mut total_bytes = 0u64;

        for target in targets {
            let mut after: Option<String> = None;
            loop {
                let page = match objects_svc.list_objects(
                    target.dataset_id,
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
                    if let ObjectReference::Blob(ref receipt) = obj.reference {
                        pinned_receipts.push(receipt.clone());
                    }
                    if objects.len() >= MAX_WORM_SEAL_OBJECTS
                        || total_bytes.saturating_add(obj.size) > MAX_WORM_SEAL_BYTES
                    {
                        continue;
                    }
                    let mut payload = Vec::with_capacity(obj.size as usize);
                    match objects_svc.get_range(obj, 0, obj.size, &mut payload) {
                        Ok(()) => {
                            total_bytes = total_bytes.saturating_add(payload.len() as u64);
                            objects.push(BackupObjectInput {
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
