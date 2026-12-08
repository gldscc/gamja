use super::{
    NativeBlob, WRITER_WAIT,
    batch::release_extents,
    format::{Block, Stage},
    keys,
};
use model::{DatasetId, OperationId, PreparedReceipt, Result};
use volume::Transaction;

fn transaction_stage(
    tx: &mut Transaction<'_>,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Option<Stage>> {
    tx.get(&keys::stage(dataset, operation))?
        .as_deref()
        .map(Stage::decode)
        .transpose()
}

impl NativeBlob {
    pub(super) fn reclaim_receipt_inner(&self, receipt: &PreparedReceipt) -> Result<()> {
        let _active = self.enter()?;
        let dataset = receipt.dataset_id;
        let operation = receipt.operation_id;
        let _stripe = self.stripe(dataset, operation)?;
        let prefix = keys::manifest_prefix(dataset, operation);
        let stage_key = keys::stage(dataset, operation);
        loop {
            let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
            let Some(stage) = transaction_stage(&mut tx, dataset, operation)? else {
                tx.abort()?;
                return Ok(());
            };
            let canonical = stage.manifest_id(operation);
            if stage.shared.is_some()
                || tx
                    .get(&keys::shared_manifest(dataset, canonical))?
                    .is_some()
            {
                tx.abort()?;
                return Ok(());
            }
            let page = tx.scan(Some(&prefix), 17)?;
            let mut block_keys = Vec::with_capacity(16);
            let mut released_ptrs = Vec::new();
            let mut more = false;
            for (key, value) in &page.entries {
                if !key.starts_with(&prefix) {
                    break;
                }
                if block_keys.len() == 16 {
                    more = true;
                    break;
                }
                let block = Block::decode(value)?;
                released_ptrs.extend(block.ptrs);
                block_keys.push(key.clone());
            }
            drop(page);
            for key in &block_keys {
                tx.delete(key)?;
            }
            if !more {
                tx.delete(&stage_key)?;
            }
            tx.commit()?;
            release_extents(self.inner.slab.as_ref(), &released_ptrs);
            if !more {
                return Ok(());
            }
        }
    }

    /// Drain up to `limit` remaining native manifest/stage/shared-manifest/retired rows for
    /// `dataset` during dataset retirement, releasing all referenced slab `ExtentPtr`s.
    pub fn purge_dataset_batch(&self, dataset: DatasetId, limit: usize) -> Result<usize> {
        let limit = limit.clamp(1, 64);
        let _active = self.enter()?;
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let mut remaining = limit;
        let mut deleted = 0usize;
        let mut released_ptrs = Vec::new();

        let manifest_pfx = keys::dataset_prefix(keys::MANIFEST, dataset);
        let manifest_page = tx.scan(Some(&manifest_pfx), remaining)?;
        let mut del_keys = Vec::new();
        for (k, v) in &manifest_page.entries {
            if !k.starts_with(&manifest_pfx) {
                break;
            }
            let block = Block::decode(v)?;
            released_ptrs.extend(block.ptrs);
            del_keys.push(k.clone());
        }
        drop(manifest_page);
        remaining = remaining.saturating_sub(del_keys.len());

        for pfx in [
            keys::dataset_prefix(keys::SHARED_MANIFEST, dataset).as_slice(),
            keys::dataset_prefix(keys::STAGE, dataset).as_slice(),
            super::gc::retired_dataset_prefix(dataset).as_slice(),
        ] {
            if remaining == 0 {
                break;
            }
            let page = tx.scan(Some(pfx), remaining)?;
            let mut count = 0usize;
            for (k, _) in &page.entries {
                if !k.starts_with(pfx) {
                    break;
                }
                del_keys.push(k.clone());
                count += 1;
            }
            drop(page);
            remaining = remaining.saturating_sub(count);
        }

        for k in &del_keys {
            tx.delete(k)?;
            deleted += 1;
        }
        if deleted > 0 {
            tx.commit()?;
            release_extents(self.inner.slab.as_ref(), &released_ptrs);
        } else {
            tx.abort()?;
        }
        Ok(deleted)
    }

    /// Count all remaining native blob KV entries belonging to `dataset`.
    pub fn dataset_key_count(&self, dataset: DatasetId) -> Result<usize> {
        let snap = self.inner.store.snapshot()?;
        let mut total = 0usize;
        for pfx in [
            keys::dataset_prefix(keys::MANIFEST, dataset).as_slice(),
            keys::dataset_prefix(keys::SHARED_MANIFEST, dataset).as_slice(),
            keys::dataset_prefix(keys::STAGE, dataset).as_slice(),
            super::gc::retired_dataset_prefix(dataset).as_slice(),
        ] {
            let mut after: Option<Vec<u8>> = None;
            loop {
                let page = snap.scan_prefix(pfx, after.as_deref(), 128)?;
                total += page.entries.len();
                match page.next_cursor.as_ref() {
                    Some(cursor) => after = Some(cursor.clone()),
                    None => break,
                }
            }
        }
        Ok(total)
    }
}
