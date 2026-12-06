use super::{
    MAX_SMALL_BYTES, NativeBlob, WRITER_WAIT,
    batch::{self, release_extents, write_manifest},
    format::{SharedManifest, Stage, StageKind},
    keys, slice_stream,
    stage::transaction_stage,
};
use contracts::slab::ExtentPtr;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::io::Read;
use volume::Snapshot;

impl NativeBlob {
    /// Streams a brand-new operation without an upfront `claim()` transaction.
    ///
    /// Small blobs that reach EOF within the first batch commit manifest and
    /// `StageKind::Prepared` in a single atomic transaction after writing bulk chunks to
    /// `SlabFabric`; larger streams claim lazily before flushing the first batch.
    pub(super) fn prepare_fast_path(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        _snapshot: Snapshot,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let mut state: Option<Stage> = None;
        let mut position = 0u64;
        let mut hasher = blake3::Hasher::new();
        let mut pending_raw: Vec<Vec<u8>> = Vec::with_capacity(16);
        let mut batch_bytes = 0usize;
        slice_stream(input, |raw| {
            hasher.update(raw);
            if pending_raw.len() == 16 || batch_bytes + raw.len() > MAX_SMALL_BYTES {
                let claimed = match &mut state {
                    Some(claimed) => claimed,
                    None => {
                        let claimed = self.claim(dataset, operation)?;
                        if claimed.kind != StageKind::Pending
                            || claimed.logical != 0
                            || claimed.chunks != 0
                        {
                            return Err(Error::Conflict(
                                "native stage changed while streaming".into(),
                            ));
                        }
                        state.insert(claimed)
                    }
                };
                let mut ptrs = self.store_raw_batch(&mut pending_raw)?;
                if let Err(err) = self.flush_batch(dataset, operation, claimed, &mut ptrs, None) {
                    release_extents(self.inner.slab.as_ref(), &ptrs);
                    return Err(err);
                }
                batch_bytes = 0;
            }
            pending_raw.push(raw.to_vec());
            batch_bytes += raw.len();
            position = position
                .checked_add(raw.len() as u64)
                .ok_or(Error::InvalidArgument(
                    "native input length overflow".into(),
                ))?;
            Ok(())
        })?;
        let mut ptrs = self.store_raw_batch(&mut pending_raw)?;
        let hash = ChunkId(*hasher.finalize().as_bytes());
        if let Some(mut claimed) = state {
            let res = self.finalize_pending_stream(
                dataset,
                operation,
                &mut claimed,
                &mut ptrs,
                position,
                hash,
            );
            if res.is_err() {
                release_extents(self.inner.slab.as_ref(), &ptrs);
            }
            return res;
        }
        let tail_bytes = ptrs.iter().map(|ptr| u64::from(ptr.raw_len)).sum::<u64>();
        if tail_bytes != position {
            release_extents(self.inner.slab.as_ref(), &ptrs);
            return Err(Error::corruption(
                "native stream progress does not match input",
            ));
        }
        let res = self.oneshot_prepare(dataset, operation, &mut ptrs, position, hash);
        if res.is_err() {
            release_extents(self.inner.slab.as_ref(), &ptrs);
        }
        res
    }

    pub(super) fn store_raw_batch(&self, pending: &mut Vec<Vec<u8>>) -> Result<Vec<ExtentPtr>> {
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        self.refresh_slab_capacity();
        let mut ptrs = Vec::with_capacity(pending.len());
        for raw in pending.drain(..) {
            match self.inner.slab.put_chunk(&raw) {
                Ok(ptr) => ptrs.push(ptr),
                Err(err) => {
                    batch::release_extents(self.inner.slab.as_ref(), &ptrs);
                    return Err(err);
                }
            }
        }
        Ok(ptrs)
    }

    fn oneshot_prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        ptrs: &mut Vec<ExtentPtr>,
        logical: u64,
        hash: ChunkId,
    ) -> Result<PreparedReceipt> {
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        if transaction_stage(&mut tx, dataset, operation)?.is_some() {
            return Err(Error::Conflict("native stage appeared concurrently".into()));
        }
        if let Some(retired) = tx.get(&super::gc::retired_key(dataset, operation))? {
            super::gc::decode_retired(dataset, operation, &retired)?;
            return Err(Error::Conflict(
                "operation body was garbage collected".into(),
            ));
        }
        if let Some(header) = tx.get(&keys::shared_manifest(dataset, operation.into()))? {
            SharedManifest::decode(&header)?;
            return Err(Error::Conflict(
                "operation ID owns a shared Manifest body".into(),
            ));
        }
        let stage = Stage {
            kind: StageKind::Prepared,
            epoch: 2,
            logical,
            chunks: ptrs.len() as u64,
            hash,
            shared: None,
        };
        let receipt = stage.receipt(dataset, operation)?;
        if !ptrs.is_empty() {
            write_manifest(&mut tx, dataset, operation, 0, ptrs)?;
        }
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        tx.commit()?;
        ptrs.clear();
        Ok(receipt)
    }
}
