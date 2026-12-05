use super::{
    MAX_SMALL_BYTES, NativeBlob, WRITER_WAIT,
    batch::{self, Check},
    chunking,
    encoded::Chunk,
    format::{SharedManifest, Stage, StageKind},
    keys,
    stage::transaction_stage,
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::io::Read;
use volume::Snapshot;

impl NativeBlob {
    /// Streams a brand-new operation without an upfront `claim()` transaction.
    ///
    /// Small blobs that reach EOF within the first batch commit payload, manifest, and
    /// `StageKind::Prepared` in a single atomic transaction; larger streams claim lazily
    /// before flushing the first batch.
    pub(super) fn prepare_fast_path(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        snapshot: Snapshot,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let mut state: Option<Stage> = None;
        let mut position = 0u64;
        let mut hasher = blake3::Hasher::new();
        let mut pending_raw: Vec<Vec<u8>> = Vec::with_capacity(16);
        let mut batch_bytes = 0usize;
        let mut compressor = None;
        chunking::stream(input, |raw| {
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
                let mut chunks = Chunk::encode_batch(
                    &snapshot,
                    dataset,
                    &mut pending_raw,
                    &mut compressor,
                    &self.inner.store,
                )?;
                self.flush_batch(dataset, operation, claimed, &mut chunks, None)?;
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
        let mut chunks = Chunk::encode_batch(
            &snapshot,
            dataset,
            &mut pending_raw,
            &mut compressor,
            &self.inner.store,
        )?;
        drop(snapshot);
        let hash = ChunkId(*hasher.finalize().as_bytes());
        if let Some(mut claimed) = state {
            return self.finalize_pending_stream(
                dataset,
                operation,
                &mut claimed,
                &mut chunks,
                position,
                hash,
            );
        }
        let tail_bytes = chunks
            .iter()
            .map(|chunk| u64::from(chunk.logical))
            .sum::<u64>();
        if tail_bytes != position {
            return Err(Error::corruption(
                "native stream progress does not match input",
            ));
        }
        self.oneshot_prepare(dataset, operation, &mut chunks, position, hash)
    }

    fn oneshot_prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        chunks: &mut Vec<Chunk>,
        logical: u64,
        hash: ChunkId,
    ) -> Result<PreparedReceipt> {
        for _ in 0..8 {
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
                chunks: chunks.len() as u64,
                hash,
                shared: None,
            };
            let receipt = stage.receipt(dataset, operation)?;
            if !chunks.is_empty() {
                match batch::plan(&mut tx, &[(dataset, chunks.as_slice())])? {
                    Check::Verify(needed) => {
                        tx.abort()?;
                        let snapshot = self.inner.store.snapshot()?;
                        for (_, index, location) in needed {
                            chunks[index].verify(&snapshot, location)?;
                        }
                        continue;
                    }
                    Check::Ready(plan) => {
                        let handles = batch::append_and_publish(
                            &mut tx,
                            &[(dataset, chunks.as_slice())],
                            plan,
                        )?;
                        batch::write_manifest(&mut tx, dataset, operation, 0, chunks, &handles[0])?;
                    }
                }
            }
            tx.put(&keys::stage(dataset, operation), &stage.encode())?;
            tx.commit()?;
            chunks.clear();
            return Ok(receipt);
        }
        Err(Error::ResourceExhausted(
            "native deduplication changed repeatedly; retry later".into(),
        ))
    }
}
