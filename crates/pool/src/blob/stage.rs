use super::chunking;
use super::{
    BASE_WORK_BYTES, MAX_SMALL_BYTES, NativeBlob, WRITER_WAIT,
    batch::{self, Check},
    encoded::Chunk,
    format::{Block, ManifestId, SharedManifest, Stage, StageKind},
    keys, read,
};
use contracts::BlobPort;
use model::{ChunkId, DatasetId, Error, OperationDecision, OperationId, PreparedReceipt, Result};
use std::io::{Read, Write};
use volume::{Snapshot, Transaction};

pub struct Cleanup {
    pub removed_blocks: usize,
    pub more: bool,
}
pub(crate) fn transaction_stage(
    tx: &mut Transaction<'_>,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Option<Stage>> {
    tx.get(&keys::stage(dataset, operation))?
        .map(|value| Stage::decode(value.as_ref()))
        .transpose()
}
impl NativeBlob {
    pub(super) fn claim(&self, dataset: DatasetId, operation: OperationId) -> Result<Stage> {
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let mut stage = match transaction_stage(&mut tx, dataset, operation)? {
            Some(stage) => stage,
            None => Stage::pending(1),
        };
        if stage.kind == StageKind::Pending
            && let Some(header) = tx.get(&keys::shared_manifest(dataset, operation.into()))?
        {
            SharedManifest::decode(&header)?;
            return Err(Error::Conflict(
                "operation ID owns a shared Manifest body".into(),
            ));
        }
        match stage.kind {
            StageKind::Aborted => {
                return Err(Error::Conflict("native operation was aborted".into()));
            }
            StageKind::Prepared | StageKind::Committed => {
                tx.abort()?;
                return Ok(stage);
            }
            StageKind::Pending => {
                stage.epoch = stage.epoch.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("native operation epoch exhausted".into())
                })?;
            }
        }
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        tx.commit()?;
        Ok(stage)
    }
    pub(super) fn flush_batch(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        expected: &mut Stage,
        chunks: &mut Vec<Chunk>,
        final_hash: Option<ChunkId>,
    ) -> Result<()> {
        if chunks.is_empty() {
            return Ok(());
        }
        for _ in 0..8 {
            let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
            let current = transaction_stage(&mut tx, dataset, operation)?
                .ok_or_else(|| Error::corruption("native pending stage disappeared"))?;
            if current.kind != StageKind::Pending
                || current.epoch != expected.epoch
                || current.logical != expected.logical
                || current.chunks != expected.chunks
            {
                return Err(Error::Conflict(
                    "native stage changed while streaming".into(),
                ));
            }
            let check = batch::plan(&mut tx, &[(dataset, chunks.as_slice())])?;
            match check {
                Check::Verify(needed) => {
                    tx.abort()?;
                    let snapshot = self.inner.store.snapshot()?;
                    for (_, index, location) in needed {
                        chunks[index].verify(&snapshot, location)?;
                    }
                }
                Check::Ready(plan) => {
                    let handles =
                        batch::append_and_publish(&mut tx, &[(dataset, chunks.as_slice())], plan)?;
                    batch::write_manifest(
                        &mut tx,
                        dataset,
                        operation,
                        expected.logical,
                        chunks,
                        &handles[0],
                    )?;
                    expected.logical = expected
                        .logical
                        .checked_add(chunks.iter().map(|c| u64::from(c.logical)).sum::<u64>())
                        .ok_or(Error::InvalidArgument(
                            "native stream length overflow".into(),
                        ))?;
                    expected.chunks = expected
                        .chunks
                        .checked_add(chunks.len() as u64)
                        .ok_or(Error::InvalidArgument("native chunk count overflow".into()))?;
                    if let Some(hash) = final_hash {
                        expected.kind = StageKind::Prepared;
                        expected.hash = hash;
                    }
                    tx.put(&keys::stage(dataset, operation), &expected.encode())?;
                    tx.commit()?;
                    chunks.clear();
                    return Ok(());
                }
            }
        }
        Err(Error::ResourceExhausted(
            "native deduplication changed repeatedly; retry later".into(),
        ))
    }
    fn finish(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        expected: &Stage,
        hash: ChunkId,
    ) -> Result<PreparedReceipt> {
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let mut stage = transaction_stage(&mut tx, dataset, operation)?
            .ok_or_else(|| Error::corruption("native stage disappeared before preparation"))?;
        if stage.kind != StageKind::Pending
            || stage.epoch != expected.epoch
            || stage.logical != expected.logical
            || stage.chunks != expected.chunks
        {
            return Err(Error::Conflict(
                "native stage changed before preparation".into(),
            ));
        }
        stage.kind = StageKind::Prepared;
        stage.hash = hash;
        let receipt = stage.receipt(dataset, operation)?;
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        tx.commit()?;
        Ok(receipt)
    }
    pub fn cleanup_aborted(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        limit: usize,
    ) -> Result<Cleanup> {
        let _active = self.enter()?;
        let _stripe = self.stripe(dataset, operation)?;
        self.cleanup(dataset, operation, limit)
    }
    fn cleanup(&self, dataset: DatasetId, operation: OperationId, limit: usize) -> Result<Cleanup> {
        if limit == 0 || limit > 16 {
            return Err(Error::InvalidArgument(
                "native cleanup limit must contain 1..=16 blocks".into(),
            ));
        }
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let stage = transaction_stage(&mut tx, dataset, operation)?.ok_or(Error::NotFound)?;
        if stage.kind != StageKind::Aborted {
            return Err(Error::Conflict(
                "only aborted native manifests may be cleaned".into(),
            ));
        }
        let canonical = stage.manifest_id(operation);
        if let Some(header) = tx.get(&keys::shared_manifest(dataset, canonical))? {
            SharedManifest::decode(&header)?.check_stage(&stage)?;
            tx.abort()?;
            return Ok(Cleanup {
                removed_blocks: 0,
                more: false,
            });
        }
        if stage.shared.is_some() {
            return Err(Error::corruption("shared Manifest header missing"));
        }
        let prefix = keys::manifest_prefix(dataset, operation);
        let page = tx.scan(Some(&prefix), limit + 1)?;
        let mut keys = Vec::with_capacity(limit);
        let mut more = false;
        for (key, _) in &page.entries {
            if !key.starts_with(&prefix) {
                break;
            }
            if keys.len() == limit {
                more = true;
                break;
            }
            keys.push(key.clone());
        }
        drop(page);
        for key in &keys {
            tx.delete(key)?;
        }
        tx.commit()?;
        Ok(Cleanup {
            removed_blocks: keys.len(),
            more,
        })
    }
    pub(super) fn finalize_pending_stream(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        state: &mut Stage,
        chunks: &mut Vec<Chunk>,
        position: u64,
        hash: ChunkId,
    ) -> Result<PreparedReceipt> {
        let tail_bytes = chunks
            .iter()
            .map(|chunk| u64::from(chunk.logical))
            .sum::<u64>();
        if state.logical.checked_add(tail_bytes) != Some(position) {
            return Err(Error::corruption(
                "native stream progress does not match input",
            ));
        }
        if chunks.is_empty() {
            self.finish(dataset, operation, state, hash)
        } else {
            // Only clean EOF permits the final payload/Manifest and PREPARED proof in one root.
            self.flush_batch(dataset, operation, state, chunks, Some(hash))?;
            state.receipt(dataset, operation)
        }
    }

    fn prepare_resume_path(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let mut state = self.claim(dataset, operation)?;
        let snapshot = self.inner.store.snapshot()?;
        if super::gc::retired(&snapshot, dataset, operation)?.is_some() {
            return Err(Error::Conflict(
                "operation body was garbage collected".into(),
            ));
        }
        let body = read::manifest_id(&snapshot, dataset, operation, &state)?;
        let terminal = matches!(state.kind, StageKind::Prepared | StageKind::Committed);
        let resume_bytes = state.logical;
        let resume_chunks = state.chunks;
        let mut position = 0u64;
        let mut verified = 0u64;
        let mut hasher = blake3::Hasher::new();
        let mut pending_raw: Vec<Vec<u8>> = Vec::with_capacity(16);
        let mut batch_bytes = 0usize;
        let mut compressor = None;
        chunking::stream(input, |raw| {
            hasher.update(raw);
            if position < resume_bytes || terminal {
                if position
                    .checked_add(raw.len() as u64)
                    .is_none_or(|end| end > resume_bytes)
                {
                    return Err(Error::Conflict(
                        "operation ID reused with different content".into(),
                    ));
                }
                compare_prefix(&snapshot, dataset, body, position, raw)?;
                verified += 1;
            } else {
                if pending_raw.len() == 16 || batch_bytes + raw.len() > MAX_SMALL_BYTES {
                    let mut chunks = Chunk::encode_batch(
                        &snapshot,
                        dataset,
                        &mut pending_raw,
                        &mut compressor,
                        &self.inner.store,
                    )?;
                    self.flush_batch(dataset, operation, &mut state, &mut chunks, None)?;
                    batch_bytes = 0;
                }
                pending_raw.push(raw.to_vec());
                batch_bytes += raw.len();
            }
            position = position
                .checked_add(raw.len() as u64)
                .ok_or(Error::InvalidArgument(
                    "native input length overflow".into(),
                ))?;
            Ok(())
        })?;
        if position < resume_bytes || verified != resume_chunks {
            return Err(Error::Conflict(
                "operation retry is shorter or differently chunked".into(),
            ));
        }
        if terminal {
            let receipt = state.receipt(dataset, operation)?;
            if position != receipt.logical_bytes
                || *hasher.finalize().as_bytes() != receipt.content_hash.0
            {
                return Err(Error::Conflict(
                    "operation ID reused with different content".into(),
                ));
            }
            let current = read::stage(&self.inner.store.snapshot()?, dataset, operation)?;
            if current.receipt(dataset, operation)? != receipt {
                return Err(Error::Conflict(
                    "native operation changed during retry".into(),
                ));
            }
            return Ok(receipt);
        }
        let mut chunks = Chunk::encode_batch(
            &snapshot,
            dataset,
            &mut pending_raw,
            &mut compressor,
            &self.inner.store,
        )?;
        drop(snapshot);
        let hash = ChunkId(*hasher.finalize().as_bytes());
        self.finalize_pending_stream(dataset, operation, &mut state, &mut chunks, position, hash)
    }

    fn apply_committed(&self, object: &model::CommittedObject) -> Result<()> {
        let dataset = object.receipt.dataset_id;
        let operation = object.receipt.operation_id;
        if object.dataset_id != dataset || object.generation == 0 {
            return Err(Error::InvalidArgument(
                "invalid native commit identity".into(),
            ));
        }
        let snapshot = self.inner.store.snapshot()?;
        let Some(stage_bytes) = snapshot.get(&keys::stage(dataset, operation))? else {
            return Err(Error::NotFound);
        };
        let mut stage = Stage::decode(stage_bytes.as_ref())?;
        validate_commit_stage(&stage, &object.receipt)?;
        if stage.kind == StageKind::Committed {
            return Ok(());
        }
        if super::gc::retired(&snapshot, dataset, operation)?.is_some() {
            return Err(Error::NotFound);
        }
        read::manifest_id(&snapshot, dataset, operation, &stage)?;
        drop((stage_bytes, snapshot));
        stage.kind = StageKind::Committed;
        let stage_key = keys::stage(dataset, operation);
        let encoded = stage.encode();
        self.inner
            .store
            .commit_kv_ops(&[volume::KvOp::Put(&stage_key, &encoded)], WRITER_WAIT)
    }

    fn apply_aborted(&self, dataset: DatasetId, operation: OperationId) -> Result<()> {
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let mut stage =
            transaction_stage(&mut tx, dataset, operation)?.unwrap_or_else(|| Stage::pending(1));
        if stage.kind == StageKind::Committed {
            return Err(Error::Conflict(
                "cannot abort committed native operation".into(),
            ));
        }
        if stage.kind != StageKind::Aborted {
            stage.kind = StageKind::Aborted;
            tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        }
        tx.commit()?;
        self.cleanup(dataset, operation, 16)?;
        Ok(())
    }
}

impl BlobPort for NativeBlob {
    fn supports_coalesced_reads(&self) -> bool {
        true
    }

    fn verified_frames(&self) -> Option<&dyn contracts::frames::VerifiedBlobSource> {
        // The owned path pins a second bounded view through the final transport clone.
        // A one-view profile retains the original Write path before any output.
        (self.inner.store.limits().max_read_views >= 2).then_some(self)
    }
    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let _active = self.enter()?;
        let _stripe = self.stripe(dataset, operation)?;
        let _memory = self.inner.store.reserve_memory(BASE_WORK_BYTES)?;
        // Fail closed before reading the stream if the store lacks commit-transaction headroom.
        drop(
            self.inner
                .store
                .reserve_memory(volume::tree::WORKING_BYTES)?,
        );
        let snapshot = self.inner.store.snapshot()?;
        if super::gc::retired(&snapshot, dataset, operation)?.is_some() {
            return Err(Error::Conflict(
                "operation body was garbage collected".into(),
            ));
        }
        let has_stage = snapshot.get(&keys::stage(dataset, operation))?.is_some();
        let has_shared = snapshot
            .get(&keys::shared_manifest(dataset, operation.into()))?
            .is_some();
        if !has_stage && !has_shared {
            return self.prepare_fast_path(dataset, operation, snapshot, input);
        }
        drop(snapshot);
        self.prepare_resume_path(dataset, operation, input)
    }
    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.range(receipt, offset, length, output)
    }
    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        if matches!(decision, OperationDecision::Pending(_)) {
            return Ok(());
        }
        let _active = self.enter()?;
        let (dataset, operation) = match decision {
            OperationDecision::Committed(object) => {
                (object.receipt.dataset_id, object.receipt.operation_id)
            }
            OperationDecision::Aborted(request) => (request.dataset_id, request.operation_id),
            OperationDecision::Pending(_) => unreachable!(),
        };
        let _stripe = self.stripe(dataset, operation)?;
        match decision {
            OperationDecision::Committed(object) => self.apply_committed(object),
            OperationDecision::Aborted(_) => self.apply_aborted(dataset, operation),
            OperationDecision::Pending(_) => Ok(()),
        }
    }
}

fn validate_commit_stage(stage: &Stage, receipt: &PreparedReceipt) -> Result<()> {
    if matches!(stage.kind, StageKind::Pending | StageKind::Aborted) {
        return Err(Error::Conflict(
            "cannot commit an unprepared or aborted native operation".into(),
        ));
    }
    if stage.receipt(receipt.dataset_id, receipt.operation_id)? != *receipt {
        return Err(Error::Conflict("native committed receipt differs".into()));
    }
    Ok(())
}

impl NativeBlob {
    pub(crate) fn commit_receipt_in(
        tx: &mut Transaction<'_>,
        receipt: &PreparedReceipt,
    ) -> Result<()> {
        let dataset = receipt.dataset_id;
        let operation = receipt.operation_id;
        let mut stage = transaction_stage(tx, dataset, operation)?.ok_or(Error::NotFound)?;
        validate_commit_stage(&stage, receipt)?;
        if stage.kind != StageKind::Committed {
            stage.kind = StageKind::Committed;
            tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        }
        Ok(())
    }
}

fn compare_prefix(
    snapshot: &Snapshot,
    dataset: DatasetId,
    operation: ManifestId,
    offset: u64,
    raw: &[u8],
) -> Result<()> {
    let prefix = keys::manifest_prefix(dataset, operation);
    let before = keys::manifest_key_inclusive(dataset, operation, offset);
    let page = snapshot.scan_reverse(Some(&before), 1)?;
    let row = page
        .entries
        .first()
        .filter(|row| row.0.starts_with(&prefix))
        .ok_or_else(|| Error::corruption("native retry Manifest prefix is missing"))?;
    let mut at = keys::offset(&row.0, &prefix)?;
    let block = Block::decode(&row.1)?;
    for item in &block.entries[..block.count] {
        if at == offset {
            if item.length as usize != raw.len() {
                return Err(Error::Conflict("retry chunk boundaries differ".into()));
            }
            let location = read::locator(snapshot, dataset, item.handle)?;
            if location.logical_bytes != item.length {
                return Err(Error::corruption("retry Manifest/locator lengths differ"));
            }
            if read::chunk(snapshot, location)? != raw {
                return Err(Error::Conflict(
                    "operation ID reused with different content".into(),
                ));
            }
            return Ok(());
        }
        at = at
            .checked_add(u64::from(item.length))
            .ok_or_else(|| Error::corruption("retry Manifest offset overflow"))?;
    }
    Err(Error::Conflict(
        "retry chunk does not match durable prefix".into(),
    ))
}
