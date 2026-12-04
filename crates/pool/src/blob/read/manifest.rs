use super::{
    Active, Block, Locator, ManifestId, NativeBlob,
    format::{self, SharedManifest, Stage},
    keys,
};
use crate::blob::compression;
use crate::blob::{StageKind, encoded, gc};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::borrow::Borrow;
use volume::{Export, Snapshot, Value, budget::MemoryLease};

pub(crate) fn stage(
    snapshot: &Snapshot,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Stage> {
    stage_from(|key| snapshot.get(key), dataset, operation)
}

pub(super) fn stage_from(
    mut get: impl FnMut(&[u8]) -> Result<Option<Value>>,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Stage> {
    if let Some(retired) = get(&gc::retired_key(dataset, operation))? {
        gc::decode_retired(dataset, operation, &retired)?;
        return Err(Error::NotFound);
    }
    Stage::decode(
        get(&keys::stage(dataset, operation))?
            .ok_or(Error::NotFound)?
            .as_ref(),
    )
}

pub(crate) fn manifest_id(
    snapshot: &Snapshot,
    dataset: DatasetId,
    operation: OperationId,
    stage: &Stage,
) -> Result<ManifestId> {
    manifest_id_from(|key| snapshot.get(key), dataset, operation, stage)
}

pub(super) fn manifest_id_from(
    mut get: impl FnMut(&[u8]) -> Result<Option<Value>>,
    dataset: DatasetId,
    operation: OperationId,
    stage: &Stage,
) -> Result<ManifestId> {
    let id = stage.manifest_id(operation);
    if stage.shared.is_some() {
        let header = get(&keys::shared_manifest(dataset, id))?
            .ok_or_else(|| Error::corruption("shared Manifest header missing"))?;
        SharedManifest::decode(&header)?.check_stage(stage)?;
    }
    Ok(id)
}

pub(crate) fn locator(snapshot: &Snapshot, dataset: DatasetId, handle: u64) -> Result<Locator> {
    locator_from(|key| snapshot.get(key), dataset, handle)
}

pub(super) fn locator_from(
    mut get: impl FnMut(&[u8]) -> Result<Option<Value>>,
    dataset: DatasetId,
    handle: u64,
) -> Result<Locator> {
    Locator::decode(
        dataset,
        handle,
        get(&keys::locator(dataset, handle))?
            .ok_or_else(|| Error::corruption("Manifest references missing native locator"))?
            .as_ref(),
    )
}

pub(crate) fn lookup(
    snapshot: &Snapshot,
    dataset: DatasetId,
    hash: ChunkId,
) -> Result<Option<Locator>> {
    let Some(value) = snapshot.get(&keys::index(dataset, hash))? else {
        return Ok(None);
    };
    let handle = format::handle(value.as_ref())?;
    drop(value);
    let location = locator(snapshot, dataset, handle)?;
    if location.hash != hash {
        return Err(Error::corruption("native hash index and locator disagree"));
    }
    Ok(Some(location))
}

/// Resolve the entire prepared object's index and locator rows from one immutable root.
pub(crate) fn lookup_batch(
    snapshot: &Snapshot,
    dataset: DatasetId,
    chunks: &[encoded::Chunk],
) -> Result<Vec<Option<Locator>>> {
    let mut hits = {
        let mut keys: Vec<_> = chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| (keys::index(dataset, chunk.hash), i))
            .collect();
        keys.sort_unstable_by_key(|(key, _)| *key);
        let sorted: Vec<_> = keys.iter().map(|(key, _)| key.as_slice()).collect();
        let mut hits = Vec::with_capacity(chunks.len());
        snapshot.visit_inline_sorted(&sorted, |i, value| {
            if let Some(value) = value {
                hits.push((format::handle(value)?, keys[i].1));
            }
            Ok(())
        })?;
        hits
    };
    let mut locations = vec![None; chunks.len()];
    if hits.is_empty() {
        return Ok(locations);
    }
    hits.sort_unstable_by_key(|&(handle, _)| handle);
    let keys: Vec<_> = hits
        .iter()
        .map(|&(handle, _)| keys::locator(dataset, handle))
        .collect();
    let sorted: Vec<_> = keys.iter().map(|key| key.as_slice()).collect();
    snapshot.visit_inline_sorted(&sorted, |i, value| {
        let (handle, index) = hits[i];
        let bytes =
            value.ok_or_else(|| Error::corruption("hash index references a missing locator"))?;
        let location = Locator::decode(dataset, handle, bytes)?;
        if location.hash != chunks[index].hash {
            return Err(Error::corruption("native hash index and locator disagree"));
        }
        locations[index] = Some(location);
        Ok(())
    })?;
    Ok(locations)
}

pub(crate) fn chunk(snapshot: &Snapshot, location: Locator) -> Result<Vec<u8>> {
    chunk_with(location, &mut |address, output| {
        snapshot.read_bytes(address, output)
    })
}

pub(in crate::blob) fn chunk_with(
    location: Locator,
    read: &mut dyn FnMut(volume::Address, &mut [u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    if location.stored_bytes == 0
        || location.stored_bytes as usize > model::cdc::MAX_BYTES
        || location.logical_bytes == 0
        || location.logical_bytes as usize > model::cdc::MAX_BYTES
    {
        return Err(Error::corruption("native chunk exceeds bounded length"));
    }
    let mut encoded = vec![0; location.stored_bytes as usize];
    read(location.address, &mut encoded)?;
    let raw = compression::decode_owned(location.codec, encoded, location.logical_bytes as usize)?;
    if ChunkId::from_bytes(&raw) != location.hash {
        return Err(Error::corruption("native chunk digest mismatch"));
    }
    Ok(raw)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestChunk {
    pub logical_offset: u64,
    pub logical_bytes: u32,
    pub handle: u64,
}

pub struct ManifestCursor<S = Snapshot> {
    pub(super) export: Export<S>,
    prefix: [u8; keys::MANIFEST_PREFIX_BYTES],
    pub(super) receipt: PreparedReceipt,
    pub(super) expected_chunks: u64,
    seen: u64,
    position: u64,
    block: Option<Block>,
    index: usize,
    full: bool,
    finished: bool,
    _memory: MemoryLease,
    _active: Active,
}

pub(super) struct WholeDigest {
    streaming: Option<blake3::Hasher>,
    single: Option<ChunkId>,
}

impl WholeDigest {
    pub(super) fn new(expected_chunks: u64) -> Self {
        Self {
            streaming: (expected_chunks != 1).then(blake3::Hasher::new),
            single: None,
        }
    }

    // The caller has already verified the decoded bytes against the locator hash.
    pub(super) fn observe(&mut self, bytes: &[u8], chunk_hash: ChunkId) {
        if let Some(hash) = &mut self.streaming {
            hash.update(bytes);
        } else {
            self.single = Some(chunk_hash);
        }
    }

    pub(super) fn finish(self, cursor: &mut ManifestCursor<impl Borrow<Snapshot>>) -> Result<()> {
        // Exhaust the manifest first. A full cursor rejects an incorrect chunk count.
        if cursor.next_chunk()?.is_some() || !self.matches(cursor.receipt.content_hash) {
            return Err(Error::corruption(
                "native object digest or Manifest terminal mismatch",
            ));
        }
        Ok(())
    }

    pub(super) fn matches(self, expected: ChunkId) -> bool {
        self.streaming.map_or(self.single, |hash| {
            Some(ChunkId(*hash.finalize().as_bytes()))
        }) == Some(expected)
    }
}

impl<S: Borrow<Snapshot>> ManifestCursor<S> {
    pub fn next_chunk(&mut self) -> Result<Option<ManifestChunk>> {
        if self.finished {
            return Ok(None);
        }
        loop {
            if let Some(block) = &self.block
                && self.index < block.count
            {
                let item = block.entries[self.index];
                let end = self
                    .position
                    .checked_add(u64::from(item.length))
                    .ok_or_else(|| Error::corruption("Manifest range overflow"))?;
                if end > self.receipt.logical_bytes {
                    return Err(Error::corruption("Manifest exceeds receipt length"));
                }
                let entry = ManifestChunk {
                    logical_offset: self.position,
                    logical_bytes: item.length,
                    handle: item.handle,
                };
                self.position = end;
                self.index += 1;
                self.seen = self
                    .seen
                    .checked_add(1)
                    .ok_or_else(|| Error::corruption("Manifest chunk count overflow"))?;
                return Ok(Some(entry));
            }
            let next = self.export.next_row()?;
            let Some(row) = next.filter(|row| row.key().starts_with(&self.prefix)) else {
                self.finished = true;
                if self.position != self.receipt.logical_bytes
                    || (self.full && self.seen != self.expected_chunks)
                {
                    return Err(Error::corruption(
                        "Manifest is incomplete or has incorrect chunk count",
                    ));
                }
                return Ok(None);
            };
            let offset = keys::offset(row.key(), &self.prefix)?;
            if offset != self.position {
                return Err(Error::corruption("native Manifest has a gap or overlap"));
            }
            let block = Block::decode(row.value())?;
            if offset
                .checked_add(block.bytes())
                .is_none_or(|end| end > self.receipt.logical_bytes)
            {
                return Err(Error::corruption("Manifest block exceeds object length"));
            }
            self.block = Some(block);
            self.index = 0;
        }
    }

    pub fn locator(&self, handle: u64) -> Result<Locator> {
        locator(self.export.snapshot(), self.receipt.dataset_id, handle)
    }
}

impl NativeBlob {
    /// Owner/GC view of a durable pending prefix. It is not a user-visible prepared receipt.
    pub fn stage_manifest(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<ManifestCursor> {
        let active = self.enter()?;
        let memory = self.inner.store.reserve_memory(4096)?;
        let snapshot = self.inner.store.snapshot()?;
        let stage = stage(&snapshot, dataset, operation)?;
        if stage.kind == StageKind::Aborted {
            return Err(Error::NotFound);
        }
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: operation,
            content_hash: stage.hash,
            logical_bytes: stage.logical,
        };
        let body = manifest_id(&snapshot, dataset, operation, &stage)?;
        let prefix = keys::manifest_prefix(dataset, body);
        let export = snapshot.export(Some(&prefix))?;
        Ok(ManifestCursor {
            export,
            prefix,
            receipt,
            expected_chunks: stage.chunks,
            seen: 0,
            position: 0,
            block: None,
            index: 0,
            full: true,
            finished: false,
            _memory: memory,
            _active: active,
        })
    }

    pub(super) fn manifest_from(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
    ) -> Result<ManifestCursor> {
        let active = self.enter()?;
        let memory = self.inner.store.reserve_memory(4096)?;
        let snapshot = self.inner.store.snapshot()?;
        self.manifest_at(snapshot, receipt, offset, active, memory)
    }

    pub(super) fn manifest_borrowed<'a>(
        &self,
        snapshot: &'a Snapshot,
        receipt: &PreparedReceipt,
        offset: u64,
    ) -> Result<ManifestCursor<&'a Snapshot>> {
        let active = self.enter()?;
        let memory = snapshot.reserve_memory(4096)?;
        self.manifest_at(snapshot, receipt, offset, active, memory)
    }

    pub(super) fn manifest_at<S: Borrow<Snapshot>>(
        &self,
        snapshot: S,
        receipt: &PreparedReceipt,
        offset: u64,
        active: Active,
        memory: MemoryLease,
    ) -> Result<ManifestCursor<S>> {
        let view = snapshot.borrow();
        self.check_snapshot(view)?;
        let stage = stage(view, receipt.dataset_id, receipt.operation_id)?;
        if stage.receipt(receipt.dataset_id, receipt.operation_id)? != *receipt {
            return Err(Error::corruption("receipt differs from native stage"));
        }
        let body = manifest_id(view, receipt.dataset_id, receipt.operation_id, &stage)?;
        let prefix = keys::manifest_prefix(receipt.dataset_id, body);
        let (mut start, mut first) = (0, None);
        let mut after_buf = [0u8; keys::MANIFEST_KEY_BYTES];
        let mut after_len = prefix.len();
        after_buf[..after_len].copy_from_slice(&prefix);
        if offset != 0 && offset < receipt.logical_bytes {
            let inclusive = keys::manifest_key_inclusive(receipt.dataset_id, body, offset);
            let page = view.scan_reverse(Some(&inclusive), 1)?;
            let row = page
                .entries
                .first()
                .filter(|row| row.0.starts_with(&prefix))
                .ok_or_else(|| Error::corruption("Manifest does not cover requested offset"))?;
            start = keys::offset(&row.0, &prefix)?;
            let block = Block::decode(&row.1)?;
            if start
                .checked_add(block.bytes())
                .is_none_or(|end| end <= offset || end > receipt.logical_bytes)
            {
                return Err(Error::corruption("Manifest seek block is invalid"));
            }
            first = Some(block);
            if row.0.len() != keys::MANIFEST_KEY_BYTES {
                return Err(Error::corruption("invalid native Manifest offset key"));
            }
            after_buf.copy_from_slice(&row.0);
            after_len = row.0.len();
        }
        let export = Export::from_snapshot(snapshot, Some(&after_buf[..after_len]))?;
        Ok(ManifestCursor {
            export,
            prefix,
            receipt: receipt.clone(),
            expected_chunks: stage.chunks,
            seen: 0,
            position: start,
            block: first,
            index: 0,
            full: start == 0,
            finished: false,
            _memory: memory,
            _active: active,
        })
    }
}
