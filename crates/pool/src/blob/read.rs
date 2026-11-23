use super::{
    Active, NativeBlob, READ_BYTES,
    format::{self, Block, Locator, ManifestId, SharedManifest, Stage},
    keys,
};
use ::blob::compression;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::{borrow::Borrow, io::Write, sync::Arc};
use volume::{Export, Snapshot, Value, budget::MemoryLease};
mod checkpoint;
mod owned;
mod session;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NativeFrameStats {
    pub ranges: u64,
    pub chunks: u64,
    pub logical_bytes: u64,
    pub live_chunk_loans: usize,
    pub peak_chunk_loans: usize,
}
#[derive(Default)]
pub(super) struct FrameCounters {
    ranges: AtomicU64,
    chunks: AtomicU64,
    logical_bytes: AtomicU64,
    live: AtomicUsize,
    peak: AtomicUsize,
}

pub(crate) fn stage(
    snapshot: &Snapshot,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Stage> {
    stage_from(|key| snapshot.get(key), dataset, operation)
}

fn stage_from(
    mut get: impl FnMut(&[u8]) -> Result<Option<Value>>,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Stage> {
    if let Some(retired) = get(&super::gc::retired_key(dataset, operation))? {
        super::gc::decode_retired(dataset, operation, &retired)?;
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

fn manifest_id_from(
    mut get: impl FnMut(&[u8]) -> Result<Option<Value>>,
    dataset: DatasetId,
    operation: OperationId,
    stage: &Stage,
) -> Result<ManifestId> {
    let id = stage.manifest_id(operation);
    if stage.shared.is_some() {
        let header = get(&keys::shared_manifest(dataset, id))?
            .ok_or_else(|| format::corrupt("shared Manifest header missing"))?;
        SharedManifest::decode(&header)?.check_stage(stage)?;
    }
    Ok(id)
}
pub(crate) fn locator(snapshot: &Snapshot, dataset: DatasetId, handle: u64) -> Result<Locator> {
    locator_from(|key| snapshot.get(key), dataset, handle)
}

fn locator_from(
    mut get: impl FnMut(&[u8]) -> Result<Option<Value>>,
    dataset: DatasetId,
    handle: u64,
) -> Result<Locator> {
    Locator::decode(
        dataset,
        handle,
        get(&keys::locator(dataset, handle))?
            .ok_or_else(|| format::corrupt("Manifest references missing native locator"))?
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
        return Err(format::corrupt("native hash index and locator disagree"));
    }
    Ok(Some(location))
}
/// Resolve the entire prepared object's index and locator rows from one immutable root.
pub(crate) fn lookup_batch(
    snapshot: &Snapshot,
    dataset: DatasetId,
    chunks: &[super::encoded::Chunk],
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
            value.ok_or_else(|| format::corrupt("hash index references a missing locator"))?;
        let location = Locator::decode(dataset, handle, bytes)?;
        if location.hash != chunks[index].hash {
            return Err(format::corrupt("native hash index and locator disagree"));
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

pub(super) fn chunk_with(
    location: Locator,
    read: &mut dyn FnMut(volume::Address, &mut [u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    if location.stored_bytes == 0
        || location.stored_bytes as usize > ::blob::chunking::MAX_BYTES
        || location.logical_bytes == 0
        || location.logical_bytes as usize > ::blob::chunking::MAX_BYTES
    {
        return Err(format::corrupt("native chunk exceeds bounded length"));
    }
    let mut encoded = vec![0; location.stored_bytes as usize];
    read(location.address, &mut encoded)?;
    let raw = compression::decode_owned(location.codec, encoded, location.logical_bytes as usize)?;
    if ChunkId::from_bytes(&raw) != location.hash {
        return Err(format::corrupt("native chunk digest mismatch"));
    }
    Ok(raw)
}

#[derive(Default)]
struct ChunkReader {
    encoded: Vec<u8>,
    decoder: compression::Decoder,
}

fn copy_scratch_bytes(logical: u64) -> usize {
    // A RAW copy needs one input buffer. Account for old and new capacities
    // during growth, plus the allocation bookkeeping.
    let maximum = logical.min(::blob::chunking::MAX_BYTES as u64) as usize;
    2 * maximum.next_power_of_two() + 4096
}
fn range_end(receipt: &PreparedReceipt, offset: u64, length: u64) -> Result<u64> {
    offset
        .checked_add(length)
        .filter(|end| *end <= receipt.logical_bytes)
        .ok_or(Error::InvalidArgument("invalid native Blob range"))
}
impl ChunkReader {
    fn read<'a>(&'a mut self, snapshot: &Snapshot, location: Locator) -> Result<&'a [u8]> {
        let stored = location.stored_bytes as usize;
        if stored == 0
            || stored > ::blob::chunking::MAX_BYTES
            || location.logical_bytes == 0
            || location.logical_bytes as usize > ::blob::chunking::MAX_BYTES
        {
            return Err(format::corrupt("native chunk exceeds bounded length"));
        }
        if stored > self.encoded.capacity() {
            let capacity = stored.next_power_of_two().min(::blob::chunking::MAX_BYTES);
            self.encoded.reserve_exact(capacity - self.encoded.len());
        }
        self.encoded.resize(stored, 0);
        snapshot.read_bytes(location.address, &mut self.encoded)?;
        let raw = self.decoder.decode(
            location.codec,
            &self.encoded,
            location.logical_bytes as usize,
        )?;
        if ChunkId::from_bytes(raw) != location.hash {
            return Err(format::corrupt("native chunk digest mismatch"));
        }
        Ok(raw)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestChunk {
    pub logical_offset: u64,
    pub logical_bytes: u32,
    pub handle: u64,
}
pub struct ManifestCursor<S = Snapshot> {
    export: Export<S>,
    prefix: Vec<u8>,
    receipt: PreparedReceipt,
    expected_chunks: u64,
    seen: u64,
    position: u64,
    block: Option<Block>,
    index: usize,
    full: bool,
    finished: bool,
    _memory: MemoryLease,
    _active: Active,
}

struct WholeDigest {
    streaming: Option<blake3::Hasher>,
    single: Option<ChunkId>,
}

impl WholeDigest {
    fn new(expected_chunks: u64) -> Self {
        Self {
            streaming: (expected_chunks != 1).then(blake3::Hasher::new),
            single: None,
        }
    }

    // The caller has already verified the decoded bytes against the locator hash.
    fn observe(&mut self, bytes: &[u8], chunk_hash: ChunkId) {
        if let Some(hash) = &mut self.streaming {
            hash.update(bytes);
        } else {
            self.single = Some(chunk_hash);
        }
    }

    fn finish(self, cursor: &mut ManifestCursor<impl Borrow<Snapshot>>) -> Result<()> {
        // Exhaust the manifest first. A full cursor rejects an incorrect chunk count.
        if cursor.next_chunk()?.is_some() || !self.matches(cursor.receipt.content_hash) {
            return Err(format::corrupt(
                "native object digest or Manifest terminal mismatch",
            ));
        }
        Ok(())
    }

    fn matches(self, expected: ChunkId) -> bool {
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
                    .ok_or_else(|| format::corrupt("Manifest range overflow"))?;
                if end > self.receipt.logical_bytes {
                    return Err(format::corrupt("Manifest exceeds receipt length"));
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
                    .ok_or_else(|| format::corrupt("Manifest chunk count overflow"))?;
                return Ok(Some(entry));
            }
            let next = self.export.next_row()?;
            let Some(row) = next.filter(|row| row.key().starts_with(&self.prefix)) else {
                self.finished = true;
                if self.position != self.receipt.logical_bytes
                    || (self.full && self.seen != self.expected_chunks)
                {
                    return Err(format::corrupt(
                        "Manifest is incomplete or has incorrect chunk count",
                    ));
                }
                return Ok(None);
            };
            let offset = keys::offset(row.key(), &self.prefix)?;
            if offset != self.position {
                return Err(format::corrupt("native Manifest has a gap or overlap"));
            }
            let block = Block::decode(row.value())?;
            if offset
                .checked_add(block.bytes())
                .is_none_or(|end| end > self.receipt.logical_bytes)
            {
                return Err(format::corrupt("Manifest block exceeds object length"));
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
    pub fn frame_read_stats(&self) -> NativeFrameStats {
        let c = &self.inner.frame_reads;
        NativeFrameStats {
            ranges: c.ranges.load(Ordering::Relaxed),
            chunks: c.chunks.load(Ordering::Relaxed),
            logical_bytes: c.logical_bytes.load(Ordering::Relaxed),
            live_chunk_loans: c.live.load(Ordering::Relaxed),
            peak_chunk_loans: c.peak.load(Ordering::Relaxed),
        }
    }
    fn range_frames(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.range_frames_with(
            receipt,
            offset,
            length,
            sink,
            || self.store().reserve_memory(READ_BYTES),
            || self.manifest_from(receipt, offset),
        )
    }

    pub(crate) fn read_frames_at(
        &self,
        snapshot: &Snapshot,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        if self.store().limits().max_read_views < 2 {
            return Err(Error::InvalidArgument(
                "owned frames require two native read views",
            ));
        }
        self.check_snapshot(snapshot)?;
        self.range_frames_with(
            receipt,
            offset,
            length,
            sink,
            || snapshot.reserve_memory(READ_BYTES),
            || self.manifest_borrowed(snapshot, receipt, offset),
        )
    }

    fn range_frames_with<S: Borrow<Snapshot>>(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
        reserve: impl FnOnce() -> Result<MemoryLease>,
        manifest: impl FnOnce() -> Result<ManifestCursor<S>>,
    ) -> Result<()> {
        let end = range_end(receipt, offset, length)?;
        let memory = reserve()?;
        let cursor = manifest()?;
        self.frames_cursor(cursor, offset, end, memory, sink)
    }
    fn frames_cursor(
        &self,
        cursor: ManifestCursor<impl Borrow<Snapshot>>,
        offset: u64,
        end: u64,
        memory: MemoryLease,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        if offset == end {
            return Ok(());
        }
        check_frame_capacity(sink)?;
        let scope = owned::Scope::new(
            memory,
            cursor.export.snapshot().try_clone()?,
            self.inner.frame_reads.clone(),
        );
        self.emit_frames(cursor, offset, end, &scope, sink)
    }

    fn emit_frames(
        &self,
        mut cursor: ManifestCursor<impl Borrow<Snapshot>>,
        offset: u64,
        end: u64,
        scope: &Arc<owned::Scope>,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let receipt = cursor.receipt.clone();
        self.inner
            .frame_reads
            .ranges
            .fetch_add(1, Ordering::Relaxed);
        let _producer = owned::Producer(scope.clone());
        let mut reader = owned::Reader::default();
        let whole = offset == 0 && end == receipt.logical_bytes;
        let mut digest = whole.then(|| WholeDigest::new(cursor.expected_chunks));
        let mut position = offset;
        while position < end {
            // A producer credit is part of the same two queued/in-flight slots.
            let mut credit = Some(sink.reserve_credit()?);
            let entry = cursor
                .next_chunk()?
                .ok_or_else(|| format::corrupt("native Manifest ended before requested range"))?;
            let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
            if chunk_end <= offset {
                continue;
            }
            if entry.logical_offset > position {
                return Err(format::corrupt("native Manifest has a range gap"));
            }
            let location = cursor.locator(entry.handle)?;
            if location.logical_bytes != entry.logical_bytes {
                return Err(format::corrupt("Manifest and locator lengths differ"));
            }
            let raw = reader.read(cursor.export.snapshot(), location, scope.acquire())?;
            self.inner
                .frame_reads
                .chunks
                .fetch_add(1, Ordering::Relaxed);
            self.inner
                .frame_reads
                .logical_bytes
                .fetch_add(raw.len() as u64, Ordering::Relaxed);
            if let Some(digest) = &mut digest {
                digest.observe(&raw, location.hash);
            }
            let to = chunk_end.min(end);
            if to == end
                && let Some(digest) = digest.take()
            {
                digest.finish(&mut cursor)?;
            }
            let mut from = (position - entry.logical_offset) as usize;
            let until = (to - entry.logical_offset) as usize;
            while from < until {
                let token = match credit.take() {
                    Some(token) => token,
                    None => sink.reserve_credit()?,
                };
                let next = (from + sink.frame_bytes()).min(until);
                sink.push(token, raw.slice(from..next))?;
                from = next;
            }
            position = to;
        }
        Ok(())
    }
    pub fn locator(&self, dataset: DatasetId, handle: u64) -> Result<Locator> {
        let _active = self.enter()?;
        let snapshot = self.inner.store.snapshot()?;
        locator(&snapshot, dataset, handle)
    }
    pub fn manifest(&self, receipt: &PreparedReceipt) -> Result<ManifestCursor> {
        self.manifest_from(receipt, 0)
    }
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
        if stage.kind == super::StageKind::Aborted {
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
    fn manifest_from(&self, receipt: &PreparedReceipt, offset: u64) -> Result<ManifestCursor> {
        let active = self.enter()?;
        let memory = self.inner.store.reserve_memory(4096)?;
        let snapshot = self.inner.store.snapshot()?;
        self.manifest_at(snapshot, receipt, offset, active, memory)
    }
    fn manifest_borrowed<'a>(
        &self,
        snapshot: &'a Snapshot,
        receipt: &PreparedReceipt,
        offset: u64,
    ) -> Result<ManifestCursor<&'a Snapshot>> {
        let active = self.enter()?;
        let memory = snapshot.reserve_memory(4096)?;
        self.manifest_at(snapshot, receipt, offset, active, memory)
    }

    fn check_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        if !snapshot.belongs_to(self.store()) {
            return Err(Error::InvalidArgument(
                "Blob snapshot belongs to another native owner",
            ));
        }
        Ok(())
    }

    fn manifest_at<S: Borrow<Snapshot>>(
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
            return Err(format::corrupt("receipt differs from native stage"));
        }
        let body = manifest_id(view, receipt.dataset_id, receipt.operation_id, &stage)?;
        let prefix = keys::manifest_prefix(receipt.dataset_id, body);
        let (mut start, mut first, mut after) = (0, None, prefix.clone());
        if offset != 0 && offset < receipt.logical_bytes {
            let mut inclusive = keys::manifest(receipt.dataset_id, body, offset);
            inclusive.push(0);
            let page = view.scan_reverse(Some(&inclusive), 1)?;
            let row = page
                .entries
                .first()
                .filter(|row| row.0.starts_with(&prefix))
                .ok_or_else(|| format::corrupt("Manifest does not cover requested offset"))?;
            start = keys::offset(&row.0, &prefix)?;
            let block = Block::decode(&row.1)?;
            if start
                .checked_add(block.bytes())
                .is_none_or(|end| end <= offset || end > receipt.logical_bytes)
            {
                return Err(format::corrupt("Manifest seek block is invalid"));
            }
            first = Some(block);
            after = row.0.clone();
        }
        let export = Export::from_snapshot(snapshot, Some(&after))?;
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
    pub(crate) fn range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.copy_range_with(
            receipt,
            offset,
            length,
            output,
            |bytes| self.store().reserve_memory(bytes),
            || self.manifest_from(receipt, offset),
        )
    }
    pub(crate) fn read_range_at(
        &self,
        snapshot: &Snapshot,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.check_snapshot(snapshot)?;
        self.copy_range_with(
            receipt,
            offset,
            length,
            output,
            // A pinned copy can grow scratch when it first observes a Zstd chunk.
            |_| snapshot.reserve_memory(copy_scratch_bytes(receipt.logical_bytes)),
            || self.manifest_borrowed(snapshot, receipt, offset),
        )
    }
    fn copy_range_with<S: Borrow<Snapshot>>(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        reserve: impl FnOnce(usize) -> Result<MemoryLease>,
        manifest: impl FnOnce() -> Result<ManifestCursor<S>>,
    ) -> Result<()> {
        let end = range_end(receipt, offset, length)?;
        // NFS overlay blocks use the synchronous range path. Large generic
        // ranges keep their pre-admitted decoder budget through the copy.
        let bytes = if receipt.logical_bytes <= filesystem::BLOCK_BYTES as u64 {
            copy_scratch_bytes(receipt.logical_bytes)
        } else {
            READ_BYTES
        };
        let memory = reserve(bytes)?;
        let cursor = manifest()?;
        self.copy_cursor(cursor, offset, end, memory, output)
    }
    fn copy_cursor(
        &self,
        mut cursor: ManifestCursor<impl Borrow<Snapshot>>,
        offset: u64,
        end: u64,
        mut memory: MemoryLease,
        output: &mut dyn Write,
    ) -> Result<()> {
        let receipt = cursor.receipt.clone();
        if offset == end {
            return Ok(());
        }
        let whole = offset == 0 && end == receipt.logical_bytes;
        let mut digest = whole.then(|| WholeDigest::new(cursor.expected_chunks));
        let mut position = offset;
        let mut chunks = ChunkReader::default();
        while position < end {
            let entry = cursor
                .next_chunk()?
                .ok_or_else(|| format::corrupt("native Manifest ended before requested range"))?;
            let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
            if chunk_end <= offset {
                continue;
            }
            if entry.logical_offset > position {
                return Err(format::corrupt("native Manifest has a range gap"));
            }
            let location = cursor.locator(entry.handle)?;
            if location.logical_bytes != entry.logical_bytes {
                return Err(format::corrupt("Manifest and locator lengths differ"));
            }
            if u64::from(location.logical_bytes) > receipt.logical_bytes {
                return Err(format::corrupt("native chunk exceeds object length"));
            }
            if location.codec == compression::ZSTD && memory.bytes() < READ_BYTES {
                // Admit the decoder and its output before either can allocate.
                memory.resize(READ_BYTES)?;
            }
            let raw = chunks.read(cursor.export.snapshot(), location)?;
            if let Some(digest) = &mut digest {
                digest.observe(raw, location.hash);
            }
            let to = chunk_end.min(end);
            output.write_all(
                &raw[(position - entry.logical_offset) as usize
                    ..(to - entry.logical_offset) as usize],
            )?;
            position = to;
        }
        if let Some(digest) = digest {
            digest.finish(&mut cursor)?;
        }
        Ok(())
    }
    pub fn visit_receipt(
        &self,
        receipt: &PreparedReceipt,
        mut visitor: impl FnMut(Locator) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = self.manifest(receipt)?;
        while let Some(entry) = cursor.next_chunk()? {
            visitor(cursor.locator(entry.handle)?)?;
        }
        Ok(())
    }
    /// Rewrite a locator after the owner copied its complete encoded payload during safe GC.
    pub fn relocate_locator_record(
        key: &[u8],
        value: &[u8],
        address: volume::Address,
    ) -> Result<Vec<u8>> {
        let (dataset, handle) = keys::decode_locator(key)?;
        let mut location = Locator::decode(dataset, handle, value)?;
        location.address = address;
        let bytes = location.encode();
        Locator::decode(dataset, handle, &bytes)?;
        Ok(bytes.to_vec())
    }
}

fn check_frame_capacity(sink: &dyn contracts::frames::FrameSink) -> Result<()> {
    if sink.frame_bytes() == 0 {
        return Err(Error::InvalidArgument("zero frame capacity"));
    }
    Ok(())
}

impl contracts::frames::VerifiedBlobSource for NativeBlob {
    fn read_range_frames(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.range_frames(receipt, offset, length, sink)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_range_buffer_grows_once_and_verifies_before_return() {
        let dir = tempfile::tempdir().unwrap();
        let group =
            volume::device::Group::create_image(dir.path().join("raw.img"), 2 * 1024 * 1024)
                .unwrap();
        let store = volume::Store::new(group, volume::Limits::default()).unwrap();
        let bytes = vec![7; 200000];
        let mut tx = store.begin_write().unwrap();
        let address = tx.append_bytes(&bytes).unwrap();
        tx.commit().unwrap();
        let snapshot = store.snapshot().unwrap();
        let location = Locator {
            dataset_id: DatasetId(1),
            handle: 1,
            address,
            stored_bytes: bytes.len() as u32,
            logical_bytes: bytes.len() as u32,
            codec: compression::RAW,
            hash: ChunkId::from_bytes(&bytes),
        };
        let mut reader = ChunkReader::default();
        let mut pointer = None;
        let mut growths = 0;
        for _ in 0..100 {
            let capacity = reader.encoded.capacity();
            let raw = reader.read(&snapshot, location).unwrap();
            assert_eq!(raw, bytes);
            if let Some(expected) = pointer {
                assert_eq!(raw.as_ptr(), expected);
            } else {
                pointer = Some(raw.as_ptr());
            }
            assert_eq!(raw.as_ptr(), reader.encoded.as_ptr());
            growths += usize::from(capacity != reader.encoded.capacity());
            assert!(reader.encoded.capacity() <= ::blob::chunking::MAX_BYTES);
        }
        assert_eq!(growths, 1, "one payload-buffer growth across100 RAW chunks");
        for size in [220000, ::blob::chunking::MAX_BYTES] {
            let bytes = vec![9; size];
            let mut tx = store.begin_write().unwrap();
            let address = tx.append_bytes(&bytes).unwrap();
            tx.commit().unwrap();
            let current = store.snapshot().unwrap();
            let changed = Locator {
                address,
                stored_bytes: size as u32,
                logical_bytes: size as u32,
                hash: ChunkId::from_bytes(&bytes),
                ..location
            };
            assert_eq!(reader.read(&current, changed).unwrap(), bytes);
            assert!(reader.encoded.capacity() <= ::blob::chunking::MAX_BYTES);
        }

        let mut corrupt = location;
        corrupt.hash = ChunkId([0; 32]);
        assert!(reader.read(&snapshot, corrupt).is_err());
    }
}

#[cfg(test)]
mod frame_tests;
