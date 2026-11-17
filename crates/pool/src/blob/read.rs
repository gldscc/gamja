use super::{
    Active, NativeBlob, READ_BYTES,
    format::{self, Block, Locator, ManifestId, SharedManifest, Stage},
    keys,
};
use ::blob::compression;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::io::Write;
use volume::{Export, Snapshot, budget::MemoryLease};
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
    if super::gc::retired(snapshot, dataset, operation)?.is_some() {
        return Err(Error::NotFound);
    }
    Stage::decode(
        snapshot
            .get(&keys::stage(dataset, operation))?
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
    let id = stage.manifest_id(operation);
    if stage.shared.is_some() {
        let header = snapshot
            .get(&keys::shared_manifest(dataset, id))?
            .ok_or_else(|| format::corrupt("shared Manifest header missing"))?;
        SharedManifest::decode(&header)?.check_stage(stage)?;
    }
    Ok(id)
}
pub(crate) fn locator(snapshot: &Snapshot, dataset: DatasetId, handle: u64) -> Result<Locator> {
    Locator::decode(
        dataset,
        handle,
        snapshot
            .get(&keys::locator(dataset, handle))?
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
pub(crate) fn chunk(snapshot: &Snapshot, location: Locator) -> Result<Vec<u8>> {
    if location.stored_bytes == 0
        || location.stored_bytes as usize > ::blob::chunking::MAX_BYTES
        || location.logical_bytes == 0
        || location.logical_bytes as usize > ::blob::chunking::MAX_BYTES
    {
        return Err(format::corrupt("native chunk exceeds bounded length"));
    }
    let mut encoded = vec![0; location.stored_bytes as usize];
    snapshot.read_bytes(location.address, &mut encoded)?;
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
pub struct ManifestCursor {
    export: Export,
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
impl ManifestCursor {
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
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= receipt.logical_bytes)
            .ok_or(Error::InvalidArgument("invalid native Blob range"))?;
        let memory = self.inner.store.reserve_memory(READ_BYTES)?;
        let cursor = self.manifest_from(receipt, offset)?;
        self.frames_cursor(cursor, offset, end, memory, sink)
    }
    fn frames_cursor(
        &self,
        mut cursor: ManifestCursor,
        offset: u64,
        end: u64,
        memory: MemoryLease,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let receipt = cursor.receipt.clone();
        if offset == end {
            return Ok(());
        }
        if sink.frame_bytes() == 0 {
            return Err(Error::InvalidArgument("zero frame capacity"));
        }
        let scope = owned::Scope::new(
            memory,
            cursor.export.snapshot().try_clone()?,
            self.inner.frame_reads.clone(),
        );
        self.inner
            .frame_reads
            .ranges
            .fetch_add(1, Ordering::Relaxed);
        let _producer = owned::Producer(scope.clone());
        let mut reader = owned::Reader::default();
        let whole = offset == 0 && end == receipt.logical_bytes;
        let mut hash = whole.then(blake3::Hasher::new);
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
            if let Some(hash) = &mut hash {
                hash.update(&raw);
            }
            let to = chunk_end.min(end);
            if to == end
                && let Some(hash) = hash.take()
                && (cursor.next_chunk()?.is_some()
                    || *hash.finalize().as_bytes() != receipt.content_hash.0)
            {
                return Err(format::corrupt(
                    "native object digest or Manifest terminal mismatch",
                ));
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
    fn manifest_at(
        &self,
        snapshot: Snapshot,
        receipt: &PreparedReceipt,
        offset: u64,
        active: Active,
        memory: MemoryLease,
    ) -> Result<ManifestCursor> {
        if !snapshot.belongs_to(self.store()) {
            return Err(Error::InvalidArgument(
                "Blob snapshot belongs to another native owner",
            ));
        }
        let stage = stage(&snapshot, receipt.dataset_id, receipt.operation_id)?;
        if stage.receipt(receipt.dataset_id, receipt.operation_id)? != *receipt {
            return Err(format::corrupt("receipt differs from native stage"));
        }
        let body = manifest_id(&snapshot, receipt.dataset_id, receipt.operation_id, &stage)?;
        let prefix = keys::manifest_prefix(receipt.dataset_id, body);
        let (mut start, mut first, mut after) = (0, None, prefix.clone());
        if offset != 0 && offset < receipt.logical_bytes {
            let mut inclusive = keys::manifest(receipt.dataset_id, body, offset);
            inclusive.push(0);
            let page = snapshot.scan_reverse(Some(&inclusive), 1)?;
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
        let export = snapshot.export(Some(&after))?;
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
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= receipt.logical_bytes)
            .ok_or(Error::InvalidArgument("invalid native Blob range"))?;
        let memory = self.inner.store.reserve_memory(READ_BYTES)?;
        let cursor = self.manifest_from(receipt, offset)?;
        self.copy_cursor(cursor, offset, end, memory, output)
    }
    fn copy_cursor(
        &self,
        mut cursor: ManifestCursor,
        offset: u64,
        end: u64,
        _memory: MemoryLease,
        output: &mut dyn Write,
    ) -> Result<()> {
        let receipt = cursor.receipt.clone();
        if offset == end {
            return Ok(());
        }
        let whole = offset == 0 && end == receipt.logical_bytes;
        let mut hash = whole.then(blake3::Hasher::new);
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
            let raw = chunks.read(cursor.export.snapshot(), location)?;
            if let Some(hash) = &mut hash {
                hash.update(raw);
            }
            let to = chunk_end.min(end);
            output.write_all(
                &raw[(position - entry.logical_offset) as usize
                    ..(to - entry.logical_offset) as usize],
            )?;
            position = to;
        }
        if let Some(hash) = hash
            && (cursor.next_chunk()?.is_some()
                || *hash.finalize().as_bytes() != receipt.content_hash.0)
        {
            return Err(format::corrupt(
                "native object digest or Manifest terminal mismatch",
            ));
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
    /// Extract packed payload references while streaming a raw metadata export.
    pub fn payload_reference(key: &[u8], value: &[u8]) -> Result<Option<(volume::Address, usize)>> {
        if key.starts_with(&keys::kind_prefix(keys::SHARED_MANIFEST)) {
            keys::decode_shared_manifest_key(key)?;
            SharedManifest::decode(value)?;
            return Ok(None);
        }
        if !key.starts_with(&keys::kind_prefix(keys::LOCATOR)) {
            return Ok(None);
        }
        let (dataset, handle) = keys::decode_locator(key)?;
        let location = Locator::decode(dataset, handle, value)?;
        Ok(Some((location.address, location.stored_bytes as usize)))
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
