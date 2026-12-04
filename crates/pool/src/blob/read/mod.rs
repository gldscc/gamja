#[cfg(test)]
use super::format::Stage;
use super::{
    Active, NativeBlob, READ_BYTES,
    format::{self, Block, Locator, ManifestId},
    keys,
};
use crate::blob::compression;
#[cfg(test)]
use model::OperationId;
use model::{ChunkId, DatasetId, Error, PreparedReceipt, Result};
use std::{borrow::Borrow, io::Write, sync::atomic::Ordering};
use volume::{Snapshot, budget::MemoryLease};

mod checkpoint;
mod frames;
mod manifest;
mod owned;
mod session;

#[cfg(test)]
mod frame_tests;

pub(super) use frames::FrameCounters;
pub use frames::NativeFrameStats;
use frames::check_frame_capacity;
pub(in crate::blob) use manifest::chunk_with;
pub use manifest::{ManifestChunk, ManifestCursor};
use manifest::{WholeDigest, locator_from, manifest_id_from, stage_from};
pub(crate) use manifest::{chunk, locator, lookup, lookup_batch, manifest_id, stage};

#[derive(Default)]
struct ChunkReader {
    encoded: Vec<u8>,
    decoder: compression::Decoder,
}

fn copy_scratch_bytes(logical: u64) -> usize {
    // A RAW copy needs one input buffer. Account for old and new capacities
    // during growth, plus the allocation bookkeeping.
    let maximum = logical.min(model::cdc::MAX_BYTES as u64) as usize;
    2 * maximum.next_power_of_two() + 4096
}

fn range_end(receipt: &PreparedReceipt, offset: u64, length: u64) -> Result<u64> {
    offset
        .checked_add(length)
        .filter(|end| *end <= receipt.logical_bytes)
        .ok_or(Error::InvalidArgument("invalid native Blob range".into()))
}

impl ChunkReader {
    fn read<'a>(&'a mut self, snapshot: &Snapshot, location: Locator) -> Result<&'a [u8]> {
        let stored = location.stored_bytes as usize;
        if stored == 0
            || stored > model::cdc::MAX_BYTES
            || location.logical_bytes == 0
            || location.logical_bytes as usize > model::cdc::MAX_BYTES
        {
            return Err(Error::corruption("native chunk exceeds bounded length"));
        }
        if stored > self.encoded.capacity() {
            let capacity = stored.next_power_of_two().min(model::cdc::MAX_BYTES);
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
            return Err(Error::corruption("native chunk digest mismatch"));
        }
        Ok(raw)
    }
}

impl NativeBlob {
    pub fn locator(&self, dataset: DatasetId, handle: u64) -> Result<Locator> {
        let _active = self.enter()?;
        let snapshot = self.inner.store.snapshot()?;
        locator(&snapshot, dataset, handle)
    }

    pub fn manifest(&self, receipt: &PreparedReceipt) -> Result<ManifestCursor> {
        self.manifest_from(receipt, 0)
    }

    fn check_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        if !snapshot.belongs_to(self.store()) {
            return Err(Error::InvalidArgument(
                "Blob snapshot belongs to another native owner".into(),
            ));
        }
        Ok(())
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
                .ok_or_else(|| Error::corruption("native Manifest ended before requested range"))?;
            let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
            if chunk_end <= offset {
                continue;
            }
            if entry.logical_offset > position {
                return Err(Error::corruption("native Manifest has a range gap"));
            }
            let location = cursor.locator(entry.handle)?;
            if location.logical_bytes != entry.logical_bytes {
                return Err(Error::corruption("Manifest and locator lengths differ"));
            }
            if u64::from(location.logical_bytes) > receipt.logical_bytes {
                return Err(Error::corruption("native chunk exceeds object length"));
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
