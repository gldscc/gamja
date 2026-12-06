#[cfg(test)]
use super::format::Stage;
use super::{
    Active, NativeBlob, READ_BYTES,
    format::{Block, ManifestId},
    keys,
};
use contracts::slab::ExtentPtr;
use model::{ChunkId, Error, PreparedReceipt, Result};
use std::{borrow::Borrow, io::Write, sync::atomic::Ordering};
use volume::{Snapshot, budget::MemoryLease};

const READ_PREFETCH_WINDOW: usize = 16;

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
pub use manifest::{ManifestChunk, ManifestCursor};
use manifest::{WholeDigest, manifest_id_from, stage_from};
pub(crate) use manifest::{manifest_id, stage};

fn range_end(receipt: &PreparedReceipt, offset: u64, length: u64) -> Result<u64> {
    offset
        .checked_add(length)
        .filter(|end| *end <= receipt.logical_bytes)
        .ok_or(Error::InvalidArgument("invalid native Blob range".into()))
}

impl NativeBlob {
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
            |bytes| snapshot.reserve_memory(bytes),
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
        let budget_bytes = usize::try_from(length.min(READ_BYTES as u64))
            .unwrap_or(READ_BYTES)
            .max(4096);
        let memory = reserve(budget_bytes)?;
        let cursor = manifest()?;
        self.copy_cursor(cursor, offset, end, memory, output)
    }

    fn copy_cursor(
        &self,
        mut cursor: ManifestCursor<impl Borrow<Snapshot>>,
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
        let mut digest =
            whole.then(|| WholeDigest::new_mode(cursor.expected_chunks, cursor.merkle_digest));
        let mut position = offset;
        while position < end {
            let window = collect_extent_window(
                &mut cursor,
                offset,
                end,
                position,
                receipt.logical_bytes,
                READ_PREFETCH_WINDOW,
            )?;
            let ptrs: Vec<ExtentPtr> = window.iter().map(|&(_, ptr)| ptr).collect();
            let fetched = self.inner.slab.get_extents_parallel(&ptrs)?;
            for ((entry, ptr), raw) in window.into_iter().zip(fetched) {
                if raw.len() != ptr.raw_len as usize {
                    return Err(Error::corruption("slab extent byte length mismatch"));
                }
                if let Some(digest) = &mut digest {
                    digest.observe(&raw, ChunkId(ptr.content_id.0));
                }
                let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
                let to = chunk_end.min(end);
                output.write_all(
                    &raw[(position - entry.logical_offset) as usize
                        ..(to - entry.logical_offset) as usize],
                )?;
                position = to;
            }
        }
        if let Some(digest) = digest {
            digest.finish(&mut cursor)?;
        }
        Ok(())
    }

    pub fn visit_receipt(
        &self,
        receipt: &PreparedReceipt,
        mut visitor: impl FnMut(contracts::slab::ExtentPtr) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = self.manifest(receipt)?;
        while let Some((_, ptr)) = cursor.next_extent()? {
            let ptr = ptr.ok_or_else(|| Error::corruption("Manifest block lacks ExtentPtr"))?;
            visitor(ptr)?;
        }
        Ok(())
    }
}

pub(super) fn collect_extent_window(
    cursor: &mut ManifestCursor<impl Borrow<Snapshot>>,
    offset: u64,
    end: u64,
    mut position: u64,
    receipt_logical_bytes: u64,
    max_extents: usize,
) -> Result<Vec<(ManifestChunk, ExtentPtr)>> {
    let mut window = Vec::with_capacity(max_extents);
    while position < end && window.len() < max_extents {
        let (entry, ptr) = cursor
            .next_extent()?
            .ok_or_else(|| Error::corruption("native Manifest ended before requested range"))?;
        let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
        if chunk_end <= offset {
            continue;
        }
        if entry.logical_offset > position {
            return Err(Error::corruption("native Manifest has a range gap"));
        }
        let ptr = ptr.ok_or_else(|| Error::corruption("Manifest block lacks ExtentPtr"))?;
        if ptr.raw_len != entry.logical_bytes {
            return Err(Error::corruption("Manifest and slab extent lengths differ"));
        }
        if u64::from(ptr.raw_len) > receipt_logical_bytes {
            return Err(Error::corruption("native chunk exceeds object length"));
        }
        window.push((entry, ptr));
        position = chunk_end.min(end);
    }
    Ok(window)
}
