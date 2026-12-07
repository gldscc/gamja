//! `contracts::slab::SlabPort` implementation for [`SlabFabric`].
#![forbid(unsafe_code)]

use super::{
    reader::ReadOpts,
    slicer::slice_aligned_frames,
    store::{SLAB_STREAM_WINDOW_BYTES, SLAB_STREAM_WINDOW_CHUNKS, SlabFabric},
};
use bytes::Bytes;
use contracts::slab::{
    Codec, CompactReport, ContentId, ExtentPtr, MAX_CHUNK_BYTES, SlabId, SlabLoc, SlabPort,
};
use model::{
    Error, Result,
    cdc::{GearTable, Sketch, chunk_with_super_features},
};
use std::io::Read;

impl SlabPort for SlabFabric {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        if raw.is_empty() || raw.len() > MAX_CHUNK_BYTES as usize {
            return Err(Error::InvalidArgument(
                "chunk length must be 1..=MAX_CHUNK_BYTES".into(),
            ));
        }
        let sketch = GearTable::DEFAULT.sketch(raw);
        let mut ptrs = self.put_chunks_batch(&[(raw, sketch)])?;
        ptrs.pop()
            .ok_or_else(|| Error::backend_message("put returned empty result"))
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.put_chunks_batch(chunks)
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let params = self.config.read().fastcdc_params;
        let mut all_ptrs = Vec::new();
        // `C-7`: Reuse one 1 MiB contiguous buffer + `(offset, len, Sketch)` descriptors across windows.
        let mut buf: Vec<u8> = Vec::with_capacity(SLAB_STREAM_WINDOW_BYTES);
        let mut spans: Vec<(usize, usize, Sketch)> = Vec::with_capacity(SLAB_STREAM_WINDOW_CHUNKS);

        let flush_res: Result<()> = (|| {
            chunk_with_super_features(input, params, |slice, sketch| {
                if !spans.is_empty()
                    && (spans.len() >= SLAB_STREAM_WINDOW_CHUNKS
                        || buf.len().saturating_add(slice.len()) > SLAB_STREAM_WINDOW_BYTES)
                {
                    let refs: Vec<(&[u8], Sketch)> = spans
                        .iter()
                        .map(|&(off, len, sk)| (&buf[off..off + len], sk))
                        .collect();
                    all_ptrs.extend(self.put_chunks_batch(&refs)?);
                    spans.clear();
                    buf.clear();
                }
                let off = buf.len();
                buf.extend_from_slice(slice);
                spans.push((off, slice.len(), sketch));
                Ok(())
            })?;
            if !spans.is_empty() {
                let refs: Vec<(&[u8], Sketch)> = spans
                    .iter()
                    .map(|&(off, len, sk)| (&buf[off..off + len], sk))
                    .collect();
                all_ptrs.extend(self.put_chunks_batch(&refs)?);
            }
            Ok(())
        })();

        if let Err(err) = flush_res {
            if !all_ptrs.is_empty() {
                let _ = self.release_batch(&all_ptrs);
            }
            return Err(err);
        }
        if all_ptrs.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        Ok(all_ptrs)
    }

    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        if raw.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        let mut frames: Vec<(&[u8], Sketch)> = Vec::new();
        slice_aligned_frames(raw, frame_bytes, |frame, sketch| {
            frames.push((frame, sketch));
            Ok(())
        })?;
        self.put_chunks_batch(&frames)
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let mut pinned = self.pin_batch(std::slice::from_ref(ptr))?;
        pinned
            .pop()
            .ok_or_else(|| Error::backend_message("pin returned empty result"))
    }

    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        if ptrs.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(ptrs.len());
        let mut wal_pins: Vec<(ContentId, u64)> = Vec::new();
        let mut rollback: Vec<ExtentPtr> = Vec::new();
        let res: Result<()> = (|| {
            let multi_target = self.config.read().targets.len() > 1;
            for ptr in ptrs {
                ptr.validate()?;
                if ptr.codec == Codec::Zero {
                    out.push(*ptr);
                    continue;
                }
                let pinned = match self.cas.pin(ptr.content_id) {
                    Some(existing) => existing,
                    None => {
                        if !multi_target {
                            return Err(Error::NotFound);
                        }
                        if self.directory.locate(ptr.slab_id).is_none() {
                            self.reader.discover_slab_directory(ptr.slab_id)?;
                        }
                        self.cas.insert_live(*ptr, None, 1)?
                    }
                };
                rollback.push(pinned);
                if pinned.raw_len != ptr.raw_len {
                    return Err(Error::Corruption(
                        "CAS pinned extent raw_len disagrees with request".into(),
                    ));
                }
                wal_pins.push((ptr.content_id, 1));
                out.push(pinned);
            }
            if !wal_pins.is_empty()
                && let Some(wal) = &self.wal
            {
                wal.record_pins(&wal_pins)?;
                self.checkpoint_wal_if_needed()?;
            }
            Ok(())
        })();
        if let Err(err) = res {
            if !rollback.is_empty() {
                let _ = self.cas.release_batch(&rollback);
            }
            return Err(err);
        }
        Ok(out)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reader.get(
            ptr,
            ReadOpts {
                bypass_cache: false,
            },
        )
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.reader.get_batch(
            ptrs,
            ReadOpts {
                bypass_cache: false,
            },
        )
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.release_batch(std::slice::from_ref(ptr))
    }

    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        if ptrs.is_empty() {
            return Ok(());
        }
        self.cas.release_batch(ptrs)?;
        if let Some(wal) = &self.wal {
            wal.record_releases(ptrs)?;
            self.checkpoint_wal_if_needed()?;
        }
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        for (_, ptr) in items {
            ptr.validate()?;
        }
        // Hold `release_tokens` across WAL sync + CAS decrement so concurrent replays of the
        // same token serialize cleanly and never double-release a shared extent.
        let mut applied = self.cas.release_tokens.lock();
        let mut batch_seen = std::collections::HashSet::with_capacity(items.len());
        let mut to_apply: Vec<([u8; 32], ExtentPtr)> = Vec::with_capacity(items.len());
        for &(token, ptr) in items {
            if !applied.contains(&token) && batch_seen.insert(token) {
                to_apply.push((token, ptr));
            }
        }
        if to_apply.is_empty() {
            return Ok(());
        }
        // Persist WAL before mutating CAS so a WAL error leaves CAS untouched for retry.
        if let Some(wal) = &self.wal {
            wal.record_idempotent_releases(&to_apply)?;
        }
        let ptrs: Vec<ExtentPtr> = to_apply.iter().map(|(_, p)| *p).collect();
        self.cas.release_batch(&ptrs)?;
        for (token, _) in to_apply {
            applied.insert(token);
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        self.compact_slabs_inner()
    }

    fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> {
        self.directory.locate(slab_id)
    }
}
