//! `contracts::slab::SlabPort` implementation for [`SlabFabric`].
#![forbid(unsafe_code)]

use super::{
    reader::SlabReadOptions,
    slicer::slice_aligned_frames,
    store::{SLAB_STREAM_WINDOW_BYTES, SLAB_STREAM_WINDOW_CHUNKS, SlabFabric},
};
use bytes::Bytes;
use contracts::slab::{
    ExtentPtr, MAX_SLAB_CHUNK_BYTES, SlabCodec, SlabCompactReport, SlabId, SlabLocation, SlabPort,
};
use model::{
    Error, Result,
    cdc::{GearTable, SuperFeatureSketch, chunk_with_super_features},
};
use std::io::Read;

impl SlabPort for SlabFabric {
    fn put_chunk(&self, raw: &[u8]) -> Result<ExtentPtr> {
        if raw.is_empty() || raw.len() > MAX_SLAB_CHUNK_BYTES as usize {
            return Err(Error::InvalidArgument(
                "chunk length must be 1..=MAX_SLAB_CHUNK_BYTES".into(),
            ));
        }
        let sketch = GearTable::DEFAULT.sketch(raw);
        let mut ptrs = self.put_chunks_batch(&[(raw, sketch)])?;
        ptrs.pop()
            .ok_or_else(|| Error::backend_message("put_chunk returned empty result"))
    }

    fn put_chunks(&self, chunks: &[(&[u8], SuperFeatureSketch)]) -> Result<Vec<ExtentPtr>> {
        self.put_chunks_batch(chunks)
    }

    fn put_stream_fastcdc(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let params = self.config.read().fastcdc_params;
        let mut all_ptrs = Vec::new();
        let mut window: Vec<(Vec<u8>, SuperFeatureSketch)> =
            Vec::with_capacity(SLAB_STREAM_WINDOW_CHUNKS);
        let mut window_bytes = 0usize;

        let flush_res: Result<()> = (|| {
            chunk_with_super_features(input, params, |slice, sketch| {
                if !window.is_empty()
                    && (window.len() >= SLAB_STREAM_WINDOW_CHUNKS
                        || window_bytes.saturating_add(slice.len()) > SLAB_STREAM_WINDOW_BYTES)
                {
                    let refs: Vec<(&[u8], SuperFeatureSketch)> = window
                        .iter()
                        .map(|(buf, sk)| (buf.as_slice(), *sk))
                        .collect();
                    all_ptrs.extend(self.put_chunks_batch(&refs)?);
                    window.clear();
                    window_bytes = 0;
                }
                window.push((slice.to_vec(), sketch));
                window_bytes = window_bytes.saturating_add(slice.len());
                Ok(())
            })?;
            if !window.is_empty() {
                let refs: Vec<(&[u8], SuperFeatureSketch)> = window
                    .iter()
                    .map(|(buf, sk)| (buf.as_slice(), *sk))
                    .collect();
                all_ptrs.extend(self.put_chunks_batch(&refs)?);
            }
            Ok(())
        })();

        if let Err(err) = flush_res {
            for ptr in all_ptrs {
                let _ = self.release_extent(&ptr);
            }
            return Err(err);
        }
        if all_ptrs.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        Ok(all_ptrs)
    }

    fn put_aligned_frame(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        if raw.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        let mut frames: Vec<(&[u8], SuperFeatureSketch)> = Vec::new();
        slice_aligned_frames(raw, frame_bytes, |frame, sketch| {
            frames.push((frame, sketch));
            Ok(())
        })?;
        self.put_chunks_batch(&frames)
    }

    fn pin_extent(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            return Ok(*ptr);
        }
        let pinned = match self.cas.lookup_live_and_pin(ptr.content_id) {
            Some(existing) => existing,
            None => {
                // Cluster zero-copy split/clone (`SF-76`): only adopt an extent absent from
                // local CAS when operating in multi-target cluster mode and the slab is backed
                // on the cluster directory (locally or via peer discovery).
                if self.config.read().targets.len() <= 1 {
                    return Err(Error::NotFound);
                }
                if self.directory.slab_location(ptr.slab_id).is_none() {
                    self.reader.discover_slab_directory(ptr.slab_id)?;
                }
                self.cas.commit_live_with_refs(*ptr, None, 1)?
            }
        };
        if pinned.raw_len != ptr.raw_len {
            let _ = self.cas.release_extent(&pinned);
            return Err(Error::Corruption(
                "CAS pinned extent raw_len disagrees with request".into(),
            ));
        }
        if let Some(log) = &self.meta_log
            && let Err(err) = log.record_pins(&[(ptr.content_id, 1)])
        {
            let _ = self.cas.release_extent(&pinned);
            return Err(err);
        }
        Ok(pinned)
    }

    fn get_extent(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reader.get_extent(
            ptr,
            SlabReadOptions {
                bypass_cache: false,
            },
        )
    }

    fn get_extents_parallel(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.reader.get_extents_parallel(
            ptrs,
            SlabReadOptions {
                bypass_cache: false,
            },
        )
    }

    fn release_extent(&self, ptr: &ExtentPtr) -> Result<()> {
        self.cas.release_extent(ptr)?;
        if ptr.codec != SlabCodec::Zero
            && let Some(log) = &self.meta_log
        {
            log.record_release(ptr)?;
        }
        Ok(())
    }

    fn compact_eligible_slabs(&self) -> Result<SlabCompactReport> {
        self.compact_slabs_inner()
    }

    fn slab_location(&self, slab_id: SlabId) -> Option<SlabLocation> {
        self.directory.slab_location(slab_id)
    }
}
