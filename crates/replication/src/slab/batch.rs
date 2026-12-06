//! Lock-free Stage A/B/C batch deduplication & parallel pre-encoding + `< 200 ns` Stage D1
//! stripe packing and lock-free Stage D2 write/WAL commit for [`SlabFabric`].
#![forbid(unsafe_code)]

use super::{
    cas::{BasePinGuard, CasIndex},
    codec::{EncodedChunk, encode_chunk, is_all_zero},
    packer::{PackedStripe, StagedChunk},
    store::SlabFabric,
};
use bytes::Bytes;
use contracts::slab::{ContentId, ExtentPtr, MAX_SLAB_CHUNK_BYTES, SlabCodec, SlabPort};
use model::{Error, Result, cdc::SuperFeatureSketch, exec::global_fanout_pool};
use std::{cell::RefCell, collections::HashMap, sync::Arc};

struct UniqueBatchChunk<'a> {
    raw: &'a [u8],
    sketch: SuperFeatureSketch,
    cid: ContentId,
    ref_delta: u64,
}

struct PreEncodedChunk {
    cid: ContentId,
    ref_delta: u64,
    sketch: SuperFeatureSketch,
    raw_for_base: Option<Bytes>,
    encoded: EncodedChunk,
    _base_guard: Option<BasePinGuard>,
}

impl SlabFabric {
    pub(super) fn put_chunks_batch(
        &self,
        chunks: &[(&[u8], SuperFeatureSketch)],
    ) -> Result<Vec<ExtentPtr>> {
        if chunks.is_empty() {
            return Ok(Vec::new());
        }
        for &(raw, _) in chunks {
            if raw.is_empty() || raw.len() > MAX_SLAB_CHUNK_BYTES as usize {
                return Err(Error::InvalidArgument(
                    "chunk length must be 1..=MAX_SLAB_CHUNK_BYTES".into(),
                ));
            }
        }

        // Stage A/B: Single-pass BLAKE3 + upfront intra-batch deduplication (`SF-2`, `SF-3`).
        let mut unique_items: Vec<UniqueBatchChunk<'_>> = Vec::with_capacity(chunks.len());
        let mut seen: HashMap<ContentId, usize> = HashMap::with_capacity(chunks.len());
        let mut order: Vec<usize> = Vec::with_capacity(chunks.len());
        for &(raw, sketch) in chunks {
            let cid = CasIndex::hash_plaintext(raw);
            if let Some(&idx) = seen.get(&cid) {
                unique_items[idx].ref_delta = unique_items[idx].ref_delta.saturating_add(1);
                order.push(idx);
            } else {
                let idx = unique_items.len();
                seen.insert(cid, idx);
                unique_items.push(UniqueBatchChunk {
                    raw,
                    sketch,
                    cid,
                    ref_delta: 1,
                });
                order.push(idx);
            }
        }

        let max_slab_bytes = self.effective_max_slab_bytes();
        let mut resolved: Vec<Option<ExtentPtr>> = vec![None; unique_items.len()];
        let mut pinned_hits: Vec<(ContentId, u64)> = Vec::new();
        let mut rollback_pins: Vec<(ExtentPtr, u64)> = Vec::new();
        let mut miss_indices: Vec<usize> = Vec::new();

        for (idx, item) in unique_items.iter().enumerate() {
            if is_all_zero(item.raw) {
                self.record_zero_extent();
                resolved[idx] = Some(ExtentPtr::zero(item.raw.len() as u32));
                continue;
            }
            if let Some(hit) = self.cas.lookup_live_and_pin_n(item.cid, item.ref_delta) {
                pinned_hits.push((item.cid, item.ref_delta));
                rollback_pins.push((hit, item.ref_delta));
                resolved[idx] = Some(hit);
                continue;
            }
            miss_indices.push(idx);
        }

        if miss_indices.is_empty() {
            if let Some(log) = &self.meta_log
                && let Err(err) = log.record_pins(&pinned_hits)
            {
                self.rollback_pinned_and_committed(&rollback_pins);
                return Err(err);
            }
            return order
                .into_iter()
                .map(|idx| {
                    resolved[idx]
                        .ok_or_else(|| Error::backend_message("missing resolved ExtentPtr"))
                })
                .collect();
        }

        // Stage C (`SF-1` + `SF-4`): Parallel pre-encoding outside `packer` lock.
        let epoch_at_probe = self.cas.epoch();
        let pre_encoded = match self.pre_encode_misses(&unique_items, &miss_indices) {
            Ok(v) => v,
            Err(err) => {
                self.rollback_pinned_and_committed(&rollback_pins);
                return Err(err);
            }
        };

        // Stage D1: `< 200 ns` `packer.lock()` purely to stage `StagedChunk` bytes into `PackedStripe`s.
        let mut packed_stripes: Vec<PackedStripe> = Vec::new();
        let mut ref_counts: Vec<(ContentId, u64)> = Vec::with_capacity(pre_encoded.len());
        let mut pending_bases: Vec<(SuperFeatureSketch, ContentId, Bytes)> = Vec::new();
        let stage_res: Result<()> = {
            let mut packer = self.packer.lock();
            let stage_inner = (|| -> Result<()> {
                for item in &pre_encoded {
                    ref_counts.push((item.cid, item.ref_delta));
                    match &item.encoded {
                        EncodedChunk::Zero { raw_len } => {
                            resolved[seen[&item.cid]] = Some(ExtentPtr::zero(*raw_len));
                        }
                        EncodedChunk::Payload {
                            codec,
                            stored_bytes,
                            raw_len,
                            delta_base,
                        } => {
                            let stored_len = stored_bytes.len() as u32;
                            let projected = (packer.staged_bytes() as u64)
                                .saturating_add(u64::from(stored_len));
                            self.enforce_slab_capacity(max_slab_bytes, projected)?;
                            let staged = StagedChunk {
                                content_id: item.cid,
                                codec: *codec,
                                raw_len: *raw_len,
                                stored_len,
                                delta_base: *delta_base,
                                stored_bytes: stored_bytes.clone(),
                            };
                            if let Some(raw_bytes) = &item.raw_for_base {
                                pending_bases.push((item.sketch, item.cid, raw_bytes.clone()));
                            }
                            let plan = self.ensure_plan_for_slab(packer.active_slab_id())?;
                            if let Some(packed) = packer.push_chunk(staged, plan.profile)? {
                                packed_stripes.push(packed);
                            }
                        }
                    }
                }
                if let Some(packed) = self.take_packer_flush(&mut packer)? {
                    packed_stripes.push(packed);
                }
                Ok(())
            })();
            if stage_inner.is_err() {
                packer.discard_pending();
            }
            stage_inner
        };
        if let Err(err) = stage_res {
            self.rollback_pinned_and_committed(&rollback_pins);
            return Err(err);
        }

        // Stage D2: Lock-free EC + `:7000` fanout + coalesced WAL outside `packer` lock.
        let mut committed_ptrs: Vec<(ExtentPtr, u64)> = Vec::new();
        let commit_res: Result<()> = (|| {
            if let Some(log) = &self.meta_log {
                log.record_pins(&pinned_hits)?;
            }
            for packed in packed_stripes {
                let flushed =
                    self.commit_packed_stripe(packed, &ref_counts, epoch_at_probe, max_slab_bytes)?;
                for ptr in flushed {
                    let idx = seen[&ptr.content_id];
                    let refs = unique_items[idx].ref_delta;
                    committed_ptrs.push((ptr, refs));
                    resolved[idx] = Some(ptr);
                }
            }
            if let Some(log) = &self.meta_log {
                log.checkpoint_if_needed(&self.directory, &self.cas)?;
            }
            Ok(())
        })();

        if let Err(err) = commit_res {
            self.rollback_pinned_and_committed(&rollback_pins);
            self.rollback_pinned_and_committed(&committed_ptrs);
            return Err(err);
        }

        for (sketch, cid, raw_bytes) in pending_bases {
            if let Some(&idx) = seen.get(&cid)
                && let Some(ptr) = resolved[idx]
                && let Some(base_ptr) = ptr.try_as_delta_base()
            {
                self.sf_index.insert_base(sketch, base_ptr, raw_bytes);
            }
        }

        let mut out = Vec::with_capacity(order.len());
        for idx in order {
            let ptr = resolved[idx].ok_or_else(|| {
                Error::backend_message("missing ExtentPtr after SlabFabric stripe flush")
            })?;
            out.push(ptr);
        }
        Ok(out)
    }

    fn pre_encode_misses(
        &self,
        unique_items: &[UniqueBatchChunk<'_>],
        miss_indices: &[usize],
    ) -> Result<Vec<PreEncodedChunk>> {
        if miss_indices.len() == 1 {
            let item = &unique_items[miss_indices[0]];
            return Ok(vec![encode_with_base_pin(
                Bytes::copy_from_slice(item.raw),
                item.sketch,
                item.cid,
                item.ref_delta,
                &self.sf_index,
                &self.cas,
            )?]);
        }

        let jobs: Vec<(Bytes, SuperFeatureSketch, ContentId, u64)> = miss_indices
            .iter()
            .map(|&idx| {
                let item = &unique_items[idx];
                (
                    Bytes::copy_from_slice(item.raw),
                    item.sketch,
                    item.cid,
                    item.ref_delta,
                )
            })
            .collect();
        let sf_index = Arc::clone(&self.sf_index);
        let cas = Arc::clone(&self.cas);
        let results = global_fanout_pool().map(jobs, move |(raw, sketch, cid, ref_delta)| {
            encode_with_base_pin(raw, sketch, cid, ref_delta, &sf_index, &cas)
        })?;
        results.into_iter().collect()
    }

    fn rollback_pinned_and_committed(&self, ptrs: &[(ExtentPtr, u64)]) {
        for &(ptr, refs) in ptrs {
            for _ in 0..refs {
                let _ = self.release_extent(&ptr);
            }
        }
    }
}

fn encode_with_base_pin(
    raw: Bytes,
    sketch: SuperFeatureSketch,
    cid: ContentId,
    ref_delta: u64,
    sf_index: &super::codec::SuperFeatureIndex,
    cas: &Arc<CasIndex>,
) -> Result<PreEncodedChunk> {
    let guard_slot: RefCell<Option<BasePinGuard>> = RefCell::new(None);
    let encoded = encode_chunk(&raw, sketch, sf_index, |base_ptr| {
        if let Some(guard) = CasIndex::try_pin_live_base_owned(cas, base_ptr.content_id) {
            *guard_slot.borrow_mut() = Some(guard);
            true
        } else {
            false
        }
    })?;
    let base_guard = match &encoded {
        EncodedChunk::Payload {
            delta_base: Some(_),
            ..
        } => guard_slot.into_inner(),
        _ => None,
    };
    let raw_for_base = match &encoded {
        EncodedChunk::Payload {
            codec: SlabCodec::Zstd,
            delta_base: None,
            ..
        } if raw.len() >= 4096 && sketch != SuperFeatureSketch::ZERO => Some(raw),
        _ => None,
    };
    Ok(PreEncodedChunk {
        cid,
        ref_delta,
        sketch,
        raw_for_base,
        encoded,
        _base_guard: base_guard,
    })
}
