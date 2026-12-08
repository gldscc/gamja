//! Lock-free Stage A/B/C batch deduplication & parallel pre-encoding + `< 200 ns` Stage D1
//! stripe packing and lock-free Stage D2 write/WAL commit for [`SlabFabric`].
#![forbid(unsafe_code)]

use super::{
    cas::{BasePin, CasIndex},
    codec::{DeltaIndex, EncodedChunk, encode_chunk, is_all_zero},
    packer::{PackedStripe, StagedChunk},
    store::SlabFabric,
};
use bytes::Bytes;
use contracts::slab::{Codec, ContentId, ExtentPtr, MAX_CHUNK_BYTES, SlabPort};
use model::{Error, Result, cdc::Sketch, exec::global_fanout_pool};
use std::{cell::RefCell, collections::HashMap, sync::Arc};

struct UniqueBatchChunk<'a> {
    raw: &'a [u8],
    sketch: Sketch,
    cid: ContentId,
    ref_delta: u32,
}

enum OrderSlot {
    Zero(ExtentPtr),
    Unique(usize),
}

struct PreEncodedChunk {
    unique_idx: usize,
    cid: ContentId,
    ref_delta: u32,
    sketch: Sketch,
    raw_for_base: Option<Bytes>,
    encoded: EncodedChunk,
    _base_guard: Option<BasePin>,
}

struct MissArenaJob {
    arena: Bytes,
    offset: usize,
    len: usize,
    unique_idx: usize,
    sketch: Sketch,
    cid: ContentId,
    ref_delta: u32,
}

impl SlabFabric {
    pub(super) fn put_chunks_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        if chunks.is_empty() {
            return Ok(Vec::new());
        }

        // Stage A/B (`C-1`): Single fused pass: bounds -> `is_all_zero` (0 BLAKE3) ->
        // `ContentId::from_bytes` -> intra-batch dedup -> `cas.pin_n`.
        let mut unique_items: Vec<UniqueBatchChunk<'_>> = Vec::with_capacity(chunks.len());
        let mut seen: HashMap<ContentId, usize> = HashMap::with_capacity(chunks.len());
        let mut order: Vec<OrderSlot> = Vec::with_capacity(chunks.len());
        let mut resolved: Vec<Option<ExtentPtr>> = Vec::with_capacity(chunks.len());
        let mut hit_indices: Vec<usize> = Vec::new();
        let mut miss_indices: Vec<usize> = Vec::new();

        for &(raw, sketch) in chunks {
            if raw.is_empty() || raw.len() > MAX_CHUNK_BYTES as usize {
                return Err(Error::InvalidArgument(
                    "chunk length must be 1..=MAX_CHUNK_BYTES".into(),
                ));
            }
            if is_all_zero(raw) {
                self.record_zero_extent();
                order.push(OrderSlot::Zero(ExtentPtr::zero(raw.len() as u32)));
                continue;
            }
            let cid = ContentId::from_bytes(raw);
            if let Some(&u_idx) = seen.get(&cid) {
                unique_items[u_idx].ref_delta = unique_items[u_idx].ref_delta.saturating_add(1);
                order.push(OrderSlot::Unique(u_idx));
                continue;
            }
            let u_idx = unique_items.len();
            seen.insert(cid, u_idx);
            resolved.push(None);
            if self.cas.lookup_live_ptr(cid).is_some() {
                hit_indices.push(u_idx);
            } else {
                miss_indices.push(u_idx);
            }
            unique_items.push(UniqueBatchChunk {
                raw,
                sketch,
                cid,
                ref_delta: 1,
            });
            order.push(OrderSlot::Unique(u_idx));
        }

        let mut committed_hit_rollback: Vec<ExtentPtr> = Vec::new();
        if !hit_indices.is_empty() {
            let reqs: Vec<(usize, ContentId, u64)> = hit_indices
                .iter()
                .map(|&u_idx| {
                    (
                        u_idx,
                        unique_items[u_idx].cid,
                        u64::from(unique_items[u_idx].ref_delta),
                    )
                })
                .collect();
            let (pinned, vanished) = if let Some(wal) = &self.wal {
                self.checkpoint_wal_if_needed()?;
                let res = wal.apply_pin_hits(&self.cas, &reqs)?;
                self.checkpoint_wal_if_needed()?;
                res
            } else {
                let mut pinned = Vec::with_capacity(reqs.len());
                let mut vanished = Vec::new();
                for (u_idx, cid, count) in reqs {
                    if let Some(ptr) = self.cas.pin_n(cid, count) {
                        pinned.push((u_idx, ptr, count));
                    } else {
                        vanished.push(u_idx);
                    }
                }
                (pinned, vanished)
            };
            for (u_idx, ptr, count) in pinned {
                resolved[u_idx] = Some(ptr);
                for _ in 0..count {
                    committed_hit_rollback.push(ptr);
                }
            }
            miss_indices.extend(vanished);
        }

        if miss_indices.is_empty() {
            return collect_order_results(order, &resolved);
        }

        // Stage C (`C-2`): Parallel pre-encoding outside `packer` lock with 0-or-1 arena alloc.
        let max_slab_bytes = self.effective_max_slab_bytes();
        let epoch_at_probe = self.cas.epoch();
        let pre_encoded = match self.pre_encode_misses(&unique_items, &miss_indices) {
            Ok(v) => v,
            Err(err) => {
                if !committed_hit_rollback.is_empty() {
                    let _ = contracts::slab::SlabPort::release_batch(self, &committed_hit_rollback);
                }
                return Err(err);
            }
        };

        // Stage D1 (`C-3`, `C-4`): Consume `pre_encoded` by value (0 clones), carry `(unique_idx, refs)`.
        let mut packed_stripes: Vec<PackedStripe> = Vec::new();
        let mut pending_bases: Vec<(usize, Sketch, Bytes)> = Vec::new();
        let stage_res: Result<()> = {
            let mut packer = self.packer.lock();
            let stage_inner = (|| -> Result<()> {
                for item in pre_encoded {
                    match item.encoded {
                        EncodedChunk::Zero { raw_len } => {
                            resolved[item.unique_idx] = Some(ExtentPtr::zero(raw_len));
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
                                codec,
                                raw_len,
                                stored_len,
                                delta_base,
                                stored_bytes,
                                unique_idx: item.unique_idx as u32,
                                refs: item.ref_delta,
                            };
                            if let Some(raw_bytes) = item.raw_for_base {
                                pending_bases.push((item.unique_idx, item.sketch, raw_bytes));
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
            if !committed_hit_rollback.is_empty() {
                let _ = contracts::slab::SlabPort::release_batch(self, &committed_hit_rollback);
            }
            return Err(err);
        }

        // Stage D2: Parallel EC + per-peer `append_batch` + single `MetaWal` commit.
        let mut committed_ptrs: Vec<(ExtentPtr, u64)> = Vec::new();
        let commit_res = self.commit_packed_stripes_batch(
            packed_stripes,
            &[],
            epoch_at_probe,
            max_slab_bytes,
            &mut resolved,
            &mut committed_ptrs,
        );
        if let Err(err) = commit_res {
            if !committed_hit_rollback.is_empty() {
                let _ = contracts::slab::SlabPort::release_batch(self, &committed_hit_rollback);
            }
            self.rollback_pinned(&committed_ptrs);
            return Err(err);
        }

        for (unique_idx, sketch, raw_bytes) in pending_bases {
            if let Some(ptr) = resolved[unique_idx]
                && let Some(base_ptr) = ptr.as_base()
            {
                self.delta_index.insert_base(sketch, base_ptr, raw_bytes);
            }
        }

        collect_order_results(order, &resolved)
    }

    fn pre_encode_misses(
        &self,
        unique_items: &[UniqueBatchChunk<'_>],
        miss_indices: &[usize],
    ) -> Result<Vec<PreEncodedChunk>> {
        if miss_indices.len() == 1 {
            let unique_idx = miss_indices[0];
            let item = &unique_items[unique_idx];
            return Ok(vec![encode_with_base_pin(
                item.raw,
                unique_idx,
                item.sketch,
                item.cid,
                item.ref_delta,
                &self.delta_index,
                &self.cas,
            )?]);
        }

        let total_bytes: usize = miss_indices
            .iter()
            .map(|&idx| unique_items[idx].raw.len())
            .sum();
        let mut buf = Vec::with_capacity(total_bytes);
        let mut spans = Vec::with_capacity(miss_indices.len());
        for &unique_idx in miss_indices {
            let item = &unique_items[unique_idx];
            let offset = buf.len();
            buf.extend_from_slice(item.raw);
            spans.push((
                offset,
                item.raw.len(),
                unique_idx,
                item.sketch,
                item.cid,
                item.ref_delta,
            ));
        }
        let arena = Bytes::from(buf);
        let jobs: Vec<MissArenaJob> = spans
            .into_iter()
            .map(
                |(offset, len, unique_idx, sketch, cid, ref_delta)| MissArenaJob {
                    arena: arena.clone(),
                    offset,
                    len,
                    unique_idx,
                    sketch,
                    cid,
                    ref_delta,
                },
            )
            .collect();
        drop(arena);

        let delta_index = Arc::clone(&self.delta_index);
        let cas = Arc::clone(&self.cas);
        let results = global_fanout_pool().map(jobs, move |job| {
            let raw = &job.arena[job.offset..job.offset + job.len];
            encode_with_base_pin(
                raw,
                job.unique_idx,
                job.sketch,
                job.cid,
                job.ref_delta,
                &delta_index,
                &cas,
            )
        })?;
        results.into_iter().collect()
    }

    fn rollback_pinned(&self, ptrs: &[(ExtentPtr, u64)]) {
        if ptrs.is_empty() {
            return;
        }
        let mut flat = Vec::new();
        for &(ptr, refs) in ptrs {
            for _ in 0..refs {
                flat.push(ptr);
            }
        }
        if !flat.is_empty() {
            let _ = self.release_batch(&flat);
        }
    }
}

fn collect_order_results(
    order: Vec<OrderSlot>,
    resolved: &[Option<ExtentPtr>],
) -> Result<Vec<ExtentPtr>> {
    let mut out = Vec::with_capacity(order.len());
    for slot in order {
        let ptr = match slot {
            OrderSlot::Zero(p) => p,
            OrderSlot::Unique(idx) => resolved[idx].ok_or_else(|| {
                Error::backend_message("missing ExtentPtr after SlabFabric stripe flush")
            })?,
        };
        out.push(ptr);
    }
    Ok(out)
}

fn encode_with_base_pin(
    raw: &[u8],
    unique_idx: usize,
    sketch: Sketch,
    cid: ContentId,
    ref_delta: u32,
    delta_index: &DeltaIndex,
    cas: &Arc<CasIndex>,
) -> Result<PreEncodedChunk> {
    let guard_slot: RefCell<Option<BasePin>> = RefCell::new(None);
    let encoded = encode_chunk(raw, sketch, delta_index, |base_ptr| {
        if let Some(guard) = CasIndex::pin_base(cas, base_ptr.content_id) {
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
            codec: Codec::Zstd,
            delta_base: None,
            ..
        } if raw.len() >= 4096 && sketch != Sketch::ZERO => Some(Bytes::copy_from_slice(raw)),
        _ => None,
    };
    Ok(PreEncodedChunk {
        unique_idx,
        cid,
        ref_delta,
        sketch,
        raw_for_base,
        encoded,
        _base_guard: base_guard,
    })
}
