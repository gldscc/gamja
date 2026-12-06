//! Dedicated-packer batch slab compaction reclaiming fragmented `.slab` space without
//! polluting `S3-FIFO` or clobbering the foreground `StripePacker` (`SF-12`).
#![forbid(unsafe_code)]

use super::{
    codec::{EncodedChunk, decode_chunk_bytes, encode_chunk},
    packer::{PackedStripe, StagedChunk, StripePacker},
    reader_repair::verify_plaintext,
    store::SlabFabric,
    stripe_writer::{SlabStripeRecord, write_packed_stripe},
};
use contracts::{
    replication::ReplicaId,
    slab::{ContentId, ExtentPtr, SlabCodec, SlabCompactReport, SlabId},
};
use model::{Error, Result, cdc::GearTable};
use std::{collections::BTreeMap, collections::HashMap, sync::Arc};

impl SlabFabric {
    pub(super) fn compact_slabs_inner(&self) -> Result<SlabCompactReport> {
        let active_slab = {
            let mut packer = self.packer.lock();
            let active = packer.active_slab_id();
            if let Some((total, live)) = self.cas.slab_usage(active)
                && total > 0
                && live.saturating_mul(100) / total < 50
            {
                if let Some(packed) = self.take_packer_flush(&mut packer)? {
                    drop(packer);
                    self.commit_packed_stripe(packed, &[], self.cas.epoch(), None)?;
                    let mut packer = self.packer.lock();
                    packer.rotate_slab();
                } else {
                    packer.rotate_slab();
                }
                None
            } else {
                Some(active)
            }
        };

        let (scanned_slabs, eligible_slabs) = self.cas.eligible_compaction_slabs(active_slab);
        let mut report = SlabCompactReport {
            scanned_slabs,
            eligible_slabs: eligible_slabs.clone(),
            compacted_slabs: 0,
            reclaimed_bytes: 0,
            relocated_extents: 0,
        };
        if eligible_slabs.is_empty() {
            return Ok(report);
        }

        // Dedicated compaction packer completely isolated from foreground `self.packer`.
        let mut comp_packer = self.new_compaction_packer();
        for old_slab_id in eligible_slabs {
            self.compact_single_slab(old_slab_id, &mut comp_packer, &mut report)?;
        }
        Ok(report)
    }

    fn compact_single_slab(
        &self,
        old_slab_id: SlabId,
        comp_packer: &mut StripePacker,
        report: &mut SlabCompactReport,
    ) -> Result<()> {
        self.sf_index.invalidate_slab(old_slab_id);
        let live_extents = self.cas.begin_drain_slab(old_slab_id);
        let old_total = self
            .cas
            .slab_usage(old_slab_id)
            .map_or(0, |(total, _)| total);

        let mut old_by_cid: HashMap<ContentId, ExtentPtr> =
            HashMap::with_capacity(live_extents.len());
        let mut relocations: Vec<(ExtentPtr, ExtentPtr)> = Vec::with_capacity(live_extents.len());
        let mut relocated_bytes = 0u64;

        type StripeLiveChunks = BTreeMap<u32, (Arc<SlabStripeRecord>, Vec<(ContentId, ExtentPtr)>)>;
        let mut by_stripe: StripeLiveChunks = BTreeMap::new();
        for (cid, old_ptr, _rc) in live_extents {
            if old_ptr.codec == SlabCodec::Zero {
                relocations.push((old_ptr, ExtentPtr::zero(old_ptr.raw_len)));
                continue;
            }
            let record = self
                .directory
                .lookup_stripe(old_slab_id, old_ptr.byte_offset)?;
            by_stripe
                .entry(record.header.logical_offset)
                .or_insert_with(|| (record, Vec::new()))
                .1
                .push((cid, old_ptr));
        }

        for (_stripe_off, (record, stripe_extents)) in by_stripe {
            let stripe_bytes = self.read_verified_stripe_payload(&record)?;
            for (cid, old_ptr) in stripe_extents {
                let rel_start = old_ptr
                    .byte_offset
                    .checked_sub(record.header.logical_offset)
                    .ok_or_else(|| {
                        Error::Corruption("compaction extent precedes stripe start".into())
                    })? as usize;
                let rel_end = rel_start
                    .checked_add(old_ptr.stored_len as usize)
                    .filter(|&e| e <= stripe_bytes.len())
                    .ok_or_else(|| {
                        Error::Corruption("compaction extent exceeds verified stripe bounds".into())
                    })?;

                let staged = match old_ptr.codec {
                    SlabCodec::Zero => {
                        relocations.push((old_ptr, ExtentPtr::zero(old_ptr.raw_len)));
                        continue;
                    }
                    SlabCodec::Raw | SlabCodec::Zstd => StagedChunk {
                        content_id: cid,
                        codec: old_ptr.codec,
                        raw_len: old_ptr.raw_len,
                        stored_len: old_ptr.stored_len,
                        delta_base: None,
                        stored_bytes: stripe_bytes[rel_start..rel_end].to_vec(),
                    },
                    SlabCodec::ZstdDeltaDepth1 => {
                        let active_base = old_ptr.delta_base.map(|b| {
                            self.cas
                                .lookup_live_ptr(b.content_id)
                                .and_then(|p| p.try_as_delta_base())
                                .unwrap_or(b)
                        });
                        if let Some(base) = active_base
                            && base.slab_id != old_slab_id
                        {
                            StagedChunk {
                                content_id: cid,
                                codec: SlabCodec::ZstdDeltaDepth1,
                                raw_len: old_ptr.raw_len,
                                stored_len: old_ptr.stored_len,
                                delta_base: Some(base),
                                stored_bytes: stripe_bytes[rel_start..rel_end].to_vec(),
                            }
                        } else {
                            let base_raw = match active_base {
                                Some(base) => {
                                    Some(self.get_extent_bypass_cache(&base.into_extent_ptr())?)
                                }
                                None => None,
                            };
                            let plaintext = decode_chunk_bytes(
                                old_ptr.codec,
                                &stripe_bytes[rel_start..rel_end],
                                old_ptr.raw_len,
                                base_raw.as_deref(),
                            )?;
                            verify_plaintext(cid, &plaintext)?;
                            let sketch = GearTable::DEFAULT.sketch(&plaintext);
                            match encode_chunk(&plaintext, sketch, &self.sf_index, |_| false)? {
                                EncodedChunk::Zero { raw_len } => {
                                    relocations.push((old_ptr, ExtentPtr::zero(raw_len)));
                                    continue;
                                }
                                EncodedChunk::Payload {
                                    codec,
                                    stored_bytes,
                                    raw_len,
                                    delta_base,
                                } => StagedChunk {
                                    content_id: cid,
                                    codec,
                                    raw_len,
                                    stored_len: stored_bytes.len() as u32,
                                    delta_base,
                                    stored_bytes,
                                },
                            }
                        }
                    }
                };

                old_by_cid.insert(cid, old_ptr);
                let plan = self.ensure_plan_for_slab(comp_packer.active_slab_id())?;
                if let Some(packed) = comp_packer.push_chunk(staged, plan.profile)? {
                    self.flush_compaction_stripe(
                        packed,
                        &old_by_cid,
                        &mut relocations,
                        &mut relocated_bytes,
                    )?;
                }
            }
        }

        if comp_packer.has_pending() {
            let plan = self.ensure_plan_for_slab(comp_packer.active_slab_id())?;
            if let Some(packed) = comp_packer.flush_with_profile(plan.profile)? {
                self.flush_compaction_stripe(
                    packed,
                    &old_by_cid,
                    &mut relocations,
                    &mut relocated_bytes,
                )?;
            }
        }

        for (old_ptr, new_ptr) in &relocations {
            self.cas.commit_relocated(old_ptr, *new_ptr)?;
        }
        if let Some(log) = &self.meta_log {
            log.record_relocated_batch(&relocations)?;
        }
        report.relocated_extents += relocations.len();

        if let Some(loc) = self.directory.remove_slab(old_slab_id) {
            for shard in &loc.shards {
                self.transport.delete_slab_shard(
                    ReplicaId(shard.replica_id),
                    old_slab_id,
                    shard.shard_index,
                )?;
            }
        }
        self.slab_plans.lock().remove(&old_slab_id);
        self.cas.mark_slab_retired(old_slab_id);
        if let Some(log) = &self.meta_log {
            log.record_retire_slab(old_slab_id)?;
            log.checkpoint_if_needed(&self.directory, &self.cas)?;
        }
        report.compacted_slabs += 1;
        report.reclaimed_bytes = report
            .reclaimed_bytes
            .saturating_add(old_total.saturating_sub(relocated_bytes));
        Ok(())
    }

    fn flush_compaction_stripe(
        &self,
        packed: PackedStripe,
        old_by_cid: &HashMap<ContentId, ExtentPtr>,
        relocations: &mut Vec<(ExtentPtr, ExtentPtr)>,
        relocated_bytes: &mut u64,
    ) -> Result<()> {
        let slab_id = packed.header.slab_id;
        let payload_bytes = u64::from(packed.header.payload_bytes);
        let plan = self.ensure_plan_for_slab(slab_id)?;
        let epoch = self.cas.epoch();
        let extents = packed.extents.clone();
        let record = write_packed_stripe(packed, &plan, epoch, &self.transport, &self.directory)?;
        if let Some(log) = &self.meta_log {
            log.record_stripe(&record)?;
        }
        self.cas.register_slab_bytes(slab_id, payload_bytes);
        for new_ptr in extents {
            let old_ptr = old_by_cid
                .get(&new_ptr.content_id)
                .copied()
                .ok_or_else(|| {
                    Error::backend_message("compaction stripe extent missing source ContentId")
                })?;
            *relocated_bytes = relocated_bytes.saturating_add(u64::from(new_ptr.stored_len));
            relocations.push((old_ptr, new_ptr));
        }
        Ok(())
    }
}
