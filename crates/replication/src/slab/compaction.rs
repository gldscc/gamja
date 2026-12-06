//! Dedicated-packer batch slab compaction reclaiming fragmented `.slab` space without
//! polluting `S3-FIFO` or clobbering the foreground `StripePacker` (`SF-12`).
#![forbid(unsafe_code)]

use super::{
    codec::{EncodedChunk, encode_chunk},
    packer::{PackedStripe, StagedChunk, StripePacker},
    store::SlabFabric,
    stripe_writer::write_packed_stripe,
};
use contracts::{
    replication::ReplicaId,
    slab::{ContentId, ExtentPtr, SlabCompactReport, SlabId},
};
use model::{Error, Result, cdc::GearTable};
use std::collections::HashMap;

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

        let mut old_ptrs = Vec::with_capacity(live_extents.len());
        for (_, old_ptr, _) in &live_extents {
            old_ptrs.push(*old_ptr);
        }
        // Non-cache-polluting parallel reads: compaction MUST NOT evict hot S3-FIFO entries!
        let plaintexts = if old_ptrs.is_empty() {
            Vec::new()
        } else {
            self.get_extents_bypass_cache(&old_ptrs)?
        };

        for ((cid, old_ptr, _rc), plaintext) in live_extents.into_iter().zip(plaintexts) {
            let sketch = GearTable::DEFAULT.sketch(&plaintext);
            let encoded = encode_chunk(&plaintext, sketch, &self.sf_index, |_| false)?;
            match encoded {
                EncodedChunk::Zero { raw_len } => {
                    let zptr = ExtentPtr::zero(raw_len);
                    relocations.push((old_ptr, zptr));
                }
                EncodedChunk::Payload {
                    codec,
                    stored_bytes,
                    raw_len,
                    delta_base,
                } => {
                    let stored_len = stored_bytes.len() as u32;
                    old_by_cid.insert(cid, old_ptr);
                    let staged = StagedChunk {
                        content_id: cid,
                        codec,
                        raw_len,
                        stored_len,
                        delta_base,
                        stored_bytes,
                    };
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
