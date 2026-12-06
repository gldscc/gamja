//! Slab compaction helper reclaiming fragmented `.slab` space without polluting `S3-FIFO`.
#![forbid(unsafe_code)]

use super::{
    codec::{EncodedChunk, encode_chunk},
    packer::StagedChunk,
    slicer::sketch_chunk,
    store::SlabFabric,
    stripe_writer::write_packed_stripe,
};
use contracts::{
    replication::ReplicaId,
    slab::{ExtentPtr, SlabCompactReport},
};
use model::{Error, Result};

impl SlabFabric {
    pub(super) fn compact_slabs_inner(&self) -> Result<SlabCompactReport> {
        let active_slab = {
            let mut packer = self.packer.lock();
            let active = packer.active_slab_id();
            if let Some((total, live)) = self.cas.slab_usage(active)
                && total > 0
                && live.saturating_mul(100) / total < 50
            {
                self.flush_packer_locked(&mut packer)?;
                packer.rotate_slab();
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

        for old_slab_id in eligible_slabs {
            self.sf_index.invalidate_slab(old_slab_id);
            let live_extents = self.cas.begin_drain_slab(old_slab_id);
            let old_total = self
                .cas
                .slab_usage(old_slab_id)
                .map_or(0, |(total, _)| total);

            let mut relocated_bytes = 0u64;
            for (_cid, old_ptr, _rc) in live_extents {
                // Non-cache-polluting read: compaction MUST NOT evict hot S3-FIFO entries!
                let plaintext = self.get_extent_bypass_cache(&old_ptr)?;
                let sketch = sketch_chunk(&plaintext)?;
                let mut packer = self.packer.lock();
                let epoch = self.cas.epoch();
                let encoded = encode_chunk(&plaintext, sketch, &self.sf_index, |_| false)?;
                let new_ptr = match encoded {
                    EncodedChunk::Zero { raw_len } => ExtentPtr::zero(raw_len),
                    EncodedChunk::Payload {
                        codec,
                        stored_bytes,
                        raw_len,
                        delta_base,
                    } => {
                        let stored_len = stored_bytes.len() as u32;
                        let staged = StagedChunk {
                            content_id: old_ptr.content_id,
                            codec,
                            raw_len,
                            stored_len,
                            delta_base,
                            stored_bytes,
                        };
                        let plan = self.ensure_plan_for_slab(packer.active_slab_id())?;
                        if let Some(packed) = packer.push_chunk(staged, plan.profile)? {
                            let slab_id = packed.header.slab_id;
                            let payload_bytes = u64::from(packed.header.payload_bytes);
                            let mut exts = packed.extents.clone();
                            let record = write_packed_stripe(
                                packed,
                                &plan,
                                epoch,
                                &self.transport,
                                &self.directory,
                            )?;
                            if let Some(log) = &self.meta_log {
                                log.record_stripe(&record)?;
                            }
                            self.cas.register_slab_bytes(slab_id, payload_bytes);
                            exts.pop().ok_or_else(|| {
                                Error::backend_message("compaction relocation failed to flush")
                            })?
                        } else {
                            let mut flushed = self.flush_packer_locked(&mut packer)?;
                            flushed.pop().ok_or_else(|| {
                                Error::backend_message("compaction relocation failed to flush")
                            })?
                        }
                    }
                };
                drop(packer);
                let _ = epoch;
                relocated_bytes = relocated_bytes.saturating_add(u64::from(new_ptr.stored_len));
                self.cas.commit_relocated(&old_ptr, new_ptr)?;
                if let Some(log) = &self.meta_log {
                    log.record_relocated(&old_ptr, &new_ptr)?;
                }
                report.relocated_extents += 1;
            }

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
            }
            report.compacted_slabs += 1;
            report.reclaimed_bytes = report
                .reclaimed_bytes
                .saturating_add(old_total.saturating_sub(relocated_bytes));
        }
        Ok(report)
    }
}
