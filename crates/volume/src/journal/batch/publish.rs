use super::super::{
    BatchPayload, PublishedRecord, RecordData, SLOTS, Shard, ZERO_PAGE, approval,
    format::Cursor,
    fs_ops::{offsets, proof_slot},
    proof,
};
use crate::{
    Error, PAGE_BYTES, Result,
    budget::MemoryLease,
    device::{DirectOp, IoOp, JournalPhase, direct_io, frame_io as frames},
};
use std::{borrow::Cow, sync::atomic::Ordering};

pub(super) struct BatchPlan {
    pub(super) cursor: Cursor,
    pub(super) sizes: [u64; approval::MAX_BATCH],
    pub(super) hashes: [[u8; 32]; approval::MAX_BATCH],
    pub(super) planned: [(u64, u64); approval::MAX_BATCH],
    pub(super) non_empty: [usize; approval::MAX_BATCH],
    pub(super) non_empty_len: usize,
}

pub(super) enum FusedPublish<S> {
    Applied((Vec<PublishedRecord>, Cursor)),
    Fallback(S),
}

impl Shard {
    /// Fused single-syscall linked batch hot path:
    /// `[WRITE(payload)|LINK -> FSYNC(payload, DATASYNC)|LINK -> WRITE(proof...)|LINK -> FSYNC(proof, DATASYNC)]`
    pub(super) fn try_publish_fused<S>(
        &self,
        items: &mut [BatchPayload<'_>],
        plan: &BatchPlan,
        stamp: S,
        reply_memories: &mut Vec<MemoryLease>,
    ) -> Result<FusedPublish<S>>
    where
        S: FnOnce(&mut [BatchPayload<'_>]) -> Result<()>,
    {
        let count = items.len();
        let first_idx = plan.non_empty[0];
        let first_offset = plan.planned[first_idx].0;
        let last_idx = plan.non_empty[plan.non_empty_len - 1];
        let group_padded =
            (plan.planned[last_idx].0 + plan.planned[last_idx].1 - first_offset) as usize;
        let proof_bytes = count * 2 * PAGE_BYTES;
        let segment = match self.segments.append_file(first_offset) {
            Ok(segment) => segment,
            Err(error) => {
                self.fenced.store(true, Ordering::Release);
                return Err(error);
            }
        };
        let max_transfer = segment.max_transfer().min(self.log.max_transfer());
        let Some(total_bytes) = group_padded.checked_add(proof_bytes) else {
            return Ok(FusedPublish::Fallback(stamp));
        };
        if total_bytes > max_transfer {
            return Ok(FusedPublish::Fallback(stamp));
        }
        let Ok(mut payload_buf) = self.aligned_pool.checkout(&self.store, group_padded) else {
            return Ok(FusedPublish::Fallback(stamp));
        };
        let mut proof_buf = match self.aligned_pool.checkout(&self.store, proof_bytes) {
            Ok(buf) => buf,
            Err(_) => {
                self.aligned_pool.checkin(payload_buf);
                return Ok(FusedPublish::Fallback(stamp));
            }
        };

        let mut dst = 0usize;
        for &idx in &plan.non_empty[..plan.non_empty_len] {
            let item = &items[idx];
            if !item.descriptor.is_empty() {
                let end = dst + item.descriptor.len();
                payload_buf[dst..end].copy_from_slice(item.descriptor);
                dst = end;
            }
            for frame in item.frames {
                let end = dst + frame.len();
                payload_buf[dst..end].copy_from_slice(frame);
                dst = end;
            }
            let pad = (plan.planned[idx].1 - plan.sizes[idx]) as usize;
            if pad != 0 {
                payload_buf[dst..dst + pad].fill(0);
                dst += pad;
            }
        }
        debug_assert_eq!(dst, group_padded);

        if let Err(error) = stamp(items).and_then(|()| self.healthy()) {
            self.aligned_pool.checkin(payload_buf);
            self.aligned_pool.checkin(proof_buf);
            return Err(error);
        }

        let (records, running_cut) = match self.build_batch_records(items, plan) {
            Ok(built) => built,
            Err(error) => {
                self.aligned_pool.checkin(payload_buf);
                self.aligned_pool.checkin(proof_buf);
                return Err(error);
            }
        };
        if let Err(error) = proof::encode_batch_into(&records, proof_buf.as_mut_slice()) {
            self.aligned_pool.checkin(payload_buf);
            self.aligned_pool.checkin(proof_buf);
            return Err(error);
        }

        let seg_at = first_offset % crate::SEGMENT_BYTES;
        let start_slot = proof_slot(records[0].sequence()) as usize;
        let first_run = count.min(SLOTS as usize - start_slot);
        let second_run = count - first_run;
        let first_bytes = first_run * 2 * PAGE_BYTES;
        let second_bytes = second_run * 2 * PAGE_BYTES;
        let at0 = offsets(records[0].sequence())[0];

        let mut batch_res = None;
        let submit_result = self.log.observe_journal_phase(JournalPhase::Proof, || {
            self.log.queued(IoOp::DurableWrite, total_bytes, || {
                let res = if second_run == 0 {
                    let mut ops = [
                        DirectOp::Write {
                            file: &segment,
                            offset: seg_at,
                            buf: payload_buf.as_slice(),
                            link: true,
                        },
                        DirectOp::Fsync {
                            file: &segment,
                            datasync: true,
                            link: true,
                        },
                        DirectOp::Write {
                            file: &self.log,
                            offset: at0,
                            buf: proof_buf.as_slice(),
                            link: true,
                        },
                        DirectOp::Fsync {
                            file: &self.log,
                            datasync: true,
                            link: false,
                        },
                    ];
                    direct_io::submit_batch(&mut ops)?
                } else {
                    let at1 = offsets(records[first_run].sequence())[0];
                    let mut ops = [
                        DirectOp::Write {
                            file: &segment,
                            offset: seg_at,
                            buf: payload_buf.as_slice(),
                            link: true,
                        },
                        DirectOp::Fsync {
                            file: &segment,
                            datasync: true,
                            link: true,
                        },
                        DirectOp::Write {
                            file: &self.log,
                            offset: at0,
                            buf: &proof_buf.as_slice()[..first_bytes],
                            link: true,
                        },
                        DirectOp::Write {
                            file: &self.log,
                            offset: at1,
                            buf: &proof_buf.as_slice()[first_bytes..],
                            link: true,
                        },
                        DirectOp::Fsync {
                            file: &self.log,
                            datasync: true,
                            link: false,
                        },
                    ];
                    direct_io::submit_batch(&mut ops)?
                };
                let check = (|| -> std::io::Result<()> {
                    res.check_exact(0, group_padded)?;
                    res.result(1)?;
                    if second_run == 0 {
                        res.check_exact(2, proof_bytes)?;
                        res.result(3)?;
                    } else {
                        res.check_exact(2, first_bytes)?;
                        res.check_exact(3, second_bytes)?;
                        res.result(4)?;
                    }
                    Ok(())
                })();
                batch_res = Some(res);
                check.map(|()| total_bytes)
            })
        });
        self.aligned_pool.checkin(payload_buf);
        self.aligned_pool.checkin(proof_buf);

        if let Err(io_err) = submit_result {
            self.fenced.store(true, Ordering::Release);
            let pre_proof = batch_res.as_ref().is_none_or(|res| {
                res.check_exact(0, group_padded).is_err() || res.result(1).is_err()
            });
            if pre_proof {
                return Err(Error::Io(io_err));
            }
            self.payload_barriers.fetch_add(1, Ordering::Relaxed);
            return Err(Error::OutcomeUnknown(format!(
                "shard publication may have reached storage: {io_err}"
            )));
        }
        self.payload_barriers.fetch_add(1, Ordering::Relaxed);
        self.proof_barriers.fetch_add(1, Ordering::Relaxed);
        let published = records
            .into_iter()
            .zip(reply_memories.drain(..))
            .map(|(record, memory)| PublishedRecord {
                record: record.into_owned(),
                _memory: memory,
            })
            .collect();
        Ok(FusedPublish::Applied((published, running_cut)))
    }

    pub(super) fn publish_unfused(
        &self,
        items: &mut [BatchPayload<'_>],
        plan: &BatchPlan,
        stamp: impl FnOnce(&mut [BatchPayload<'_>]) -> Result<()>,
        reply_memories: Vec<MemoryLease>,
    ) -> Result<(Vec<PublishedRecord>, Cursor)> {
        let mut pos = 0usize;
        while pos < plan.non_empty_len {
            let first_idx = plan.non_empty[pos];
            let first_offset = plan.planned[first_idx].0;
            let seg_ordinal = first_offset / crate::SEGMENT_BYTES;
            let mut end_pos = pos + 1;
            let mut group_padded = plan.planned[first_idx].1;
            while end_pos < plan.non_empty_len {
                let next_idx = plan.non_empty[end_pos];
                let (next_offset, next_padded) = plan.planned[next_idx];
                if next_offset / crate::SEGMENT_BYTES != seg_ordinal {
                    break;
                }
                debug_assert_eq!(next_offset, first_offset + group_padded);
                group_padded += next_padded;
                end_pos += 1;
            }
            let group_indices = &plan.non_empty[pos..end_pos];
            let stage_result: Result<()> = (|| {
                let segment = self.segments.append_file(first_offset)?;
                let at = first_offset % crate::SEGMENT_BYTES;
                let slices = group_indices.iter().flat_map(|&idx| {
                    let pad = (plan.planned[idx].1 - plan.sizes[idx]) as usize;
                    let item = &items[idx];
                    std::iter::once(item.descriptor)
                        .chain(item.frames.iter().copied())
                        .chain(std::iter::once(&ZERO_PAGE[..pad]))
                });
                if group_padded <= segment.max_transfer() as u64 {
                    segment.observe_journal_phase(JournalPhase::Payload, || {
                        frames::write_durable(&segment, at, slices)
                    })?;
                } else {
                    frames::write(&segment, at, slices)?;
                    segment.observe_journal_phase(JournalPhase::Payload, || segment.sync_data())?;
                }
                self.payload_barriers.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })();
            if let Err(error) = stage_result {
                self.fenced.store(true, Ordering::Release);
                return Err(error);
            }
            pos = end_pos;
        }

        // Stamp global decision orders and epochs before signing proofs.
        stamp(items)?;
        self.healthy()?;

        let (records, running_cut) = self.build_batch_records(items, plan)?;
        if let Err(e) = self.write_approval_batch(&records) {
            self.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(format!(
                "shard publication may have reached storage: {e}"
            )));
        }
        let published = records
            .into_iter()
            .zip(reply_memories)
            .map(|(record, memory)| PublishedRecord {
                record: record.into_owned(),
                _memory: memory,
            })
            .collect();
        Ok((published, running_cut))
    }

    fn build_batch_records<'a>(
        &self,
        items: &'a [BatchPayload<'_>],
        plan: &BatchPlan,
    ) -> Result<(Vec<RecordData<'a>>, Cursor)> {
        let count = items.len();
        let batch_start = plan.cursor.sequence + 1;
        let batch_len = count as u16;
        let mut records = Vec::with_capacity(count);
        let mut running_cut = plan.cursor;
        for (idx, item) in items.iter().enumerate() {
            let mut record = RecordData {
                incarnation: self.identity.incarnation,
                offset: plan.planned[idx].0,
                bytes: plan.sizes[idx],
                payload_hash: plan.hashes[idx],
                mutation: Cow::Borrowed(item.encoded),
                batch_start,
                batch_len,
                cut: Cursor::EMPTY,
            };
            running_cut = self.advance(running_cut, record.extent())?;
            record.cut = running_cut;
            records.push(record);
        }
        Ok((records, running_cut))
    }

    pub(super) fn write_approval_batch(&self, records: &[RecordData<'_>]) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fail_proof_write.swap(false, Ordering::AcqRel) {
            return Err(std::io::Error::other("injected proof write failure"));
        }
        let result = proof::publish_batch(&self.log, records);
        if result.is_ok() {
            self.proof_barriers.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}
