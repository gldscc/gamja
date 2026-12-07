//! Tier 2 `SlabFabric` BLAKE3 shard bit-rot verification and RS/LRC reconstruction repair.

use super::{BitRotScrubber, ScrubFinding, ScrubPassSummary, ScrubReport};
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{ChunkId, Result, crypto::ct_eq, exec::global_fanout_pool, io};
use replication::{SlabFabric, StripeRecord};
use std::sync::Arc;

impl BitRotScrubber {
    pub(super) fn scrub_tier2_stripes_inner(&self, fabric: &SlabFabric) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        if self.storage.is_fenced() || self.storage.is_draining() {
            return Ok(report);
        }

        let after = self.cursors.lock().slab_after;
        let dir = fabric.directory();
        let active_slab = fabric.active_slab_id();

        let mut batch = dir.list_slab_ids(after, self.config.max_stripes_per_tick);
        if batch.is_empty() && after.is_some() {
            batch = dir.list_slab_ids(None, self.config.max_stripes_per_tick);
        }
        let pass_finished = batch.len() < self.config.max_stripes_per_tick;
        let next_cursor = if pass_finished {
            None
        } else {
            batch.last().copied()
        };
        self.cursors.lock().slab_after = next_cursor;

        for slab_id in batch {
            if slab_id == active_slab {
                continue;
            }
            for record in dir.slab_stripes(slab_id) {
                self.scrub_one_slab_stripe(fabric, slab_id, &record, &mut report)?;
            }
        }

        if pass_finished {
            let finding = ScrubFinding::PassCompleted(ScrubPassSummary::Tier2Stripes {
                shards_checked: report.shards_checked,
                corruptions_detected: report.corruptions_detected,
                corruptions_repaired: report.corruptions_repaired,
            });
            self.record_finding(&mut report, finding)?;
        }

        Ok(report)
    }

    fn scrub_one_slab_stripe(
        &self,
        fabric: &SlabFabric,
        slab_id: SlabId,
        record: &StripeRecord,
        report: &mut ScrubReport,
    ) -> Result<()> {
        let checks = verify_slab_stripe_shards(fabric, slab_id, record)?;
        let mut corrupt_indices = Vec::new();
        for (shard_index, health) in checks {
            report.shards_checked += 1;
            if health == ShardHealthCheck::Corrupt {
                corrupt_indices.push(shard_index);
            }
        }
        if corrupt_indices.is_empty() {
            return Ok(());
        }

        report.corruptions_detected += corrupt_indices.len() as u64;
        let skip: Vec<usize> = corrupt_indices
            .iter()
            .map(|&idx| usize::from(idx))
            .collect();
        let Ok(recon) = fabric.reconstruct_stripe_shards(record, &skip) else {
            return Ok(());
        };

        let transport = fabric.transport();
        let shard_len = record.header.shard_bytes as usize;
        for shard_idx in corrupt_indices {
            let s = usize::from(shard_idx);
            let Some(off) = record.shard_disk_offsets[s] else {
                continue;
            };
            let shard_loc = &record.location.shards[s];
            let replica = ReplicaId(shard_loc.replica);
            let payload = &recon.shards[s];
            if payload.len() != shard_len {
                continue;
            }
            if transport
                .repair_range(replica, slab_id, shard_idx, off, payload)
                .is_err()
            {
                continue;
            }
            let verified = matches!(
                transport.read_range(replica, slab_id, shard_idx, off, shard_len),
                Ok(buf)
                    if buf.len() == shard_len
                        && ct_eq(&ChunkId::from_bytes(&buf).0, &record.shard_digests[s].0)
            );
            if !verified {
                continue;
            }
            report.corruptions_repaired += 1;
            let finding = ScrubFinding::Tier2ShardRepaired {
                segment: format!("slab-{:016x}:{}", slab_id.0, record.header.stripe_index),
                shard_index: shard_idx,
                replica: replica.to_hex(),
                node: shard_loc.node.clone(),
                digest: model::hex::encode(&record.shard_digests[s].0),
                shard_bytes: u64::from(record.header.shard_bytes),
            };
            self.record_finding(report, finding)?;
        }

        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShardHealthCheck {
    Healthy,
    Corrupt,
    Unavailable,
}

fn verify_slab_stripe_shards(
    fabric: &SlabFabric,
    slab_id: SlabId,
    record: &StripeRecord,
) -> Result<Vec<(u8, ShardHealthCheck)>> {
    let total = record.location.shards.len();
    let shard_len = record.header.shard_bytes as usize;
    let transport = Arc::clone(fabric.transport());
    let mut jobs = Vec::with_capacity(total);
    for (s, shard_loc) in record.location.shards.iter().enumerate() {
        let rep = ReplicaId(shard_loc.replica);
        let off = record.shard_disk_offsets.get(s).copied().flatten();
        let expected = record.shard_digests[s];
        let tr = Arc::clone(&transport);
        jobs.push((shard_loc.index, rep, off, expected, tr));
    }

    let io_class = io::current();
    global_fanout_pool().map(jobs, move |(shard_idx, rep, off, expected, tr)| {
        io::with_class(io_class, || {
            let Some(offset) = off else {
                return (shard_idx, ShardHealthCheck::Unavailable);
            };
            if !tr.is_healthy(rep) {
                return (shard_idx, ShardHealthCheck::Unavailable);
            }
            let health = match tr.read_range(rep, slab_id, shard_idx, offset, shard_len) {
                Ok(buf)
                    if buf.len() == shard_len
                        && ct_eq(&ChunkId::from_bytes(&buf).0, &expected.0) =>
                {
                    ShardHealthCheck::Healthy
                }
                Ok(_) | Err(model::Error::Corruption(_)) => ShardHealthCheck::Corrupt,
                Err(_) => ShardHealthCheck::Unavailable,
            };
            (shard_idx, health)
        })
    })
}
