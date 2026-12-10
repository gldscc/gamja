//! Tier 2 `SlabFabric` BLAKE3 shard bit-rot verification and RS/LRC reconstruction repair.

use super::{BitRotScrubber, ScrubFinding, ScrubPassSummary, ScrubReport};
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{ChunkId, Result, crypto::ct_eq, exec::global_fanout_pool, io};
use replication::{SlabFabric, StripeRecord};
use std::sync::Arc;

#[derive(Default)]
pub(super) struct Tier2Progress {
    after: Option<(SlabId, u32)>,
    counts: Tier2Counts,
}

#[derive(Default)]
struct Tier2Counts {
    shards_checked: u64,
    corruptions_detected: u64,
    corruptions_repaired: u64,
}

impl Tier2Counts {
    fn add(&mut self, stripe: &Self) {
        self.shards_checked = self.shards_checked.saturating_add(stripe.shards_checked);
        self.corruptions_detected = self
            .corruptions_detected
            .saturating_add(stripe.corruptions_detected);
        self.corruptions_repaired = self
            .corruptions_repaired
            .saturating_add(stripe.corruptions_repaired);
    }
}

impl BitRotScrubber {
    pub(super) fn scrub_tier2_stripes_inner(&self, fabric: &SlabFabric) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        // Serialize Tier 2 ticks so each stripe contributes to the pass exactly once.
        let mut progress = self.tier2_progress.lock();
        if self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        let dir = fabric.directory();
        let active_slab = fabric.active_slab_id();
        let (batch, has_more) = dir.page_stripes(
            progress.after,
            active_slab,
            self.config.max_stripes_per_tick,
        );
        let mut tick_counts = Tier2Counts::default();
        for record in batch {
            let counts = self.scrub_one_slab_stripe(fabric, &record, &mut report)?;
            progress.after = Some(record.cursor());
            progress.counts.add(&counts);
            tick_counts.add(&counts);
        }

        report.shards_checked = tick_counts.shards_checked;
        report.corruptions_detected = tick_counts.corruptions_detected;
        report.corruptions_repaired = tick_counts.corruptions_repaired;

        if !has_more {
            let finding = ScrubFinding::PassCompleted(ScrubPassSummary::Tier2Stripes {
                shards_checked: progress.counts.shards_checked,
                corruptions_detected: progress.counts.corruptions_detected,
                corruptions_repaired: progress.counts.corruptions_repaired,
            });
            self.record_finding(&mut report, finding)?;
            *progress = Tier2Progress::default();
        }

        Ok(report)
    }

    fn scrub_one_slab_stripe(
        &self,
        fabric: &SlabFabric,
        record: &StripeRecord,
        report: &mut ScrubReport,
    ) -> Result<Tier2Counts> {
        let slab_id = record.header.slab_id;
        let checks = verify_slab_stripe_shards(fabric, slab_id, record)?;
        let shards_checked = checks.len() as u64;
        let corrupt_indices: Vec<_> = checks
            .into_iter()
            .filter_map(|(index, health)| (health == ShardHealthCheck::Corrupt).then_some(index))
            .collect();
        let mut counts = Tier2Counts {
            shards_checked,
            corruptions_detected: corrupt_indices.len() as u64,
            corruptions_repaired: 0,
        };
        if corrupt_indices.is_empty() {
            return Ok(counts);
        }

        let skip: Vec<usize> = corrupt_indices
            .iter()
            .map(|&idx| usize::from(idx))
            .collect();
        let Ok(recon) = fabric.reconstruct_stripe_shards(record, &skip) else {
            return Ok(counts);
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
            counts.corruptions_repaired += 1;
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

        Ok(counts)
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
