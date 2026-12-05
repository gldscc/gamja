use super::{
    ErasureReader, PeerFetchStatus, ReaderScratch, ReportTracker, VerifiedShardBuffer,
    acquire_repair_window, fetch_peer_range,
};
use contracts::replication::{ReplicaId, ShardDigest, ShardKey, ShardStore, StripeManifest};
use erasure::LocalReconstructionCode;
use model::{ChunkId, Error, Result};
use std::{collections::BTreeMap, io::Write, sync::Arc};

struct LrcPeerWindow<'a> {
    manifest: &'a StripeManifest,
    peers: &'a [usize],
    stores: &'a BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    offset: u64,
    window_len: usize,
}

impl<'a> ErasureReader<'a> {
    pub(super) fn try_lrc_local_repair(
        &self,
        lrc: &LocalReconstructionCode,
        manifest: &StripeManifest,
        target_idx: usize,
        peers: &[usize],
        tracker: &mut ReportTracker,
        scratch: &mut ReaderScratch,
    ) -> Result<Option<VerifiedShardBuffer>> {
        let shard_bytes = manifest.shard_bytes;
        let (window_bytes, _mem) =
            acquire_repair_window(&self.store, peers.len() + 1, shard_bytes)?;
        let stores = self.stores.as_map();
        let (peer_bufs, dst_chunk) = scratch.split_for_repair(peers.len(), window_bytes);
        let mut peer_hashers: Vec<Option<blake3::Hasher>> = (0..peers.len())
            .map(|_| Some(blake3::Hasher::new()))
            .collect();
        let mut target_hasher = blake3::Hasher::new();
        let mut sink = VerifiedShardBuffer::new(&self.store, shard_bytes)?;

        let mut offset = 0u64;
        while offset < shard_bytes {
            let window_len = (shard_bytes - offset).min(window_bytes as u64) as usize;
            let fetched_all = fetch_lrc_peer_window(
                LrcPeerWindow {
                    manifest,
                    peers,
                    stores,
                    offset,
                    window_len,
                },
                peer_bufs,
                &mut peer_hashers,
                tracker,
            )?;
            if !fetched_all {
                return Ok(None);
            }

            lrc.reconstruct_local(target_idx, peer_bufs, &mut dst_chunk[..window_len])?;
            target_hasher.update(&dst_chunk[..window_len]);
            sink.write_all(&dst_chunk[..window_len])?;
            offset += window_len as u64;
        }

        // Verify BLAKE3 of EVERY local peer BEFORE trusting reconstructed bytes.
        let mut any_peer_corrupt = false;
        for (&peer_idx, hasher_slot) in peers.iter().zip(peer_hashers.iter()) {
            let Some(hasher) = hasher_slot else {
                tracker.mark_corrupt(peer_idx as u8);
                any_peer_corrupt = true;
                continue;
            };
            let actual = ShardDigest(ChunkId(*hasher.finalize().as_bytes()));
            if actual != manifest.shards[peer_idx].digest {
                tracker.mark_corrupt(peer_idx as u8);
                any_peer_corrupt = true;
            }
        }
        if any_peer_corrupt {
            return Ok(None);
        }

        let actual_target = ShardDigest(ChunkId(*target_hasher.finalize().as_bytes()));
        if actual_target != manifest.shards[target_idx].digest {
            return Ok(None);
        }
        Ok(Some(sink))
    }
}

fn fetch_lrc_peer_window(
    ctx: LrcPeerWindow<'_>,
    peer_bufs: &mut [Vec<u8>],
    peer_hashers: &mut [Option<blake3::Hasher>],
    tracker: &mut ReportTracker,
) -> Result<bool> {
    if ctx.peers.len() <= 1 {
        for ((&peer_idx, buf), hasher_slot) in ctx
            .peers
            .iter()
            .zip(peer_bufs.iter_mut())
            .zip(peer_hashers.iter_mut())
        {
            let placement = &ctx.manifest.shards[peer_idx];
            let client = ctx.stores.get(&placement.replica).map(Arc::as_ref);
            let key = ShardKey {
                segment: ctx.manifest.segment,
                shard_index: peer_idx as u8,
            };
            match fetch_peer_range(
                client,
                key,
                ctx.offset,
                ctx.window_len,
                ctx.manifest.shard_bytes,
                placement.digest,
                buf,
            ) {
                PeerFetchStatus::Ok => {
                    if let Some(hasher) = hasher_slot.as_mut() {
                        hasher.update(buf);
                    }
                }
                PeerFetchStatus::Corrupt => {
                    tracker.mark_corrupt(peer_idx as u8);
                    return Ok(false);
                }
                PeerFetchStatus::Missing => {
                    tracker.mark_missing(peer_idx as u8);
                    return Ok(false);
                }
            }
        }
        return Ok(true);
    }

    let mut jobs = Vec::with_capacity(ctx.peers.len());
    for (slot, ((&peer_idx, buf), hasher_slot)) in ctx
        .peers
        .iter()
        .zip(peer_bufs.iter_mut())
        .zip(peer_hashers.iter_mut())
        .enumerate()
    {
        let placement = &ctx.manifest.shards[peer_idx];
        let hasher = hasher_slot.take().unwrap_or_default();
        jobs.push(LrcPeerFetchJob {
            slot,
            peer_idx,
            client: ctx.stores.get(&placement.replica).cloned(),
            key: ShardKey {
                segment: ctx.manifest.segment,
                shard_index: peer_idx as u8,
            },
            offset: ctx.offset,
            window_len: ctx.window_len,
            shard_bytes: ctx.manifest.shard_bytes,
            expected_digest: placement.digest,
            buf: std::mem::take(buf),
            hasher,
        });
    }

    let outcomes = model::exec::global_fanout_pool()
        .map(jobs, |mut job| {
            let status = fetch_peer_range(
                job.client.as_deref(),
                job.key,
                job.offset,
                job.window_len,
                job.shard_bytes,
                job.expected_digest,
                &mut job.buf,
            );
            if matches!(status, PeerFetchStatus::Ok) {
                job.hasher.update(&job.buf);
            }
            (job.slot, job.peer_idx, status, job.buf, job.hasher)
        })
        .map_err(|_| Error::OutcomeUnknown("Tier 2 LRC peer fetch worker panicked".into()))?;

    let mut any_failed = false;
    for (slot, peer_idx, status, buf, hasher) in outcomes {
        peer_bufs[slot] = buf;
        peer_hashers[slot] = Some(hasher);
        match status {
            PeerFetchStatus::Ok => {}
            PeerFetchStatus::Corrupt => {
                tracker.mark_corrupt(peer_idx as u8);
                any_failed = true;
            }
            PeerFetchStatus::Missing => {
                tracker.mark_missing(peer_idx as u8);
                any_failed = true;
            }
        }
    }
    Ok(!any_failed)
}

struct LrcPeerFetchJob {
    slot: usize,
    peer_idx: usize,
    client: Option<Arc<dyn ShardStore>>,
    key: ShardKey,
    offset: u64,
    window_len: usize,
    shard_bytes: u64,
    expected_digest: ShardDigest,
    buf: Vec<u8>,
    hasher: blake3::Hasher,
}
