use super::{ErasureReader, ReaderScratch, ReportTracker, VerifiedShardBuffer};
use contracts::replication::{STRIPE_CHUNK_BYTES, ShardDigest, ShardKey, StripeManifest};
use erasure::LocalReconstructionCode;
use model::{ChunkId, Error, Result};
use std::io::Write;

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
        let _mem = self
            .store
            .reserve_memory((peers.len() + 1) * STRIPE_CHUNK_BYTES)?;
        let stores = self.stores.as_map();
        let (peer_bufs, dst_chunk) = scratch.split_for_repair(peers.len());
        let mut peer_hashers: Vec<blake3::Hasher> =
            (0..peers.len()).map(|_| blake3::Hasher::new()).collect();
        let mut target_hasher = blake3::Hasher::new();
        let mut sink = VerifiedShardBuffer::new(&self.store, shard_bytes)?;

        let mut offset = 0u64;
        while offset < shard_bytes {
            let chunk_len = (shard_bytes - offset).min(STRIPE_CHUNK_BYTES as u64) as usize;
            for (slot, &peer_idx) in peers.iter().enumerate() {
                let placement = &manifest.shards[peer_idx];
                let Some(client) = stores.get(&placement.replica) else {
                    tracker.mark_missing(peer_idx as u8);
                    return Ok(None);
                };
                peer_bufs[slot].clear();
                let key = ShardKey {
                    segment: manifest.segment,
                    shard_index: peer_idx as u8,
                };
                match client.get_shard_range(key, offset, chunk_len as u64, &mut peer_bufs[slot]) {
                    Ok(meta)
                        if meta.len == shard_bytes
                            && meta.digest == placement.digest
                            && peer_bufs[slot].len() == chunk_len =>
                    {
                        peer_hashers[slot].update(&peer_bufs[slot]);
                    }
                    Ok(_) | Err(Error::Corruption(_)) => {
                        tracker.mark_corrupt(peer_idx as u8);
                        return Ok(None);
                    }
                    Err(_) => {
                        tracker.mark_missing(peer_idx as u8);
                        return Ok(None);
                    }
                }
            }

            lrc.reconstruct_local(target_idx, peer_bufs, &mut dst_chunk[..chunk_len])?;
            target_hasher.update(&dst_chunk[..chunk_len]);
            sink.write_all(&dst_chunk[..chunk_len])?;
            offset += chunk_len as u64;
        }

        // Verify BLAKE3 of EVERY local peer BEFORE trusting reconstructed bytes.
        let mut any_peer_corrupt = false;
        for (&peer_idx, hasher) in peers.iter().zip(peer_hashers.iter()) {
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
