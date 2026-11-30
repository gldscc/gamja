use super::{ErasureReader, ReaderScratch, ReportTracker, VerifiedShardBuffer};
use crate::replication::sealer::Codec;
use contracts::replication::{ErasureScheme, STRIPE_CHUNK_BYTES, ShardKey, StripeManifest};
use erasure::ShardHasher;
use model::{ChunkId, Error, Result};
use std::io::Write;

struct GlobalPlanRequest<'a> {
    manifest: &'a StripeManifest,
    target_idx: usize,
    read_indices: &'a [usize],
    expected_hashes: &'a [ChunkId],
}

impl<'a> ErasureReader<'a> {
    pub(super) fn global_reconstruct_one(
        &self,
        codec: &Codec,
        manifest: &StripeManifest,
        target_idx: usize,
        tracker: &mut ReportTracker,
        scratch: &mut ReaderScratch,
    ) -> Result<VerifiedShardBuffer> {
        let total = manifest.scheme.total_shards();
        let expected_hashes: Vec<ChunkId> = manifest
            .shards
            .iter()
            .map(|p| p.digest.as_chunk_id())
            .collect();
        let stores = self.stores.as_map();

        let mut present: Vec<bool> = (0..total)
            .map(|i| {
                i != target_idx
                    && !tracker.known_bad[i]
                    && stores.contains_key(&manifest.shards[i].replica)
            })
            .collect();

        for _ in 0..=total {
            match codec {
                Codec::Rs(rs) => {
                    let plan = rs.plan_reconstruct(&present)?;
                    let read_indices = plan.shards_read().to_vec();
                    match self.run_global_plan_streaming(
                        GlobalPlanRequest {
                            manifest,
                            target_idx,
                            read_indices: &read_indices,
                            expected_hashes: &expected_hashes,
                        },
                        &mut present,
                        tracker,
                        scratch,
                        |bufs| rs.reconstruct_with_plan(&plan, bufs),
                    )? {
                        Some(buf) => {
                            for idx in read_indices {
                                tracker.shards_read.insert(idx as u8);
                            }
                            return Ok(buf);
                        }
                        None => continue,
                    }
                }
                Codec::Lrc(lrc) => {
                    let plan = lrc.plan_reconstruct(&present)?;
                    let read_indices = plan.shards_read().to_vec();
                    match self.run_global_plan_streaming(
                        GlobalPlanRequest {
                            manifest,
                            target_idx,
                            read_indices: &read_indices,
                            expected_hashes: &expected_hashes,
                        },
                        &mut present,
                        tracker,
                        scratch,
                        |bufs| lrc.reconstruct_with_plan(&plan, bufs),
                    )? {
                        Some(buf) => {
                            for idx in read_indices {
                                tracker.shards_read.insert(idx as u8);
                            }
                            return Ok(buf);
                        }
                        None => continue,
                    }
                }
            }
        }

        Err(Error::Corruption(format!(
            "Tier 2 segment {} shard {target_idx} is unrecoverable",
            manifest.segment
        )))
    }

    fn run_global_plan_streaming(
        &self,
        req: GlobalPlanRequest<'_>,
        present: &mut [bool],
        tracker: &mut ReportTracker,
        scratch: &mut ReaderScratch,
        reconstruct_chunk: impl Fn(&mut [Vec<u8>]) -> Result<()>,
    ) -> Result<Option<VerifiedShardBuffer>> {
        let GlobalPlanRequest {
            manifest,
            target_idx,
            read_indices,
            expected_hashes,
        } = req;
        let total = manifest.scheme.total_shards();
        let shard_bytes = manifest.shard_bytes;
        let _mem = self.store.reserve_memory(total * STRIPE_CHUNK_BYTES)?;
        let stores = self.stores.as_map();
        let shard_bufs = scratch.ensure_shard_bufs(total);
        let mut hasher = ShardHasher::new(total)?;
        let mut read_bitmap = vec![false; total];
        for &idx in read_indices {
            read_bitmap[idx] = true;
        }
        let mut sink = VerifiedShardBuffer::new(&self.store, shard_bytes)?;

        let mut offset = 0u64;
        while offset < shard_bytes {
            let chunk_len = (shard_bytes - offset).min(STRIPE_CHUNK_BYTES as u64) as usize;
            for &idx in read_indices {
                let placement = &manifest.shards[idx];
                let Some(client) = stores.get(&placement.replica) else {
                    present[idx] = false;
                    tracker.mark_missing(idx as u8);
                    return Ok(None);
                };
                shard_bufs[idx].clear();
                let key = ShardKey {
                    segment: manifest.segment,
                    shard_index: idx as u8,
                };
                match client.get_shard_range(key, offset, chunk_len as u64, &mut shard_bufs[idx]) {
                    Ok(meta)
                        if meta.len == shard_bytes
                            && meta.digest == placement.digest
                            && shard_bufs[idx].len() == chunk_len =>
                    {
                        hasher.update_shard(idx, &shard_bufs[idx])?;
                    }
                    Ok(_) | Err(Error::Corruption(_)) => {
                        present[idx] = false;
                        tracker.mark_corrupt(idx as u8);
                        return Ok(None);
                    }
                    Err(_) => {
                        present[idx] = false;
                        tracker.mark_missing(idx as u8);
                        return Ok(None);
                    }
                }
            }

            for (idx, buf) in shard_bufs.iter_mut().enumerate() {
                if !read_bitmap[idx] {
                    buf.resize(chunk_len, 0);
                }
            }
            reconstruct_chunk(shard_bufs)?;
            hasher.update_shard(target_idx, &shard_bufs[target_idx])?;
            sink.write_all(&shard_bufs[target_idx])?;
            offset += chunk_len as u64;
        }

        // Auto-demote any newly discovered silently bit-rotted peer shards and re-plan!
        let newly_corrupt = hasher.detect_corrupted(expected_hashes, &read_bitmap)?;
        if !newly_corrupt.is_empty() {
            for idx in newly_corrupt {
                present[idx] = false;
                tracker.mark_corrupt(idx as u8);
            }
            return Ok(None);
        }

        // Fail closed if reconstructed target shard disagrees with authoritative BLAKE3 digest.
        hasher.verify_subset(expected_hashes, &[target_idx])?;
        Ok(Some(sink))
    }
}

/// Helper to check whether a stripe is still recoverable given a surviving bitmap.
pub(crate) fn is_recoverable(scheme: ErasureScheme, present: &[bool]) -> Result<bool> {
    match Codec::from_scheme(scheme)? {
        Codec::Rs(rs) => Ok(rs.plan_reconstruct(present).is_ok()),
        Codec::Lrc(lrc) => Ok(lrc.plan_reconstruct(present).is_ok()),
    }
}
