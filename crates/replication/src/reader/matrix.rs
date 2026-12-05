use super::{
    ErasureReader, PeerFetchStatus, ReaderScratch, ReportTracker, VerifiedShardBuffer,
    acquire_repair_window, fetch_peer_range,
};
use crate::sealer::Codec;
use contracts::replication::{
    ErasureScheme, ReplicaId, ShardDigest, ShardKey, ShardStore, StripeManifest,
};
use erasure::{ErasureCodec, ShardHasher};
use model::{ChunkId, Error, Result};
use std::{collections::BTreeMap, io::Write, sync::Arc};

struct GlobalPlanRequest<'a> {
    manifest: &'a StripeManifest,
    target_idx: usize,
    read_indices: &'a [usize],
    expected_hashes: &'a [ChunkId],
}

struct GlobalWindowCtx<'a> {
    manifest: &'a StripeManifest,
    stores: &'a BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    read_indices: &'a [usize],
    read_bitmap: &'a [bool],
    offset: u64,
    window_len: usize,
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
        match codec {
            Codec::Rs(rs) => {
                self.global_reconstruct_with_codec(rs, manifest, target_idx, tracker, scratch)
            }
            Codec::Lrc(lrc) => {
                self.global_reconstruct_with_codec(lrc, manifest, target_idx, tracker, scratch)
            }
        }
    }

    fn global_reconstruct_with_codec<C: ErasureCodec>(
        &self,
        codec: &C,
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
            let plan = codec.plan_reconstruct(&present)?;
            let read_indices = C::plan_shards_read(&plan).to_vec();
            if let Some(buf) = self.run_global_plan_streaming(
                GlobalPlanRequest {
                    manifest,
                    target_idx,
                    read_indices: &read_indices,
                    expected_hashes: &expected_hashes,
                },
                &mut present,
                tracker,
                scratch,
                |bufs| codec.reconstruct_with_plan(&plan, bufs),
            )? {
                for idx in read_indices {
                    tracker.shards_read.insert(idx as u8);
                }
                return Ok(buf);
            }
        }

        Err(Error::Corruption(
            format!(
                "Tier 2 segment {} shard {target_idx} is unrecoverable",
                manifest.segment
            )
            .into(),
        ))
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
        let (window_bytes, _mem) = acquire_repair_window(&self.store, total, shard_bytes)?;
        let stores = self.stores.as_map();
        let shard_bufs = scratch.ensure_shard_bufs(total, window_bytes);
        let mut hasher = ShardHasher::new(total)?;
        let mut read_bitmap = vec![false; total];
        for &idx in read_indices {
            read_bitmap[idx] = true;
        }
        let mut sink = VerifiedShardBuffer::new(&self.store, shard_bytes)?;

        let mut offset = 0u64;
        while offset < shard_bytes {
            let window_len = (shard_bytes - offset).min(window_bytes as u64) as usize;
            let fetched_all = fetch_global_peer_window(
                GlobalWindowCtx {
                    manifest,
                    stores,
                    read_indices,
                    read_bitmap: &read_bitmap,
                    offset,
                    window_len,
                },
                shard_bufs,
                &mut hasher,
                present,
                tracker,
            )?;
            if !fetched_all {
                return Ok(None);
            }

            for (idx, buf) in shard_bufs.iter_mut().enumerate() {
                if !read_bitmap[idx] {
                    buf.resize(window_len, 0);
                }
            }
            reconstruct_chunk(shard_bufs)?;
            hasher.update_shard(target_idx, &shard_bufs[target_idx])?;
            sink.write_all(&shard_bufs[target_idx])?;
            offset += window_len as u64;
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

fn fetch_global_peer_window(
    ctx: GlobalWindowCtx<'_>,
    shard_bufs: &mut [Vec<u8>],
    hasher: &mut ShardHasher,
    present: &mut [bool],
    tracker: &mut ReportTracker,
) -> Result<bool> {
    if ctx.read_indices.len() <= 1 {
        for &idx in ctx.read_indices {
            let placement = &ctx.manifest.shards[idx];
            let client = ctx.stores.get(&placement.replica).map(Arc::as_ref);
            let key = ShardKey {
                segment: ctx.manifest.segment,
                shard_index: idx as u8,
            };
            match fetch_peer_range(
                client,
                key,
                ctx.offset,
                ctx.window_len,
                ctx.manifest.shard_bytes,
                placement.digest,
                &mut shard_bufs[idx],
            ) {
                PeerFetchStatus::Ok => hasher.update_shard(idx, &shard_bufs[idx])?,
                PeerFetchStatus::Corrupt => {
                    present[idx] = false;
                    tracker.mark_corrupt(idx as u8);
                    return Ok(false);
                }
                PeerFetchStatus::Missing => {
                    present[idx] = false;
                    tracker.mark_missing(idx as u8);
                    return Ok(false);
                }
            }
        }
        return Ok(true);
    }

    let mut jobs = Vec::with_capacity(ctx.read_indices.len());
    for (idx, buf) in shard_bufs.iter_mut().enumerate() {
        if !ctx.read_bitmap[idx] {
            continue;
        }
        let placement = &ctx.manifest.shards[idx];
        jobs.push(GlobalPeerFetchJob {
            idx,
            client: ctx.stores.get(&placement.replica).cloned(),
            key: ShardKey {
                segment: ctx.manifest.segment,
                shard_index: idx as u8,
            },
            offset: ctx.offset,
            window_len: ctx.window_len,
            shard_bytes: ctx.manifest.shard_bytes,
            expected_digest: placement.digest,
            buf: std::mem::take(buf),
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
            (job.idx, status, job.buf)
        })
        .map_err(|_| Error::OutcomeUnknown("Tier 2 global peer fetch worker panicked".into()))?;

    let mut any_failed = false;
    for (idx, status, buf) in outcomes {
        shard_bufs[idx] = buf;
        match status {
            PeerFetchStatus::Ok => {}
            PeerFetchStatus::Corrupt => {
                present[idx] = false;
                tracker.mark_corrupt(idx as u8);
                any_failed = true;
            }
            PeerFetchStatus::Missing => {
                present[idx] = false;
                tracker.mark_missing(idx as u8);
                any_failed = true;
            }
        }
    }
    if any_failed {
        return Ok(false);
    }

    for &idx in ctx.read_indices {
        hasher.update_shard(idx, &shard_bufs[idx])?;
    }
    Ok(true)
}

struct GlobalPeerFetchJob {
    idx: usize,
    client: Option<Arc<dyn ShardStore>>,
    key: ShardKey,
    offset: u64,
    window_len: usize,
    shard_bytes: u64,
    expected_digest: ShardDigest,
    buf: Vec<u8>,
}

/// Helper to check whether a stripe is still recoverable given a surviving bitmap.
pub(crate) fn is_recoverable(scheme: ErasureScheme, present: &[bool]) -> Result<bool> {
    match Codec::from_scheme(scheme)? {
        Codec::Rs(rs) => Ok(ErasureCodec::plan_reconstruct(&rs, present).is_ok()),
        Codec::Lrc(lrc) => Ok(ErasureCodec::plan_reconstruct(&lrc, present).is_ok()),
    }
}
