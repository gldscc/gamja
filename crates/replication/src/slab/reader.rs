//! Read Path: Zero-hash sharded `S3-FIFO` RAM hit -> `1-Hop` direct systematic shard range
//! read with unhealthy-peer bypass -> hedged `crates/erasure` RS/LRC reconstruction.
#![forbid(unsafe_code)]

use super::{
    cache::SlabS3FifoCache,
    cas::CasIndex,
    codec::decode_chunk_bytes,
    format::SlabErasureProfile,
    stripe_writer::{SlabDirectory, SlabStripeRecord, get_lrc_codec, get_rs_codec},
    transport::SlabShardTransport,
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{ContentId, ExtentPtr, SlabCodec},
};
use erasure::reconstruct_verified;
use model::{CachePadded, ChunkId, Error, Result, exec::global_fanout_pool};
use parking_lot::RwLock;
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Options controlling cache admission on slab reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlabReadOptions {
    /// When `true` (e.g. background compaction), skips `S3-FIFO` cache admission.
    pub bypass_cache: bool,
}

/// Telemetry counters tracked by [`SlabReader`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlabReadStats {
    pub direct_1hop_reads: u64,
    pub hedged_ec_repairs: u64,
}

#[derive(Default)]
struct SlabReadCounters {
    direct_1hop_reads: CachePadded<AtomicU64>,
    hedged_ec_repairs: CachePadded<AtomicU64>,
}

/// Fail-closed `SlabFabric` reader:
/// 1. Sharded `S3-FIFO` bounded RAM cache (zero re-hash `< 50 ns` on RAM hit)
/// 2. Direct `1-hop` systematic data-shard byte-range fetch + `BLAKE3` verification
/// 3. Fast unhealthy-peer bypass + hedged `crates/erasure` `RS`/`LRC` recovery
#[derive(Clone)]
pub struct SlabReader {
    directory: Arc<SlabDirectory>,
    transport: Arc<dyn SlabShardTransport>,
    cache: Arc<SlabS3FifoCache>,
    cas: Arc<CasIndex>,
    unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
    stats: Arc<SlabReadCounters>,
}

impl SlabReader {
    pub fn new(
        directory: Arc<SlabDirectory>,
        transport: Arc<dyn SlabShardTransport>,
        cache: Arc<SlabS3FifoCache>,
        cas: Arc<CasIndex>,
        unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
    ) -> Self {
        Self {
            directory,
            transport,
            cache,
            cas,
            unhealthy_replicas,
            stats: Arc::new(SlabReadCounters::default()),
        }
    }

    pub fn stats(&self) -> SlabReadStats {
        SlabReadStats {
            direct_1hop_reads: self.stats.direct_1hop_reads.load(Ordering::Relaxed),
            hedged_ec_repairs: self.stats.hedged_ec_repairs.load(Ordering::Relaxed),
        }
    }

    #[inline]
    fn is_replica_available(&self, replica: ReplicaId) -> bool {
        !self.unhealthy_replicas.read().contains(&replica)
            && self.transport.is_replica_healthy(replica)
    }

    /// Read and `BLAKE3`-verify one `ExtentPtr`.
    pub fn get_extent(&self, ptr: &ExtentPtr, opts: SlabReadOptions) -> Result<Bytes> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            if ptr.raw_len > 0 {
                let expected = ContentId::of_zeros(ptr.raw_len);
                if ptr.content_id != expected {
                    return Err(Error::Corruption(
                        "ZERO extent content_id failed BLAKE3 check".into(),
                    ));
                }
            }
            return Ok(Bytes::from_static(
                &contracts::slab::ZERO_SLAB_BYTES[..ptr.raw_len as usize],
            ));
        }

        if opts.bypass_cache {
            self.cache.record_bypass();
        } else if let Some(cached) = self.cache.get(ptr.content_id) {
            if cached.len() == ptr.raw_len as usize {
                return Ok(cached);
            }
            return Err(Error::Corruption(
                "cached slab chunk length failed verification".into(),
            ));
        }

        let mut active_ptr = *ptr;
        let record = match self
            .directory
            .lookup_stripe(active_ptr.slab_id, active_ptr.byte_offset)
        {
            Ok(rec) => rec,
            Err(Error::NotFound) => {
                let relocated = self
                    .cas
                    .lookup_live_ptr(active_ptr.content_id)
                    .ok_or(Error::NotFound)?;
                active_ptr = relocated;
                self.directory
                    .lookup_stripe(active_ptr.slab_id, active_ptr.byte_offset)?
            }
            Err(err) => return Err(err),
        };

        let base_raw = match active_ptr.delta_base {
            Some(base) => Some(self.get_extent(&base.into_extent_ptr(), opts)?),
            None => None,
        };

        let plaintext = match self.try_direct_systematic(&active_ptr, &record, base_raw.as_deref())
        {
            Ok(bytes) => {
                self.stats.direct_1hop_reads.fetch_add(1, Ordering::Relaxed);
                bytes
            }
            Err(direct_err) => {
                if record.header.profile == SlabErasureProfile::Single {
                    return Err(direct_err);
                }
                let recovered = self
                    .reconstruct_and_decode(&active_ptr, &record, base_raw.as_deref())
                    .map_err(|_| direct_err)?;
                self.stats.hedged_ec_repairs.fetch_add(1, Ordering::Relaxed);
                recovered
            }
        };

        let out = Bytes::from(plaintext);
        if !opts.bypass_cache {
            self.cache.insert(ptr.content_id, out.clone());
        }
        Ok(out)
    }

    /// Read and verify a batch of extents in parallel via `model::exec::global_fanout_pool()`.
    pub fn get_extents_parallel(
        &self,
        ptrs: &[ExtentPtr],
        opts: SlabReadOptions,
    ) -> Result<Vec<Bytes>> {
        if ptrs.is_empty() {
            return Ok(Vec::new());
        }
        if ptrs.len() == 1 {
            return Ok(vec![self.get_extent(&ptrs[0], opts)?]);
        }
        let owned: Vec<ExtentPtr> = ptrs.to_vec();
        let reader = self.clone();
        let results = global_fanout_pool().map(owned, move |ptr| reader.get_extent(&ptr, opts))?;
        results.into_iter().collect()
    }

    fn try_direct_systematic(
        &self,
        ptr: &ExtentPtr,
        record: &SlabStripeRecord,
        base_raw: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let rel_start = ptr
            .byte_offset
            .checked_sub(record.header.logical_offset)
            .ok_or_else(|| Error::Corruption("extent offset precedes stripe start".into()))?;
        let rel_end = rel_start
            .checked_add(ptr.stored_len)
            .filter(|&e| e <= record.header.padded_stripe_bytes)
            .ok_or_else(|| Error::Corruption("extent range exceeds stripe bounds".into()))?;

        let shard_len = record.header.shard_bytes;
        let first_shard = (rel_start / shard_len) as usize;
        let last_shard = ((rel_end - 1) / shard_len) as usize;

        let mut stored = Vec::with_capacity(ptr.stored_len as usize);
        if first_shard == last_shard {
            let local_off = u64::from(rel_start % shard_len);
            let disk_off = record.shard_disk_offsets[first_shard].ok_or_else(|| {
                Error::OutcomeUnknown("systematic shard missed write quorum".into())
            })?;
            let replica = ReplicaId(record.location.shards[first_shard].replica_id);
            if record.header.profile != SlabErasureProfile::Single
                && !self.is_replica_available(replica)
            {
                return Err(Error::OutcomeUnknown(
                    "systematic shard peer marked unhealthy".into(),
                ));
            }
            let slice = self.transport.read_shard_range(
                replica,
                ptr.slab_id,
                first_shard as u8,
                disk_off + local_off,
                ptr.stored_len as usize,
            )?;
            stored.extend_from_slice(&slice);
        } else {
            let mut jobs = Vec::with_capacity(last_shard - first_shard + 1);
            for s in first_shard..=last_shard {
                let shard_begin = (s as u32) * shard_len;
                let local_start = rel_start.saturating_sub(shard_begin);
                let local_end = (rel_end - shard_begin).min(shard_len);
                let disk_off = record.shard_disk_offsets[s].ok_or_else(|| {
                    Error::OutcomeUnknown("systematic shard missed write quorum".into())
                })?;
                let replica = ReplicaId(record.location.shards[s].replica_id);
                if record.header.profile != SlabErasureProfile::Single
                    && !self.is_replica_available(replica)
                {
                    return Err(Error::OutcomeUnknown(
                        "systematic shard peer marked unhealthy".into(),
                    ));
                }
                let transport = Arc::clone(&self.transport);
                let slab_id = ptr.slab_id;
                jobs.push(move || {
                    transport.read_shard_range(
                        replica,
                        slab_id,
                        s as u8,
                        disk_off + u64::from(local_start),
                        (local_end - local_start) as usize,
                    )
                });
            }
            let pieces = global_fanout_pool().map(jobs, |job| job())?;
            for piece in pieces {
                stored.extend_from_slice(&piece?);
            }
        }

        let plaintext = decode_chunk_bytes(ptr.codec, &stored, ptr.raw_len, base_raw)?;
        verify_plaintext(ptr.content_id, &plaintext)?;
        Ok(plaintext)
    }

    fn reconstruct_and_decode(
        &self,
        ptr: &ExtentPtr,
        record: &SlabStripeRecord,
        base_raw: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let profile = record.header.profile;
        let total = profile.total_shards();
        let shard_len = record.header.shard_bytes as usize;
        let slab_id = ptr.slab_id;

        let mut jobs = Vec::with_capacity(total);
        for s in 0..total {
            let disk_off = record.shard_disk_offsets[s];
            let replica = ReplicaId(record.location.shards[s].replica_id);
            let skip = disk_off.is_none() || !self.is_replica_available(replica);
            let transport = Arc::clone(&self.transport);
            jobs.push((s, if skip { None } else { disk_off }, replica, transport));
        }

        let fetched =
            global_fanout_pool().map(jobs, move |(s, disk_off, replica, transport)| {
                let Some(off) = disk_off else {
                    return (s, None);
                };
                match transport.read_shard_range(replica, slab_id, s as u8, off, shard_len) {
                    Ok(buf) if buf.len() == shard_len => (s, Some(buf)),
                    _ => (s, None),
                }
            })?;

        let mut shards = vec![vec![0u8; shard_len]; total];
        let mut present = vec![false; total];
        for (s, maybe_buf) in fetched {
            if let Some(buf) = maybe_buf {
                shards[s] = buf;
                present[s] = true;
            }
        }
        let expected_hashes: Vec<ChunkId> =
            record.shard_digests.iter().copied().map(ChunkId).collect();

        match profile {
            SlabErasureProfile::Single => {
                return Err(Error::Corruption(
                    "cannot EC-reconstruct single-replica slab".into(),
                ));
            }
            SlabErasureProfile::Rs {
                data_shards,
                parity_shards,
            } => {
                let rs = get_rs_codec(data_shards, parity_shards)?;
                reconstruct_verified(rs.as_ref(), &mut shards, &present, &expected_hashes)?;
            }
            SlabErasureProfile::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                let lrc = get_lrc_codec(data_shards, local_parities, global_parities)?;
                reconstruct_verified(lrc.as_ref(), &mut shards, &present, &expected_hashes)?;
            }
        }

        let k = profile.data_shards();
        let mut full_stripe = Vec::with_capacity(k * shard_len);
        for shard in shards.iter().take(k) {
            full_stripe.extend_from_slice(shard);
        }
        let rel_start = (ptr.byte_offset - record.header.logical_offset) as usize;
        let rel_end = rel_start + ptr.stored_len as usize;
        let stored = &full_stripe[rel_start..rel_end];
        let plaintext = decode_chunk_bytes(ptr.codec, stored, ptr.raw_len, base_raw)?;
        verify_plaintext(ptr.content_id, &plaintext)?;
        Ok(plaintext)
    }
}

#[inline]
pub(super) fn verify_plaintext(expected: ContentId, plaintext: &[u8]) -> Result<()> {
    if CasIndex::hash_plaintext(plaintext) != expected {
        return Err(Error::Corruption(
            "slab chunk failed BLAKE3 plaintext verification".into(),
        ));
    }
    Ok(())
}
