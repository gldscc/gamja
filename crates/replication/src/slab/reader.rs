//! Read Path: Zero-hash sharded `S3-FIFO` RAM hit -> `1-Hop` direct systematic shard range
//! read with unhealthy-peer bypass -> hedged `crates/erasure` RS/LRC reconstruction.
#![forbid(unsafe_code)]

use super::{
    cache::SlabS3FifoCache,
    cas::CasIndex,
    codec::decode_chunk_bytes,
    format::{SlabDescribePayload, SlabErasureProfile},
    reader_repair::verify_plaintext,
    store::SlabFabricConfig,
    stripe_writer::{SlabDirectory, SlabStripeRecord, get_lrc_codec, get_rs_codec},
    transport::SlabShardTransport,
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{ContentId, ExtentPtr, SlabCodec, SlabId},
};
use erasure::reconstruct_verified;
use model::{CachePadded, ChunkId, Error, Result, exec::global_fanout_pool};
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, HashSet},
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
    pub(super) transport: Arc<dyn SlabShardTransport>,
    cache: Arc<SlabS3FifoCache>,
    cas: Arc<CasIndex>,
    unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
    config: Arc<RwLock<SlabFabricConfig>>,
    stats: Arc<SlabReadCounters>,
}

impl SlabReader {
    pub fn new(
        directory: Arc<SlabDirectory>,
        transport: Arc<dyn SlabShardTransport>,
        cache: Arc<SlabS3FifoCache>,
        cas: Arc<CasIndex>,
        unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
        config: Arc<RwLock<SlabFabricConfig>>,
    ) -> Self {
        Self {
            directory,
            transport,
            cache,
            cas,
            unhealthy_replicas,
            config,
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
    pub(super) fn is_replica_available(&self, replica: ReplicaId) -> bool {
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
                if let Some(relocated) = self.cas.lookup_live_ptr(active_ptr.content_id) {
                    active_ptr = relocated;
                    if let Ok(rec) = self
                        .directory
                        .lookup_stripe(active_ptr.slab_id, active_ptr.byte_offset)
                    {
                        rec
                    } else {
                        self.discover_slab_directory(active_ptr.slab_id)?;
                        self.directory
                            .lookup_stripe(active_ptr.slab_id, active_ptr.byte_offset)?
                    }
                } else {
                    self.discover_slab_directory(active_ptr.slab_id)?;
                    self.directory
                        .lookup_stripe(active_ptr.slab_id, active_ptr.byte_offset)?
                }
            }
            Err(err) => return Err(err),
        };

        let base_raw = match active_ptr.delta_base {
            Some(base) => Some(self.get_extent(&base.into_extent_ptr(), opts)?),
            None => None,
        };

        let mut failed_systematic = Vec::new();
        let plaintext = match self.try_direct_systematic(
            &active_ptr,
            &record,
            base_raw.as_deref(),
            &mut failed_systematic,
        ) {
            Ok(bytes) => {
                self.stats.direct_1hop_reads.fetch_add(1, Ordering::Relaxed);
                bytes
            }
            Err(direct_err) => {
                if record.header.profile == SlabErasureProfile::Single {
                    return Err(direct_err);
                }
                let recovered = self
                    .reconstruct_and_decode(
                        &active_ptr,
                        &record,
                        base_raw.as_deref(),
                        &failed_systematic,
                    )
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

    /// Reconstruct `SlabDirectory` entries for `slab_id` across surviving cluster peers (`SF-27`).
    pub(super) fn discover_slab_directory(&self, slab_id: SlabId) -> Result<()> {
        let initial_replicas: Vec<ReplicaId> = {
            let cfg = self.config.read();
            let mut reps = Vec::with_capacity(cfg.targets.len());
            for t in &cfg.targets {
                if !t.unhealthy
                    && self.is_replica_available(t.replica)
                    && !reps.contains(&t.replica)
                {
                    reps.push(t.replica);
                }
            }
            reps
        };
        if initial_replicas.is_empty() {
            return Err(Error::NotFound);
        }

        let queried: HashSet<ReplicaId> = initial_replicas.iter().copied().collect();
        let transport = Arc::clone(&self.transport);
        let first_replies: Vec<Option<SlabDescribePayload>> = global_fanout_pool()
            .map(initial_replicas, move |rep| {
                transport.describe_slab(rep, slab_id).ok().flatten()
            })?;

        let mut payloads: Vec<SlabDescribePayload> = first_replies.into_iter().flatten().collect();
        if let Some(first_loc) = payloads.first().map(|p| &p.location) {
            let extra_replicas: Vec<ReplicaId> = first_loc
                .shards
                .iter()
                .map(|s| ReplicaId(s.replica_id))
                .filter(|rep| !queried.contains(rep) && self.is_replica_available(*rep))
                .collect();
            if !extra_replicas.is_empty() {
                let transport = Arc::clone(&self.transport);
                let extra_replies = global_fanout_pool().map(extra_replicas, move |rep| {
                    transport.describe_slab(rep, slab_id).ok().flatten()
                })?;
                payloads.extend(extra_replies.into_iter().flatten());
            }
        }

        if payloads.is_empty() {
            return Err(Error::NotFound);
        }

        let location = Arc::new(payloads[0].location.clone());
        let total = location.shards.len();
        let mut by_offset: BTreeMap<u32, SlabStripeRecord> = BTreeMap::new();
        for payload in payloads {
            if payload.location.slab_id != slab_id || payload.location.shards.len() != total {
                continue;
            }
            for s in payload.stripes {
                let idx = usize::from(s.shard_index);
                if idx >= total || s.frame.shard_digests.len() != total {
                    continue;
                }
                let rec = by_offset
                    .entry(s.frame.header.logical_offset)
                    .or_insert_with(|| SlabStripeRecord {
                        header: s.frame.header,
                        location: Arc::clone(&location),
                        shard_disk_offsets: vec![None; total],
                        shard_digests: s.frame.shard_digests.clone(),
                    });
                rec.shard_disk_offsets[idx] = Some(s.disk_offset);
            }
        }

        if by_offset.is_empty() {
            return Err(Error::NotFound);
        }
        for (_off, rec) in by_offset {
            self.directory.record_stripe(rec);
        }
        Ok(())
    }

    /// Read and BLAKE3-verify all `k` systematic data shards of a stripe once, falling back
    /// to EC reconstruction only if any systematic shard is unavailable or corrupt (`SF-37`).
    pub(super) fn read_verified_stripe_payload(&self, record: &SlabStripeRecord) -> Result<Bytes> {
        let profile = record.header.profile;
        let k = profile.data_shards();
        let total = profile.total_shards();
        let shard_len = record.header.shard_bytes as usize;
        let slab_id = record.header.slab_id;

        let mut jobs = Vec::with_capacity(k);
        for s in 0..k {
            let disk_off = record.shard_disk_offsets[s];
            let replica = ReplicaId(record.location.shards[s].replica_id);
            let skip = disk_off.is_none()
                || (profile != SlabErasureProfile::Single && !self.is_replica_available(replica));
            let transport = Arc::clone(&self.transport);
            let expected = record.shard_digests[s];
            jobs.push((
                s,
                if skip { None } else { disk_off },
                replica,
                expected,
                transport,
            ));
        }

        let fetched = global_fanout_pool().map(
            jobs,
            move |(s, disk_off, replica, expected, transport)| {
                let Some(off) = disk_off else {
                    return (s, None);
                };
                match transport.read_shard_range(replica, slab_id, s as u8, off, shard_len) {
                    Ok(buf)
                        if buf.len() == shard_len && ChunkId::from_bytes(&buf).0 == expected =>
                    {
                        (s, Some(buf))
                    }
                    _ => (s, None),
                }
            },
        )?;

        let mut shards = vec![vec![0u8; shard_len]; total];
        let mut present = vec![false; total];
        let mut missing_systematic = 0usize;
        for (s, maybe_buf) in fetched {
            if let Some(buf) = maybe_buf {
                shards[s] = buf;
                present[s] = true;
            } else {
                missing_systematic += 1;
            }
        }

        if missing_systematic > 0 {
            if profile == SlabErasureProfile::Single {
                return Err(Error::OutcomeUnknown(
                    "single-replica stripe shard missing or corrupt".into(),
                ));
            }
            let parity_jobs: Vec<_> = (k..total)
                .map(|s| {
                    let disk_off = record.shard_disk_offsets[s];
                    let replica = ReplicaId(record.location.shards[s].replica_id);
                    let skip = disk_off.is_none() || !self.is_replica_available(replica);
                    let transport = Arc::clone(&self.transport);
                    let expected = record.shard_digests[s];
                    (
                        s,
                        if skip { None } else { disk_off },
                        replica,
                        expected,
                        transport,
                    )
                })
                .collect();
            let parity_fetched = global_fanout_pool().map(
                parity_jobs,
                move |(s, disk_off, replica, expected, transport)| {
                    let Some(off) = disk_off else {
                        return (s, None);
                    };
                    match transport.read_shard_range(replica, slab_id, s as u8, off, shard_len) {
                        Ok(buf)
                            if buf.len() == shard_len
                                && ChunkId::from_bytes(&buf).0 == expected =>
                        {
                            (s, Some(buf))
                        }
                        _ => (s, None),
                    }
                },
            )?;
            for (s, maybe_buf) in parity_fetched {
                if let Some(buf) = maybe_buf {
                    shards[s] = buf;
                    present[s] = true;
                }
            }
            let expected_hashes: Vec<ChunkId> =
                record.shard_digests.iter().copied().map(ChunkId).collect();
            match profile {
                SlabErasureProfile::Single => unreachable!(),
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
        }

        let total_len = usize::try_from(record.header.padded_stripe_bytes)
            .unwrap_or_else(|_| k.saturating_mul(shard_len));
        let mut stripe = Vec::with_capacity(total_len);
        for shard in shards.iter().take(k) {
            let take = total_len.saturating_sub(stripe.len()).min(shard.len());
            stripe.extend_from_slice(&shard[..take]);
        }
        Ok(Bytes::from(stripe))
    }

    fn try_direct_systematic(
        &self,
        ptr: &ExtentPtr,
        record: &SlabStripeRecord,
        base_raw: Option<&[u8]>,
        failed_shards: &mut Vec<usize>,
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
            let Some(disk_off) = record.shard_disk_offsets[first_shard] else {
                failed_shards.push(first_shard);
                return Err(Error::OutcomeUnknown(
                    "systematic shard missed write quorum".into(),
                ));
            };
            let replica = ReplicaId(record.location.shards[first_shard].replica_id);
            if record.header.profile != SlabErasureProfile::Single
                && !self.is_replica_available(replica)
            {
                failed_shards.push(first_shard);
                return Err(Error::OutcomeUnknown(
                    "systematic shard peer marked unhealthy".into(),
                ));
            }
            let slice = match self.transport.read_shard_range(
                replica,
                ptr.slab_id,
                first_shard as u8,
                disk_off + local_off,
                ptr.stored_len as usize,
            ) {
                Ok(buf) if buf.len() == ptr.stored_len as usize => buf,
                Ok(_) => {
                    failed_shards.push(first_shard);
                    return Err(Error::Corruption(
                        "short systematic shard slice read".into(),
                    ));
                }
                Err(err) => {
                    failed_shards.push(first_shard);
                    return Err(err);
                }
            };
            stored.extend_from_slice(&slice);
        } else {
            let mut jobs = Vec::with_capacity(last_shard - first_shard + 1);
            let mut unavailable = false;
            for s in first_shard..=last_shard {
                let shard_begin = (s as u32) * shard_len;
                let local_start = rel_start.saturating_sub(shard_begin);
                let local_end = (rel_end - shard_begin).min(shard_len);
                let Some(disk_off) = record.shard_disk_offsets[s] else {
                    failed_shards.push(s);
                    unavailable = true;
                    continue;
                };
                let replica = ReplicaId(record.location.shards[s].replica_id);
                if record.header.profile != SlabErasureProfile::Single
                    && !self.is_replica_available(replica)
                {
                    failed_shards.push(s);
                    unavailable = true;
                    continue;
                }
                let transport = Arc::clone(&self.transport);
                let slab_id = ptr.slab_id;
                let expect_len = (local_end - local_start) as usize;
                jobs.push((
                    s,
                    replica,
                    slab_id,
                    disk_off + u64::from(local_start),
                    expect_len,
                    transport,
                ));
            }
            if unavailable {
                return Err(Error::OutcomeUnknown(
                    "systematic shard unavailable or missed write quorum".into(),
                ));
            }
            let pieces =
                global_fanout_pool().map(jobs, |(s, replica, slab_id, off, len, transport)| {
                    let res = transport.read_shard_range(replica, slab_id, s as u8, off, len);
                    (s, len, res)
                })?;
            let mut first_err: Option<Error> = None;
            for (s, expect_len, res) in pieces {
                match res {
                    Ok(piece) if piece.len() == expect_len => stored.extend_from_slice(&piece),
                    Ok(_) => {
                        failed_shards.push(s);
                        if first_err.is_none() {
                            first_err = Some(Error::Corruption(
                                "short systematic shard slice read".into(),
                            ));
                        }
                    }
                    Err(err) => {
                        failed_shards.push(s);
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                return Err(err);
            }
        }

        match decode_chunk_bytes(ptr.codec, &stored, ptr.raw_len, base_raw)
            .and_then(|pt| verify_plaintext(ptr.content_id, &pt).map(|()| pt))
        {
            Ok(plaintext) => Ok(plaintext),
            Err(err) => {
                if first_shard == last_shard {
                    failed_shards.push(first_shard);
                }
                Err(err)
            }
        }
    }
}
