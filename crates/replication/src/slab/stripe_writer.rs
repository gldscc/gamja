//! Stage D (part 2): 1-Pass `RS`/`LRC` stripe encoder with cached Galois matrices and
//! straggler-tolerant `q = k + f` parallel 1-RPC shard writer (`Arc<SlabLocation>` + `Arc<SlabStripeRecord>`).
#![forbid(unsafe_code)]

use super::{
    format::{SlabErasureProfile, SlabSegmentHeader, SlabStripeHeader},
    packer::PackedStripe,
    topology::SlabPlacementPlan,
    transport::SlabShardTransport,
};
use contracts::{
    replication::ReplicaId,
    slab::{SlabId, SlabLocation},
};
use erasure::{LocalReconstructionCode, ReedSolomon};
use model::{Error, Result, exec::global_fanout_pool};
use parking_lot::RwLock;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

/// Directory metadata for one committed stripe inside a `64 MiB` slab segment.
#[derive(Clone, Debug)]
pub struct SlabStripeRecord {
    pub header: SlabStripeHeader,
    pub location: Arc<SlabLocation>,
    /// Exact on-disk byte offset in each shard file (`None` if shard missed straggler quorum).
    pub shard_disk_offsets: Vec<Option<u64>>,
    /// BLAKE3 digest of each full shard slice (`0..total_shards`) for fail-closed verification/repair.
    pub shard_digests: Vec<[u8; 32]>,
}

/// Thread-safe stripe directory mapping `(SlabId, logical_offset)` -> `Arc<SlabStripeRecord>`.
#[derive(Default)]
pub struct SlabDirectory {
    slabs: RwLock<HashMap<SlabId, Vec<Arc<SlabStripeRecord>>>>,
    locations: RwLock<HashMap<SlabId, Arc<SlabLocation>>>,
}

impl SlabDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_stripe(&self, mut record: SlabStripeRecord) {
        let slab_id = record.header.slab_id;
        let shared_loc = {
            let mut locs = self.locations.write();
            Arc::clone(
                locs.entry(slab_id)
                    .or_insert_with(|| Arc::clone(&record.location)),
            )
        };
        record.location = shared_loc;
        let logical_offset = record.header.logical_offset;
        let arc_rec = Arc::new(record);
        let mut slabs = self.slabs.write();
        let vec = slabs.entry(slab_id).or_default();
        if vec
            .last()
            .is_none_or(|last| last.header.logical_offset < logical_offset)
        {
            vec.push(arc_rec);
        } else {
            let pos = vec.partition_point(|s| s.header.logical_offset < logical_offset);
            if vec
                .get(pos)
                .is_some_and(|existing| existing.header.logical_offset == logical_offset)
            {
                vec[pos] = arc_rec;
            } else {
                vec.insert(pos, arc_rec);
            }
        }
    }

    pub fn lookup_stripe(
        &self,
        slab_id: SlabId,
        byte_offset: u32,
    ) -> Result<Arc<SlabStripeRecord>> {
        let guard = self.slabs.read();
        let stripes = guard.get(&slab_id).ok_or(Error::NotFound)?;
        let idx = stripes.partition_point(|s| s.header.logical_offset <= byte_offset);
        if idx == 0 {
            return Err(Error::NotFound);
        }
        let rec = &stripes[idx - 1];
        let end = rec
            .header
            .logical_offset
            .saturating_add(rec.header.padded_stripe_bytes);
        if byte_offset >= end {
            return Err(Error::NotFound);
        }
        Ok(Arc::clone(rec))
    }

    pub fn slab_location(&self, slab_id: SlabId) -> Option<SlabLocation> {
        self.locations
            .read()
            .get(&slab_id)
            .map(|loc| (**loc).clone())
    }

    pub fn slab_location_arc(&self, slab_id: SlabId) -> Option<Arc<SlabLocation>> {
        self.locations.read().get(&slab_id).cloned()
    }

    pub fn remove_slab(&self, slab_id: SlabId) -> Option<Arc<SlabLocation>> {
        self.slabs.write().remove(&slab_id);
        self.locations.write().remove(&slab_id)
    }

    /// Snapshot all active stripe records in deterministic `(SlabId, logical_offset)` order.
    pub(super) fn snapshot_all_stripes(&self) -> Vec<Arc<SlabStripeRecord>> {
        let guard = self.slabs.read();
        let mut slab_ids: Vec<SlabId> = guard.keys().copied().collect();
        slab_ids.sort_unstable();
        let mut out = Vec::new();
        for id in slab_ids {
            if let Some(stripes) = guard.get(&id) {
                out.extend(stripes.iter().cloned());
            }
        }
        out
    }
}

/// Encode `packed.stripe_bytes` with `crates/erasure` (`1x / RS / LRC`), fan out fused 1-RPC
/// shard appends via `global_fanout_pool()`, enforce `q = k + f` quorum, and record the stripe.
pub fn write_packed_stripe(
    packed: PackedStripe,
    plan: &SlabPlacementPlan,
    epoch: u64,
    transport: &Arc<dyn SlabShardTransport>,
    directory: &SlabDirectory,
) -> Result<SlabStripeRecord> {
    let profile = packed.header.profile;
    let k = profile.data_shards();
    let m = profile.parity_shards();
    let total = profile.total_shards();
    let shard_len = packed.header.shard_bytes as usize;

    if plan.targets.len() != total {
        return Err(Error::InvalidArgument(
            "SlabPlacementPlan target count disagrees with erasure profile".into(),
        ));
    }

    let data_slices: Vec<&[u8]> = (0..k)
        .map(|idx| &packed.stripe_bytes[idx * shard_len..(idx + 1) * shard_len])
        .collect();
    let mut parity_bufs: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; shard_len]).collect();
    encode_parity(profile, &data_slices, &mut parity_bufs)?;

    let mut shard_digests = Vec::with_capacity(total);
    for slice in &data_slices {
        shard_digests.push(*blake3::hash(slice).as_bytes());
    }
    for p in &parity_bufs {
        shard_digests.push(*blake3::hash(p).as_bytes());
    }
    let shared_stripe = bytes::Bytes::from(packed.stripe_bytes);
    let mut shard_payloads: Vec<bytes::Bytes> = Vec::with_capacity(total);
    for idx in 0..k {
        shard_payloads.push(shared_stripe.slice(idx * shard_len..(idx + 1) * shard_len));
    }
    for p in parity_bufs {
        shard_payloads.push(bytes::Bytes::from(p));
    }

    let now_ms = model::time::now_ms();
    let mut jobs = Vec::with_capacity(total);
    for (idx, (payload, target)) in shard_payloads
        .into_iter()
        .zip(plan.targets.iter())
        .enumerate()
    {
        let seg_hdr = SlabSegmentHeader {
            version: SlabSegmentHeader::VERSION,
            slab_id: packed.header.slab_id,
            shard_index: idx as u8,
            profile,
            epoch,
            created_at_ms: now_ms,
        }
        .encode()?;
        jobs.push(ShardAppendJob {
            transport: Arc::clone(transport),
            replica: target.replica,
            slab_id: packed.header.slab_id,
            shard_index: idx as u8,
            segment_header: seg_hdr,
            payload,
        });
    }

    let outcomes = global_fanout_pool().map(jobs, run_shard_append)?;
    let mut acks = 0usize;
    let mut offsets = Vec::with_capacity(total);
    let mut last_err = None;
    for res in outcomes {
        match res {
            Ok(off) => {
                acks += 1;
                offsets.push(Some(off));
            }
            Err(err) => {
                last_err = Some(err);
                offsets.push(None);
            }
        }
    }

    if acks < plan.write_quorum {
        return Err(last_err.unwrap_or_else(|| {
            Error::OutcomeUnknown(
                format!(
                    "slab stripe write quorum unmet ({acks}/{} required)",
                    plan.write_quorum
                )
                .into(),
            )
        }));
    }

    let record = SlabStripeRecord {
        header: packed.header,
        location: Arc::clone(&plan.location),
        shard_disk_offsets: offsets,
        shard_digests,
    };
    directory.record_stripe(record.clone());
    Ok(record)
}

struct ShardAppendJob {
    transport: Arc<dyn SlabShardTransport>,
    replica: ReplicaId,
    slab_id: SlabId,
    shard_index: u8,
    segment_header: Vec<u8>,
    payload: bytes::Bytes,
}

fn run_shard_append(job: ShardAppendJob) -> Result<u64> {
    job.transport.append_shard_stripe(
        job.replica,
        job.slab_id,
        job.shard_index,
        &job.segment_header,
        &job.payload,
    )
}

static RS_1_1_CODEC: OnceLock<Arc<ReedSolomon>> = OnceLock::new();
static RS_2_1_CODEC: OnceLock<Arc<ReedSolomon>> = OnceLock::new();
static RS_4_2_CODEC: OnceLock<Arc<ReedSolomon>> = OnceLock::new();
static RS_8_2_CODEC: OnceLock<Arc<ReedSolomon>> = OnceLock::new();
static LRC_12_2_2_CODEC: OnceLock<Arc<LocalReconstructionCode>> = OnceLock::new();

pub(super) fn get_rs_codec(data_shards: u8, parity_shards: u8) -> Result<Arc<ReedSolomon>> {
    let slot = match (data_shards, parity_shards) {
        (1, 1) => Some(&RS_1_1_CODEC),
        (2, 1) => Some(&RS_2_1_CODEC),
        (4, 2) => Some(&RS_4_2_CODEC),
        (8, 2) => Some(&RS_8_2_CODEC),
        _ => None,
    };
    if let Some(cell) = slot {
        if let Some(existing) = cell.get() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(ReedSolomon::new(
            usize::from(data_shards),
            usize::from(parity_shards),
        )?);
        let _ = cell.set(Arc::clone(&built));
        return Ok(built);
    }
    Ok(Arc::new(ReedSolomon::new(
        usize::from(data_shards),
        usize::from(parity_shards),
    )?))
}

pub(super) fn get_lrc_codec(
    data_shards: u8,
    local_parities: u8,
    global_parities: u8,
) -> Result<Arc<LocalReconstructionCode>> {
    if (data_shards, local_parities, global_parities) == (12, 2, 2) {
        if let Some(existing) = LRC_12_2_2_CODEC.get() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(LocalReconstructionCode::new(12, 2, 2)?);
        let _ = LRC_12_2_2_CODEC.set(Arc::clone(&built));
        return Ok(built);
    }
    Ok(Arc::new(LocalReconstructionCode::new(
        usize::from(data_shards),
        usize::from(local_parities),
        usize::from(global_parities),
    )?))
}

fn encode_parity(
    profile: SlabErasureProfile,
    data: &[&[u8]],
    parity: &mut [Vec<u8>],
) -> Result<()> {
    match profile {
        SlabErasureProfile::Single => Ok(()),
        SlabErasureProfile::Rs {
            data_shards,
            parity_shards,
        } => {
            let rs = get_rs_codec(data_shards, parity_shards)?;
            rs.encode(data, parity)
        }
        SlabErasureProfile::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } => {
            let lrc = get_lrc_codec(data_shards, local_parities, global_parities)?;
            lrc.encode(data, parity)
        }
    }
}
