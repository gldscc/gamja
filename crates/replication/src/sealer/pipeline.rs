use super::{
    SealRequest, SealStripeRequest,
    codec::{Codec, PaddedShardReader, read_padded_data_slice},
};
use contracts::replication::{
    ErasureScheme, ShardDigest, ShardKey, ShardMeta, ShardPlacement, ShardStore, StripeManifest,
    StripeState,
};
use erasure::ShardHasher;
use model::{ChunkId, Error, Result, STRIPE_CHUNK_BYTES};
use placement::{
    PlacementPolicy,
    replication::{StripePlan, plan_stripe_with_policy},
};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::Store;

pub(super) struct StripeGeometry<'a> {
    pub(super) source_path: &'a Path,
    pub(super) segment_bytes: u64,
    pub(super) shard_bytes: u64,
}

pub(super) struct EncodedStripe {
    pub(super) parity_paths: Vec<PathBuf>,
    pub(super) shard_hashes: Vec<ChunkId>,
}

pub(super) fn plan_stripe_for_request(
    request: &SealStripeRequest<'_>,
    shard_bytes: u64,
    policy: &PlacementPolicy,
) -> Result<StripePlan> {
    let base = &request.request;
    if let Some(cluster_map) = request.cluster_map {
        cluster_map.plan_stripe(
            base.segment,
            base.scheme,
            shard_bytes,
            policy,
            base.exclude_replicas,
        )
    } else {
        plan_stripe_with_policy(
            base.segment,
            base.scheme,
            shard_bytes,
            base.targets,
            base.exclude_replicas,
            policy,
        )
    }
}

pub(super) fn plan_and_resolve_targets(
    request: &SealStripeRequest<'_>,
    shard_bytes: u64,
    policy: &PlacementPolicy,
) -> Result<(StripePlan, Vec<Arc<dyn ShardStore>>)> {
    let base = &request.request;
    let total_shards = base.scheme.total_shards();
    let plan = plan_stripe_for_request(request, shard_bytes, policy)?;
    let mut target_stores = Vec::with_capacity(total_shards);
    for planned in &plan.placements {
        let store = base
            .stores
            .get(&planned.target.replica)
            .cloned()
            .ok_or_else(|| {
                Error::ResourceExhausted(
                    format!(
                        "missing ShardStore client for planned replica {}",
                        planned.target.replica
                    )
                    .into(),
                )
            })?;
        target_stores.push(store);
    }
    Ok((plan, target_stores))
}

/// Pass 1b: stream 64 KiB stripe chunks through `crates/erasure`, computing per-shard
/// BLAKE3 digests and writing parity temp files while reading data directly from source.
pub(super) fn encode_parity_stripes(
    store: &Store,
    codec: &Codec,
    scheme: ErasureScheme,
    geometry: &StripeGeometry<'_>,
    work_dir: &Path,
) -> Result<EncodedStripe> {
    let data_shards = scheme.data_shards();
    let parity_shards = scheme.parity_shards();
    let total_shards = data_shards + parity_shards;
    let stripe_mem = store.reserve_memory(total_shards * STRIPE_CHUNK_BYTES)?;
    let mut data_bufs: Vec<Vec<u8>> = (0..data_shards)
        .map(|_| vec![0u8; STRIPE_CHUNK_BYTES])
        .collect();
    let mut parity_bufs: Vec<Vec<u8>> = (0..parity_shards)
        .map(|_| vec![0u8; STRIPE_CHUNK_BYTES])
        .collect();
    let mut hasher = ShardHasher::new(total_shards)?;

    let mut parity_paths = Vec::with_capacity(parity_shards);
    let mut parity_files = Vec::with_capacity(parity_shards);
    for p in 0..parity_shards {
        let path = work_dir.join(format!("parity-{p:02x}.tmp"));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?;
        parity_paths.push(path);
        parity_files.push(file);
    }

    let mut source = File::open(geometry.source_path)?;
    let mut chunk_off = 0u64;
    while chunk_off < geometry.shard_bytes {
        let chunk_len = (geometry.shard_bytes - chunk_off).min(STRIPE_CHUNK_BYTES as u64) as usize;
        for (shard_idx, buf) in data_bufs.iter_mut().enumerate() {
            let slice = &mut buf[..chunk_len];
            read_padded_data_slice(
                &mut source,
                geometry.segment_bytes,
                geometry.shard_bytes,
                shard_idx,
                chunk_off,
                slice,
            )?;
        }

        let data_slices: Vec<&[u8]> = data_bufs.iter().map(|b| &b[..chunk_len]).collect();
        let mut parity_slices: Vec<&mut [u8]> = parity_bufs
            .iter_mut()
            .map(|b| &mut b[..chunk_len])
            .collect();
        codec.encode(&data_slices, &mut parity_slices)?;
        hasher.update_data_and_parity(&data_slices, &parity_slices)?;

        for (file, slice) in parity_files.iter_mut().zip(parity_slices.iter()) {
            file.write_all(slice)?;
        }
        chunk_off += chunk_len as u64;
    }
    for file in &mut parity_files {
        file.flush()?;
    }
    drop(parity_files);
    drop(data_bufs);
    drop(parity_bufs);
    drop(stripe_mem);

    Ok(EncodedStripe {
        parity_paths,
        shard_hashes: hasher.finalize(),
    })
}

struct ShardPushJob {
    idx: usize,
    meta: ShardMeta,
    target_store: Arc<dyn ShardStore>,
    parity_path: Option<PathBuf>,
    source_path: Arc<PathBuf>,
    segment_bytes: u64,
    shard_bytes: u64,
}

fn run_shard_push_job(job: ShardPushJob) -> Result<()> {
    if let Some(p_path) = job.parity_path {
        let mut file = File::open(p_path)?;
        job.target_store.put_shard(job.meta, &mut file)
    } else {
        let file = File::open(job.source_path.as_ref())?;
        let mut slice_reader =
            PaddedShardReader::new(file, job.segment_bytes, job.shard_bytes, job.idx)?;
        job.target_store.put_shard(job.meta, &mut slice_reader)
    }
}

/// Pass 2: parallel BLAKE3-verified `PutShard` fan-out across all `total_shards` targets.
pub(super) fn push_shards_parallel(
    request: &SealRequest<'_>,
    plan: &StripePlan,
    target_stores: &[Arc<dyn ShardStore>],
    geometry: &StripeGeometry<'_>,
    encoded: &EncodedStripe,
) -> Result<()> {
    let k = request.scheme.data_shards();
    let total_shards = request.scheme.total_shards();
    let source_path = Arc::new(geometry.source_path.to_path_buf());
    let segment_bytes = geometry.segment_bytes;
    let shard_bytes = geometry.shard_bytes;
    let mut jobs = Vec::with_capacity(total_shards);
    for (idx, (planned, target_store)) in
        plan.placements.iter().zip(target_stores.iter()).enumerate()
    {
        let meta = ShardMeta {
            key: ShardKey {
                segment: request.segment,
                shard_index: planned.shard_index,
            },
            len: shard_bytes,
            digest: ShardDigest(encoded.shard_hashes[idx]),
            manifest_epoch: 1,
        };
        jobs.push(ShardPushJob {
            idx,
            meta,
            target_store: Arc::clone(target_store),
            parity_path: (idx >= k).then(|| encoded.parity_paths[idx - k].clone()),
            source_path: Arc::clone(&source_path),
            segment_bytes,
            shard_bytes,
        });
    }

    let push_results = model::exec::global_fanout_pool().map(jobs, run_shard_push_job)?;
    for result in push_results {
        result?;
    }
    Ok(())
}

/// Pass 3: atomically commit `StripeManifest` into Tier 1 metadata and mark hot copy releasable.
pub(super) fn build_and_commit_manifest(
    request: &SealRequest<'_>,
    plan: StripePlan,
    geometry: &StripeGeometry<'_>,
    segment_digest: ShardDigest,
    shard_hashes: &[ChunkId],
) -> Result<StripeManifest> {
    let placements = plan
        .placements
        .into_iter()
        .enumerate()
        .map(|(idx, planned)| ShardPlacement {
            shard_index: planned.shard_index,
            replica: planned.target.replica,
            node: planned.target.node,
            digest: ShardDigest(shard_hashes[idx]),
        })
        .collect();

    let manifest = StripeManifest {
        version: StripeManifest::VERSION,
        segment: request.segment,
        group: request.group,
        manifest_epoch: 1,
        scheme: request.scheme,
        segment_bytes: geometry.segment_bytes,
        shard_bytes: geometry.shard_bytes,
        segment_digest,
        shards: placements,
        state: StripeState::Sealed,
        hot_local_released: true,
    };
    manifest.validate()?;
    request.manifests.commit_manifest(&manifest, None)?;
    Ok(manifest)
}
