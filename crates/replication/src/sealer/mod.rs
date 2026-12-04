//! Tier 2 immutable segment sealer: streams 1..=64 MiB segments in 64 KiB stripes
//! through `crates/erasure` (`RS` and `LRC`), pushes BLAKE3-verified shards in parallel
//! to failure-domain-disjoint [`ShardStore`] targets, commits the [`StripeManifest`]
//! atomically into Tier 1 metadata, and marks `hot_local_released = true`.
#![forbid(unsafe_code)]

mod codec;
mod pipeline;
mod policy;
#[cfg(test)]
mod tests;

pub(crate) use codec::{Codec, TempDirGuard, random_nonce_u64};
pub use policy::AutoSealDecision;

use super::ManifestStore;
use arc_swap::ArcSwap;
use codec::{ensure_dir, hash_file_blake3};
use contracts::replication::{
    ErasurePolicy, ErasureScheme, MAX_SEGMENT_BYTES, ReplicaGroupId, ReplicaId, SegmentId,
    ShardStore, StripeManifest,
};
use model::{Error, Result, STRIPE_CHUNK_BYTES};
use pipeline::{
    StripeGeometry, build_and_commit_manifest, encode_parity_stripes, plan_and_resolve_targets,
    push_shards_parallel,
};
use placement::{PlacementPolicy, replication::ReplicaTarget};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::Store;

/// Parameters controlling one Tier 2 segment sealing operation.
pub struct SealRequest<'a> {
    pub group: ReplicaGroupId,
    pub segment: SegmentId,
    pub scheme: ErasureScheme,
    pub targets: &'a [ReplicaTarget],
    pub exclude_replicas: &'a BTreeSet<ReplicaId>,
    pub stores: &'a BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    pub manifests: &'a dyn ManifestStore,
}

/// Erasure encoder and publisher for immutable Tier 2 segments (`1..=64 MiB`).
pub struct SegmentSealer {
    store: Arc<Store>,
    scratch_root: PathBuf,
    placement_policy: Arc<ArcSwap<PlacementPolicy>>,
}

impl SegmentSealer {
    /// Create a sealer using `scratch_root/.seal-tmp/` for transient streaming parity files.
    pub fn new(store: Arc<Store>, scratch_root: PathBuf) -> Result<Self> {
        let tmp_root = scratch_root.join(".seal-tmp");
        ensure_dir(&tmp_root)?;
        Ok(Self {
            store,
            scratch_root: tmp_root,
            placement_policy: Arc::new(ArcSwap::from_pointee(PlacementPolicy::default())),
        })
    }

    /// Attach a live shared [`PlacementPolicy`] slot refreshed from Controller policy updates.
    pub fn with_placement_policy(mut self, policy: Arc<ArcSwap<PlacementPolicy>>) -> Self {
        self.placement_policy = policy;
        self
    }

    /// Resolve Tier 1 replication factor and Tier 2 erasure scheme under [`ErasurePolicy`]
    /// without manual tuning knobs, enforcing the fail-closed downgrade guard and emitting
    /// canonical CloudEvents on tier upgrades or blocked downgrades.
    pub fn resolve_scheme(
        policy: ErasurePolicy,
        targets: &[ReplicaTarget],
        single_node_disk_ec: bool,
        current_tier2_floor: Option<ErasureScheme>,
    ) -> Result<AutoSealDecision> {
        policy::resolve_auto_seal_scheme(policy, targets, single_node_disk_ec, current_tier2_floor)
    }

    /// Seal an immutable segment file on disk without loading the full segment into RAM.
    pub fn seal_file(
        &self,
        source_path: &Path,
        request: SealRequest<'_>,
    ) -> Result<StripeManifest> {
        let policy = self.placement_policy.load_full();
        self.seal_file_with_policy(source_path, request, policy.as_ref())
    }

    /// Seal an immutable segment file on disk under an explicit [`PlacementPolicy`].
    pub fn seal_file_with_policy(
        &self,
        source_path: &Path,
        request: SealRequest<'_>,
        policy: &PlacementPolicy,
    ) -> Result<StripeManifest> {
        let meta = fs::metadata(source_path)?;
        if !meta.is_file() {
            return Err(Error::InvalidArgument(
                "Tier 2 seal source must be a regular file".into(),
            ));
        }
        let segment_bytes = meta.len();
        self.seal_file_with_len(source_path, segment_bytes, request, policy)
    }

    /// Seal an immutable byte slice (`1..=MAX_SEGMENT_BYTES`).
    pub fn seal_bytes(&self, data: &[u8], request: SealRequest<'_>) -> Result<StripeManifest> {
        let mut cursor = std::io::Cursor::new(data);
        self.seal_reader(&mut cursor, request)
    }

    /// Seal an immutable segment read from a streaming `Read` source (`1..=MAX_SEGMENT_BYTES`).
    pub fn seal_reader(
        &self,
        reader: &mut dyn Read,
        request: SealRequest<'_>,
    ) -> Result<StripeManifest> {
        request.group.validate()?;
        request.segment.validate()?;
        request.scheme.validate()?;

        let work = TempDirGuard::create(&self.scratch_root, request.segment)?;
        let spool_path = work.path().join("source.seg");
        let segment_bytes = self.spool_reader_to_file(reader, &spool_path)?;
        let policy = self.placement_policy.load_full();
        self.seal_file_with_len(&spool_path, segment_bytes, request, policy.as_ref())
    }

    fn spool_reader_to_file(&self, reader: &mut dyn Read, spool_path: &Path) -> Result<u64> {
        let _mem = self.store.reserve_memory(STRIPE_CHUNK_BYTES)?;
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(spool_path)?;
        let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .filter(|&len| len <= MAX_SEGMENT_BYTES)
                .ok_or(Error::InvalidArgument(
                    "Tier 2 segment exceeds MAX_SEGMENT_BYTES".into(),
                ))?;
            out.write_all(&buf[..n])?;
        }
        if total == 0 {
            return Err(Error::InvalidArgument(
                "Tier 2 segment must contain at least 1 byte".into(),
            ));
        }
        out.flush()?;
        Ok(total)
    }

    fn seal_file_with_len(
        &self,
        source_path: &Path,
        segment_bytes: u64,
        request: SealRequest<'_>,
        policy: &PlacementPolicy,
    ) -> Result<StripeManifest> {
        request.group.validate()?;
        request.segment.validate()?;
        request.scheme.validate()?;
        let shard_bytes = request.scheme.shard_bytes_for(segment_bytes)?;
        let geometry = StripeGeometry {
            source_path,
            segment_bytes,
            shard_bytes,
        };

        // Plan failure-domain-disjoint placements BEFORE encoding so missing targets fail fast.
        let (plan, target_stores) = plan_and_resolve_targets(&request, shard_bytes, policy)?;

        let work = TempDirGuard::create(&self.scratch_root, request.segment)?;
        let codec = Codec::from_scheme(request.scheme)?;

        // Pass 1a: compute whole-segment BLAKE3 sequentially in 64 KiB leased chunks.
        let segment_digest = hash_file_blake3(source_path, segment_bytes, &self.store)?;

        // Pass 1b: stream 64 KiB stripe chunks through `crates/erasure`.
        let encoded =
            encode_parity_stripes(&self.store, &codec, request.scheme, &geometry, work.path())?;

        // Pass 2: parallel BLAKE3-verified `PutShard` fan-out across all `total_shards` targets.
        push_shards_parallel(&request, &plan, &target_stores, &geometry, &encoded)?;

        // Remove temp parity files as soon as all shards are durably pushed.
        drop(work);

        // Pass 3: atomically commit `StripeManifest` into Tier 1 metadata and mark hot copy releasable.
        build_and_commit_manifest(
            &request,
            plan,
            &geometry,
            segment_digest,
            &encoded.shard_hashes,
        )
    }
}
