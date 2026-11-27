//! Tier 2 immutable segment sealer: streams 1..=64 MiB segments in 64 KiB stripes
//! through `crates/erasure` (`RS` and `LRC`), pushes BLAKE3-verified shards in parallel
//! to failure-domain-disjoint [`ShardStore`] targets, commits the [`StripeManifest`]
//! atomically into Tier 1 metadata, and marks `hot_local_released = true`.
#![forbid(unsafe_code)]

use super::ManifestStore;
use contracts::{
    events::{CloudEvent, EventSeverity},
    replication::{
        AutoSchemeResolution, ErasurePolicy, ErasureScheme, MAX_SEGMENT_BYTES, ReplicaGroupId,
        ReplicaId, STRIPE_CHUNK_BYTES, SegmentId, ShardDigest, ShardKey, ShardMeta, ShardPlacement,
        ShardStore, StripeManifest, StripeState, resolve_auto_erasure_scheme,
    },
};
use erasure::{LocalReconstructionCode, ReedSolomon, ShardHasher};
use model::{ChunkId, Error, Result};
use placement::replication::{ReplicaTarget, plan_erasure_stripe};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
use volume::Store;

static SEAL_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Result of resolving [`ErasurePolicy`] against current cluster targets, including any emitted
/// CloudEvents for scheme upgrades or fail-closed downgrade guard blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoSealDecision {
    pub resolution: AutoSchemeResolution,
    pub events: Vec<CloudEvent>,
}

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
}

impl SegmentSealer {
    /// Create a sealer using `scratch_root/.seal-tmp/` for transient streaming parity files.
    pub fn new(store: Arc<Store>, scratch_root: PathBuf) -> Result<Self> {
        let tmp_root = scratch_root.join(".seal-tmp");
        ensure_dir(&tmp_root)?;
        Ok(Self {
            store,
            scratch_root: tmp_root,
        })
    }

    /// Resolve Tier 1 replication factor and Tier 2 erasure scheme under [`ErasurePolicy`]
    /// without manual tuning knobs, enforcing the fail-closed downgrade guard and emitting
    /// canonical CloudEvents on tier upgrades or blocked downgrades.
    pub fn resolve_scheme(
        policy: ErasurePolicy,
        targets: &[ReplicaTarget],
        single_node_disk_ec: bool,
        current_tier2_floor: Option<ErasureScheme>,
    ) -> AutoSealDecision {
        let healthy_targets: Vec<&ReplicaTarget> = targets
            .iter()
            .filter(|t| !t.unhealthy && !t.draining)
            .collect();
        let healthy_nodes = healthy_targets
            .iter()
            .map(|t| t.node.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        let single_node_backing_devices = if healthy_nodes == 1 && single_node_disk_ec {
            healthy_targets
                .iter()
                .flat_map(|t| t.backing_devices.iter().map(String::as_str))
                .collect::<BTreeSet<_>>()
                .len()
        } else {
            0
        };

        let resolution = resolve_auto_erasure_scheme(
            policy,
            healthy_nodes,
            single_node_backing_devices,
            single_node_disk_ec,
            current_tier2_floor,
        );

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let mut events = Vec::new();
        if let Some(reason) = &resolution.upgrade_blocked_reason {
            let seq = SEAL_EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
            events.push(CloudEvent::new(
                format!("sealer-{now_ms}-{seq}"),
                "gamja-pool/sealer",
                "placement.scheme_upgrade_blocked",
                now_ms,
                "tier2-erasure-policy",
                EventSeverity::Warning,
                serde_json::json!({
                    "healthy_nodes": healthy_nodes,
                    "single_node_backing_devices": single_node_backing_devices,
                    "single_node_disk_ec": single_node_disk_ec,
                    "current_tier2_floor": current_tier2_floor,
                    "reason": reason,
                    "next_upgrade_hint": resolution.next_upgrade_hint,
                }),
            ));
        } else if let Some(new_scheme) = resolution.tier2_scheme
            && Some(new_scheme) != current_tier2_floor
        {
            let seq = SEAL_EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
            events.push(CloudEvent::new(
                format!("sealer-{now_ms}-{seq}"),
                "gamja-pool/sealer",
                "placement.scheme_upgraded",
                now_ms,
                "tier2-erasure-policy",
                EventSeverity::Info,
                serde_json::json!({
                    "healthy_nodes": healthy_nodes,
                    "single_node_backing_devices": single_node_backing_devices,
                    "single_node_disk_ec": resolution.single_node_disk_ec,
                    "previous_floor": current_tier2_floor,
                    "new_scheme": new_scheme,
                    "tier1_replicas": resolution.tier1_replicas,
                    "next_upgrade_hint": resolution.next_upgrade_hint,
                }),
            ));
        }

        AutoSealDecision { resolution, events }
    }

    /// Seal an immutable segment file on disk without loading the full segment into RAM.
    pub fn seal_file(
        &self,
        source_path: &Path,
        request: SealRequest<'_>,
    ) -> Result<StripeManifest> {
        let meta = fs::metadata(source_path)?;
        if !meta.is_file() {
            return Err(Error::InvalidArgument(
                "Tier 2 seal source must be a regular file",
            ));
        }
        let segment_bytes = meta.len();
        self.seal_file_with_len(source_path, segment_bytes, request)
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
        let segment_bytes = {
            let _mem = self.store.reserve_memory(STRIPE_CHUNK_BYTES)?;
            let mut out = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&spool_path)?;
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
                        "Tier 2 segment exceeds MAX_SEGMENT_BYTES",
                    ))?;
                out.write_all(&buf[..n])?;
            }
            if total == 0 {
                return Err(Error::InvalidArgument(
                    "Tier 2 segment must contain at least 1 byte",
                ));
            }
            out.flush()?;
            total
        };
        self.seal_file_with_len(&spool_path, segment_bytes, request)
    }

    fn seal_file_with_len(
        &self,
        source_path: &Path,
        segment_bytes: u64,
        request: SealRequest<'_>,
    ) -> Result<StripeManifest> {
        request.group.validate()?;
        request.segment.validate()?;
        request.scheme.validate()?;
        let shard_bytes = request.scheme.shard_bytes_for(segment_bytes)?;
        let k = request.scheme.data_shards();
        let m = request.scheme.parity_shards();
        let total_shards = request.scheme.total_shards();

        // Plan failure-domain-disjoint placements BEFORE encoding so missing targets fail fast.
        let plan = plan_erasure_stripe(
            request.segment,
            request.scheme,
            shard_bytes,
            request.targets,
            request.exclude_replicas,
        )?;
        let mut target_stores = Vec::with_capacity(total_shards);
        for planned in &plan.placements {
            let store = request
                .stores
                .get(&planned.target.replica)
                .cloned()
                .ok_or_else(|| {
                    Error::ResourceExhausted(format!(
                        "missing ShardStore client for planned replica {}",
                        planned.target.replica
                    ))
                })?;
            target_stores.push(store);
        }

        let work = TempDirGuard::create(&self.scratch_root, request.segment)?;
        let codec = Codec::from_scheme(request.scheme)?;

        // Pass 1a: compute whole-segment BLAKE3 sequentially in 64 KiB leased chunks.
        let segment_digest = hash_file_blake3(source_path, segment_bytes, &self.store)?;

        // Pass 1b: stream 64 KiB stripe chunks through `crates/erasure`, computing per-shard
        // BLAKE3 digests and writing parity temp files while reading data directly from source.
        let stripe_mem = self
            .store
            .reserve_memory(total_shards * STRIPE_CHUNK_BYTES)?;
        let mut data_bufs: Vec<Vec<u8>> = (0..k).map(|_| vec![0u8; STRIPE_CHUNK_BYTES]).collect();
        let mut parity_bufs: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; STRIPE_CHUNK_BYTES]).collect();
        let mut hasher = ShardHasher::new(total_shards)?;

        let mut parity_paths = Vec::with_capacity(m);
        let mut parity_files = Vec::with_capacity(m);
        for p in 0..m {
            let path = work.path().join(format!("parity-{p:02x}.tmp"));
            let file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?;
            parity_paths.push(path);
            parity_files.push(file);
        }

        let mut source = File::open(source_path)?;
        let mut chunk_off = 0u64;
        while chunk_off < shard_bytes {
            let chunk_len = (shard_bytes - chunk_off).min(STRIPE_CHUNK_BYTES as u64) as usize;
            for (shard_idx, buf) in data_bufs.iter_mut().enumerate() {
                let slice = &mut buf[..chunk_len];
                read_padded_data_slice(
                    &mut source,
                    segment_bytes,
                    shard_bytes,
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

        let shard_hashes = hasher.finalize();

        // Pass 2: parallel BLAKE3-verified `PutShard` fan-out across all `total_shards` targets.
        let push_results: Vec<Result<()>> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(total_shards);
            for (idx, (planned, target_store)) in
                plan.placements.iter().zip(target_stores.iter()).enumerate()
            {
                let meta = ShardMeta {
                    key: ShardKey {
                        segment: request.segment,
                        shard_index: planned.shard_index,
                    },
                    len: shard_bytes,
                    digest: ShardDigest(shard_hashes[idx]),
                    manifest_epoch: 1,
                };
                let target_store = target_store.clone();
                let parity_path = (idx >= k).then(|| parity_paths[idx - k].clone());
                let src_path = source_path;
                handles.push(scope.spawn(move || -> Result<()> {
                    if let Some(p_path) = parity_path {
                        let mut file = File::open(p_path)?;
                        target_store.put_shard(meta, &mut file)
                    } else {
                        let file = File::open(src_path)?;
                        let mut slice_reader =
                            PaddedShardReader::new(file, segment_bytes, shard_bytes, idx)?;
                        target_store.put_shard(meta, &mut slice_reader)
                    }
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().map_err(|_| {
                        Error::OutcomeUnknown("Tier 2 shard push worker panicked".into())
                    })?
                })
                .collect()
        });

        for result in push_results {
            result?;
        }

        // Remove temp parity files as soon as all shards are durably pushed.
        drop(work);

        // Pass 3: atomically commit `StripeManifest` into Tier 1 metadata and mark hot copy releasable.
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
            segment_bytes,
            shard_bytes,
            segment_digest,
            shards: placements,
            state: StripeState::Sealed,
            hot_local_released: true,
        };
        manifest.validate()?;
        request.manifests.commit_manifest(&manifest, None)?;
        Ok(manifest)
    }
}

pub(crate) enum Codec {
    Rs(ReedSolomon),
    Lrc(LocalReconstructionCode),
}

impl Codec {
    pub(crate) fn from_scheme(scheme: ErasureScheme) -> Result<Self> {
        scheme.validate()?;
        match scheme {
            ErasureScheme::Rs {
                data_shards,
                parity_shards,
            } => Ok(Self::Rs(ReedSolomon::new(
                usize::from(data_shards),
                usize::from(parity_shards),
            )?)),
            ErasureScheme::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => Ok(Self::Lrc(LocalReconstructionCode::new(
                usize::from(data_shards),
                usize::from(local_parities),
                usize::from(global_parities),
            )?)),
        }
    }

    pub(crate) fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
    ) -> Result<()> {
        match self {
            Self::Rs(rs) => rs.encode(data, parity),
            Self::Lrc(lrc) => lrc.encode(data, parity),
        }
    }
}

struct PaddedShardReader {
    file: File,
    remaining_file: u64,
    remaining_pad: u64,
}

impl PaddedShardReader {
    fn new(mut file: File, segment_bytes: u64, shard_bytes: u64, shard_idx: usize) -> Result<Self> {
        let start = (shard_idx as u64).saturating_mul(shard_bytes);
        let available = segment_bytes.saturating_sub(start).min(shard_bytes);
        if available > 0 {
            file.seek(SeekFrom::Start(start))?;
        }
        Ok(Self {
            file,
            remaining_file: available,
            remaining_pad: shard_bytes - available,
        })
    }
}

impl Read for PaddedShardReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining_file > 0 {
            let limit = self.remaining_file.min(buf.len() as u64) as usize;
            let n = self.file.read(&mut buf[..limit])?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "source segment shrank during Tier 2 seal",
                ));
            }
            self.remaining_file -= n as u64;
            return Ok(n);
        }
        if self.remaining_pad > 0 {
            let n = self.remaining_pad.min(buf.len() as u64) as usize;
            buf[..n].fill(0);
            self.remaining_pad -= n as u64;
            return Ok(n);
        }
        Ok(0)
    }
}

fn read_padded_data_slice(
    file: &mut File,
    segment_bytes: u64,
    shard_bytes: u64,
    shard_idx: usize,
    chunk_off: u64,
    dst: &mut [u8],
) -> Result<()> {
    let abs_start = (shard_idx as u64)
        .saturating_mul(shard_bytes)
        .saturating_add(chunk_off);
    let available = segment_bytes
        .saturating_sub(abs_start)
        .min(dst.len() as u64) as usize;
    if available > 0 {
        file.seek(SeekFrom::Start(abs_start))?;
        file.read_exact(&mut dst[..available])?;
    }
    if available < dst.len() {
        dst[available..].fill(0);
    }
    Ok(())
}

fn hash_file_blake3(path: &Path, expected_len: u64, store: &Store) -> Result<ShardDigest> {
    let _mem = store.reserve_memory(STRIPE_CHUNK_BYTES)?;
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
    let mut hasher = blake3::Hasher::new();
    let mut remaining = expected_len;
    while remaining > 0 {
        let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
        file.read_exact(&mut buf[..to_read])?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(ShardDigest(ChunkId(*hasher.finalize().as_bytes())))
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(root: &Path, segment: SegmentId) -> Result<Self> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = root.join(format!(
            "{}-{:016x}",
            segment.to_hex(),
            u64::from_be_bytes(nonce)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn ensure_dir(dir: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use placement::{MediaClass, TierRole, default_primary_affinity};

    fn make_node_target(id: u8, node: &str, devices: &[&str]) -> ReplicaTarget {
        let mut rep = [0u8; 16];
        rep[15] = id;
        ReplicaTarget {
            replica: ReplicaId(rep),
            pool: format!("{id:032x}"),
            node: node.to_owned(),
            zone: None,
            rack: Some(format!("rack-{}", id % 3)),
            backing_devices: devices.iter().map(|d| (*d).to_owned()).collect(),
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: TierRole::Hot,
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        }
    }

    fn make_nodes(count: usize) -> Vec<ReplicaTarget> {
        (1..=count)
            .map(|i| make_node_target(i as u8, &format!("node-{i:02}"), &[&format!("nvme-{i:02}")]))
            .collect()
    }

    #[test]
    fn auto_policy_scales_tier1_and_tier2_across_cluster_sizes() {
        for nodes in [1usize, 2] {
            let targets = make_nodes(nodes);
            let decision =
                SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &targets, false, None);
            assert_eq!(decision.resolution.tier1_replicas, nodes);
            assert_eq!(decision.resolution.tier2_scheme, None);
            assert!(!decision.resolution.single_node_disk_ec);
            assert!(decision.resolution.upgrade_blocked_reason.is_none());
            assert!(decision.events.is_empty());
        }

        for (nodes, expected_scheme) in [
            (3usize, ErasureScheme::RS_2_1),
            (5, ErasureScheme::RS_2_1),
            (6, ErasureScheme::RS_4_2),
            (9, ErasureScheme::RS_4_2),
            (10, ErasureScheme::RS_8_2),
            (15, ErasureScheme::RS_8_2),
            (16, ErasureScheme::LRC_12_2_2),
            (20, ErasureScheme::LRC_12_2_2),
        ] {
            let targets = make_nodes(nodes);
            let decision =
                SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &targets, false, None);
            assert_eq!(decision.resolution.tier1_replicas, 3);
            assert_eq!(decision.resolution.tier2_scheme, Some(expected_scheme));
            assert!(decision.resolution.upgrade_blocked_reason.is_none());
            assert_eq!(decision.events.len(), 1);
            assert_eq!(decision.events[0].event_type, "placement.scheme_upgraded");
            assert_eq!(decision.events[0].severity, EventSeverity::Info);
            assert!(decision.events[0].validate().is_ok());
        }

        // Same scheme as floor emits no redundant upgrade event.
        let targets6 = make_nodes(6);
        let steady = SegmentSealer::resolve_scheme(
            ErasurePolicy::Auto,
            &targets6,
            false,
            Some(ErasureScheme::RS_4_2),
        );
        assert_eq!(steady.resolution.tier2_scheme, Some(ErasureScheme::RS_4_2));
        assert!(steady.events.is_empty());

        // Upgrade from RS(4,2) -> RS(8,2) -> LRC(12,2,2) emits upgrade event.
        let targets10 = make_nodes(10);
        let up_8_2 = SegmentSealer::resolve_scheme(
            ErasurePolicy::Auto,
            &targets10,
            false,
            Some(ErasureScheme::RS_4_2),
        );
        assert_eq!(up_8_2.resolution.tier2_scheme, Some(ErasureScheme::RS_8_2));
        assert_eq!(up_8_2.events.len(), 1);
        assert_eq!(up_8_2.events[0].event_type, "placement.scheme_upgraded");
    }

    #[test]
    fn auto_policy_handles_single_node_disk_ec_and_fail_closed_downgrade_guard() {
        // Single node with 3 disks (< 4) -> None.
        let one_node_3disks = vec![make_node_target(1, "node-01", &["d0", "d1", "d2"])];
        let d3 = SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &one_node_3disks, true, None);
        assert_eq!(d3.resolution.tier2_scheme, None);
        assert!(!d3.resolution.single_node_disk_ec);

        // Single node with 4 disks (across targets on same node) -> RS(2,1) with single_node_disk_ec.
        let one_node_4disks = vec![
            make_node_target(1, "node-01", &["d0", "d1"]),
            make_node_target(2, "node-01", &["d2", "d3"]),
        ];
        let d4 = SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &one_node_4disks, true, None);
        assert_eq!(d4.resolution.tier1_replicas, 1);
        assert_eq!(d4.resolution.tier2_scheme, Some(ErasureScheme::RS_2_1));
        assert!(d4.resolution.single_node_disk_ec);
        assert_eq!(d4.events.len(), 1);
        assert_eq!(d4.events[0].event_type, "placement.scheme_upgraded");

        // Single node with 6 disks -> RS(4,2) with single_node_disk_ec.
        let one_node_6disks = vec![make_node_target(
            1,
            "node-01",
            &["d0", "d1", "d2", "d3", "d4", "d5"],
        )];
        let d6 = SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &one_node_6disks, true, None);
        assert_eq!(d6.resolution.tier2_scheme, Some(ErasureScheme::RS_4_2));
        assert!(d6.resolution.single_node_disk_ec);

        // Unhealthy & draining nodes are excluded before counting; downgrade below floor blocks fail-closed!
        let mut targets = make_nodes(6);
        targets[4].unhealthy = true;
        targets[5].draining = true; // leaves 4 healthy nodes -> resolves RS(2,1) < floor RS(4,2)!
        let blocked = SegmentSealer::resolve_scheme(
            ErasurePolicy::Auto,
            &targets,
            false,
            Some(ErasureScheme::RS_4_2),
        );
        assert_eq!(blocked.resolution.tier2_scheme, None);
        assert!(blocked.resolution.upgrade_blocked_reason.is_some());
        assert_eq!(blocked.events.len(), 1);
        assert_eq!(
            blocked.events[0].event_type,
            "placement.scheme_upgrade_blocked"
        );
        assert_eq!(blocked.events[0].severity, EventSeverity::Warning);
        assert!(blocked.events[0].validate().is_ok());
    }
}
