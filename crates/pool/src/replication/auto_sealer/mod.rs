//! Tier 2 asynchronous auto-sealing engine for closed immutable 64 MiB data segments.
//!
//! Scans closed non-free physical segments (`Snapshot::allocated_closed_segments`), maps each
//! `(ReplicaGroupId, SegmentRef)` deterministically to a [`SegmentId`], idempotently skips
//! already-committed manifests, skips cleanly with zero errors whenever healthy
//! failure-domain-disjoint peers are insufficient (e.g. single-node or degraded clusters),
//! streams through [`SegmentSealer`] under `io::Class::Background` with token-bucket bandwidth
//! throttling, commits the [`StripeManifest`] atomically to Tier 1 (`RPL1`), and reclaims
//! redundant local copies while retaining only this replica's assigned shard (if any).

mod sweep;

use super::{
    Clock, ClusterSnapshot, LocalShardStore, ManifestStore, SealRequest, SegmentSealer, SystemClock,
};
use contracts::replication::{
    AutoSealStats, ErasureScheme, ReplicaGroupId, ReplicaId, STRIPE_CHUNK_BYTES, SegmentId,
    ShardStore, StripeManifest,
};
use model::{Error, Result, io};
use placement::{ClusterMap, PlacementPolicy};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use volume::{Address, PAGE_BYTES, SegmentRef, Snapshot, Store};

const DEFAULT_MAX_BYTES_PER_SEC: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_SEGMENTS_PER_SWEEP: usize = 4;
const MAX_BANDWIDTH_BYTES_PER_SEC: u64 = 16 * 1024 * 1024 * 1024;
const MAX_SEGMENTS_PER_SWEEP: usize = 64;

/// Deterministically map `(group, SegmentRef)` to a nonzero Tier 2 [`SegmentId`].
///
/// Includes `(device, segment, generation)` so repeated scans of the same closed segment
/// yield the exact same `SegmentId` (idempotent manifest check), while a recycled segment
/// slot at a strictly higher `generation` derives a fresh `SegmentId`.
pub fn segment_id_for_ref(group: ReplicaGroupId, seg: SegmentRef) -> SegmentId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/repl/tier2-segref/v1");
    hasher.update(&group.0);
    hasher.update(&seg.device.to_be_bytes());
    hasher.update(&seg.segment.to_be_bytes());
    hasher.update(&seg.generation.to_be_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if bytes == [0u8; 16] {
        bytes[15] = 1;
    }
    SegmentId(bytes)
}

/// Configuration for [`AutoSealer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoSealerConfig {
    pub group: ReplicaGroupId,
    pub local_replica: ReplicaId,
    pub scheme: ErasureScheme,
    /// Background sealing bandwidth ceiling in bytes/sec (token-bucket throttled).
    pub max_bytes_per_sec: u64,
    /// Maximum unsealed closed segments processed per sweep tick.
    pub max_segments_per_sweep: usize,
    /// When true (production), sleeps in interruptible slices while waiting for bandwidth tokens;
    /// when false (deterministic `ManualClock` tests), yields cleanly without wall-clock sleep.
    pub sleep_on_throttle: bool,
}

impl AutoSealerConfig {
    pub fn new(group: ReplicaGroupId, local_replica: ReplicaId, scheme: ErasureScheme) -> Self {
        Self {
            group,
            local_replica,
            scheme,
            max_bytes_per_sec: DEFAULT_MAX_BYTES_PER_SEC,
            max_segments_per_sweep: DEFAULT_MAX_SEGMENTS_PER_SWEEP,
            sleep_on_throttle: true,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.local_replica.validate()?;
        self.scheme.validate()?;
        if self.max_bytes_per_sec < STRIPE_CHUNK_BYTES as u64
            || self.max_bytes_per_sec > MAX_BANDWIDTH_BYTES_PER_SEC
            || self.max_segments_per_sweep == 0
            || self.max_segments_per_sweep > MAX_SEGMENTS_PER_SWEEP
        {
            return Err(Error::InvalidArgument(
                "invalid Tier 2 auto-sealer configuration bounds",
            ));
        }
        Ok(())
    }
}

/// Summary returned by one bounded [`AutoSealer`] sweep tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoSealReport {
    pub segments_inspected: u64,
    pub segments_already_sealed: u64,
    pub segments_sealed: u64,
    pub bytes_sealed: u64,
    pub local_copies_reclaimed: u64,
    pub skipped_insufficient_domains: u64,
    pub throttled: bool,
    pub errors: u64,
    pub sealed_manifests: Vec<StripeManifest>,
}

pub(super) struct ThrottleState {
    pub(super) tokens_bytes: u64,
    pub(super) last_refill_ms: u64,
}

/// Bounded Tier 2 asynchronous auto-sealer for closed immutable segments.
pub struct AutoSealer {
    pub(super) store: Arc<Store>,
    pub(super) sealer: Arc<SegmentSealer>,
    pub(super) scratch_root: PathBuf,
    pub(super) config: AutoSealerConfig,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) stop: AtomicBool,
    pub(super) throttle: Mutex<ThrottleState>,
    sealed_segments_total: AtomicU64,
    sealed_bytes_total: AtomicU64,
    pub(super) skipped_insufficient_domains_total: AtomicU64,
    pub(super) errors_total: AtomicU64,
    last_seal_unix_ms: AtomicU64,
}

impl AutoSealer {
    pub fn new(
        store: Arc<Store>,
        sealer: Arc<SegmentSealer>,
        scratch_root: PathBuf,
        config: AutoSealerConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        config.validate()?;
        let tmp_root = scratch_root.join(".auto-seal-tmp");
        ensure_dir(&tmp_root)?;
        let now_ms = clock.now_ms();
        Ok(Self {
            store,
            sealer,
            scratch_root: tmp_root,
            throttle: Mutex::new(ThrottleState {
                tokens_bytes: config.max_bytes_per_sec,
                last_refill_ms: now_ms,
            }),
            config,
            clock,
            stop: AtomicBool::new(false),
            sealed_segments_total: AtomicU64::new(0),
            sealed_bytes_total: AtomicU64::new(0),
            skipped_insufficient_domains_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            last_seal_unix_ms: AtomicU64::new(0),
        })
    }

    pub fn with_system_clock(
        store: Arc<Store>,
        sealer: Arc<SegmentSealer>,
        scratch_root: PathBuf,
        config: AutoSealerConfig,
    ) -> Result<Self> {
        Self::new(
            store,
            sealer,
            scratch_root,
            config,
            Arc::new(SystemClock::new()),
        )
    }

    pub fn config(&self) -> &AutoSealerConfig {
        &self.config
    }

    /// Signal any in-progress throttled sweep to stop promptly during clean SIGTERM drain.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Lock-free cumulative auto-sealer telemetry snapshot.
    pub fn stats(&self) -> AutoSealStats {
        AutoSealStats {
            sealed_segments_total: self.sealed_segments_total.load(Ordering::Relaxed),
            sealed_bytes_total: self.sealed_bytes_total.load(Ordering::Relaxed),
            skipped_insufficient_domains_total: self
                .skipped_insufficient_domains_total
                .load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
            last_seal_unix_ms: self.last_seal_unix_ms.load(Ordering::Relaxed),
        }
    }

    /// Inspect closed immutable data segments in `Store` and auto-seal up to
    /// `config.max_segments_per_sweep` unsealed segments into Tier 2 erasure stripes.
    pub fn sweep_store(
        &self,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
        local_shards: Option<&LocalShardStore>,
    ) -> Result<AutoSealReport> {
        self.sweep_store_with_options(manifests, cluster, local_shards, None, None, false)
    }

    /// Filtered / dry-run variant backing both periodic background ticks and `/v1/agent/admin`
    /// `seal_segment` RPCs.
    pub fn sweep_store_with_options(
        &self,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
        local_shards: Option<&LocalShardStore>,
        segment_filter: Option<SegmentId>,
        scheme_override: Option<ErasureScheme>,
        dry_run: bool,
    ) -> Result<AutoSealReport> {
        if let Some(seg) = segment_filter {
            seg.validate()?;
        }
        let scheme = scheme_override.unwrap_or(self.config.scheme);
        scheme.validate()?;

        io::with_class(io::Class::Background, || {
            self.sweep_store_inner(
                manifests,
                cluster,
                local_shards,
                segment_filter,
                scheme,
                dry_run,
            )
        })
    }

    /// Seal a staged closed immutable segment file on disk under `io::Class::Background`,
    /// atomically committing its Tier 1 [`StripeManifest`] and reclaiming the redundant local
    /// full-segment file once committed (retaining only the assigned local shard, if any).
    ///
    /// Returns `Ok(None)` cleanly (0 errors) if already sealed or if healthy disjoint failure
    /// domains are insufficient.
    pub fn seal_staged_file(
        &self,
        segment: SegmentId,
        source_path: &Path,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
        local_shards: Option<&LocalShardStore>,
    ) -> Result<Option<StripeManifest>> {
        segment.validate()?;
        io::with_class(io::Class::Background, || {
            if let Some(existing) = manifests.get_manifest(segment)? {
                if existing.hot_local_released {
                    let _ = fs::remove_file(source_path);
                    if let Some(local) = local_shards {
                        let _ = reclaim_redundant_local_shards(
                            local,
                            &existing,
                            self.config.local_replica,
                        );
                    }
                }
                return Ok(None);
            }
            let meta = fs::metadata(source_path)?;
            if !meta.is_file() || meta.len() == 0 {
                return Err(Error::InvalidArgument(
                    "staged segment file must be a non-empty regular file",
                ));
            }
            let segment_bytes = meta.len();
            let shard_bytes = self.config.scheme.shard_bytes_for(segment_bytes)?;
            if !has_sufficient_domains(segment, self.config.scheme, shard_bytes, cluster) {
                self.skipped_insufficient_domains_total
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            if !self.acquire_bandwidth(segment_bytes)? {
                return Ok(None);
            }
            let exclude = BTreeSet::new();
            let manifest = match self.sealer.seal_file(
                source_path,
                SealRequest {
                    group: self.config.group,
                    segment,
                    scheme: self.config.scheme,
                    targets: &cluster.targets,
                    exclude_replicas: &exclude,
                    stores: &cluster.stores,
                    manifests,
                },
            ) {
                Ok(manifest) => manifest,
                Err(Error::Conflict(_)) if manifests.get_manifest(segment)?.is_some() => {
                    let _ = fs::remove_file(source_path);
                    return Ok(None);
                }
                Err(err) => {
                    self.errors_total.fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
            };
            // Reclaim redundant full local copy once committed; local ShardStore keeps ONLY
            // the shard assigned to `self.config.local_replica` (if present in stripe).
            if let Err(err) = fs::remove_file(source_path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(err.into());
            }
            if let Some(local) = local_shards {
                let _ = reclaim_redundant_local_shards(local, &manifest, self.config.local_replica);
            }
            self.record_sealed(manifest.segment_bytes);
            Ok(Some(manifest))
        })
    }

    pub(super) fn spool_closed_segment(
        &self,
        seg: SegmentRef,
        expected_len: u64,
        dst_path: &Path,
    ) -> Result<bool> {
        let snap = self.store.snapshot()?;
        let actual_len = match snap.closed_segment_payload_len(seg) {
            Ok(len) if len == expected_len && len > 0 => len,
            Ok(_) | Err(Error::NotFound) | Err(Error::Conflict(_)) => return Ok(false),
            Err(err) => return Err(err),
        };
        let chunk_cap = STRIPE_CHUNK_BYTES.min(self.store.limits().max_transfer_bytes);
        let _mem = self.store.reserve_memory(chunk_cap)?;
        let mut buf = vec![0u8; chunk_cap];
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(dst_path)?;

        let mut copied = 0u64;
        while copied < actual_len {
            if self.stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let step = (actual_len - copied).min(chunk_cap as u64) as usize;
            if self.config.sleep_on_throttle && !self.acquire_bandwidth(step as u64)? {
                return Ok(false);
            }
            let addr = Address {
                device: seg.device,
                segment: seg.segment,
                generation: seg.generation,
                offset: (PAGE_BYTES as u64 + copied) as u32,
            };
            snap.read_bytes(addr, &mut buf[..step])?;
            out.write_all(&buf[..step])?;
            copied += step as u64;
        }
        out.flush()?;
        Ok(true)
    }

    pub(super) fn record_sealed(&self, bytes: u64) {
        self.sealed_segments_total.fetch_add(1, Ordering::Relaxed);
        self.sealed_bytes_total.fetch_add(bytes, Ordering::Relaxed);
        let now_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        self.last_seal_unix_ms
            .fetch_max(now_unix_ms, Ordering::Relaxed);
    }
}

/// Read the complete exact payload of a closed physical `SegmentRef` from `snap`.
/// Useful for verification and integration tests checking exact byte parity against `ErasureReader`.
pub fn read_closed_segment_bytes(snap: &Snapshot, seg: SegmentRef) -> Result<Vec<u8>> {
    let payload_len = snap.closed_segment_payload_len(seg)?;
    let len = usize::try_from(payload_len)
        .map_err(|_| Error::InvalidArgument("closed segment exceeds host address space"))?;
    let mut out = vec![0u8; len];
    let mut copied = 0usize;
    while copied < len {
        let step = (len - copied).min(STRIPE_CHUNK_BYTES);
        let addr = Address {
            device: seg.device,
            segment: seg.segment,
            generation: seg.generation,
            offset: (PAGE_BYTES + copied) as u32,
        };
        snap.read_bytes(addr, &mut out[copied..copied + step])?;
        copied += step;
    }
    Ok(out)
}

/// Lazily build and reuse a [`ClusterMap`] across repeated stripe-placement checks in a pass.
pub(super) fn get_or_build_cluster_map<'a>(
    cached: &'a mut Option<ClusterMap>,
    cluster: &ClusterSnapshot,
) -> Option<&'a ClusterMap> {
    if cluster.targets.is_empty() {
        return None;
    }
    if cached.is_none() {
        let built = ClusterMap::build(1, cluster.targets.clone(), BTreeMap::new()).ok()?;
        *cached = Some(built);
    }
    cached.as_ref()
}

/// Check domain sufficiency against a lazily cached [`ClusterMap`] so per-segment loops build
/// the CRUSH tree at most once per seal pass.
pub(super) fn has_sufficient_domains_with_map(
    cached: &mut Option<ClusterMap>,
    segment: SegmentId,
    scheme: ErasureScheme,
    shard_bytes: u64,
    cluster: &ClusterSnapshot,
) -> bool {
    let Some(cluster_map) = get_or_build_cluster_map(cached, cluster) else {
        return false;
    };
    let exclude = BTreeSet::new();
    match cluster_map.plan_stripe(
        segment,
        scheme,
        shard_bytes,
        &PlacementPolicy::default(),
        &exclude,
    ) {
        Ok(plan) => plan
            .placements
            .iter()
            .all(|planned| cluster.stores.contains_key(&planned.target.replica)),
        Err(_) => false,
    }
}

/// Check whether `cluster` currently has enough healthy failure-domain-disjoint targets AND
/// reachable `ShardStore` handles to place a complete stripe for `scheme`.
pub fn has_sufficient_domains(
    segment: SegmentId,
    scheme: ErasureScheme,
    shard_bytes: u64,
    cluster: &ClusterSnapshot,
) -> bool {
    let mut cached = None;
    has_sufficient_domains_with_map(&mut cached, segment, scheme, shard_bytes, cluster)
}

/// Remove any stray local shard files for `manifest.segment` whose `shard_index` is NOT assigned
/// to `local_replica` in `manifest`, retaining only this replica's assigned shard (if any).
pub(super) fn reclaim_redundant_local_shards(
    local_shards: &LocalShardStore,
    manifest: &StripeManifest,
    local_replica: ReplicaId,
) -> u64 {
    let Ok(entries) = local_shards.list_local_shards() else {
        return 0;
    };
    let assigned_idx = manifest
        .shards
        .iter()
        .find(|p| p.replica == local_replica)
        .map(|p| p.shard_index);
    let mut removed = 0u64;
    for entry in entries {
        if entry.key.segment != manifest.segment {
            continue;
        }
        if Some(entry.key.shard_index) != assigned_idx
            && local_shards.delete_shard(entry.key).is_ok()
        {
            removed = removed.saturating_add(1);
        }
    }
    removed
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
    use contracts::replication::{ShardKey, ShardMeta};
    use placement::{
        MediaClass, TierRole, default_primary_affinity,
        replication::{ReplicaTarget, plan_erasure_stripe},
    };
    use std::io::Read;

    struct DummyShardStore(ReplicaId);

    impl ShardStore for DummyShardStore {
        fn replica_id(&self) -> ReplicaId {
            self.0
        }

        fn put_shard(&self, _meta: ShardMeta, _input: &mut dyn Read) -> Result<()> {
            Ok(())
        }

        fn get_shard(&self, _key: ShardKey, _output: &mut dyn Write) -> Result<ShardMeta> {
            Err(Error::NotFound)
        }

        fn get_shard_range(
            &self,
            _key: ShardKey,
            _offset: u64,
            _length: u64,
            _output: &mut dyn Write,
        ) -> Result<ShardMeta> {
            Err(Error::NotFound)
        }

        fn head_shard(&self, _key: ShardKey, _verify_checksum: bool) -> Result<ShardMeta> {
            Err(Error::NotFound)
        }

        fn delete_shard(&self, _key: ShardKey) -> Result<()> {
            Ok(())
        }
    }

    fn id_replica(n: u8) -> ReplicaId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaId(b)
    }

    fn id_segment(n: u8) -> SegmentId {
        let mut b = [0u8; 16];
        b[15] = n;
        SegmentId(b)
    }

    fn make_target(idx: u8, rack: &str) -> ReplicaTarget {
        ReplicaTarget {
            replica: id_replica(idx),
            pool: format!("{idx:032x}"),
            node: format!("node-{idx:02}"),
            zone: None,
            rack: Some(rack.to_owned()),
            backing_devices: vec![format!("nvme-{idx:02}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: TierRole::default(),
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        }
    }

    fn make_cluster(node_count: u8, online_count: u8) -> ClusterSnapshot {
        let targets = (1..=node_count)
            .map(|idx| make_target(idx, &format!("rack-{idx}")))
            .collect();
        let mut stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        for idx in 1..=online_count {
            let replica = id_replica(idx);
            stores.insert(replica, Arc::new(DummyShardStore(replica)));
        }
        ClusterSnapshot { targets, stores }
    }

    #[test]
    fn lazy_cluster_map_reuses_tree_and_matches_plan_erasure_stripe() -> Result<()> {
        let cluster = make_cluster(4, 4);
        let scheme = ErasureScheme::RS_2_1;
        let shard_bytes = scheme.shard_bytes_for(64 * 1024)?;
        let exclude = BTreeSet::new();
        let policy = PlacementPolicy::default();

        let mut cached: Option<ClusterMap> = None;
        let first_tree_ptr = {
            let Some(map) = get_or_build_cluster_map(&mut cached, &cluster) else {
                return Err(Error::InvalidArgument("expected non-empty cluster map"));
            };
            Arc::clone(map.tree())
        };

        for seg_idx in 1..=6u8 {
            let seg = id_segment(seg_idx);
            assert!(has_sufficient_domains_with_map(
                &mut cached,
                seg,
                scheme,
                shard_bytes,
                &cluster,
            ));
            assert!(has_sufficient_domains(seg, scheme, shard_bytes, &cluster));

            let Some(map) = get_or_build_cluster_map(&mut cached, &cluster) else {
                return Err(Error::InvalidArgument("expected cached cluster map"));
            };
            assert!(
                Arc::ptr_eq(map.tree(), &first_tree_ptr),
                "ClusterMap tree must be built once and reused across segments"
            );

            let reused = map.plan_stripe(seg, scheme, shard_bytes, &policy, &exclude)?;
            let direct = plan_erasure_stripe(seg, scheme, shard_bytes, &cluster.targets, &exclude)?;
            assert_eq!(reused, direct);
        }

        // Missing ShardStore handle for one planned target -> matches has_sufficient_domains == false.
        let partial_stores = make_cluster(3, 2);
        let mut partial_cache: Option<ClusterMap> = None;
        let seg = id_segment(10);
        assert_eq!(
            has_sufficient_domains_with_map(
                &mut partial_cache,
                seg,
                scheme,
                shard_bytes,
                &partial_stores,
            ),
            has_sufficient_domains(seg, scheme, shard_bytes, &partial_stores)
        );
        assert!(!has_sufficient_domains_with_map(
            &mut partial_cache,
            seg,
            scheme,
            shard_bytes,
            &partial_stores,
        ));

        // Empty targets -> returns None / false cleanly without building a map.
        let empty = make_cluster(0, 0);
        let mut empty_cache: Option<ClusterMap> = None;
        assert!(!has_sufficient_domains_with_map(
            &mut empty_cache,
            seg,
            scheme,
            shard_bytes,
            &empty,
        ));
        assert!(empty_cache.is_none());
        Ok(())
    }
}
