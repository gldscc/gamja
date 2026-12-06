//! Core `SlabFabric` orchestrator implementing `contracts::slab::SlabPort`
//! with pipelined lock-free Stage B/C pre-encoding, `< 200 ns` `StripePacker` staging,
//! intra-batch deduplication, bounded streaming, and `SF-26`/`SF-30` cluster readiness.
#![forbid(unsafe_code)]

use super::{
    cache::{SlabCacheStats, SlabS3FifoCache},
    cas::CasIndex,
    codec::SuperFeatureIndex,
    format::SlabErasureProfile,
    meta_log::SlabMetaLog,
    packer::{PackedStripe, StripePacker, replica_slab_prefix},
    reader::{SlabReadOptions, SlabReadStats, SlabReader},
    slicer::slice_aligned_frames,
    stripe_writer::{SlabDirectory, write_packed_stripe},
    topology::{SlabPlacementPlan, plan_slab_placement},
    transport::SlabShardTransport,
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{
        ContentId, ExtentPtr, MAX_SLAB_CHUNK_BYTES, SlabCodec, SlabCompactReport, SlabId,
        SlabLocation, SlabPort,
    },
};
use model::{
    Error, Result,
    cache::ClockCache,
    cdc::{FastCdcParams, GearTable, SuperFeatureSketch, chunk_with_super_features},
};
use parking_lot::{Mutex, RwLock};
use placement::{ClusterMap, replication::ReplicaTarget};
use std::{
    collections::HashSet,
    io::Read,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};
use volume::Store;

const SLAB_PLAN_CACHE_CAPACITY: usize = 64;
const STREAM_WINDOW_CHUNKS: usize = 16;
const STREAM_WINDOW_BYTES: usize = 1024 * 1024;

/// Configuration for [`SlabFabric`].
#[derive(Clone)]
pub struct SlabFabricConfig {
    pub targets: Vec<ReplicaTarget>,
    pub cluster_map: Option<ClusterMap>,
    pub primary_hint: Option<ReplicaId>,
    pub fault_tolerance: usize,
    pub cache_budget_bytes: usize,
    pub super_feature_cache_entries: usize,
    pub volume_store: Option<Arc<Store>>,
    pub max_slab_bytes: Option<u64>,
    pub fastcdc_params: FastCdcParams,
    pub meta_root: Option<PathBuf>,
}

impl SlabFabricConfig {
    pub fn new(targets: Vec<ReplicaTarget>) -> Self {
        Self {
            targets,
            cluster_map: None,
            primary_hint: None,
            fault_tolerance: 1,
            cache_budget_bytes: 16 * 1024 * 1024,
            super_feature_cache_entries: 512,
            volume_store: None,
            max_slab_bytes: None,
            fastcdc_params: FastCdcParams::DEFAULT,
            meta_root: None,
        }
    }
}

/// Combined observability snapshot of `SlabFabric`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlabFabricStats {
    pub cas_epoch: u64,
    pub cas_dedup_hits: u64,
    pub zero_extents_emitted: u64,
    pub delta_extents_emitted: u64,
    pub zstd_extents_emitted: u64,
    pub raw_extents_emitted: u64,
    pub cache: SlabCacheStats,
    pub reads: SlabReadStats,
}

#[derive(Default)]
struct WriteMetrics {
    zero_extents: AtomicU64,
    delta_extents: AtomicU64,
    zstd_extents: AtomicU64,
    raw_extents: AtomicU64,
}

/// Clean-slate universal KV-separated `CAS-EC` `SlabFabric` engine.
pub struct SlabFabric {
    config: RwLock<SlabFabricConfig>,
    cached_volume_capacity: AtomicU64,
    replica_prefix: u32,
    next_local_seq: Arc<AtomicU32>,
    unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
    pub(super) transport: Arc<dyn SlabShardTransport>,
    pub(super) cas: Arc<CasIndex>,
    pub(super) sf_index: Arc<SuperFeatureIndex>,
    pub(super) packer: Mutex<StripePacker>,
    pub(super) slab_plans: Mutex<ClockCache<SlabId, Arc<SlabPlacementPlan>>>,
    pub(super) directory: Arc<SlabDirectory>,
    cache: Arc<SlabS3FifoCache>,
    reader: SlabReader,
    pub(super) meta_log: Option<SlabMetaLog>,
    metrics: WriteMetrics,
}

impl SlabFabric {
    pub fn new(config: SlabFabricConfig, transport: Arc<dyn SlabShardTransport>) -> Result<Self> {
        if config.targets.is_empty() {
            return Err(Error::InvalidArgument(
                "SlabFabric requires at least one target".into(),
            ));
        }
        let directory = Arc::new(SlabDirectory::new());
        let cas = Arc::new(CasIndex::new());
        let (meta_log, max_slab_id) = match config.meta_root.as_deref() {
            Some(root) => {
                let (log, max_id) = SlabMetaLog::open_and_replay(root, &directory, &cas)?;
                (Some(log), max_id)
            }
            None => (None, 0),
        };
        let local_replica = config.primary_hint.unwrap_or(config.targets[0].replica);
        let replica_prefix = replica_slab_prefix(local_replica);
        let max_seq = if (max_slab_id >> 32) as u32 == replica_prefix {
            max_slab_id as u32
        } else {
            0
        };
        let next_local_seq = Arc::new(AtomicU32::new(max_seq.saturating_add(1).max(1)));
        let unhealthy_set: HashSet<ReplicaId> = config
            .targets
            .iter()
            .filter(|t| t.unhealthy || t.draining)
            .map(|t| t.replica)
            .collect();
        let unhealthy_replicas = Arc::new(RwLock::new(unhealthy_set));

        let cache = Arc::new(SlabS3FifoCache::new(
            config.cache_budget_bytes,
            config.volume_store.clone(),
        ));
        let reader = SlabReader::new(
            Arc::clone(&directory),
            Arc::clone(&transport),
            Arc::clone(&cache),
            Arc::clone(&cas),
            Arc::clone(&unhealthy_replicas),
        );
        let mut config = config;
        config.cluster_map = resolve_cluster_map(&config.targets, config.cluster_map.take())?;
        let sf_cap = config.super_feature_cache_entries;
        let cached_volume_capacity =
            AtomicU64::new(query_volume_capacity(config.volume_store.as_ref()));
        let packer = StripePacker::with_shared_seq(replica_prefix, Arc::clone(&next_local_seq));
        Ok(Self {
            config: RwLock::new(config),
            cached_volume_capacity,
            replica_prefix,
            next_local_seq,
            unhealthy_replicas,
            transport,
            cas,
            sf_index: Arc::new(SuperFeatureIndex::new(sf_cap)),
            packer: Mutex::new(packer),
            slab_plans: Mutex::new(ClockCache::new(SLAB_PLAN_CACHE_CAPACITY)),
            directory,
            cache,
            reader,
            meta_log,
            metrics: WriteMetrics::default(),
        })
    }

    pub(super) fn new_compaction_packer(&self) -> StripePacker {
        StripePacker::with_shared_seq(self.replica_prefix, Arc::clone(&self.next_local_seq))
    }

    /// Update cluster target health/topology (e.g. during rolling restarts or node recovery).
    pub fn update_targets(
        &self,
        targets: Vec<ReplicaTarget>,
        cluster_map: Option<ClusterMap>,
    ) -> Result<()> {
        if targets.is_empty() {
            return Err(Error::InvalidArgument(
                "SlabFabric targets cannot be empty".into(),
            ));
        }
        // Flush any pending chunks packed under the previous topology before rotating (`SF-36`).
        let maybe_packed = {
            let mut packer = self.packer.lock();
            let packed = self.take_packer_flush(&mut packer)?;
            packer.rotate_slab();
            packed
        };
        if let Some(packed) = maybe_packed {
            self.commit_packed_stripe(
                packed,
                &[],
                self.cas.epoch(),
                self.effective_max_slab_bytes(),
            )?;
        }
        let next_unhealthy: HashSet<ReplicaId> = targets
            .iter()
            .filter(|t| t.unhealthy || t.draining)
            .map(|t| t.replica)
            .collect();
        let cached_map = resolve_cluster_map(&targets, cluster_map)?;
        *self.unhealthy_replicas.write() = next_unhealthy;
        let mut cfg = self.config.write();
        cfg.targets = targets;
        cfg.cluster_map = cached_map;
        drop(cfg);
        self.slab_plans.lock().clear();
        Ok(())
    }

    /// Expose the underlying [`CasIndex`] for epoch/state diagnostics.
    pub fn cas_index(&self) -> &CasIndex {
        &self.cas
    }

    /// Expose the underlying [`SlabS3FifoCache`] for hit/miss/promotion checks.
    pub fn read_cache(&self) -> &SlabS3FifoCache {
        &self.cache
    }

    /// Expose the underlying [`SlabDirectory`] for stripe/profile inspection.
    pub fn directory(&self) -> &SlabDirectory {
        &self.directory
    }

    pub fn stats(&self) -> SlabFabricStats {
        SlabFabricStats {
            cas_epoch: self.cas.epoch(),
            cas_dedup_hits: self.cas.dedup_hits(),
            zero_extents_emitted: self.metrics.zero_extents.load(Ordering::Relaxed),
            delta_extents_emitted: self.metrics.delta_extents.load(Ordering::Relaxed),
            zstd_extents_emitted: self.metrics.zstd_extents.load(Ordering::Relaxed),
            raw_extents_emitted: self.metrics.raw_extents.load(Ordering::Relaxed),
            cache: self.cache.stats(),
            reads: self.reader.stats(),
        }
    }

    /// Seal the currently active slab so it becomes eligible for compaction.
    pub fn seal_active_slab(&self) -> Result<SlabId> {
        let (current, maybe_packed) = {
            let mut packer = self.packer.lock();
            let current = packer.active_slab_id();
            let packed = self.take_packer_flush(&mut packer)?;
            packer.rotate_slab();
            (current, packed)
        };
        if let Some(packed) = maybe_packed {
            self.commit_packed_stripe(packed, &[], self.cas.epoch(), None)?;
        }
        Ok(current)
    }

    /// Read an extent explicitly bypassing the `S3-FIFO` cache (non-cache-polluting scan).
    pub fn get_extent_bypass_cache(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reader
            .get_extent(ptr, SlabReadOptions { bypass_cache: true })
    }

    /// Read multiple extents in parallel bypassing the `S3-FIFO` cache.
    pub(super) fn get_extents_bypass_cache(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.reader
            .get_extents_parallel(ptrs, SlabReadOptions { bypass_cache: true })
    }

    /// Refresh cached backing-store capacity (must run outside active `volume::Transaction` locks).
    pub fn refresh_volume_capacity(&self) {
        let store = self.config.read().volume_store.clone();
        let cap = query_volume_capacity(store.as_ref());
        self.cached_volume_capacity.store(cap, Ordering::Release);
    }

    pub(super) fn record_zero_extent(&self) {
        self.metrics.zero_extents.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn effective_max_slab_bytes(&self) -> Option<u64> {
        let explicit = self.config.read().max_slab_bytes;
        match explicit {
            Some(0) => None,
            Some(limit) => Some(limit),
            None => match self.cached_volume_capacity.load(Ordering::Acquire) {
                0 => None,
                cap => Some(cap),
            },
        }
    }

    pub(super) fn enforce_slab_capacity(
        &self,
        max_slab_bytes: Option<u64>,
        pending_bytes: u64,
    ) -> Result<()> {
        if let Some(limit) = max_slab_bytes
            && self.cas.total_bytes().saturating_add(pending_bytes) > limit
        {
            return Err(Error::ResourceExhausted(
                "slab fabric capacity limit exceeded".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn ensure_plan_for_slab(&self, slab_id: SlabId) -> Result<Arc<SlabPlacementPlan>> {
        if let Some(existing) = self.slab_plans.lock().get(&slab_id) {
            return Ok(Arc::clone(existing));
        }
        let cfg = self.config.read().clone();
        let plan = Arc::new(plan_slab_placement(
            slab_id,
            &cfg.targets,
            cfg.cluster_map.as_ref(),
            cfg.primary_hint,
            cfg.fault_tolerance,
        )?);
        let mut plans = self.slab_plans.lock();
        if let Some(existing) = plans.get(&slab_id) {
            return Ok(Arc::clone(existing));
        }
        plans.insert(slab_id, Arc::clone(&plan));
        Ok(plan)
    }

    pub(super) fn take_packer_flush(
        &self,
        packer: &mut StripePacker,
    ) -> Result<Option<PackedStripe>> {
        if !packer.has_pending() {
            return Ok(None);
        }
        let plan = self.ensure_plan_for_slab(packer.active_slab_id())?;
        packer.flush_with_profile(plan.profile)
    }

    pub(super) fn commit_packed_stripe(
        &self,
        packed: PackedStripe,
        ref_counts: &[(ContentId, u64)],
        epoch: u64,
        max_slab_bytes: Option<u64>,
    ) -> Result<Vec<ExtentPtr>> {
        let slab_id = packed.header.slab_id;
        let payload_bytes = u64::from(packed.header.payload_bytes);
        self.enforce_slab_capacity(max_slab_bytes, payload_bytes)?;
        let plan = self.ensure_plan_for_slab(slab_id)?;
        let extents = packed.extents.clone();
        let record = write_packed_stripe(packed, &plan, epoch, &self.transport, &self.directory)?;
        self.cas.register_slab_bytes(slab_id, payload_bytes);

        let mut committed = Vec::with_capacity(extents.len());
        let mut committed_with_refs = Vec::with_capacity(extents.len());
        for ext in extents {
            let refs = ref_counts
                .iter()
                .find(|(c, _)| *c == ext.content_id)
                .map_or(1, |(_, n)| *n);
            let saved = self.cas.commit_live_with_refs(ext, Some(epoch), refs)?;
            match saved.codec {
                SlabCodec::Zero => {
                    self.metrics.zero_extents.fetch_add(1, Ordering::Relaxed);
                }
                SlabCodec::Raw => {
                    self.metrics.raw_extents.fetch_add(1, Ordering::Relaxed);
                }
                SlabCodec::Zstd => {
                    self.metrics.zstd_extents.fetch_add(1, Ordering::Relaxed);
                }
                SlabCodec::ZstdDeltaDepth1 => {
                    self.metrics.delta_extents.fetch_add(1, Ordering::Relaxed);
                }
            }
            committed.push(saved);
            committed_with_refs.push((saved, refs));
        }
        if let Some(log) = &self.meta_log {
            log.record_stripe_and_commits(&record, &committed_with_refs)?;
        }
        Ok(committed)
    }

    /// Return the active [`SlabErasureProfile`] for the current cluster topology.
    pub fn current_profile(&self) -> Result<SlabErasureProfile> {
        let cfg = self.config.read();
        let plan = plan_slab_placement(
            SlabId(1),
            &cfg.targets,
            cfg.cluster_map.as_ref(),
            cfg.primary_hint,
            cfg.fault_tolerance,
        )?;
        Ok(plan.profile)
    }
}

impl SlabPort for SlabFabric {
    fn put_chunk(&self, raw: &[u8]) -> Result<ExtentPtr> {
        if raw.is_empty() || raw.len() > MAX_SLAB_CHUNK_BYTES as usize {
            return Err(Error::InvalidArgument(
                "chunk length must be 1..=MAX_SLAB_CHUNK_BYTES".into(),
            ));
        }
        let sketch = GearTable::DEFAULT.sketch(raw);
        let mut ptrs = self.put_chunks_batch(&[(raw, sketch)])?;
        ptrs.pop()
            .ok_or_else(|| Error::backend_message("put_chunk returned empty result"))
    }

    fn put_chunks(&self, chunks: &[(&[u8], SuperFeatureSketch)]) -> Result<Vec<ExtentPtr>> {
        self.put_chunks_batch(chunks)
    }

    fn put_stream_fastcdc(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let params = self.config.read().fastcdc_params;
        let mut all_ptrs = Vec::new();
        let mut window: Vec<(Vec<u8>, SuperFeatureSketch)> =
            Vec::with_capacity(STREAM_WINDOW_CHUNKS);
        let mut window_bytes = 0usize;

        let flush_res: Result<()> = (|| {
            chunk_with_super_features(input, params, |slice, sketch| {
                if !window.is_empty()
                    && (window.len() >= STREAM_WINDOW_CHUNKS
                        || window_bytes.saturating_add(slice.len()) > STREAM_WINDOW_BYTES)
                {
                    let refs: Vec<(&[u8], SuperFeatureSketch)> = window
                        .iter()
                        .map(|(buf, sk)| (buf.as_slice(), *sk))
                        .collect();
                    all_ptrs.extend(self.put_chunks_batch(&refs)?);
                    window.clear();
                    window_bytes = 0;
                }
                window.push((slice.to_vec(), sketch));
                window_bytes = window_bytes.saturating_add(slice.len());
                Ok(())
            })?;
            if !window.is_empty() {
                let refs: Vec<(&[u8], SuperFeatureSketch)> = window
                    .iter()
                    .map(|(buf, sk)| (buf.as_slice(), *sk))
                    .collect();
                all_ptrs.extend(self.put_chunks_batch(&refs)?);
            }
            Ok(())
        })();

        if let Err(err) = flush_res {
            for ptr in all_ptrs {
                let _ = self.release_extent(&ptr);
            }
            return Err(err);
        }
        if all_ptrs.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        Ok(all_ptrs)
    }

    fn put_aligned_frame(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        if raw.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        let mut frames: Vec<(&[u8], SuperFeatureSketch)> = Vec::new();
        slice_aligned_frames(raw, frame_bytes, |frame, sketch| {
            frames.push((frame, sketch));
            Ok(())
        })?;
        self.put_chunks_batch(&frames)
    }

    fn pin_extent(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            return Ok(*ptr);
        }
        let Some(pinned) = self.cas.lookup_live_and_pin(ptr.content_id) else {
            return Err(Error::NotFound);
        };
        if pinned.raw_len != ptr.raw_len {
            let _ = self.cas.release_extent(&pinned);
            return Err(Error::Corruption(
                "CAS pinned extent raw_len disagrees with request".into(),
            ));
        }
        if let Some(log) = &self.meta_log
            && let Err(err) = log.record_pins(&[(ptr.content_id, 1)])
        {
            let _ = self.cas.release_extent(&pinned);
            return Err(err);
        }
        Ok(pinned)
    }

    fn get_extent(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reader.get_extent(
            ptr,
            SlabReadOptions {
                bypass_cache: false,
            },
        )
    }

    fn get_extents_parallel(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.reader.get_extents_parallel(
            ptrs,
            SlabReadOptions {
                bypass_cache: false,
            },
        )
    }

    fn release_extent(&self, ptr: &ExtentPtr) -> Result<()> {
        self.cas.release_extent(ptr)?;
        if ptr.codec != SlabCodec::Zero
            && let Some(log) = &self.meta_log
        {
            log.record_release(ptr)?;
        }
        Ok(())
    }

    fn compact_eligible_slabs(&self) -> Result<SlabCompactReport> {
        self.compact_slabs_inner()
    }

    fn slab_location(&self, slab_id: SlabId) -> Option<SlabLocation> {
        self.directory.slab_location(slab_id)
    }
}

fn query_volume_capacity(store: Option<&Arc<Store>>) -> u64 {
    store
        .and_then(|s| s.stats().ok())
        .map(|st| {
            st.devices
                .into_iter()
                .map(|d| d.capacity)
                .fold(0u64, u64::saturating_add)
        })
        .unwrap_or(0)
}

fn resolve_cluster_map(
    targets: &[ReplicaTarget],
    existing: Option<ClusterMap>,
) -> Result<Option<ClusterMap>> {
    match existing {
        Some(map) => Ok(Some(map)),
        None if targets.len() > 1 => Ok(Some(ClusterMap::build(
            1,
            targets.to_vec(),
            Default::default(),
        )?)),
        None => Ok(None),
    }
}
