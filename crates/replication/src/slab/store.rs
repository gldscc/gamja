//! Core `SlabFabric` orchestrator implementing `contracts::slab::SlabPort`
//! across Stages A (`FastCDC`), B (`BLAKE3 CAS`), C (`Entropy + Depth-1 Delta/Zstd`),
//! D (`64 KiB` Stripe Packer + Adaptive `1x / RS / LRC` `q = k + f`), and `S3-FIFO` reads.
#![forbid(unsafe_code)]

use super::{
    cache::{SlabCacheStats, SlabS3FifoCache},
    cas::CasIndex,
    codec::{EncodedChunk, SuperFeatureIndex, encode_chunk},
    format::SlabErasureProfile,
    meta_log::SlabMetaLog,
    packer::{StagedChunk, StripePacker},
    reader::{SlabReadOptions, SlabReadStats, SlabReader},
    slicer::{sketch_chunk, slice_aligned_frames, slice_stream_fastcdc},
    stripe_writer::{SlabDirectory, write_packed_stripe},
    topology::{SlabPlacementPlan, plan_slab_placement},
    transport::SlabShardTransport,
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{
        ContentId, ExtentPtr, MAX_SLAB_CHUNK_BYTES, SlabCompactReport, SlabId, SlabLocation,
        SlabPort,
    },
};
use model::{
    Error, Result,
    cdc::{FastCdcParams, SuperFeatureSketch},
};
use parking_lot::Mutex;
use placement::{ClusterMap, replication::ReplicaTarget};
use std::{
    collections::HashMap,
    io::Read,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::Store;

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
    config: parking_lot::RwLock<SlabFabricConfig>,
    cached_volume_capacity: AtomicU64,
    pub(super) transport: Arc<dyn SlabShardTransport>,
    pub(super) cas: Arc<CasIndex>,
    pub(super) sf_index: Arc<SuperFeatureIndex>,
    pub(super) packer: Mutex<StripePacker>,
    pub(super) slab_plans: Mutex<HashMap<SlabId, SlabPlacementPlan>>,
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
        let cache = Arc::new(SlabS3FifoCache::new(
            config.cache_budget_bytes,
            config.volume_store.clone(),
        ));
        let reader = SlabReader::new(
            Arc::clone(&directory),
            Arc::clone(&transport),
            Arc::clone(&cache),
            Arc::clone(&cas),
        );
        let sf_cap = config.super_feature_cache_entries;
        let cached_volume_capacity =
            AtomicU64::new(query_volume_capacity(config.volume_store.as_ref()));
        Ok(Self {
            config: parking_lot::RwLock::new(config),
            cached_volume_capacity,
            transport,
            cas,
            sf_index: Arc::new(SuperFeatureIndex::new(sf_cap)),
            packer: Mutex::new(StripePacker::new(max_slab_id + 1)),
            slab_plans: Mutex::new(HashMap::new()),
            directory,
            cache,
            reader,
            meta_log,
            metrics: WriteMetrics::default(),
        })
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
        let mut cfg = self.config.write();
        cfg.targets = targets;
        cfg.cluster_map = cluster_map;
        drop(cfg);
        self.packer.lock().rotate_slab();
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
        let mut packer = self.packer.lock();
        let current = packer.active_slab_id();
        self.flush_packer_locked(&mut packer)?;
        packer.rotate_slab();
        Ok(current)
    }

    /// Read an extent explicitly bypassing the `S3-FIFO` cache (non-cache-polluting scan).
    pub fn get_extent_bypass_cache(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reader
            .get_extent(ptr, SlabReadOptions { bypass_cache: true })
    }

    /// Stage one chunk through Stages B + C + D without immediately flushing unless a `64 KiB`
    /// stripe fills; callers batching multiple chunks call `flush_packer_locked` afterward.
    fn ingest_chunk_into_packer(
        &self,
        raw: &[u8],
        sketch: SuperFeatureSketch,
        max_slab_bytes: Option<u64>,
        packer: &mut StripePacker,
        pending_bases: &mut Vec<(SuperFeatureSketch, ContentId, Bytes)>,
    ) -> Result<EitherExtent> {
        if raw.is_empty() || raw.len() > MAX_SLAB_CHUNK_BYTES as usize {
            return Err(Error::InvalidArgument(
                "chunk length must be 1..=MAX_SLAB_CHUNK_BYTES".into(),
            ));
        }

        // Stage B: Pre-compression BLAKE3-256 CAS check (Zero-CPU/Network/Disk on Live hit).
        let content_id = CasIndex::hash_plaintext(raw);
        if let Some(hit) = self.cas.lookup_live_and_pin(content_id) {
            if let Some(log) = &self.meta_log {
                log.record_pin(content_id)?;
            }
            return Ok(EitherExtent::Ready(hit));
        }

        let epoch_at_probe = self.cas.epoch();
        // Stage C: Zero-extent + <50ns entropy gate + Depth-1 Super-Feature Zstd delta.
        let encoded = encode_chunk(raw, sketch, &self.sf_index, |base_ptr| {
            self.cas.try_pin_live_base(base_ptr.content_id).is_some()
        })?;

        match encoded {
            EncodedChunk::Zero { raw_len } => {
                self.metrics.zero_extents.fetch_add(1, Ordering::Relaxed);
                Ok(EitherExtent::Ready(ExtentPtr::zero(raw_len)))
            }
            EncodedChunk::Payload {
                codec,
                stored_bytes,
                raw_len,
                delta_base,
            } => {
                let stored_len = stored_bytes.len() as u32;
                let projected_pending =
                    (packer.staged_bytes() as u64).saturating_add(u64::from(stored_len));
                self.enforce_slab_capacity(max_slab_bytes, projected_pending)?;
                let staged = StagedChunk {
                    content_id,
                    codec,
                    raw_len,
                    stored_len,
                    delta_base,
                    stored_bytes,
                };
                if delta_base.is_none() && sketch != SuperFeatureSketch::ZERO {
                    pending_bases.push((sketch, content_id, Bytes::copy_from_slice(raw)));
                }
                let plan = self.ensure_plan_for_slab(packer.active_slab_id())?;
                if let Some(packed) = packer.push_chunk(staged, plan.profile)? {
                    let flushed =
                        self.commit_packed_stripe(packed, &plan, epoch_at_probe, max_slab_bytes)?;
                    return Ok(EitherExtent::Flushed {
                        from_flush: flushed,
                    });
                }
                Ok(EitherExtent::Staged)
            }
        }
    }

    /// Refresh cached backing-store capacity (must run outside active `volume::Transaction` locks).
    pub fn refresh_volume_capacity(&self) {
        let store = self.config.read().volume_store.clone();
        let cap = query_volume_capacity(store.as_ref());
        self.cached_volume_capacity.store(cap, Ordering::Release);
    }

    fn effective_max_slab_bytes(&self) -> Option<u64> {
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

    fn enforce_slab_capacity(&self, max_slab_bytes: Option<u64>, pending_bytes: u64) -> Result<()> {
        if let Some(limit) = max_slab_bytes
            && self.cas.total_bytes().saturating_add(pending_bytes) > limit
        {
            return Err(Error::ResourceExhausted(
                "slab fabric capacity limit exceeded".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn ensure_plan_for_slab(&self, slab_id: SlabId) -> Result<SlabPlacementPlan> {
        if let Some(existing) = self.slab_plans.lock().get(&slab_id).cloned() {
            return Ok(existing);
        }
        let cfg = self.config.read().clone();
        let plan = plan_slab_placement(
            slab_id,
            &cfg.targets,
            cfg.cluster_map.as_ref(),
            cfg.primary_hint,
            cfg.fault_tolerance,
        )?;
        let mut plans = self.slab_plans.lock();
        Ok(plans.entry(slab_id).or_insert(plan).clone())
    }

    pub(super) fn flush_packer_locked(&self, packer: &mut StripePacker) -> Result<Vec<ExtentPtr>> {
        self.flush_packer_with_cap(packer, None)
    }

    fn flush_packer_with_cap(
        &self,
        packer: &mut StripePacker,
        max_slab_bytes: Option<u64>,
    ) -> Result<Vec<ExtentPtr>> {
        if !packer.has_pending() {
            return Ok(Vec::new());
        }
        let slab_id = packer.active_slab_id();
        let plan = self.ensure_plan_for_slab(slab_id)?;
        let Some(packed) = packer.flush_with_profile(plan.profile)? else {
            return Ok(Vec::new());
        };
        let epoch = self.cas.epoch();
        self.commit_packed_stripe(packed, &plan, epoch, max_slab_bytes)
    }

    fn commit_packed_stripe(
        &self,
        packed: super::packer::PackedStripe,
        plan: &SlabPlacementPlan,
        epoch: u64,
        max_slab_bytes: Option<u64>,
    ) -> Result<Vec<ExtentPtr>> {
        let extents = packed.extents.clone();
        let slab_id = packed.header.slab_id;
        let payload_bytes = u64::from(packed.header.payload_bytes);
        self.enforce_slab_capacity(max_slab_bytes, payload_bytes)?;
        let record = write_packed_stripe(packed, plan, epoch, &self.transport, &self.directory)?;
        if let Some(log) = &self.meta_log {
            log.record_stripe(&record)?;
        }
        self.cas.register_slab_bytes(slab_id, payload_bytes);

        let mut committed = Vec::with_capacity(extents.len());
        for ext in extents {
            let saved = self.cas.commit_live(ext, Some(epoch))?;
            if let Some(log) = &self.meta_log {
                log.record_commit_live(&saved)?;
            }
            match saved.codec {
                contracts::slab::SlabCodec::Zero => {
                    self.metrics.zero_extents.fetch_add(1, Ordering::Relaxed);
                }
                contracts::slab::SlabCodec::Raw => {
                    self.metrics.raw_extents.fetch_add(1, Ordering::Relaxed);
                }
                contracts::slab::SlabCodec::Zstd => {
                    self.metrics.zstd_extents.fetch_add(1, Ordering::Relaxed);
                }
                contracts::slab::SlabCodec::ZstdDeltaDepth1 => {
                    self.metrics.delta_extents.fetch_add(1, Ordering::Relaxed);
                }
            }
            committed.push(saved);
        }
        Ok(committed)
    }

    fn register_base_candidates(
        &self,
        pending_bases: Vec<(SuperFeatureSketch, ContentId, Bytes)>,
        committed_map: &HashMap<ContentId, ExtentPtr>,
    ) {
        for (sketch, cid, raw_bytes) in pending_bases {
            if let Some(ptr) = committed_map.get(&cid)
                && let Some(base_ptr) = ptr.try_as_delta_base()
            {
                self.sf_index.insert_base(sketch, base_ptr, raw_bytes);
            }
        }
    }

    fn put_chunks_batch<'a>(
        &self,
        chunks: impl Iterator<Item = (&'a [u8], SuperFeatureSketch)>,
    ) -> Result<Vec<ExtentPtr>> {
        let max_slab_bytes = self.effective_max_slab_bytes();
        let mut packer = self.packer.lock();
        let mut order: Vec<ContentId> = Vec::new();
        let mut resolved: HashMap<ContentId, ExtentPtr> = HashMap::new();
        let mut rollback_ptrs: Vec<ExtentPtr> = Vec::new();
        let mut pending_bases: Vec<(SuperFeatureSketch, ContentId, Bytes)> = Vec::new();

        let batch_res = (|| -> Result<()> {
            for (raw, sketch) in chunks {
                let cid = CasIndex::hash_plaintext(raw);
                order.push(cid);
                if let std::collections::hash_map::Entry::Occupied(mut entry) = resolved.entry(cid)
                    && let Some(hit) = self.cas.lookup_live_and_pin(cid)
                {
                    if let Some(log) = &self.meta_log {
                        log.record_pin(cid)?;
                    }
                    rollback_ptrs.push(hit);
                    entry.insert(hit);
                    continue;
                }
                match self.ingest_chunk_into_packer(
                    raw,
                    sketch,
                    max_slab_bytes,
                    &mut packer,
                    &mut pending_bases,
                )? {
                    EitherExtent::Ready(ptr) => {
                        rollback_ptrs.push(ptr);
                        resolved.insert(cid, ptr);
                    }
                    EitherExtent::Flushed { from_flush } => {
                        for ptr in from_flush {
                            rollback_ptrs.push(ptr);
                            resolved.insert(ptr.content_id, ptr);
                        }
                    }
                    EitherExtent::Staged => {}
                }
            }

            for ptr in self.flush_packer_with_cap(&mut packer, max_slab_bytes)? {
                rollback_ptrs.push(ptr);
                resolved.insert(ptr.content_id, ptr);
            }
            Ok(())
        })();

        if let Err(err) = batch_res {
            packer.discard_pending();
            drop(packer);
            for ptr in rollback_ptrs {
                let _ = self.release_extent(&ptr);
            }
            return Err(err);
        }
        drop(packer);

        self.register_base_candidates(pending_bases, &resolved);

        let mut out = Vec::with_capacity(order.len());
        for cid in order {
            let ptr = resolved.get(&cid).copied().ok_or_else(|| {
                Error::backend_message("missing ExtentPtr after SlabFabric stripe flush")
            })?;
            out.push(ptr);
        }
        Ok(out)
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

enum EitherExtent {
    Ready(ExtentPtr),
    Flushed { from_flush: Vec<ExtentPtr> },
    Staged,
}

impl SlabPort for SlabFabric {
    fn put_chunk(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let sketch = sketch_chunk(raw)?;
        let mut ptrs = self.put_chunks_batch(std::iter::once((raw, sketch)))?;
        ptrs.pop()
            .ok_or_else(|| Error::backend_message("put_chunk returned empty result"))
    }

    fn put_stream_fastcdc(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let params = self.config.read().fastcdc_params;
        let mut chunks: Vec<(Vec<u8>, SuperFeatureSketch)> = Vec::new();
        slice_stream_fastcdc(input, params, |slice, sketch| {
            chunks.push((slice.to_vec(), sketch));
            Ok(())
        })?;
        if chunks.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        self.put_chunks_batch(chunks.iter().map(|(buf, sk)| (buf.as_slice(), *sk)))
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
        self.put_chunks_batch(frames.into_iter())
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
        if ptr.codec != contracts::slab::SlabCodec::Zero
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
