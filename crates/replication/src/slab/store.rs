//! Core `SlabFabric` orchestrator implementing `contracts::slab::SlabPort`
//! across Stages A (`FastCDC`), B (`BLAKE3 CAS`), C (`Entropy + Depth-1 Delta/Zstd`),
//! D (`64 KiB` Stripe Packer + Adaptive `1x / RS / LRC` `q = k + f`), and `S3-FIFO` reads.
#![forbid(unsafe_code)]

use super::{
    cache::{SlabCacheStats, SlabS3FifoCache},
    cas::CasIndex,
    codec::{EncodedChunk, SuperFeatureIndex, encode_chunk},
    format::SlabErasureProfile,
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
    pub fastcdc_params: FastCdcParams,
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
            fastcdc_params: FastCdcParams::DEFAULT,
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
    transport: Arc<dyn SlabShardTransport>,
    cas: Arc<CasIndex>,
    sf_index: Arc<SuperFeatureIndex>,
    packer: Mutex<StripePacker>,
    slab_plans: Mutex<HashMap<SlabId, SlabPlacementPlan>>,
    directory: Arc<SlabDirectory>,
    cache: Arc<SlabS3FifoCache>,
    reader: SlabReader,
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
        Ok(Self {
            config: parking_lot::RwLock::new(config),
            transport,
            cas,
            sf_index: Arc::new(SuperFeatureIndex::new(sf_cap)),
            packer: Mutex::new(StripePacker::new(1)),
            slab_plans: Mutex::new(HashMap::new()),
            directory,
            cache,
            reader,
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
                    let flushed = self.commit_packed_stripe(packed, &plan, epoch_at_probe)?;
                    return Ok(EitherExtent::Flushed {
                        from_flush: flushed,
                    });
                }
                Ok(EitherExtent::Staged)
            }
        }
    }

    fn ensure_plan_for_slab(&self, slab_id: SlabId) -> Result<SlabPlacementPlan> {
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

    fn flush_packer_locked(&self, packer: &mut StripePacker) -> Result<Vec<ExtentPtr>> {
        if !packer.has_pending() {
            return Ok(Vec::new());
        }
        let slab_id = packer.active_slab_id();
        let plan = self.ensure_plan_for_slab(slab_id)?;
        let Some(packed) = packer.flush_with_profile(plan.profile)? else {
            return Ok(Vec::new());
        };
        let epoch = self.cas.epoch();
        self.commit_packed_stripe(packed, &plan, epoch)
    }

    fn commit_packed_stripe(
        &self,
        packed: super::packer::PackedStripe,
        plan: &SlabPlacementPlan,
        epoch: u64,
    ) -> Result<Vec<ExtentPtr>> {
        let extents = packed.extents.clone();
        let slab_id = packed.header.slab_id;
        let payload_bytes = u64::from(packed.header.payload_bytes);
        write_packed_stripe(packed, plan, epoch, &self.transport, &self.directory)?;
        self.cas.register_slab_bytes(slab_id, payload_bytes);

        let mut committed = Vec::with_capacity(extents.len());
        for ext in extents {
            let saved = self.cas.commit_live(ext, Some(epoch))?;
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
        let mut packer = self.packer.lock();
        let mut order: Vec<ContentId> = Vec::new();
        let mut resolved: HashMap<ContentId, ExtentPtr> = HashMap::new();
        let mut pending_bases: Vec<(SuperFeatureSketch, ContentId, Bytes)> = Vec::new();

        for (raw, sketch) in chunks {
            let cid = CasIndex::hash_plaintext(raw);
            order.push(cid);
            if let std::collections::hash_map::Entry::Occupied(mut entry) = resolved.entry(cid) {
                // Identical chunk repeated within same batch: check CAS to bump refcount!
                if let Some(hit) = self.cas.lookup_live_and_pin(cid) {
                    entry.insert(hit);
                    continue;
                }
            }
            match self.ingest_chunk_into_packer(raw, sketch, &mut packer, &mut pending_bases)? {
                EitherExtent::Ready(ptr) => {
                    resolved.insert(cid, ptr);
                }
                EitherExtent::Flushed { from_flush } => {
                    for ptr in from_flush {
                        resolved.insert(ptr.content_id, ptr);
                    }
                }
                EitherExtent::Staged => {}
            }
        }

        for ptr in self.flush_packer_locked(&mut packer)? {
            resolved.insert(ptr.content_id, ptr);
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
        self.cas.release_extent(ptr)
    }

    fn compact_eligible_slabs(&self) -> Result<SlabCompactReport> {
        let active_slab = {
            let mut packer = self.packer.lock();
            let active = packer.active_slab_id();
            if let Some((total, live)) = self.cas.slab_usage(active)
                && total > 0
                && live.saturating_mul(100) / total < 50
            {
                self.flush_packer_locked(&mut packer)?;
                packer.rotate_slab();
                None
            } else {
                Some(active)
            }
        };

        let (scanned_slabs, eligible_slabs) = self.cas.eligible_compaction_slabs(active_slab);
        let mut report = SlabCompactReport {
            scanned_slabs,
            eligible_slabs: eligible_slabs.clone(),
            compacted_slabs: 0,
            reclaimed_bytes: 0,
            relocated_extents: 0,
        };

        for old_slab_id in eligible_slabs {
            self.sf_index.invalidate_slab(old_slab_id);
            let live_extents = self.cas.begin_drain_slab(old_slab_id);
            let old_total = self
                .cas
                .slab_usage(old_slab_id)
                .map_or(0, |(total, _)| total);

            let mut relocated_bytes = 0u64;
            for (_cid, old_ptr, _rc) in live_extents {
                // Non-cache-polluting read: compaction MUST NOT evict hot S3-FIFO entries!
                let plaintext = self.get_extent_bypass_cache(&old_ptr)?;
                let sketch = sketch_chunk(&plaintext)?;
                let mut packer = self.packer.lock();
                let epoch = self.cas.epoch();
                let encoded = encode_chunk(&plaintext, sketch, &self.sf_index, |_| false)?;
                let new_ptr = match encoded {
                    EncodedChunk::Zero { raw_len } => ExtentPtr::zero(raw_len),
                    EncodedChunk::Payload {
                        codec,
                        stored_bytes,
                        raw_len,
                        delta_base,
                    } => {
                        let stored_len = stored_bytes.len() as u32;
                        let staged = StagedChunk {
                            content_id: old_ptr.content_id,
                            codec,
                            raw_len,
                            stored_len,
                            delta_base,
                            stored_bytes,
                        };
                        let plan = self.ensure_plan_for_slab(packer.active_slab_id())?;
                        if let Some(packed) = packer.push_chunk(staged, plan.profile)? {
                            let slab_id = packed.header.slab_id;
                            let payload_bytes = u64::from(packed.header.payload_bytes);
                            let mut exts = packed.extents.clone();
                            write_packed_stripe(
                                packed,
                                &plan,
                                epoch,
                                &self.transport,
                                &self.directory,
                            )?;
                            self.cas.register_slab_bytes(slab_id, payload_bytes);
                            exts.pop().ok_or_else(|| {
                                Error::backend_message("compaction relocation failed to flush")
                            })?
                        } else {
                            let mut flushed = self.flush_packer_locked(&mut packer)?;
                            flushed.pop().ok_or_else(|| {
                                Error::backend_message("compaction relocation failed to flush")
                            })?
                        }
                    }
                };
                drop(packer);
                let _ = epoch;
                relocated_bytes = relocated_bytes.saturating_add(u64::from(new_ptr.stored_len));
                self.cas.commit_relocated(&old_ptr, new_ptr)?;
                report.relocated_extents += 1;
            }

            if let Some(loc) = self.directory.remove_slab(old_slab_id) {
                for shard in &loc.shards {
                    self.transport.delete_slab_shard(
                        ReplicaId(shard.replica_id),
                        old_slab_id,
                        shard.shard_index,
                    )?;
                }
            }
            self.slab_plans.lock().remove(&old_slab_id);
            self.cas.mark_slab_retired(old_slab_id);
            report.compacted_slabs += 1;
            report.reclaimed_bytes = report
                .reclaimed_bytes
                .saturating_add(old_total.saturating_sub(relocated_bytes));
        }
        Ok(report)
    }

    fn slab_location(&self, slab_id: SlabId) -> Option<SlabLocation> {
        self.directory.slab_location(slab_id)
    }
}
