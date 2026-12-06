//! Core `SlabFabric` orchestrator implementing `contracts::slab::SlabPort`
//! with pipelined lock-free Stage B/C pre-encoding, `< 200 ns` `StripePacker` staging,
//! intra-batch deduplication, bounded streaming, and `SF-26`/`SF-30` cluster readiness.
#![forbid(unsafe_code)]

use super::{
    cache::{SlabCacheStats, SlabS3FifoCache},
    cas::CasIndex,
    codec::SuperFeatureIndex,
    format::{SlabErasureProfile, SlabStripeHeader},
    meta_log::SlabMetaLog,
    packer::{PackedStripe, StripePacker, replica_slab_prefix},
    reader::{SlabReadOptions, SlabReadStats, SlabReader},
    stripe_writer::{
        SlabDirectory, SlabStripeRecord, StripeWriteFailure, write_packed_stripe_inner,
    },
    topology::{SlabPlacementPlan, plan_slab_placement},
    transport::SlabShardTransport,
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{ContentId, ExtentPtr, SlabCodec, SlabId},
};
use model::{Error, Result, cache::ClockCache, cdc::FastCdcParams};
use parking_lot::{Mutex, RwLock};
use placement::{ClusterMap, replication::ReplicaTarget};
use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};
use volume::Store;

const SLAB_PLAN_CACHE_CAPACITY: usize = 64;
pub(super) const SLAB_STREAM_WINDOW_CHUNKS: usize = 16;
pub(super) const SLAB_STREAM_WINDOW_BYTES: usize = 1024 * 1024;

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
    pub(super) config: Arc<RwLock<SlabFabricConfig>>,
    cached_volume_capacity: AtomicU64,
    replica_prefix: u32,
    next_local_seq: Arc<AtomicU32>,
    unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
    pub(super) transport: Arc<dyn SlabShardTransport>,
    pub(super) cas: Arc<CasIndex>,
    pub(super) sf_index: Arc<SuperFeatureIndex>,
    pub(super) packer: Mutex<StripePacker>,
    pub(super) slab_plans: Mutex<ClockCache<SlabId, Arc<SlabPlacementPlan>>>,
    retired_slabs: RwLock<HashSet<SlabId>>,
    pub(super) directory: Arc<SlabDirectory>,
    cache: Arc<SlabS3FifoCache>,
    pub(super) reader: SlabReader,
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
        let mut config = config;
        config.cluster_map = resolve_cluster_map(&config.targets, config.cluster_map.take())?;
        let sf_cap = config.super_feature_cache_entries;
        let cached_volume_capacity =
            AtomicU64::new(query_volume_capacity(config.volume_store.as_ref()));
        let shared_config = Arc::new(RwLock::new(config));
        let reader = SlabReader::new(
            Arc::clone(&directory),
            Arc::clone(&transport),
            Arc::clone(&cache),
            Arc::clone(&cas),
            Arc::clone(&unhealthy_replicas),
            Arc::clone(&shared_config),
        );
        let packer = StripePacker::with_shared_seq(replica_prefix, Arc::clone(&next_local_seq));
        Ok(Self {
            config: shared_config,
            cached_volume_capacity,
            replica_prefix,
            next_local_seq,
            unhealthy_replicas,
            transport,
            cas,
            sf_index: Arc::new(SuperFeatureIndex::new(sf_cap)),
            packer: Mutex::new(packer),
            slab_plans: Mutex::new(ClockCache::new(SLAB_PLAN_CACHE_CAPACITY)),
            retired_slabs: RwLock::new(HashSet::new()),
            directory,
            cache,
            reader,
            meta_log,
            metrics: WriteMetrics::default(),
        })
    }

    /// Open a standalone single-node local-directory [`SlabFabric`] backed by
    /// [`super::transport::LocalSlabTransport`] and a durable [`SlabMetaLog`] inside `dir`.
    pub fn open_local_dir(
        dir: impl AsRef<std::path::Path>,
        volume_store: Option<Arc<Store>>,
    ) -> Result<Self> {
        let dir = dir.as_ref();
        model::fs::private_dir(dir)?;
        let transport = Arc::new(super::transport::LocalSlabTransport::open(dir)?);
        let target = ReplicaTarget {
            replica: ReplicaId([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            pool: "local-slab".into(),
            node: "local-node".into(),
            zone: None,
            rack: None,
            backing_devices: vec!["local-slab".into()],
            capacity_bytes: 100 * 1024 * 1024 * 1024,
            unavailable_bytes: 0,
            weight: 1,
            media_class: placement::MediaClass::Nvme,
            tier_role: placement::TierRole::Hot,
            labels: Default::default(),
            primary_affinity: 1,
            draining: false,
            unhealthy: false,
        };
        let mut cfg = SlabFabricConfig::new(vec![target]);
        cfg.fault_tolerance = 0;
        cfg.meta_root = Some(dir.to_path_buf());
        cfg.volume_store = volume_store;
        Self::new(cfg, transport)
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
        // Take pending packed chunks and rotate to a fresh slab before installing the new
        // topology, then flush `maybe_packed` under the new healthy topology so retired stripes
        // remap immediately without stalling on dead peers (`SF-25`, `SF-36`).
        let maybe_packed = {
            let mut packer = self.packer.lock();
            let active = packer.active_slab_id();
            let packed = self.take_packer_flush(&mut packer)?;
            self.retired_slabs.write().insert(active);
            packer.rotate_slab();
            packed
        };
        let next_unhealthy: HashSet<ReplicaId> = targets
            .iter()
            .filter(|t| t.unhealthy || t.draining)
            .map(|t| t.replica)
            .collect();
        let cached_map = resolve_cluster_map(&targets, cluster_map)?;
        *self.unhealthy_replicas.write() = next_unhealthy;
        let mut cfg = self.config.write();
        cfg.fault_tolerance = usize::from(targets.len() >= 2);
        cfg.targets = targets;
        cfg.cluster_map = cached_map;
        drop(cfg);
        self.slab_plans.lock().clear();
        if let Some(packed) = maybe_packed {
            self.commit_packed_stripe(
                packed,
                &[],
                self.cas.epoch(),
                self.effective_max_slab_bytes(),
            )?;
        }
        Ok(())
    }

    /// Snapshot the current set of unhealthy/draining replica IDs tracked by this fabric.
    pub fn unhealthy_replicas_snapshot(&self) -> HashSet<ReplicaId> {
        self.unhealthy_replicas.read().clone()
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

    pub(super) fn read_verified_stripe_payload(&self, record: &SlabStripeRecord) -> Result<Bytes> {
        self.reader.read_verified_stripe_payload(record)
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
        if self.retired_slabs.read().contains(&slab_id) || plan.profile != packed.header.profile {
            return self.remap_to_fresh_slab_and_commit(packed, ref_counts, epoch);
        }
        let extents = packed.extents.clone();
        match write_packed_stripe_inner(packed, &plan, epoch, &self.transport, &self.directory) {
            Ok(record) => self.finalize_committed_stripe(&record, extents, ref_counts, epoch),
            Err(failure) => self.degrade_and_commit(failure, ref_counts, epoch),
        }
    }

    fn remap_to_fresh_slab_and_commit(
        &self,
        packed: PackedStripe,
        ref_counts: &[(ContentId, u64)],
        epoch: u64,
    ) -> Result<Vec<ExtentPtr>> {
        let seq = self.next_local_seq.fetch_add(1, Ordering::AcqRel).max(1);
        let new_slab_id = SlabId((u64::from(self.replica_prefix) << 32) | u64::from(seq));
        let new_plan = self.ensure_plan_for_slab(new_slab_id)?;
        let remapped = remap_packed_stripe(packed, new_slab_id, new_plan.profile)?;
        let remapped_extents = remapped.extents.clone();
        match write_packed_stripe_inner(
            remapped,
            &new_plan,
            epoch,
            &self.transport,
            &self.directory,
        ) {
            Ok(record) => {
                self.finalize_committed_stripe(&record, remapped_extents, ref_counts, epoch)
            }
            Err(failure) => self.degrade_and_commit(failure, ref_counts, epoch),
        }
    }

    fn plan_degraded_targets(
        &self,
        slab_id: SlabId,
        failed_replicas: &[ReplicaId],
    ) -> Result<(Vec<ReplicaTarget>, Option<ClusterMap>, SlabPlacementPlan)> {
        let (mut candidate_targets, primary_hint, fault_tolerance) = {
            let cfg = self.config.read();
            (cfg.targets.clone(), cfg.primary_hint, cfg.fault_tolerance)
        };
        for target in &mut candidate_targets {
            if failed_replicas.contains(&target.replica) {
                target.unhealthy = true;
            }
        }
        let candidate_map = resolve_cluster_map(&candidate_targets, None)?;
        let plan = plan_slab_placement(
            slab_id,
            &candidate_targets,
            candidate_map.as_ref(),
            primary_hint,
            fault_tolerance,
        )?;
        Ok((candidate_targets, candidate_map, plan))
    }

    fn degrade_and_commit(
        &self,
        failure: StripeWriteFailure,
        ref_counts: &[(ContentId, u64)],
        epoch: u64,
    ) -> Result<Vec<ExtentPtr>> {
        if failure.failed_replicas.is_empty() {
            return Err(failure.error);
        }
        let seq = self.next_local_seq.fetch_add(1, Ordering::AcqRel).max(1);
        let new_slab_id = SlabId((u64::from(self.replica_prefix) << 32) | u64::from(seq));
        let (candidate_targets, candidate_map, new_plan) =
            self.plan_degraded_targets(new_slab_id, &failure.failed_replicas)?;
        let new_plan = Arc::new(new_plan);

        {
            let mut unhealthy = self.unhealthy_replicas.write();
            for &rep in &failure.failed_replicas {
                unhealthy.insert(rep);
            }
            let mut cfg = self.config.write();
            cfg.targets = candidate_targets;
            cfg.cluster_map = candidate_map;
        }
        self.retired_slabs
            .write()
            .insert(failure.packed.header.slab_id);
        {
            let mut plans = self.slab_plans.lock();
            plans.clear();
            plans.insert(new_slab_id, Arc::clone(&new_plan));
        }
        {
            let mut packer = self.packer.lock();
            if packer.active_slab_id() == failure.packed.header.slab_id {
                packer.rotate_slab();
            }
        }

        let remapped = remap_packed_stripe(*failure.packed, new_slab_id, new_plan.profile)?;
        let remapped_extents = remapped.extents.clone();
        let record = match write_packed_stripe_inner(
            remapped,
            &new_plan,
            epoch,
            &self.transport,
            &self.directory,
        ) {
            Ok(record) => record,
            Err(f) => {
                if !f.failed_replicas.is_empty()
                    && let Err(plan_err) =
                        self.plan_degraded_targets(new_slab_id, &f.failed_replicas)
                {
                    return Err(plan_err);
                }
                return Err(f.error);
            }
        };
        self.finalize_committed_stripe(&record, remapped_extents, ref_counts, epoch)
    }

    fn finalize_committed_stripe(
        &self,
        record: &SlabStripeRecord,
        extents: Vec<ExtentPtr>,
        ref_counts: &[(ContentId, u64)],
        epoch: u64,
    ) -> Result<Vec<ExtentPtr>> {
        self.cas.register_slab_bytes(
            record.header.slab_id,
            u64::from(record.header.payload_bytes),
        );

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
            log.record_stripe_and_commits(record, &committed_with_refs)?;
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

fn remap_packed_stripe(
    mut packed: PackedStripe,
    new_slab_id: SlabId,
    new_profile: SlabErasureProfile,
) -> Result<PackedStripe> {
    let old_header = packed.header;
    let payload_len = old_header.payload_bytes as usize;
    let (shard_bytes, padded_stripe_bytes) =
        StripePacker::stripe_geometry(payload_len, new_profile.data_shards())?;
    packed.stripe_bytes.truncate(payload_len);
    packed.stripe_bytes.resize(padded_stripe_bytes as usize, 0);
    let old_logical_offset = old_header.logical_offset;
    for ext in &mut packed.extents {
        ext.slab_id = new_slab_id;
        ext.byte_offset -= old_logical_offset;
    }
    packed.header = SlabStripeHeader {
        version: SlabStripeHeader::VERSION,
        slab_id: new_slab_id,
        stripe_index: 0,
        logical_offset: 0,
        payload_bytes: old_header.payload_bytes,
        padded_stripe_bytes,
        shard_bytes,
        profile: new_profile,
        payload_digest: old_header.payload_digest,
    };
    Ok(packed)
}
