//! Physical disk-to-Micro-Store linear scaling, shared-fabric composition, and consistent routing.
//!
//! Each physical disk maps to one or more independent [`MicroStoreShard`] instances:
//! - [`MediaClass::Hdd`] ALWAYS maps to strictly `1` Micro-Store per disk.
//! - [`MediaClass::Ssd`] and [`MediaClass::Nvme`] map to `shards_override.unwrap_or(...)`
//!   independent Micro-Stores, each backed by a self-contained 4-region block container
//!   (when `approval_root` is `None`) or legacy approval directories with zero cross-shard lock contention.
#![forbid(unsafe_code)]

mod health;
mod provision;
#[cfg(test)]
mod tests;

use crate::{
    Pool,
    approval::{Owner, Runtime},
};
use arc_swap::ArcSwap;
use contracts::{replication::ReplicaId, storage::KvDurabilityPort};
use model::{CachePadded, DatasetId, Error, Result};
use placement::MediaClass;
use provision::open_disk_shards;
use replication::slab::SlabFabric;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
use std::{
    collections::BTreeSet,
    ops::Deref,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU32, Ordering},
    },
};
use volume::{Limits, Store, StoreRuntimeProfile, block_container::BlockSlabRegion};

/// Parameters for binding Shard `0` directly to an already-open primary [`crate::approval::Owner`]
/// alongside optional additional independent physical disks.
pub struct PrimaryMicroStoreSpec {
    pub config: MicroStoreConfig,
    pub primary_owner: Arc<crate::approval::Owner>,
    pub primary_disk_id: String,
    pub primary_media_class: MediaClass,
    pub extra_disks: Vec<DiskSpec>,
    pub image_capacity: u64,
    pub fabric: Option<Arc<SlabFabric>>,
}

/// Default image capacity (64 MiB sparse) when provisioning new Micro-Store shard images.
pub const DEFAULT_SHARD_IMAGE_CAPACITY: u64 = 64 << 20;

const MAX_DISK_ID_BYTES: usize = 128;

/// Physical disk specification registered with [`MicroStoreRouter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskSpec {
    pub disk_id: String,
    pub control_path: PathBuf,
    pub devices: Vec<PathBuf>,
    pub media_class: MediaClass,
    pub shards_override: Option<usize>,
}

/// Configuration controlling Micro-Store provisioning per media class.
#[derive(Clone, Debug)]
pub struct MicroStoreConfig {
    pub approval_root: Option<PathBuf>,
    pub limits: Limits,
    pub runtime_profile: StoreRuntimeProfile,
    pub nvme_shards_per_disk: usize,
    pub ssd_shards_per_disk: usize,
}

impl Default for MicroStoreConfig {
    fn default() -> Self {
        let limits = Limits::default();
        let runtime_profile = StoreRuntimeProfile::from_limits(&limits);
        Self {
            approval_root: None,
            limits,
            runtime_profile,
            nvme_shards_per_disk: 1,
            ssd_shards_per_disk: 1,
        }
    }
}

impl MicroStoreConfig {
    /// Validate configuration bounds.
    pub fn validate(&self) -> Result<()> {
        self.runtime_profile.validate()?;
        if self.nvme_shards_per_disk == 0 || self.ssd_shards_per_disk == 0 {
            return Err(Error::InvalidArgument(
                "micro-store shards per disk must be >= 1".into(),
            ));
        }
        if let Some(root) = &self.approval_root
            && (!root.is_absolute() || root.as_os_str().is_empty())
        {
            return Err(Error::InvalidArgument(
                "micro-store approval_root must be an absolute path".into(),
            ));
        }
        Ok(())
    }

    /// Resolve the number of independent Micro-Store shards created for `disk`.
    ///
    /// [`MediaClass::Hdd`] ALWAYS yields `1` shard per disk regardless of `shards_override`.
    pub fn shard_count_for(&self, disk: &DiskSpec) -> Result<usize> {
        if disk.shards_override == Some(0) {
            return Err(Error::InvalidArgument(
                "micro-store shards_override must be >= 1".into(),
            ));
        }
        let count = match disk.media_class {
            MediaClass::Hdd => 1,
            MediaClass::Ssd => disk.shards_override.unwrap_or(self.ssd_shards_per_disk),
            MediaClass::Nvme => disk.shards_override.unwrap_or(self.nvme_shards_per_disk),
        };
        if count == 0 {
            return Err(Error::InvalidArgument(
                "micro-store shard count must be >= 1".into(),
            ));
        }
        Ok(count)
    }
}

/// One independent Micro-Store shard owning its own COW root, approval journal, and physical I/O.
pub struct MicroStoreShard {
    pub shard_id: u32,
    pub disk_id: String,
    pub media_class: MediaClass,
    pub replica_id: ReplicaId,
    pub slab_region: Arc<BlockSlabRegion>,
    pub store: Arc<Store>,
    /// First-class shared-approval serving [`Owner`] backed by this shard's embedded
    /// `BlockContainer` approval lanes (`ApprovalLane0` / `ApprovalLane1`).
    pub owner: Arc<Owner>,
    pub(crate) health: health::ShardHealthState,
}

impl MicroStoreShard {
    /// Borrow the underlying [`Pool`] owned by this shard's [`Owner`].
    pub fn pool(&self) -> &Pool {
        self.owner.pool()
    }

    /// Borrow this shard's Tier-1 [`Runtime`].
    pub fn runtime(&self) -> &Arc<Runtime> {
        self.owner.runtime()
    }

    /// Return this shard's canonical [`KvDurabilityPort`] backed by its [`Runtime`].
    pub fn kv_durability(&self) -> Arc<dyn KvDurabilityPort> {
        Arc::clone(self.owner.runtime()) as Arc<dyn KvDurabilityPort>
    }

    /// Return this shard's approved user object service.
    pub fn user_objects(&self) -> Arc<dyn contracts::ObjectService> {
        self.owner.user_objects()
    }

    /// Return a tenant-scoped protocol object service (`tenant:s3-parts`, `tenant:web-multipart-parts`).
    pub fn tenant_protocol_objects(
        &self,
        scope: &str,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        self.owner.tenant_protocol_objects(scope)
    }

    /// Return a system-scoped protocol object service (`protocol:registry`).
    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn contracts::ObjectService>> {
        self.owner.protocol_objects(scope)
    }

    /// Open or create a POSIX filesystem on this shard through its [`Owner`].
    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<crate::Files>> {
        self.owner.filesystem(dataset, create)
    }

    /// Open or create a `FilesPort` on this shard through its [`Owner`].
    pub fn files_port(
        &self,
        dataset: DatasetId,
        create: bool,
    ) -> Result<Arc<dyn contracts::files::FilesPort>> {
        Ok(self.filesystem(dataset, create)?)
    }

    /// Open an approved [`crate::approval::Block`] handle on this shard.
    pub fn block_owner(&self, shard: contracts::routing::ShardId) -> crate::approval::Block {
        self.owner.runtime().block_owner(shard)
    }

    /// Open a shard-scoped [`crate::projection::ProjectionStore`] wired to this shard's [`KvDurabilityPort`].
    pub fn projection_store(&self) -> crate::projection::ProjectionStore {
        self.owner
            .pool()
            .projection_store()
            .with_durability(self.kv_durability())
    }

    /// Open a shard-scoped [`crate::branch::BranchStore`] wired to this shard's [`Runtime`].
    pub fn branch_store(&self) -> crate::branch::BranchStore {
        crate::branch::BranchStore::with_runtime(
            Arc::clone(&self.store),
            Arc::clone(self.owner.runtime()),
        )
    }
}

/// Borrowed guard exposing the currently mounted [`MicroStoreShard`] slice without incrementing `Arc` refcounts.
struct ShardSliceGuard(arc_swap::Guard<Arc<Vec<Arc<MicroStoreShard>>>>);

impl Deref for ShardSliceGuard {
    type Target = [Arc<MicroStoreShard>];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0.as_slice()
    }
}

/// Consistent BLAKE3 router across physical-disk-backed [`MicroStoreShard`] instances with
/// live hot-disk addition and per-shard health isolation.
pub struct MicroStoreRouter {
    shards: CachePadded<ArcSwap<Vec<Arc<MicroStoreShard>>>>,
    config: MicroStoreConfig,
    image_capacity: u64,
    shared_fabric: Option<Arc<SlabFabric>>,
    next_shard_id: CachePadded<AtomicU32>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
    registered_disks: Mutex<BTreeSet<String>>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
    add_lock: Mutex<()>,
}

impl MicroStoreRouter {
    /// Open or provision Micro-Store shards for `disks` using [`DEFAULT_SHARD_IMAGE_CAPACITY`].
    pub fn open(config: MicroStoreConfig, disks: Vec<DiskSpec>) -> Result<Self> {
        Self::open_with_image_capacity(config, disks, DEFAULT_SHARD_IMAGE_CAPACITY)
    }

    /// Open or provision Micro-Store shards for `disks` with an explicit new-image `image_capacity`.
    pub fn open_with_image_capacity(
        config: MicroStoreConfig,
        disks: Vec<DiskSpec>,
        image_capacity: u64,
    ) -> Result<Self> {
        Self::open_with_fabric(config, disks, image_capacity, None)
    }

    /// Open or provision Micro-Store shards sharing one node-wide [`SlabFabric`] across all shards.
    pub fn open_with_fabric(
        config: MicroStoreConfig,
        disks: Vec<DiskSpec>,
        image_capacity: u64,
        fabric: Option<Arc<SlabFabric>>,
    ) -> Result<Self> {
        config.validate()?;
        if disks.is_empty() {
            return Err(Error::InvalidArgument(
                "micro-store router requires at least one DiskSpec".into(),
            ));
        }
        let mut initial_shards = Vec::new();
        let mut seen_disks = BTreeSet::new();
        let mut next_id = 0u32;

        for disk in disks {
            validate_disk_spec(&disk)?;
            if !seen_disks.insert(disk.disk_id.clone()) {
                return Err(Error::InvalidArgument(
                    "duplicate disk_id in MicroStoreRouter::open".into(),
                ));
            }
            initial_shards.extend(open_disk_shards(
                &config,
                disk,
                image_capacity,
                fabric.as_ref(),
                &mut next_id,
            )?);
        }

        Ok(Self {
            shards: CachePadded::new(ArcSwap::from_pointee(initial_shards)),
            config,
            image_capacity,
            shared_fabric: fabric,
            next_shard_id: CachePadded::new(AtomicU32::new(next_id)),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            registered_disks: Mutex::new(seen_disks),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            add_lock: Mutex::new(()),
        })
    }

    /// Open a router whose Shard `0` binds directly to an already-open primary
    /// [`crate::approval::Owner`] (zero double-opening of Disk 0), optionally accompanied by
    /// additional independent physical `extra_disks` sharing `fabric`.
    pub fn open_with_primary_and_fabric(spec: PrimaryMicroStoreSpec) -> Result<Self> {
        let PrimaryMicroStoreSpec {
            config,
            primary_owner,
            primary_disk_id,
            primary_media_class,
            extra_disks,
            image_capacity,
            fabric,
        } = spec;
        config.validate()?;
        validate_disk_id(&primary_disk_id)?;
        let store = primary_owner.raw_store();
        primary_owner.runtime().set_shard_id(0);
        let container = store.block_container();
        let replica_id = ReplicaId(container.replica_id());
        let slab_region = Arc::clone(container.slab_region());

        let mut seen_disks = BTreeSet::new();
        seen_disks.insert(primary_disk_id.clone());
        let mut initial_shards = vec![Arc::new(MicroStoreShard {
            shard_id: 0,
            disk_id: primary_disk_id,
            media_class: primary_media_class,
            replica_id,
            slab_region,
            store,
            owner: primary_owner,
            health: health::ShardHealthState::new(),
        })];
        let mut next_id = 1u32;

        for disk in extra_disks {
            validate_disk_spec(&disk)?;
            if !seen_disks.insert(disk.disk_id.clone()) {
                return Err(Error::InvalidArgument(
                    "duplicate disk_id in MicroStoreRouter::open_with_primary_and_fabric".into(),
                ));
            }
            initial_shards.extend(open_disk_shards(
                &config,
                disk,
                image_capacity,
                fabric.as_ref(),
                &mut next_id,
            )?);
        }

        Ok(Self {
            shards: CachePadded::new(ArcSwap::from_pointee(initial_shards)),
            config,
            image_capacity,
            shared_fabric: fabric,
            next_shard_id: CachePadded::new(AtomicU32::new(next_id)),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            registered_disks: Mutex::new(seen_disks),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            add_lock: Mutex::new(()),
        })
    }

    /// Construct a single-shard router bound directly to `primary_owner` (zero double-opening).
    pub fn for_primary_owner(primary_owner: Arc<crate::approval::Owner>) -> Result<Self> {
        Self::open_with_primary_and_fabric(PrimaryMicroStoreSpec {
            config: MicroStoreConfig::default(),
            primary_owner,
            primary_disk_id: "disk-00".into(),
            primary_media_class: MediaClass::Nvme,
            extra_disks: Vec::new(),
            image_capacity: DEFAULT_SHARD_IMAGE_CAPACITY,
            fabric: None,
        })
    }

    pub fn config(&self) -> &MicroStoreConfig {
        &self.config
    }

    /// Borrow the currently mounted [`MicroStoreShard`] slice via wait-free `ArcSwap::load()`.
    pub fn shards(&self) -> impl Deref<Target = [Arc<MicroStoreShard>]> + '_ {
        ShardSliceGuard(self.shards.load())
    }

    /// Return Shard `0` (the primary Raft-anchor shard of this node).
    pub fn primary_shard(&self) -> Arc<MicroStoreShard> {
        let shards = self.shards.load();
        debug_assert!(!shards.is_empty());
        Arc::clone(&shards[0])
    }

    /// Return Shard `0`'s serving [`Owner`].
    pub fn primary_owner(&self) -> Arc<Owner> {
        Arc::clone(&self.primary_shard().owner)
    }

    /// Lookup a mounted shard by its numeric `shard_id`.
    pub fn shard_by_id(&self, shard_id: u32) -> Option<Arc<MicroStoreShard>> {
        self.shards
            .load()
            .iter()
            .find(|s| s.shard_id == shard_id)
            .cloned()
    }

    /// Install the multi-shard `GJS1` projection hook on Shard `0`'s [`Runtime`] using a `Weak`
    /// back-reference (zero `Arc` cycle) so committed secondary-shard Raft entries project
    /// deterministically onto `shard_by_id(shard_id)`.
    pub fn install_shard_replication_router(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let hook: crate::approval::ShardProjectHook = Arc::new(move |shard_id, entry| {
            let router = weak.upgrade().ok_or_else(|| {
                Error::OutcomeUnknown("MicroStoreRouter closed during shard projection".into())
            })?;
            let shard = router.shard_by_id(shard_id).ok_or_else(|| {
                Error::Conflict(
                    format!("routed Tier-1 entry targets unknown MicroStoreShard {shard_id}")
                        .into(),
                )
            })?;
            shard.owner.runtime().apply_routed_entry(entry)
        });
        self.primary_shard()
            .owner
            .runtime()
            .set_shard_project_hook(hook);
    }

    /// Project any committed unprojected local tail on secondary shards (`shard_id > 0`) after
    /// restart (secondary shards only ever persist entries already committed by Raft).
    pub fn project_secondary_tails(&self) -> Result<()> {
        for shard in self.shards.load().iter() {
            if shard.shard_id > 0 {
                let rt = shard.owner.runtime();
                let last = rt.last_order();
                if last > rt.projected_order() {
                    rt.project_through(last)?;
                }
            }
        }
        Ok(())
    }

    /// Fence all shards (`0..K-1`) into Tier-1 Follower mode.
    pub fn set_all_follower_mode(&self) {
        for shard in self.shards.load().iter() {
            shard.owner.runtime().set_follower_mode();
        }
    }

    /// Attach a Tier-1 Primary [`replication::QuorumCoordinator`] to every shard (`0..K-1`).
    pub fn attach_quorum_all(&self, coord: &Arc<replication::QuorumCoordinator>) -> Result<()> {
        for shard in self.shards.load().iter() {
            shard.owner.runtime().attach_quorum(Arc::clone(coord))?;
        }
        Ok(())
    }

    /// Atomically install/hot-swap `coord` across all shards (`0..K-1`), returning Shard `0`'s
    /// previous coordinator if any.
    pub fn replace_quorum_all(
        &self,
        coord: &Arc<replication::QuorumCoordinator>,
    ) -> Option<Arc<replication::QuorumCoordinator>> {
        let mut prev_primary = None;
        for shard in self.shards.load().iter() {
            let old = shard.owner.runtime().replace_quorum(Arc::clone(coord));
            if shard.shard_id == 0 {
                prev_primary = old;
            }
        }
        prev_primary
    }

    /// Demote all shards (`0..K-1`) to Tier-1 Follower mode, returning Shard `0`'s previous
    /// coordinator if any.
    pub fn demote_all_to_follower(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        let mut prev_primary = None;
        for shard in self.shards.load().iter() {
            let old = shard.owner.runtime().demote_to_follower();
            if shard.shard_id == 0 {
                prev_primary = old;
            }
        }
        prev_primary
    }

    /// Deterministically route an arbitrary byte `key` via BLAKE3 rendezvous hashing.
    pub fn shard_for_key(&self, key: &[u8]) -> Arc<MicroStoreShard> {
        self.route_with_domain(b"gamja/microstore/key/v1", key)
    }

    /// Deterministically route a [`DatasetId`] via BLAKE3 rendezvous hashing.
    pub fn shard_for_dataset(&self, id: DatasetId) -> Arc<MicroStoreShard> {
        self.route_with_domain(b"gamja/microstore/dataset/v1", &id.0.to_be_bytes())
    }

    fn lock_disks(&self) -> Result<MutexGuard<'_, BTreeSet<String>>> {
        self.registered_disks
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store disk registry lock poisoned".into()))
    }

    /// Dynamically attach a new physical disk live without shutting down or blocking existing shards.
    pub fn add_disk(&self, disk: DiskSpec) -> Result<Vec<u32>> {
        validate_disk_spec(&disk)?;
        let _add_guard = self
            .add_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store add_disk lock poisoned".into()))?;

        if self.lock_disks()?.contains(&disk.disk_id) {
            return Err(Error::Conflict(
                format!(
                    "disk '{}' is already registered in MicroStoreRouter",
                    disk.disk_id
                )
                .into(),
            ));
        }

        let mut candidate_next_id = self.next_shard_id.load(Ordering::Acquire);
        let disk_id = disk.disk_id.clone();
        let new_shards = open_disk_shards(
            &self.config,
            disk,
            self.image_capacity,
            self.shared_fabric.as_ref(),
            &mut candidate_next_id,
        )?;
        let added_ids: Vec<u32> = new_shards.iter().map(|s| s.shard_id).collect();
        let primary_rt = self.primary_shard().owner.runtime().clone();
        if let Some(coord) = primary_rt.quorum() {
            for shard in &new_shards {
                shard.owner.runtime().attach_quorum(Arc::clone(&coord))?;
            }
        } else if primary_rt.is_follower() {
            for shard in &new_shards {
                shard.owner.runtime().set_follower_mode();
            }
        }
        self.lock_disks()?.insert(disk_id);

        // Swap the live Arc<Vec<...>> atomically after all disk I/O has completed.
        let current = self.shards.load();
        let mut updated = Vec::with_capacity(current.len() + new_shards.len());
        updated.extend(current.iter().cloned());
        updated.extend(new_shards);
        self.shards.store(Arc::new(updated));
        self.next_shard_id
            .store(candidate_next_id, Ordering::Release);

        Ok(added_ids)
    }

    fn route_with_domain(&self, domain: &[u8], key: &[u8]) -> Arc<MicroStoreShard> {
        let shards = self.shards.load();
        debug_assert!(!shards.is_empty());
        rendezvous_select(shards.iter(), domain, key).unwrap_or_else(|| Arc::clone(&shards[0]))
    }
}

pub(crate) fn rendezvous_select<'a>(
    shards: impl Iterator<Item = &'a Arc<MicroStoreShard>>,
    domain: &[u8],
    key: &[u8],
) -> Option<Arc<MicroStoreShard>> {
    let mut best: Option<(u64, u32, &'a Arc<MicroStoreShard>)> = None;
    for shard in shards {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        hasher.update(&shard.shard_id.to_be_bytes());
        hasher.update(key);
        let digest = hasher.finalize();
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *digest.as_bytes();
        let score = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let rank = (score, shard.shard_id);
        if best.is_none_or(|(bs, bi, _)| rank > (bs, bi)) {
            best = Some((score, shard.shard_id, shard));
        }
    }
    best.map(|(_, _, shard)| Arc::clone(shard))
}

fn validate_disk_id(disk_id: &str) -> Result<()> {
    if disk_id.is_empty()
        || disk_id.len() > MAX_DISK_ID_BYTES
        || disk_id == "."
        || disk_id == ".."
        || !disk_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "invalid MicroStore DiskSpec disk_id".into(),
        ));
    }
    Ok(())
}

fn validate_disk_spec(disk: &DiskSpec) -> Result<()> {
    validate_disk_id(&disk.disk_id)?;
    if disk.control_path.as_os_str().is_empty() {
        return Err(Error::InvalidArgument(
            "MicroStore DiskSpec control_path must not be empty".into(),
        ));
    }
    Ok(())
}
