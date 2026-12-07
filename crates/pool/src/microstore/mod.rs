//! Physical disk-to-Micro-Store linear scaling, shared-fabric composition, and consistent routing.
//!
//! Each physical disk maps to one or more independent [`MicroStoreShard`] instances:
//! - [`MediaClass::Hdd`] ALWAYS maps to strictly `1` Micro-Store per disk.
//! - [`MediaClass::Ssd`] and [`MediaClass::Nvme`] map to `shards_override.unwrap_or(...)`
//!   independent Micro-Stores, each backed by a self-contained 4-region block container
//!   (when `approval_root` is `None`) or legacy approval directories with zero cross-shard lock contention.
#![forbid(unsafe_code)]

mod health;
#[cfg(test)]
mod tests;

use crate::Pool;
use arc_swap::ArcSwap;
use contracts::replication::ReplicaId;
use model::{CachePadded, DatasetId, Error, Result};
use placement::MediaClass;
use replication::slab::SlabFabric;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
use std::{
    collections::BTreeSet,
    fs,
    ops::Deref,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU32, Ordering},
    },
};
use volume::{Limits, Store, block_container::BlockSlabRegion, device::Group};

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MicroStoreConfig {
    pub approval_root: Option<PathBuf>,
    pub limits: Limits,
    pub nvme_shards_per_disk: usize,
    pub ssd_shards_per_disk: usize,
}

impl Default for MicroStoreConfig {
    fn default() -> Self {
        Self {
            approval_root: None,
            limits: Limits::default(),
            nvme_shards_per_disk: 1,
            ssd_shards_per_disk: 1,
        }
    }
}

impl MicroStoreConfig {
    /// Validate configuration bounds.
    pub fn validate(&self) -> Result<()> {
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
    pub slab_region: Option<Arc<BlockSlabRegion>>,
    pub store: Arc<Store>,
    pub pool: Arc<Pool>,
    pub(crate) health: health::ShardHealthState,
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

    pub fn config(&self) -> &MicroStoreConfig {
        &self.config
    }

    /// Borrow the currently mounted [`MicroStoreShard`] slice via wait-free `ArcSwap::load()`.
    pub fn shards(&self) -> impl Deref<Target = [Arc<MicroStoreShard>]> + '_ {
        ShardSliceGuard(self.shards.load())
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

fn validate_disk_spec(disk: &DiskSpec) -> Result<()> {
    if disk.disk_id.is_empty()
        || disk.disk_id.len() > MAX_DISK_ID_BYTES
        || disk.disk_id == "."
        || disk.disk_id == ".."
        || !disk
            .disk_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "invalid MicroStore DiskSpec disk_id".into(),
        ));
    }
    if disk.control_path.as_os_str().is_empty() {
        return Err(Error::InvalidArgument(
            "MicroStore DiskSpec control_path must not be empty".into(),
        ));
    }
    Ok(())
}

fn open_disk_shards(
    config: &MicroStoreConfig,
    disk: DiskSpec,
    image_capacity: u64,
    fabric: Option<&Arc<SlabFabric>>,
    next_shard_id: &mut u32,
) -> Result<Vec<Arc<MicroStoreShard>>> {
    let count = config.shard_count_for(&disk)?;
    let mut created = Vec::with_capacity(count);
    let mut id_cursor = *next_shard_id;
    let media_class = disk.media_class;
    let mut disk_id = disk.disk_id;

    let disk_approval_root = config
        .approval_root
        .as_ref()
        .map(|root| -> Result<PathBuf> {
            fs::create_dir_all(root)?;
            let disk_dir = root.join(&disk_id);
            fs::create_dir_all(&disk_dir)?;
            Ok(disk_dir)
        })
        .transpose()?;

    let targets = resolve_shard_targets(disk.control_path, disk.devices, count)?;
    for (local_idx, paths) in targets.into_iter().enumerate() {
        let shard_id = id_cursor;
        id_cursor = id_cursor.checked_add(1).ok_or(Error::ResourceExhausted(
            "micro-store shard_id overflow".into(),
        ))?;
        let approval_dir = disk_approval_root
            .as_ref()
            .map(|dir| dir.join(format!("shard-{local_idx:03}")));
        if let Some(dir) = &approval_dir {
            fs::create_dir_all(dir)?;
        }
        let pool = Arc::new(open_or_create_pool(
            &paths,
            approval_dir.as_deref(),
            image_capacity,
            config.limits.clone(),
            fabric.cloned(),
        )?);
        let store = pool.raw_store();
        let container = store.block_container();
        let replica_id = container
            .as_ref()
            .map_or_else(|| ReplicaId(store.id()), |c| ReplicaId(c.replica_id()));
        let slab_region = container.map(|c| Arc::clone(c.slab_region()));
        let shard_disk_id = if local_idx + 1 == count {
            std::mem::take(&mut disk_id)
        } else {
            disk_id.clone()
        };
        created.push(Arc::new(MicroStoreShard {
            shard_id,
            disk_id: shard_disk_id,
            media_class,
            replica_id,
            slab_region,
            store,
            pool,
            health: health::ShardHealthState::new(),
        }));
    }

    *next_shard_id = id_cursor;
    Ok(created)
}

fn resolve_shard_targets(
    control_path: PathBuf,
    devices: Vec<PathBuf>,
    count: usize,
) -> Result<Vec<Vec<PathBuf>>> {
    if count == 1 {
        return match fs::symlink_metadata(&control_path) {
            Ok(m) if m.is_dir() => {
                let shard_dir = control_path.join("shard-000");
                fs::create_dir_all(&shard_dir)?;
                Ok(vec![vec![shard_dir.join("pool.img")]])
            }
            _ if devices.is_empty() => Ok(vec![vec![control_path]]),
            _ => Ok(vec![devices]),
        };
    }

    if devices.len() == count {
        let unique: BTreeSet<&PathBuf> = devices.iter().collect();
        if unique.len() == count {
            return Ok(devices.into_iter().map(|p| vec![p]).collect());
        }
    }

    let base_dir = match fs::symlink_metadata(&control_path) {
        Ok(m) if m.is_dir() => control_path,
        Ok(m) if m.is_file() => {
            let mut os = control_path.into_os_string();
            os.push(".shards");
            PathBuf::from(os)
        }
        Ok(_) => {
            return Err(Error::InvalidArgument(
                "multi-shard raw block disk requires K distinct device paths or a mounted directory".into(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => control_path,
        Err(err) => return Err(err.into()),
    };

    fs::create_dir_all(&base_dir)?;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let shard_dir = base_dir.join(format!("shard-{idx:03}"));
        fs::create_dir_all(&shard_dir)?;
        out.push(vec![shard_dir.join("pool.img")]);
    }
    Ok(out)
}

fn open_or_create_pool(
    paths: &[PathBuf],
    approval_dir: Option<&Path>,
    image_capacity: u64,
    limits: Limits,
    fabric: Option<Arc<SlabFabric>>,
) -> Result<Pool> {
    let Some(primary) = paths.first() else {
        return Err(Error::InvalidArgument(
            "micro-store shard requires at least one device path".into(),
        ));
    };
    match fs::metadata(primary) {
        Ok(meta) if meta.is_file() => {
            Pool::open_with_approval_and_fabric(paths, approval_dir, limits, fabric)
        }
        Ok(_) => match Pool::open_with_approval_and_fabric(
            paths,
            approval_dir,
            limits.clone(),
            fabric.clone(),
        ) {
            Ok(pool) => Ok(pool),
            Err(_) if paths.len() == 1 => {
                let (group, explicit) = match approval_dir {
                    Some(dir) => (
                        Group::format_raw_if_blank(primary)?,
                        Some(dir.to_path_buf()),
                    ),
                    None => (Group::format_self_contained_raw_if_blank(primary)?, None),
                };
                Pool::initialize_with_fabric(group, explicit, limits, fabric)
            }
            Err(err) => Err(err),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if paths.len() != 1 {
                return Err(Error::InvalidArgument(
                    "multi-device micro-store shard paths must already exist".into(),
                ));
            }
            if let Some(parent) = primary.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let (group, explicit) = match approval_dir {
                Some(dir) => (
                    Group::create_image(primary, image_capacity)?,
                    Some(dir.to_path_buf()),
                ),
                None => (
                    Group::create_self_contained_image(primary, image_capacity)?,
                    None,
                ),
            };
            Pool::initialize_with_fabric(group, explicit, limits, fabric)
        }
        Err(err) => Err(err.into()),
    }
}
