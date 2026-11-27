//! Physical disk-to-Micro-Store linear scaling and consistent routing.
//!
//! Each physical disk maps to one or more independent [`MicroStoreShard`] instances:
//! - [`MediaClass::Hdd`] ALWAYS maps to strictly `1` Micro-Store per disk.
//! - [`MediaClass::Ssd`] and [`MediaClass::Nvme`] map to `shards_override.unwrap_or(...)`
//!   independent Micro-Stores, each backed by its own directory/image, COW root,
//!   `OverlayWal`/approval journal, and physical I/O with zero cross-shard mutex contention.
#![forbid(unsafe_code)]

use crate::Pool;
use model::{CachePadded, DatasetId, Error, Result};
use placement::MediaClass;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU32, Ordering},
    },
};
use volume::{Limits, Store};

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
                "micro-store shards per disk must be >= 1",
            ));
        }
        if let Some(root) = &self.approval_root
            && (!root.is_absolute() || root.as_os_str().is_empty())
        {
            return Err(Error::InvalidArgument(
                "micro-store approval_root must be an absolute path",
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
                "micro-store shards_override must be >= 1",
            ));
        }
        let count = match disk.media_class {
            MediaClass::Hdd => 1,
            MediaClass::Ssd => disk.shards_override.unwrap_or(self.ssd_shards_per_disk),
            MediaClass::Nvme => disk.shards_override.unwrap_or(self.nvme_shards_per_disk),
        };
        if count == 0 {
            return Err(Error::InvalidArgument(
                "micro-store shard count must be >= 1",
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
    pub store: Arc<Store>,
    pub pool: Arc<Pool>,
}

/// Consistent BLAKE3 router across physical-disk-backed [`MicroStoreShard`] instances with
/// live hot-disk addition.
pub struct MicroStoreRouter {
    shards: CachePadded<RwLock<Arc<Vec<Arc<MicroStoreShard>>>>>,
    config: MicroStoreConfig,
    image_capacity: u64,
    next_shard_id: CachePadded<AtomicU32>,
    registered_disks: Mutex<BTreeSet<String>>,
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
        config.validate()?;
        if disks.is_empty() {
            return Err(Error::InvalidArgument(
                "micro-store router requires at least one DiskSpec",
            ));
        }
        let mut initial_shards = Vec::new();
        let mut seen_disks = BTreeSet::new();
        let mut next_id = 0u32;

        for disk in disks {
            validate_disk_spec(&disk)?;
            if seen_disks.contains(&disk.disk_id) {
                return Err(Error::InvalidArgument(
                    "duplicate disk_id in MicroStoreRouter::open",
                ));
            }
            seen_disks.insert(disk.disk_id.clone());
            let opened = open_disk_shards(&config, disk, image_capacity, &mut next_id)?;
            initial_shards.extend(opened);
        }

        Ok(Self {
            shards: CachePadded::new(RwLock::new(Arc::new(initial_shards))),
            config,
            image_capacity,
            next_shard_id: CachePadded::new(AtomicU32::new(next_id)),
            registered_disks: Mutex::new(seen_disks),
            add_lock: Mutex::new(()),
        })
    }

    pub fn config(&self) -> &MicroStoreConfig {
        &self.config
    }

    /// Snapshot of all currently mounted [`MicroStoreShard`]s.
    pub fn shards(&self) -> Arc<Vec<Arc<MicroStoreShard>>> {
        self.shards
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Deterministically route an arbitrary byte `key` via BLAKE3 rendezvous hashing.
    pub fn shard_for_key(&self, key: &[u8]) -> Arc<MicroStoreShard> {
        self.route_with_domain(b"gamja/microstore/key/v1", key)
    }

    /// Deterministically route a [`DatasetId`] via BLAKE3 rendezvous hashing.
    pub fn shard_for_dataset(&self, id: DatasetId) -> Arc<MicroStoreShard> {
        self.route_with_domain(b"gamja/microstore/dataset/v1", &id.0.to_be_bytes())
    }

    /// Dynamically attach a new physical disk live without shutting down or blocking existing shards.
    pub fn add_disk(&self, disk: DiskSpec) -> Result<Vec<u32>> {
        validate_disk_spec(&disk)?;
        let _add_guard = self
            .add_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store add_disk lock poisoned".into()))?;

        {
            let registered = self.registered_disks.lock().map_err(|_| {
                Error::OutcomeUnknown("micro-store disk registry lock poisoned".into())
            })?;
            if registered.contains(&disk.disk_id) {
                return Err(Error::Conflict(format!(
                    "disk '{}' is already registered in MicroStoreRouter",
                    disk.disk_id
                )));
            }
        }

        let mut candidate_next_id = self.next_shard_id.load(Ordering::Acquire);
        let disk_id = disk.disk_id.clone();
        let new_shards = open_disk_shards(
            &self.config,
            disk,
            self.image_capacity,
            &mut candidate_next_id,
        )?;
        let added_ids: Vec<u32> = new_shards.iter().map(|s| s.shard_id).collect();

        {
            let mut registered = self.registered_disks.lock().map_err(|_| {
                Error::OutcomeUnknown("micro-store disk registry lock poisoned".into())
            })?;
            registered.insert(disk_id);
        }

        // Swap the live Arc<Vec<...>> atomically after all disk I/O has completed.
        {
            let mut guard = self.shards.write().unwrap_or_else(|e| e.into_inner());
            let mut updated = Vec::with_capacity(guard.len() + new_shards.len());
            updated.extend(guard.iter().cloned());
            updated.extend(new_shards);
            *guard = Arc::new(updated);
        }
        self.next_shard_id
            .store(candidate_next_id, Ordering::Release);

        Ok(added_ids)
    }

    fn route_with_domain(&self, domain: &[u8], key: &[u8]) -> Arc<MicroStoreShard> {
        let shards = self.shards.read().unwrap_or_else(|e| e.into_inner());
        debug_assert!(!shards.is_empty());
        let mut best_idx = 0usize;
        let mut best_score = (0u64, 0u32);
        for (idx, shard) in shards.iter().enumerate() {
            let mut hasher = blake3::Hasher::new();
            hasher.update(domain);
            hasher.update(&shard.shard_id.to_be_bytes());
            hasher.update(key);
            let digest = hasher.finalize();
            let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *digest.as_bytes();
            let score = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
            let rank = (score, shard.shard_id);
            if idx == 0 || rank > best_score {
                best_score = rank;
                best_idx = idx;
            }
        }
        Arc::clone(&shards[best_idx])
    }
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
            "invalid MicroStore DiskSpec disk_id",
        ));
    }
    if disk.control_path.as_os_str().is_empty() {
        return Err(Error::InvalidArgument(
            "MicroStore DiskSpec control_path must not be empty",
        ));
    }
    Ok(())
}

fn open_disk_shards(
    config: &MicroStoreConfig,
    disk: DiskSpec,
    image_capacity: u64,
    next_shard_id: &mut u32,
) -> Result<Vec<Arc<MicroStoreShard>>> {
    let count = config.shard_count_for(&disk)?;
    let mut created = Vec::with_capacity(count);
    let mut id_cursor = *next_shard_id;
    let media_class = disk.media_class;
    let disk_id = disk.disk_id;

    let disk_approval_root = if let Some(root) = &config.approval_root {
        fs::create_dir_all(root)?;
        let disk_dir = root.join(&disk_id);
        fs::create_dir_all(&disk_dir)?;
        Some(disk_dir)
    } else {
        None
    };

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
        )?);
        let store = pool.raw_store();
        created.push(Arc::new(MicroStoreShard {
            shard_id,
            disk_id: disk_id.clone(),
            media_class,
            store,
            pool,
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
        let meta = fs::symlink_metadata(&control_path);
        match meta {
            Ok(m) if m.is_dir() => {
                let shard_dir = control_path.join("shard-000");
                fs::create_dir_all(&shard_dir)?;
                return Ok(vec![vec![shard_dir.join("pool.img")]]);
            }
            Ok(_) | Err(_) => {
                if devices.is_empty() {
                    return Ok(vec![vec![control_path]]);
                }
                return Ok(vec![devices]);
            }
        }
    }

    // Multi-shard disk (NVMe / SSD with K > 1):
    // 1. If caller supplied K distinct backing device paths in `disk.devices`, bind 1:1.
    if devices.len() == count {
        let unique: BTreeSet<&PathBuf> = devices.iter().collect();
        if unique.len() == count {
            return Ok(devices.into_iter().map(|p| vec![p]).collect());
        }
    }

    // 2. Otherwise provision K independent shard directories/images under `control_path`
    // (or `<control_path>.shards` when `control_path` is an existing regular file).
    let base_dir = match fs::symlink_metadata(&control_path) {
        Ok(m) if m.is_dir() => control_path,
        Ok(m) if m.is_file() => {
            let mut os = control_path.into_os_string();
            os.push(".shards");
            PathBuf::from(os)
        }
        Ok(_) => {
            return Err(Error::InvalidArgument(
                "multi-shard raw block disk requires K distinct device paths or a mounted directory",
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
) -> Result<Pool> {
    if paths.is_empty() {
        return Err(Error::InvalidArgument(
            "micro-store shard requires at least one device path",
        ));
    }
    let primary = &paths[0];
    match fs::metadata(primary) {
        Ok(meta) if meta.is_file() => Pool::open_with_approval(paths, approval_dir, limits),
        Ok(_) => {
            // Raw block device: try opening existing Pool first, else format only if blank.
            match Pool::open_with_approval(paths, approval_dir, limits.clone()) {
                Ok(pool) => Ok(pool),
                Err(_) if paths.len() == 1 => {
                    let dir = approval_dir.ok_or(Error::InvalidArgument(
                        "raw block device requires approval_root in MicroStoreConfig",
                    ))?;
                    Pool::format_device_if_blank(primary, dir, limits)
                }
                Err(err) => Err(err),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if paths.len() != 1 {
                return Err(Error::InvalidArgument(
                    "multi-device micro-store shard paths must already exist",
                ));
            }
            if let Some(parent) = primary.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            Pool::create_image_with_approval(primary, image_capacity, approval_dir, limits)
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ObjectCondition;
    use std::{thread, time::Instant};

    #[test]
    fn hdd_enforces_single_shard_and_nvme_scales_single_and_multi_shard() -> Result<()> {
        let dir = tempfile::tempdir()?;

        // 1. HDD ALWAYS creates strictly 1 Micro-Store per disk even when shards_override is set.
        let hdd_disk = DiskSpec {
            disk_id: "hdd-0".into(),
            control_path: dir.path().join("hdd0.img"),
            devices: vec![],
            media_class: MediaClass::Hdd,
            shards_override: Some(4),
        };
        let cfg_multi = MicroStoreConfig {
            approval_root: None,
            limits: Limits::default(),
            nvme_shards_per_disk: 4,
            ssd_shards_per_disk: 2,
        };
        let hdd_router = MicroStoreRouter::open(cfg_multi.clone(), vec![hdd_disk])?;
        assert_eq!(hdd_router.shards().len(), 1);
        assert_eq!(hdd_router.shards()[0].media_class, MediaClass::Hdd);
        assert!(dir.path().join("hdd0.img").is_file());
        drop(hdd_router);

        // 2. NVMe K=1 single-path parity: opens/creates single file path directly.
        let nvme_single_path = dir.path().join("nvme-single.img");
        let nvme_single = DiskSpec {
            disk_id: "nvme-1x".into(),
            control_path: nvme_single_path.clone(),
            devices: vec![nvme_single_path.clone()],
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        };
        let single_router =
            MicroStoreRouter::open(MicroStoreConfig::default(), vec![nvme_single.clone()])?;
        assert_eq!(single_router.shards().len(), 1);
        single_router.shards()[0]
            .pool
            .user_objects()
            .put_object_bytes(
                DatasetId(7),
                "parity-key",
                b"single-path-ok",
                ObjectCondition::Missing,
                &[],
            )?;
        drop(single_router);
        // Re-open existing single-path image cleanly.
        let reopened = MicroStoreRouter::open(MicroStoreConfig::default(), vec![nvme_single])?;
        assert_eq!(reopened.shards().len(), 1);
        let objects = reopened.shards()[0].pool.user_objects();
        let info = objects.head_object(DatasetId(7), "parity-key")?;
        let mut out = Vec::new();
        objects.get_range(&info, 0, info.size, &mut out)?;
        assert_eq!(out, b"single-path-ok");
        drop(reopened);

        // 3. NVMe K=3 creates 3 independent Micro-Stores with isolated COW roots & stores.
        let nvme_multi = DiskSpec {
            disk_id: "nvme-3x".into(),
            control_path: dir.path().join("nvme-3x"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            shards_override: Some(3),
        };
        let multi_router = MicroStoreRouter::open(
            MicroStoreConfig {
                approval_root: Some(dir.path().join("approval")),
                limits: Limits::default(),
                nvme_shards_per_disk: 4,
                ssd_shards_per_disk: 1,
            },
            vec![nvme_multi],
        )?;
        let shards = multi_router.shards();
        assert_eq!(shards.len(), 3);
        let store_ids: BTreeSet<[u8; 16]> = shards.iter().map(|s| s.store.id()).collect();
        assert_eq!(store_ids.len(), 3, "each shard must own a distinct Store");

        // Deterministic routing returns the same shard repeatedly.
        let k1 = multi_router.shard_for_key(b"object-alpha").shard_id;
        let k2 = multi_router.shard_for_key(b"object-alpha").shard_id;
        assert_eq!(k1, k2);
        let d1 = multi_router.shard_for_dataset(DatasetId(42)).shard_id;
        let d2 = multi_router.shard_for_dataset(DatasetId(42)).shard_id;
        assert_eq!(d1, d2);
        Ok(())
    }

    #[test]
    fn four_parallel_disk_microstores_scale_writes_and_support_live_hot_disk_add() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut disks = Vec::new();
        for idx in 0..4u8 {
            disks.push(DiskSpec {
                disk_id: format!("nvme-{idx}"),
                control_path: dir.path().join(format!("nvme-{idx}.img")),
                devices: vec![],
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            });
        }
        let router = Arc::new(MicroStoreRouter::open(MicroStoreConfig::default(), disks)?);
        assert_eq!(router.shards().len(), 4);

        // Drive 4 parallel writer threads across the 4 independent Micro-Stores (zero shared mutex).
        let start = Instant::now();
        let shards = router.shards();
        thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::new();
            for (worker_idx, shard) in shards.iter().enumerate() {
                let shard = shard.clone();
                handles.push(scope.spawn(move || -> Result<()> {
                    let objects = shard.pool.user_objects();
                    for op in 0..12u32 {
                        let key = format!("w{worker_idx}/obj-{op:03}");
                        let payload = vec![0xA0u8.wrapping_add(worker_idx as u8); 4096];
                        objects.put_object_bytes(
                            DatasetId(100 + worker_idx as u64),
                            &key,
                            &payload,
                            ObjectCondition::Missing,
                            &[],
                        )?;
                    }
                    shard.pool.checkpoint()?;
                    Ok(())
                }));
            }
            for h in handles {
                h.join().expect("parallel microstore writer panicked")?;
            }
            Ok(())
        })?;
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_secs() < 30,
            "4-shard parallel writes took unexpectedly long: {elapsed:?}"
        );

        // Verify deterministic distribution before hot-add and live hot-disk addition without downtime.
        let mut pre_counts = std::collections::BTreeMap::<u32, usize>::new();
        for i in 0..400u32 {
            let s = router.shard_for_key(&i.to_be_bytes());
            *pre_counts.entry(s.shard_id).or_default() += 1;
        }
        assert_eq!(pre_counts.len(), 4);

        // Concurrently read/route on existing shards while hot-adding a 2-shard NVMe disk live!
        let reader_router = router.clone();
        let reader_handle = thread::spawn(move || -> Result<()> {
            for i in 0..50u32 {
                let shard = reader_router.shard_for_key(format!("live-{i}").as_bytes());
                assert!(shard.store.generation()? >= 1);
            }
            Ok(())
        });

        let hot_ids = router.add_disk(DiskSpec {
            disk_id: "nvme-hot-4".into(),
            control_path: dir.path().join("nvme-hot-4"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            shards_override: Some(2),
        })?;
        reader_handle.join().expect("reader thread panicked")?;

        assert_eq!(hot_ids, vec![4, 5]);
        assert_eq!(router.shards().len(), 6);

        // Existing shard data remains intact and readable after live swap, and new shards accept writes!
        let s0_objects = router.shards()[0].pool.user_objects();
        let info0 = s0_objects.head_object(DatasetId(100), "w0/obj-000")?;
        let mut verified = Vec::new();
        s0_objects.get_range(&info0, 0, info0.size, &mut verified)?;
        assert_eq!(verified.len(), 4096);

        let hot_shard = router
            .shards()
            .iter()
            .find(|s| s.shard_id == 4)
            .cloned()
            .unwrap();
        let hot_objects = hot_shard.pool.user_objects();
        hot_objects.put_object_bytes(
            DatasetId(200),
            "hot-disk-obj",
            b"live-capacity-added",
            ObjectCondition::Missing,
            &[],
        )?;
        let hot_info = hot_objects.head_object(DatasetId(200), "hot-disk-obj")?;
        let mut hot_read = Vec::new();
        hot_objects.get_range(&hot_info, 0, hot_info.size, &mut hot_read)?;
        assert_eq!(hot_read, b"live-capacity-added");
        Ok(())
    }
}
