//! Pool-owned container catalog (`Directory` + `UploadActivity`) and admitted object/files routing.
//!
//! Strictly independent of `s3` and `nfs` crates while maintaining 100% on-disk record parity
//! with `containers`, `s3-state`, and `web-multipart` protocol namespaces.

mod branch;
mod directory;
mod routing;
mod state;

pub use branch::{BranchObjectRouter, PoolObjectBranchStore, PoolObjectBranchView};
pub use routing::{AdmittedObjects, UserObjectRouter};
pub use state::{AdmissionLease, LOCAL_INODE_MAX, StateUploadActivity};

use crate::config::AgentConfig;
use contracts::{
    ObjectService, StateCondition, StateMutation, StateStore,
    containers::{Container, Kind, UploadActivity},
    files::{FilesError, FilesMetaPort, FilesPort},
};
use model::{DatasetId, Error, Result, RwLockExt};
use state::{
    ActiveSet, ContainerRecord, ControlRecord, FileEntry, Gate, MAX_ACTIVE, RetiredRecord,
    capacity_error, container_key, decode, encode, map_fs, map_port, put_state,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

/// Pool-owned container directory, share filesystem cache, and admission gate coordinator.
pub struct Catalog {
    pub(in crate::catalog) pool: Arc<pool::approval::Owner>,
    pub(in crate::catalog) records: Arc<dyn StateStore>,
    pub(in crate::catalog) objects: Arc<dyn ObjectService>,
    pub(in crate::catalog) uploads: Arc<dyn UploadActivity>,
    pub(in crate::catalog) active: RwLock<ActiveSet>,
    pub(in crate::catalog) files: RwLock<BTreeMap<u64, FileEntry>>,
    pub(in crate::catalog) mutation: Mutex<()>,
    pub(in crate::catalog) gates: [Gate; 64],
    pub(in crate::catalog) epoch: AtomicU64,
    pub(in crate::catalog) root_nfs_dataset: Option<u64>,
    pub(in crate::catalog) buckets_enabled: bool,
    pub(in crate::catalog) shares_enabled: bool,
}

impl Catalog {
    pub fn open(
        pool: Arc<pool::approval::Owner>,
        config: &AgentConfig,
        root_nfs_files: Option<Arc<pool::Files>>,
        uploads: Arc<dyn UploadActivity>,
    ) -> Result<Arc<Self>> {
        let records = pool.protocol_records("containers")?;
        let is_follower = pool.runtime().is_follower();
        let mut control: ControlRecord = if let Some(raw) = records.load("control")? {
            decode(&raw)?
        } else {
            let initial = ControlRecord {
                root_dataset: config.nfs_root.as_ref().map(|n| n.dataset),
                next: 1 << 63,
                slot: 1,
                epoch: 0,
            };
            if !is_follower {
                records.apply(&[StateMutation {
                    key: "control".into(),
                    condition: StateCondition::Missing,
                    value: Some(encode(&initial)?),
                }])?;
            }
            initial
        };
        if let Some(nfs) = &config.nfs_root {
            if control.root_dataset.is_some_and(|id| id != nfs.dataset) {
                return Err(Error::InvalidArgument(
                    "NFS root dataset cannot change after catalog initialization",
                ));
            }
            if control.root_dataset.is_none() {
                control.root_dataset = Some(nfs.dataset);
                if !is_follower {
                    records.save("control", &encode(&control)?)?;
                }
            }
        }
        let objects =
            pool.user_objects_with_threshold(config.storage.small_object_threshold_bytes)?;
        let this = Arc::new(Self {
            pool,
            records: records.clone(),
            objects,
            uploads,
            active: RwLock::new(ActiveSet::default()),
            files: RwLock::new(BTreeMap::new()),
            mutation: Mutex::new(()),
            gates: std::array::from_fn(|_| Gate::default()),
            epoch: AtomicU64::new(control.epoch),
            root_nfs_dataset: config.nfs_root.as_ref().map(|n| n.dataset),
            buckets_enabled: config.buckets_enabled,
            shares_enabled: config.shares_enabled,
        });
        if let Some(f) = root_nfs_files {
            f.set_inode_limit(LOCAL_INODE_MAX).map_err(map_fs)?;
            this.files
                .write_or_recover()
                .insert(f.dataset_id().0, FileEntry::new(f)?);
        }
        for (name, dataset) in &config.buckets {
            this.seed(Container {
                kind: Kind::Bucket,
                name: name.clone(),
                id: name.clone(),
                dataset: *dataset,
                revision: 1,
                slot: 0,
                read_only: false,
            })?;
        }
        if let Some(nfs) = &config.nfs_root {
            let name = format!("dataset-{}", nfs.dataset);
            this.seed(Container {
                kind: Kind::Share,
                name: name.clone(),
                id: name,
                dataset: nfs.dataset,
                revision: 1,
                slot: 0,
                read_only: nfs.read_only,
            })?;
        }
        for phase in ["active", "creating"] {
            let mut after = None;
            loop {
                let page = this.records.list("active/", after.as_deref(), 128)?;
                for k in page.keys {
                    let primary = {
                        let bytes = this
                            .records
                            .load(&k)?
                            .ok_or_else(|| Error::Corruption("missing container index".into()))?;
                        if bytes.len() > 4096 {
                            return Err(Error::Corruption("oversized container index".into()));
                        }
                        std::str::from_utf8(&bytes)
                            .map_err(|_| Error::Corruption("invalid container index".into()))?
                            .to_owned()
                    };
                    if k != format!("active/{primary}") {
                        return Err(Error::Corruption(
                            "container active index key disagrees with record".into(),
                        ));
                    }
                    let mut record: ContainerRecord =
                        decode(&this.records.load(&primary)?.ok_or_else(|| {
                            Error::Corruption("missing container record".into())
                        })?)?;
                    if primary != container_key(record.container.kind, &record.container.name) {
                        return Err(Error::Corruption("container key and name disagree".into()));
                    }
                    if record.phase != phase {
                        if record.phase != "active" && record.phase != "creating" {
                            return Err(Error::Corruption("invalid active container phase".into()));
                        }
                        continue;
                    }
                    this.active
                        .read_or_recover()
                        .validate_insert(&record.container)?;
                    if record.phase == "creating" {
                        if is_follower {
                            continue;
                        }
                        if let Err(error) = this.initialize(&record) {
                            if capacity_error(&error) || matches!(error, Error::Conflict(_)) {
                                eprintln!("gamja-agent: container creation awaiting capacity");
                                continue;
                            }
                            return Err(error);
                        }
                        record.phase = "active".into();
                        this.records.save(&primary, &encode(&record)?)?;
                    }
                    if record.container.kind == Kind::Share {
                        this.filesystem(&record.container)?;
                    }
                    let route = this.cached_route(&record.container)?;
                    let mut active = this.active.write_or_recover();
                    if active.len() >= MAX_ACTIVE * 2 {
                        return Err(Error::ResourceExhausted(
                            "active container limit exceeded".into(),
                        ));
                    }
                    active.insert(record.container, route)?;
                }
                after = page.next_cursor;
                if after.is_none() {
                    break;
                }
            }
        }
        Ok(this)
    }

    fn seed(&self, c: Container) -> Result<()> {
        let k = container_key(c.kind, &c.name);
        if self.records.load(&k)?.is_none() {
            self.records.apply(&[
                StateMutation {
                    key: k.clone(),
                    condition: StateCondition::Missing,
                    value: Some(encode(&ContainerRecord {
                        container: c,
                        phase: "active".into(),
                        uid: 0,
                        gid: 0,
                        mode: 0o755,
                    })?),
                },
                put_state(format!("active/{k}"), k.into_bytes()),
            ])?;
        }
        Ok(())
    }

    pub(in crate::catalog) fn initialize(&self, r: &ContainerRecord) -> Result<()> {
        if r.container.kind == Kind::Share {
            if r.container.slot != 0
                && let Some(dataset) = self.root_nfs_dataset
            {
                let root_files = self
                    .files
                    .read_or_recover()
                    .get(&dataset)
                    .map(|entry| entry.files.clone())
                    .ok_or(Error::NotFound)?;
                match root_files.lookup(root_files.root(), &r.container.name) {
                    Err(FilesError::NotFound) => {}
                    Ok(_) => {
                        return Err(Error::Conflict(
                            "share name conflicts with a root NFS export entry".into(),
                        ));
                    }
                    Err(e) => return Err(map_port(e)),
                }
            }
            let f = self.filesystem(&r.container)?;
            f.setattr(
                f.root(),
                &contracts::files::FileSetAttributes {
                    mode: Some(r.mode),
                    uid: Some(r.uid),
                    gid: Some(r.gid),
                    ..Default::default()
                },
            )
            .map_err(map_port)?;
        }
        Ok(())
    }

    pub fn filesystem(&self, c: &Container) -> Result<Arc<pool::Files>> {
        self.filesystem_by_dataset(DatasetId(c.dataset), true)
    }

    pub fn filesystem_by_dataset(
        &self,
        dataset: DatasetId,
        create: bool,
    ) -> Result<Arc<pool::Files>> {
        if let Some(entry) = self.files.read_or_recover().get(&dataset.0) {
            return Ok(entry.files.clone());
        }
        let mut cache = self.files.write_or_recover();
        if let Some(entry) = cache.get(&dataset.0) {
            return Ok(entry.files.clone());
        }
        if cache.len() >= MAX_ACTIVE {
            return Err(Error::ResourceExhausted(
                "active filesystem limit reached".into(),
            ));
        }
        let f = self.pool.filesystem(dataset, create)?;
        f.set_inode_limit(LOCAL_INODE_MAX).map_err(map_fs)?;
        f.suspend_reclamation();
        cache.insert(dataset.0, FileEntry::new(f.clone())?);
        Ok(f)
    }

    /// Resolve a `DatasetId` into a `FilesPort` for `/v1/files*` RPCs.
    pub fn files_port(&self, dataset: DatasetId) -> Result<Arc<dyn FilesPort>> {
        let active_share = {
            let active = self.active.read_or_recover();
            active
                .datasets
                .get(&dataset.0)
                .is_some_and(|d| d.share.is_some())
        };
        if !active_share && self.root_nfs_dataset != Some(dataset.0) {
            return Err(Error::NotFound);
        }
        let fs = self.filesystem_by_dataset(dataset, false)?;
        Ok(fs)
    }

    pub(super) fn cached_route(&self, c: &Container) -> Result<Option<Arc<dyn ObjectService>>> {
        if c.kind != Kind::Share || c.slot == 0 {
            return Ok(None);
        }
        self.files
            .read_or_recover()
            .get(&c.dataset)
            .map(|entry| Some(entry.objects.clone()))
            .ok_or_else(|| Error::Corruption("active share filesystem route missing".into()))
    }

    pub(super) fn enter_route(
        &self,
        dataset: DatasetId,
    ) -> Result<(AdmissionLease, Option<Arc<dyn ObjectService>>)> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        let active = self.active.read_or_recover();
        let entry = active.datasets.get(&dataset.0).ok_or(Error::NotFound)?;
        Ok((lease, entry.route.clone()))
    }

    pub fn root_nfs_dataset(&self) -> Option<u64> {
        self.root_nfs_dataset
    }

    pub fn reserved(&self, name: &str) -> bool {
        self.active.read_or_recover().reserved(name)
    }

    pub fn suspend_reclamation(&self) {
        for entry in self.files.read_or_recover().values() {
            entry.files.suspend_reclamation();
        }
    }

    pub fn retire_step(&self) -> Result<()> {
        let page = self.records.list("retire/", None, 1)?;
        let Some(key) = page.keys.first() else {
            return Ok(());
        };
        let Some(bytes) = self.records.load(key)? else {
            return Ok(());
        };
        let mut retired: RetiredRecord = decode(&bytes)?;
        let f = self.pool.filesystem(DatasetId(retired.dataset), false)?;
        f.reconcile().map_err(map_fs)?;
        f.resume_reclamation();
        retired.after = f.reap_orphans(retired.after, 32).map_err(map_fs)?;
        if retired.after.is_some() {
            self.records.save(key, &encode(&retired)?)?;
        } else {
            self.records.remove(key)?;
        }
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::containers::{Create, Directory};

    #[test]
    fn catalog_files_rwlock_allows_concurrent_shared_reads_and_delete_cleanup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("catalog-rwlock.img");
        drop(pool::Pool::create_image(
            &image,
            16 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            None,
            volume::Limits::default(),
        )?);
        let cfg: AgentConfig = toml::from_str("devices = []").unwrap();
        let uploads = StateUploadActivity::open(owner.as_ref())?;
        let catalog = Catalog::open(owner, &cfg, None, uploads)?;

        let share = catalog.create(Create {
            kind: Kind::Share,
            name: "docs".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        })?;
        let dataset = DatasetId(share.dataset);

        // Hold a shared read guard while calling files_port / filesystem_by_dataset on the hot path.
        // Under the previous Mutex this would deadlock; with RwLock both share read access.
        let held_read = catalog.files.read_or_recover();
        assert!(held_read.contains_key(&share.dataset));
        let port = catalog.files_port(dataset)?;
        let fs = catalog.filesystem_by_dataset(dataset, false)?;
        assert_eq!(port.export_info().map_err(map_port)?.root, fs.root());
        drop(held_read);

        catalog.delete(Kind::Share, "docs", share.revision)?;
        assert!(!catalog.files.read_or_recover().contains_key(&share.dataset));
        assert!(matches!(catalog.files_port(dataset), Err(Error::NotFound)));
        Ok(())
    }
}
