//! Pool-owned container catalog (`Directory` + `UploadActivity`) and admitted object/files routing.
//!
//! Strictly independent of `s3` and `nfs` crates while maintaining 100% on-disk record parity
//! with `containers`, `s3-state`, and `web-multipart` protocol namespaces.

use crate::config::AgentConfig;
use contracts::{
    ObjectPublication, ObjectService, StateCondition, StateMutation, StateStore,
    containers::{Container, Create, Directory, Kind, UploadActivity},
    files::{FileSetAttributes, FilesError, FilesPort},
    frames::{CopyWriter, FrameSink, VerifiedFrameSource},
    puts::{
        BufferedPutGuard, PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut,
        VerifiedPut,
    },
    shard::{ReadBody, ReadReply, ReadRequest, open_local},
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

const MAX_ACTIVE: usize = 128;
/// Matches `nfs::filesystem::routing::LOCAL_INODE_MAX` (`(1 << 40) - 1`) without depending on `nfs`.
pub const LOCAL_INODE_MAX: u64 = (1u64 << 40) - 1;

const CLOSED_GATE: usize = usize::MAX;

#[derive(Default)]
struct Gate(Arc<AtomicUsize>);

pub struct AdmissionLease(Arc<AtomicUsize>);

struct ClosedGate(Arc<AtomicUsize>);

impl Gate {
    fn enter(&self) -> Result<AdmissionLease> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n >= CLOSED_GATE - 1 {
                    None
                } else {
                    Some(n + 1)
                }
            })
            .map_err(|_| Error::Conflict("container is closing".into()))?;
        Ok(AdmissionLease(self.0.clone()))
    }

    fn close(&self) -> Result<ClosedGate> {
        self.0
            .compare_exchange(0, CLOSED_GATE, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                Error::Conflict("container has active requests; retry when idle".into())
            })?;
        Ok(ClosedGate(self.0.clone()))
    }
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for ClosedGate {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

#[derive(Serialize, Deserialize)]
struct ContainerRecord {
    container: Container,
    phase: String,
    uid: u32,
    gid: u32,
    mode: u32,
}

#[derive(Serialize, Deserialize)]
struct RetiredRecord {
    dataset: u64,
    after: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct ControlRecord {
    root_dataset: Option<u64>,
    next: u64,
    slot: u32,
    epoch: u64,
}

struct FileEntry {
    files: Arc<pool::Files>,
    objects: Arc<dyn ObjectService>,
}

impl FileEntry {
    fn new(files: Arc<pool::Files>) -> Result<Self> {
        let objects = Arc::new(objects::FileObjects::new(files.clone())?);
        Ok(Self { files, objects })
    }
}

#[derive(Default)]
struct DatasetEntry {
    buckets: usize,
    share: Option<Arc<Container>>,
    route: Option<Arc<dyn ObjectService>>,
}

#[derive(Default)]
struct ActiveSet {
    buckets: BTreeMap<String, Arc<Container>>,
    shares: BTreeMap<String, Arc<Container>>,
    datasets: BTreeMap<u64, DatasetEntry>,
    slots: BTreeMap<u32, Arc<Container>>,
}

impl ActiveSet {
    fn map(&self, kind: Kind) -> &BTreeMap<String, Arc<Container>> {
        match kind {
            Kind::Bucket => &self.buckets,
            Kind::Share => &self.shares,
        }
    }

    fn map_mut(&mut self, kind: Kind) -> &mut BTreeMap<String, Arc<Container>> {
        match kind {
            Kind::Bucket => &mut self.buckets,
            Kind::Share => &mut self.shares,
        }
    }

    fn len(&self) -> usize {
        self.buckets.len() + self.shares.len()
    }

    fn count(&self, kind: Kind) -> usize {
        self.map(kind).len()
    }

    fn list(&self, kind: Kind) -> Vec<Container> {
        self.map(kind)
            .values()
            .map(|c| c.as_ref().clone())
            .collect()
    }

    fn get(&self, kind: Kind, name: &str) -> Option<&Arc<Container>> {
        self.map(kind).get(name)
    }

    fn reserved(&self, name: &str) -> bool {
        self.shares.get(name).is_some_and(|c| c.slot != 0)
    }

    fn validate_insert(&self, c: &Container) -> Result<()> {
        if c.dataset == u64::MAX || c.slot > 0xff_ffff || (c.kind == Kind::Bucket && c.slot != 0) {
            return Err(Error::Corruption(
                "invalid active container dataset or slot".into(),
            ));
        }
        if c.id != c.name {
            return Err(Error::Corruption("container id must match its name".into()));
        }
        if self.get(c.kind, &c.name).is_some() {
            return Err(Error::Corruption("duplicate active container name".into()));
        }
        if c.kind == Kind::Share
            && (self.slots.contains_key(&c.slot)
                || self
                    .datasets
                    .get(&c.dataset)
                    .is_some_and(|d| d.share.is_some()))
        {
            return Err(Error::Corruption(
                "duplicate active share dataset or slot".into(),
            ));
        }
        Ok(())
    }

    fn insert(&mut self, c: Container, route: Option<Arc<dyn ObjectService>>) -> Result<()> {
        self.validate_insert(&c)?;
        if c.kind == Kind::Share && c.slot != 0 && route.is_none() {
            return Err(Error::Corruption("dynamic share route missing".into()));
        }
        let c = Arc::new(c);
        self.map_mut(c.kind).insert(c.name.clone(), c.clone());
        let dataset = self.datasets.entry(c.dataset).or_default();
        match c.kind {
            Kind::Bucket => dataset.buckets += 1,
            Kind::Share => {
                dataset.share = Some(c.clone());
                dataset.route = route;
                self.slots.insert(c.slot, c);
            }
        }
        Ok(())
    }

    fn remove(&mut self, kind: Kind, name: &str) -> Option<Arc<Container>> {
        let c = self.map_mut(kind).remove(name)?;
        let dataset = self.datasets.get_mut(&c.dataset)?;
        match kind {
            Kind::Bucket => dataset.buckets = dataset.buckets.saturating_sub(1),
            Kind::Share => {
                dataset.share = None;
                dataset.route = None;
                self.slots.remove(&c.slot);
            }
        }
        if dataset.buckets == 0 && dataset.share.is_none() {
            self.datasets.remove(&c.dataset);
        }
        Some(c)
    }
}

/// Checks native multipart dataset index keys (`d/{dataset:020}/`) in `s3-state` and `web-multipart`
/// protocol records without depending on the `s3` crate.
pub struct StateUploadActivity {
    stores: Vec<Arc<dyn StateStore>>,
}

impl StateUploadActivity {
    pub fn open(pool: &pool::approval::Owner) -> Result<Arc<Self>> {
        let mut stores = Vec::with_capacity(2);
        for ns in ["s3-state", "web-multipart"] {
            stores.push(pool.protocol_records(ns)?);
        }
        Ok(Arc::new(Self { stores }))
    }
}

impl UploadActivity for StateUploadActivity {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        let prefix = format!("d/{:020}/", dataset.0);
        for store in &self.stores {
            if !store.list(&prefix, None, 1)?.keys.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Pool-owned container directory, share filesystem cache, and admission gate coordinator.
pub struct Catalog {
    pool: Arc<pool::approval::Owner>,
    records: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectService>,
    uploads: Arc<dyn UploadActivity>,
    active: RwLock<ActiveSet>,
    files: Mutex<BTreeMap<u64, FileEntry>>,
    mutation: Mutex<()>,
    gates: [Gate; 64],
    epoch: AtomicU64,
    root_nfs_dataset: Option<u64>,
    buckets_enabled: bool,
    shares_enabled: bool,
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
            files: Mutex::new(BTreeMap::new()),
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
                .lock()
                .unwrap_or_else(|e| e.into_inner())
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
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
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
                    let mut active = this.active.write().unwrap_or_else(|e| e.into_inner());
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

    fn initialize(&self, r: &ContainerRecord) -> Result<()> {
        if r.container.kind == Kind::Share {
            if r.container.slot != 0
                && let Some(dataset) = self.root_nfs_dataset
            {
                let root_files = self
                    .files
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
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
                &FileSetAttributes {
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
        let mut cache = self.files.lock().unwrap_or_else(|e| e.into_inner());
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
            let active = self.active.read().unwrap_or_else(|e| e.into_inner());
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

    fn cached_route(&self, c: &Container) -> Result<Option<Arc<dyn ObjectService>>> {
        if c.kind != Kind::Share || c.slot == 0 {
            return Ok(None);
        }
        self.files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.dataset)
            .map(|entry| Some(entry.objects.clone()))
            .ok_or_else(|| Error::Corruption("active share filesystem route missing".into()))
    }

    fn enter_route(
        &self,
        dataset: DatasetId,
    ) -> Result<(AdmissionLease, Option<Arc<dyn ObjectService>>)> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        let entry = active.datasets.get(&dataset.0).ok_or(Error::NotFound)?;
        Ok((lease, entry.route.clone()))
    }

    pub fn root_nfs_dataset(&self) -> Option<u64> {
        self.root_nfs_dataset
    }

    pub fn reserved(&self, name: &str) -> bool {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .reserved(name)
    }

    pub fn suspend_reclamation(&self) {
        for entry in self
            .files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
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

impl Directory for Catalog {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        Ok(self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .list(kind))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(Kind::Bucket, name)
            .map(|c| DatasetId(c.dataset))
            .ok_or(Error::NotFound)
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        if !active.datasets.contains_key(&dataset.0) && self.root_nfs_dataset != Some(dataset.0) {
            return Err(Error::NotFound);
        }
        Ok(Box::new(lease))
    }

    fn create(&self, r: Create) -> Result<Container> {
        validate_create(&r)?;
        if (r.kind == Kind::Bucket && !self.buckets_enabled)
            || (r.kind == Kind::Share && !self.shares_enabled)
        {
            return Err(Error::InvalidArgument("container kind is not enabled"));
        }
        let _mutation = self.mutation.lock().unwrap_or_else(|e| e.into_inner());
        let cap = if r.kind == Kind::Share {
            MAX_ACTIVE - 2
        } else {
            MAX_ACTIVE
        };
        if self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .count(r.kind)
            >= cap
        {
            return Err(Error::ResourceExhausted(
                "active container limit reached".into(),
            ));
        }
        let k = container_key(r.kind, &r.name);
        if self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(r.kind, &r.name)
            .is_some()
        {
            return Err(Error::Conflict("container already exists".into()));
        }
        if let Some(bytes) = self.records.load(&k)? {
            let mut pending: ContainerRecord = decode(&bytes)?;
            if pending.phase == "creating" {
                if pending.container.read_only != r.read_only
                    || pending.uid != r.uid.unwrap_or(0)
                    || pending.gid != r.gid.unwrap_or(0)
                    || pending.mode != r.mode.unwrap_or(0o755)
                {
                    return Err(Error::Conflict(
                        "pending creation has different settings".into(),
                    ));
                }
                let _root_gate = if r.kind == Kind::Share {
                    self.root_nfs_dataset
                        .map(|d| self.gates[d as usize % 64].close())
                        .transpose()?
                } else {
                    None
                };
                self.active
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .validate_insert(&pending.container)?;
                self.initialize(&pending)?;
                pending.phase = "active".into();
                self.records.save(&k, &encode(&pending)?)?;
                let mut control: ControlRecord =
                    decode(&self.records.load("control")?.ok_or(Error::NotFound)?)?;
                control.epoch = control.epoch.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("catalog revisions exhausted".into())
                })?;
                self.records.save("control", &encode(&control)?)?;
                let route = self.cached_route(&pending.container)?;
                self.active
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(pending.container.clone(), route)?;
                self.epoch.store(control.epoch, Ordering::Release);
                return Ok(pending.container);
            }
        }

        let _root_gate = if r.kind == Kind::Share {
            self.root_nfs_dataset
                .map(|d| self.gates[d as usize % 64].close())
                .transpose()?
        } else {
            None
        };
        if r.kind == Kind::Share
            && let Some(d) = self.root_nfs_dataset
        {
            let cache = self.files.lock().unwrap_or_else(|e| e.into_inner());
            let f = &cache.get(&d).ok_or(Error::NotFound)?.files;
            match f.lookup(f.root(), &r.name) {
                Err(FilesError::NotFound) => {}
                Ok(_) => {
                    return Err(Error::Conflict(
                        "share name conflicts with a root NFS export entry".into(),
                    ));
                }
                Err(e) => return Err(map_port(e)),
            }
        }
        let mut control: ControlRecord = match self.records.load("control")? {
            Some(raw) => decode(&raw)?,
            None => ControlRecord {
                root_dataset: self.root_nfs_dataset,
                next: 1 << 63,
                slot: 1,
                epoch: 0,
            },
        };
        let dataset = loop {
            let d = control.next;
            control.next = d
                .checked_add(1)
                .filter(|n| *n < u64::MAX)
                .ok_or_else(|| Error::ResourceExhausted("dataset identifiers exhausted".into()))?;
            if self
                .active
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .datasets
                .contains_key(&d)
            {
                continue;
            }
            if !self
                .objects
                .list_objects(DatasetId(d), "", None, 1)?
                .objects
                .is_empty()
            {
                continue;
            }
            match self.pool.filesystem(DatasetId(d), false) {
                Ok(_) => continue,
                Err(Error::NotFound) => {}
                Err(e) => return Err(e),
            }
            break d;
        };
        let slot = if r.kind == Kind::Share {
            let s = control.slot;
            if s > 0xff_ffff {
                return Err(Error::ResourceExhausted(
                    "export identifiers exhausted".into(),
                ));
            }
            control.slot += 1;
            s
        } else {
            0
        };
        control.epoch = control
            .epoch
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?;
        let c = Container {
            kind: r.kind,
            name: r.name.clone(),
            id: r.name,
            dataset,
            revision: control
                .epoch
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?,
            slot,
            read_only: r.read_only,
        };
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .validate_insert(&c)?;
        let mut record = ContainerRecord {
            container: c.clone(),
            phase: "creating".into(),
            uid: r.uid.unwrap_or(0),
            gid: r.gid.unwrap_or(0),
            mode: r.mode.unwrap_or(0o755),
        };
        self.records.apply(&[
            put_state("control".into(), encode(&control)?),
            put_state(k.clone(), encode(&record)?),
            put_state(format!("active/{k}"), k.clone().into_bytes()),
        ])?;
        self.initialize(&record)?;
        record.phase = "active".into();
        self.records.save(&k, &encode(&record)?)?;
        let route = self.cached_route(&c)?;
        self.active
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(c.clone(), route)?;
        self.epoch.store(control.epoch, Ordering::Release);
        Ok(c)
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        let _mutation = self.mutation.lock().unwrap_or_else(|e| e.into_inner());
        let k = container_key(kind, name);
        let c = self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(kind, name)
            .cloned()
            .ok_or(Error::NotFound)?;
        if c.revision != revision {
            return Err(Error::Conflict("container changed before deletion".into()));
        }
        let _closed = self.gates[c.dataset as usize % 64].close()?;
        if self.uploads.has_pending(DatasetId(c.dataset))? {
            return Err(Error::Conflict("container has unfinished uploads".into()));
        }
        if kind == Kind::Share {
            if self
                .active
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| d.buckets > 0)
            {
                return Err(Error::Conflict(
                    "filesystem is also bound to a bucket".into(),
                ));
            }
            let f = self.filesystem(&c)?;
            if f.has_active_references().map_err(map_fs)?
                || !f
                    .readdir(f.root(), 0, 1)
                    .map_err(map_port)?
                    .entries
                    .is_empty()
            {
                return Err(Error::Conflict(
                    "share is not empty or has open files".into(),
                ));
            }
        } else {
            let dataset = DatasetId(c.dataset);
            if !self
                .objects
                .list_objects(dataset, "", None, 1)?
                .objects
                .is_empty()
            {
                return Err(Error::Conflict("bucket is not empty".into()));
            }
            if self.root_nfs_dataset == Some(c.dataset) {
                let f = self
                    .files
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&c.dataset)
                    .map(|entry| entry.files.clone())
                    .ok_or(Error::NotFound)?;
                if !f
                    .readdir(f.root(), 0, 1)
                    .map_err(map_port)?
                    .entries
                    .is_empty()
                {
                    return Err(Error::Conflict("bucket is not empty".into()));
                }
            }
        }
        let bytes = self.records.load(&k)?.ok_or(Error::NotFound)?;
        let mut r: ContainerRecord = decode(&bytes)?;
        r.phase = "deleted".into();
        let mut control: ControlRecord = match self.records.load("control")? {
            Some(raw) => decode(&raw)?,
            None => ControlRecord {
                root_dataset: self.root_nfs_dataset,
                next: 1 << 63,
                slot: 1,
                epoch: 0,
            },
        };
        control.epoch = control
            .epoch
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?;
        let mut changes = vec![
            put_state(k.clone(), encode(&r)?),
            put_state("control".into(), encode(&control)?),
            StateMutation {
                key: format!("active/{k}"),
                condition: StateCondition::Any,
                value: None,
            },
        ];
        if kind == Kind::Share && c.slot != 0 {
            changes.push(put_state(
                format!("retire/{}", c.dataset),
                encode(&RetiredRecord {
                    dataset: c.dataset,
                    after: None,
                })?,
            ));
        }
        self.records.apply(&changes)?;
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        active.remove(kind, name);
        self.epoch.store(control.epoch, Ordering::Release);
        if kind == Kind::Share
            && c.slot != 0
            && !active
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| d.share.is_some())
        {
            self.files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&c.dataset);
        }
        Ok(())
    }
}

/// Routes ordinary bucket objects and shared NFS root filesystem objects.
pub struct UserObjectRouter {
    pub ordinary: Arc<dyn ObjectService>,
    pub shared: Option<(DatasetId, Arc<dyn ObjectService>)>,
}

impl UserObjectRouter {
    fn route(&self, dataset: DatasetId) -> &Arc<dyn ObjectService> {
        if let Some((id, service)) = &self.shared
            && *id == dataset
        {
            return service;
        }
        &self.ordinary
    }
}

impl ObjectService for UserObjectRouter {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        self.route(dataset).open_read(dataset, key)
    }

    fn verified_frames(&self, _object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        Some(self)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.route(dataset).head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_object(dataset, key, input, condition, metadata)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.route(dataset).clone().prepare_put(dataset, key, bytes)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_object_bytes(dataset, key, input, condition, metadata)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_verified_buffered(dataset, key, input, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.route(object.dataset_id)
            .get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.route(dataset).delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.route(dataset)
            .list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.route(dataset)
            .rename_object(dataset, source, destination)
    }
}

impl ObjectPublication for UserObjectRouter {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.route(request.dataset_id)
            .publication()
            .ok_or(Error::InvalidArgument("publication unavailable"))?
            .lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        self.route(request.dataset_id)
            .publication()
            .ok_or(Error::InvalidArgument("publication unavailable"))?
            .put_object_once(request, input)
    }
}

impl VerifiedFrameSource for UserObjectRouter {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        let service = self.route(object.dataset_id);
        if let Some(source) = service.verified_frames(object) {
            source.get_range_frames(object, offset, length, sink)
        } else {
            service.get_range(object, offset, length, &mut CopyWriter(sink))
        }
    }
}

/// Catalog-admitted object service wrapper enforcing admission leases and mountpoint collision guards.
pub struct AdmittedObjects {
    pub catalog: Arc<Catalog>,
    pub inner: Arc<dyn ObjectService>,
}

struct AdmittedRead {
    body: Box<dyn ReadBody>,
    _lease: AdmissionLease,
}

impl ReadBody for AdmittedRead {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let Self { body, _lease } = *self;
        let _lease = _lease;
        body.copy(offset, length, output)
    }

    fn supports_frames(&self) -> bool {
        self.body.supports_frames()
    }

    fn frames(self: Box<Self>, offset: u64, length: u64, sink: &mut dyn FrameSink) -> Result<()> {
        let Self { body, _lease } = *self;
        let _lease = _lease;
        body.frames(offset, length, sink)
    }
}

struct AdmittedPut {
    body: Box<dyn PreparingPut>,
    _lease: AdmissionLease,
}

impl PreparingPut for AdmittedPut {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        self.body.feed(bytes)
    }

    fn publish<'a>(
        self: Box<Self>,
        mut put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, ObjectInfo> {
        let Self { body, _lease } = *self;
        put.hold = Box::new((put.hold, _lease));
        body.publish(put, worker)
    }
}

struct AdmittedBufferedGuard {
    _lease: AdmissionLease,
}

impl BufferedPutGuard for AdmittedBufferedGuard {
    fn check(&self) -> Result<()> {
        Ok(())
    }
}

impl AdmittedObjects {
    fn enter_route(&self, dataset: DatasetId) -> Result<(AdmissionLease, Arc<dyn ObjectService>)> {
        let (lease, route) = self.catalog.enter_route(dataset)?;
        Ok((lease, route.unwrap_or_else(|| self.inner.clone())))
    }

    fn check_key(&self, dataset: DatasetId, key: &str) -> Result<()> {
        if Some(dataset.0) == self.catalog.root_nfs_dataset()
            && self.catalog.reserved(key.split('/').next().unwrap_or(""))
        {
            return Err(Error::Conflict("path is an NFS share mountpoint".into()));
        }
        Ok(())
    }
}

impl ObjectService for AdmittedObjects {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some((|| {
            let (lease, service) = self.enter_route(dataset)?;
            let mut reply = open_local(
                &service,
                ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )?;
            reply.body = Box::new(AdmittedRead {
                body: reply.body,
                _lease: lease,
            });
            Ok(reply)
        })())
    }

    fn verified_frames(&self, _object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        Some(self)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(dataset)?;
        service.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, key)?;
        service.put_object(dataset, key, input, condition, metadata)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let (lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, key)?;
        match service.prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(body)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(AdmittedPut {
                    body,
                    _lease: lease,
                }))))
            }
            Some(PutPreparation::Buffered(plan)) => Ok(Some(PutPreparation::Buffered(
                plan.guarded(Box::new(AdmittedBufferedGuard { _lease: lease }))?,
            ))),
            None => Ok(None),
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, key)?;
        service.put_object_bytes(dataset, key, input, condition, metadata)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, key)?;
        service.put_verified_buffered(dataset, key, input, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let (_lease, service) = self.enter_route(object.dataset_id)?;
        service.get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, key)?;
        service.delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let (_lease, service) = self.enter_route(dataset)?;
        service.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, source)?;
        self.check_key(dataset, destination)?;
        service.rename_object(dataset, source, destination)
    }
}

impl ObjectPublication for AdmittedObjects {
    fn lookup_publication(&self, r: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let (_lease, service) = self.enter_route(r.dataset_id)?;
        service
            .publication()
            .ok_or(Error::InvalidArgument("publication unavailable"))?
            .lookup_publication(r)
    }

    fn put_object_once(&self, r: &PublicationRequest, input: &mut dyn Read) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(r.dataset_id)?;
        self.check_key(r.dataset_id, &r.key)?;
        service
            .publication()
            .ok_or(Error::InvalidArgument("publication unavailable"))?
            .put_object_once(r, input)
    }
}

impl VerifiedFrameSource for AdmittedObjects {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        let (_lease, service) = self.enter_route(object.dataset_id)?;
        if let Some(source) = service.verified_frames(object) {
            source.get_range_frames(object, offset, length, sink)
        } else {
            service.get_range(object, offset, length, &mut CopyWriter(sink))
        }
    }
}

fn container_key(kind: Kind, name: &str) -> String {
    format!("{}/{name}", kind.prefix())
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| Error::Backend(Box::new(e)))
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > 4096 {
        return Err(Error::Corruption("oversized container record".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid container record".into()))
}

fn put_state(key: String, value: Vec<u8>) -> StateMutation {
    StateMutation {
        key,
        condition: StateCondition::Any,
        value: Some(value),
    }
}

fn validate_create(r: &Create) -> Result<()> {
    let name = &r.name;
    if !(3..=63).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || name.starts_with('-')
        || name.ends_with('-')
        || r.mode.is_some_and(|m| m > 0o777)
        || (r.kind == Kind::Bucket
            && (r.read_only || r.uid.is_some() || r.gid.is_some() || r.mode.is_some()))
    {
        return Err(Error::InvalidArgument("invalid container name or settings"));
    }
    Ok(())
}

fn map_fs(e: filesystem::model::Error) -> Error {
    Error::Backend(Box::new(e))
}

fn map_port(e: FilesError) -> Error {
    match e {
        FilesError::NotFound => Error::NotFound,
        FilesError::NoSpace => Error::ResourceExhausted("filesystem out of space".into()),
        FilesError::Resource { message } => Error::ResourceExhausted(message),
        FilesError::Conflict { message } => Error::Conflict(message),
        FilesError::Exists => Error::Conflict("entry already exists".into()),
        FilesError::NotEmpty => Error::Conflict("directory not empty".into()),
        FilesError::Permission | FilesError::Access => Error::Unauthorized,
        other => Error::Backend(Box::new(std::io::Error::other(format!("{other:?}")))),
    }
}

fn capacity_error(e: &Error) -> bool {
    match e {
        Error::ResourceExhausted(_) => true,
        Error::Io(e) => e.kind() == std::io::ErrorKind::StorageFull,
        Error::Backend(e) => {
            if let Some(e) = e.downcast_ref::<Error>() {
                capacity_error(e)
            } else if let Some(e) = e.downcast_ref::<filesystem::model::Error>() {
                match e {
                    filesystem::model::Error::Resource => true,
                    filesystem::model::Error::Storage(e) => capacity_error(e),
                    _ => false,
                }
            } else {
                false
            }
        }
        _ => false,
    }
}
