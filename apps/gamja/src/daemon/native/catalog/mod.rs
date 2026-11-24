//! Pool-owned lifecycle catalog. Only the fixed active set is resident; tombstones stay on disk.
mod admission;
mod lifecycle;
mod records;
mod routing;
use records::*;
use routing::{Active, FileEntry};
pub(super) mod objects;
use contracts::{
    ObjectService, StateCondition, StateMutation, StateStore,
    containers::{Container, Directory, Kind},
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, RwLock},
};
const MAX_ACTIVE: usize = 128;
const INODE_MAX: u64 = nfs::filesystem::routing::LOCAL_INODE_MAX;
struct AdmittedRoute {
    // Release service ownership before reopening admission on an unconsumed route.
    route: Option<Arc<dyn ObjectService>>,
    lease: admission::Lease,
    explicit_range: bool,
}

pub(super) struct SlotLease {
    pub(super) dataset: DatasetId,
    _lease: admission::Lease,
}

pub(super) struct Catalog {
    pool: Arc<pool::approval::Owner>,
    records: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectService>,
    active: RwLock<Active>,
    files: Mutex<BTreeMap<u64, FileEntry>>,
    mutation: Mutex<()>,
    uploads: Mutex<Vec<Arc<dyn contracts::containers::UploadActivity>>>,
    gates: [admission::Gate; 64],
    epoch: std::sync::atomic::AtomicU64,
    root_nfs_dataset: Option<u64>,
    buckets_enabled: bool,
    shares_enabled: bool,
    control_plane: Option<std::path::PathBuf>,
}
impl Catalog {
    pub(super) fn validate_root_dataset(pool: &pool::Pool, dataset: DatasetId) -> Result<()> {
        if let Some(control) = pool.protocol_records("containers")?.load("control")? {
            Self::check_root_dataset(decode::<Control>(&control)?.root_dataset, dataset.0)?;
        }
        Ok(())
    }

    fn check_root_dataset(root: Option<u64>, wanted: u64) -> Result<()> {
        if root.is_some_and(|id| id != wanted) {
            return Err(Error::InvalidArgument(
                "NFS root dataset cannot change after catalog initialization",
            ));
        }
        Ok(())
    }

    pub fn open(
        pool: Arc<pool::approval::Owner>,
        settings: &super::Settings,
        root_nfs_files: Option<Arc<pool::Files>>,
    ) -> Result<Arc<Self>> {
        let records = pool.protocol_records("containers")?;
        if records.load("control")?.is_none() {
            records.apply(&[StateMutation {
                key: "control".into(),
                condition: StateCondition::Missing,
                value: Some(encode(&Control {
                    root_dataset: settings.nfs.as_ref().map(|n| n.dataset),
                    next: 1 << 63,
                    slot: 1,
                    epoch: 0,
                })?),
            }])?;
        }
        let mut control: Control = decode(&records.load("control")?.ok_or(Error::NotFound)?)?;
        if let Some(nfs) = &settings.nfs {
            Self::check_root_dataset(control.root_dataset, nfs.dataset)?;
            if control.root_dataset.is_none() {
                control.root_dataset = Some(nfs.dataset);
                records.save("control", &encode(&control)?)?;
            }
        }
        let objects =
            pool.user_objects_with_threshold(settings.storage.small_object_threshold_bytes)?;
        let this = Arc::new(Self {
            objects,
            pool,
            records: records.clone(),
            active: RwLock::new(Active::default()),
            files: Mutex::new(BTreeMap::new()),
            mutation: Mutex::new(()),
            uploads: Mutex::new(Vec::with_capacity(2)),
            gates: std::array::from_fn(|_| admission::Gate::default()),
            epoch: std::sync::atomic::AtomicU64::new(
                decode::<Control>(&records.load("control")?.ok_or(Error::NotFound)?)?.epoch,
            ),
            root_nfs_dataset: settings.nfs.as_ref().map(|n| n.dataset),
            buckets_enabled: settings.s3.is_some(),
            control_plane: settings.control_plane.clone(),
            shares_enabled: settings.nfs.is_some(),
        });
        if let Some(f) = root_nfs_files {
            f.set_inode_limit(INODE_MAX).map_err(map)?;
            this.files
                .lock()
                .unwrap()
                .insert(f.dataset_id().0, FileEntry::new(f)?);
        }
        if let Some(s3) = &settings.s3 {
            for (name, dataset) in &s3.buckets {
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
        }
        if let Some(n) = &settings.nfs {
            let name = format!("dataset-{}", n.dataset);
            this.seed(Container {
                kind: Kind::Share,
                name: name.clone(),
                id: name,
                dataset: n.dataset,
                revision: 1,
                slot: 0,
                read_only: n.read_only,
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
                    let mut record: Record =
                        decode(&this.records.load(&primary)?.ok_or_else(|| {
                            Error::Corruption("missing container record".into())
                        })?)?;
                    if primary != key(record.container.kind, &record.container.name) {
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
                        .unwrap()
                        .validate_insert(&record.container)?;
                    if record.phase == "creating" {
                        if let Err(error) = this.initialize(&record) {
                            if capacity_error(&error) || matches!(error, Error::Conflict(_)) {
                                eprintln!("Container creation is awaiting free capacity");
                                continue;
                            }
                            return Err(error);
                        }
                        record.phase = "active".into();
                        this.records.save(&primary, &encode(&record)?)?;
                    }
                    if record.phase != "active" {
                        return Err(Error::Corruption("invalid active container phase".into()));
                    }
                    if record.container.kind == Kind::Share {
                        this.filesystem(&record.container)?;
                    }
                    let route = this.cached_route(&record.container)?;
                    let mut active = this.active.write().unwrap();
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
        let k = key(c.kind, &c.name);
        if self.records.load(&k)?.is_none() {
            self.records.apply(&[
                StateMutation {
                    key: k.clone(),
                    condition: StateCondition::Missing,
                    value: Some(encode(&Record {
                        container: c,
                        phase: "active".into(),
                        uid: 0,
                        gid: 0,
                        mode: 0o755,
                    })?),
                },
                put(format!("active/{k}"), k.into_bytes()),
            ])?;
        }
        Ok(())
    }
    fn initialize(&self, r: &Record) -> Result<()> {
        if r.container.kind == Kind::Share {
            if r.container.slot != 0
                && let Some(dataset) = self.root_nfs_dataset
            {
                let root_files = self
                    .files
                    .lock()
                    .unwrap()
                    .get(&dataset)
                    .map(|entry| entry.files.clone())
                    .ok_or(Error::NotFound)?;
                match root_files.lookup(root_files.root(), &r.container.name) {
                    Err(filesystem::model::Error::NotFound) => {}
                    Ok(_) => {
                        return Err(Error::Conflict(
                            "share name conflicts with a root NFS export entry".into(),
                        ));
                    }
                    Err(e) => return Err(map(e)),
                }
            }
            let f = self.filesystem(&r.container)?;
            f.setattr(
                f.root(),
                &filesystem::model::SetAttributes {
                    mode: Some(r.mode),
                    uid: Some(r.uid),
                    gid: Some(r.gid),
                    ..Default::default()
                },
            )
            .map_err(map)?;
        }
        Ok(())
    }
    pub fn filesystem(&self, c: &Container) -> Result<Arc<pool::Files>> {
        let mut cache = self.files.lock().unwrap();
        if let Some(f) = cache.get(&c.dataset) {
            return Ok(f.files.clone());
        }
        if cache.len() >= MAX_ACTIVE {
            return Err(Error::ResourceExhausted(
                "active filesystem limit reached".into(),
            ));
        }
        let f = self.pool.filesystem(DatasetId(c.dataset), true)?;
        f.set_inode_limit(INODE_MAX).map_err(map)?;
        f.suspend_reclamation();
        cache.insert(c.dataset, FileEntry::new(f.clone())?);
        Ok(f)
    }
    fn cached_route(&self, c: &Container) -> Result<Option<Arc<dyn ObjectService>>> {
        if c.kind != Kind::Share || c.slot == 0 {
            return Ok(None);
        }
        self.files
            .lock()
            .unwrap()
            .get(&c.dataset)
            .map(|entry| Some(entry.objects.clone()))
            .ok_or_else(|| Error::Corruption("active share filesystem route missing".into()))
    }
    pub(super) fn install_object_ranges(
        &self,
        ranges: BTreeMap<DatasetId, Arc<node::RangeObjects>>,
    ) {
        self.active.write().unwrap().object_ranges = ranges
            .into_iter()
            .map(|(id, service)| (id, Some(service)))
            .collect();
    }

    pub(super) fn enroll_object_bucket(
        &self,
        enrollment: &super::config::object_routing::gateway::enrollment::Enrollment,
        service: Option<Arc<node::RangeObjects>>,
    ) -> Result<()> {
        let _mutation = self.mutation.lock().unwrap();
        let dataset = enrollment.dataset();
        let name = &enrollment.bucket;
        lifecycle::validate(&contracts::containers::Create {
            kind: Kind::Bucket,
            name: name.clone(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        })?;
        let primary = key(Kind::Bucket, name);
        let encoded = enrollment.encode()?;
        if let Some(existing) = self.records.load(&enrollment.key())? {
            let active = self.active.read().unwrap();
            if existing.as_ref() == encoded
                && active
                    .get(Kind::Bucket, name)
                    .is_some_and(|bucket| bucket.dataset == dataset.0)
            {
                return Ok(());
            }
            return Err(Error::Conflict(
                "object enrollment already belongs to a different or retired bucket".into(),
            ));
        }
        let service = service.ok_or_else(|| {
            Error::Conflict("object enrollment must use an unassigned dataset".into())
        })?;
        if self
            .records
            .list(
                super::config::object_routing::gateway::enrollment::PREFIX,
                None,
                MAX_ACTIVE,
            )?
            .keys
            .len()
            >= MAX_ACTIVE
        {
            return Err(Error::ResourceExhausted(
                "durable object enrollment limit reached".into(),
            ));
        }
        if !self.buckets_enabled
            || self.records.load(&primary)?.is_some()
            || self.pool.contains_filesystem(dataset)?
        {
            return Err(Error::Conflict(
                "object enrollment bucket or dataset is already reserved".into(),
            ));
        }
        let container = Container {
            kind: Kind::Bucket,
            name: name.clone(),
            id: name.clone(),
            dataset: dataset.0,
            revision: 1,
            slot: 0,
            read_only: false,
        };
        {
            let active = self.active.read().unwrap();
            active.validate_insert(&container)?;
            if active.count(Kind::Bucket) >= MAX_ACTIVE
                || active.datasets.contains_key(&dataset.0)
                || active.object_ranges.contains_key(&dataset)
            {
                return Err(Error::Conflict(
                    "object enrollment dataset or catalog capacity is unavailable".into(),
                ));
            }
        }
        if !self
            .objects
            .list_objects(dataset, "", None, 1)?
            .objects
            .is_empty()
        {
            return Err(Error::Conflict(
                "gateway dataset contains local objects".into(),
            ));
        }
        let control = self.records.load("control")?.ok_or(Error::NotFound)?;
        let mut next: Control = decode(&control)?;
        next.epoch = next
            .epoch
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?;
        self.records.apply(&[
            StateMutation {
                key: enrollment.key(),
                condition: StateCondition::Missing,
                value: Some(encoded),
            },
            StateMutation {
                key: primary.clone(),
                condition: StateCondition::Missing,
                value: Some(encode(&Record {
                    container: container.clone(),
                    phase: "active".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                })?),
            },
            StateMutation {
                key: format!("active/{primary}"),
                condition: StateCondition::Missing,
                value: Some(primary.into_bytes()),
            },
            StateMutation {
                key: "control".into(),
                condition: StateCondition::Revision(model::ChunkId::from_bytes(&control)),
                value: Some(encode(&next)?),
            },
        ])?;
        let mut active = self.active.write().unwrap();
        active.insert(container, None)?;
        active.object_ranges.insert(dataset, Some(service));
        self.epoch
            .store(next.epoch, std::sync::atomic::Ordering::Release);
        Ok(())
    }
    pub(super) fn publish_object_range(
        &self,
        dataset: DatasetId,
        next: Arc<node::RangeObjects>,
        persist: impl FnOnce() -> Result<bool>,
    ) -> Result<()> {
        let _mutation = self.mutation.lock().unwrap();
        {
            let active = self.active.read().unwrap();
            self.explicit_object_range(&active, dataset)?
                .ok_or(Error::NotFound)?;
        }
        let route = match persist() {
            Ok(true) => Some(next),
            Ok(false) => return Ok(()),
            Err(error) => {
                if matches!(error, Error::OutcomeUnknown(_)) || self.pool.raw_store().is_fenced() {
                    self.active
                        .write()
                        .unwrap()
                        .object_ranges
                        .insert(dataset, None);
                }
                return Err(error);
            }
        };
        self.active
            .write()
            .unwrap()
            .object_ranges
            .insert(dataset, route);
        Ok(())
    }
    pub(super) fn object_range_snapshot(
        &self,
        dataset: DatasetId,
    ) -> Result<Arc<node::RangeObjects>> {
        let active = self.active.read().unwrap();
        self.explicit_object_range(&active, dataset)?
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn explicit_object_range<'a>(
        &self,
        active: &'a Active,
        dataset: DatasetId,
    ) -> Result<Option<&'a Arc<node::RangeObjects>>> {
        // The shared root NFS export continues through the caller's shared adapter.
        if self.root_nfs_dataset == Some(dataset.0) {
            return Ok(None);
        }
        active
            .object_ranges
            .get(&dataset)
            .map(|route| {
                route.as_ref().ok_or_else(|| {
                    Error::OutcomeUnknown(
                        "object range publication requires gateway restart".into(),
                    )
                })
            })
            .transpose()
    }
    fn enter_route(&self, dataset: DatasetId) -> Result<AdmittedRoute> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        let active = self.active.read().unwrap();
        let entry = active.datasets.get(&dataset.0).ok_or(Error::NotFound)?;
        let (route, explicit_range) = match &entry.route {
            Some(route) => (Some(route.clone()), false),
            None => {
                let route = self.explicit_object_range(&active, dataset)?;
                (
                    route.cloned().map(|route| route as Arc<dyn ObjectService>),
                    route.is_some(),
                )
            }
        };
        Ok(AdmittedRoute {
            lease,
            route,
            explicit_range,
        })
    }
    pub fn container(&self, kind: Kind, name: &str) -> Result<Arc<Container>> {
        self.active
            .read()
            .unwrap()
            .get(kind, name)
            .cloned()
            .ok_or(Error::NotFound)
    }
    pub fn share(&self, name: &str) -> Result<Arc<Container>> {
        self.active
            .read()
            .unwrap()
            .share(name)
            .cloned()
            .ok_or(Error::NotFound)
    }
    pub fn slot(&self, slot: u32) -> Result<Arc<Container>> {
        self.active
            .read()
            .unwrap()
            .slot(slot)
            .cloned()
            .ok_or(Error::NotFound)
    }

    pub(super) fn slot_for_dataset(&self, slot: u32, dataset: DatasetId) -> Result<Arc<Container>> {
        let current = self.slot(slot)?;
        if current.dataset != dataset.0 {
            return Err(Error::NotFound);
        }
        Ok(current)
    }

    /// A slot identifies its admission gate before acquisition. Verify the binding under that gate.
    pub(super) fn enter_slot(&self, slot: u32) -> Result<(Arc<Container>, SlotLease)> {
        let dataset = self
            .active
            .read()
            .unwrap()
            .slot(slot)
            .map(|container| DatasetId(container.dataset))
            .ok_or(Error::NotFound)?;
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        let container = self.slot_for_dataset(slot, dataset)?;
        Ok((
            container,
            SlotLease {
                dataset,
                _lease: lease,
            },
        ))
    }

    pub fn retire_step(&self) -> Result<()> {
        let page = self.records.list("retire/", None, 1)?;
        let Some(key) = page.keys.first() else {
            return Ok(());
        };
        let Some(bytes) = self.records.load(key)? else {
            return Ok(());
        };
        let mut retired: Retired = decode(&bytes)?;
        let f = self.pool.filesystem(DatasetId(retired.dataset), false)?;
        f.reconcile().map_err(map)?;
        f.resume_reclamation();
        retired.after = f.reap_orphans(retired.after, 32).map_err(map)?;
        if retired.after.is_some() {
            self.records.save(key, &encode(&retired)?)?;
        } else {
            self.records.remove(key)?;
        }
        Ok(())
    }
    pub fn epoch(&self) -> Result<u64> {
        Ok(self.epoch.load(std::sync::atomic::Ordering::Acquire))
    }
    pub fn reserved(&self, name: &str) -> bool {
        self.active.read().unwrap().reserved(name)
    }
    pub fn root_nfs_dataset(&self) -> Option<u64> {
        self.root_nfs_dataset
    }
    pub fn suspend_reclamation(&self) {
        for files in self.files.lock().unwrap().values() {
            files.files.suspend_reclamation();
        }
    }
    pub fn register_uploads(
        &self,
        activity: Arc<dyn contracts::containers::UploadActivity>,
    ) -> Result<()> {
        let mut uploads = self.uploads.lock().unwrap();
        if uploads.len() >= 2 {
            return Err(Error::InvalidArgument(
                "upload activity source limit reached",
            ));
        }
        uploads.push(activity);
        Ok(())
    }
    fn pending_uploads(&self, dataset: u64) -> Result<bool> {
        for source in self.uploads.lock().unwrap().iter() {
            if source.has_pending(DatasetId(dataset))? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
#[cfg(test)]
mod tests;
