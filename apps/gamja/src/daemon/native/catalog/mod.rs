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
pub(super) const INODE_BITS: u32 = 40;
pub(super) const INODE_MAX: u64 = (1 << INODE_BITS) - 1;
struct AdmittedRoute {
    // Release service ownership before reopening admission on an unconsumed route.
    route: Option<Arc<dyn ObjectService>>,
    lease: admission::Lease,
}
pub(super) struct Catalog {
    pool: Arc<pool::Pool>,
    records: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectService>,
    active: RwLock<Active>,
    files: Mutex<BTreeMap<u64, FileEntry>>,
    mutation: Mutex<()>,
    uploads: Mutex<Vec<Arc<dyn contracts::containers::UploadActivity>>>,
    gates: [admission::Gate; 64],
    epoch: std::sync::atomic::AtomicU64,
    legacy: Option<u64>,
    buckets_enabled: bool,
    shares_enabled: bool,
}
impl Catalog {
    pub fn open(
        pool: Arc<pool::Pool>,
        settings: &super::Settings,
        legacy: Option<Arc<pool::Files>>,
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
            if control.root_dataset.is_some_and(|id| id != nfs.dataset) {
                return Err(Error::InvalidArgument(
                    "NFS root dataset cannot change after catalog initialization",
                ));
            }
            if control.root_dataset.is_none() {
                control.root_dataset = Some(nfs.dataset);
                records.save("control", &encode(&control)?)?;
            }
        }
        let this = Arc::new(Self {
            objects: pool.user_objects(),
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
            legacy: settings.nfs.as_ref().map(|n| n.dataset),
            buckets_enabled: settings.s3.is_some(),
            shares_enabled: settings.nfs.is_some(),
        });
        if let Some(f) = legacy {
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
                && let Some(dataset) = self.legacy
            {
                let legacy = self
                    .files
                    .lock()
                    .unwrap()
                    .get(&dataset)
                    .map(|entry| entry.files.clone())
                    .ok_or(Error::NotFound)?;
                match legacy.lookup(legacy.root(), &r.container.name) {
                    Err(filesystem::model::Error::NotFound) => {}
                    Ok(_) => {
                        return Err(Error::Conflict(
                            "share name conflicts with a legacy root entry".into(),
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
    fn enter_route(&self, dataset: DatasetId) -> Result<AdmittedRoute> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        let active = self.active.read().unwrap();
        let entry = active.datasets.get(&dataset.0).ok_or(Error::NotFound)?;
        Ok(AdmittedRoute {
            lease,
            route: entry.route.clone(),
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
    pub fn legacy_dataset(&self) -> Option<u64> {
        self.legacy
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
