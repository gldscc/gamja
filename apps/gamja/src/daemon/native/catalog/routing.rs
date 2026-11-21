//! One bounded active set, indexed by borrowed names, dataset and slot under one lock.
use super::*;
#[derive(Default)]
pub(super) struct Active {
    buckets: BTreeMap<String, Arc<Container>>,
    shares: BTreeMap<String, Arc<Container>>,
    pub datasets: BTreeMap<u64, Dataset>,
    slots: BTreeMap<u32, Arc<Container>>,
    // A present entry with no service is fenced until the durable route is reopened.
    pub object_ranges: BTreeMap<DatasetId, Option<Arc<node::RangeObjects>>>,
}
#[derive(Default)]
pub(super) struct Dataset {
    pub buckets: usize,
    pub share: Option<Arc<Container>>,
    pub route: Option<Arc<dyn ObjectService>>,
}
impl Active {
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
    pub fn len(&self) -> usize {
        self.buckets.len() + self.shares.len()
    }
    pub fn count(&self, kind: Kind) -> usize {
        self.map(kind).len()
    }
    pub fn list(&self, kind: Kind) -> Vec<Container> {
        self.map(kind)
            .values()
            .map(|c| c.as_ref().clone())
            .collect()
    }
    pub fn get(&self, kind: Kind, name: &str) -> Option<&Arc<Container>> {
        self.map(kind).get(name)
    }
    pub fn validate_insert(&self, c: &Container) -> Result<()> {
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
    pub fn insert(&mut self, c: Container, route: Option<Arc<dyn ObjectService>>) -> Result<()> {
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
    pub fn remove(&mut self, kind: Kind, name: &str) -> Option<Arc<Container>> {
        let c = self.map_mut(kind).remove(name)?;
        let dataset = self
            .datasets
            .get_mut(&c.dataset)
            .expect("active dataset index");
        match kind {
            Kind::Bucket => dataset.buckets -= 1,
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
    pub fn share(&self, name: &str) -> Option<&Arc<Container>> {
        self.shares.get(name)
    }
    pub fn slot(&self, slot: u32) -> Option<&Arc<Container>> {
        self.slots.get(&slot)
    }
    pub fn reserved(&self, name: &str) -> bool {
        self.shares.get(name).is_some_and(|c| c.slot != 0)
    }
}
pub(super) struct FileEntry {
    pub files: Arc<pool::Files>,
    pub objects: Arc<dyn ObjectService>,
}
impl FileEntry {
    pub fn new(files: Arc<pool::Files>) -> Result<Self> {
        let objects = Arc::new(::objects::FileObjects::new(files.clone())?);
        Ok(Self { files, objects })
    }
}
