use super::SYSTEM_DATASET;
use contracts::{ObjectCloning, ObjectPublication, ObjectService};
use model::*;
use std::{
    io::{Read, Write},
    sync::Arc,
};

pub struct UserObjects(pub Arc<dyn ObjectService>);
fn user(dataset: DatasetId) -> Result<()> {
    if dataset == SYSTEM_DATASET {
        Err(Error::InvalidArgument(
            "dataset is reserved for protocol state",
        ))
    } else {
        Ok(())
    }
}
impl ObjectService for UserObjects {
    fn open_read(&self, d: DatasetId, k: &str) -> Option<Result<contracts::shard::ReadReply>> {
        if let Err(error) = user(d) {
            return Some(Err(error));
        }
        self.0.open_read(d, k)
    }
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        user(object.dataset_id).ok()?;
        self.0
            .verified_frames(object)
            .map(|_| self as &dyn contracts::frames::VerifiedFrameSource)
    }
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.0.cloning().map(|_| self as &dyn ObjectCloning)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.0.publication().map(|_| self as &dyn ObjectPublication)
    }
    fn head_object(&self, d: DatasetId, k: &str) -> Result<ObjectInfo> {
        user(d)?;
        self.0.head_object(d, k)
    }
    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        user(d)?;
        self.0.put_object(d, k, r, c, m)
    }
    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<contracts::puts::PutPreparation>> {
        user(dataset)?;
        self.0.clone().prepare_put(dataset, key, bytes)
    }
    fn put_object_bytes(
        &self,
        d: DatasetId,
        k: &str,
        bytes: &[u8],
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        user(d)?;
        self.0.put_object_bytes(d, k, bytes, c, m)
    }
    fn put_verified_buffered(
        &self,
        d: DatasetId,
        k: &str,
        input: contracts::puts::VerifiedBufferedPut,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        user(d)?;
        self.0.put_verified_buffered(d, k, input, c, m)
    }
    fn get_range(&self, o: &ObjectInfo, p: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        user(o.dataset_id)?;
        self.0.get_range(o, p, n, w)
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        user(d)?;
        self.0.delete_object(d, k, c)
    }
    fn list_objects(&self, d: DatasetId, p: &str, a: Option<&str>, n: usize) -> Result<ObjectPage> {
        user(d)?;
        self.0.list_objects(d, p, a, n)
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        user(d)?;
        self.0.rename_object(d, s, t)
    }
}
impl ObjectCloning for UserObjects {
    fn domain_id(&self) -> [u8; 16] {
        self.0
            .cloning()
            .expect("advertised clone capability")
            .domain_id()
    }
    fn max_bytes(&self) -> u64 {
        self.0
            .cloning()
            .expect("advertised clone capability")
            .max_bytes()
    }
    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        user(source.dataset_id)?;
        self.0
            .cloning()
            .ok_or(Error::InvalidArgument("clone receiver unavailable"))?
            .clone_object(domain, source, target, condition, metadata)
    }
}
impl ObjectPublication for UserObjects {
    fn lookup_publication(&self, r: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        user(r.dataset_id)?;
        self.0
            .publication()
            .ok_or(Error::InvalidArgument("publication receiver unavailable"))?
            .lookup_publication(r)
    }
    fn put_object_once(&self, r: &PublicationRequest, input: &mut dyn Read) -> Result<ObjectInfo> {
        user(r.dataset_id)?;
        self.0
            .publication()
            .ok_or(Error::InvalidArgument("publication receiver unavailable"))?
            .put_object_once(r, input)
    }
}

pub struct ScopedObjects {
    inner: Arc<dyn ObjectService>,
    prefix: String,
    tenant: bool,
}
impl ScopedObjects {
    fn publication_request(&self, r: &PublicationRequest) -> Result<PublicationRequest> {
        self.dataset(r.dataset_id)?;
        let mut request = r.clone();
        let mut key = self.prefix.as_bytes().to_vec();
        key.extend(request.request_id.0);
        request.request_id = ChunkId::from_bytes(&key);
        request.key = self.key(&r.key)?;
        Ok(request)
    }
    pub fn new(inner: Arc<dyn ObjectService>, scope: &str) -> Result<Self> {
        if scope.is_empty()
            || scope.len() > 64
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidArgument("invalid protocol scope"));
        }
        Ok(Self {
            inner,
            prefix: format!("{scope}/"),
            tenant: false,
        })
    }
    pub fn tenant(inner: Arc<dyn ObjectService>, scope: &str) -> Result<Self> {
        let mut value = Self::new(inner, scope)?;
        value.tenant = true;
        Ok(value)
    }
    fn key(&self, key: &str) -> Result<String> {
        if key.is_empty() || key.len() + self.prefix.len() > 4096 {
            return Err(Error::InvalidArgument("invalid protocol object key"));
        }
        Ok(format!("{}{key}", self.prefix))
    }
    fn descriptor(&self, mut object: ObjectInfo) -> Result<ObjectInfo> {
        object.key = object
            .key
            .strip_prefix(&self.prefix)
            .ok_or_else(|| Error::Corruption("protocol object escaped its role".into()))?
            .to_owned();
        Ok(object)
    }
    fn dataset(&self, d: DatasetId) -> Result<()> {
        if (self.tenant && d == SYSTEM_DATASET) || (!self.tenant && d != SYSTEM_DATASET) {
            return Err(Error::NotFound);
        }
        Ok(())
    }
}
impl ObjectService for ScopedObjects {
    fn open_read(&self, d: DatasetId, k: &str) -> Option<Result<contracts::shard::ReadReply>> {
        if let Err(error) = self.dataset(d) {
            return Some(Err(error));
        }
        let key = match self.key(k) {
            Ok(key) => key,
            Err(error) => return Some(Err(error)),
        };
        self.inner.open_read(d, &key).map(|result| {
            result.and_then(|mut reply| {
                if !reply.object.key.starts_with(&self.prefix) {
                    return Err(Error::Corruption("protocol object escaped its role".into()));
                }
                // Keep the charged key allocation and metadata ownership; strip only our ASCII prefix.
                reply.object.key.drain(..self.prefix.len());
                Ok(reply)
            })
        })
    }
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        self.dataset(object.dataset_id).ok()?;
        let mut translated = object.clone();
        translated.key = self.key(&object.key).ok()?;
        self.inner
            .verified_frames(&translated)
            .map(|_| self as &dyn contracts::frames::VerifiedFrameSource)
    }
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.inner.cloning().map(|_| self as &dyn ObjectCloning)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.inner
            .publication()
            .map(|_| self as &dyn ObjectPublication)
    }
    fn head_object(&self, d: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.dataset(d)?;
        self.descriptor(self.inner.head_object(d, &self.key(k)?)?)
    }
    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        self.dataset(d)?;
        self.descriptor(self.inner.put_object(d, &self.key(k)?, r, c, m)?)
    }
    fn get_range(&self, o: &ObjectInfo, p: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        self.dataset(o.dataset_id)?;
        let mut object = o.clone();
        object.key = self.key(&o.key)?;
        self.inner.get_range(&object, p, n, w)
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        self.dataset(d)?;
        self.inner.delete_object(d, &self.key(k)?, c)
    }
    fn list_objects(&self, d: DatasetId, p: &str, a: Option<&str>, n: usize) -> Result<ObjectPage> {
        self.dataset(d)?;
        if p.len() + self.prefix.len() > 4096 {
            return Err(Error::InvalidArgument("invalid protocol prefix"));
        }
        let prefix = format!("{}{p}", self.prefix);
        let after = a.map(|a| self.key(a)).transpose()?;
        let page = self.inner.list_objects(d, &prefix, after.as_deref(), n)?;
        let objects = page
            .objects
            .into_iter()
            .map(|o| self.descriptor(o))
            .collect::<Result<_>>()?;
        let next_cursor = page
            .next_cursor
            .map(|cursor| {
                cursor
                    .strip_prefix(&self.prefix)
                    .map(str::to_owned)
                    .ok_or_else(|| Error::Corruption("protocol cursor escaped its role".into()))
            })
            .transpose()?;
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        self.dataset(d)?;
        self.inner.rename_object(d, &self.key(s)?, &self.key(t)?)
    }
}
impl ObjectCloning for ScopedObjects {
    fn domain_id(&self) -> [u8; 16] {
        self.inner
            .cloning()
            .expect("advertised clone capability")
            .domain_id()
    }
    fn max_bytes(&self) -> u64 {
        self.inner
            .cloning()
            .expect("advertised clone capability")
            .max_bytes()
    }
    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.dataset(source.dataset_id)?;
        let mut source = source.clone();
        source.key = self.key(&source.key)?;
        let object = self
            .inner
            .cloning()
            .ok_or(Error::InvalidArgument("clone receiver unavailable"))?
            .clone_object(domain, &source, &self.key(target)?, condition, metadata)?;
        self.descriptor(object)
    }
}
impl ObjectPublication for ScopedObjects {
    fn lookup_publication(&self, r: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let request = self.publication_request(r)?;
        self.inner
            .publication()
            .ok_or(Error::InvalidArgument("publication receiver unavailable"))?
            .lookup_publication(&request)?
            .map(|o| self.descriptor(o))
            .transpose()
    }
    fn put_object_once(&self, r: &PublicationRequest, input: &mut dyn Read) -> Result<ObjectInfo> {
        let request = self.publication_request(r)?;
        self.descriptor(
            self.inner
                .publication()
                .ok_or(Error::InvalidArgument("publication receiver unavailable"))?
                .put_object_once(&request, input)?,
        )
    }
}

impl contracts::frames::VerifiedFrameSource for UserObjects {
    fn get_range_frames(
        &self,
        o: &ObjectInfo,
        p: u64,
        n: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        user(o.dataset_id)?;
        self.0
            .verified_frames(o)
            .ok_or(Error::InvalidArgument("verified receiver unavailable"))?
            .get_range_frames(o, p, n, sink)
    }
}
impl contracts::frames::VerifiedFrameSource for ScopedObjects {
    fn get_range_frames(
        &self,
        o: &ObjectInfo,
        p: u64,
        n: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.dataset(o.dataset_id)?;
        let mut object = o.clone();
        object.key = self.key(&o.key)?;
        self.inner
            .verified_frames(&object)
            .ok_or(Error::InvalidArgument("verified receiver unavailable"))?
            .get_range_frames(&object, p, n, sink)
    }
}
