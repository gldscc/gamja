//! In-memory `PersistentState` test helpers for unit tests in `crates/s3`.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::Arc,
};

use bytes::Bytes;
use contracts::{ObjectService, StateCondition, StateMutation, StatePage, StateStore, StateValue};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
    OperationId, PreparedReceipt, Result,
};
use parking_lot::Mutex;

use crate::PersistentState;

#[derive(Default)]
pub(crate) struct MemStateStore(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for MemStateStore {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self.0.lock().get(key).cloned().map(Bytes::from))
    }

    fn save(&self, key: &str, value: &[u8]) -> Result<()> {
        self.0.lock().insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let map = self.0.lock();
        let mut keys: Vec<String> = map
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = keys.len() > limit;
        keys.truncate(limit);
        let next_cursor = has_more.then(|| keys.last().cloned()).flatten();
        Ok(StatePage { keys, next_cursor })
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut map = self.0.lock();
        for change in changes {
            match &change.condition {
                StateCondition::Any => {}
                StateCondition::Missing if map.contains_key(&change.key) => {
                    return Err(Error::Conflict("key exists".into()));
                }
                StateCondition::Missing => {}
                StateCondition::Revision(rev)
                    if map.get(&change.key).map(|v| ChunkId::from_bytes(v)) != Some(*rev) =>
                {
                    return Err(Error::Conflict("revision mismatch".into()));
                }
                StateCondition::Revision(_) => {}
            }
        }
        for change in changes {
            match &change.value {
                Some(v) => {
                    map.insert(change.key.clone(), v.clone());
                }
                None => {
                    map.remove(&change.key);
                }
            }
        }
        Ok(())
    }
}

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemPartStore {
    objects: Mutex<ObjectMap>,
    next_op: std::sync::atomic::AtomicU64,
}

impl ObjectService for MemPartStore {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.objects
            .lock()
            .get(&(dataset.0, key.to_owned()))
            .map(|(info, _)| info.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        reader: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        let mut map = self.objects.lock();
        let prev = map.get(&(dataset.0, key.to_owned())).map(|(info, _)| info);
        let allowed = match condition {
            ObjectCondition::Any => true,
            ObjectCondition::Missing => prev.is_none(),
            ObjectCondition::Version(v) => prev.is_some_and(|info| info.version == v),
        };
        if !allowed {
            return Err(Error::Conflict("version".into()));
        }
        let generation = prev.map_or(0, |info| info.generation) + 1;
        let op = OperationId(
            self.next_op
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u128
                + 1,
        );
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: op,
            content_hash: ChunkId::from_bytes(&bytes),
            logical_bytes: bytes.len() as u64,
        };
        let info = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: key.to_owned(),
                generation,
                receipt,
            },
            metadata.to_vec(),
        )?;
        map.insert((dataset.0, key.to_owned()), (info.clone(), bytes));
        Ok(info)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let map = self.objects.lock();
        let (_, bytes) = map
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("range".into()))?;
        let slice = bytes
            .get(offset as usize..end as usize)
            .ok_or(Error::InvalidArgument("range".into()))?;
        output.write_all(slice)?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let mut map = self.objects.lock();
        let prev = map.get(&(dataset.0, key.to_owned())).map(|(info, _)| info);
        let allowed = match condition {
            ObjectCondition::Any => true,
            ObjectCondition::Missing => prev.is_none(),
            ObjectCondition::Version(v) => prev.is_some_and(|info| info.version == v),
        };
        if !allowed {
            return Err(Error::Conflict("version".into()));
        }
        map.remove(&(dataset.0, key.to_owned()));
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let map = self.objects.lock();
        let mut objects: Vec<ObjectInfo> = map
            .iter()
            .filter(|((ds, k), _)| {
                *ds == dataset.0 && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(limit + 1)
            .map(|(_, (info, _))| info.clone())
            .collect();
        let has_more = objects.len() > limit;
        objects.truncate(limit);
        let next_cursor = has_more
            .then(|| objects.last().map(|info| info.key.clone()))
            .flatten();
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }

    fn rename_object(&self, dataset: DatasetId, src: &str, dst: &str) -> Result<()> {
        let mut map = self.objects.lock();
        let (mut info, bytes) = map
            .remove(&(dataset.0, src.to_owned()))
            .ok_or(Error::NotFound)?;
        info.key = dst.to_owned();
        map.insert((dataset.0, dst.to_owned()), (info, bytes));
        Ok(())
    }
}

pub(crate) fn in_memory_persistent_state() -> PersistentState {
    PersistentState {
        records: Arc::new(MemStateStore::default()),
        parts: Arc::new(MemPartStore::default()),
    }
}

pub(crate) struct AllowAllTestProvider {
    pub(crate) access_key: String,
    pub(crate) secret_key: String,
}

impl AllowAllTestProvider {
    pub(crate) fn arc(access_key: &str, secret_key: &str) -> Arc<dyn crate::CredentialProvider> {
        Arc::new(Self {
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
        })
    }
}

#[async_trait::async_trait]
impl crate::CredentialProvider for AllowAllTestProvider {
    async fn lookup(&self, access_key: &str) -> Result<Option<crate::SigningCredential>> {
        Ok(
            (access_key == self.access_key).then(|| crate::SigningCredential {
                secret_key: self.secret_key.as_str().into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{access_key}"),
            }),
        )
    }

    async fn authorize(&self, access_key: &str, _: Option<&str>, _: &str, _: &str) -> Result<bool> {
        Ok(access_key == self.access_key)
    }
}
