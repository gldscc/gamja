//! Logical conflict resources carried by the Pool's shared Store executor.
use crate::{Files, Pool, block, files_approval, object_approval};
use model::{DatasetId, Error, Result};
use std::{cmp::Ordering, sync::Arc};
use volume::{
    Store,
    budget::MemoryLease,
    journal::{
        Shard,
        approval::{Access, ApprovalJournal, Checkpoint, Executor},
    },
};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub enum Resource {
    Block(u32, [u8; 16]),
    FilesInode(u64, u64),
    FilesData(u64, u64),
    Object(u64, ObjectKey),
}

/// The ingress request and its footprint share one charged exact key.
#[derive(Clone)]
pub struct ObjectKey(Arc<Key>);

struct Key {
    value: String,
    _memory: MemoryLease,
}

impl ObjectKey {
    pub(crate) fn new(store: &Store, value: String) -> Result<Self> {
        let memory = store.reserve_memory(value.capacity() + size_of::<Key>() + 64)?;
        Ok(Self(Arc::new(Key {
            value,
            _memory: memory,
        })))
    }

    pub fn as_str(&self) -> &str {
        &self.0.value
    }
}

impl PartialEq for ObjectKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for ObjectKey {}
impl PartialOrd for ObjectKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ObjectKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.value.cmp(&other.0.value)
    }
}

pub enum Footprint {
    Single([Access<Resource>; 1]),
    InodeAndData([Access<Resource>; 2]),
}

impl AsRef<[Access<Resource>]> for Footprint {
    fn as_ref(&self) -> &[Access<Resource>] {
        match self {
            Self::Single(range) => range,
            Self::InodeAndData(ranges) => ranges,
        }
    }
}

/// One projection and checkpoint owner for the protocols sharing this Store.
pub struct Shared<D, const SLOTS: usize> {
    pub block: block::approval::View,
    pub files: files_approval::View,
    pub objects: object_approval::View,
    pub executor: Executor<Footprint, D, SLOTS>,
}

impl<D, const SLOTS: usize> Shared<D, SLOTS> {
    pub fn recover(pool: &Pool, lanes: [Shard; 2]) -> Result<Self> {
        use crate::owner::format::{FORMAT_KEY, PoolFormat};

        if PoolFormat::read(pool.store.get(FORMAT_KEY)?.as_deref())? != PoolFormat::Base
            || block::has_legacy_journal(&pool.store)?
        {
            return Err(Error::Conflict(
                "legacy journal bindings require migration before shared approval".into(),
            ));
        }
        let block = block::approval::View::new(pool.store.clone())?;
        let files = files_approval::View::new(pool.store.clone())?;
        let objects = object_approval::View::new(pool.store.clone())?;
        let journal = ApprovalJournal::recover(lanes, |payload, record, decision| {
            if block::approval::matches(&decision) {
                block.project(payload, record, decision)
            } else if files_approval::matches(&decision) {
                files.project(payload, record, decision)
            } else if object_approval::matches(&decision) {
                objects.project(payload, record, decision)
            } else {
                Err(unknown_decision())
            }
        })?;
        if !journal.belongs_to(&pool.store) {
            return Err(Error::Conflict(
                "approval lanes belong to another Pool".into(),
            ));
        }
        Ok(Self {
            block,
            files,
            objects,
            executor: Executor::new(journal)?,
        })
    }

    /// The resolver provides already-open Files namespaces. It runs under the
    /// checkpoint writer and must not create a namespace or open another writer.
    pub fn checkpoint(
        &self,
        pool: &Pool,
        maximum: usize,
        mut files: impl FnMut(DatasetId) -> Result<Arc<Files>>,
    ) -> Result<Checkpoint> {
        self.executor.checkpoint(
            maximum,
            |tx, payload, record, decision| {
                if !payload.belongs_to(&pool.store) {
                    return Err(Error::Conflict(
                        "approval checkpoint belongs to another Pool".into(),
                    ));
                }
                if block::approval::matches(&decision) {
                    block::approval::checkpoint(tx, payload, record, decision)
                } else if files_approval::matches(&decision) {
                    let files = files(files_approval::dataset(&decision)?)?;
                    files_approval::checkpoint(tx, pool, &files, payload, record, decision)
                } else if object_approval::matches(&decision) {
                    object_approval::checkpoint(tx, pool, payload, record, decision)
                } else {
                    Err(unknown_decision())
                }
            },
            |cut| {
                self.block.retire(cut)?;
                self.files.retire(cut)?;
                self.objects.retire(cut)
            },
        )
    }
}

fn unknown_decision() -> Error {
    Error::Corruption("unknown Pool approval decision".into())
}
