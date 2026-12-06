//! Logical conflict resources carried by the Pool's shared Store executor.
mod files;
pub mod manifests;
mod objects;
mod owner;
mod runtime;
pub(crate) mod slot_window;
mod table_kv;
pub use bytes::Bytes;
pub use manifests::ManifestView;
pub use owner::Owner;
pub use runtime::{Block, BlockWrite, Completion, DrainedShared, FileWrite, Outcome, Put, Runtime};
pub(crate) use table_kv::is_allowed_tkv1_kv_key;
pub use volume::journal::approval::PendingStatus;

use crate::{Files, Pool, block, files_approval, object_approval};
use model::{DatasetId, Error, Result};
use std::{cmp::Ordering, sync::Arc};
use volume::{
    Store,
    budget::MemoryLease,
    journal::{
        Record, Shard,
        approval::{Access, ApprovalJournal, Checkpoint, Decision, Executor, Payload},
    },
};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub enum Resource {
    Block(u32, [u8; 16]),
    FilesInode(u64),
    FilesData(u64, u64),
    Object(u64, ObjectKey),
    StripeManifest([u8; 16]),
    TableKv(u64),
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
    Two([Access<Resource>; 2]),
}

impl Footprint {
    /// Build a canonically ordered footprint for two resource accesses,
    /// collapsing identical or overlapping ranges on the same resource.
    pub fn two(a: Access<Resource>, b: Access<Resource>) -> Self {
        match a.resource.cmp(&b.resource) {
            Ordering::Less => Self::Two([a, b]),
            Ordering::Greater => Self::Two([b, a]),
            Ordering::Equal => {
                if a.end <= b.start {
                    Self::Two([a, b])
                } else if b.end <= a.start {
                    Self::Two([b, a])
                } else {
                    Self::Single([Access {
                        resource: a.resource,
                        start: a.start.min(b.start),
                        end: a.end.max(b.end),
                        write: a.write || b.write,
                    }])
                }
            }
        }
    }
}

impl AsRef<[Access<Resource>]> for Footprint {
    fn as_ref(&self) -> &[Access<Resource>] {
        match self {
            Self::Single(range) => range,
            Self::InodeAndData(ranges) | Self::Two(ranges) => ranges,
        }
    }
}

/// One projection and checkpoint owner for the protocols sharing this Store.
pub struct Shared<D, const SLOTS: usize> {
    pub block: block::approval::View,
    pub files: files_approval::View,
    pub objects: object_approval::View,
    pub manifests: ManifestView,
    pub executor: Executor<Footprint, D, SLOTS>,
}

impl<D, const SLOTS: usize> Shared<D, SLOTS> {
    pub(crate) fn recover(pool: &Pool, lanes: [Shard; 2]) -> Result<Self> {
        let block = block::approval::View::new(pool.store.clone())?;
        let files = files_approval::View::new(pool.store.clone())?;
        let objects = object_approval::View::new(pool.store.clone())?;
        let manifests = ManifestView::new(pool.store.clone());
        let journal = ApprovalJournal::recover(lanes, |payload, record, decision| {
            project_decision(
                (&block, &files, &objects, &manifests),
                &pool.store,
                payload,
                record,
                decision,
            )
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
            manifests,
            executor: Executor::new(journal)?,
        })
    }

    /// Project one committed decision into the view that owns it.
    pub(crate) fn project(
        &self,
        store: &Store,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        project_decision(
            (&self.block, &self.files, &self.objects, &self.manifests),
            store,
            payload,
            record,
            decision,
        )
    }

    /// Resolve Files namespaces before COW. A blocked registry lookup must
    /// never hold the Store writer while a namespace creator waits for it.
    pub fn checkpoint(&self, pool: &Pool, maximum: usize) -> Result<Checkpoint> {
        self.executor.checkpoint_prepared(
            maximum,
            |through| {
                let datasets = self.files.checkpoint_datasets(through)?;
                let count = datasets.iter().flatten().count();
                let memory = pool
                    .store
                    .reserve_memory(count * size_of::<(DatasetId, Arc<Files>)>())?;
                let mut files = Vec::new();
                files.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted(
                        "approval checkpoint namespace allocation failed".into(),
                    )
                })?;
                for dataset in datasets.into_iter().flatten() {
                    if files.last().is_none_or(|(prior, _)| *prior != dataset) {
                        files.push((dataset, pool.filesystem_for_checkpoint(dataset)?));
                    }
                }
                Ok((files, memory))
            },
            |(files, _memory), tx, payload, record, decision| {
                if !payload.belongs_to(&pool.store) {
                    return Err(Error::Conflict(
                        "approval checkpoint belongs to another Pool".into(),
                    ));
                }
                if block::approval::matches(&decision) {
                    block::approval::checkpoint(tx, payload, record, decision)
                } else if files_approval::matches(&decision) {
                    let dataset = files_approval::dataset(&decision)?;
                    let index = files
                        .binary_search_by_key(&dataset.0, |(dataset, _)| dataset.0)
                        .map_err(|_| {
                            Error::Corruption(
                                "Files decision is outside the prepared checkpoint".into(),
                            )
                        })?;
                    files_approval::checkpoint(tx, pool, &files[index].1, payload, record, decision)
                } else if object_approval::matches(&decision) {
                    object_approval::checkpoint(tx, pool, payload, record, decision)
                } else if replication::matches_manifest_decision(&decision) {
                    replication::checkpoint_manifest(tx, &pool.store, payload, record, decision)
                } else if table_kv::matches(&decision) {
                    table_kv::checkpoint(tx, &pool.store, payload, record, decision)
                } else {
                    Err(unknown_decision())
                }
            },
            |cut| {
                self.block.retire(cut)?;
                self.files.retire(cut)?;
                self.objects.retire(cut)?;
                self.manifests.retire(cut)
            },
        )
    }
}

/// The single dispatch of a committed approval decision to the view that owns its kind.
fn project_decision(
    (block, files, objects, manifests): (
        &block::approval::View,
        &files_approval::View,
        &object_approval::View,
        &ManifestView,
    ),
    store: &Store,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<()> {
    if block::approval::matches(&decision) {
        block.project(payload, record, decision)
    } else if files_approval::matches(&decision) {
        files.project(payload, record, decision)
    } else if object_approval::matches(&decision) {
        objects.project(payload, record, decision)
    } else if replication::matches_manifest_decision(&decision) {
        manifests.project(payload, record, decision)
    } else if table_kv::matches(&decision) {
        table_kv::project(store, payload, record, decision)
    } else {
        Err(unknown_decision())
    }
}

fn unknown_decision() -> Error {
    Error::Corruption("unknown Pool approval decision".into())
}
