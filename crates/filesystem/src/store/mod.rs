use crate::{format::*, model::*, object::ledger::OBJECT_OPERATIONS};
use ::model::{CachePadded, CommittedObject, DatasetId, OperationDecision, PreparedReceipt};
use contracts::{BlobPort, NamespacePort};
use kv::Database;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

pub(crate) const OPENED_SHARDS: usize = 16;

pub struct FileSystem<M, B> {
    pub(crate) database: Database,
    pub(crate) allocator: Arc<M>,
    pub(crate) blob: Arc<B>,
    pub(crate) dataset: DatasetId,
    export_identity: [u8; 16],
    pub(crate) locks: [CachePadded<RwLock<()>>; 64],
    pub(crate) opened: [CachePadded<Mutex<HashMap<u64, u32>>>; OPENED_SHARDS],
    pub(crate) opened_count: AtomicUsize,
    pub(crate) namespace: Mutex<()>,
    pub(crate) recovery: RwLock<()>,
    pub(crate) reclaim_allowed: AtomicBool,
    pub(crate) stages_active: AtomicUsize,
    pub(crate) inode_limit: std::sync::atomic::AtomicU64,
    pub(crate) atomic_writer: Option<Arc<dyn crate::AtomicBlockWriter>>,
    pub(crate) native_reads: Option<crate::object::NativeReads<B>>,
    pub(crate) approval: Option<Arc<dyn crate::FilesApproval>>,
}

impl<M, B> FileSystem<M, B> {
    pub(crate) fn begin_write(&self) -> Result<kv::WriteTransaction<'_>> {
        self.database.begin_write().map_err(backend)
    }

    #[inline]
    pub(crate) fn opened_shard(&self, inode: u64) -> &Mutex<HashMap<u64, u32>> {
        &self.opened[(inode as usize) & (OPENED_SHARDS - 1)]
    }
}

/// Read an existing filesystem's export identity without opening its recovery paths.
pub fn read_export_identity(database: &Database, dataset: DatasetId) -> Result<[u8; 16]> {
    let tx = database.begin_read().map_err(backend)?;
    let system = tx.open_table(SYSTEM).map_err(backend)?;
    export_identity_in(&system, dataset)
}

pub(crate) fn export_identity_in(
    table: &kv::ReadOnlyTable<&str, u64>,
    dataset: DatasetId,
) -> Result<[u8; 16]> {
    if table.get("schema").map_err(backend)?.map(|v| v.value()) != Some(2)
        || table.get("dataset").map_err(backend)?.map(|v| v.value()) != Some(dataset.0)
    {
        return Err(corrupt("unsupported filesystem schema or dataset"));
    }
    let mut id = [0; 16];
    id[..8].copy_from_slice(
        &table
            .get("export_hi")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing export ID"))?
            .value()
            .to_be_bytes(),
    );
    id[8..].copy_from_slice(
        &table
            .get("export_lo")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing export ID"))?
            .value()
            .to_be_bytes(),
    );
    Ok(id)
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn initialize(
        database: Database,
        dataset: DatasetId,
        allocator: Arc<M>,
        blob: Arc<B>,
    ) -> Result<Self> {
        Self::initialize_with_commit(database, dataset, allocator, blob, |_| Ok(()))
    }

    /// Embedded-owner hook only: publish a catalogue entry in the same initial raw root.
    pub fn initialize_with_commit(
        database: Database,
        dataset: DatasetId,
        allocator: Arc<M>,
        blob: Arc<B>,
        publish: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<()>,
    ) -> Result<Self> {
        let tx = database.begin_write().map_err(backend)?;
        {
            let mut system = tx.open_table(SYSTEM).map_err(backend)?;
            if system.len().map_err(backend)? != 0 {
                return Err(Error::Exists);
            }
            system.insert("schema", 2).map_err(backend)?;
            system.insert("dataset", dataset.0).map_err(backend)?;
            system.insert("next_inode", 1).map_err(backend)?;
            system.insert("next_cookie", 0).map_err(backend)?;
            let mut id = [0; 16];
            getrandom::fill(&mut id)
                .map_err(|e| Error::Storage(::model::Error::Backend(Box::new(e))))?;
            let mut cursor = ::model::binary::ByteCursor::new(&id);
            system
                .insert("export_hi", cursor.read_u64_be()?)
                .map_err(backend)?;
            system
                .insert("export_lo", cursor.read_u64_be()?)
                .map_err(backend)?;
            let now = Time::now();
            let root = Node {
                data_change: 1,
                base: None,
                base_visible: 0,
                attrs: Attributes {
                    inode: 1,
                    generation: 1,
                    kind: Kind::Directory,
                    size: 0,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    change: 1,
                    atime: now,
                    mtime: now,
                    ctime: now,
                    exclusive_verifier: None,
                },
                parent: 1,
                target: String::new(),
            };
            tx.open_table(NODES)
                .map_err(backend)?
                .insert(1, encode_node(&root).as_slice())
                .map_err(backend)?;
            tx.open_table(ENTRIES).map_err(backend)?;
            tx.open_table(COOKIES).map_err(backend)?;
            tx.open_table(BLOCKS).map_err(backend)?;
            tx.open_table(DECISIONS).map_err(backend)?;
            tx.open_table(STAGES).map_err(backend)?;
            tx.open_table(OBJECT_META).map_err(backend)?;
            tx.open_table(PREPARING).map_err(backend)?;
            tx.open_table(TRUNCATES).map_err(backend)?;
            tx.open_table(PROPERTIES).map_err(backend)?;
            tx.open_table(TREE_OWNERS).map_err(backend)?;
            tx.open_table(TREE_STAGES).map_err(backend)?;
            tx.open_table(RETIRED_TREES).map_err(backend)?;
            tx.open_table(OBJECT_OPERATIONS).map_err(backend)?;
        }
        publish(&tx)?;
        tx.commit().map_err(uncertain)?;
        let export_identity = read_export_identity(&database, dataset)?;
        Ok(Self {
            database,
            allocator,
            blob,
            dataset,
            export_identity,
            locks: std::array::from_fn(|_| CachePadded::new(RwLock::new(()))),
            opened: std::array::from_fn(|_| CachePadded::new(Mutex::new(HashMap::new()))),
            opened_count: AtomicUsize::new(0),
            namespace: Mutex::new(()),
            recovery: RwLock::new(()),
            reclaim_allowed: AtomicBool::new(true),
            stages_active: AtomicUsize::new(0),
            inode_limit: std::sync::atomic::AtomicU64::new(u64::MAX),
            atomic_writer: None,
            native_reads: None,
            approval: None,
        })
    }

    pub fn open_database(
        database: Database,
        dataset: DatasetId,
        allocator: Arc<M>,
        blob: Arc<B>,
    ) -> Result<Self> {
        let export_identity = {
            let tx = database.begin_read().map_err(backend)?;
            let id = export_identity_in(&tx.open_table(SYSTEM).map_err(backend)?, dataset)?;
            tx.open_table(NODES).map_err(backend)?;
            tx.open_table(ENTRIES).map_err(backend)?;
            tx.open_table(COOKIES).map_err(backend)?;
            tx.open_table(BLOCKS).map_err(backend)?;
            tx.open_table(DECISIONS).map_err(backend)?;
            tx.open_table(STAGES).map_err(backend)?;
            tx.open_table(OBJECT_META).map_err(backend)?;
            tx.open_table(PREPARING).map_err(backend)?;
            tx.open_table(TRUNCATES).map_err(backend)?;
            tx.open_table(PROPERTIES).map_err(backend)?;
            tx.open_table(TREE_OWNERS).map_err(backend)?;
            tx.open_table(TREE_STAGES).map_err(backend)?;
            tx.open_table(RETIRED_TREES).map_err(backend)?;
            tx.open_table(OBJECT_OPERATIONS).map_err(backend)?;
            id
        };
        let fs = Self {
            database,
            allocator,
            blob,
            dataset,
            export_identity,
            locks: std::array::from_fn(|_| CachePadded::new(RwLock::new(()))),
            opened: std::array::from_fn(|_| CachePadded::new(Mutex::new(HashMap::new()))),
            opened_count: AtomicUsize::new(0),
            namespace: Mutex::new(()),
            recovery: RwLock::new(()),
            reclaim_allowed: AtomicBool::new(false),
            stages_active: AtomicUsize::new(0),
            inode_limit: std::sync::atomic::AtomicU64::new(u64::MAX),
            atomic_writer: None,
            native_reads: None,
            approval: None,
        };
        fs.reconcile()?;
        Ok(fs)
    }

    /// Set before accepting NFS clients; old leases may not have been reclaimed yet.
    pub fn suspend_reclamation(&self) {
        self.reclaim_allowed.store(false, Ordering::Release);
    }
    /// Call only after the gateway's complete restart grace interval.
    pub fn resume_reclamation(&self) {
        self.reclaim_allowed.store(true, Ordering::Release);
    }

    pub fn root(&self) -> u64 {
        1
    }
    /// Immutable for this filesystem incarnation; validated before initialization/open returns.
    pub fn export_id(&self) -> Result<[u8; 16]> {
        Ok(self.export_identity)
    }
    pub(crate) fn raw_node(&self, inode: u64) -> Result<Node> {
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(NODES).map_err(backend)?;
        let node = decode_node(
            table
                .get(inode)
                .map_err(backend)?
                .ok_or(Error::Stale)?
                .value(),
        )?;
        if node.attrs.inode != inode {
            return Err(corrupt("inode identity mismatch"));
        }
        Ok(node)
    }
    pub(crate) fn node(&self, inode: u64) -> Result<Node> {
        let tx = self.database.begin_read().map_err(backend)?;
        self.node_at(&tx, inode)
    }

    pub(crate) fn node_at(&self, tx: &kv::ReadTransaction, inode: u64) -> Result<Node> {
        if tx
            .open_table(STAGES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_some()
        {
            return Err(Error::Stale);
        }
        let table = tx.open_table(NODES).map_err(backend)?;
        let node = decode_node(
            table
                .get(inode)
                .map_err(backend)?
                .ok_or(Error::Stale)?
                .value(),
        )?;
        if node.attrs.inode != inode {
            return Err(corrupt("inode identity mismatch"));
        }
        if self.hidden_tree_node(tx, &node)? {
            return Err(Error::Stale);
        }
        Ok(node)
    }
    pub fn dataset_id(&self) -> DatasetId {
        self.dataset
    }
    pub fn getattr(&self, inode: u64) -> Result<Attributes> {
        let (tx, pending) = self.read_transaction_for_inode(inode)?;
        let (node, _) = self.projected_node_at(&tx, inode, pending)?;
        Ok(node.attrs)
    }
    pub fn parent(&self, inode: u64) -> Result<u64> {
        self.require_approval_healthy()?;
        let node = self.node(inode)?;
        if node.attrs.kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok(node.parent)
    }
    pub fn readlink(&self, inode: u64) -> Result<String> {
        self.require_approval_healthy()?;
        let node = self.node(inode)?;
        if node.attrs.kind != Kind::Symlink {
            return Err(Error::Invalid);
        }
        Ok(node.target)
    }

    pub(crate) fn finalize(&self, receipt: &PreparedReceipt) -> Result<()> {
        let object = CommittedObject {
            dataset_id: receipt.dataset_id,
            key: format!("filesystem/{}", receipt.operation_id.0),
            generation: 1,
            receipt: receipt.clone(),
        };
        self.blob
            .apply_decision(&OperationDecision::Committed(object))?;
        let tx = self.begin_write()?;
        tx.open_table(DECISIONS)
            .map_err(backend)?
            .remove(operation_key(receipt.dataset_id, receipt.operation_id).as_slice())
            .map_err(backend)?;
        tx.commit().map_err(uncertain)
    }

    pub fn reconcile(&self) -> Result<usize> {
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _recovery = self.recovery.try_write().map_err(|_| Error::Resource)?;
            if self.stages_active.load(Ordering::Acquire) > 0 {
                return Err(Error::Resource);
            }
            self.recover_intents()?;
            self.recover_truncates()?;
            self.recover_stages()?;
            self.recover_trees()?;
            let mut cursor: Option<Vec<u8>> = None;
            let mut applied = 0;
            loop {
                let batch = {
                    let tx = self.database.begin_read().map_err(backend)?;
                    let table = tx.open_table(DECISIONS).map_err(backend)?;
                    tx.open_table(STAGES).map_err(backend)?;
                    tx.open_table(OBJECT_META).map_err(backend)?;
                    tx.open_table(PREPARING).map_err(backend)?;
                    tx.open_table(TRUNCATES).map_err(backend)?;
                    let lower = cursor
                        .as_deref()
                        .map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                    let mut batch = Vec::new();
                    for row in table
                        .range::<&[u8]>((lower, std::ops::Bound::Unbounded))
                        .map_err(backend)?
                        .take(128)
                    {
                        let (k, v) = row.map_err(backend)?;
                        batch.push((k.value().to_vec(), decode_receipt(v.value())?));
                    }
                    batch
                };
                if batch.is_empty() {
                    break;
                }
                for (key, receipt) in batch {
                    self.finalize(&receipt)?;
                    cursor = Some(key);
                    applied += 1;
                }
            }
            Ok(applied)
        })
    }

    pub fn scan_roots(
        &self,
        after: Option<[u8; 16]>,
        limit: usize,
    ) -> Result<Vec<([u8; 16], PreparedReceipt)>> {
        if limit == 0 || limit > 128 {
            return Err(Error::Invalid);
        }
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(BLOCKS).map_err(backend)?;
        let lower = after.as_ref().map_or(std::ops::Bound::Unbounded, |k| {
            std::ops::Bound::Excluded(k.as_slice())
        });
        let mut result = Vec::with_capacity(limit);
        for row in table
            .range::<&[u8]>((lower, std::ops::Bound::Unbounded))
            .map_err(backend)?
            .take(limit)
        {
            let (k, v) = row.map_err(backend)?;
            let key = k
                .value()
                .try_into()
                .map_err(|_| corrupt("invalid block key"))?;
            result.push((key, decode_receipt(v.value())?));
        }
        Ok(result)
    }
    pub fn scan_pending_roots(
        &self,
        after: Option<[u8; 24]>,
        limit: usize,
    ) -> Result<Vec<([u8; 24], PreparedReceipt)>> {
        if limit == 0 || limit > 128 {
            return Err(Error::Invalid);
        }
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(DECISIONS).map_err(backend)?;
        tx.open_table(STAGES).map_err(backend)?;
        tx.open_table(OBJECT_META).map_err(backend)?;
        let lower = after.as_ref().map_or(std::ops::Bound::Unbounded, |k| {
            std::ops::Bound::Excluded(k.as_slice())
        });
        let mut result = Vec::with_capacity(limit);
        for row in table
            .range::<&[u8]>((lower, std::ops::Bound::Unbounded))
            .map_err(backend)?
            .take(limit)
        {
            let (k, v) = row.map_err(backend)?;
            let key = k
                .value()
                .try_into()
                .map_err(|_| corrupt("invalid decision key"))?;
            result.push((key, decode_receipt(v.value())?));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::blob::TestBlob;
    use metadata::MetadataStore;
    use std::thread;

    fn setup_fs(path: &std::path::Path) -> FileSystem<MetadataStore, TestBlob> {
        let store = Arc::new(
            volume::Store::new(
                volume::device::Group::create_image(path.join("pool.img"), 64 << 20).unwrap(),
                volume::Limits::default(),
            )
            .unwrap(),
        );
        let metadata = Arc::new(
            MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap())
                .unwrap(),
        );
        let blob = Arc::new(TestBlob::new(store.clone()));
        FileSystem::initialize(
            kv::Database::raw(store, b"filesystem").unwrap(),
            DatasetId(7),
            metadata,
            blob,
        )
        .unwrap()
    }

    #[test]
    fn concurrent_multi_inode_open_close_across_all_16_shards() {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<()>>>(),
            ::model::CACHE_LINE_ALIGN
        );
        let dir = tempfile::tempdir().unwrap();
        let fs = Arc::new(setup_fs(dir.path()));
        let mut inodes = Vec::with_capacity(32);
        for idx in 0..32 {
            let inode = fs
                .create_node(
                    1,
                    &format!("f-{idx:02}"),
                    Kind::File,
                    &SetAttributes::default(),
                    None,
                )
                .unwrap();
            inodes.push(inode);
        }

        let shards_hit: std::collections::BTreeSet<usize> = inodes
            .iter()
            .map(|&inode| (inode as usize) & (OPENED_SHARDS - 1))
            .collect();
        assert_eq!(shards_hit.len(), OPENED_SHARDS);
        assert!(!fs.has_active_references().unwrap());

        let barrier = std::sync::Barrier::new(8);
        thread::scope(|scope| {
            for worker in 0..8 {
                let fs = Arc::clone(&fs);
                let inodes = &inodes;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for round in 0..4 {
                        for &inode in inodes {
                            fs.open_inode(inode).unwrap();
                            if (worker + round) % 4 == 0 {
                                assert!(fs.has_active_references().unwrap());
                            }
                            fs.open_inode(inode).unwrap();
                            fs.close_inode(inode).unwrap();
                            fs.close_inode(inode).unwrap();
                        }
                    }
                });
            }
        });

        assert!(!fs.has_active_references().unwrap());
        assert_eq!(fs.opened_count.load(Ordering::Acquire), 0);
        for shard in &fs.opened {
            assert!(shard.lock().unwrap().is_empty());
        }
        assert!(matches!(fs.close_inode(inodes[0]), Err(Error::Stale)));
    }
}
