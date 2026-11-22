use crate::{format::*, model::*};
use ::model::{CommittedObject, DatasetId, OperationDecision, PreparedReceipt};
use contracts::{BlobPort, NamespacePort};
use kv::{Database, Durability, backends::FileBackend};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    ops::{Deref, DerefMut},
    path::Path,
    sync::{
        Arc, Mutex, RwLock, RwLockReadGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

pub struct FileSystem<M, B> {
    pub(crate) database: Database,
    pub(crate) allocator: Arc<M>,
    pub(crate) blob: Arc<B>,
    pub(crate) dataset: DatasetId,
    export_identity: [u8; 16],
    pub(crate) locks: [RwLock<()>; 64],
    pub(crate) opened: Mutex<HashMap<u64, u32>>,
    pub(crate) namespace: Mutex<()>,
    pub(crate) recovery: RwLock<()>,
    pub(crate) reclaim_allowed: AtomicBool,
    pub(crate) stages_active: AtomicUsize,
    pub(crate) inode_limit: std::sync::atomic::AtomicU64,
    pub(crate) atomic_writer: Option<Arc<dyn crate::AtomicBlockWriter>>,
    pub(crate) native_reads: Option<crate::object::NativeReads<B>>,
    pub(crate) journal: Option<Arc<dyn crate::JournalAccess>>,
}

pub(crate) struct FilesWrite<'a> {
    tx: kv::WriteTransaction<'a>,
    _admission: Option<RwLockReadGuard<'a, ()>>,
}

impl<'a> Deref for FilesWrite<'a> {
    type Target = kv::WriteTransaction<'a>;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl DerefMut for FilesWrite<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.tx
    }
}

impl FilesWrite<'_> {
    pub(crate) fn commit(self) -> kv::Result<()> {
        self.tx.commit()
    }
}

impl<M, B> FileSystem<M, B> {
    pub(crate) fn admit_cow(&self) -> Result<Option<RwLockReadGuard<'_, ()>>> {
        self.journal
            .as_ref()
            .map(|journal| journal.admit_cow().map_err(Error::from))
            .transpose()
    }

    pub(crate) fn begin_write(&self) -> Result<FilesWrite<'_>> {
        let admission = self.admit_cow()?;
        let tx = self.database.begin_write().map_err(backend)?;
        Ok(FilesWrite {
            tx,
            _admission: admission,
        })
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
    pub fn stored_dataset(path: impl AsRef<Path>, cache: usize) -> Result<DatasetId> {
        if cache == 0 {
            return Err(Error::Invalid);
        }
        let database = Database::builder()
            .set_cache_size(cache)
            .open(path)
            .map_err(backend)?;
        let tx = database.begin_read().map_err(backend)?;
        let table = tx.open_table(SYSTEM).map_err(backend)?;
        let dataset = table
            .get("dataset")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing filesystem dataset"))?
            .value();
        Ok(DatasetId(dataset))
    }
    pub fn create(
        path: impl AsRef<Path>,
        dataset: DatasetId,
        allocator: Arc<M>,
        blob: Arc<B>,
        cache: usize,
    ) -> Result<Self> {
        if cache == 0 {
            return Err(Error::Invalid);
        }
        let path = path.as_ref();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        let database = Database::builder()
            .set_cache_size(cache)
            .create_with_backend(FileBackend::new(file).map_err(backend)?)
            .map_err(backend)?;
        let fs = Self::initialize(database, dataset, allocator, blob)?;
        File::open(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        Ok(fs)
    }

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
        let mut tx = database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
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
            system
                .insert("export_hi", u64::from_be_bytes(id[..8].try_into().unwrap()))
                .map_err(backend)?;
            system
                .insert("export_lo", u64::from_be_bytes(id[8..].try_into().unwrap()))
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
        }
        publish(&tx)?;
        tx.commit().map_err(uncertain)?;
        let export_identity = read_export_identity(&database, dataset)?;
        let fs = Self {
            database,
            allocator,
            blob,
            dataset,
            export_identity,
            locks: std::array::from_fn(|_| RwLock::new(())),
            opened: Mutex::new(HashMap::new()),
            namespace: Mutex::new(()),
            recovery: RwLock::new(()),
            reclaim_allowed: AtomicBool::new(true),
            stages_active: AtomicUsize::new(0),
            inode_limit: std::sync::atomic::AtomicU64::new(u64::MAX),
            atomic_writer: None,
            native_reads: None,
            journal: None,
        };
        fs.ensure_properties()?;
        fs.ensure_trees()?;
        fs.ensure_object_publications()?;
        Ok(fs)
    }

    pub fn open(
        path: impl AsRef<Path>,
        dataset: DatasetId,
        allocator: Arc<M>,
        blob: Arc<B>,
        cache: usize,
    ) -> Result<Self> {
        if cache == 0 {
            return Err(Error::Invalid);
        }
        let database = Database::builder()
            .set_cache_size(cache)
            .open(path)
            .map_err(backend)?;
        Self::open_database(database, dataset, allocator, blob)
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
            id
        };
        let fs = Self {
            database,
            allocator,
            blob,
            dataset,
            export_identity,
            locks: std::array::from_fn(|_| RwLock::new(())),
            opened: Mutex::new(HashMap::new()),
            namespace: Mutex::new(()),
            recovery: RwLock::new(()),
            reclaim_allowed: AtomicBool::new(false),
            stages_active: AtomicUsize::new(0),
            inode_limit: std::sync::atomic::AtomicU64::new(u64::MAX),
            atomic_writer: None,
            native_reads: None,
            journal: None,
        };
        fs.ensure_properties()?;
        fs.ensure_trees()?;
        fs.ensure_object_publications()?;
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
        self.node_at_with(tx, inode, || {
            let table = tx.open_table(NODES).map_err(backend)?;
            let value = table.get(inode).map_err(backend)?.ok_or(Error::Stale)?;
            Ok((decode_node(value.value())?, ()))
        })
        .map(|(node, ())| node)
    }

    pub(crate) fn node_at_with<T>(
        &self,
        tx: &kv::ReadTransaction,
        inode: u64,
        read: impl FnOnce() -> Result<(Node, T)>,
    ) -> Result<(Node, T)> {
        if tx
            .open_table(STAGES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_some()
        {
            return Err(Error::Stale);
        }
        let (node, proof) = read()?;
        if node.attrs.inode != inode {
            return Err(corrupt("inode identity mismatch"));
        }
        if self.hidden_tree_node(tx, &node)? {
            return Err(Error::Stale);
        }
        Ok((node, proof))
    }
    pub fn dataset_id(&self) -> DatasetId {
        self.dataset
    }
    pub fn getattr(&self, inode: u64) -> Result<Attributes> {
        let (tx, pending) = self.capture_file_read()?;
        let (node, _) = self.projected_node_at(&tx, inode, pending)?;
        Ok(node.attrs)
    }
    pub fn parent(&self, inode: u64) -> Result<u64> {
        let node = self.node(inode)?;
        if node.attrs.kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok(node.parent)
    }
    pub fn readlink(&self, inode: u64) -> Result<String> {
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
        let mut tx = self.begin_write()?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        tx.open_table(DECISIONS)
            .map_err(backend)?
            .remove(operation_key(receipt.dataset_id, receipt.operation_id).as_slice())
            .map_err(backend)?;
        tx.commit().map_err(uncertain)
    }

    pub fn reconcile(&self) -> Result<usize> {
        let _recovery = self.recovery.try_write().map_err(|_| Error::Resource)?;
        let _admission = self.admit_cow()?;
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
