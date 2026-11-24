use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
};

use contracts::{BlobPort, ObjectService};
use filesystem::{FileSystem, model::SetAttributes};
use metadata::MetadataStore;
use model::{
    ChunkId, DatasetId, Error, ObjectCondition, ObjectReference, OperationDecision, OperationId,
    PreparedReceipt, Result,
};
use objects::FileObjects;

const MANIFEST_PREFIX: &[u8] = b"\x81test-blob/m/";
const SLICE_PREFIX: &[u8] = b"\x81test-blob/d/";
const SLICE_BYTES: usize = 64 * 1024 - 32;

struct TestBlob {
    store: Arc<volume::Store>,
}

impl TestBlob {
    fn new(store: Arc<volume::Store>) -> Self {
        Self { store }
    }

    fn write_tx(&self, f: impl FnOnce(&mut volume::Transaction<'_>) -> Result<()>) -> Result<()> {
        let mut tx = self
            .store
            .begin_write_wait(std::time::Duration::from_secs(2))?;
        f(&mut tx)?;
        tx.commit().map(|_| ())
    }

    fn manifest_key(dataset: DatasetId, operation: OperationId) -> Vec<u8> {
        let mut key = Vec::with_capacity(MANIFEST_PREFIX.len() + 24);
        key.extend_from_slice(MANIFEST_PREFIX);
        key.extend_from_slice(&dataset.0.to_be_bytes());
        key.extend_from_slice(&operation.0.to_be_bytes());
        key
    }

    fn slice_key(dataset: DatasetId, operation: OperationId, index: u64) -> Vec<u8> {
        let mut key = Vec::with_capacity(SLICE_PREFIX.len() + 32);
        key.extend_from_slice(SLICE_PREFIX);
        key.extend_from_slice(&dataset.0.to_be_bytes());
        key.extend_from_slice(&operation.0.to_be_bytes());
        key.extend_from_slice(&index.to_be_bytes());
        key
    }

    fn encode_manifest(state: u8, hash: ChunkId, logical_bytes: u64) -> [u8; 41] {
        let mut out = [0u8; 41];
        out[0] = state;
        out[1..33].copy_from_slice(&hash.0);
        out[33..41].copy_from_slice(&logical_bytes.to_be_bytes());
        out
    }

    fn decode_manifest(bytes: &[u8]) -> Result<(u8, ChunkId, u64)> {
        if bytes.len() != 41 {
            return Err(Error::Corruption("invalid test blob manifest".into()));
        }
        Ok((
            bytes[0],
            ChunkId(bytes[1..33].try_into().unwrap()),
            u64::from_be_bytes(bytes[33..41].try_into().unwrap()),
        ))
    }
}

impl BlobPort for TestBlob {
    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        let hash = ChunkId::from_bytes(&data);
        let logical_bytes = data.len() as u64;
        let mkey = Self::manifest_key(dataset, operation);
        if let Some(existing) = self.store.get(&mkey)? {
            let (state, old_hash, old_len) = Self::decode_manifest(existing.as_slice())?;
            if state == 2 {
                return Err(Error::Conflict("test blob operation was aborted".into()));
            }
            if old_hash != hash || old_len != logical_bytes {
                return Err(Error::Conflict("test blob prepare content mismatch".into()));
            }
            return Ok(PreparedReceipt {
                dataset_id: dataset,
                operation_id: operation,
                content_hash: hash,
                logical_bytes,
            });
        }
        let chunks: Vec<&[u8]> = data.chunks(SLICE_BYTES).collect();
        for (batch_idx, batch) in chunks.chunks(16).enumerate() {
            let base = (batch_idx * 16) as u64;
            self.write_tx(|tx| {
                for (offset, chunk) in batch.iter().enumerate() {
                    let mut encoded = Vec::with_capacity(32 + chunk.len());
                    encoded.extend_from_slice(&ChunkId::from_bytes(chunk).0);
                    encoded.extend_from_slice(chunk);
                    tx.put(
                        &Self::slice_key(dataset, operation, base + offset as u64),
                        &encoded,
                    )?;
                }
                Ok(())
            })?;
        }
        let manifest = Self::encode_manifest(0, hash, logical_bytes);
        self.write_tx(|tx| tx.put(&mkey, &manifest))?;
        Ok(PreparedReceipt {
            dataset_id: dataset,
            operation_id: operation,
            content_hash: hash,
            logical_bytes,
        })
    }

    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let mkey = Self::manifest_key(receipt.dataset_id, receipt.operation_id);
        let manifest = self.store.get(&mkey)?.ok_or(Error::NotFound)?;
        let (state, hash, logical_bytes) = Self::decode_manifest(manifest.as_slice())?;
        if state == 2 {
            return Err(Error::NotFound);
        }
        if hash != receipt.content_hash || logical_bytes != receipt.logical_bytes {
            return Err(Error::Corruption("test blob receipt mismatch".into()));
        }
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("test blob range overflow"))?;
        if end > logical_bytes {
            return Err(Error::InvalidArgument("test blob range out of bounds"));
        }
        if length == 0 {
            return Ok(());
        }
        let first = offset / SLICE_BYTES as u64;
        let last = (end - 1) / SLICE_BYTES as u64;
        for index in first..=last {
            let skey = Self::slice_key(receipt.dataset_id, receipt.operation_id, index);
            let raw = self
                .store
                .get(&skey)?
                .ok_or_else(|| Error::Corruption("missing test blob slice".into()))?;
            let bytes = raw.as_slice();
            if bytes.len() < 32 {
                return Err(Error::Corruption("truncated test blob slice".into()));
            }
            let payload = &bytes[32..];
            if ChunkId::from_bytes(payload).0 != bytes[..32] {
                return Err(Error::Corruption("corrupted test blob slice".into()));
            }
            let slice_origin = index * SLICE_BYTES as u64;
            let start = offset.saturating_sub(slice_origin) as usize;
            let stop = (end - slice_origin).min(payload.len() as u64) as usize;
            output.write_all(&payload[start..stop])?;
        }
        Ok(())
    }

    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        match decision {
            OperationDecision::Pending(_) => Ok(()),
            OperationDecision::Committed(object) => {
                let mkey = Self::manifest_key(object.dataset_id, object.receipt.operation_id);
                let manifest = self.store.get(&mkey)?.ok_or(Error::NotFound)?;
                let (state, hash, len) = Self::decode_manifest(manifest.as_slice())?;
                if state == 2 {
                    return Err(Error::Conflict("test blob already aborted".into()));
                }
                if hash != object.receipt.content_hash || len != object.receipt.logical_bytes {
                    return Err(Error::Conflict("test blob commit receipt mismatch".into()));
                }
                let updated = Self::encode_manifest(1, hash, len);
                self.write_tx(|tx| tx.put(&mkey, &updated))
            }
            OperationDecision::Aborted(request) => {
                let mkey = Self::manifest_key(request.dataset_id, request.operation_id);
                let existing = self.store.get(&mkey)?;
                let count = if let Some(existing) = existing {
                    let (state, _, len) = Self::decode_manifest(existing.as_slice())?;
                    if state == 1 {
                        return Err(Error::Conflict("test blob already committed".into()));
                    }
                    (len as usize).div_ceil(SLICE_BYTES) as u64
                } else {
                    0
                };
                for batch_start in (0..count).step_by(64) {
                    let batch_end = (batch_start + 64).min(count);
                    self.write_tx(|tx| {
                        for index in batch_start..batch_end {
                            tx.delete(&Self::slice_key(
                                request.dataset_id,
                                request.operation_id,
                                index,
                            ))?;
                        }
                        Ok(())
                    })?;
                }
                let aborted = Self::encode_manifest(2, ChunkId([0; 32]), 0);
                self.write_tx(|tx| tx.put(&mkey, &aborted))
            }
        }
    }
}

type Fs = FileSystem<MetadataStore, TestBlob>;
const DATASET: DatasetId = DatasetId(2);

fn create(path: &Path) -> Arc<Fs> {
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(path.join("pool.img"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let metadata = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(TestBlob::new(store.clone()));
    Arc::new(
        FileSystem::initialize(
            kv::Database::raw(store, b"filesystem").unwrap(),
            DATASET,
            metadata,
            blob,
        )
        .unwrap(),
    )
}
fn open(path: &Path) -> Arc<Fs> {
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::open(&[path.join("pool.img")]).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let metadata = Arc::new(
        MetadataStore::open_database(kv::Database::raw(store.clone(), b"metadata").unwrap())
            .unwrap(),
    );
    let blob = Arc::new(TestBlob::new(store.clone()));
    Arc::new(
        FileSystem::open_database(
            kv::Database::raw(store, b"filesystem").unwrap(),
            DATASET,
            metadata,
            blob,
        )
        .unwrap(),
    )
}

#[test]
fn both_views_share_data_and_real_hash_is_invalidated_by_native_content_change() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create(dir.path());
    let objects = FileObjects::new(fs.clone()).unwrap();
    let object = objects
        .put_object(
            DATASET,
            "dir/file",
            &mut &b"hello"[..],
            ObjectCondition::Missing,
            b"application attrs",
        )
        .unwrap();
    assert_eq!(object.size, 5);
    assert_eq!(object.content_hash, Some(ChunkId::from_bytes(b"hello")));
    assert_eq!(object.application_metadata, b"application attrs");
    let directory = fs.lookup(1, "dir").unwrap();
    let inode = fs.lookup(directory, "file").unwrap();
    let mut bytes = [0u8; 5];
    assert_eq!(fs.read(inode, 0, &mut bytes).unwrap(), 5);
    assert_eq!(&bytes, b"hello");
    fs.setattr(
        inode,
        &SetAttributes {
            mode: Some(0o640),
            ..Default::default()
        },
    )
    .unwrap();
    let chmod = objects.head_object(DATASET, "dir/file").unwrap();
    assert_ne!(chmod.version, object.version);
    assert_eq!(chmod.content_hash, object.content_hash);
    assert_eq!(chmod.application_metadata, object.application_metadata);
    fs.write(inode, 0, b"world").unwrap();
    let changed = objects.head_object(DATASET, "dir/file").unwrap();
    assert_ne!(changed.version, chmod.version);
    assert_eq!(changed.content_hash, None);
    assert!(changed.application_metadata.is_empty());
    let mut output = Vec::new();
    objects.get_range(&changed, 0, 5, &mut output).unwrap();
    assert_eq!(output, b"world");
    assert!(matches!(
        objects.put_object(
            DATASET,
            "dir/file",
            &mut &b"no"[..],
            ObjectCondition::Version(object.version),
            b""
        ),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        objects.delete_object(
            DATASET,
            "dir/file",
            ObjectCondition::Version(object.version)
        ),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        objects.get_range(&object, 0, 5, &mut Vec::new()),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        objects.head_object(DatasetId(999), "dir/file"),
        Err(Error::NotFound)
    ));
}

struct BrokenReader(bool);
impl Read for BrokenReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.0 {
            return Err(std::io::Error::other("injected input failure"));
        }
        self.0 = true;
        output[..3].copy_from_slice(b"bad");
        Ok(3)
    }
}

#[test]
fn replacement_is_atomic_and_old_open_inode_remains_readable() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create(dir.path());
    let objects = FileObjects::new(fs.clone()).unwrap();
    let old = objects
        .put_object(
            DATASET,
            "file",
            &mut &b"old"[..],
            ObjectCondition::Any,
            b"old attrs",
        )
        .unwrap();
    let ObjectReference::File(reference) = &old.reference else {
        panic!("expected file reference")
    };
    let old_inode = reference.inode;
    fs.open_inode(old_inode).unwrap();
    assert!(
        objects
            .put_object(
                DATASET,
                "file",
                &mut BrokenReader(false),
                ObjectCondition::Any,
                b"bad attrs"
            )
            .is_err()
    );
    assert_eq!(objects.head_object(DATASET, "file").unwrap(), old);
    let replacement = objects
        .put_object(
            DATASET,
            "file",
            &mut &b"new"[..],
            ObjectCondition::Version(old.version),
            b"new attrs",
        )
        .unwrap();
    let ObjectReference::File(new_reference) = &replacement.reference else {
        panic!("expected file reference")
    };
    assert_ne!(new_reference.inode, old_inode);
    let mut bytes = [0u8; 3];
    assert_eq!(fs.read(old_inode, 0, &mut bytes).unwrap(), 3);
    assert_eq!(&bytes, b"old");
    let mut output = Vec::new();
    objects.get_range(&replacement, 0, 3, &mut output).unwrap();
    assert_eq!(output, b"new");
    fs.close_inode(old_inode).unwrap();
    let root = fs.readdir(1, 0, 128).unwrap();
    assert_eq!(root.entries.len(), 1);
    assert_eq!(root.entries[0].name, "file");
}

#[test]
fn list_is_lexical_across_directory_prefixes_and_rejects_path_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create(dir.path());
    let objects = FileObjects::new(fs).unwrap();
    let keys = ["a/x", "a-", "a.", "b", "a--/q"];
    for key in keys {
        objects
            .put_object(DATASET, key, &mut &b"x"[..], ObjectCondition::Any, b"")
            .unwrap();
    }
    let mut listed = Vec::new();
    let mut cursor = None;
    loop {
        let page = objects
            .list_objects(DATASET, "", cursor.as_deref(), 2)
            .unwrap();
        assert!(page.objects.len() <= 2);
        listed.extend(page.objects.into_iter().map(|object| object.key));
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    let mut expected = keys.map(str::to_owned).to_vec();
    expected.sort();
    assert_eq!(listed, expected);
    for (prefix, expected) in [
        ("a-", &["a-", "a--/q"][..]),
        ("a/", &["a/x"][..]),
        ("a/x", &["a/x"][..]),
        ("a//", &[][..]),
        ("b/", &[][..]),
    ] {
        let page = objects.list_objects(DATASET, prefix, None, 128).unwrap();
        assert_eq!(
            page.objects
                .into_iter()
                .map(|object| object.key)
                .collect::<Vec<_>>(),
            expected,
        );
    }
    for key in [
        "/absolute",
        "../escape",
        "dir/../escape",
        "dir//empty",
        "trailing/",
    ] {
        assert!(matches!(
            objects.put_object(DATASET, key, &mut &b"x"[..], ObjectCondition::Any, b""),
            Err(Error::InvalidArgument(_))
        ));
    }
    assert!(matches!(
        objects.put_object(DATASET, "a", &mut &b"x"[..], ObjectCondition::Any, b""),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        objects.put_object(
            DATASET,
            "b/child",
            &mut &b"x"[..],
            ObjectCondition::Any,
            b""
        ),
        Err(Error::Conflict(_))
    ));
}

struct MutatingWriter {
    fs: Arc<Fs>,
    inode: u64,
    bytes: Vec<u8>,
    mutated: bool,
}
impl Write for MutatingWriter {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        self.bytes.extend_from_slice(input);
        if !self.mutated {
            self.mutated = true;
            self.fs.write(self.inode, 64 * 1024, b"new").unwrap();
        }
        Ok(input.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_concurrent_native_write_conflicts_instead_of_silently_mixing_versions() {
    for owned in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let fs = create(dir.path());
        let objects = FileObjects::new(fs.clone()).unwrap();
        let bytes = vec![7u8; 128 * 1024];
        let object = objects
            .put_object(
                DATASET,
                "file",
                &mut bytes.as_slice(),
                ObjectCondition::Any,
                b"",
            )
            .unwrap();
        let inode = fs.lookup(1, "file").unwrap();
        let selected = owned.then(|| objects.open_read(DATASET, "file").unwrap().unwrap());
        let mut output = MutatingWriter {
            fs,
            inode,
            bytes: Vec::new(),
            mutated: false,
        };
        let result = match selected {
            Some(read) => read.body.copy(0, read.object.size, &mut output),
            None => objects.get_range(&object, 0, object.size, &mut output),
        };
        assert!(matches!(result, Err(Error::Conflict(_))));
        assert_eq!(output.bytes.len(), 64 * 1024);
    }
}

#[test]
fn owned_file_read_keeps_metadata_once_and_validates_range_before_output() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create(dir.path());
    let objects = FileObjects::new(fs.clone()).unwrap();
    let data = vec![13u8; 128 * 1024];
    let metadata = vec![17u8; 4096];
    objects
        .put_object(
            DATASET,
            "file",
            &mut data.as_slice(),
            ObjectCondition::Missing,
            &metadata,
        )
        .unwrap();
    let read = objects.open_read(DATASET, "file").unwrap().unwrap();
    assert_eq!(read.object.application_metadata, metadata);
    assert_eq!(read.object.size, data.len() as u64);
    assert!(!read.body.supports_frames());
    drop(objects);
    let mut output = Vec::new();
    read.body.copy(0, data.len() as u64, &mut output).unwrap();
    assert_eq!(output, data);
    let objects = FileObjects::new(fs).unwrap();
    let read = objects.open_read(DATASET, "file").unwrap().unwrap();
    output.clear();
    assert!(matches!(
        read.body.copy(u64::MAX, 1, &mut output),
        Err(Error::InvalidArgument(_))
    ));
    assert!(output.is_empty());
    assert!(matches!(
        objects.open_read(DatasetId(999), "file").unwrap(),
        Err(Error::NotFound)
    ));
}

#[test]
fn namespace_versions_hashes_and_application_attributes_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create(dir.path());
    let objects = FileObjects::new(fs.clone()).unwrap();
    let object = objects
        .put_object(
            DATASET,
            "dir/file",
            &mut &b"persisted"[..],
            ObjectCondition::Any,
            b"attrs",
        )
        .unwrap();
    let export = fs.export_id().unwrap();
    drop(objects);
    drop(fs);
    let fs = open(dir.path());
    assert_eq!(fs.export_id().unwrap(), export);
    let objects = FileObjects::new(fs).unwrap();
    assert_eq!(objects.head_object(DATASET, "dir/file").unwrap(), object);
}

#[test]
fn opaque_version_prevents_aba_when_native_change_counters_repeat() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create(dir.path());
    let objects = FileObjects::new(fs.clone()).unwrap();
    let first = fs
        .create_node(
            1,
            "file",
            filesystem::model::Kind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    fs.write(first, 0, b"old").unwrap();
    let old = objects.head_object(DATASET, "file").unwrap();
    fs.remove(1, "file").unwrap();
    let second = fs
        .create_node(
            1,
            "file",
            filesystem::model::Kind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    fs.write(second, 0, b"new").unwrap();
    let new = objects.head_object(DATASET, "file").unwrap();
    assert_ne!(first, second);
    assert_eq!(old.generation, new.generation);
    assert_ne!(old.version, new.version);
    assert!(matches!(
        objects.delete_object(DATASET, "file", ObjectCondition::Version(old.version)),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        objects.put_object(
            DATASET,
            "file",
            &mut &b"stale"[..],
            ObjectCondition::Version(old.version),
            b""
        ),
        Err(Error::Conflict(_))
    ));
}

struct InspectingReader {
    filesystem: Arc<Fs>,
    inner: std::io::Cursor<Vec<u8>>,
    observed: bool,
}
impl Read for InspectingReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        // On this fresh store inode 2 is the published file, and inode 3 is its detached replacement.
        assert!(self.filesystem.getattr(3).is_err());
        assert!(self.filesystem.read(3, 0, &mut [0u8; 1]).is_err());
        let visible = self.filesystem.readdir(1, 0, 128).unwrap();
        assert_eq!(visible.entries.len(), 1);
        assert_eq!(visible.entries[0].inode, 2);
        self.observed = true;
        self.inner.read(output)
    }
}

#[test]
fn detached_upload_is_not_exposed_by_ordinary_native_lookup_or_read() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create(dir.path());
    let objects = FileObjects::new(fs.clone()).unwrap();
    objects
        .put_object(DATASET, "file", &mut &b"old"[..], ObjectCondition::Any, b"")
        .unwrap();
    let mut input = InspectingReader {
        filesystem: fs,
        inner: std::io::Cursor::new(b"new".to_vec()),
        observed: false,
    };
    objects
        .put_object(DATASET, "file", &mut input, ObjectCondition::Any, b"")
        .unwrap();
    assert!(input.observed);
}

struct Unreadable;
impl Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("completed publication must not read input")
    }
}
fn publication() -> model::PublicationRequest {
    model::PublicationRequest {
        dataset_id: DATASET,
        key: "dir/published".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"immutable stream identity"),
        condition: ObjectCondition::Missing,
        application_metadata: b"original attrs".to_vec(),
    }
}

#[test]
fn publication_result_survives_unlink_recreate_and_reopen_without_reading_input() {
    let dir = tempfile::tempdir().unwrap();
    let request = publication();
    let original;
    {
        let fs = create(dir.path());
        let objects = FileObjects::new(fs).unwrap();
        let receiver = objects.publication().unwrap();
        original = receiver
            .put_object_once(&request, &mut &b"original body"[..])
            .unwrap();
        objects
            .delete_object(DATASET, &request.key, ObjectCondition::Any)
            .unwrap();
        objects
            .put_object(
                DATASET,
                &request.key,
                &mut &b"replacement"[..],
                ObjectCondition::Missing,
                b"replacement attrs",
            )
            .unwrap();
        assert_eq!(
            receiver.put_object_once(&request, &mut Unreadable).unwrap(),
            original
        );
    }
    let objects = FileObjects::new(open(dir.path())).unwrap();
    let receiver = objects.publication().unwrap();
    assert_eq!(
        receiver.lookup_publication(&request).unwrap(),
        Some(original.clone())
    );
    assert_eq!(
        receiver.put_object_once(&request, &mut Unreadable).unwrap(),
        original
    );
    let visible = objects.head_object(DATASET, &request.key).unwrap();
    let mut bytes = Vec::new();
    objects
        .get_range(&visible, 0, visible.size, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"replacement");
    for mutate in 0..4 {
        let mut changed = request.clone();
        match mutate {
            0 => changed.key = "other".into(),
            1 => changed.signature = ChunkId::from_bytes(b"different"),
            2 => changed.application_metadata.push(0),
            _ => changed.condition = ObjectCondition::Any,
        };
        assert!(matches!(
            receiver.lookup_publication(&changed),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            receiver.put_object_once(&changed, &mut Unreadable),
            Err(Error::Conflict(_))
        ));
    }
}

#[test]
fn simultaneous_publications_check_ledger_in_same_namespace_transaction() {
    struct Together {
        first: bool,
        barrier: Arc<std::sync::Barrier>,
        body: std::io::Cursor<Vec<u8>>,
    }
    impl Read for Together {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            if self.first {
                self.first = false;
                self.barrier.wait();
            }
            self.body.read(output)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let objects = Arc::new(FileObjects::new(create(dir.path())).unwrap());
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut workers = Vec::new();
    for _ in 0..2 {
        let objects = objects.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            objects
                .publication()
                .unwrap()
                .put_object_once(
                    &publication(),
                    &mut Together {
                        first: true,
                        barrier,
                        body: std::io::Cursor::new(b"same input".to_vec()),
                    },
                )
                .unwrap()
        }));
    }
    let first = workers.remove(0).join().unwrap();
    let second = workers.remove(0).join().unwrap();
    assert_eq!(first, second);
    assert_eq!(
        objects.head_object(DATASET, &publication().key).unwrap(),
        first
    );
}
