use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
};

use blob::BlobStore;
use contracts::ObjectService;
use filesystem::{FileSystem, model::SetAttributes};
use metadata::MetadataStore;
use model::{ChunkId, DatasetId, Error, ObjectCondition, ObjectReference};
use objects::FileObjects;

type Fs = FileSystem<MetadataStore, BlobStore>;
const DATASET: DatasetId = DatasetId(2);

fn create(path: &Path) -> Arc<Fs> {
    let metadata = Arc::new(MetadataStore::create(path.join("metadata"), 1024 * 1024).unwrap());
    let blob = Arc::new(BlobStore::create(path.join("blob")).unwrap());
    Arc::new(
        FileSystem::create(
            path.join("filesystem"),
            DATASET,
            metadata,
            blob,
            1024 * 1024,
        )
        .unwrap(),
    )
}
fn open(path: &Path) -> Arc<Fs> {
    let metadata = Arc::new(MetadataStore::open(path.join("metadata"), 1024 * 1024).unwrap());
    let blob = Arc::new(BlobStore::open(path.join("blob")).unwrap());
    Arc::new(
        FileSystem::open(
            path.join("filesystem"),
            DATASET,
            metadata,
            blob,
            1024 * 1024,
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
