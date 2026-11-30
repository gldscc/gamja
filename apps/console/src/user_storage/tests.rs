use super::*;
use contracts::{
    ObjectService,
    containers::{Container, Create, Directory as ContainerDirectory, Kind as ContainerKind},
    files::{
        DirEntry, DirPage, FileAttributes, FileKind, FileSetAttributes, FileTime, FilesError,
        FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPort, FilesPropertyPort, FilesResult,
        FilesTreePort, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
    },
};
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

struct StubCatalog {
    buckets: Vec<Container>,
    shares: Vec<Container>,
    fail_enter: BTreeSet<u64>,
}

impl ContainerDirectory for StubCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(match kind {
            ContainerKind::Bucket => self.buckets.clone(),
            ContainerKind::Share => self.shares.clone(),
        })
    }
    fn create(&self, _: Create) -> Result<Container> {
        Err(Error::Unauthorized)
    }
    fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
        Err(Error::Unauthorized)
    }
    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if self.fail_enter.contains(&dataset.0) {
            return Err(Error::ResourceExhausted("dataset busy".into()));
        }
        Ok(Box::new(()))
    }
}

struct StubObjects {
    rows: BTreeMap<u64, Vec<(String, u64, u64)>>,
}

impl ObjectService for StubObjects {
    fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
        Err(Error::NotFound)
    }
    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<ObjectInfo> {
        Err(Error::Unauthorized)
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Err(Error::Unauthorized)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let entries = self.rows.get(&dataset.0).cloned().unwrap_or_default();
        let mut objects: Vec<ObjectInfo> = entries
            .into_iter()
            .filter(|(k, _, _)| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .map(|(k, size, mtime)| {
                ObjectInfo::from_file(
                    dataset,
                    k,
                    FileReference {
                        export_id: [1; 16],
                        inode: 1,
                        generation: 1,
                        change: 1,
                    },
                    size,
                    Some(ChunkId::from_bytes(b"x")),
                    Vec::new(),
                    Some(mtime),
                )
                .unwrap()
            })
            .collect();
        let next_cursor = if objects.len() > limit {
            objects.pop();
            objects.last().map(|o| o.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Err(Error::Unauthorized)
    }
}

struct StubFiles {
    dataset: u64,
    fail_export: bool,
    attrs: BTreeMap<u64, FileAttributes>,
    dirs: BTreeMap<u64, Vec<DirEntry>>,
}

fn make_attrs(inode: u64, kind: FileKind, size: u64, mtime_s: i64) -> FileAttributes {
    FileAttributes {
        inode,
        generation: 1,
        kind,
        size,
        mode: 0o644,
        uid: 0,
        gid: 0,
        nlink: 1,
        change: 1,
        atime: FileTime::default(),
        mtime: FileTime {
            seconds: mtime_s,
            nanos: 0,
        },
        ctime: FileTime::default(),
        exclusive_verifier: None,
    }
}

impl FilesMetaPort for StubFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        if self.fail_export {
            return Err(FilesError::io("offline"));
        }
        Ok(FilesExportInfo {
            export_id: [2; 16],
            root: 1,
            dataset: self.dataset,
            write_batch_limit: None,
        })
    }
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.attrs.get(&inode).cloned().ok_or(FilesError::NotFound)
    }
    fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
        Err(FilesError::NotFound)
    }
    fn parent(&self, _: u64) -> FilesResult<u64> {
        Err(FilesError::NotFound)
    }
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        let list = self.dirs.get(&directory).cloned().unwrap_or_default();
        let mut entries: Vec<_> = list
            .into_iter()
            .filter(|e| e.cookie > after_cookie)
            .take(limit + 1)
            .collect();
        let eof = entries.len() <= limit;
        if !eof {
            entries.pop();
        }
        Ok(DirPage { entries, eof })
    }
    fn readdir_names(&self, _: u64, _: Option<&str>, _: usize) -> FilesResult<DirPage> {
        Err(FilesError::NotFound)
    }
    fn create(
        &self,
        _: u64,
        _: &str,
        _: FileKind,
        _: &FileSetAttributes,
        _: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        Err(FilesError::ReadOnly)
    }
    fn remove(&self, _: u64, _: &str) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn remove_checked(
        &self,
        _: u64,
        _: &str,
        _: contracts::files::EntryCondition,
    ) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn rename_checked(
        &self,
        _: u64,
        _: &str,
        _: u64,
        _: &str,
        _: contracts::files::EntryCondition,
        _: contracts::files::EntryCondition,
    ) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn setattr(&self, _: u64, _: &FileSetAttributes) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn readlink(&self, _: u64) -> FilesResult<String> {
        Err(FilesError::NotFound)
    }
    fn link(&self, _: u64, _: u64, _: &str) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn open(&self, _: u64) -> FilesResult<()> {
        Ok(())
    }
    fn close(&self, _: u64) -> FilesResult<()> {
        Ok(())
    }
}

impl FilesIoPort for StubFiles {
    fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
        Err(FilesError::NotFound)
    }
    fn read_version(&self, _: u64, _: u64, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
        Err(FilesError::NotFound)
    }
    fn write(&self, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
        Err(FilesError::ReadOnly)
    }
    fn write_checked(&self, _: u64, _: u64, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
        Err(FilesError::ReadOnly)
    }
    fn replace_file(
        &self,
        _: u64,
        _: &str,
        _: contracts::files::EntryCondition,
        _: &[u8],
        _: Option<&[contracts::FileProperty]>,
        _: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        Err(FilesError::ReadOnly)
    }
    fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        Err(WriteGroupError::Failed {
            error: FilesError::ReadOnly,
        })
    }
}

impl FilesPropertyPort for StubFiles {
    fn properties_get(&self, _: u64) -> FilesResult<Vec<contracts::FileProperty>> {
        Ok(Vec::new())
    }
    fn properties_patch(
        &self,
        _: u64,
        _: &str,
        _: contracts::files::EntryCondition,
        _: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        Err(FilesError::ReadOnly)
    }
    fn metadata_for_version(
        &self,
        _: u64,
        _: u64,
        _: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        Err(FilesError::NotFound)
    }
}

impl FilesTreePort for StubFiles {
    fn tree_epoch(&self) -> FilesResult<u64> {
        Ok(1)
    }
    fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
        Err(FilesError::ReadOnly)
    }
}

#[test]
fn bucket_usage_enforces_scan_cap_and_null_vs_zero() {
    let mut fail_enter = BTreeSet::new();
    fail_enter.insert(3);
    let catalog = Arc::new(StubCatalog {
        buckets: vec![
            Container {
                kind: ContainerKind::Bucket,
                name: "empty".into(),
                id: "empty".into(),
                dataset: 1,
                revision: 1,
                slot: 0,
                read_only: false,
            },
            Container {
                kind: ContainerKind::Bucket,
                name: "large".into(),
                id: "large".into(),
                dataset: 2,
                revision: 1,
                slot: 1,
                read_only: false,
            },
            Container {
                kind: ContainerKind::Bucket,
                name: "offline".into(),
                id: "offline".into(),
                dataset: 3,
                revision: 1,
                slot: 2,
                read_only: true,
            },
        ],
        shares: Vec::new(),
        fail_enter,
    });
    let mut rows = BTreeMap::new();
    rows.insert(1, Vec::new());
    rows.insert(
        2,
        vec![
            ("k1".into(), 100, 10),
            ("k2".into(), 200, 20),
            ("k3".into(), 300, 30),
        ],
    );
    let storage = RemoteBucketStorage::new(catalog, Arc::new(StubObjects { rows }));
    let (spaces, list_truncated) = storage.collect_usage(None, 2).unwrap();
    assert!(!list_truncated);
    assert_eq!(spaces.len(), 3);

    let empty = spaces.iter().find(|s| s.name == "empty").unwrap();
    assert_eq!(empty.logical_bytes, Some(0));
    assert_eq!(empty.item_count, Some(0));
    assert_eq!(empty.stored_bytes, None);
    assert!(!empty.truncated);

    let large = spaces.iter().find(|s| s.name == "large").unwrap();
    assert_eq!(large.logical_bytes, Some(300));
    assert_eq!(large.item_count, Some(2));
    assert_eq!(large.updated_at_ms, Some(20_000));
    assert!(large.truncated);

    let offline = spaces.iter().find(|s| s.name == "offline").unwrap();
    assert_eq!(offline.logical_bytes, None);
    assert_eq!(offline.item_count, None);
    assert!(offline.truncated);
}

#[test]
fn share_usage_deduplicates_hardlinks_and_caps_traversal() {
    let catalog = Arc::new(StubCatalog {
        buckets: Vec::new(),
        shares: vec![
            Container {
                kind: ContainerKind::Share,
                name: "docs".into(),
                id: "share-docs".into(),
                dataset: 10,
                revision: 1,
                slot: 0,
                read_only: false,
            },
            Container {
                kind: ContainerKind::Share,
                name: "down".into(),
                id: "share-down".into(),
                dataset: 11,
                revision: 1,
                slot: 1,
                read_only: true,
            },
        ],
        fail_enter: BTreeSet::new(),
    });

    let mut attrs = BTreeMap::new();
    attrs.insert(1, make_attrs(1, FileKind::Directory, 0, 10));
    attrs.insert(2, make_attrs(2, FileKind::Directory, 0, 10));
    attrs.insert(3, make_attrs(3, FileKind::File, 512, 100));
    attrs.insert(4, make_attrs(4, FileKind::File, 256, 200));

    let mut dirs = BTreeMap::new();
    dirs.insert(
        1,
        vec![
            DirEntry {
                cookie: 1,
                name: "sub".into(),
                inode: 2,
            },
            DirEntry {
                cookie: 2,
                name: "a.txt".into(),
                inode: 3,
            },
            // Hardlink to inode 3 must NOT be double-counted.
            DirEntry {
                cookie: 3,
                name: "a-link.txt".into(),
                inode: 3,
            },
        ],
    );
    dirs.insert(
        2,
        vec![DirEntry {
            cookie: 1,
            name: "b.txt".into(),
            inode: 4,
        }],
    );

    let files_ok = Arc::new(StubFiles {
        dataset: 10,
        fail_export: false,
        attrs,
        dirs,
    });
    let files_down = Arc::new(StubFiles {
        dataset: 11,
        fail_export: true,
        attrs: BTreeMap::new(),
        dirs: BTreeMap::new(),
    });

    let factory: Arc<FilesPortFactory> = Arc::new(move |ds: DatasetId| -> Arc<dyn FilesPort> {
        if ds.0 == 10 {
            files_ok.clone()
        } else {
            files_down.clone()
        }
    });

    let shares = RemoteFileShareStorage::new(catalog, factory, "127.0.0.1".into(), 2049);
    let (full, _) = shares.collect_usage(None, 64, 16).unwrap();
    let docs = full.iter().find(|s| s.id == "share-docs").unwrap();
    assert_eq!(docs.logical_bytes, Some(768));
    assert_eq!(docs.item_count, Some(2));
    assert_eq!(docs.updated_at_ms, Some(200_000));
    assert!(!docs.truncated);

    let down = full.iter().find(|s| s.id == "share-down").unwrap();
    assert_eq!(down.logical_bytes, None);
    assert_eq!(down.item_count, None);
    assert!(down.truncated);

    // Tight item cap marks truncated=true.
    let (capped, _) = shares
        .collect_usage(Some(&["share-docs".into()]), 2, 16)
        .unwrap();
    assert_eq!(capped.len(), 1);
    assert!(capped[0].truncated);
}
