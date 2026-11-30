use super::*;
use crate::filesystem::{FileSystem, Kind, SetAttributes, routing::EXPORT_ROOT};
use contracts::{
    containers::{Container, Directory, Kind as ContainerKind},
    files::{
        DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileProperty,
        FileSetAttributes, FileTime, FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort,
        FilesPort, FilesPropertyPort, FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
        WriteGroupError as PortWriteGroupError, WriteOp, WriteSlice,
    },
};
use model::DatasetId;
use std::{
    collections::BTreeMap,
    io::Read,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

struct MemFilesPort {
    info: FilesExportInfo,
    files: Mutex<BTreeMap<u64, (FileAttributes, Vec<u8>)>>,
    entries: Mutex<BTreeMap<(u64, String), u64>>,
    next_inode: AtomicU64,
}

impl MemFilesPort {
    fn new(dataset: u64, export_byte: u8) -> Self {
        let mut files = BTreeMap::new();
        files.insert(
            1,
            (
                FileAttributes {
                    inode: 1,
                    generation: 1,
                    kind: FileKind::Directory,
                    size: 0,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    change: 1,
                    atime: FileTime::default(),
                    mtime: FileTime::default(),
                    ctime: FileTime::default(),
                    exclusive_verifier: None,
                },
                Vec::new(),
            ),
        );
        Self {
            info: FilesExportInfo {
                export_id: [export_byte; 16],
                root: 1,
                dataset,
                write_batch_limit: Some(8),
            },
            files: Mutex::new(files),
            entries: Mutex::new(BTreeMap::new()),
            next_inode: AtomicU64::new(2),
        }
    }
}

impl FilesMetaPort for MemFilesPort {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(self.info)
    }
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.files
            .lock()
            .unwrap()
            .get(&inode)
            .map(|(a, _)| a.clone())
            .ok_or(FilesError::NotFound)
    }
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.entries
            .lock()
            .unwrap()
            .get(&(directory, name.to_owned()))
            .copied()
            .ok_or(FilesError::NotFound)
    }
    fn parent(&self, _inode: u64) -> FilesResult<u64> {
        Ok(1)
    }
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        let map = self.entries.lock().unwrap();
        let mut entries = Vec::new();
        for ((dir, name), &inode) in map.iter() {
            if *dir == directory && inode > after_cookie {
                entries.push(DirEntry {
                    cookie: inode,
                    name: name.clone(),
                    inode,
                });
                if entries.len() == limit {
                    return Ok(DirPage {
                        entries,
                        eof: false,
                    });
                }
            }
        }
        Ok(DirPage { entries, eof: true })
    }
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        let map = self.entries.lock().unwrap();
        let mut entries = Vec::new();
        for ((dir, name), &inode) in map.iter() {
            if *dir == directory && after_name.is_none_or(|a| name.as_str() > a) {
                entries.push(DirEntry {
                    cookie: inode,
                    name: name.clone(),
                    inode,
                });
                if entries.len() == limit {
                    return Ok(DirPage {
                        entries,
                        eof: false,
                    });
                }
            }
        }
        Ok(DirPage { entries, eof: true })
    }
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        let mut entries = self.entries.lock().unwrap();
        if entries.contains_key(&(directory, name.to_owned())) {
            return Err(FilesError::Exists);
        }
        let inode = self.next_inode.fetch_add(1, Ordering::Relaxed);
        entries.insert((directory, name.to_owned()), inode);
        self.files.lock().unwrap().insert(
            inode,
            (
                FileAttributes {
                    inode,
                    generation: 1,
                    kind,
                    size: 0,
                    mode: attributes.mode.unwrap_or(0o644),
                    uid: attributes.uid.unwrap_or(0),
                    gid: attributes.gid.unwrap_or(0),
                    nlink: 1,
                    change: 1,
                    atime: FileTime::default(),
                    mtime: FileTime::default(),
                    ctime: FileTime::default(),
                    exclusive_verifier,
                },
                Vec::new(),
            ),
        );
        Ok(inode)
    }
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        let inode = self
            .entries
            .lock()
            .unwrap()
            .remove(&(directory, name.to_owned()))
            .ok_or(FilesError::NotFound)?;
        self.files.lock().unwrap().remove(&inode);
        Ok(())
    }
    fn remove_checked(&self, d: u64, n: &str, _: EntryCondition) -> FilesResult<()> {
        self.remove(d, n)
    }
    fn rename(&self, sd: u64, s: &str, td: u64, t: &str) -> FilesResult<()> {
        let mut entries = self.entries.lock().unwrap();
        let inode = entries
            .remove(&(sd, s.to_owned()))
            .ok_or(FilesError::NotFound)?;
        entries.insert((td, t.to_owned()), inode);
        Ok(())
    }
    fn rename_checked(
        &self,
        sd: u64,
        s: &str,
        td: u64,
        t: &str,
        _: EntryCondition,
        _: EntryCondition,
    ) -> FilesResult<()> {
        self.rename(sd, s, td, t)
    }
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        let mut files = self.files.lock().unwrap();
        let (attrs, data) = files.get_mut(&inode).ok_or(FilesError::NotFound)?;
        if let Some(size) = attributes.size {
            data.resize(size as usize, 0);
            attrs.size = size;
        }
        if let Some(mode) = attributes.mode {
            attrs.mode = mode;
        }
        attrs.change += 1;
        Ok(())
    }
    fn readlink(&self, _inode: u64) -> FilesResult<String> {
        Err(FilesError::invalid("not a symlink"))
    }
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.entries
            .lock()
            .unwrap()
            .insert((directory, name.to_owned()), inode);
        Ok(())
    }
    fn open(&self, inode: u64) -> FilesResult<()> {
        self.getattr(inode)?;
        Ok(())
    }
    fn close(&self, inode: u64) -> FilesResult<()> {
        self.getattr(inode)?;
        Ok(())
    }
}

impl FilesIoPort for MemFilesPort {
    fn commit(&self, inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
        self.getattr(inode)?;
        Ok(())
    }
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        let files = self.files.lock().unwrap();
        let (_, data) = files.get(&inode).ok_or(FilesError::NotFound)?;
        let start = (offset as usize).min(data.len());
        let n = (data.len() - start).min(output.len());
        output[..n].copy_from_slice(&data[start..start + n]);
        Ok(n)
    }
    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        let attrs = self.getattr(inode)?;
        if attrs.generation != generation || attrs.change != change {
            return Err(FilesError::Stale);
        }
        self.read(inode, offset, output)
    }
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        let mut files = self.files.lock().unwrap();
        let (attrs, data) = files.get_mut(&inode).ok_or(FilesError::NotFound)?;
        let end = offset as usize + input.len();
        if data.len() < end {
            data.resize(end, 0);
        }
        data[offset as usize..end].copy_from_slice(input);
        attrs.size = data.len() as u64;
        attrs.change += 1;
        Ok(input.len())
    }
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        let attrs = self.getattr(inode)?;
        if attrs.generation != generation {
            return Err(FilesError::Stale);
        }
        self.write(inode, offset, input)
    }
    fn replace_file(
        &self,
        _p: u64,
        _n: &str,
        _c: EntryCondition,
        _m: &[u8],
        _props: Option<&[FileProperty]>,
        _input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        Err(FilesError::invalid("unused in unit test"))
    }
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
        for op in ops {
            let attrs = self
                .getattr(op.inode)
                .map_err(|error| PortWriteGroupError::Rejected {
                    inode: op.inode,
                    error,
                })?;
            if let Some(pre) = &op.precondition {
                pre.check(&attrs)
                    .map_err(|error| PortWriteGroupError::Rejected {
                        inode: op.inode,
                        error,
                    })?;
            }
        }
        let mut counts = Vec::with_capacity(ops.len());
        for op in ops {
            let n = self
                .write(op.inode, op.offset, &op.data)
                .map_err(|error| PortWriteGroupError::Failed { error })?;
            counts.push(n);
        }
        Ok(counts)
    }
}

impl FilesPropertyPort for MemFilesPort {
    fn properties_get(&self, _inode: u64) -> FilesResult<Vec<FileProperty>> {
        Ok(Vec::new())
    }
    fn properties_patch(
        &self,
        _p: u64,
        _n: &str,
        _c: EntryCondition,
        _ch: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        Err(FilesError::invalid("unused"))
    }
    fn metadata_for_version(
        &self,
        _i: u64,
        _g: u64,
        _c: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        Ok((None, Vec::new()))
    }
}

impl FilesTreePort for MemFilesPort {
    fn tree_epoch(&self) -> FilesResult<u64> {
        Ok(1)
    }
    fn tree_edit(&self, _r: &TreeEditRequest, _c: &AtomicBool) -> FilesResult<FileAttributes> {
        Err(FilesError::invalid("unused"))
    }
}

struct StaticDir(Vec<Container>);
impl Directory for StaticDir {
    fn containers(&self, kind: ContainerKind) -> model::Result<Vec<Container>> {
        Ok(self.0.iter().filter(|c| c.kind == kind).cloned().collect())
    }
    fn create(&self, _: contracts::containers::Create) -> model::Result<Container> {
        Err(model::Error::InvalidArgument("read-only test directory"))
    }
    fn delete(&self, _: ContainerKind, _: &str, _: u64) -> model::Result<()> {
        Err(model::Error::InvalidArgument("read-only test directory"))
    }
    fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

#[test]
fn remote_export_and_mount_router_roundtrip_and_enforce_readonly() {
    let rw_port = Arc::new(MemFilesPort::new(10, 0xaa));
    let ro_port = Arc::new(MemFilesPort::new(11, 0xbb));
    let dir = Arc::new(StaticDir(vec![
        Container {
            kind: ContainerKind::Share,
            name: "data".into(),
            id: "data".into(),
            dataset: 10,
            revision: 2,
            slot: 1,
            read_only: false,
        },
        Container {
            kind: ContainerKind::Share,
            name: "readonly".into(),
            id: "readonly".into(),
            dataset: 11,
            revision: 3,
            slot: 2,
            read_only: true,
        },
    ]));
    let rw_clone = rw_port.clone();
    let ro_clone = ro_port.clone();
    let routed = RemoteMountRouter::into_routed(
        [0x11; 16],
        dir,
        None,
        Arc::new(move |ds| match ds.0 {
            10 => Ok(rw_clone.clone() as Arc<dyn FilesPort>),
            11 => Ok(ro_clone.clone() as Arc<dyn FilesPort>),
            _ => Err(model::Error::NotFound),
        }),
    )
    .unwrap();

    let root_page = routed.readdir(EXPORT_ROOT, 0, 16).unwrap();
    assert_eq!(root_page.entries.len(), 2);
    assert!(root_page.eof);

    let data_dir = routed.lookup(EXPORT_ROOT, "data").unwrap();
    let ro_dir = routed.lookup(EXPORT_ROOT, "readonly").unwrap();

    // Read-only share rejects creates with NFS4ERR_ROFS.
    assert_eq!(
        routed
            .create(
                ro_dir,
                "blocked",
                Kind::File,
                &SetAttributes::default(),
                None
            )
            .unwrap_err(),
        NfsError(ROFS)
    );

    // Read-write share creates, writes (including prepared write group), reads, and commits.
    let file = routed
        .create(
            data_dir,
            "hello.txt",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let prepared = routed
        .prepare_write_batch(file, &[(0, b"hello "), (6, b"remote!")])
        .unwrap()
        .unwrap();
    assert_eq!(prepared.publish(&|_| Ok(())).unwrap(), vec![6, 7]);
    routed.commit(file, 0, 13).unwrap();
    let mut buf = [0u8; 32];
    let n = routed.read(file, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello remote!");
}

#[test]
fn remote_export_write_paths_stream_zero_copy_slices() {
    #[derive(Default)]
    struct RecordedSlice {
        inode: u64,
        offset: u64,
        ptr: usize,
        len: usize,
        expected_generation: Option<u64>,
    }

    struct ZeroCopySpyPort {
        inner: MemFilesPort,
        slice_calls: Mutex<Vec<Vec<RecordedSlice>>>,
        write_group_calls: AtomicU64,
    }

    impl ZeroCopySpyPort {
        fn new() -> Self {
            Self {
                inner: MemFilesPort::new(20, 0xcc),
                slice_calls: Mutex::new(Vec::new()),
                write_group_calls: AtomicU64::new(0),
            }
        }
    }

    impl FilesMetaPort for ZeroCopySpyPort {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            self.inner.export_info()
        }
        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            self.inner.getattr(inode)
        }
        fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
            self.inner.lookup(directory, name)
        }
        fn parent(&self, inode: u64) -> FilesResult<u64> {
            self.inner.parent(inode)
        }
        fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
            self.inner.readdir(directory, after_cookie, limit)
        }
        fn readdir_names(
            &self,
            directory: u64,
            after_name: Option<&str>,
            limit: usize,
        ) -> FilesResult<DirPage> {
            self.inner.readdir_names(directory, after_name, limit)
        }
        fn create(
            &self,
            directory: u64,
            name: &str,
            kind: FileKind,
            attributes: &FileSetAttributes,
            exclusive_verifier: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            self.inner
                .create(directory, name, kind, attributes, exclusive_verifier)
        }
        fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
            self.inner.remove(directory, name)
        }
        fn remove_checked(&self, d: u64, n: &str, c: EntryCondition) -> FilesResult<()> {
            self.inner.remove_checked(d, n, c)
        }
        fn rename(&self, sd: u64, s: &str, td: u64, t: &str) -> FilesResult<()> {
            self.inner.rename(sd, s, td, t)
        }
        fn rename_checked(
            &self,
            sd: u64,
            s: &str,
            td: u64,
            t: &str,
            sc: EntryCondition,
            tc: EntryCondition,
        ) -> FilesResult<()> {
            self.inner.rename_checked(sd, s, td, t, sc, tc)
        }
        fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
            self.inner.setattr(inode, attributes)
        }
        fn readlink(&self, inode: u64) -> FilesResult<String> {
            self.inner.readlink(inode)
        }
        fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
            self.inner.link(inode, directory, name)
        }
        fn open(&self, inode: u64) -> FilesResult<()> {
            self.inner.open(inode)
        }
        fn close(&self, inode: u64) -> FilesResult<()> {
            self.inner.close(inode)
        }
    }

    impl FilesIoPort for ZeroCopySpyPort {
        fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
            self.inner.commit(inode, offset, count)
        }
        fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
            self.inner.read(inode, offset, output)
        }
        fn read_version(
            &self,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            output: &mut [u8],
        ) -> FilesResult<usize> {
            self.inner
                .read_version(inode, generation, change, offset, output)
        }
        fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
            self.inner.write(inode, offset, input)
        }
        fn write_checked(
            &self,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            input: &[u8],
        ) -> FilesResult<usize> {
            self.inner
                .write_checked(inode, generation, change, offset, input)
        }
        fn replace_file(
            &self,
            p: u64,
            n: &str,
            c: EntryCondition,
            m: &[u8],
            props: Option<&[FileProperty]>,
            input: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            self.inner.replace_file(p, n, c, m, props, input)
        }
        fn write_group(
            &self,
            ops: &[WriteOp],
        ) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
            self.write_group_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.write_group(ops)
        }
        fn write_group_slices(
            &self,
            ops: &[WriteSlice<'_>],
        ) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
            self.slice_calls.lock().unwrap().push(
                ops.iter()
                    .map(|op| RecordedSlice {
                        inode: op.inode,
                        offset: op.offset,
                        ptr: op.data.as_ptr() as usize,
                        len: op.data.len(),
                        expected_generation: op
                            .precondition
                            .and_then(|pre| pre.expected_generation),
                    })
                    .collect(),
            );
            let owned: Vec<WriteOp> = ops
                .iter()
                .map(|op| WriteOp {
                    inode: op.inode,
                    offset: op.offset,
                    data: op.data.to_vec(),
                    precondition: op.precondition.cloned(),
                })
                .collect();
            self.inner.write_group(&owned)
        }
    }

    impl FilesPropertyPort for ZeroCopySpyPort {
        fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
            self.inner.properties_get(inode)
        }
        fn properties_patch(
            &self,
            p: u64,
            n: &str,
            c: EntryCondition,
            ch: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            self.inner.properties_patch(p, n, c, ch)
        }
        fn metadata_for_version(
            &self,
            i: u64,
            g: u64,
            c: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            self.inner.metadata_for_version(i, g, c)
        }
    }

    impl FilesTreePort for ZeroCopySpyPort {
        fn tree_epoch(&self) -> FilesResult<u64> {
            self.inner.tree_epoch()
        }
        fn tree_edit(&self, r: &TreeEditRequest, c: &AtomicBool) -> FilesResult<FileAttributes> {
            self.inner.tree_edit(r, c)
        }
    }

    let spy = Arc::new(ZeroCopySpyPort::new());
    let export = RemoteExport::new(spy.clone()).unwrap();
    let file_a = export
        .create(1, "a", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let file_b = export
        .create(1, "b", Kind::File, &SetAttributes::default(), None)
        .unwrap();

    let p0 = b"pair-first";
    let p1 = b"pair-second";
    assert_eq!(
        export.write_pair(file_a, 0, p0, 10, p1).unwrap().unwrap(),
        [p0.len(), p1.len()]
    );

    let b0 = b"batch-0";
    let b1 = b"batch-1";
    let b2 = b"batch-2";
    assert_eq!(
        export
            .write_batch(file_a, &[(21, b0), (28, b1), (35, b2)])
            .unwrap()
            .unwrap(),
        vec![b0.len(), b1.len(), b2.len()]
    );

    let pb0 = b"prep-batch-0";
    let pb1 = b"prep-batch-1";
    let prepared_batch = export
        .prepare_write_batch(file_a, &[(42, pb0), (54, pb1)])
        .unwrap()
        .unwrap();
    assert_eq!(
        prepared_batch.publish(&|_| Ok(())).unwrap(),
        vec![pb0.len(), pb1.len()]
    );

    let pg0 = b"prep-group-a";
    let pg1 = b"prep-group-b";
    let prepared_group = export
        .prepare_write_group(&[(file_a, 66, pg0), (file_b, 0, pg1)])
        .unwrap()
        .unwrap();
    assert_eq!(
        prepared_group.publish_group(&|_| Ok(())).unwrap(),
        vec![pg0.len(), pg1.len()]
    );

    assert_eq!(spy.write_group_calls.load(Ordering::Relaxed), 0);
    let calls = spy.slice_calls.lock().unwrap();
    assert_eq!(calls.len(), 4);

    // Every write path preserved the exact caller buffer address, offset, and length without copying.
    assert_eq!(
        (calls[0][0].offset, calls[0][0].ptr, calls[0][0].len),
        (0, p0.as_ptr() as usize, p0.len())
    );
    assert_eq!(
        (calls[0][1].offset, calls[0][1].ptr, calls[0][1].len),
        (10, p1.as_ptr() as usize, p1.len())
    );
    assert_eq!(
        (calls[1][0].offset, calls[1][0].ptr, calls[1][0].len),
        (21, b0.as_ptr() as usize, b0.len())
    );
    assert_eq!(
        (calls[1][1].offset, calls[1][1].ptr, calls[1][1].len),
        (28, b1.as_ptr() as usize, b1.len())
    );
    assert_eq!(
        (calls[1][2].offset, calls[1][2].ptr, calls[1][2].len),
        (35, b2.as_ptr() as usize, b2.len())
    );
    assert_eq!(
        (
            calls[2][0].offset,
            calls[2][0].ptr,
            calls[2][0].len,
            calls[2][0].expected_generation
        ),
        (42, pb0.as_ptr() as usize, pb0.len(), Some(1))
    );
    assert_eq!(
        (
            calls[2][1].offset,
            calls[2][1].ptr,
            calls[2][1].len,
            calls[2][1].expected_generation
        ),
        (54, pb1.as_ptr() as usize, pb1.len(), Some(1))
    );
    assert_eq!(
        (
            calls[3][0].inode,
            calls[3][0].offset,
            calls[3][0].ptr,
            calls[3][0].len,
            calls[3][0].expected_generation
        ),
        (file_a, 66, pg0.as_ptr() as usize, pg0.len(), Some(1))
    );
    assert_eq!(
        (
            calls[3][1].inode,
            calls[3][1].offset,
            calls[3][1].ptr,
            calls[3][1].len,
            calls[3][1].expected_generation
        ),
        (file_b, 0, pg1.as_ptr() as usize, pg1.len(), Some(1))
    );
}
