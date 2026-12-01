use super::*;
use crate::filesystem::{FileSystem, Kind, SetAttributes, routing::EXPORT_ROOT};
use contracts::{
    containers::{Container, Directory, Kind as ContainerKind},
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
        FileTime, FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPort,
        FilesPropertyPort, FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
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

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}
pub(super) struct RecSlice {
    pub inode: u64,
    pub offset: u64,
    pub ptr: usize,
    pub len: usize,
    pub eg: Option<u64>,
}
fn unimpl<T>() -> FilesResult<T> {
    Err(FilesError::invalid("unused"))
}
fn fa(inode: u64, kind: FileKind, mode: u32) -> FileAttributes {
    let t = FileTime::default();
    FileAttributes {
        inode,
        generation: 1,
        kind,
        size: 0,
        mode,
        uid: 0,
        gid: 0,
        nlink: 1,
        change: 1,
        atime: t,
        mtime: t,
        ctime: t,
        exclusive_verifier: None,
    }
}

pub(super) struct MemFilesPort {
    info: FilesExportInfo,
    files: Mutex<BTreeMap<u64, (FileAttributes, Vec<u8>)>>,
    entries: Mutex<BTreeMap<(u64, String), u64>>,
    next: AtomicU64,
    pub slice_calls: Mutex<Vec<Vec<RecSlice>>>,
    pub wg_calls: AtomicU64,
}
impl MemFilesPort {
    pub(super) fn new(dataset: u64, export_byte: u8) -> Self {
        let info = FilesExportInfo {
            export_id: [export_byte; 16],
            root: 1,
            dataset,
            write_batch_limit: Some(8),
        };
        let root = (fa(1, FileKind::Directory, 0o755), vec![]);
        Self {
            info,
            files: Mutex::new(BTreeMap::from([(1, root)])),
            entries: Mutex::default(),
            next: 2.into(),
            slice_calls: Mutex::default(),
            wg_calls: 0.into(),
        }
    }
}
impl FilesMetaPort for MemFilesPort {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(self.info)
    }
    fn getattr(&self, i: u64) -> FilesResult<FileAttributes> {
        Ok(self
            .files
            .lock()
            .unwrap()
            .get(&i)
            .ok_or(FilesError::NotFound)?
            .0
            .clone())
    }
    fn lookup(&self, d: u64, n: &str) -> FilesResult<u64> {
        self.entries
            .lock()
            .unwrap()
            .get(&(d, n.into()))
            .copied()
            .ok_or(FilesError::NotFound)
    }
    fn create(
        &self,
        d: u64,
        n: &str,
        k: FileKind,
        a: &FileSetAttributes,
        _: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        let i = self.next.fetch_add(1, Ordering::Relaxed);
        self.entries.lock().unwrap().insert((d, n.into()), i);
        self.files
            .lock()
            .unwrap()
            .insert(i, (fa(i, k, a.mode.unwrap_or(0o644)), vec![]));
        Ok(i)
    }
    fn open(&self, i: u64) -> FilesResult<()> {
        self.getattr(i).map(|_| ())
    }
    fn close(&self, i: u64) -> FilesResult<()> {
        self.getattr(i).map(|_| ())
    }
    stubs! {
        fn parent(u64) -> FilesResult<u64> = Ok(1);
        fn readdir(u64, u64, usize) -> FilesResult<DirPage> = unimpl();
        fn readdir_names(u64, Option<&str>, usize) -> FilesResult<DirPage> = unimpl();
        fn remove(u64, &str) -> FilesResult<()> = unimpl();
        fn remove_checked(u64, &str, EntryCondition) -> FilesResult<()> = unimpl();
        fn rename(u64, &str, u64, &str) -> FilesResult<()> = unimpl();
        fn rename_checked(u64, &str, u64, &str, EntryCondition, EntryCondition) -> FilesResult<()> = unimpl();
        fn setattr(u64, &FileSetAttributes) -> FilesResult<()> = unimpl();
        fn readlink(u64) -> FilesResult<String> = unimpl();
        fn link(u64, u64, &str) -> FilesResult<()> = unimpl();
    }
}
impl FilesIoPort for MemFilesPort {
    fn commit(&self, i: u64, _: u64, _: u32) -> FilesResult<()> {
        self.getattr(i).map(|_| ())
    }
    fn read(&self, i: u64, off: u64, out: &mut [u8]) -> FilesResult<usize> {
        let f = self.files.lock().unwrap();
        let (_, d) = f.get(&i).ok_or(FilesError::NotFound)?;
        let s = (off as usize).min(d.len());
        let n = (d.len() - s).min(out.len());
        out[..n].copy_from_slice(&d[s..s + n]);
        Ok(n)
    }
    fn write(&self, i: u64, off: u64, data: &[u8]) -> FilesResult<usize> {
        let mut f = self.files.lock().unwrap();
        let (a, d) = f.get_mut(&i).ok_or(FilesError::NotFound)?;
        let end = off as usize + data.len();
        d.resize(d.len().max(end), 0);
        d[off as usize..end].copy_from_slice(data);
        (a.size, a.change) = (d.len() as u64, a.change + 1);
        Ok(data.len())
    }
    fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
        self.wg_calls.fetch_add(1, Ordering::Relaxed);
        Err(PortWriteGroupError::Failed {
            error: FilesError::invalid("unused"),
        })
    }
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
        let recs = ops
            .iter()
            .map(|o| RecSlice {
                inode: o.inode,
                offset: o.offset,
                ptr: o.data.as_ptr() as usize,
                len: o.data.len(),
                eg: o.precondition.and_then(|p| p.expected_generation),
            })
            .collect();
        self.slice_calls.lock().unwrap().push(recs);
        for o in ops {
            let a = self
                .getattr(o.inode)
                .map_err(|error| PortWriteGroupError::Rejected {
                    inode: o.inode,
                    error,
                })?;
            if let Some(p) = o.precondition {
                p.check(&a).map_err(|error| PortWriteGroupError::Rejected {
                    inode: o.inode,
                    error,
                })?;
            }
        }
        ops.iter()
            .map(|o| {
                self.write(o.inode, o.offset, o.data)
                    .map_err(|error| PortWriteGroupError::Failed { error })
            })
            .collect()
    }
    stubs! {
        fn read_version(u64, u64, u64, u64, &mut [u8]) -> FilesResult<usize> = unimpl();
        fn write_checked(u64, u64, u64, u64, &[u8]) -> FilesResult<usize> = unimpl();
        fn replace_file(u64, &str, EntryCondition, &[u8], Option<&[FileProperty]>, &mut dyn Read) -> FilesResult<FileAttributes> = unimpl();
    }
}
impl FilesPropertyPort for MemFilesPort {
    stubs! {
        fn properties_get(u64) -> FilesResult<Vec<FileProperty>> = Ok(vec![]);
        fn properties_patch(u64, &str, EntryCondition, &[PropertyChange]) -> FilesResult<FileAttributes> = unimpl();
        fn metadata_for_version(u64, u64, u64) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> = Ok((None, vec![]));
    }
}
impl FilesTreePort for MemFilesPort {
    stubs! {
        fn tree_epoch() -> FilesResult<u64> = Ok(1);
        fn tree_edit(&TreeEditRequest, &AtomicBool) -> FilesResult<FileAttributes> = unimpl();
    }
}

pub(super) struct StaticDir(pub Vec<Container>);
impl Directory for StaticDir {
    fn containers(&self, k: ContainerKind) -> model::Result<Vec<Container>> {
        Ok(self.0.iter().filter(|c| c.kind == k).cloned().collect())
    }
    stubs! {
        fn create(contracts::containers::Create) -> model::Result<Container> = Err(model::Error::Unauthorized);
        fn delete(ContainerKind, &str, u64) -> model::Result<()> = Err(model::Error::Unauthorized);
        fn enter(DatasetId) -> model::Result<Box<dyn Send + Sync>> = Ok(Box::new(()));
    }
}

#[test]
fn remote_export_and_mount_router_roundtrip_and_zero_copy_slices() {
    let (rw, ro) = (
        Arc::new(MemFilesPort::new(10, 0xaa)),
        Arc::new(MemFilesPort::new(11, 0xbb)),
    );
    let mk = |name: &str, dataset, slot, read_only| Container {
        kind: ContainerKind::Share,
        name: name.into(),
        id: name.into(),
        dataset,
        revision: 2,
        slot,
        read_only,
    };
    let dir = Arc::new(StaticDir(vec![
        mk("data", 10, 1, false),
        mk("readonly", 11, 2, true),
    ]));
    let (rwc, roc) = (rw.clone(), ro.clone());
    let routed = RemoteMountRouter::into_routed(
        [0x11; 16],
        dir,
        None,
        Arc::new(move |ds| match ds.0 {
            10 => Ok(rwc.clone() as Arc<dyn FilesPort>),
            11 => Ok(roc.clone() as Arc<dyn FilesPort>),
            _ => Err(model::Error::NotFound),
        }),
    )
    .unwrap();

    let page = routed.readdir(EXPORT_ROOT, 0, 16).unwrap();
    assert!(page.entries.len() == 2 && page.eof);
    let (data_dir, ro_dir, def) = (
        routed.lookup(EXPORT_ROOT, "data").unwrap(),
        routed.lookup(EXPORT_ROOT, "readonly").unwrap(),
        SetAttributes::default(),
    );
    assert_eq!(
        routed
            .create(ro_dir, "blocked", Kind::File, &def, None)
            .unwrap_err(),
        NfsError(ROFS)
    );

    let file = routed
        .create(data_dir, "hello.txt", Kind::File, &def, None)
        .unwrap();
    let prep = routed
        .prepare_write_batch(file, &[(0, b"hello "), (6, b"remote!")])
        .unwrap()
        .unwrap();
    assert_eq!(prep.publish(&|_| Ok(())).unwrap(), vec![6, 7]);
    routed.commit(file, 0, 13).unwrap();
    let mut buf = [0u8; 32];
    let n = routed.read(file, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello remote!");

    // Zero-copy slice streaming across pair, batch, prepared batch, and prepared group.
    let spy = Arc::new(MemFilesPort::new(20, 0xcc));
    let ex = RemoteExport::new(spy.clone()).unwrap();
    let (fa, fb) = (
        ex.create(1, "a", Kind::File, &def, None).unwrap(),
        ex.create(1, "b", Kind::File, &def, None).unwrap(),
    );
    let (p0, p1) = (b"pair-first".as_slice(), b"pair-second".as_slice());
    let (b0, b1, b2) = (
        b"batch-0".as_slice(),
        b"batch-1".as_slice(),
        b"batch-2".as_slice(),
    );
    let (pb0, pb1) = (b"prep-batch-0".as_slice(), b"prep-batch-1".as_slice());
    let (pg0, pg1) = (b"prep-group-a".as_slice(), b"prep-group-b".as_slice());

    assert_eq!(
        ex.write_pair(fa, 0, p0, 10, p1).unwrap().unwrap(),
        [p0.len(), p1.len()]
    );
    assert_eq!(
        ex.write_batch(fa, &[(21, b0), (28, b1), (35, b2)])
            .unwrap()
            .unwrap(),
        vec![7, 7, 7]
    );
    assert_eq!(
        ex.prepare_write_batch(fa, &[(42, pb0), (54, pb1)])
            .unwrap()
            .unwrap()
            .publish(&|_| Ok(()))
            .unwrap(),
        vec![12, 12]
    );
    assert_eq!(
        ex.prepare_write_group(&[(fa, 66, pg0), (fb, 0, pg1)])
            .unwrap()
            .unwrap()
            .publish_group(&|_| Ok(()))
            .unwrap(),
        vec![12, 12]
    );

    assert_eq!(spy.wg_calls.load(Ordering::Relaxed), 0);
    let calls = spy.slice_calls.lock().unwrap();
    for (ci, si, inode, off, buf, eg) in [
        (0, 0, fa, 0, p0, None),
        (0, 1, fa, 10, p1, None),
        (1, 0, fa, 21, b0, None),
        (1, 1, fa, 28, b1, None),
        (1, 2, fa, 35, b2, None),
        (2, 0, fa, 42, pb0, Some(1)),
        (2, 1, fa, 54, pb1, Some(1)),
        (3, 0, fa, 66, pg0, Some(1)),
        (3, 1, fb, 0, pg1, Some(1)),
    ] {
        let s = &calls[ci][si];
        assert_eq!(
            (s.inode, s.offset, s.ptr, s.len, s.eg),
            (inode, off, buf.as_ptr() as usize, buf.len(), eg)
        );
    }
}
