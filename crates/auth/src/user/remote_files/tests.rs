use super::*;
use contracts::{
    FileProperty,
    containers::{Container, Create, Kind as ContainerKind},
    files::{
        DirPage, FileAttributes, FileTime, FilesExportInfo, FilesIoPort, FilesMetaPort,
        FilesPropertyPort, FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
        WriteGroupError, WriteOp,
    },
};
use model::RwLockExt;
use std::{
    io::Cursor,
    sync::{RwLock, atomic::AtomicUsize},
    time::Duration,
};

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}

struct CountingCatalog {
    shares: RwLock<Vec<Container>>,
    conflicts: RwLock<Vec<u64>>,
    calls: AtomicUsize,
}

impl CountingCatalog {
    fn new(s: Vec<Container>) -> Self {
        Self {
            shares: RwLock::new(s),
            conflicts: RwLock::new(vec![]),
            calls: 0.into(),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl CatalogDirectory for CountingCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(if kind == ContainerKind::Share {
            self.shares.read_or_recover().clone()
        } else {
            vec![]
        })
    }

    fn enter(&self, ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if self.conflicts.read_or_recover().contains(&ds.0) {
            return Err(Error::Conflict("closing".into()));
        }
        if !self
            .shares
            .read_or_recover()
            .iter()
            .any(|c| c.dataset == ds.0)
        {
            return Err(Error::NotFound);
        }
        Ok(Box::new(()))
    }

    stubs! {
        fn create(Create) -> Result<Container> = Err(Error::Unauthorized);
        fn delete(ContainerKind, &str, u64) -> Result<()> = Err(Error::Unauthorized);
    }
}

struct CountingFiles {
    dataset: u64,
    root: u64,
    exports: AtomicUsize,
    mkdirs: AtomicUsize,
    uploads: AtomicUsize,
}

impl CountingFiles {
    fn new(dataset: u64, root: u64) -> Arc<Self> {
        Arc::new(Self {
            dataset,
            root,
            exports: 0.into(),
            mkdirs: 0.into(),
            uploads: 0.into(),
        })
    }
}

fn dir_attrs(inode: u64) -> FileAttributes {
    let t = FileTime::default();
    FileAttributes {
        inode,
        generation: 1,
        kind: FileKind::Directory,
        size: 0,
        mode: 0o755,
        uid: 0,
        gid: 0,
        nlink: 2,
        change: 1,
        atime: t,
        mtime: t,
        ctime: t,
        exclusive_verifier: None,
    }
}

impl FilesMetaPort for CountingFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.exports.fetch_add(1, Ordering::AcqRel);
        Ok(FilesExportInfo {
            export_id: [1; 16],
            root: self.root,
            dataset: self.dataset,
            write_batch_limit: None,
        })
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        (inode == self.root)
            .then(|| dir_attrs(inode))
            .ok_or(FilesError::NotFound)
    }

    fn create(
        &self,
        _: u64,
        _: &str,
        _: FileKind,
        _: &FileSetAttributes,
        _: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.mkdirs.fetch_add(1, Ordering::AcqRel);
        Ok(self.root + 1)
    }

    stubs! {
        fn lookup(u64, &str) -> FilesResult<u64> = Err(FilesError::NotFound);
        fn parent(u64) -> FilesResult<u64> = Err(FilesError::NotFound);
        fn readdir(u64, u64, usize) -> FilesResult<DirPage> = Ok(DirPage { entries: vec![], eof: true });
        fn readdir_names(u64, Option<&str>, usize) -> FilesResult<DirPage> = Ok(DirPage { entries: vec![], eof: true });
        fn remove(u64, &str) -> FilesResult<()> = Err(FilesError::NotFound);
        fn remove_checked(u64, &str, EntryCondition) -> FilesResult<()> = Err(FilesError::NotFound);
        fn rename(u64, &str, u64, &str) -> FilesResult<()> = Err(FilesError::NotFound);
        fn rename_checked(u64, &str, u64, &str, EntryCondition, EntryCondition) -> FilesResult<()> = Err(FilesError::NotFound);
        fn setattr(u64, &FileSetAttributes) -> FilesResult<()> = Ok(());
        fn readlink(u64) -> FilesResult<String> = Err(FilesError::NotFound);
        fn link(u64, u64, &str) -> FilesResult<()> = Err(FilesError::NotFound);
        fn open(u64) -> FilesResult<()> = Ok(());
        fn close(u64) -> FilesResult<()> = Ok(());
    }
}

impl FilesIoPort for CountingFiles {
    fn replace_file(
        &self,
        _: u64,
        _: &str,
        _: EntryCondition,
        _: &[u8],
        _: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        let mut buf = Vec::new();
        input
            .read_to_end(&mut buf)
            .map_err(|e| FilesError::io(e.to_string()))?;
        self.uploads.fetch_add(1, Ordering::AcqRel);
        let t = FileTime::default();
        Ok(FileAttributes {
            inode: self.root + 2,
            generation: 1,
            kind: FileKind::File,
            size: buf.len() as u64,
            mode: 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            change: 1,
            atime: t,
            mtime: t,
            ctime: t,
            exclusive_verifier: None,
        })
    }

    stubs! {
        fn commit(u64, u64, u32) -> FilesResult<()> = Ok(());
        fn read(u64, u64, &mut [u8]) -> FilesResult<usize> = Ok(0);
        fn read_version(u64, u64, u64, u64, &mut [u8]) -> FilesResult<usize> = Ok(0);
        fn write(u64, u64, &[u8]) -> FilesResult<usize> = Ok(0);
        fn write_checked(u64, u64, u64, u64, &[u8]) -> FilesResult<usize> = Ok(0);
        fn write_group(&[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> = Ok(vec![]);
    }
}

impl FilesPropertyPort for CountingFiles {
    stubs! {
        fn properties_get(u64) -> FilesResult<Vec<FileProperty>> = Ok(vec![]);
        fn properties_patch(u64, &str, EntryCondition, &[PropertyChange]) -> FilesResult<FileAttributes> = Err(FilesError::NotFound);
        fn metadata_for_version(u64, u64, u64) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> = Err(FilesError::NotFound);
    }
}

impl FilesTreePort for CountingFiles {
    stubs! {
        fn tree_epoch() -> FilesResult<u64> = Ok(1);
        fn tree_edit(&TreeEditRequest, &AtomicBool) -> FilesResult<FileAttributes> = Err(FilesError::NotFound);
    }
}

fn share(name: &str, dataset: u64, slot: u32) -> Container {
    Container {
        kind: ContainerKind::Share,
        name: name.into(),
        id: format!("share-{name}"),
        dataset,
        revision: 1,
        slot,
        read_only: false,
    }
}

#[test]
fn share_and_export_info_caches_ttl_invalidation_and_retry() {
    let cat = Arc::new(CountingCatalog::new(vec![
        share("root", 10, 0),
        share("docs", 30, 1),
    ]));
    let (f10, f30, f31, f32) = (
        CountingFiles::new(10, 1),
        CountingFiles::new(30, 100),
        CountingFiles::new(31, 200),
        CountingFiles::new(32, 300),
    );
    let (c10, c30, c31, c32) = (f10.clone(), f30.clone(), f31.clone(), f32.clone());
    let st = RemoteFilesStorage::new(
        cat.clone(),
        Arc::new(move |ds| match ds.0 {
            10 => c10.clone(),
            30 => c30.clone(),
            31 => c31.clone(),
            _ => c32.clone(),
        }),
        "localhost".into(),
        2049,
        false,
    );
    assert_eq!(st.shares().len(), 2);
    let _b = st.bind("docs").unwrap();
    assert!(
        st.stat("docs", "").unwrap().kind == "directory"
            && st.list("docs", "", None, 64).unwrap().entries.is_empty()
    );
    assert_eq!((cat.calls(), f30.exports.load(Ordering::Acquire)), (1, 1));

    st.invalidate_cache();
    assert_eq!(
        (
            st.stat("docs", "").unwrap().kind.as_str(),
            cat.calls(),
            f30.exports.load(Ordering::Acquire)
        ),
        ("directory", 2, 1)
    );
    st.set_cache_ttl(Duration::ZERO);
    assert_eq!(st.shares().len(), 2);
    st.set_cache_ttl(SHARE_CACHE_TTL);
    assert_eq!(
        (
            st.stat("docs", "").unwrap().kind.as_str(),
            cat.calls(),
            f30.exports.load(Ordering::Acquire)
        ),
        ("directory", 3, 1)
    );

    cat.shares.write_or_recover().push(share("media", 31, 2));
    assert_eq!(
        (
            st.stat("media", "").unwrap().kind.as_str(),
            cat.calls(),
            f31.exports.load(Ordering::Acquire)
        ),
        ("directory", 4, 1)
    );
    cat.shares.write_or_recover()[1] = share("docs", 32, 1);
    assert_eq!(
        (
            st.stat("docs", "").unwrap().kind.as_str(),
            cat.calls(),
            f32.exports.load(Ordering::Acquire)
        ),
        ("directory", 5, 1)
    );

    assert!(matches!(st.mkdir("root", "docs"), Err(Error::Conflict(_))) && cat.calls() == 6);
    cat.shares.write_or_recover().retain(|c| c.name != "media");
    st.mkdir("root", "media").unwrap();
    assert_eq!((f10.mkdirs.load(Ordering::Acquire), cat.calls()), (1, 7));

    cat.conflicts.write_or_recover().push(32);
    cat.shares.write_or_recover().retain(|c| c.name != "docs");
    assert!(matches!(st.stat("docs", ""), Err(Error::NotFound)) && cat.calls() == 8);
}

#[test]
fn policy_enforces_read_only_max_file_bytes_and_conditional_overwrite() {
    let cat = Arc::new(CountingCatalog::new(vec![share("docs", 30, 1)]));
    let f30 = CountingFiles::new(30, 100);
    let c30 = f30.clone();

    let ro = RemoteFilesStorage::new(
        cat.clone(),
        Arc::new(move |_| c30.clone()),
        "localhost".into(),
        2049,
        true,
    );
    assert!(ro.shares()[0].read_only);
    assert!(matches!(ro.mkdir("docs", "sub"), Err(Error::Unauthorized)));

    let c30_b = f30.clone();
    let bounded = RemoteFilesStorage::with_policy(
        cat,
        Arc::new(move |_| c30_b.clone()),
        "localhost".into(),
        2049,
        DefaultFilesPolicy::default()
            .with_max_file_bytes(Some(5))
            .with_conditional_overwrite(false),
    );
    let ok = bounded
        .upload("docs", "ok.txt", &mut Cursor::new(b"hello".to_vec()))
        .unwrap();
    assert_eq!(ok.size, 5);
    let err = bounded
        .upload("docs", "too-big.txt", &mut Cursor::new(b"hello!".to_vec()))
        .unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)));

    let cancel = AtomicBool::new(false);
    let cond_copy = bounded
        .copy_conditional("docs", "ok.txt", "1:1:1", "dst.txt", Some("2:1:1"), &cancel)
        .unwrap_err();
    assert!(matches!(cond_copy, Error::InvalidArgument(_)));
    let cond_move =
        bounded.move_conditional("docs", "ok.txt", "1:1:1", "dst.txt", Some("2:1:1"), &cancel);
    assert!(matches!(cond_move, Err(Error::InvalidArgument(_))));
}
