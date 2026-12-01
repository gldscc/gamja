//! Remote `auth::user::storage::Storage` adapter over `contracts::files::FilesPort` +
//! `contracts::containers::Directory` (with ZERO `pool`, `filesystem`, or `s3` dependency).

mod cache;
mod collection;
mod io;
mod properties;

use auth::user::storage::{
    Binding, CollectionStorage, Directory as ListingDir, MoveOutcome, Node, PropertyStorage,
    Reader, Share, Storage,
};
use cache::{ExportInfoCache, SHARE_CACHE_TTL, SharesCache};
use contracts::{
    containers::Directory as CatalogDirectory,
    files::{EntryCondition, FileKind, FileSetAttributes, FilesError, FilesPort},
    object_meta::encode_upload_metadata,
};
use io::{RemotePinnedReader, RemoteVersionReader, format_version, map_files_error, to_node};
use model::{DatasetId, Error, Result};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// Factory producing a [`FilesPort`] scoped to a share's [`DatasetId`].
pub type FilesPortFactory = dyn Fn(DatasetId) -> Arc<dyn FilesPort> + Send + Sync;

/// Remote file-share adapter bridging `CatalogClient` + `FilesClient` into `webdav::Gateway`.
pub struct RemoteFilesStorage {
    catalog: Arc<dyn CatalogDirectory>,
    open_files: Arc<FilesPortFactory>,
    public_host: String,
    public_port: u16,
    read_only: bool,
    shares_cache: SharesCache,
    export_info_cache: ExportInfoCache,
}

impl RemoteFilesStorage {
    pub fn new(
        catalog: Arc<dyn CatalogDirectory>,
        open_files: Arc<FilesPortFactory>,
        public_host: String,
        public_port: u16,
        read_only: bool,
    ) -> Self {
        Self {
            catalog,
            open_files,
            public_host,
            public_port,
            read_only,
            shares_cache: SharesCache::new(SHARE_CACHE_TTL),
            export_info_cache: ExportInfoCache::new(),
        }
    }
}

impl Storage for RemoteFilesStorage {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        Some(self)
    }

    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        Some(self)
    }

    fn bind(&self, share: &str) -> Result<Binding> {
        let entered = self.enter_share(share)?;
        Ok(Binding {
            id: entered.container.dataset.to_string(),
            lease: Arc::from(entered.lease),
        })
    }

    fn open_read(&self, share: &str, path: &str, version: &str) -> Result<Box<dyn Reader>> {
        self.with_share(share, |a, _, _| {
            let attrs = a.version(path, version)?;
            if attrs.kind != FileKind::File {
                return Err(Error::InvalidArgument("only regular files can be read"));
            }
            a.files.open(attrs.inode).map_err(map_files_error)?;
            Ok(Box::new(RemotePinnedReader {
                files: a.files.clone(),
                attributes: attrs,
            }) as Box<dyn Reader>)
        })
    }

    fn copy_conditional(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target: &str,
        target_version: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, target)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            if attrs.kind != FileKind::File {
                return Err(Error::InvalidArgument("only regular files can be copied"));
            }
            let condition = a.target_condition(target, target_version)?;
            let props = a
                .files
                .properties_get(attrs.inode)
                .map_err(map_files_error)?;
            let (_, metadata) = a
                .files
                .metadata_for_version(attrs.inode, attrs.generation, attrs.change)
                .map_err(map_files_error)?;
            let (parent, name) = a.parent(target)?;
            let mut input = RemoteVersionReader {
                cancel,
                files: a.files.as_ref(),
                attributes: attrs,
                offset: 0,
            };
            let next = a
                .files
                .replace_file(
                    parent,
                    &name,
                    condition,
                    &metadata,
                    Some(&props),
                    &mut input,
                )
                .map_err(map_files_error)?;
            Ok(to_node(name, next))
        })
    }

    fn move_conditional(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target: &str,
        target_version: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            self.check_writable_path(c, shares, target)?;
            a.writable()?;
            if cancel.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("move canceled".into()));
            }
            let src = a.version(path, version)?;
            let target_cond = a.target_condition(target, target_version)?;
            let (from, name) = a.parent(path)?;
            let (to, new_name) = a.parent(target)?;
            a.files
                .rename_checked(
                    from,
                    &name,
                    to,
                    &new_name,
                    EntryCondition::Version {
                        inode: src.inode,
                        generation: src.generation,
                        change: src.change,
                    },
                    target_cond,
                )
                .map_err(map_files_error)?;
            Ok(MoveOutcome {
                source_removed: true,
            })
        })
    }

    fn shares(&self) -> Vec<Share> {
        self.shares_cache
            .get_or_load(self.catalog.as_ref())
            .map(|(shares, _)| {
                shares
                    .iter()
                    .map(|c| Share {
                        id: c.id.clone(),
                        name: c.name.clone(),
                        host: self.public_host.clone(),
                        port: self.public_port,
                        read_only: c.read_only || self.read_only,
                        export_path: if c.slot == 0 {
                            "/".into()
                        } else {
                            format!("/{}", c.name)
                        },
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ListingDir> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let before = a.files.getattr(inode).map_err(map_files_error)?;
            let page = a
                .files
                .readdir_names(inode, after, limit)
                .map_err(map_files_error)?;
            let next_cursor = if page.eof {
                None
            } else {
                page.entries.last().map(|e| e.name.clone())
            };
            let entries = page
                .entries
                .into_iter()
                .map(|e| {
                    Ok(to_node(
                        e.name,
                        a.files.getattr(e.inode).map_err(map_files_error)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let after_attrs = a.files.getattr(inode).map_err(map_files_error)?;
            if before.change != after_attrs.change {
                return Err(Error::Conflict("directory changed while listing".into()));
            }
            Ok(ListingDir {
                version: format_version(&before),
                entries,
                next_cursor,
            })
        })
    }

    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let attrs = a.files.getattr(inode).map_err(map_files_error)?;
            Ok(to_node(path.rsplit('/').next().unwrap_or("").into(), attrs))
        })
    }

    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let attrs = a.files.getattr(inode).map_err(map_files_error)?;
            if attrs.kind != FileKind::File || format_version(&attrs) != version {
                return Err(Error::Conflict("file changed before download".into()));
            }
            a.files.open(inode).map_err(map_files_error)?;
            let res = a
                .files
                .read_stream(
                    inode,
                    Some((attrs.generation, attrs.change)),
                    0,
                    attrs.size,
                    output,
                )
                .map_err(map_files_error)
                .and_then(|copied| {
                    if copied != attrs.size {
                        Err(Error::Conflict("file changed while downloading".into()))
                    } else {
                        Ok(())
                    }
                });
            let closed = a.files.close(inode).map_err(map_files_error);
            res.and(closed)
        })
    }

    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        self.upload_typed(share, path, input, "application/octet-stream")
    }

    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let metadata = encode_upload_metadata(content_type)?;
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let (parent, name) = a.parent(path)?;
            match a.files.lookup(parent, &name) {
                Ok(_) => return Err(Error::Conflict("file already exists".into())),
                Err(FilesError::NotFound) => {}
                Err(e) => return Err(map_files_error(e)),
            }
            let attrs = a
                .files
                .replace_file(
                    parent,
                    &name,
                    EntryCondition::Missing,
                    &metadata,
                    None,
                    input,
                )
                .map_err(map_files_error)?;
            Ok(to_node(name, attrs))
        })
    }

    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let metadata = encode_upload_metadata(content_type)?;
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            let (parent, name) = a.parent(path)?;
            let next = a
                .files
                .replace_file(
                    parent,
                    &name,
                    EntryCondition::Version {
                        inode: attrs.inode,
                        generation: attrs.generation,
                        change: attrs.change,
                    },
                    &metadata,
                    None,
                    input,
                )
                .map_err(map_files_error)?;
            Ok(to_node(name, next))
        })
    }

    fn mkdir(&self, share: &str, path: &str) -> Result<()> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let (parent, name) = a.parent(path)?;
            let parent_attrs = a.files.getattr(parent).map_err(map_files_error)?;
            a.files
                .create(
                    parent,
                    &name,
                    FileKind::Directory,
                    &FileSetAttributes {
                        mode: Some(0o755),
                        uid: Some(parent_attrs.uid),
                        gid: Some(parent_attrs.gid),
                        ..Default::default()
                    },
                    None,
                )
                .map_err(map_files_error)?;
            Ok(())
        })
    }

    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            let (parent, name) = a.parent(path)?;
            a.files
                .remove_checked(
                    parent,
                    &name,
                    EntryCondition::Version {
                        inode: attrs.inode,
                        generation: attrs.generation,
                        change: attrs.change,
                    },
                )
                .map_err(map_files_error)
        })
    }

    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        if share != target_share {
            return Err(Error::InvalidArgument(
                "cross-share WebDAV copy is unsupported",
            ));
        }
        self.copy_conditional(share, path, version, target, None, cancel)
    }

    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        if share != target_share {
            return Err(Error::InvalidArgument(
                "cross-share WebDAV move is unsupported",
            ));
        }
        self.move_conditional(share, path, version, target, None, cancel)
    }
}

#[cfg(test)]
mod tests {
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
    }
    impl CountingFiles {
        fn new(dataset: u64, root: u64) -> Arc<Self> {
            Arc::new(Self {
                dataset,
                root,
                exports: 0.into(),
                mkdirs: 0.into(),
            })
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
            let t = FileTime::default();
            (inode == self.root)
                .then_some(FileAttributes {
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
                })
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
        stubs! {
            fn commit(u64, u64, u32) -> FilesResult<()> = Ok(());
            fn read(u64, u64, &mut [u8]) -> FilesResult<usize> = Ok(0);
            fn read_version(u64, u64, u64, u64, &mut [u8]) -> FilesResult<usize> = Ok(0);
            fn write(u64, u64, &[u8]) -> FilesResult<usize> = Ok(0);
            fn write_checked(u64, u64, u64, u64, &[u8]) -> FilesResult<usize> = Ok(0);
            fn replace_file(u64, &str, EntryCondition, &[u8], Option<&[FileProperty]>, &mut dyn Read) -> FilesResult<FileAttributes> = Err(FilesError::NotFound);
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
        st.shares_cache.set_ttl(Duration::ZERO);
        assert_eq!(st.shares().len(), 2);
        st.shares_cache.set_ttl(SHARE_CACHE_TTL);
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
}
