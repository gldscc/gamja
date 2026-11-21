mod diagnostics;

use blob::BlobStore;
use filesystem::{FileSystem, model as fs};
use metadata::MetadataStore;
use std::sync::Arc;

pub type PersistentFiles = FileSystem<MetadataStore, BlobStore>;
type PrepareRead<M, B> = fn(&FileSystem<M, B>, u64) -> fs::Result<filesystem::PinnedFile>;
type JournalWrite<M, B> =
    fn(&FileSystem<M, B>, u64, u64, u64, u64, &[u8]) -> fs::Result<Option<usize>>;
type JournalGroupWrite<M, B> = fn(
    &FileSystem<M, B>,
    u64,
    &[(u64, &[u8])],
    &mut dyn FnMut(&fs::Attributes) -> fs::Result<()>,
) -> fs::Result<Option<Vec<usize>>>;
type CrossInodeJournalWrite<M, B> =
    fn(
        &FileSystem<M, B>,
        &[(u64, u64, &[u8])],
        &mut dyn FnMut(&fs::Attributes) -> fs::Result<()>,
    ) -> Result<Option<Vec<usize>>, filesystem::PreparedGroupError>;

pub struct Export<M = MetadataStore, B = BlobStore> {
    inner: Arc<FileSystem<M, B>>,
    id: [u8; 16],
    prepare: Option<PrepareRead<M, B>>,
    journal_write: Option<JournalWrite<M, B>>,
    journal_group_write: Option<JournalGroupWrite<M, B>>,
    cross_inode_journal_write: Option<CrossInodeJournalWrite<M, B>>,
}

impl<M: contracts::NamespacePort, B: contracts::BlobPort> Export<M, B> {
    pub fn new(inner: Arc<FileSystem<M, B>>) -> fs::Result<Self> {
        let id = inner.export_id()?;
        Ok(Self {
            inner,
            id,
            prepare: None,
            journal_write: None,
            journal_group_write: None,
            cross_inode_journal_write: None,
        })
    }

    fn prepared(
        &self,
        result: fs::Result<Option<filesystem::PreparedBatch>>,
    ) -> Option<nfs::Result<Box<dyn nfs::PreparedWriteBatch>>>
    where
        M: Send + Sync + 'static,
        B: Send + Sync + 'static,
    {
        result
            .map(|plan| {
                plan.map(|prepared| {
                    Box::new(Prepared {
                        files: self.inner.clone(),
                        prepared,
                    }) as Box<dyn nfs::PreparedWriteBatch>
                })
            })
            .map_err(|error| io_error("prepare_write_batch", error))
            .transpose()
    }
}

impl Export<MetadataStore, pool::blob::NativeBlob> {
    pub fn native(inner: Arc<pool::Files>) -> fs::Result<Self> {
        let mut export = Self::new(inner)?;
        export.prepare = Some(FileSystem::pin_file);
        export.journal_write = Some(FileSystem::write_journal_checked);
        export.journal_group_write = Some(|files, inode, writes, check| {
            files.write_journal_group_checked(inode, writes, check)
        });
        export.cross_inode_journal_write = Some(|files, writes, check| {
            files.write_journal_group_across_inodes_checked(writes, check)
        });
        Ok(export)
    }
}

struct Prepared<M: contracts::NamespacePort, B: contracts::BlobPort> {
    files: Arc<FileSystem<M, B>>,
    prepared: filesystem::PreparedBatch,
}
impl<
    M: contracts::NamespacePort + Send + Sync + 'static,
    B: contracts::BlobPort + Send + Sync + 'static,
> nfs::PreparedWriteBatch for Prepared<M, B>
{
    fn publish(
        self: Box<Self>,
        check: &dyn Fn(&nfs::Attributes) -> nfs::Result<()>,
    ) -> nfs::Result<Vec<usize>> {
        self.publish_group(check).map_err(|failure| match failure {
            nfs::filesystem::WriteGroupError::Rejected { error, .. }
            | nfs::filesystem::WriteGroupError::Failed(error) => error,
        })
    }
    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&nfs::Attributes) -> nfs::Result<()>,
    ) -> nfs::filesystem::WriteGroupResult {
        let mut denied = None;
        self.files
            .publish_prepared_group_checked(self.prepared, |_, attrs| {
                check_write_attributes(attrs, check, &mut denied)
            })
            .map_err(|failure| group_error("publish_prepared", failure, denied))
    }
}

fn group_error(
    operation: &'static str,
    failure: filesystem::PreparedGroupError,
    denied: Option<nfs::NfsError>,
) -> nfs::filesystem::WriteGroupError {
    use filesystem::PreparedGroupError;
    use nfs::filesystem::WriteGroupError;
    match failure {
        PreparedGroupError::Rejected { inode, error } => WriteGroupError::Rejected {
            inode,
            error: denied.unwrap_or_else(|| io_error(operation, error)),
        },
        PreparedGroupError::Failed(error) => WriteGroupError::Failed(io_error(operation, error)),
    }
}

fn check_write_attributes(
    attrs: &fs::Attributes,
    check: &dyn Fn(&nfs::Attributes) -> nfs::Result<()>,
    denied: &mut Option<nfs::NfsError>,
) -> fs::Result<()> {
    check(&attributes(attrs.clone())).map_err(|error| {
        *denied = Some(error);
        fs::Error::Permission
    })
}

fn error(e: fs::Error) -> nfs::NfsError {
    use nfs::wire::*;
    nfs::NfsError(match e {
        fs::Error::NotFound => NOENT,
        fs::Error::Exists => EXIST,
        fs::Error::NotDirectory => NOTDIR,
        fs::Error::IsDirectory => ISDIR,
        fs::Error::NotEmpty => NOTEMPTY,
        fs::Error::Invalid => INVAL,
        fs::Error::Stale => STALE,
        fs::Error::Permission => PERM,
        fs::Error::Resource => RESOURCE,
        fs::Error::Conflict => DELAY,
        fs::Error::Storage(model::Error::ResourceExhausted(_)) => DELAY,
        fs::Error::Storage(model::Error::Io(e)) if e.kind() == std::io::ErrorKind::StorageFull => {
            NOSPC
        }
        fs::Error::Storage(model::Error::Io(e))
            if e.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            ACCESS
        }
        fs::Error::Storage(_) => IO,
    })
}

fn io_error(operation: &'static str, error_value: fs::Error) -> nfs::NfsError {
    diagnostics::report(operation, &error_value);
    error(error_value)
}

fn time(t: fs::Time) -> nfs::Time {
    nfs::Time {
        seconds: t.seconds,
        nanos: t.nanos,
    }
}
fn attributes(a: fs::Attributes) -> nfs::Attributes {
    nfs::Attributes {
        inode: a.inode,
        generation: a.generation,
        kind: match a.kind {
            fs::Kind::File => nfs::Kind::File,
            fs::Kind::Directory => nfs::Kind::Directory,
            fs::Kind::Symlink => nfs::Kind::Symlink,
        },
        size: a.size,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        nlink: a.nlink,
        change: a.change,
        atime: time(a.atime),
        mtime: time(a.mtime),
        ctime: time(a.ctime),
        exclusive_verifier: a.exclusive_verifier,
    }
}
fn settings(a: &nfs::SetAttributes) -> fs::SetAttributes {
    fs::SetAttributes {
        size: a.size,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        atime: a.atime.map(|t| fs::Time {
            seconds: t.seconds,
            nanos: t.nanos,
        }),
        mtime: a.mtime.map(|t| fs::Time {
            seconds: t.seconds,
            nanos: t.nanos,
        }),
        atime_now: a.atime_now,
        mtime_now: a.mtime_now,
        symlink_target: a.symlink_target.clone(),
    }
}

impl<
    M: contracts::NamespacePort + Send + Sync + 'static,
    B: contracts::BlobPort + Send + Sync + 'static,
> nfs::FileSystem for Export<M, B>
{
    fn export_id(&self) -> [u8; 16] {
        self.id
    }
    fn root(&self) -> u64 {
        self.inner.root()
    }
    fn getattr(&self, i: u64) -> nfs::Result<nfs::Attributes> {
        self.inner
            .getattr(i)
            .map(attributes)
            .map_err(|e| io_error("getattr", e))
    }
    fn lookup(&self, p: u64, n: &str) -> nfs::Result<u64> {
        self.inner.lookup(p, n).map_err(error)
    }
    fn parent(&self, i: u64) -> nfs::Result<u64> {
        self.inner.parent(i).map_err(error)
    }
    fn readdir(&self, i: u64, c: u64, l: usize) -> nfs::Result<nfs::DirectoryPage> {
        self.inner
            .readdir(i, c, l.min(128))
            .map(|p| nfs::DirectoryPage {
                entries: p
                    .entries
                    .into_iter()
                    .map(|e| nfs::DirectoryEntry {
                        cookie: e.cookie,
                        name: e.name,
                        inode: e.inode,
                    })
                    .collect(),
                eof: p.eof,
            })
            .map_err(error)
    }
    fn create(
        &self,
        p: u64,
        n: &str,
        k: nfs::Kind,
        a: &nfs::SetAttributes,
        v: Option<[u8; 8]>,
    ) -> nfs::Result<u64> {
        self.inner
            .create_node(
                p,
                n,
                match k {
                    nfs::Kind::File => fs::Kind::File,
                    nfs::Kind::Directory => fs::Kind::Directory,
                    nfs::Kind::Symlink => fs::Kind::Symlink,
                },
                &settings(a),
                v,
            )
            .map_err(error)
    }
    fn remove(&self, p: u64, n: &str) -> nfs::Result<()> {
        self.inner.remove(p, n).map_err(error)
    }
    fn rename(&self, p: u64, n: &str, q: u64, m: &str) -> nfs::Result<()> {
        self.inner.rename(p, n, q, m).map_err(error)
    }
    fn read(&self, i: u64, o: u64, b: &mut [u8]) -> nfs::Result<usize> {
        self.inner.read(i, o, b).map_err(|e| io_error("read", e))
    }
    fn prepare_read(&self, inode: u64) -> Option<nfs::Result<nfs::filesystem::ReadPreparation>> {
        Some(
            (self.prepare?)(&self.inner, inode)
                .map(|(attrs, body)| nfs::filesystem::ReadPreparation {
                    attributes: attributes(attrs),
                    body,
                })
                .map_err(|e| io_error("prepare_read", e)),
        )
    }
    fn write(&self, i: u64, o: u64, b: &[u8]) -> nfs::Result<usize> {
        self.inner.write(i, o, b).map_err(|e| io_error("write", e))
    }
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> nfs::Result<usize> {
        if let Some(write) = self.journal_write
            && let Some(written) = write(&self.inner, inode, generation, change, offset, input)
                .map_err(|e| io_error("write_journal", e))?
        {
            return Ok(written);
        }
        self.write(inode, offset, input)
    }
    fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Option<nfs::Result<[usize; 2]>> {
        self.inner
            .write_pair(inode, first_offset, first, second_offset, second)
            .map_err(|e| io_error("write_pair", e))
            .transpose()
    }
    fn write_batch_limit(&self, _: u64) -> Option<nfs::Result<usize>> {
        self.inner.max_write_group_blocks().map(Ok)
    }
    fn reserve_write_buffer(&self, _: u64, bytes: usize) -> Option<nfs::Result<Box<dyn Send>>> {
        self.inner
            .reserve_write_buffer(bytes)
            .map_err(|e| io_error("reserve_write_buffer", e))
            .transpose()
    }
    fn wait_for_single_write_capacity(&self, _: u64, wait: std::time::Duration) {
        if self.journal_write.is_some() {
            let _ = self.inner.wait_for_journal_capacity(1, wait);
        }
    }
    fn reserve_group_write_buffer(
        &self,
        inode: u64,
        bytes: usize,
        wait: std::time::Duration,
    ) -> Option<nfs::Result<Box<dyn Send>>> {
        let reservation = self.reserve_write_buffer(inode, bytes)?;
        if reservation.is_ok() && !wait.is_zero() {
            // Capacity can change before dispatch. Authorization and the write
            // still proceed through the normal protocol path.
            let _ = self.inner.wait_for_journal_capacity(2, wait);
        }
        Some(reservation)
    }
    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<nfs::Result<Vec<usize>>> {
        self.inner
            .write_batch(inode, writes)
            .map_err(|e| io_error("write_batch", e))
            .transpose()
    }
    fn write_journal_group_checked(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
        check: &dyn Fn(&nfs::Attributes) -> nfs::Result<()>,
    ) -> Option<nfs::Result<Vec<usize>>> {
        let write = self.journal_group_write?;
        let mut denied = None;
        write(&self.inner, inode, writes, &mut |attrs| {
            check_write_attributes(attrs, check, &mut denied)
        })
        .map_err(|error| denied.unwrap_or_else(|| io_error("write_journal_group", error)))
        .transpose()
    }
    fn write_journal_group_across_inodes_checked(
        &self,
        writes: &[(u64, u64, &[u8])],
        check: &dyn Fn(&nfs::Attributes) -> nfs::Result<()>,
    ) -> Option<nfs::filesystem::WriteGroupResult> {
        let write = self.cross_inode_journal_write?;
        let mut denied = None;
        write(&self.inner, writes, &mut |attrs| {
            check_write_attributes(attrs, check, &mut denied)
        })
        .map_err(|failure| group_error("write_journal_group", failure, denied))
        .transpose()
    }
    fn prepare_write_batch(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
    ) -> Option<nfs::Result<Box<dyn nfs::PreparedWriteBatch>>> {
        self.prepared(self.inner.prepare_batch(inode, writes))
    }
    fn can_group_writes(&self, _: u64, _: u64) -> bool {
        self.inner.max_write_group_blocks().is_some()
    }
    fn prepare_write_group(
        &self,
        writes: &[(u64, u64, &[u8])],
    ) -> Option<nfs::Result<Box<dyn nfs::PreparedWriteBatch>>> {
        self.prepared(self.inner.prepare_write_group(writes))
    }
    fn setattr(&self, i: u64, a: &nfs::SetAttributes) -> nfs::Result<()> {
        self.inner.setattr(i, &settings(a)).map_err(error)
    }
    fn commit(&self, i: u64, o: u64, c: u32) -> nfs::Result<()> {
        self.inner.commit(i, o, c).map_err(error)
    }
    fn readlink(&self, i: u64) -> nfs::Result<String> {
        self.inner.readlink(i).map_err(error)
    }
    fn link(&self, i: u64, p: u64, n: &str) -> nfs::Result<()> {
        self.inner.link(i, p, n).map_err(error)
    }
    fn open(&self, i: u64) -> nfs::Result<()> {
        self.inner.open_inode(i).map_err(error)
    }
    fn close(&self, i: u64) -> nfs::Result<()> {
        self.inner.close_inode(i).map_err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transient_admission_is_not_reported_as_disk_full() {
        assert_eq!(
            error(fs::Error::Storage(model::Error::ResourceExhausted(
                "busy".into()
            )))
            .0,
            nfs::wire::DELAY
        );
        assert_eq!(
            error(fs::Error::Storage(model::Error::Io(std::io::Error::from(
                std::io::ErrorKind::StorageFull
            ))))
            .0,
            nfs::wire::NOSPC
        );
    }
}

#[cfg(test)]
mod prepared_tests {
    use super::*;
    use contracts::ObjectService;

    #[test]
    fn journal_write_decline_falls_back_and_ambiguous_failure_does_not() {
        let directory = tempfile::tempdir().unwrap();
        let pool = pool::Pool::create_image(
            directory.path().join("nfs-write.img"),
            128 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let files = pool.filesystem(model::DatasetId(9), true).unwrap();
        let inode = files
            .create_node(
                files.root(),
                "file",
                fs::Kind::File,
                &fs::SetAttributes::default(),
                None,
            )
            .unwrap();
        let mut export = Export::native(files.clone()).unwrap();
        export.journal_write = Some(|files, inode, generation, change, offset, input| {
            let current = files.getattr(inode)?;
            assert_eq!(
                (generation, change, offset),
                (current.generation, current.change, 0)
            );
            if input == b"old" {
                return Ok(None);
            }
            Err(model::Error::OutcomeUnknown("test journal proof".into()).into())
        });

        let write = |input: &[u8]| {
            let current = files.getattr(inode).unwrap();
            nfs::FileSystem::write_checked(
                &export,
                inode,
                current.generation,
                current.change,
                0,
                input,
            )
        };
        assert_eq!(write(b"old").unwrap(), 3);
        let before = files.getattr(inode).unwrap();
        assert_eq!(write(b"new").unwrap_err().0, nfs::wire::IO);
        assert_eq!(files.getattr(inode).unwrap(), before);
        let mut bytes = [0; 3];
        assert_eq!(files.read(inode, 0, &mut bytes).unwrap(), 3);
        assert_eq!(&bytes, b"old");
    }

    #[test]
    fn native_nfs_base_and_overlay_pins_survive_unlink_and_close() {
        let directory = tempfile::tempdir().unwrap();
        let pool = pool::Pool::create_image(
            directory.path().join("nfs-base-pin.img"),
            256 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let dataset = model::DatasetId(9);
        let files = pool.filesystem(dataset, true).unwrap();
        let objects = objects::FileObjects::new(files.clone()).unwrap();
        let mut input = b"immutable body".as_slice();
        objects
            .put_object(
                dataset,
                "base",
                &mut input,
                model::ObjectCondition::Any,
                &[],
            )
            .unwrap();
        let inode = files.lookup(1, "base").unwrap();
        let export = Export::native(files.clone()).unwrap();
        let pinned = nfs::FileSystem::prepare_read(&export, inode)
            .unwrap()
            .unwrap();
        assert_eq!(pinned.attributes.size, 14);
        let body = pinned.body.expect("whole base is eligible");
        assert_eq!(pool.raw_store().activity().read_views, 1);

        files.open_inode(inode).unwrap();
        files.write(inode, 0, b"updated").unwrap();
        let overlay = nfs::FileSystem::prepare_read(&export, inode)
            .unwrap()
            .unwrap();
        assert_ne!(overlay.attributes.change, pinned.attributes.change);
        let overlay = overlay.body.expect("overlay is eligible");
        assert_eq!(pool.raw_store().activity().read_views, 2);
        files.remove(1, "base").unwrap();
        files.close_inode(inode).unwrap();
        assert!(files.getattr(inode).is_err());

        let mut bytes = [0; 14];
        let mut output = std::io::Cursor::new(&mut bytes[..]);
        body.copy(0, 14, &mut output).unwrap();
        assert_eq!(&bytes, b"immutable body");
        assert_eq!(pool.raw_store().activity().read_views, 1);
        let mut output = std::io::Cursor::new(&mut bytes[..]);
        overlay.copy(0, 14, &mut output).unwrap();
        assert_eq!(&bytes, b"updatedle body");
        assert_eq!(pool.raw_store().activity().read_views, 0);
    }

    #[test]
    fn native_nfs_prepared_hook_checks_authoritative_mode_and_publishes_one_root() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nfs-prepared.img");
        let pool = pool::Pool::create_image(&path, 256 << 20, volume::Limits::default()).unwrap();
        let files = pool.filesystem(model::DatasetId(9), true).unwrap();
        let inode = files
            .create_node(1, "nfs", fs::Kind::File, &Default::default(), None)
            .unwrap();
        let export = Export::new(files.clone()).unwrap();
        let a = vec![7; 65536];
        let b = vec![8; 65536];
        let writes = [(0, a.as_slice()), (65536, b.as_slice())];
        let prepared = nfs::FileSystem::prepare_write_batch(&export, inode, &writes)
            .unwrap()
            .unwrap();
        assert_eq!(pool.raw_store().activity().read_views, 1);
        files
            .setattr(
                inode,
                &fs::SetAttributes {
                    mode: Some(0),
                    ..Default::default()
                },
            )
            .unwrap();
        let root = pool.raw_store().generation().unwrap();
        assert_eq!(
            prepared
                .publish(&|attrs| if attrs.mode & 0o200 == 0 {
                    Err(nfs::NfsError(nfs::wire::ACCESS))
                } else {
                    Ok(())
                })
                .unwrap_err(),
            nfs::NfsError(nfs::wire::ACCESS)
        );
        assert_eq!(pool.raw_store().generation().unwrap(), root);
        assert_eq!(pool.raw_store().activity().read_views, 0);
        files
            .setattr(
                inode,
                &fs::SetAttributes {
                    mode: Some(0o600),
                    ..Default::default()
                },
            )
            .unwrap();
        let prepared = nfs::FileSystem::prepare_write_batch(&export, inode, &writes)
            .unwrap()
            .unwrap();
        let root = pool.raw_store().generation().unwrap();
        assert_eq!(prepared.publish(&|_| Ok(())).unwrap(), vec![65536; 2]);
        assert_eq!(pool.raw_store().generation().unwrap(), root + 1);
        let mut bytes = vec![0; 131072];
        assert_eq!(files.read(inode, 0, &mut bytes).unwrap(), bytes.len());
        assert_eq!(&bytes[..65536], a);
        assert_eq!(&bytes[65536..], b);
        assert_eq!(pool.raw_store().activity().read_views, 0);
    }
}
