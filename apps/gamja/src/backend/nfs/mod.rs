use blob::BlobStore;
use filesystem::{FileSystem, model as fs};
use metadata::MetadataStore;
use std::sync::Arc;

pub type PersistentFiles = FileSystem<MetadataStore, BlobStore>;
pub struct Export<M = MetadataStore, B = BlobStore> {
    inner: Arc<FileSystem<M, B>>,
    id: [u8; 16],
}

impl<M: contracts::NamespacePort, B: contracts::BlobPort> Export<M, B> {
    pub fn new(inner: Arc<FileSystem<M, B>>) -> fs::Result<Self> {
        let id = inner.export_id()?;
        Ok(Self { inner, id })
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
        let mut denied = None;
        self.files
            .publish_prepared_checked(self.prepared, |attrs| {
                match check(&attributes(attrs.clone())) {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        denied = Some(e);
                        Err(fs::Error::Permission)
                    }
                }
            })
            .map_err(|e| denied.unwrap_or_else(|| error(e)))
    }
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
        self.inner.getattr(i).map(attributes).map_err(error)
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
        self.inner.read(i, o, b).map_err(error)
    }
    fn write(&self, i: u64, o: u64, b: &[u8]) -> nfs::Result<usize> {
        self.inner.write(i, o, b).map_err(error)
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
            .map_err(error)
            .transpose()
    }
    fn write_batch_limit(&self, _: u64) -> Option<nfs::Result<usize>> {
        self.inner.max_atomic_write_blocks().map(Ok)
    }
    fn reserve_write_buffer(&self, _: u64, bytes: usize) -> Option<nfs::Result<Box<dyn Send>>> {
        self.inner
            .reserve_write_buffer(bytes)
            .map_err(error)
            .transpose()
    }
    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<nfs::Result<Vec<usize>>> {
        self.inner
            .write_batch(inode, writes)
            .map_err(error)
            .transpose()
    }
    fn prepare_write_batch(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
    ) -> Option<nfs::Result<Box<dyn nfs::PreparedWriteBatch>>> {
        self.inner
            .prepare_batch(inode, writes)
            .map(|result| {
                result.map(|prepared| {
                    Box::new(Prepared {
                        files: self.inner.clone(),
                        prepared,
                    }) as Box<dyn nfs::PreparedWriteBatch>
                })
            })
            .map_err(error)
            .transpose()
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
