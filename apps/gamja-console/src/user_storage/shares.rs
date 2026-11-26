use auth::user::storage::{Node, Reader, validate_path};
use contracts::{
    containers::{Container, Directory as ContainerDirectory, Kind as ContainerKind},
    files::{FileAttributes, FileKind, FilesError, FilesPort},
};
use model::{DatasetId, Error, Result};
use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub type FilesPortFactory = dyn Fn(DatasetId) -> Arc<dyn FilesPort> + Send + Sync;

pub struct RemoteFileShareStorage {
    pub(super) catalog: Arc<dyn ContainerDirectory>,
    pub(super) open_files: Arc<FilesPortFactory>,
    pub(super) public_host: String,
    pub(super) public_port: u16,
}

impl RemoteFileShareStorage {
    pub fn new(
        catalog: Arc<dyn ContainerDirectory>,
        open_files: Arc<FilesPortFactory>,
        public_host: String,
        public_port: u16,
    ) -> Self {
        Self {
            catalog,
            open_files,
            public_host,
            public_port,
        }
    }

    pub(super) fn lookup_share(&self, share: &str) -> Result<(Container, Vec<Container>)> {
        let shares = self.catalog.containers(ContainerKind::Share)?;
        let found = shares
            .iter()
            .find(|c| c.id == share || c.name == share)
            .cloned()
            .ok_or(Error::NotFound)?;
        Ok((found, shares))
    }

    pub(super) fn with_share<T>(
        &self,
        share: &str,
        run: impl FnOnce(&SingleShareAdapter, &Container, &[Container]) -> Result<T>,
    ) -> Result<T> {
        let (container, _) = self.lookup_share(share)?;
        let _lease = self.catalog.enter(DatasetId(container.dataset))?;
        let (current, shares) = self.lookup_share(share)?;
        if current.dataset != container.dataset {
            return Err(Error::Conflict("share changed during admission".into()));
        }
        let files = (self.open_files)(DatasetId(current.dataset));
        let info = files.export_info().map_err(map_files_error)?;
        let adapter = SingleShareAdapter {
            files,
            root: info.root,
            read_only: current.read_only,
        };
        run(&adapter, &current, &shares)
    }

    pub(super) fn check_writable_path(
        &self,
        current: &Container,
        all_shares: &[Container],
        path: &str,
    ) -> Result<()> {
        if current.read_only {
            return Err(Error::Unauthorized);
        }
        if current.slot == 0 {
            let first = path.split('/').next().unwrap_or("");
            if !first.is_empty() && all_shares.iter().any(|s| s.slot != 0 && s.name == first) {
                return Err(Error::Conflict("path is an NFS share mountpoint".into()));
            }
        }
        Ok(())
    }
}

pub(super) struct SingleShareAdapter {
    pub(super) files: Arc<dyn FilesPort>,
    pub(super) root: u64,
    pub(super) read_only: bool,
}

impl SingleShareAdapter {
    pub(super) fn writable(&self) -> Result<()> {
        if self.read_only {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    pub(super) fn resolve(&self, path: &str) -> Result<u64> {
        validate_path(path)?;
        let mut inode = self.root;
        if !path.is_empty() {
            for name in path.split('/') {
                if self.files.getattr(inode).map_err(map_files_error)?.kind != FileKind::Directory {
                    return Err(Error::InvalidArgument("symlinks are not traversed"));
                }
                inode = self.files.lookup(inode, name).map_err(map_files_error)?;
            }
        }
        Ok(inode)
    }

    pub(super) fn parent(&self, path: &str) -> Result<(u64, String)> {
        validate_path(path)?;
        if path.is_empty() {
            return Err(Error::InvalidArgument("root cannot be replaced"));
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        Ok((self.resolve(parent)?, name.to_owned()))
    }

    pub(super) fn version(&self, path: &str, expected: &str) -> Result<FileAttributes> {
        let inode = self.resolve(path)?;
        let attrs = self.files.getattr(inode).map_err(map_files_error)?;
        if format_file_version(&attrs) != expected {
            return Err(Error::Conflict("file changed".into()));
        }
        Ok(attrs)
    }
}

pub(super) struct RemoteFileVersionReader<'a> {
    pub(super) cancel: &'a AtomicBool,
    pub(super) files: &'a dyn FilesPort,
    pub(super) attributes: FileAttributes,
    pub(super) offset: u64,
}

impl Read for RemoteFileVersionReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "copy canceled",
            ));
        }
        let n = self
            .files
            .read_version(
                self.attributes.inode,
                self.attributes.generation,
                self.attributes.change,
                self.offset,
                out,
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.offset += n as u64;
        Ok(n)
    }
}

pub(super) struct RemotePinnedReader {
    pub(super) files: Arc<dyn FilesPort>,
    pub(super) attributes: FileAttributes,
}

impl Reader for RemotePinnedReader {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize> {
        let a = &self.attributes;
        if offset > a.size {
            return Err(Error::InvalidArgument("range outside file"));
        }
        let count = output.len().min((a.size - offset) as usize);
        self.files
            .read_version(
                a.inode,
                a.generation,
                a.change,
                offset,
                &mut output[..count],
            )
            .map_err(map_files_error)
    }
}

impl Drop for RemotePinnedReader {
    fn drop(&mut self) {
        let _ = self.files.close(self.attributes.inode);
    }
}

pub(super) fn format_file_version(a: &FileAttributes) -> String {
    format!("{}:{}:{}", a.inode, a.generation, a.change)
}

pub(super) fn file_node(name: String, a: FileAttributes) -> Node {
    let version = format_file_version(&a);
    Node {
        name,
        kind: match a.kind {
            FileKind::File => "file",
            FileKind::Directory => "directory",
            FileKind::Symlink => "symlink",
        }
        .into(),
        size: a.size,
        modified_unix_seconds: a.mtime.seconds,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        version,
    }
}

pub(super) fn map_files_error(error: FilesError) -> Error {
    match error {
        FilesError::NotFound | FilesError::Stale => Error::NotFound,
        FilesError::Exists | FilesError::Conflict { .. } => {
            Error::Conflict("file or directory changed or already exists".into())
        }
        FilesError::Invalid { .. } | FilesError::NotDirectory | FilesError::IsDirectory => {
            Error::InvalidArgument("invalid file operation")
        }
        FilesError::Permission | FilesError::Access | FilesError::ReadOnly => Error::Unauthorized,
        FilesError::NotEmpty => Error::Conflict("directory is not empty".into()),
        FilesError::NoSpace | FilesError::Resource { .. } => {
            Error::ResourceExhausted(error.to_string())
        }
        FilesError::Io { message } => Error::Io(std::io::Error::other(message)),
    }
}
