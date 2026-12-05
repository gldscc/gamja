use super::{Access, EXPORT_ROOT, InodeAddress, MountRouter, RoutedFileSystem};
use crate::{
    filesystem::FileSystem,
    wire::{BAD_COOKIE, NOENT, NfsError, ROFS, Result, STALE, component},
};
use contracts::files::{DirEntry, DirPage, FileAttributes, FileKind, FileTime};
use contracts::routing::{OwnerMap, ShardId};
use model::Error;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const MAX_MOUNTS: usize = 128;

/// A named, independently owned filesystem. Owners must enforce the local inode
/// limit when allocating and publish a distinct, durable export identity.
pub struct Mount {
    name: String,
    owner: Arc<dyn FileSystem>,
    read_only: bool,
}

impl Mount {
    pub fn new(name: String, owner: Arc<dyn FileSystem>, read_only: bool) -> Self {
        Self {
            name,
            owner,
            read_only,
        }
    }
}

struct Binding {
    owner: Arc<dyn FileSystem>,
    read_only: bool,
}

struct RootEntry {
    name: Arc<str>,
    inode: u64,
    cookie: u64,
}

pub struct MountTable {
    id: [u8; 16],
    owners: OwnerMap<Binding>,
    names: BTreeMap<Arc<str>, u64>,
    root: Vec<RootEntry>,
}

/// One NFS export that joins independent filesystems at stable mount points.
///
/// The snapshot is immutable. A deployment must fence a retired owner before
/// serving its data from another endpoint, and must never reuse its shard ID
/// for a different filesystem identity.
pub type MountedOwners = RoutedFileSystem<MountTable>;

impl MountedOwners {
    pub fn new(
        export_id: [u8; 16],
        epoch: u64,
        mounts: impl IntoIterator<Item = (ShardId, Mount)>,
    ) -> model::Result<Self> {
        if export_id == [0; 16] {
            return Err(Error::InvalidArgument(
                "mounted export identity must be nonzero".into(),
            ));
        }
        let mut identities = BTreeSet::from([export_id]);
        let mut names = BTreeMap::new();
        let mut bindings = Vec::new();
        let mut root = Vec::new();
        for (shard, mount) in mounts {
            if shard.0 == 0 || root.len() == MAX_MOUNTS || component(&mount.name).is_err() {
                return Err(Error::InvalidArgument(
                    "invalid NFS mount name, shard or count".into(),
                ));
            }
            let id = mount.owner.export_id();
            if id == [0; 16] || !identities.insert(id) {
                return Err(Error::InvalidArgument(
                    "NFS mount identities must be distinct".into(),
                ));
            }
            let inode = InodeAddress::encode(shard, mount.owner.root()).map_err(|_| {
                Error::InvalidArgument("NFS mount root exceeds inode layout".into())
            })?;
            let name: Arc<str> = mount.name.into();
            if names.insert(name.clone(), inode).is_some() {
                return Err(Error::InvalidArgument("duplicate NFS mount name".into()));
            }
            root.push(RootEntry {
                name,
                inode,
                cookie: u64::from(shard.0),
            });
            bindings.push((
                shard,
                Binding {
                    owner: mount.owner,
                    read_only: mount.read_only,
                },
            ));
        }
        root.sort_unstable_by_key(|entry| entry.cookie);
        Ok(Self::from_router(MountTable {
            id: export_id,
            owners: OwnerMap::new(epoch, bindings)?,
            names,
            root,
        }))
    }
}

impl MountRouter for MountTable {
    type Lease = ();

    fn export_id(&self) -> [u8; 16] {
        self.id
    }

    fn root_attributes(&self) -> Result<FileAttributes> {
        Ok(FileAttributes {
            inode: EXPORT_ROOT,
            generation: 1,
            kind: FileKind::Directory,
            size: 0,
            mode: 0o555,
            uid: 0,
            gid: 0,
            nlink: 2u32.saturating_add(u32::try_from(self.root.len()).unwrap_or(u32::MAX)),
            change: self.owners.epoch(),
            atime: FileTime::default(),
            mtime: FileTime::default(),
            ctime: FileTime::default(),
            exclusive_verifier: None,
        })
    }

    fn root_lookup(&self, name: &str) -> Result<Option<u64>> {
        Ok(self.names.get(name).copied())
    }

    fn root_readdir(&self, after: u64, limit: usize) -> Result<DirPage> {
        let start = if after == 0 {
            0
        } else {
            let index = self
                .root
                .binary_search_by_key(&after, |entry| entry.cookie)
                .map_err(|_| NfsError(BAD_COOKIE))?;
            index + 1
        };
        let entries = self.root[start..]
            .iter()
            .take(limit)
            .map(|entry| DirEntry {
                cookie: entry.cookie,
                name: entry.name.to_string(),
                inode: entry.inode,
                attrs: None,
            })
            .collect::<Vec<_>>();
        let eof = start + entries.len() == self.root.len();
        Ok(DirPage { entries, eof })
    }

    fn with_owner<T>(
        &self,
        shard: ShardId,
        access: Access,
        run: impl FnOnce(&dyn FileSystem, ()) -> Result<T>,
    ) -> Result<T> {
        if shard.0 == 0 {
            return Err(NfsError(match access {
                Access::Observe => NOENT,
                Access::Modify => ROFS,
            }));
        }
        let binding = self.owners.get(shard).ok_or(NfsError(STALE))?;
        if access == Access::Modify && binding.read_only {
            return Err(NfsError(ROFS));
        }
        run(binding.owner.as_ref(), ())
    }
}
