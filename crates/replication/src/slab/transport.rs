//! Pluggable shard transport (`SlabShardTransport`) and `O_APPEND` local-disk implementation.
#![forbid(unsafe_code)]

use contracts::{replication::ReplicaId, slab::SlabId};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

/// Transport abstraction for appending and `1-hop` range-reading slab shards.
///
/// Implemented by [`LocalSlabTransport`] for sequential `O_APPEND` disk files and
/// adaptable to `transport::DirectPeerPool` in cluster gateways.
pub trait SlabShardTransport: Send + Sync {
    /// Ensure a slab shard file exists with its `SlabSegmentHeader` written once at offset `0`.
    fn ensure_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        header: &[u8],
    ) -> Result<()>;

    /// Append one `4 KiB`-aligned shard stripe via sequential `O_APPEND`, returning the
    /// exact byte offset in the shard file where the appended stripe begins.
    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        data: &[u8],
    ) -> Result<u64>;

    /// Direct `1-hop` exact byte-range read from `(replica, slab_id, shard_index)`.
    fn read_shard_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>>;

    /// Delete a retired slab shard file (idempotent).
    fn delete_slab_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8)
    -> Result<()>;
}

/// Real filesystem `O_APPEND` slab shard store rooted at `root/<replica>/<slab>-<shard>.slab`.
pub struct LocalSlabTransport {
    root: PathBuf,
    initialized: Mutex<HashSet<(ReplicaId, SlabId, u8)>>,
    append_lock: Mutex<()>,
}

impl LocalSlabTransport {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root_path = root.as_ref().to_path_buf();
        model::fs::private_dir(&root_path)?;
        Ok(Self {
            root: root_path,
            initialized: Mutex::new(HashSet::new()),
            append_lock: Mutex::new(()),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn shard_path(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> PathBuf {
        self.root
            .join(replica.to_hex())
            .join(format!("slab-{:016x}-{shard_index:02x}.slab", slab_id.0))
    }
}

impl SlabShardTransport for LocalSlabTransport {
    fn ensure_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        header: &[u8],
    ) -> Result<()> {
        let key = (replica, slab_id, shard_index);
        if self.initialized.lock().contains(&key) {
            return Ok(());
        }
        let path = self.shard_path(replica, slab_id, shard_index);
        if let Some(parent) = path.parent() {
            model::fs::private_dir(parent)?;
        }
        let _guard = self.append_lock.lock();
        if !path.exists() {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?;
            file.write_all(header)?;
            file.flush()?;
        }
        self.initialized.lock().insert(key);
        Ok(())
    }

    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        data: &[u8],
    ) -> Result<u64> {
        let path = self.shard_path(replica, slab_id, shard_index);
        let _guard = self.append_lock.lock();
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        let offset = file.metadata()?.len();
        file.write_all(data)?;
        file.flush()?;
        Ok(offset)
    }

    fn read_shard_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let path = self.shard_path(replica, slab_id, shard_index);
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
            Err(err) => return Err(Error::Io(err)),
        };
        let file_len = file.metadata()?.len();
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| Error::InvalidArgument("slab shard read offset overflow".into()))?;
        if end > file_len {
            return Err(Error::Corruption(
                "slab shard read range exceeds file length".into(),
            ));
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut out = vec![0u8; len];
        file.read_exact(&mut out)?;
        Ok(out)
    }

    fn delete_slab_shard(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<()> {
        let path = self.shard_path(replica, slab_id, shard_index);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::Io(err)),
        }
    }
}
