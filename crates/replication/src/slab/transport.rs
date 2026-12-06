//! Pluggable shard transport (`SlabShardTransport`) and bounded FD-cached `pread` local store.
#![forbid(unsafe_code)]

use contracts::{replication::ReplicaId, slab::SlabId};
use model::{Error, Result, cache::ShardedCache};
use parking_lot::Mutex;
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const DEFAULT_SHARD_FD_CACHE: usize = 256;

/// Transport abstraction for appending and `1-hop` range-reading slab shards.
///
/// Implemented by [`LocalSlabTransport`] for `pread`/offset-locked disk files and
/// adaptable to `transport::DirectPeerPool` in cluster gateways.
pub trait SlabShardTransport: Send + Sync {
    /// Atomically initialize `SlabSegmentHeader` on first write (when file len == 0) and
    /// append one `4 KiB`-aligned shard stripe, returning the byte offset where `data` begins.
    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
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

    /// Fast health hint so readers can bypass known-unhealthy peers without waiting for timeout.
    fn is_replica_healthy(&self, replica: ReplicaId) -> bool {
        let _ = replica;
        true
    }
}

struct ShardFile {
    file: File,
    append_lock: Mutex<()>,
    len: AtomicU64,
}

/// Real filesystem slab shard store rooted at `root/<replica>/slab-<id>-<shard>.slab`
/// using a bounded FD cache, per-shard append locking + `sync_data()`, and lock-free `pread`.
pub struct LocalSlabTransport {
    root: PathBuf,
    files: ShardedCache<(ReplicaId, SlabId, u8), Arc<ShardFile>>,
}

impl LocalSlabTransport {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root_path = root.as_ref().to_path_buf();
        model::fs::private_dir(&root_path)?;
        Ok(Self {
            root: root_path,
            files: ShardedCache::new(DEFAULT_SHARD_FD_CACHE),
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

    fn open_or_create_rw(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<Arc<ShardFile>> {
        let key = (replica, slab_id, shard_index);
        if let Some(cached) = self.files.get(&key) {
            return Ok(cached);
        }
        self.files.get_or_try_insert_with(&key, || {
            let path = self.shard_path(replica, slab_id, shard_index);
            if let Some(parent) = path.parent() {
                model::fs::private_dir(parent)?;
            }
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)?;
            let len = file.metadata()?.len();
            Ok(Arc::new(ShardFile {
                file,
                append_lock: Mutex::new(()),
                len: AtomicU64::new(len),
            }))
        })
    }

    fn open_existing(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<Arc<ShardFile>> {
        let key = (replica, slab_id, shard_index);
        if let Some(cached) = self.files.get(&key) {
            return Ok(cached);
        }
        self.files.get_or_try_insert_with(&key, || {
            let path = self.shard_path(replica, slab_id, shard_index);
            let file = match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(Error::NotFound);
                }
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    File::open(&path).map_err(Error::Io)?
                }
                Err(err) => return Err(Error::Io(err)),
            };
            let len = file.metadata()?.len();
            Ok(Arc::new(ShardFile {
                file,
                append_lock: Mutex::new(()),
                len: AtomicU64::new(len),
            }))
        })
    }
}

impl SlabShardTransport for LocalSlabTransport {
    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let shard = self.open_or_create_rw(replica, slab_id, shard_index)?;
        let _guard = shard.append_lock.lock();
        let mut cur_len = shard.len.load(Ordering::Acquire);
        if cur_len == 0 && !segment_header.is_empty() {
            if let Err(err) = shard.file.write_all_at(segment_header, 0) {
                self.files.remove(&(replica, slab_id, shard_index));
                return Err(Error::Io(err));
            }
            cur_len = segment_header.len() as u64;
        }
        if let Err(err) = shard.file.write_all_at(data, cur_len) {
            self.files.remove(&(replica, slab_id, shard_index));
            return Err(Error::Io(err));
        }
        if let Err(err) = shard.file.sync_data() {
            self.files.remove(&(replica, slab_id, shard_index));
            return Err(Error::Io(err));
        }
        let next_len = cur_len.saturating_add(data.len() as u64);
        shard.len.store(next_len, Ordering::Release);
        Ok(cur_len)
    }

    fn read_shard_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let shard = self.open_existing(replica, slab_id, shard_index)?;
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| Error::InvalidArgument("slab shard read offset overflow".into()))?;
        let mut file_len = shard.len.load(Ordering::Acquire);
        if end > file_len {
            file_len = shard.file.metadata()?.len();
            shard.len.store(file_len, Ordering::Release);
            if end > file_len {
                return Err(Error::Corruption(
                    "slab shard read range exceeds file length".into(),
                ));
            }
        }
        let mut out = vec![0u8; len];
        shard.file.read_exact_at(&mut out, offset)?;
        Ok(out)
    }

    fn delete_slab_shard(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<()> {
        self.files.remove(&(replica, slab_id, shard_index));
        let path = self.shard_path(replica, slab_id, shard_index);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::Io(err)),
        }
    }
}
