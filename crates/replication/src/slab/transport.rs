//! Pluggable shard transport (`SlabShardTransport`) and bounded FD-cached `pread` local store.
#![forbid(unsafe_code)]

use super::format::{
    SlabDescribePayload, SlabSegmentHeader, SlabShardStripeFrame, SlabShardStripeLocation,
};
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{Error, Result, cache::ShardedCache};
use parking_lot::Mutex;
use std::{
    fs::{self, File, OpenOptions},
    io::{IoSlice, Seek, SeekFrom},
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
    /// append self-describing `stripe_header` + `data`, returning the byte offset where `data` begins.
    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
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

    /// Reconstruct `SlabLocation` + committed stripe offsets directly from `.slab` shard files
    /// held by `replica` for cold `SlabDirectory` failover recovery (`SF-27`).
    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        let _ = (replica, slab_id);
        Ok(None)
    }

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
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let shard = self.open_or_create_rw(replica, slab_id, shard_index)?;
        let _guard = shard.append_lock.lock();
        let cur_len = shard.len.load(Ordering::Acquire);
        let seg_len_u32 = u32::try_from(segment_header.len())
            .map_err(|_| Error::InvalidArgument("segment header exceeds u32".into()))?;
        let stripe_len_u32 = u32::try_from(stripe_header.len())
            .map_err(|_| Error::InvalidArgument("stripe header exceeds u32".into()))?;
        let seg_len_bytes = seg_len_u32.to_be_bytes();
        let stripe_len_bytes = stripe_len_u32.to_be_bytes();

        let write_seg = cur_len == 0 && !segment_header.is_empty();
        let mut total_prefix = 4u64 + stripe_header.len() as u64;
        if write_seg {
            total_prefix += 4u64 + segment_header.len() as u64;
        }
        let data_offset = cur_len + total_prefix;

        let mut slices = Vec::with_capacity(5);
        if write_seg {
            slices.push(IoSlice::new(&seg_len_bytes));
            slices.push(IoSlice::new(segment_header));
        }
        slices.push(IoSlice::new(&stripe_len_bytes));
        if !stripe_header.is_empty() {
            slices.push(IoSlice::new(stripe_header));
        }
        slices.push(IoSlice::new(data));

        let write_res = (|| -> Result<()> {
            (&shard.file).seek(SeekFrom::Start(cur_len))?;
            model::fs::write_all_vectored(&mut &shard.file, &mut slices)?;
            shard.file.sync_data()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = shard.file.set_len(cur_len);
            self.files.remove(&(replica, slab_id, shard_index));
            return Err(err);
        }
        let next_len = data_offset.saturating_add(data.len() as u64);
        shard.len.store(next_len, Ordering::Release);
        Ok(data_offset)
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

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        let replica_dir = self.root.join(replica.to_hex());
        let entries = match fs::read_dir(&replica_dir) {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(Error::Io(err)),
        };
        let prefix = format!("slab-{:016x}-", slab_id.0);
        let mut shard_files: Vec<(u8, PathBuf)> = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(rest) = name_str.strip_prefix(&prefix) else {
                continue;
            };
            let Some(hex_idx) = rest.strip_suffix(".slab") else {
                continue;
            };
            if let Ok(shard_idx) = u8::from_str_radix(hex_idx, 16) {
                shard_files.push((shard_idx, entry.path()));
            }
        }
        if shard_files.is_empty() {
            return Ok(None);
        }
        shard_files.sort_unstable_by_key(|(idx, _)| *idx);

        let mut location = None;
        let mut stripes = Vec::new();
        for (shard_idx, path) in shard_files {
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(Error::Io(err)),
            };
            let file_len = file.metadata()?.len();
            if file_len < 4 {
                continue;
            }
            let mut len_buf = [0u8; 4];
            file.read_exact_at(&mut len_buf, 0)?;
            let seg_len = u32::from_be_bytes(len_buf) as usize;
            if seg_len == 0 || seg_len > 4096 || 4 + (seg_len as u64) > file_len {
                continue;
            }
            let mut seg_buf = vec![0u8; seg_len];
            file.read_exact_at(&mut seg_buf, 4)?;
            let Ok(seg_hdr) = SlabSegmentHeader::decode(&seg_buf) else {
                continue;
            };
            if seg_hdr.slab_id != slab_id || seg_hdr.shard_index != shard_idx {
                continue;
            }
            if location.is_none() {
                location = Some(seg_hdr.location);
            }

            let mut pos = 4 + (seg_len as u64);
            while pos + 4 <= file_len {
                if file.read_exact_at(&mut len_buf, pos).is_err() {
                    break;
                }
                let frame_len = u32::from_be_bytes(len_buf) as usize;
                if frame_len == 0 || frame_len > 4096 || pos + 4 + (frame_len as u64) > file_len {
                    break;
                }
                let mut frame_buf = vec![0u8; frame_len];
                if file.read_exact_at(&mut frame_buf, pos + 4).is_err() {
                    break;
                }
                let Ok(frame) = SlabShardStripeFrame::decode(&frame_buf) else {
                    break;
                };
                let data_offset = pos + 4 + (frame_len as u64);
                let next_pos = data_offset.saturating_add(u64::from(frame.header.shard_bytes));
                if next_pos > file_len {
                    break;
                }
                stripes.push(SlabShardStripeLocation {
                    shard_index: shard_idx,
                    disk_offset: data_offset,
                    frame,
                });
                pos = next_pos;
            }
        }
        let Some(loc) = location else {
            return Ok(None);
        };
        Ok(Some(SlabDescribePayload {
            location: loc,
            stripes,
        }))
    }
}
