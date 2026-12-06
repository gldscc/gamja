//! Pluggable shard transport ([`ShardTransport`]) and bounded FD-cached `pread` local store.
#![forbid(unsafe_code)]

use super::format::{
    SegmentHeader, SlabDescribePayload, SlabShardStripeFrame, SlabShardStripeLocation,
};
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{Error, Result, cache::ShardedCache};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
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
const MAX_BATCH_IO_SLICES: usize = 256;

/// One shard stripe append operation inside [`ShardTransport::append_batch`].
#[derive(Clone, Copy, Debug)]
pub struct ShardAppendItem<'a> {
    pub replica: ReplicaId,
    pub slab_id: SlabId,
    pub shard_index: u8,
    pub segment_header: &'a [u8],
    pub stripe_header: &'a [u8],
    pub data: &'a [u8],
}

/// Transport abstraction for appending and `1-hop` range-reading slab shards.
///
/// Implemented by [`LocalTransport`] for `pread`/offset-locked disk files and
/// adaptable to `transport::DirectPeerPool` in cluster gateways.
pub trait ShardTransport: Send + Sync {
    /// Atomically initialize [`SegmentHeader`] on first write (when file len == 0) and
    /// append self-describing `stripe_header` + `data`, returning the byte offset where `data` begins.
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64>;

    /// Coalesced batch append of shard stripes, returning `data` byte offsets in input order.
    fn append_batch(&self, items: &[ShardAppendItem<'_>]) -> Result<Vec<u64>> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(self.append_stripe(
                item.replica,
                item.slab_id,
                item.shard_index,
                item.segment_header,
                item.stripe_header,
                item.data,
            )?);
        }
        Ok(out)
    }

    /// Direct `1-hop` exact byte-range read from `(replica, slab_id, shard_index)`.
    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>>;

    /// Delete a retired slab shard file (idempotent).
    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()>;

    /// Reconstruct `SlabLoc` + committed stripe offsets directly from `.slab` shard files
    /// held by `replica` for cold `StripeDir` failover recovery (`SF-27`).
    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        let _ = (replica, slab_id);
        Ok(None)
    }

    /// Fast health hint so readers can bypass known-unhealthy peers without waiting for timeout.
    fn is_healthy(&self, replica: ReplicaId) -> bool {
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
pub struct LocalTransport {
    root: PathBuf,
    files: ShardedCache<(ReplicaId, SlabId, u8), Arc<ShardFile>>,
}

impl LocalTransport {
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

    fn append_file_group(
        &self,
        key: (ReplicaId, SlabId, u8),
        group: &[(usize, &ShardAppendItem<'_>)],
        offsets: &mut [u64],
    ) -> Result<()> {
        let (replica, slab_id, shard_index) = key;
        let shard = self.open_or_create_rw(replica, slab_id, shard_index)?;
        let _guard = shard.append_lock.lock();
        let orig_len = shard.len.load(Ordering::Acquire);
        let mut cur_len = orig_len;
        struct ParsedAppendOp<'a> {
            write_seg: bool,
            seg_slot: Option<usize>,
            stripe_slot: usize,
            seg_hdr: &'a [u8],
            stripe_hdr: &'a [u8],
            data: &'a [u8],
        }
        let mut len_headers: Vec<[u8; 4]> = Vec::with_capacity(group.len() * 2);
        let mut ops: Vec<ParsedAppendOp<'_>> = Vec::with_capacity(group.len());

        for &(orig_idx, item) in group {
            let seg_len_u32 = u32::try_from(item.segment_header.len())
                .map_err(|_| Error::InvalidArgument("segment header exceeds u32".into()))?;
            let stripe_len_u32 = u32::try_from(item.stripe_header.len())
                .map_err(|_| Error::InvalidArgument("stripe header exceeds u32".into()))?;
            let write_seg = cur_len == 0 && !item.segment_header.is_empty();
            let mut prefix_bytes = 4u64 + item.stripe_header.len() as u64;
            let seg_hdr_slot = if write_seg {
                prefix_bytes += 4u64 + item.segment_header.len() as u64;
                let slot = len_headers.len();
                len_headers.push(seg_len_u32.to_be_bytes());
                Some(slot)
            } else {
                None
            };
            let stripe_hdr_slot = len_headers.len();
            len_headers.push(stripe_len_u32.to_be_bytes());
            let data_offset = cur_len + prefix_bytes;
            offsets[orig_idx] = data_offset;
            cur_len = data_offset.saturating_add(item.data.len() as u64);
            ops.push(ParsedAppendOp {
                write_seg,
                seg_slot: seg_hdr_slot,
                stripe_slot: stripe_hdr_slot,
                seg_hdr: item.segment_header,
                stripe_hdr: item.stripe_header,
                data: item.data,
            });
        }

        let write_res = (|| -> Result<()> {
            (&shard.file).seek(SeekFrom::Start(orig_len))?;
            let mut slices = Vec::with_capacity((ops.len() * 5).min(MAX_BATCH_IO_SLICES + 5));
            for op in &ops {
                if op.write_seg
                    && let Some(slot) = op.seg_slot
                {
                    slices.push(IoSlice::new(&len_headers[slot]));
                    slices.push(IoSlice::new(op.seg_hdr));
                }
                slices.push(IoSlice::new(&len_headers[op.stripe_slot]));
                if !op.stripe_hdr.is_empty() {
                    slices.push(IoSlice::new(op.stripe_hdr));
                }
                slices.push(IoSlice::new(op.data));
                if slices.len() >= MAX_BATCH_IO_SLICES {
                    model::fs::write_all_vectored(&mut &shard.file, &mut slices)?;
                    slices.clear();
                }
            }
            if !slices.is_empty() {
                model::fs::write_all_vectored(&mut &shard.file, &mut slices)?;
            }
            shard.file.sync_data()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = shard.file.set_len(orig_len);
            self.files.remove(&key);
            return Err(err);
        }
        shard.len.store(cur_len, Ordering::Release);
        Ok(())
    }
}

impl ShardTransport for LocalTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let item = ShardAppendItem {
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        };
        let mut offset = [0u64; 1];
        self.append_file_group((replica, slab_id, shard_index), &[(0, &item)], &mut offset)?;
        Ok(offset[0])
    }

    fn append_batch(&self, items: &[ShardAppendItem<'_>]) -> Result<Vec<u64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if items.len() == 1 {
            let item = &items[0];
            return Ok(vec![self.append_stripe(
                item.replica,
                item.slab_id,
                item.shard_index,
                item.segment_header,
                item.stripe_header,
                item.data,
            )?]);
        }
        let mut offsets = vec![0u64; items.len()];
        let first_key = (items[0].replica, items[0].slab_id, items[0].shard_index);
        if items
            .iter()
            .all(|i| (i.replica, i.slab_id, i.shard_index) == first_key)
        {
            let group: Vec<(usize, &ShardAppendItem<'_>)> = items.iter().enumerate().collect();
            self.append_file_group(first_key, &group, &mut offsets)?;
            return Ok(offsets);
        }

        type FileGroup<'a> = Vec<(usize, &'a ShardAppendItem<'a>)>;
        let mut by_file: HashMap<(ReplicaId, SlabId, u8), FileGroup<'_>> = HashMap::new();
        for (idx, item) in items.iter().enumerate() {
            by_file
                .entry((item.replica, item.slab_id, item.shard_index))
                .or_default()
                .push((idx, item));
        }
        for (key, group) in by_file {
            self.append_file_group(key, &group, &mut offsets)?;
        }
        Ok(offsets)
    }

    fn read_range(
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

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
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
            let Ok(seg_hdr) = SegmentHeader::decode(&seg_buf) else {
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
