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
    time::UNIX_EPOCH,
};

const DEFAULT_SHARD_FD_CACHE: usize = 256;
const MAX_BATCH_IO_SLICES: usize = 256;

/// Physical shard file discovered on local disk by [`LocalTransport::list_local_shards`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSlabShard {
    pub replica: ReplicaId,
    pub slab_id: SlabId,
    pub shard_index: u8,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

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

    /// Overwrite damaged shard bytes in-place at `offset` (`sync_data()`) after EC verification.
    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()>;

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

    /// Enumerate local physical slab shards for scrubbing and status telemetry.
    fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        Ok(Vec::new())
    }

    /// Read and decode the leading [`SegmentHeader`] from a local shard.
    fn read_local_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<SegmentHeader> {
        let _ = (replica, slab_id, shard_index);
        Err(Error::NotFound)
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

    /// Scan `root/<replica>/slab-<id>-<shard>.slab` for reverse-scrubbing and inspection.
    pub fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        let mut out = Vec::new();
        let Some(rep_dirs) = read_dir_opt(&self.root)? else {
            return Ok(out);
        };
        for rep_entry in rep_dirs {
            let rep_entry = rep_entry?;
            let Some(rep_hex) = rep_entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(replica) = ReplicaId::from_hex(&rep_hex) else {
                continue;
            };
            if !rep_entry.file_type()?.is_dir() {
                continue;
            }
            let Some(entries) = read_dir_opt(&rep_entry.path())? else {
                continue;
            };
            for file_entry in entries {
                let file_entry = file_entry?;
                let Some((slab_id, shard_index)) = file_entry
                    .file_name()
                    .to_str()
                    .and_then(parse_slab_filename)
                else {
                    continue;
                };
                let meta = match file_entry.metadata() {
                    Ok(m) if m.is_file() => m,
                    Ok(_) => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(Error::Io(err)),
                };
                let modified_ms = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                out.push(LocalSlabShard {
                    replica,
                    slab_id,
                    shard_index,
                    path: file_entry.path(),
                    size_bytes: meta.len(),
                    modified_ms,
                });
            }
        }
        out.sort_unstable_by_key(|s| (s.replica, s.slab_id, s.shard_index));
        Ok(out)
    }

    /// Decode the leading [`SegmentHeader`] from a local shard file.
    pub fn read_local_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<SegmentHeader> {
        let shard = self.open_existing(replica, slab_id, shard_index)?;
        let file_len = shard.file.metadata()?.len();
        let seg_buf = read_length_prefixed(&shard.file, 0, file_len).ok_or_else(|| {
            Error::Corruption("invalid or truncated local slab segment header".into())
        })?;
        SegmentHeader::decode(&seg_buf)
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

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let shard = self.open_existing(replica, slab_id, shard_index)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::InvalidArgument("slab shard repair offset overflow".into()))?;
        let _guard = shard.append_lock.lock();
        let file_len = shard.file.metadata()?.len();
        shard.len.store(file_len, Ordering::Release);
        if end > file_len {
            return Err(Error::Corruption(
                "slab shard repair range exceeds file length".into(),
            ));
        }
        shard.file.write_all_at(data, offset)?;
        shard.file.sync_data()?;
        Ok(())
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
        let Some(entries) = read_dir_opt(&self.root.join(replica.to_hex()))? else {
            return Ok(None);
        };
        let mut shard_files: Vec<(u8, PathBuf)> = Vec::new();
        for entry in entries {
            let entry = entry?;
            if let Some((parsed_id, shard_idx)) =
                entry.file_name().to_str().and_then(parse_slab_filename)
                && parsed_id == slab_id
            {
                shard_files.push((shard_idx, entry.path()));
            }
        }
        shard_files.sort_unstable_by_key(|(idx, _)| *idx);
        let (mut location, mut stripes) = (None, Vec::new());
        for (shard_idx, path) in shard_files {
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(Error::Io(err)),
            };
            let file_len = file.metadata()?.len();
            let Some((seg_hdr, seg_len)) = read_length_prefixed(&file, 0, file_len)
                .and_then(|b| SegmentHeader::decode(&b).ok().map(|h| (h, b.len() as u64)))
                .filter(|(h, _)| h.slab_id == slab_id && h.shard_index == shard_idx)
            else {
                continue;
            };
            location.get_or_insert(seg_hdr.location);
            let mut pos = 4 + seg_len;
            while let Some(frame_buf) = read_length_prefixed(&file, pos, file_len) {
                let Ok(frame) = SlabShardStripeFrame::decode(&frame_buf) else {
                    break;
                };
                let data_offset = pos + 4 + (frame_buf.len() as u64);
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
        Ok(location.map(|loc| SlabDescribePayload {
            location: loc,
            stripes,
        }))
    }

    fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        Self::list_local_shards(self)
    }

    fn read_local_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<SegmentHeader> {
        Self::read_local_segment_header(self, replica, slab_id, shard_index)
    }
}

fn read_dir_opt(path: &Path) -> Result<Option<fs::ReadDir>> {
    match fs::read_dir(path) {
        Ok(d) => Ok(Some(d)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Error::Io(err)),
    }
}

fn read_length_prefixed(file: &File, pos: u64, file_len: u64) -> Option<Vec<u8>> {
    let mut lb = [0u8; 4];
    (pos + 4 <= file_len).then(|| file.read_exact_at(&mut lb, pos).ok())??;
    let len = u32::from_be_bytes(lb) as usize;
    let mut buf =
        (len > 0 && len <= 4096 && pos + 4 + (len as u64) <= file_len).then(|| vec![0u8; len])?;
    file.read_exact_at(&mut buf, pos + 4).ok().map(|()| buf)
}

fn parse_slab_filename(name: &str) -> Option<(SlabId, u8)> {
    let body = name.strip_prefix("slab-")?.strip_suffix(".slab")?;
    let (s, idx) = body
        .split_once('-')
        .filter(|(a, b)| a.len() == 16 && b.len() == 2)?;
    Some((
        SlabId(u64::from_str_radix(s, 16).ok()?),
        u8::from_str_radix(idx, 16).ok()?,
    ))
}
