//! Bounded durable BLAKE3-framed Tier 1 catch-up log for `FetchLog` follower sync.
//!
//! Stores replicated batches in rotated `.clog` segment files capped at
//! `max_catchup_bytes` (default 64 MiB), tearing down incomplete tail frames cleanly
//! on reopen and failing closed with `Error::Conflict` if a lagging follower requests
//! orders older than `earliest_retained_order`.

use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES, MAX_REPLICATED_BATCH_ENTRIES,
    MAX_REPLICATED_BATCH_PAYLOAD_BYTES, MAX_REPLICATED_ENTRY_MUTATION_BYTES, ReplicaGroupId,
    ReplicaId, ReplicatedBatch, ReplicatedEntry,
};
use model::{ChunkId, Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use volume::Store;

/// Default maximum disk budget for the Tier 1 catch-up log (64 MiB).
pub const DEFAULT_MAX_CATCHUP_BYTES: u64 = 64 * 1024 * 1024;
const MIN_CATCHUP_BYTES: u64 = 64 * 1024;
const FRAME_MAGIC: &[u8; 8] = b"GJCL0001";
const FRAME_HEADER_BYTES: usize = 8 + 8 + 8 + 8 + 32 + 4 + 32; // 100 bytes
const MAX_FRAME_BODY_BYTES: usize = MAX_REPLICATED_BATCH_PAYLOAD_BYTES + 256 * 1024;

/// Result returned by [`CatchupLog::fetch`].
#[derive(Clone, Debug)]
pub struct FetchSlice {
    pub earliest_retained_order: u64,
    pub batches: Vec<ReplicatedBatch>,
    pub has_more: bool,
}

#[derive(Clone)]
struct FrameIndex {
    first_order: u64,
    last_order: u64,
    term: AuthorityTerm,
    digest: ChunkId,
    offset: u64,
    body_len: u32,
}

struct Segment {
    path: PathBuf,
    file_len: u64,
    first_order: u64,
    last_order: u64,
    frames: Vec<FrameIndex>,
}

struct Inner {
    segments: Vec<Segment>,
    active_file: Option<File>,
    total_bytes: u64,
    earliest_retained_order: u64,
    last_order: u64,
}

/// Bounded durable segmented catch-up log backed by BLAKE3-sealed frames.
pub struct CatchupLog {
    dir: PathBuf,
    store: Arc<Store>,
    max_bytes: u64,
    segment_target_bytes: u64,
    inner: Mutex<Inner>,
}

impl CatchupLog {
    /// Open or create a durable catch-up log in `dir` capped at `max_bytes`.
    pub fn open(dir: PathBuf, store: Arc<Store>, max_bytes: u64) -> Result<Self> {
        if max_bytes < MIN_CATCHUP_BYTES {
            return Err(Error::InvalidArgument(
                "catchup log max_bytes must be at least 64 KiB",
            ));
        }
        ensure_dir(&dir)?;
        let segment_target_bytes = (max_bytes / 4).clamp(MIN_CATCHUP_BYTES / 2, 4 * 1024 * 1024);

        let mut seg_files = Vec::<(u64, PathBuf)>::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some(stem) = name
                .strip_prefix("seg-")
                .and_then(|s| s.strip_suffix(".clog"))
                && let Ok(start_order) = stem.parse::<u64>()
            {
                seg_files.push((start_order, entry.path()));
            }
        }
        seg_files.sort_by_key(|(order, _)| *order);

        let mut segments: Vec<Segment> = Vec::with_capacity(seg_files.len());
        let mut total_bytes = 0u64;
        let seg_count = seg_files.len();
        for (idx, (_, path)) in seg_files.into_iter().enumerate() {
            let is_last = idx + 1 == seg_count;
            let seg = recover_segment(&path, &store, is_last)?;
            if seg.frames.is_empty() {
                let _ = fs::remove_file(&path);
                continue;
            }
            if let Some(prev) = segments.last()
                && seg.first_order <= prev.last_order
            {
                return Err(Error::Corruption(
                    "catchup log segments have overlapping or reversed orders".into(),
                ));
            }
            total_bytes = total_bytes.saturating_add(seg.file_len);
            segments.push(seg);
        }

        let earliest_retained_order = segments.first().map_or(0, |s| s.first_order);
        let last_order = segments.last().map_or(0, |s| s.last_order);
        let active_file = if let Some(last) = segments.last() {
            let mut file = OpenOptions::new().read(true).write(true).open(&last.path)?;
            file.seek(SeekFrom::End(0))?;
            Some(file)
        } else {
            None
        };

        Ok(Self {
            dir,
            store,
            max_bytes,
            segment_target_bytes,
            inner: Mutex::new(Inner {
                segments,
                active_file,
                total_bytes,
                earliest_retained_order,
                last_order,
            }),
        })
    }

    pub fn earliest_retained_order(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .earliest_retained_order
    }

    pub fn last_order(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_order
    }

    pub fn total_bytes(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }

    /// Look up the recorded `batch_digest` for an exact `[first_order..=last_order]` batch.
    pub fn lookup_digest(&self, first_order: u64, last_order: u64) -> Option<ChunkId> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for seg in guard.segments.iter().rev() {
            if last_order < seg.first_order || first_order > seg.last_order {
                continue;
            }
            if let Ok(pos) = seg
                .frames
                .binary_search_by_key(&first_order, |f| f.first_order)
            {
                let frame = &seg.frames[pos];
                if frame.last_order == last_order {
                    return Some(frame.digest);
                }
            }
        }
        None
    }

    /// Durably append one validated [`ReplicatedBatch`] to the catch-up log.
    /// Idempotent if the exact `[first_order..=last_order]` batch with identical digest is already present.
    pub fn append(&self, batch: &ReplicatedBatch) -> Result<()> {
        batch.validate()?;
        let first_order = batch.first_order();
        let last_order = batch.last_order();
        let digest = batch.batch_digest();

        let body = encode_batch(batch)?;
        if body.len() > MAX_FRAME_BODY_BYTES {
            return Err(Error::InvalidArgument(
                "encoded replicated batch exceeds catchup frame bound",
            ));
        }
        let frame_len = FRAME_HEADER_BYTES + body.len();
        let _memory = self.store.reserve_memory(frame_len)?;
        let header = encode_frame_header(first_order, last_order, batch.term, digest, &body);

        let mut inner = self.inner.lock().map_err(|_| poisoned())?;

        // Idempotency / duplicate check.
        if inner.last_order != 0 && last_order <= inner.last_order {
            for seg in inner.segments.iter().rev() {
                if last_order < seg.first_order || first_order > seg.last_order {
                    continue;
                }
                if let Ok(pos) = seg
                    .frames
                    .binary_search_by_key(&first_order, |f| f.first_order)
                {
                    let existing = &seg.frames[pos];
                    if existing.last_order == last_order && existing.digest == digest {
                        return Ok(());
                    }
                    return Err(Error::Corruption(
                        "catchup log append conflicts with existing batch digest".into(),
                    ));
                }
            }
            // Already pruned or covered by a different batch boundary.
            return Ok(());
        }

        if inner.last_order != 0 && first_order != inner.last_order + 1 {
            return Err(Error::Conflict(format!(
                "catchup log gap: expected order {}, got {first_order}",
                inner.last_order + 1
            )));
        }

        let need_new_segment = inner.segments.is_empty()
            || inner
                .segments
                .last()
                .is_some_and(|s| s.file_len >= self.segment_target_bytes);
        if need_new_segment {
            let path = self.dir.join(format!("seg-{first_order:020}.clog"));
            let file = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)?;
            sync_dir(&self.dir)?;
            inner.active_file = Some(file);
            inner.segments.push(Segment {
                path,
                file_len: 0,
                first_order,
                last_order,
                frames: Vec::new(),
            });
        }

        let offset = inner.segments.last().expect("active segment").file_len;
        let file = inner
            .active_file
            .as_mut()
            .expect("active catchup segment file");
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&header)?;
        file.write_all(&body)?;
        file.sync_data()?;

        let seg = inner.segments.last_mut().expect("active segment");
        seg.file_len = offset + frame_len as u64;
        seg.last_order = last_order;
        seg.frames.push(FrameIndex {
            first_order,
            last_order,
            term: batch.term,
            digest,
            offset,
            body_len: body.len() as u32,
        });
        inner.total_bytes = inner.total_bytes.saturating_add(frame_len as u64);
        inner.last_order = last_order;
        if inner.earliest_retained_order == 0 {
            inner.earliest_retained_order = first_order;
        }

        // Enforce `max_bytes` by evicting oldest closed segment files (always retaining >= 1 segment).
        let mut evicted = false;
        while inner.total_bytes > self.max_bytes && inner.segments.len() > 1 {
            let oldest = inner.segments.remove(0);
            inner.total_bytes = inner.total_bytes.saturating_sub(oldest.file_len);
            let _ = fs::remove_file(&oldest.path);
            evicted = true;
        }
        if evicted {
            let _ = sync_dir(&self.dir);
            inner.earliest_retained_order = inner.segments.first().map_or(0, |s| s.first_order);
        }

        Ok(())
    }

    /// Fetch committed batches strictly after `after_order` within `max_entries` and `max_bytes`.
    ///
    /// Fails closed with `Error::Conflict` if `after_order + 1 < earliest_retained_order`.
    pub fn fetch(
        &self,
        after_order: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<FetchSlice> {
        let max_entries = max_entries.clamp(1, MAX_FETCH_LOG_ENTRIES);
        let max_bytes = max_bytes.clamp(1, MAX_FETCH_LOG_BYTES);

        // Snapshot metadata under lock, collect matching disk locations, then read outside heavy mutations.
        let (earliest, to_read, remaining_after) = {
            let inner = self.inner.lock().map_err(|_| poisoned())?;
            if inner.segments.is_empty() {
                return Ok(FetchSlice {
                    earliest_retained_order: 0,
                    batches: Vec::new(),
                    has_more: false,
                });
            }
            if inner.earliest_retained_order > 1
                && after_order.saturating_add(1) < inner.earliest_retained_order
            {
                return Err(Error::Conflict(format!(
                    "FetchLog cursor {after_order} predates earliest retained order {}",
                    inner.earliest_retained_order
                )));
            }
            if after_order >= inner.last_order {
                return Ok(FetchSlice {
                    earliest_retained_order: inner.earliest_retained_order,
                    batches: Vec::new(),
                    has_more: false,
                });
            }

            let mut locs = Vec::new();
            let mut has_more = false;
            for seg in &inner.segments {
                if seg.last_order <= after_order {
                    continue;
                }
                for frame in &seg.frames {
                    if frame.last_order <= after_order {
                        continue;
                    }
                    if locs.len() >= max_entries {
                        has_more = true;
                        break;
                    }
                    locs.push((seg.path.clone(), frame.clone()));
                }
                if has_more {
                    break;
                }
            }
            (inner.earliest_retained_order, locs, has_more)
        };

        let mut batches = Vec::new();
        let mut used_bytes = 0usize;
        let mut has_more = remaining_after;
        let mut last_cursor = after_order;

        for (idx, (path, frame)) in to_read.iter().enumerate() {
            let mut batch = read_verified_frame(path, frame, &self.store)?;
            // Slice partially overlapping first batch if `after_order` landed mid-batch.
            if batch.first_order() <= last_cursor {
                let split_prev_term = batch.term;
                batch.entries.retain(|e| e.order > last_cursor);
                if batch.entries.is_empty() {
                    continue;
                }
                batch.prev_order = last_cursor;
                batch.prev_term = split_prev_term;
            }

            let payload_bytes = batch.total_payload_bytes();
            if !batches.is_empty() && used_bytes.saturating_add(payload_bytes) > max_bytes {
                has_more = true;
                break;
            }

            // If a single multi-entry batch exceeds `max_bytes`, split it cleanly on entry boundaries
            // so `FetchLog` never deadlocks on a large batch (e.g. 8 MiB batch vs 4 MiB FetchLog cap).
            if payload_bytes > max_bytes {
                let mut chunk_entries = Vec::new();
                let mut chunk_bytes = 0usize;
                for entry in batch.entries {
                    let entry_bytes = entry.payload.len();
                    if !chunk_entries.is_empty()
                        && chunk_bytes.saturating_add(entry_bytes) > max_bytes
                    {
                        has_more = true;
                        break;
                    }
                    chunk_bytes = chunk_bytes.saturating_add(entry_bytes);
                    chunk_entries.push(entry);
                }
                if !chunk_entries.is_empty() {
                    let sub = ReplicatedBatch {
                        group: batch.group,
                        term: batch.term,
                        leader: batch.leader,
                        prev_order: batch.prev_order,
                        prev_term: batch.prev_term,
                        leader_commit: batch.leader_commit,
                        entries: chunk_entries,
                    };
                    sub.validate()?;
                    batches.push(sub);
                }
                if idx + 1 < to_read.len() {
                    has_more = true;
                }
                break;
            }

            last_cursor = batch.last_order();
            used_bytes = used_bytes.saturating_add(payload_bytes);
            batches.push(batch);
        }

        Ok(FetchSlice {
            earliest_retained_order: earliest,
            batches,
            has_more,
        })
    }
}

fn ensure_dir(dir: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_dir(parent)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(dir)?.is_dir() {
                return Err(Error::InvalidArgument("catchup path is not a directory"));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            sync_dir(dir)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn recover_segment(path: &Path, store: &Store, allow_torn_tail: bool) -> Result<Segment> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(allow_torn_tail)
        .open(path)?;
    let file_len = file.metadata()?.len();
    let mut offset = 0u64;
    let mut frames: Vec<FrameIndex> = Vec::new();
    let mut header_buf = [0u8; FRAME_HEADER_BYTES];

    while offset < file_len {
        let remaining = file_len - offset;
        if remaining < FRAME_HEADER_BYTES as u64 {
            if allow_torn_tail {
                file.set_len(offset)?;
                file.sync_data()?;
                break;
            }
            return Err(Error::Corruption(
                "truncated catchup log frame header".into(),
            ));
        }
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut header_buf)?;
        let parsed = parse_frame_header(&header_buf);
        let Ok((first_order, last_order, term, digest, body_len, expected_hash)) = parsed else {
            if allow_torn_tail {
                file.set_len(offset)?;
                file.sync_data()?;
                break;
            }
            return Err(Error::Corruption("corrupt catchup log frame header".into()));
        };
        let total = FRAME_HEADER_BYTES as u64 + u64::from(body_len);
        if total > remaining {
            if allow_torn_tail {
                file.set_len(offset)?;
                file.sync_data()?;
                break;
            }
            return Err(Error::Corruption("truncated catchup log frame body".into()));
        }
        let _mem = store.reserve_memory(body_len as usize)?;
        let mut body = vec![0u8; body_len as usize];
        file.read_exact(&mut body)?;
        let actual_hash = frame_checksum(&header_buf[..FRAME_HEADER_BYTES - 32], &body);
        if actual_hash != expected_hash {
            if allow_torn_tail {
                file.set_len(offset)?;
                file.sync_data()?;
                break;
            }
            return Err(Error::Corruption(
                "catchup log frame BLAKE3 checksum mismatch".into(),
            ));
        }
        let batch = decode_batch(&body)?;
        if batch.first_order() != first_order
            || batch.last_order() != last_order
            || batch.term != term
            || batch.batch_digest() != digest
        {
            return Err(Error::Corruption(
                "catchup log frame header disagrees with batch body".into(),
            ));
        }
        if let Some(prev) = frames.last()
            && first_order != prev.last_order + 1
        {
            return Err(Error::Corruption(
                "catchup log segment has non-contiguous batch orders".into(),
            ));
        }
        frames.push(FrameIndex {
            first_order,
            last_order,
            term,
            digest,
            offset,
            body_len,
        });
        offset += total;
    }

    let first_order = frames.first().map_or(0, |f| f.first_order);
    let last_order = frames.last().map_or(0, |f| f.last_order);
    Ok(Segment {
        path: path.to_path_buf(),
        file_len: offset,
        first_order,
        last_order,
        frames,
    })
}

fn read_verified_frame(path: &Path, frame: &FrameIndex, store: &Store) -> Result<ReplicatedBatch> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(frame.offset))?;
    let mut header = [0u8; FRAME_HEADER_BYTES];
    file.read_exact(&mut header)?;
    let (first_order, last_order, term, digest, body_len, expected_hash) =
        parse_frame_header(&header)?;
    if first_order != frame.first_order
        || last_order != frame.last_order
        || term != frame.term
        || digest != frame.digest
        || body_len != frame.body_len
    {
        return Err(Error::Corruption(
            "catchup log index disagrees with on-disk frame header".into(),
        ));
    }
    let _mem = store.reserve_memory(body_len as usize)?;
    let mut body = vec![0u8; body_len as usize];
    file.read_exact(&mut body)?;
    if frame_checksum(&header[..FRAME_HEADER_BYTES - 32], &body) != expected_hash {
        return Err(Error::Corruption(
            "catchup log frame failed BLAKE3 verification on read".into(),
        ));
    }
    decode_batch(&body)
}

fn encode_frame_header(
    first_order: u64,
    last_order: u64,
    term: AuthorityTerm,
    digest: ChunkId,
    body: &[u8],
) -> [u8; FRAME_HEADER_BYTES] {
    let mut hdr = [0u8; FRAME_HEADER_BYTES];
    hdr[..8].copy_from_slice(FRAME_MAGIC);
    hdr[8..16].copy_from_slice(&first_order.to_be_bytes());
    hdr[16..24].copy_from_slice(&last_order.to_be_bytes());
    hdr[24..32].copy_from_slice(&term.get().to_be_bytes());
    hdr[32..64].copy_from_slice(&digest.0);
    hdr[64..68].copy_from_slice(&(body.len() as u32).to_be_bytes());
    let hash = frame_checksum(&hdr[..68], body);
    hdr[68..100].copy_from_slice(&hash);
    hdr
}

#[allow(clippy::type_complexity)]
fn parse_frame_header(
    hdr: &[u8; FRAME_HEADER_BYTES],
) -> Result<(u64, u64, AuthorityTerm, ChunkId, u32, [u8; 32])> {
    if &hdr[..8] != FRAME_MAGIC {
        return Err(Error::Corruption("invalid catchup frame magic".into()));
    }
    let first_order = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
    let last_order = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
    let term = AuthorityTerm(u64::from_be_bytes(hdr[24..32].try_into().unwrap()));
    let digest = ChunkId(hdr[32..64].try_into().unwrap());
    let body_len = u32::from_be_bytes(hdr[64..68].try_into().unwrap());
    let checksum: [u8; 32] = hdr[68..100].try_into().unwrap();
    if first_order == 0
        || last_order < first_order
        || term.validate().is_err()
        || body_len == 0
        || body_len as usize > MAX_FRAME_BODY_BYTES
    {
        return Err(Error::Corruption(
            "invalid catchup frame header fields".into(),
        ));
    }
    Ok((first_order, last_order, term, digest, body_len, checksum))
}

fn frame_checksum(header_prefix: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(header_prefix);
    h.update(body);
    *h.finalize().as_bytes()
}

fn encode_batch(batch: &ReplicatedBatch) -> Result<Vec<u8>> {
    let mut total = 68usize;
    for entry in &batch.entries {
        total = total
            .checked_add(40 + 4 + entry.mutation.len() + 4 + 32 + entry.payload.len())
            .ok_or(Error::InvalidArgument("catchup batch encoding overflow"))?;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&batch.group.0);
    out.extend_from_slice(&batch.term.0.to_be_bytes());
    out.extend_from_slice(&batch.leader.0);
    out.extend_from_slice(&batch.prev_order.to_be_bytes());
    out.extend_from_slice(&batch.prev_term.0.to_be_bytes());
    out.extend_from_slice(&batch.leader_commit.to_be_bytes());
    out.extend_from_slice(&(batch.entries.len() as u32).to_be_bytes());
    for entry in &batch.entries {
        out.extend_from_slice(&entry.order.to_be_bytes());
        out.extend_from_slice(&entry.epoch.to_be_bytes());
        out.extend_from_slice(&entry.origin_incarnation);
        out.extend_from_slice(&entry.origin_sequence.to_be_bytes());
        out.extend_from_slice(&(entry.mutation.len() as u32).to_be_bytes());
        out.extend_from_slice(&entry.mutation);
        out.extend_from_slice(&(entry.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&entry.payload_hash.0);
        out.extend_from_slice(&entry.payload);
    }
    Ok(out)
}

fn decode_batch(bytes: &[u8]) -> Result<ReplicatedBatch> {
    let mut cursor = bytes;
    let group = ReplicaGroupId(take_arr::<16>(&mut cursor)?);
    let term = AuthorityTerm(take_u64(&mut cursor)?);
    let leader = ReplicaId(take_arr::<16>(&mut cursor)?);
    let prev_order = take_u64(&mut cursor)?;
    let prev_term = AuthorityTerm(take_u64(&mut cursor)?);
    let leader_commit = take_u64(&mut cursor)?;
    let count = take_u32(&mut cursor)? as usize;
    if count == 0 || count > MAX_REPLICATED_BATCH_ENTRIES {
        return Err(Error::Corruption(
            "catchup batch entry count invalid".into(),
        ));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let order = take_u64(&mut cursor)?;
        let epoch = take_u64(&mut cursor)?;
        let origin_incarnation = take_arr::<16>(&mut cursor)?;
        let origin_sequence = take_u64(&mut cursor)?;
        let mut_len = take_u32(&mut cursor)? as usize;
        if mut_len == 0 || mut_len > MAX_REPLICATED_ENTRY_MUTATION_BYTES {
            return Err(Error::Corruption(
                "catchup entry mutation length invalid".into(),
            ));
        }
        let mutation = take_slice(&mut cursor, mut_len)?.to_vec();
        let payload_len = take_u32(&mut cursor)? as usize;
        if payload_len > MAX_REPLICATED_BATCH_PAYLOAD_BYTES {
            return Err(Error::Corruption(
                "catchup entry payload length invalid".into(),
            ));
        }
        let payload_hash = ChunkId(take_arr::<32>(&mut cursor)?);
        let payload = Bytes::copy_from_slice(take_slice(&mut cursor, payload_len)?);
        entries.push(ReplicatedEntry {
            order,
            epoch,
            origin_incarnation,
            origin_sequence,
            mutation,
            payload,
            payload_hash,
        });
    }
    if !cursor.is_empty() {
        return Err(Error::Corruption(
            "trailing bytes in catchup batch payload".into(),
        ));
    }
    let batch = ReplicatedBatch {
        group,
        term,
        leader,
        prev_order,
        prev_term,
        leader_commit,
        entries,
    };
    batch.validate()?;
    Ok(batch)
}

fn take_slice<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if input.len() < len {
        return Err(Error::Corruption("truncated catchup batch body".into()));
    }
    let (head, tail) = input.split_at(len);
    *input = tail;
    Ok(head)
}

fn take_arr<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    Ok(take_slice(input, N)?.try_into().unwrap())
}

fn take_u32(input: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_be_bytes(take_arr::<4>(input)?))
}

fn take_u64(input: &mut &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(take_arr::<8>(input)?))
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("catchup log mutex poisoned".into())
}
