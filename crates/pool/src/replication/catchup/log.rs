//! Durable `.clog` segment I/O, recovery, and BLAKE3-verified frame operations.

use super::{
    FRAME_HEADER_BYTES,
    codec::{decode_batch, frame_checksum, parse_frame_header},
};
use contracts::replication::{AuthorityTerm, ReplicatedBatch};
use model::{ChunkId, Error, Result};
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use volume::Store;

#[derive(Clone)]
pub(super) struct FrameIndex {
    pub first_order: u64,
    pub last_order: u64,
    pub term: AuthorityTerm,
    pub digest: ChunkId,
    pub offset: u64,
    pub body_len: u32,
}

pub(super) struct Segment {
    pub path: PathBuf,
    pub file_len: u64,
    pub first_order: u64,
    pub last_order: u64,
    pub frames: Vec<FrameIndex>,
}

pub(super) struct Inner {
    pub segments: VecDeque<Segment>,
    pub active_file: Option<File>,
    pub total_bytes: u64,
    pub earliest_retained_order: u64,
    pub last_order: u64,
}

/// Directory and rotation budget used when appending frames to the active segment.
pub(super) struct SegmentAppendTarget<'a> {
    pub dir: &'a Path,
    pub segment_target_bytes: u64,
}

/// BLAKE3-sealed frame payload and metadata ready to append to a `.clog` segment.
pub(super) struct EncodedFrame<'a> {
    pub first_order: u64,
    pub last_order: u64,
    pub term: AuthorityTerm,
    pub digest: ChunkId,
    pub header: &'a [u8; FRAME_HEADER_BYTES],
    pub body: &'a [u8],
}

impl EncodedFrame<'_> {
    pub(super) fn frame_len(&self) -> usize {
        FRAME_HEADER_BYTES + self.body.len()
    }
}

/// Policy for handling incomplete or corrupt trailing frames during segment recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TailRecoveryPolicy {
    /// Non-final sealed segment: any truncated or corrupt frame is fatal corruption.
    StrictSealed,
    /// Active tail segment: truncate incomplete or corrupt tail frames cleanly on reopen.
    TruncateTornTail,
}

impl TailRecoveryPolicy {
    pub(super) fn for_segment_position(segment_index: usize, segment_count: usize) -> Self {
        if segment_index + 1 == segment_count {
            Self::TruncateTornTail
        } else {
            Self::StrictSealed
        }
    }

    fn allows_torn_tail(self) -> bool {
        matches!(self, Self::TruncateTornTail)
    }
}

pub(super) fn poisoned() -> Error {
    Error::OutcomeUnknown("catchup log mutex poisoned".into())
}

pub(super) fn ensure_dir(dir: &Path) -> Result<()> {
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

pub(super) fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(super) fn load_segments_from_dir(
    dir: &Path,
    store: &Store,
) -> Result<(VecDeque<Segment>, u64, Option<File>)> {
    let mut seg_files = Vec::<(u64, PathBuf)>::new();
    for entry in fs::read_dir(dir)? {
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

    let mut segments: VecDeque<Segment> = VecDeque::with_capacity(seg_files.len());
    let mut total_bytes = 0u64;
    let seg_count = seg_files.len();
    for (idx, (_, path)) in seg_files.into_iter().enumerate() {
        let tail_policy = TailRecoveryPolicy::for_segment_position(idx, seg_count);
        let seg = recover_segment(&path, store, tail_policy)?;
        if seg.frames.is_empty() {
            let _ = fs::remove_file(&path);
            continue;
        }
        if let Some(prev) = segments.back()
            && seg.first_order <= prev.last_order
        {
            return Err(Error::Corruption(
                "catchup log segments have overlapping or reversed orders".into(),
            ));
        }
        total_bytes = total_bytes.saturating_add(seg.file_len);
        segments.push_back(seg);
    }

    let active_file = if let Some(last) = segments.back() {
        let mut file = OpenOptions::new().read(true).write(true).open(&last.path)?;
        file.seek(SeekFrom::End(0))?;
        Some(file)
    } else {
        None
    };

    Ok((segments, total_bytes, active_file))
}

pub(super) fn append_frame_to_active_segment(
    target: SegmentAppendTarget<'_>,
    inner: &mut Inner,
    frame: EncodedFrame<'_>,
) -> Result<()> {
    let frame_len = frame.frame_len();
    let (seg_idx, offset) = match inner.segments.back() {
        Some(last) if last.file_len < target.segment_target_bytes => {
            (inner.segments.len() - 1, last.file_len)
        }
        _ => {
            let path = target
                .dir
                .join(format!("seg-{:020}.clog", frame.first_order));
            let file = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)?;
            sync_dir(target.dir)?;
            inner.active_file = Some(file);
            inner.segments.push_back(Segment {
                path,
                file_len: 0,
                first_order: frame.first_order,
                last_order: frame.last_order,
                frames: Vec::new(),
            });
            (inner.segments.len() - 1, 0)
        }
    };

    let file = match inner.active_file.as_mut() {
        Some(file) => file,
        None => {
            let path = &inner.segments[seg_idx].path;
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            inner.active_file.insert(file)
        }
    };
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(frame.header)?;
    file.write_all(frame.body)?;
    file.sync_data()?;

    let seg = &mut inner.segments[seg_idx];
    seg.file_len = offset + frame_len as u64;
    seg.last_order = frame.last_order;
    seg.frames.push(FrameIndex {
        first_order: frame.first_order,
        last_order: frame.last_order,
        term: frame.term,
        digest: frame.digest,
        offset,
        body_len: frame.body.len() as u32,
    });
    inner.total_bytes = inner.total_bytes.saturating_add(frame_len as u64);
    inner.last_order = frame.last_order;
    if inner.earliest_retained_order == 0 {
        inner.earliest_retained_order = frame.first_order;
    }
    Ok(())
}

fn handle_corrupt_tail_frame(
    file: &mut File,
    offset: u64,
    tail_policy: TailRecoveryPolicy,
    corruption_message: &str,
) -> Result<()> {
    match tail_policy {
        TailRecoveryPolicy::TruncateTornTail => {
            file.set_len(offset)?;
            file.sync_data()?;
            Ok(())
        }
        TailRecoveryPolicy::StrictSealed => Err(Error::Corruption(corruption_message.into())),
    }
}

pub(super) fn recover_segment(
    path: &Path,
    store: &Store,
    tail_policy: TailRecoveryPolicy,
) -> Result<Segment> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(tail_policy.allows_torn_tail())
        .open(path)?;
    let file_len = file.metadata()?.len();
    let mut offset = 0u64;
    let mut frames: Vec<FrameIndex> = Vec::new();
    let mut header_buf = [0u8; FRAME_HEADER_BYTES];

    while offset < file_len {
        let remaining = file_len - offset;
        if remaining < FRAME_HEADER_BYTES as u64 {
            handle_corrupt_tail_frame(
                &mut file,
                offset,
                tail_policy,
                "truncated catchup log frame header",
            )?;
            break;
        }
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut header_buf)?;
        let parsed = parse_frame_header(&header_buf);
        let Ok((first_order, last_order, term, digest, body_len, expected_hash)) = parsed else {
            handle_corrupt_tail_frame(
                &mut file,
                offset,
                tail_policy,
                "corrupt catchup log frame header",
            )?;
            break;
        };
        let total = FRAME_HEADER_BYTES as u64 + u64::from(body_len);
        if total > remaining {
            handle_corrupt_tail_frame(
                &mut file,
                offset,
                tail_policy,
                "truncated catchup log frame body",
            )?;
            break;
        }
        let _mem = store.reserve_memory(body_len as usize)?;
        let mut body = vec![0u8; body_len as usize];
        file.read_exact(&mut body)?;
        let actual_hash = frame_checksum(&header_buf[..FRAME_HEADER_BYTES - 32], &body);
        if actual_hash != expected_hash {
            handle_corrupt_tail_frame(
                &mut file,
                offset,
                tail_policy,
                "catchup log frame BLAKE3 checksum mismatch",
            )?;
            break;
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

pub(super) fn read_verified_frame(
    path: &Path,
    frame: &FrameIndex,
    store: &Store,
) -> Result<ReplicatedBatch> {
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
