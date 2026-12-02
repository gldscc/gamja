use super::{MAX_CATCHUP_LOG_BYTES, backend};
use bytes::Bytes;
use contracts::replication::{AuthorityTerm, ReplicatedBatch};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const FRAME_HEADER_BYTES: usize = 36;

/// Hard ceiling on `catchup.log` file size read into memory on replay (`4 * MAX_CATCHUP_LOG_BYTES`,
/// 16 MiB) to defend against corrupted or externally bloated log files causing unbounded OOM.
pub(super) const MAX_CATCHUP_LOG_FILE_BYTES: usize = MAX_CATCHUP_LOG_BYTES * 4;

type BatchMap = BTreeMap<u64, (ReplicatedBatch, Bytes)>;

#[cfg(test)]
pub(super) type SyncHook = Arc<dyn Fn() + Send + Sync>;

/// Bounded 4 MiB durable local log storing `ReplicatedBatch`es and their pre-encoded frames
/// for peer catch-up and restart recovery.
pub(super) struct CatchupLog {
    pub(super) path: PathBuf,
    pub(super) append_file: Option<File>,
    pub(super) batches: BatchMap,
    pub(super) approx_bytes: usize,
    pub(super) wal_syncs: Arc<AtomicU64>,
    #[cfg(test)]
    pub(super) sync_hook: Option<SyncHook>,
}

pub(super) fn batch_entry_term(batch: &ReplicatedBatch) -> AuthorityTerm {
    batch
        .entries
        .last()
        .map_or(batch.term, |e| AuthorityTerm(e.epoch))
}

fn encode_frame(batch: &ReplicatedBatch) -> Result<Bytes> {
    let payload = serde_json::to_vec(batch).map_err(backend)?;
    let frame_len = FRAME_HEADER_BYTES.saturating_add(payload.len());
    if frame_len > MAX_CATCHUP_LOG_BYTES {
        return Err(Error::ResourceExhausted(
            "single replicated batch exceeds 4 MiB catch-up log bound".into(),
        ));
    }
    let checksum = blake3::hash(&payload);
    let mut frame = Vec::with_capacity(frame_len);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(checksum.as_bytes());
    frame.extend_from_slice(&payload);
    Ok(Bytes::from(frame))
}

enum DecodedFrame {
    Batch {
        order: u64,
        batch: ReplicatedBatch,
        frame: Bytes,
        next_pos: usize,
    },
    TruncatedTail,
}

fn decode_next_frame(raw: &[u8], frame_start: usize) -> Result<DecodedFrame> {
    if raw.len() - frame_start < FRAME_HEADER_BYTES {
        // Truncated tail frame after crash -> truncate cleanly.
        return Ok(DecodedFrame::TruncatedTail);
    }
    let Some(len_bytes) = raw
        .get(frame_start..frame_start + 4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
    else {
        return Ok(DecodedFrame::TruncatedTail);
    };
    let Some(checksum) = raw
        .get(frame_start + 4..frame_start + FRAME_HEADER_BYTES)
        .and_then(|s| <[u8; 32]>::try_from(s).ok())
    else {
        return Ok(DecodedFrame::TruncatedTail);
    };
    let len = u32::from_be_bytes(len_bytes) as usize;
    let payload_start = frame_start + FRAME_HEADER_BYTES;
    if len == 0 || len > MAX_CATCHUP_LOG_BYTES || raw.len() - payload_start < len {
        // Torn tail frame -> truncate cleanly.
        return Ok(DecodedFrame::TruncatedTail);
    }
    let frame_end = payload_start + len;
    let payload = &raw[payload_start..frame_end];
    if blake3::hash(payload).as_bytes() != &checksum {
        if frame_end == raw.len() {
            // Torn tail frame checksum mismatch -> truncate cleanly.
            return Ok(DecodedFrame::TruncatedTail);
        }
        return Err(Error::Corruption(
            "catchup.log mid-file BLAKE3 corruption detected".into(),
        ));
    }
    let batch: ReplicatedBatch = serde_json::from_slice(payload)
        .map_err(|_| Error::Corruption("corrupt ReplicatedBatch in catchup.log".into()))?;
    batch.validate()?;
    let order = batch.last_order();
    let frame = Bytes::copy_from_slice(&raw[frame_start..frame_end]);
    Ok(DecodedFrame::Batch {
        order,
        batch,
        frame,
        next_pos: frame_end,
    })
}

fn replay_log_file(path: &Path) -> Result<(BatchMap, usize)> {
    replay_log_file_bounded(path, MAX_CATCHUP_LOG_FILE_BYTES)
}

fn replay_log_file_bounded(path: &Path, max_bytes: usize) -> Result<(BatchMap, usize)> {
    let mut batches = BTreeMap::new();
    let mut approx_bytes = 0usize;
    let file = File::open(path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > max_bytes as u64 {
        return Err(Error::ResourceExhausted(format!(
            "catchup.log size ({meta_len} bytes) exceeds {max_bytes}-byte replay bound"
        )));
    }
    let mut raw = Vec::with_capacity(meta_len as usize);
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(Error::ResourceExhausted(format!(
            "catchup.log read ({} bytes) exceeds {max_bytes}-byte replay bound",
            raw.len()
        )));
    }

    let mut pos = 0usize;
    let mut valid_end = 0usize;
    while pos < raw.len() {
        match decode_next_frame(&raw, pos)? {
            DecodedFrame::TruncatedTail => break,
            DecodedFrame::Batch {
                order,
                batch,
                frame,
                next_pos,
            } => {
                approx_bytes += next_pos - pos;
                batches.insert(order, (batch, frame));
                pos = next_pos;
                valid_end = pos;
            }
        }
    }
    if valid_end < raw.len() {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(valid_end as u64)?;
        file.sync_all()?;
    }
    Ok((batches, approx_bytes))
}

impl CatchupLog {
    #[cfg(test)]
    pub(super) fn open(path: PathBuf) -> Result<Self> {
        Self::open_with_counter(path, Arc::new(AtomicU64::new(0)))
    }

    pub(super) fn open_with_counter(path: PathBuf, wal_syncs: Arc<AtomicU64>) -> Result<Self> {
        let (batches, approx_bytes) = if path.is_file() {
            replay_log_file(&path)?
        } else {
            (BTreeMap::new(), 0)
        };
        Ok(Self {
            path,
            append_file: None,
            batches,
            approx_bytes,
            wal_syncs,
            #[cfg(test)]
            sync_hook: None,
        })
    }

    fn ensure_append_file(&mut self) -> io::Result<&mut File> {
        if let Some(ref mut file) = self.append_file {
            return Ok(file);
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        Ok(self.append_file.insert(file))
    }

    pub(super) fn last_cursor(
        &self,
        fallback_order: u64,
        fallback_term: u64,
    ) -> (u64, AuthorityTerm) {
        if let Some((&order, (batch, _))) = self.batches.last_key_value() {
            (order, batch_entry_term(batch))
        } else {
            (fallback_order, AuthorityTerm(fallback_term))
        }
    }

    pub(super) fn earliest_order(&self) -> u64 {
        self.batches
            .first_key_value()
            .map_or(0, |(_, (b, _))| b.first_order())
    }

    pub(super) fn term_at(
        &self,
        order: u64,
        applied_order: u64,
        applied_term: u64,
    ) -> Option<AuthorityTerm> {
        if order == 0 {
            return Some(AuthorityTerm::ZERO);
        }
        if let Some((batch, _)) = self.batches.get(&order) {
            return Some(batch_entry_term(batch));
        }
        if order == applied_order {
            return Some(AuthorityTerm(applied_term));
        }
        None
    }

    pub(super) fn get(&self, order: u64) -> Option<&ReplicatedBatch> {
        self.batches.get(&order).map(|(batch, _)| batch)
    }

    pub(super) fn append(&mut self, batch: ReplicatedBatch, committed_order: u64) -> Result<()> {
        let frame = encode_frame(&batch)?;
        let frame_len = frame.len();
        let order = batch.last_order();
        if let Some((_, prev)) = self.batches.insert(order, (batch, frame.clone())) {
            self.approx_bytes = self.approx_bytes.saturating_sub(prev.len());
        }
        self.approx_bytes = self.approx_bytes.saturating_add(frame_len);

        if self.approx_bytes > MAX_CATCHUP_LOG_BYTES {
            self.compact_and_rewrite(committed_order)?;
        } else {
            #[cfg(test)]
            let sync_hook = self.sync_hook.clone();
            let file = self.ensure_append_file()?;
            file.write_all(&frame)?;
            #[cfg(test)]
            if let Some(hook) = sync_hook {
                hook();
            }
            file.sync_all()?;
            self.wal_syncs.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Remove all uncommitted batches with `order >= from_order` and rewrite `catchup.log` durably.
    pub(super) fn truncate_from(&mut self, from_order: u64, committed_order: u64) -> Result<()> {
        if from_order <= committed_order {
            return Err(Error::Conflict(
                "cannot truncate committed Raft log entries".into(),
            ));
        }
        let removed = self.batches.split_off(&from_order);
        if !removed.is_empty() {
            self.rewrite_file()?;
        }
        Ok(())
    }

    fn compact_and_rewrite(&mut self, committed_order: u64) -> Result<()> {
        // Evict oldest committed entries until total size fits within MAX_CATCHUP_LOG_BYTES.
        while self.approx_bytes > MAX_CATCHUP_LOG_BYTES {
            let oldest_committed = self
                .batches
                .keys()
                .next()
                .copied()
                .filter(|&ord| ord <= committed_order);
            let Some(ord) = oldest_committed else {
                break;
            };
            if let Some((_, frame)) = self.batches.remove(&ord) {
                self.approx_bytes = self.approx_bytes.saturating_sub(frame.len());
            }
        }
        self.rewrite_file()
    }

    fn rewrite_file(&mut self) -> Result<()> {
        let tmp = self.path.with_extension("log.tmp");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        let mut total = 0usize;
        for (_, frame) in self.batches.values() {
            file.write_all(frame)?;
            total += frame.len();
        }
        #[cfg(test)]
        if let Some(hook) = &self.sync_hook {
            hook();
        }
        file.sync_all()?;
        self.wal_syncs.fetch_add(1, Ordering::Relaxed);
        drop(file);
        // Drop the persistent append handle before rename so subsequent appends open the new inode.
        self.append_file = None;
        fs::rename(&tmp, &self.path)?;
        if let Some(parent) = self.path.parent()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        self.approx_bytes = total;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn replay_log_file_rejects_oversized_file_without_unbounded_read() {
        let dir = tempdir().unwrap();

        // Sparse file exceeding MAX_CATCHUP_LOG_FILE_BYTES fails closed on CatchupLog::open.
        let sparse_path = dir.path().join("oversized.log");
        let sparse = File::create(&sparse_path).unwrap();
        sparse
            .set_len((MAX_CATCHUP_LOG_FILE_BYTES + 1) as u64)
            .unwrap();
        drop(sparse);
        assert!(matches!(
            CatchupLog::open(sparse_path),
            Err(Error::ResourceExhausted(_))
        ));

        // Real file exceeding a tight custom bound also fails closed via replay_log_file_bounded.
        let small_path = dir.path().join("bounded.log");
        fs::write(&small_path, [0xABu8; 65]).unwrap();
        assert!(matches!(
            replay_log_file_bounded(&small_path, 64),
            Err(Error::ResourceExhausted(_))
        ));
    }
}
