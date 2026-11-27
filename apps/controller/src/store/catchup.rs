use super::{MAX_CATCHUP_LOG_BYTES, backend};
use bytes::Bytes;
use contracts::replication::{AuthorityTerm, ReplicatedBatch};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(test)]
pub(super) type SyncHook = Arc<dyn Fn() + Send + Sync>;

/// Bounded 4 MiB durable local log storing `ReplicatedBatch`es and their pre-encoded frames
/// for peer catch-up and restart recovery.
pub(super) struct CatchupLog {
    pub(super) path: PathBuf,
    pub(super) append_file: Option<File>,
    pub(super) batches: BTreeMap<u64, (ReplicatedBatch, Bytes)>,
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
    let frame_len = 36usize.saturating_add(payload.len());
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

impl CatchupLog {
    #[cfg(test)]
    pub(super) fn open(path: PathBuf) -> Result<Self> {
        Self::open_with_counter(path, Arc::new(AtomicU64::new(0)))
    }

    pub(super) fn open_with_counter(path: PathBuf, wal_syncs: Arc<AtomicU64>) -> Result<Self> {
        let mut batches = BTreeMap::new();
        let mut approx_bytes = 0usize;
        if path.is_file() {
            let mut file = File::open(&path)?;
            let mut raw = Vec::new();
            file.read_to_end(&mut raw)?;
            let mut pos = 0usize;
            let mut valid_end = 0usize;
            while pos < raw.len() {
                if raw.len() - pos < 36 {
                    // Truncated tail frame after crash -> truncate cleanly.
                    break;
                }
                let frame_start = pos;
                let Some(len_bytes) = raw
                    .get(pos..pos + 4)
                    .and_then(|s| <[u8; 4]>::try_from(s).ok())
                else {
                    break;
                };
                let Some(checksum) = raw
                    .get(pos + 4..pos + 36)
                    .and_then(|s| <[u8; 32]>::try_from(s).ok())
                else {
                    break;
                };
                let len = u32::from_be_bytes(len_bytes) as usize;
                pos += 36;
                if len == 0 || len > MAX_CATCHUP_LOG_BYTES || raw.len() - pos < len {
                    // Torn tail frame -> truncate cleanly.
                    break;
                }
                let payload = &raw[pos..pos + len];
                if blake3::hash(payload).as_bytes() != &checksum {
                    if pos + len == raw.len() {
                        // Torn tail frame checksum mismatch -> truncate cleanly.
                        break;
                    }
                    return Err(Error::Corruption(
                        "catchup.log mid-file BLAKE3 corruption detected".into(),
                    ));
                }
                let batch: ReplicatedBatch = serde_json::from_slice(payload).map_err(|_| {
                    Error::Corruption("corrupt ReplicatedBatch in catchup.log".into())
                })?;
                batch.validate()?;
                let order = batch.last_order();
                let frame_end = pos + len;
                let frame = Bytes::copy_from_slice(&raw[frame_start..frame_end]);
                batches.insert(order, (batch, frame));
                approx_bytes += frame_end - frame_start;
                pos = frame_end;
                valid_end = pos;
            }
            if valid_end < raw.len() {
                let file = OpenOptions::new().write(true).open(&path)?;
                file.set_len(valid_end as u64)?;
                file.sync_all()?;
            }
        }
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
