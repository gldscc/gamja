use super::MAX_CATCHUP_LOG_BYTES;
use contracts::replication::{
    AuthorityTerm, ReplicatedBatch,
    codec::{decode_batch, encode_batch},
};
use model::{
    Error, Result,
    binary::{
        Magic,
        frame::{self, FrameScanStep, TailPolicy},
    },
};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const FRAME_MAGIC: &[u8; 8] = &Magic::ControllerCatchupFrame.as_8();
const FRAME_HEADER_BYTES: usize = frame::header_len(FRAME_MAGIC.len());

/// Hard ceiling on `catchup.log` file size read into memory on replay (`4 * MAX_CATCHUP_LOG_BYTES`,
/// 16 MiB) to defend against corrupted or externally bloated log files causing unbounded OOM.
pub(super) const MAX_CATCHUP_LOG_FILE_BYTES: usize = MAX_CATCHUP_LOG_BYTES * 4;

type BatchMap = BTreeMap<u64, (ReplicatedBatch, Arc<[u8]>)>;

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

fn encode_frame(batch: &ReplicatedBatch) -> Result<Arc<[u8]>> {
    let body = encode_batch(batch)?;
    let max_body_bytes = MAX_CATCHUP_LOG_BYTES.saturating_sub(FRAME_HEADER_BYTES);
    if body.len() > max_body_bytes {
        return Err(Error::ResourceExhausted(
            "single replicated batch exceeds 4 MiB catch-up log bound".into(),
        ));
    }
    let frame = frame::encode(FRAME_MAGIC, &body, max_body_bytes, "catchup_batch")?;
    Ok(Arc::from(frame))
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
        return Err(Error::ResourceExhausted(
            format!("catchup.log size ({meta_len} bytes) exceeds {max_bytes}-byte replay bound")
                .into(),
        ));
    }
    let mut raw = Vec::with_capacity(meta_len as usize);
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(Error::ResourceExhausted(
            format!(
                "catchup.log read ({} bytes) exceeds {max_bytes}-byte replay bound",
                raw.len()
            )
            .into(),
        ));
    }

    let mut pos = 0usize;
    let mut valid_end = 0usize;
    let max_body_bytes = MAX_CATCHUP_LOG_BYTES.saturating_sub(FRAME_HEADER_BYTES);
    while pos < raw.len() {
        match frame::scan(&raw, pos, FRAME_MAGIC, max_body_bytes, TailPolicy::Truncate)? {
            FrameScanStep::TruncateTail { .. } => break,
            FrameScanStep::Frame {
                header: body,
                next_offset,
                ..
            } => {
                let next_pos = usize::try_from(next_offset)
                    .map_err(|_| Error::Corruption("catchup.log frame offset overflow".into()))?;
                let batch = decode_batch(body)?;
                let order = batch.last_order();
                let frame: Arc<[u8]> = Arc::from(&raw[pos..next_pos]);
                approx_bytes += next_pos - pos;
                batches.insert(order, (batch, frame));
                pos = next_pos;
                valid_end = pos;
            }
        }
    }
    if valid_end < raw.len() {
        let file = OpenOptions::new().write(true).open(path)?;
        frame::truncate(&file, valid_end as u64)?;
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
        if let Some((_, prev)) = self.batches.insert(order, (batch, Arc::clone(&frame))) {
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
            file.sync_data()?;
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
        model::fs::atomic_rename(&tmp, &self.path)?;
        self.approx_bytes = total;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use contracts::replication::{ReplicaGroupId, ReplicaId, ReplicatedEntry};
    use model::ChunkId;
    use std::fs;
    use tempfile::tempdir;

    fn sample_batch(order: u64) -> ReplicatedBatch {
        let payload = Bytes::from(vec![(order & 0xff) as u8; 64]);
        let prev = order.saturating_sub(1);
        ReplicatedBatch {
            group: ReplicaGroupId([7; 16]),
            term: AuthorityTerm(1),
            leader: ReplicaId([1; 16]),
            prev_order: prev,
            prev_term: AuthorityTerm(if prev == 0 { 0 } else { 1 }),
            leader_commit: prev,
            entries: vec![ReplicatedEntry {
                order,
                epoch: 1,
                origin_incarnation: [1; 16],
                origin_sequence: order,
                mutation: b"CTL1".to_vec(),
                payload_hash: ChunkId::from_bytes(&payload),
                payload,
            }],
        }
    }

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

    #[test]
    fn replay_rejects_legacy_json_truncates_torn_tail_and_detects_mid_file_corruption() {
        let dir = tempdir().unwrap();
        let batch1 = sample_batch(1);
        let batch2 = sample_batch(2);

        // 1. Legacy raw JSON and legacy 36-byte framed JSON must fail closed with Corruption.
        let raw_json_path = dir.path().join("legacy-raw.log");
        fs::write(&raw_json_path, serde_json::to_vec(&batch1).unwrap()).unwrap();
        assert!(matches!(
            CatchupLog::open(raw_json_path),
            Err(Error::Corruption(_))
        ));

        let legacy_json_payload = serde_json::to_vec(&batch1).unwrap();
        let mut legacy_framed = Vec::new();
        legacy_framed.extend_from_slice(&(legacy_json_payload.len() as u32).to_be_bytes());
        legacy_framed.extend_from_slice(blake3::hash(&legacy_json_payload).as_bytes());
        legacy_framed.extend_from_slice(&legacy_json_payload);
        let legacy_framed_path = dir.path().join("legacy-framed.log");
        fs::write(&legacy_framed_path, &legacy_framed).unwrap();
        assert!(matches!(
            CatchupLog::open(legacy_framed_path),
            Err(Error::Corruption(_))
        ));

        // 2. Torn trailing frame (truncated bytes or tail checksum mismatch) truncates cleanly.
        let torn_path = dir.path().join("torn-tail.log");
        {
            let mut log = CatchupLog::open(torn_path.clone()).unwrap();
            log.append(batch1.clone(), 0).unwrap();
            log.append(batch2.clone(), 1).unwrap();
        }
        let full_bytes = model::fs::read_bounded(&torn_path, MAX_CATCHUP_LOG_BYTES).unwrap();
        let frame1_len = encode_frame(&batch1).unwrap().len();

        // Truncated second frame body -> recovers batch 1 and truncates file to frame1_len.
        fs::write(&torn_path, &full_bytes[..full_bytes.len() - 5]).unwrap();
        let recovered = CatchupLog::open(torn_path.clone()).unwrap();
        assert_eq!(recovered.batches.len(), 1);
        assert!(recovered.get(1).is_some());
        assert_eq!(fs::metadata(&torn_path).unwrap().len(), frame1_len as u64);

        // Tail frame with corrupted checksum -> recovers batch 1 and truncates file to frame1_len.
        let mut bad_tail = full_bytes.clone();
        let last_byte = bad_tail.len() - 1;
        bad_tail[last_byte] ^= 0xFF;
        fs::write(&torn_path, &bad_tail).unwrap();
        let recovered_tail = CatchupLog::open(torn_path.clone()).unwrap();
        assert_eq!(recovered_tail.batches.len(), 1);
        assert!(recovered_tail.get(1).is_some());
        assert_eq!(fs::metadata(&torn_path).unwrap().len(), frame1_len as u64);

        // 3. Mid-file BLAKE3 corruption fails closed with Corruption.
        let mid_corrupt_path = dir.path().join("mid-corrupt.log");
        let mut mid_corrupt = full_bytes;
        mid_corrupt[FRAME_HEADER_BYTES] ^= 0xFF;
        fs::write(&mid_corrupt_path, &mid_corrupt).unwrap();
        assert!(matches!(
            CatchupLog::open(mid_corrupt_path),
            Err(Error::Corruption(_))
        ));
    }

    #[test]
    fn append_stores_shared_arc_frame_and_recovers_consistently() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("arc-frame.log");
        let syncs = Arc::new(AtomicU64::new(0));
        let mut log = CatchupLog::open_with_counter(path.clone(), Arc::clone(&syncs)).unwrap();

        let b1 = sample_batch(1);
        let b2 = sample_batch(2);
        log.append(b1.clone(), 0).unwrap();
        log.append(b2.clone(), 1).unwrap();
        assert_eq!(syncs.load(Ordering::Relaxed), 2);

        let (_, frame1) = log.batches.get(&1).unwrap();
        let (_, frame2) = log.batches.get(&2).unwrap();
        assert_eq!(Arc::strong_count(frame1), 1);
        assert_eq!(Arc::strong_count(frame2), 1);
        assert_eq!(
            frame1.as_ref(),
            encode_frame(&b1).unwrap().as_ref(),
            "stored Arc<[u8]> frame must match encoded wire frame"
        );
        assert_eq!(log.approx_bytes, frame1.len() + frame2.len());
        assert_eq!(
            fs::metadata(&path).unwrap().len() as usize,
            log.approx_bytes
        );

        let reopened = CatchupLog::open(path).unwrap();
        assert_eq!(reopened.batches.len(), 2);
        assert_eq!(reopened.get(1).unwrap().term, b1.term);
        assert_eq!(reopened.get(2).unwrap().last_order(), 2);
    }
}
