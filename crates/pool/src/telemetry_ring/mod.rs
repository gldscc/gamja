//! Bounded 32 MiB circular telemetry ring buffer (`telemetry.ring`) and `P2` 60-second
//! `_gamja_ops` rollup aggregator/downsampler (`b"\x82ops/{1m,5m,1h}/..."`).
#![forbid(unsafe_code)]

mod codec;
mod scan;

use codec::{
    RING_HEADER_BYTES, append_locked, read_ring_header, validate_ring_payload, write_ring_header,
};
use model::{Error, Result};
use parking_lot::Mutex;
use scan::{scan_ring_metadata, scan_ring_records};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

pub use crate::telemetry_rollup::{
    DownsampleReport, FlushReport, OPS_KEY_PREFIX, ROLLUP_1H_BUCKET_MS, ROLLUP_1H_PREFIX,
    ROLLUP_1H_TTL_SECS, ROLLUP_1M_BUCKET_MS, ROLLUP_1M_PREFIX, ROLLUP_1M_TTL_SECS,
    ROLLUP_5M_BUCKET_MS, ROLLUP_5M_PREFIX, ROLLUP_5M_TTL_SECS, RollupBucket, RollupResolution,
    TelemetryRollupStore, TelemetrySample, decode_rollup_key, encode_rollup_key,
};

/// Fixed maximum size ceiling for `telemetry.ring` (32 MiB).
pub const TELEMETRY_RING_CAPACITY_BYTES: usize = 32 * 1024 * 1024;
/// Minimum valid circular ring buffer capacity (4 KiB).
pub const MIN_TELEMETRY_RING_CAPACITY_BYTES: usize = 4096;
/// Maximum payload bytes for a single ring record (64 KiB) to bound memory usage.
pub const MAX_RING_RECORD_BYTES: usize = 64 * 1024;

const RING_FILE_NAME: &str = "telemetry.ring";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingRecoveryStats {
    pub recovered_records: usize,
    pub corrupted_tails_skipped: usize,
    pub truncated_bytes: u64,
}

pub(super) struct RingState {
    pub(super) file: File,
    pub(super) write_pos: u64,
    pub(super) next_seq: u64,
    pub(super) file_len: u64,
}

/// File-backed (`<state_dir>/telemetry.ring`) bounded fixed-size circular ring buffer.
/// Enforces an exact capacity ceiling (<= 32 MiB), recovers cleanly from partial or
/// corrupted tails, allocates strictly bounded memory, and never blocks on Store/Raft I/O.
pub struct TelemetryRingBuffer {
    path: PathBuf,
    capacity_bytes: usize,
    data_capacity: u64,
    recovery_stats: RingRecoveryStats,
    state: Mutex<RingState>,
}

impl TelemetryRingBuffer {
    /// Open or create `<state_dir>/telemetry.ring` with the 32 MiB fixed ceiling.
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_capacity(state_dir, TELEMETRY_RING_CAPACITY_BYTES)
    }

    /// Open or create `<state_dir>/telemetry.ring` with an explicit ceiling `<= 32 MiB`.
    pub fn open_with_capacity(state_dir: impl AsRef<Path>, capacity_bytes: usize) -> Result<Self> {
        if !(MIN_TELEMETRY_RING_CAPACITY_BYTES..=TELEMETRY_RING_CAPACITY_BYTES)
            .contains(&capacity_bytes)
        {
            return Err(Error::InvalidArgument(
                "telemetry.ring capacity must be between 4 KiB and 32 MiB".into(),
            ));
        }
        let dir = state_dir.as_ref();
        fs::create_dir_all(dir)?;
        let path = dir.join(RING_FILE_NAME);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        let data_capacity = (capacity_bytes - RING_HEADER_BYTES) as u64;
        let mut file_len = file.metadata()?.len();
        let mut recovery_stats = RingRecoveryStats::default();

        if file_len > capacity_bytes as u64 {
            recovery_stats.truncated_bytes = file_len - capacity_bytes as u64;
            file.set_len(capacity_bytes as u64)?;
            file_len = capacity_bytes as u64;
        }

        let (write_pos, next_seq) = if file_len < RING_HEADER_BYTES as u64 {
            file.set_len(RING_HEADER_BYTES as u64)?;
            file_len = RING_HEADER_BYTES as u64;
            write_ring_header(&mut file, capacity_bytes as u64, 0, 1)?;
            (0u64, 1u64)
        } else {
            let (scan_stats, max_seq, max_end_abs) =
                scan_ring_metadata(&mut file, file_len, capacity_bytes as u64)?;
            recovery_stats.recovered_records = scan_stats.recovered_records;
            recovery_stats.corrupted_tails_skipped = scan_stats.corrupted_tails_skipped;

            let (write_pos, next_seq) = if let Some(end_abs) = max_end_abs {
                (
                    end_abs - RING_HEADER_BYTES as u64,
                    max_seq.saturating_add(1),
                )
            } else {
                // Header may still hold sequence continuity even if all records were corrupted.
                let hdr_seq = read_ring_header(&mut file)
                    .filter(|h| h.capacity_bytes == capacity_bytes as u64)
                    .map_or(1, |h| h.next_seq.max(1));
                (0u64, hdr_seq)
            };
            write_ring_header(&mut file, capacity_bytes as u64, write_pos, next_seq)?;
            (write_pos, next_seq)
        };

        Ok(Self {
            path,
            capacity_bytes,
            data_capacity,
            recovery_stats,
            state: Mutex::new(RingState {
                file,
                write_pos,
                next_seq,
                file_len,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub const fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }
    pub fn recovery_stats(&self) -> RingRecoveryStats {
        self.recovery_stats
    }

    pub fn file_len(&self) -> Result<u64> {
        Ok(self.state.lock().file_len)
    }

    pub fn next_seq(&self) -> Result<u64> {
        Ok(self.state.lock().next_seq)
    }

    /// Append a bounded record, wrapping cleanly over oldest records when reaching the ceiling.
    pub fn append(&self, timestamp_ms: u64, payload: &[u8]) -> Result<u64> {
        validate_ring_payload(payload, self.data_capacity)?;
        let mut state = self.state.lock();
        append_locked(
            &mut state,
            self.capacity_bytes as u64,
            self.data_capacity,
            timestamp_ms,
            payload,
        )
    }

    /// Non-blocking append that uses `try_lock` and returns `Ok(None)` if contended.
    pub fn try_append(&self, timestamp_ms: u64, payload: &[u8]) -> Result<Option<u64>> {
        validate_ring_payload(payload, self.data_capacity)?;
        let Some(mut state) = self.state.try_lock() else {
            return Ok(None);
        };
        append_locked(
            &mut state,
            self.capacity_bytes as u64,
            self.data_capacity,
            timestamp_ms,
            payload,
        )
        .map(Some)
    }

    /// Read up to `max_records` newest valid records in chronological `seq` order.
    pub fn read_recent(&self, max_records: usize) -> Result<Vec<RingRecord>> {
        self.read_filtered(None, max_records)
    }

    /// Read up to `max_records` valid records with `seq > after_seq` in `seq` order.
    pub fn read_since(&self, after_seq: u64, max_records: usize) -> Result<Vec<RingRecord>> {
        self.read_filtered(Some(after_seq), max_records)
    }

    fn read_filtered(&self, after_seq: Option<u64>, max_records: usize) -> Result<Vec<RingRecord>> {
        if max_records == 0 {
            return Ok(Vec::new());
        }
        let mut state = self.state.lock();
        let file_len = state.file_len.min(self.capacity_bytes as u64);
        let mut kept: BTreeMap<u64, RingRecord> = BTreeMap::new();
        scan_ring_records(
            &mut state.file,
            file_len,
            || {},
            |_, rec_hdr, payload| {
                if let Some(after) = after_seq
                    && rec_hdr.seq <= after
                {
                    return Ok(());
                }
                kept.insert(
                    rec_hdr.seq,
                    RingRecord {
                        seq: rec_hdr.seq,
                        timestamp_ms: rec_hdr.timestamp_ms,
                        payload: payload.to_vec(),
                    },
                );
                if kept.len() > max_records {
                    if after_seq.is_some() {
                        let _ = kept.pop_last();
                    } else {
                        let _ = kept.pop_first();
                    }
                }
                Ok(())
            },
        )?;
        Ok(kept.into_values().collect())
    }

    pub fn flush(&self) -> Result<()> {
        let mut state = self.state.lock();
        state.file.flush()?;
        Ok(())
    }
}
