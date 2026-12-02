//! Bounded 32 MiB circular telemetry ring buffer (`telemetry.ring`) and `P2` 60-second
//! `_gamja_ops` rollup aggregator/downsampler (`b"\x82ops/{1m,5m,1h}/..."`).
#![forbid(unsafe_code)]

use model::{Error, Result};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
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
const RING_HEADER_MAGIC: &[u8; 8] = b"GJTRING1";
const RING_HEADER_BYTES: usize = 64;
const RECORD_MAGIC: &[u8; 4] = b"TR01";
const RECORD_HEADER_BYTES: usize = 56;
const SCAN_CHUNK_BYTES: usize = 64 * 1024;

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

struct RingState {
    file: File,
    write_pos: u64,
    next_seq: u64,
    file_len: u64,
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
                "telemetry.ring capacity must be between 4 KiB and 32 MiB",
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
        Ok(self.state.lock().map_err(|_| lock_poisoned())?.file_len)
    }

    pub fn next_seq(&self) -> Result<u64> {
        Ok(self.state.lock().map_err(|_| lock_poisoned())?.next_seq)
    }

    /// Append a bounded record, wrapping cleanly over oldest records when reaching the ceiling.
    pub fn append(&self, timestamp_ms: u64, payload: &[u8]) -> Result<u64> {
        validate_ring_payload(payload, self.data_capacity)?;
        let mut state = self.state.lock().map_err(|_| lock_poisoned())?;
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
        let Ok(mut state) = self.state.try_lock() else {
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
        let mut state = self.state.lock().map_err(|_| lock_poisoned())?;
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
        let mut state = self.state.lock().map_err(|_| lock_poisoned())?;
        state.file.flush()?;
        Ok(())
    }
}

fn lock_poisoned() -> Error {
    Error::OutcomeUnknown("telemetry.ring lock poisoned".into())
}

fn validate_ring_payload(payload: &[u8], data_capacity: u64) -> Result<()> {
    if payload.len() > MAX_RING_RECORD_BYTES {
        return Err(Error::InvalidArgument(
            "telemetry.ring record exceeds 64 KiB cap",
        ));
    }
    let rec_len = RECORD_HEADER_BYTES + payload.len();
    if rec_len as u64 > data_capacity {
        return Err(Error::InvalidArgument(
            "telemetry.ring record exceeds ring data capacity",
        ));
    }
    Ok(())
}

fn append_locked(
    state: &mut RingState,
    capacity_bytes: u64,
    data_capacity: u64,
    timestamp_ms: u64,
    payload: &[u8],
) -> Result<u64> {
    let rec_len = (RECORD_HEADER_BYTES + payload.len()) as u64;
    if state.write_pos + rec_len > data_capacity {
        // Zero-fill trailing tail gap (<= 64 KiB) before wrapping to offset 0.
        let tail_gap = data_capacity.saturating_sub(state.write_pos) as usize;
        if tail_gap > 0 && RING_HEADER_BYTES as u64 + state.write_pos < state.file_len {
            let writable_gap = tail_gap.min(
                state
                    .file_len
                    .saturating_sub(RING_HEADER_BYTES as u64 + state.write_pos)
                    as usize,
            );
            if writable_gap > 0 {
                state
                    .file
                    .seek(SeekFrom::Start(RING_HEADER_BYTES as u64 + state.write_pos))?;
                let zeros = vec![0u8; writable_gap];
                state.file.write_all(&zeros)?;
            }
        }
        state.write_pos = 0;
    }

    let seq = state.next_seq;
    let abs_pos = RING_HEADER_BYTES as u64 + state.write_pos;
    let hdr = encode_record_header(seq, timestamp_ms, payload)?;
    state.file.seek(SeekFrom::Start(abs_pos))?;
    state.file.write_all(&hdr)?;
    state.file.write_all(payload)?;

    state.write_pos += rec_len;
    state.next_seq = seq.saturating_add(1);
    let end_abs = RING_HEADER_BYTES as u64 + state.write_pos;
    if end_abs > state.file_len {
        state.file_len = end_abs.min(capacity_bytes);
    }

    write_ring_header(
        &mut state.file,
        capacity_bytes,
        state.write_pos,
        state.next_seq,
    )?;
    state.file.flush()?;
    Ok(seq)
}

struct RingHeader {
    capacity_bytes: u64,
    _write_pos: u64,
    next_seq: u64,
}

fn write_ring_header(
    file: &mut File,
    capacity_bytes: u64,
    write_pos: u64,
    next_seq: u64,
) -> Result<()> {
    let mut buf = [0u8; RING_HEADER_BYTES];
    buf[0..8].copy_from_slice(RING_HEADER_MAGIC);
    buf[8..16].copy_from_slice(&capacity_bytes.to_le_bytes());
    buf[16..24].copy_from_slice(&write_pos.to_le_bytes());
    buf[24..32].copy_from_slice(&next_seq.to_le_bytes());
    let digest = blake3::hash(&buf[0..32]);
    buf[32..64].copy_from_slice(digest.as_bytes());
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&buf)?;
    Ok(())
}

fn read_ring_header(file: &mut File) -> Option<RingHeader> {
    let mut buf = [0u8; RING_HEADER_BYTES];
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_exact(&mut buf).ok()?;
    if &buf[0..8] != RING_HEADER_MAGIC {
        return None;
    }
    let expected = blake3::hash(&buf[0..32]);
    if expected.as_bytes() != &buf[32..64] {
        return None;
    }
    Some(RingHeader {
        capacity_bytes: u64::from_le_bytes(buf[8..16].try_into().ok()?),
        _write_pos: u64::from_le_bytes(buf[16..24].try_into().ok()?),
        next_seq: u64::from_le_bytes(buf[24..32].try_into().ok()?),
    })
}

#[derive(Clone, Copy)]
struct ParsedRecordHeader {
    seq: u64,
    timestamp_ms: u64,
    payload_len: usize,
}

fn encode_record_header(
    seq: u64,
    timestamp_ms: u64,
    payload: &[u8],
) -> Result<[u8; RECORD_HEADER_BYTES]> {
    let payload_len = model::binary::checked_u32_len(payload.len(), "telemetry_ring_payload")?;
    let mut hdr = [0u8; RECORD_HEADER_BYTES];
    hdr[0..4].copy_from_slice(RECORD_MAGIC);
    hdr[4..12].copy_from_slice(&seq.to_le_bytes());
    hdr[12..20].copy_from_slice(&timestamp_ms.to_le_bytes());
    hdr[20..24].copy_from_slice(&payload_len.to_le_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hdr[0..24]);
    hasher.update(payload);
    hdr[24..56].copy_from_slice(hasher.finalize().as_bytes());
    Ok(hdr)
}

fn verify_record(hdr_bytes: &[u8], payload: &[u8]) -> Option<ParsedRecordHeader> {
    if hdr_bytes.len() != RECORD_HEADER_BYTES || &hdr_bytes[0..4] != RECORD_MAGIC {
        return None;
    }
    let seq = u64::from_le_bytes(hdr_bytes[4..12].try_into().ok()?);
    let timestamp_ms = u64::from_le_bytes(hdr_bytes[12..20].try_into().ok()?);
    let payload_len = u32::from_le_bytes(hdr_bytes[20..24].try_into().ok()?) as usize;
    if seq == 0 || payload_len != payload.len() || payload_len > MAX_RING_RECORD_BYTES {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hdr_bytes[0..24]);
    hasher.update(payload);
    if hasher.finalize().as_bytes() != &hdr_bytes[24..56] {
        return None;
    }
    Some(ParsedRecordHeader {
        seq,
        timestamp_ms,
        payload_len,
    })
}

fn scan_ring_metadata(
    file: &mut File,
    file_len: u64,
    capacity_bytes: u64,
) -> Result<(RingRecoveryStats, u64, Option<u64>)> {
    let effective_len = file_len.min(capacity_bytes);
    let mut stats = RingRecoveryStats::default();
    let mut max_seq = 0u64;
    let mut max_end_abs: Option<u64> = None;
    let mut last_valid_end = RING_HEADER_BYTES as u64;

    scan_ring_records(
        file,
        effective_len,
        || stats.corrupted_tails_skipped += 1,
        |rec_abs, parsed, _| {
            stats.recovered_records += 1;
            let end_abs = rec_abs + parsed.payload_len as u64 + RECORD_HEADER_BYTES as u64;
            last_valid_end = last_valid_end.max(end_abs);
            if parsed.seq > max_seq {
                max_seq = parsed.seq;
                max_end_abs = Some(end_abs);
            }
            Ok(())
        },
    )?;

    if max_end_abs.is_some() && last_valid_end < effective_len && stats.corrupted_tails_skipped == 0
    {
        let tail_len = (effective_len - last_valid_end).min(4096) as usize;
        if tail_len > 0 {
            let mut tail = vec![0u8; tail_len];
            file.seek(SeekFrom::Start(last_valid_end))?;
            file.read_exact(&mut tail)?;
            if tail.iter().any(|&b| b != 0) {
                stats.corrupted_tails_skipped += 1;
            }
        }
    }

    Ok((stats, max_seq, max_end_abs))
}

fn scan_ring_records(
    file: &mut File,
    effective_len: u64,
    mut on_corrupt: impl FnMut(),
    mut on_valid: impl FnMut(u64, ParsedRecordHeader, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut pos = RING_HEADER_BYTES as u64;
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES];
    let mut rec_buf = vec![0u8; RECORD_HEADER_BYTES + MAX_RING_RECORD_BYTES];

    while pos + 4 <= effective_len {
        let to_read = ((effective_len - pos) as usize).min(buf.len());
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut buf[..to_read])?;

        let mut idx = 0usize;
        let mut advanced_record = false;
        while idx + 4 <= to_read {
            if &buf[idx..idx + 4] != RECORD_MAGIC {
                idx += 1;
                continue;
            }
            let rec_abs = pos + idx as u64;
            if rec_abs + RECORD_HEADER_BYTES as u64 > effective_len {
                on_corrupt();
                pos = effective_len;
                advanced_record = true;
                break;
            }
            file.seek(SeekFrom::Start(rec_abs))?;
            file.read_exact(&mut rec_buf[..RECORD_HEADER_BYTES])?;
            let payload_len = model::binary::read_u32_le(&rec_buf[20..24])? as usize;
            let total_len = RECORD_HEADER_BYTES + payload_len;
            if payload_len > MAX_RING_RECORD_BYTES || rec_abs + total_len as u64 > effective_len {
                on_corrupt();
                idx += 1;
                continue;
            }
            file.read_exact(&mut rec_buf[RECORD_HEADER_BYTES..total_len])?;
            if let Some(parsed) = verify_record(
                &rec_buf[..RECORD_HEADER_BYTES],
                &rec_buf[RECORD_HEADER_BYTES..total_len],
            ) {
                on_valid(rec_abs, parsed, &rec_buf[RECORD_HEADER_BYTES..total_len])?;
                pos = rec_abs + total_len as u64;
                advanced_record = true;
                break;
            }
            on_corrupt();
            idx += 1;
        }
        if !advanced_record {
            let step = to_read.saturating_sub(3);
            if step == 0 {
                break;
            }
            pos += step as u64;
        }
    }
    Ok(())
}
