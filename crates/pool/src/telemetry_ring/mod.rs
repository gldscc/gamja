//! Bounded 32 MiB circular telemetry ring buffer (`telemetry.ring`) and `P2` 60-second
//! `_gamja_ops` rollup aggregator/downsampler (`b"\x82ops/{1m,5m,1h}/..."`).
#![forbid(unsafe_code)]

mod codec;
mod scan;

use codec::{
    RING_HEADER_BYTES, RingHeader, append_locked, read_ring_header, validate_ring_payload,
    write_ring_header,
};
use model::{Error, Result};
use parking_lot::Mutex;
use scan::{scan_ring_metadata, scan_ring_records};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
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

/// Best-effort inspection of an existing ring, without write or recovery privileges.
#[derive(Debug)]
pub struct RingInspection {
    pub capacity_bytes: u64,
    pub next_seq: u64,
    pub recovery_stats: RingRecoveryStats,
    pub recent_records: Vec<RingRecord>,
}

pub(super) struct RingState {
    pub(super) file: File,
    header: RingHeader,
    pub(super) write_pos: u64,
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

        let (header, write_pos) = if file_len < RING_HEADER_BYTES as u64 {
            // No record area remains, and a truncation into the header could
            // have removed the newest reservation. Start a new incarnation.
            let mut identity = [0u8; 16];
            getrandom::fill(&mut identity).map_err(Error::backend)?;
            let header = RingHeader {
                identity,
                capacity_bytes: capacity_bytes as u64,
                next_seq: 1,
                generation: 0,
            };
            file.set_len(0)?;
            write_ring_header(&mut file, &header)?;
            file.set_len(RING_HEADER_BYTES as u64)?;
            file_len = RING_HEADER_BYTES as u64;
            (header, 0)
        } else {
            // With neither slot valid, retained records cannot be attributed
            // to an incarnation. Never give those records a new identity.
            let mut header = read_ring_header(&mut file)?;
            let (scan_stats, max_seq, max_end_abs) =
                scan_ring_metadata(&mut file, file_len, capacity_bytes as u64)?;
            recovery_stats.recovered_records = scan_stats.recovered_records;
            recovery_stats.corrupted_tails_skipped = scan_stats.corrupted_tails_skipped;

            let write_pos = max_end_abs.map_or(0, |end| end - RING_HEADER_BYTES as u64);
            header.recover(&mut file, capacity_bytes as u64, max_seq)?;
            (header, write_pos)
        };
        file.sync_all()?;
        model::fs::sync_dir(dir)?;

        Ok(Self {
            path,
            capacity_bytes,
            data_capacity,
            recovery_stats,
            state: Mutex::new(RingState {
                file,
                header,
                write_pos,
                file_len,
            }),
        })
    }

    /// Inspect an existing ring using only a read-only file descriptor and its
    /// recorded capacity. No creation, truncation, or recovery writes occur.
    ///
    /// A live writer is not locked: this is a best-effort, checksum-validated
    /// view, not an atomic snapshot. Report invalid metadata, invalid lengths,
    /// I/O failures and observable concurrent appends instead of repairing the
    /// file. A partially overwritten record may be skipped after the writer
    /// reserves its sequence; corruption counts describe the observed scan.
    pub fn inspect(path: impl AsRef<Path>, max_records: usize) -> Result<RingInspection> {
        let path = path.as_ref();
        // Reject non-regular paths before opening (e.g. a FIFO could block).
        if !fs::metadata(path)?.is_file() {
            return Err(Error::InvalidArgument(
                "telemetry.ring is not a regular file".into(),
            ));
        }
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let header = read_ring_header(&mut file)
            .map_err(|_| Error::corruption("invalid or unreadable telemetry.ring header"))?;
        if !(MIN_TELEMETRY_RING_CAPACITY_BYTES as u64..=TELEMETRY_RING_CAPACITY_BYTES as u64)
            .contains(&header.capacity_bytes)
            || file_len < RING_HEADER_BYTES as u64
            || file_len > header.capacity_bytes
            || header.next_seq == 0
        {
            return Err(Error::corruption(
                "invalid telemetry.ring capacity, length or sequence",
            ));
        }

        let (recovery_stats, max_seq, _) =
            scan_ring_metadata(&mut file, file_len, header.capacity_bytes)?;
        let recent_records = read_filtered(&mut file, file_len, None, max_records)?;
        let after = read_ring_header(&mut file).map_err(|_| {
            Error::corruption("invalid or unreadable telemetry.ring header after scan")
        })?;
        let latest_seq = recent_records
            .last()
            .map_or(max_seq, |r| max_seq.max(r.seq));
        if header != after
            || file.metadata()?.len() != file_len
            || (header.next_seq != u64::MAX && latest_seq >= header.next_seq)
        {
            return Err(Error::conflict("telemetry.ring changed during inspection"));
        }

        Ok(RingInspection {
            capacity_bytes: header.capacity_bytes,
            next_seq: header.next_seq,
            recovery_stats,
            recent_records,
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

    /// Durable next-sequence watermark, or `u64::MAX` when exhausted.
    pub fn next_seq(&self) -> Result<u64> {
        Ok(self.state.lock().header.next_seq)
    }

    /// Persisted identity of this ring incarnation, unchanged by tail recovery.
    pub(crate) fn identity(&self) -> [u8; 16] {
        self.state.lock().header.identity
    }

    #[cfg(test)]
    pub(crate) fn interrupt_reservation_for_test(&self) -> Result<()> {
        codec::interrupt_reservation_for_test(&mut self.state.lock())
    }

    /// Append a bounded record, wrapping cleanly over oldest records when reaching the ceiling.
    /// Returns `ResourceExhausted` rather than reusing a sequence when the watermark is exhausted.
    pub fn append(&self, timestamp_ms: u64, payload: &[u8]) -> Result<u64> {
        validate_ring_payload(payload, self.data_capacity)?;
        let mut state = self.state.lock();
        append_locked(&mut state, self.data_capacity, timestamp_ms, payload)
    }

    /// Non-blocking append that uses `try_lock` and returns `Ok(None)` if contended.
    /// Has the same sequence exhaustion behavior as [`Self::append`].
    pub fn try_append(&self, timestamp_ms: u64, payload: &[u8]) -> Result<Option<u64>> {
        validate_ring_payload(payload, self.data_capacity)?;
        let Some(mut state) = self.state.try_lock() else {
            return Ok(None);
        };
        append_locked(&mut state, self.data_capacity, timestamp_ms, payload).map(Some)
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
        // The watermark normally bounds all valid sequences exclusively. At
        // saturation it also admits a recovered record at u64::MAX, although
        // the writer cannot reserve that sequence.
        let max_possible_seq = if state.header.next_seq == u64::MAX {
            u64::MAX
        } else {
            state.header.next_seq - 1
        };
        if after_seq.is_some_and(|after| after >= max_possible_seq) {
            return Ok(Vec::new());
        }
        let file_len = state.file_len.min(self.capacity_bytes as u64);
        read_filtered(&mut state.file, file_len, after_seq, max_records)
    }

    pub fn flush(&self) -> Result<()> {
        let state = self.state.lock();
        state.file.sync_data()?;
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    static MATERIALIZED_RECORDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn read_filtered(
    file: &mut File,
    file_len: u64,
    after_seq: Option<u64>,
    max_records: usize,
) -> Result<Vec<RingRecord>> {
    if max_records == 0 {
        return Ok(Vec::new());
    }
    let mut kept: BTreeMap<u64, RingRecord> = BTreeMap::new();
    scan_ring_records(
        file,
        file_len,
        || {},
        |_, rec_hdr, payload| {
            if let Some(after) = after_seq
                && rec_hdr.seq <= after
            {
                return Ok(());
            }
            if kept.len() == max_records {
                let outside_limit = if after_seq.is_some() {
                    kept.last_key_value()
                        .is_some_and(|(&last, _)| rec_hdr.seq > last)
                } else {
                    kept.first_key_value()
                        .is_some_and(|(&first, _)| rec_hdr.seq < first)
                };
                if outside_limit {
                    return Ok(());
                }
            }
            // Materialize only candidates that can enter the retained set.
            // Equal keys still replace the preceding physical record.
            #[cfg(test)]
            MATERIALIZED_RECORDS.with(|count| count.set(count.get() + 1));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn write_test_headers(file: &mut File, identity: [u8; 16], capacity: u64, next_seq: u64) {
        for generation in [0, 1] {
            write_ring_header(
                file,
                &RingHeader {
                    identity,
                    capacity_bytes: capacity,
                    next_seq,
                    generation,
                },
            )
            .unwrap();
        }
    }

    #[test]
    fn wrapped_reads_retain_only_eligible_records_and_skip_caught_up_scans() {
        use scan::SCAN_WINDOW_BYTES_READ;

        let dir = tempfile::tempdir().unwrap();
        let capacity = MIN_TELEMETRY_RING_CAPACITY_BYTES;
        // Four identical-size frames fit exactly. Seven appends arrange the
        // physical slots as [5, 6, 7, 4], not chronological order.
        let payload_len = (capacity - RING_HEADER_BYTES) / 4 - codec::RECORD_HEADER_BYTES;
        let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
        let record = |seq: u64| RingRecord {
            seq,
            timestamp_ms: seq * 10,
            payload: vec![seq as u8; payload_len],
        };
        for seq in 1..=7 {
            let expected = record(seq);
            assert_eq!(
                ring.append(expected.timestamp_ms, &expected.payload)
                    .unwrap(),
                seq
            );
        }
        assert_eq!(ring.file_len().unwrap(), capacity as u64);

        let check = |ring: &TelemetryRingBuffer| {
            MATERIALIZED_RECORDS.set(0);
            assert_eq!(ring.read_since(4, 2).unwrap(), [record(5), record(6)]);
            // 7 is above the retained range and 4 is at the cursor.
            assert_eq!(MATERIALIZED_RECORDS.get(), 2);

            MATERIALIZED_RECORDS.set(0);
            assert_eq!(ring.read_since(2, 2).unwrap(), [record(4), record(5)]);
            // A later physical record (4) can displace an earlier one (6).
            assert_eq!(MATERIALIZED_RECORDS.get(), 3);

            MATERIALIZED_RECORDS.set(0);
            assert_eq!(ring.read_recent(2).unwrap(), [record(6), record(7)]);
            // The final physical record (4) cannot enter the retained set.
            assert_eq!(MATERIALIZED_RECORDS.get(), 3);

            SCAN_WINDOW_BYTES_READ.set(0);
            MATERIALIZED_RECORDS.set(0);
            for after in [7, 8, u64::MAX] {
                assert!(ring.read_since(after, 2).unwrap().is_empty());
            }
            assert!(ring.read_since(3, 0).unwrap().is_empty());
            assert!(ring.read_recent(0).unwrap().is_empty());
            assert_eq!(SCAN_WINDOW_BYTES_READ.get(), 0);
            assert_eq!(MATERIALIZED_RECORDS.get(), 0);
        };
        check(&ring);
        drop(ring);

        let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
        assert_eq!(ring.recovery_stats().recovered_records, 4);
        assert_eq!(ring.next_seq().unwrap(), 8);
        check(&ring);
        let next = record(8);
        assert_eq!(ring.append(next.timestamp_ms, &next.payload).unwrap(), 8);
        assert_eq!(ring.read_recent(2).unwrap(), [record(7), next]);
    }

    #[test]
    fn telemetry_ring_recovery_preserves_acknowledged_cursor() {
        use std::io::{Seek, SeekFrom, Write};

        enum Damage {
            CorruptNewest,
            TruncateNewest,
            TruncateAll,
        }

        for damage in [
            Damage::CorruptNewest,
            Damage::TruncateNewest,
            Damage::TruncateAll,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let capacity = MIN_TELEMETRY_RING_CAPACITY_BYTES;
            let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
            let first = ring.append(1, b"survivor").unwrap();
            let prefix_len = ring.file_len().unwrap();
            let acknowledged = ring.append(2, b"newest").unwrap();
            let identity = ring.identity();
            let path = ring.path().to_owned();
            drop(ring);

            // Lose acknowledged record bytes while leaving the published
            // watermark intact. The scanner may recover one record or none.
            let mut file = OpenOptions::new().write(true).open(&path).unwrap();
            let expected_survivors: &[u64] = match damage {
                Damage::CorruptNewest => {
                    file.seek(SeekFrom::End(-1)).unwrap();
                    file.write_all(b"x").unwrap();
                    &[first]
                }
                Damage::TruncateNewest => {
                    file.set_len(prefix_len + codec::RECORD_HEADER_BYTES as u64)
                        .unwrap();
                    &[first]
                }
                Damage::TruncateAll => {
                    file.set_len(RING_HEADER_BYTES as u64).unwrap();
                    &[]
                }
            };
            file.sync_all().unwrap();
            drop(file);

            let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
            assert_eq!(ring.identity(), identity);
            assert_eq!(ring.next_seq().unwrap(), acknowledged + 1);
            assert_eq!(
                ring.read_recent(10)
                    .unwrap()
                    .iter()
                    .map(|record| record.seq)
                    .collect::<Vec<_>>(),
                expected_survivors
            );
            scan::SCAN_WINDOW_BYTES_READ.set(0);
            assert!(ring.read_since(acknowledged, 10).unwrap().is_empty());
            assert_eq!(scan::SCAN_WINDOW_BYTES_READ.get(), 0);
            let replacement = ring.append(3, b"replacement").unwrap();
            assert_eq!(replacement, acknowledged + 1);
            drop(ring);

            let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
            assert_eq!(ring.identity(), identity);
            assert_eq!(ring.next_seq().unwrap(), replacement + 1);
            assert_eq!(
                ring.read_since(acknowledged, 10).unwrap(),
                vec![RingRecord {
                    seq: replacement,
                    timestamp_ms: 3,
                    payload: b"replacement".to_vec(),
                }]
            );
        }
    }

    #[test]
    fn telemetry_ring_recovery_keeps_sequence_exhaustion_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let capacity = MIN_TELEMETRY_RING_CAPACITY_BYTES;
        let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
        let identity = ring.identity();
        let path = ring.path().to_owned();
        drop(ring);

        // Seed the last reservable sequence without iterating the sequence space.
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        write_test_headers(&mut file, identity, capacity as u64, u64::MAX - 1);
        let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
        let last = ring.append(1, b"last sequence").unwrap();
        assert_eq!(last, u64::MAX - 1);
        assert_eq!(ring.next_seq().unwrap(), u64::MAX);
        drop(ring);

        // A valid record ahead of the validated header advances the watermark
        // to exhaustion, just as a terminal header with no surviving records does.
        write_test_headers(&mut file, identity, capacity as u64, last);
        for lose_records in [false, true] {
            if lose_records {
                file.set_len(RING_HEADER_BYTES as u64).unwrap();
                file.sync_all().unwrap();
            }
            let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
            assert_eq!(ring.identity(), identity);
            assert_eq!(ring.next_seq().unwrap(), u64::MAX);
            let before = model::fs::read_bounded(&path, capacity).unwrap();
            assert!(matches!(
                ring.append(2, b"cannot reserve"),
                Err(Error::ResourceExhausted(_))
            ));
            assert!(matches!(
                ring.try_append(2, b"cannot reserve"),
                Err(Error::ResourceExhausted(_))
            ));
            assert_eq!(ring.next_seq().unwrap(), u64::MAX);
            assert_eq!(model::fs::read_bounded(&path, capacity).unwrap(), before);
            let inspection = TelemetryRingBuffer::inspect(&path, 10).unwrap();
            assert_eq!(inspection.next_seq, u64::MAX);
            if lose_records {
                assert!(inspection.recent_records.is_empty());
            } else {
                assert_eq!(inspection.recent_records.len(), 1);
                assert_eq!(inspection.recent_records[0].seq, last);
            }
            // At saturation the last reservable sequence is ambiguous: a
            // recovered terminal record could still be present.
            assert!(ring.read_since(last, 10).unwrap().is_empty());
            scan::SCAN_WINDOW_BYTES_READ.set(0);
            assert!(ring.read_since(u64::MAX, 10).unwrap().is_empty());
            assert_eq!(scan::SCAN_WINDOW_BYTES_READ.get(), 0);
        }
    }

    #[test]
    fn telemetry_ring_recovery_reads_terminal_record_at_saturated_watermark() {
        use std::io::{Seek, SeekFrom, Write};

        let dir = tempfile::tempdir().unwrap();
        let capacity = MIN_TELEMETRY_RING_CAPACITY_BYTES;
        let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
        let path = ring.path().to_owned();
        let identity = ring.identity();
        assert_eq!(ring.next_seq().unwrap(), 1);
        drop(ring);

        // The codec admits this sequence even though append cannot reserve
        // it. Seed a checksum-valid frame ahead of the persisted watermark.
        let expected = [RingRecord {
            seq: u64::MAX,
            timestamp_ms: 42,
            payload: b"recovered terminal sequence".to_vec(),
        }];
        let terminal = &expected[0];
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(RING_HEADER_BYTES as u64))
            .unwrap();
        file.write_all(
            &codec::encode_record_header(terminal.seq, terminal.timestamp_ms, &terminal.payload)
                .unwrap(),
        )
        .unwrap();
        file.write_all(&terminal.payload).unwrap();
        file.sync_all().unwrap();
        drop(file);

        // Exercise the first recovery and a subsequent reopen of the
        // already-saturated header.
        for _ in 0..2 {
            let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), capacity).unwrap();
            assert_eq!(ring.identity(), identity);
            assert_eq!(ring.next_seq().unwrap(), u64::MAX);
            assert_eq!(ring.recovery_stats().recovered_records, 1);
            assert_eq!(ring.read_recent(1).unwrap(), expected);
            assert_eq!(ring.read_since(u64::MAX - 1, 1).unwrap(), expected);

            scan::SCAN_WINDOW_BYTES_READ.set(0);
            assert!(ring.read_since(u64::MAX, 1).unwrap().is_empty());
            assert_eq!(scan::SCAN_WINDOW_BYTES_READ.get(), 0);
        }
    }

    #[test]
    fn telemetry_ring_inspection_uses_recorded_capacity_and_preserves_live_writer() {
        let dir = tempfile::tempdir().unwrap();
        let ring =
            TelemetryRingBuffer::open_with_capacity(dir.path(), MIN_TELEMETRY_RING_CAPACITY_BYTES)
                .unwrap();
        for n in 1..=40 {
            ring.append(n, &[7; 200]).unwrap();
        }
        let before = model::fs::read_bounded(ring.path(), TELEMETRY_RING_CAPACITY_BYTES).unwrap();

        let inspection = TelemetryRingBuffer::inspect(ring.path(), 3).unwrap();
        assert_eq!(
            inspection.capacity_bytes,
            MIN_TELEMETRY_RING_CAPACITY_BYTES as u64
        );
        assert_eq!(inspection.next_seq, 41);
        assert_eq!(inspection.recent_records, ring.read_recent(3).unwrap());
        assert_eq!(inspection.recent_records.last().unwrap().seq, 40);
        assert_eq!(inspection.recent_records.len(), 3);
        let empty = TelemetryRingBuffer::inspect(ring.path(), 0).unwrap();
        assert!(empty.recent_records.is_empty());
        assert_eq!(empty.recovery_stats, inspection.recovery_stats);
        assert_eq!(
            model::fs::read_bounded(ring.path(), TELEMETRY_RING_CAPACITY_BYTES).unwrap(),
            before
        );
        assert_eq!(ring.append(41, b"still writable").unwrap(), 41);
    }

    #[test]
    fn telemetry_ring_inspection_rejects_invalid_header_and_size_without_repair() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RING_FILE_NAME);
        assert!(
            matches!(TelemetryRingBuffer::inspect(&path, 1), Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound)
        );
        assert!(!path.exists());

        let ring =
            TelemetryRingBuffer::open_with_capacity(dir.path(), MIN_TELEMETRY_RING_CAPACITY_BYTES)
                .unwrap();
        drop(ring);
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();

        // Valid checksum, but the recorded capacity is outside the allowed range.
        for capacity in [
            MIN_TELEMETRY_RING_CAPACITY_BYTES as u64 - 1,
            TELEMETRY_RING_CAPACITY_BYTES as u64 + 1,
        ] {
            write_test_headers(&mut file, [7; 16], capacity, 1);
            let before = model::fs::read_bounded(&path, TELEMETRY_RING_CAPACITY_BYTES).unwrap();
            assert!(matches!(
                TelemetryRingBuffer::inspect(&path, 1),
                Err(Error::Corruption(_))
            ));
            assert_eq!(
                model::fs::read_bounded(&path, TELEMETRY_RING_CAPACITY_BYTES).unwrap(),
                before
            );
        }
        write_test_headers(
            &mut file,
            [7; 16],
            MIN_TELEMETRY_RING_CAPACITY_BYTES as u64,
            1,
        );
        file.set_len(MIN_TELEMETRY_RING_CAPACITY_BYTES as u64 + 1)
            .unwrap();
        let before = model::fs::read_bounded(&path, TELEMETRY_RING_CAPACITY_BYTES).unwrap();
        assert!(matches!(
            TelemetryRingBuffer::inspect(&path, 1),
            Err(Error::Corruption(_))
        ));
        assert_eq!(
            model::fs::read_bounded(&path, TELEMETRY_RING_CAPACITY_BYTES).unwrap(),
            before
        );

        file.set_len(3).unwrap();
        let before = model::fs::read_bounded(&path, TELEMETRY_RING_CAPACITY_BYTES).unwrap();
        assert!(matches!(
            TelemetryRingBuffer::inspect(&path, 1),
            Err(Error::Corruption(_))
        ));
        assert_eq!(
            model::fs::read_bounded(&path, TELEMETRY_RING_CAPACITY_BYTES).unwrap(),
            before
        );
    }

    #[test]
    fn telemetry_ring_inspection_reports_corrupted_record_without_repair() {
        use std::io::{Seek, SeekFrom, Write};

        let dir = tempfile::tempdir().unwrap();
        let ring = TelemetryRingBuffer::open(dir.path()).unwrap();
        let empty = TelemetryRingBuffer::inspect(ring.path(), 32).unwrap();
        assert_eq!(empty.capacity_bytes, TELEMETRY_RING_CAPACITY_BYTES as u64);
        assert_eq!(empty.next_seq, 1);
        assert!(empty.recent_records.is_empty());

        ring.append(1, b"broken").unwrap();
        ring.append(2, b"valid").unwrap();
        let mut file = OpenOptions::new().write(true).open(ring.path()).unwrap();
        file.seek(SeekFrom::Start(
            (RING_HEADER_BYTES + codec::RECORD_HEADER_BYTES) as u64,
        ))
        .unwrap();
        file.write_all(b"x").unwrap();
        let before = model::fs::read_bounded(ring.path(), TELEMETRY_RING_CAPACITY_BYTES).unwrap();
        let inspection = TelemetryRingBuffer::inspect(ring.path(), 32).unwrap();
        assert_eq!(inspection.recovery_stats.recovered_records, 1);
        assert!(inspection.recovery_stats.corrupted_tails_skipped > 0);
        assert_eq!(inspection.recent_records.len(), 1);
        assert_eq!(inspection.recent_records[0].seq, 2);
        assert_eq!(inspection.next_seq, 3);
        assert_eq!(
            model::fs::read_bounded(ring.path(), TELEMETRY_RING_CAPACITY_BYTES).unwrap(),
            before
        );
    }

    #[test]
    fn telemetry_ring_inspection_rejects_record_newer_than_published_header() {
        let dir = tempfile::tempdir().unwrap();
        let ring =
            TelemetryRingBuffer::open_with_capacity(dir.path(), MIN_TELEMETRY_RING_CAPACITY_BYTES)
                .unwrap();
        ring.append(1, b"pending").unwrap();
        // Manufacture inconsistent metadata that does not reserve the
        // retained record's sequence, without relying on thread timing.
        let mut file = OpenOptions::new().write(true).open(ring.path()).unwrap();
        write_test_headers(
            &mut file,
            ring.identity(),
            MIN_TELEMETRY_RING_CAPACITY_BYTES as u64,
            1,
        );
        let before = model::fs::read_bounded(ring.path(), TELEMETRY_RING_CAPACITY_BYTES).unwrap();
        assert!(matches!(
            TelemetryRingBuffer::inspect(ring.path(), 1),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            model::fs::read_bounded(ring.path(), TELEMETRY_RING_CAPACITY_BYTES).unwrap(),
            before
        );
    }
}
