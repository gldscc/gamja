//! Bounded recovery metadata and record-stream scanning for `telemetry.ring`.

use super::{
    RingRecoveryStats,
    codec::{
        ParsedRecordHeader, RECORD_SCAN_OVERLAP_BYTES, RING_HEADER_BYTES, RecordRead, RecordReader,
        find_record_start,
    },
};
use model::Result;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const SCAN_CHUNK_BYTES: usize = 64 * 1024;

pub(super) fn scan_ring_metadata(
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
        |end_abs, parsed, _| {
            stats.recovered_records += 1;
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

/// Visit valid records in physical order, passing the validated absolute frame end.
pub(super) fn scan_ring_records(
    file: &mut File,
    effective_len: u64,
    mut on_corrupt: impl FnMut(),
    mut on_valid: impl FnMut(u64, ParsedRecordHeader, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut pos = RING_HEADER_BYTES as u64;
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES];
    let mut reader = RecordReader::new();

    while effective_len.saturating_sub(pos) > RECORD_SCAN_OVERLAP_BYTES as u64 {
        let to_read = (effective_len - pos).min(buf.len() as u64) as usize;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut buf[..to_read])?;

        let mut idx = 0usize;
        let mut advanced_record = false;
        while let Some(offset) = find_record_start(&buf[idx..to_read]) {
            idx += offset;
            let rec_abs = pos + idx as u64;
            match reader.read_at(file, rec_abs, effective_len)? {
                RecordRead::Valid(frame) => {
                    on_valid(frame.end_abs, frame.header, frame.payload)?;
                    pos = frame.end_abs;
                    advanced_record = true;
                    break;
                }
                RecordRead::Corrupt => {
                    on_corrupt();
                    idx += 1;
                }
                RecordRead::TruncatedHeader => {
                    on_corrupt();
                    return Ok(());
                }
            }
        }
        if !advanced_record {
            pos += (to_read - RECORD_SCAN_OVERLAP_BYTES) as u64;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry_ring::{MAX_RING_RECORD_BYTES, TelemetryRingBuffer};
    use std::io::Write;

    /// Obtain frames from the actual writer, including empty and max-sized
    /// records, without reproducing the wire layout in the scanner tests.
    fn frames(payloads: &[&[u8]]) -> Vec<Vec<u8>> {
        let dir = tempfile::tempdir().unwrap();
        let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), 1024 * 1024).unwrap();
        let mut file = File::open(ring.path()).unwrap();
        file.seek(SeekFrom::Start(RING_HEADER_BYTES as u64))
            .unwrap();
        let mut end = RING_HEADER_BYTES as u64;
        payloads
            .iter()
            .enumerate()
            .map(|(i, payload)| {
                assert_eq!(ring.append(100 + i as u64, payload).unwrap(), i as u64 + 1);
                let new_end = ring.file_len().unwrap();
                let mut frame = vec![0; (new_end - end) as usize];
                file.read_exact(&mut frame).unwrap();
                end = new_end;
                frame
            })
            .collect()
    }

    #[test]
    fn scan_recovers_valid_records_before_every_partial_tail() {
        let frames = frames(&[b"first", b"second payload"]);
        let mut file = tempfile::tempfile().unwrap();
        file.seek(SeekFrom::Start(RING_HEADER_BYTES as u64))
            .unwrap();
        file.write_all(&frames[0]).unwrap();
        file.write_all(&frames[1]).unwrap();
        let first_end = (RING_HEADER_BYTES + frames[0].len()) as u64;
        for prefix in (0..=frames[1].len()).rev() {
            let end = first_end + prefix as u64;
            file.set_len(end).unwrap();
            let (stats, max_seq, max_end) = scan_ring_metadata(&mut file, end, end).unwrap();
            if prefix == frames[1].len() {
                assert_eq!(
                    (
                        stats.recovered_records,
                        stats.corrupted_tails_skipped,
                        max_seq,
                        max_end
                    ),
                    (2, 0, 2, Some(end))
                );
            } else {
                assert_eq!(
                    (
                        stats.recovered_records,
                        stats.corrupted_tails_skipped,
                        max_seq,
                        max_end
                    ),
                    (1, usize::from(prefix != 0), 1, Some(first_end)),
                    "prefix {prefix}"
                );
            }
        }
    }

    #[test]
    fn scan_counts_incomplete_header_tail_once() {
        let frames = frames(&[b"first", b"second"]);
        let mut file = tempfile::tempfile().unwrap();
        file.seek(SeekFrom::Start(RING_HEADER_BYTES as u64))
            .unwrap();
        file.write_all(&frames[0]).unwrap();
        let first_end = file.metadata().unwrap().len();
        let magic_len = RECORD_SCAN_OVERLAP_BYTES + 1;
        file.write_all(&frames[1][..magic_len]).unwrap();
        file.write_all(&frames[1][..magic_len]).unwrap();
        let end = file.metadata().unwrap().len();
        let (stats, max_seq, max_end) = scan_ring_metadata(&mut file, end, end).unwrap();
        assert_eq!(
            (
                stats.recovered_records,
                stats.corrupted_tails_skipped,
                max_seq,
                max_end
            ),
            (1, 1, 1, Some(first_end))
        );
    }

    #[test]
    fn scan_resynchronizes_after_checksum_failure() {
        let mut frames = frames(&[b"first", b"damaged", b"last"]);
        *frames[1].last_mut().unwrap() ^= 1;
        let mut file = tempfile::tempfile().unwrap();
        file.seek(SeekFrom::Start(RING_HEADER_BYTES as u64))
            .unwrap();
        for frame in &frames {
            file.write_all(frame).unwrap();
        }
        let end = file.metadata().unwrap().len();
        let mut records = Vec::new();
        let mut corrupted = 0;
        scan_ring_records(
            &mut file,
            end,
            || corrupted += 1,
            |end, header, payload| {
                records.push((end, header.seq, header.timestamp_ms, payload.to_vec()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(corrupted, 1);
        assert_eq!(
            records,
            vec![
                (
                    (RING_HEADER_BYTES + frames[0].len()) as u64,
                    1,
                    100,
                    b"first".to_vec()
                ),
                (end, 3, 102, b"last".to_vec()),
            ]
        );
    }

    #[test]
    fn scan_handles_magic_header_and_max_payload_split_across_chunks() {
        let payload = vec![0x5a; MAX_RING_RECORD_BYTES];
        let frames = frames(&[&payload, b""]);
        // Every possible magic split, then a complete magic with a split
        // header, and finally a complete header with a split payload.
        for split in [1, 2, 3, 4, 55, 57] {
            let mut file = tempfile::tempfile().unwrap();
            let start = (RING_HEADER_BYTES + SCAN_CHUNK_BYTES - split) as u64;
            file.seek(SeekFrom::Start(start)).unwrap();
            for frame in &frames {
                file.write_all(frame).unwrap();
            }
            let end = file.metadata().unwrap().len();
            let mut count = 0;
            let mut corrupted = 0;
            scan_ring_records(
                &mut file,
                end,
                || corrupted += 1,
                |end, header, recovered| {
                    count += 1;
                    assert_eq!(header.seq, count);
                    assert_eq!(header.timestamp_ms, 99 + count);
                    if count == 1 {
                        assert_eq!(end, start + frames[0].len() as u64);
                        assert_eq!(recovered, payload);
                    } else {
                        assert_eq!(end, start + (frames[0].len() + frames[1].len()) as u64);
                        assert!(recovered.is_empty());
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!((count, corrupted), (2, 0), "split {split}");
        }
    }
}
