//! Bounded recovery metadata and record-stream scanning for `telemetry.ring`.

use super::{
    MAX_RING_RECORD_BYTES, RingRecoveryStats,
    codec::{
        ParsedRecordHeader, RECORD_HEADER_BYTES, RECORD_MAGIC, RING_HEADER_BYTES, verify_record,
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

pub(super) fn scan_ring_records(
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
