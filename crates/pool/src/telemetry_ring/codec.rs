//! On-disk header/record framing, BLAKE3 verification, and append writes for `telemetry.ring`.

use super::{MAX_RING_RECORD_BYTES, RingState};
use model::{Error, Result};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

const RING_HEADER_MAGIC: &[u8; 8] = &model::binary::Magic::PoolTelemetryRingHeader.as_8();
pub(super) const RING_HEADER_BYTES: usize = 64;
pub(super) const RECORD_MAGIC: &[u8; 4] = &model::binary::Magic::PoolTelemetryRecord.as_4();
pub(super) const RECORD_HEADER_BYTES: usize = 56;

pub(super) struct RingHeader {
    pub(super) capacity_bytes: u64,
    _write_pos: u64,
    pub(super) next_seq: u64,
}

#[derive(Clone, Copy)]
pub(super) struct ParsedRecordHeader {
    pub(super) seq: u64,
    pub(super) timestamp_ms: u64,
    pub(super) payload_len: usize,
}

pub(super) fn validate_ring_payload(payload: &[u8], data_capacity: u64) -> Result<()> {
    if payload.len() > MAX_RING_RECORD_BYTES {
        return Err(Error::InvalidArgument(
            "telemetry.ring record exceeds 64 KiB cap".into(),
        ));
    }
    let rec_len = RECORD_HEADER_BYTES + payload.len();
    if rec_len as u64 > data_capacity {
        return Err(Error::InvalidArgument(
            "telemetry.ring record exceeds ring data capacity".into(),
        ));
    }
    Ok(())
}

pub(super) fn append_locked(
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

pub(super) fn write_ring_header(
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

pub(super) fn read_ring_header(file: &mut File) -> Option<RingHeader> {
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

pub(super) fn verify_record(hdr_bytes: &[u8], payload: &[u8]) -> Option<ParsedRecordHeader> {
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
