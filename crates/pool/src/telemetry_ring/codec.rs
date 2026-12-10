//! On-disk header/record framing, BLAKE3 verification, and append writes for `telemetry.ring`.

use super::{
    MAX_RING_RECORD_BYTES, MIN_TELEMETRY_RING_CAPACITY_BYTES, RingState,
    TELEMETRY_RING_CAPACITY_BYTES,
};
use model::{
    Error, Result,
    binary::{read_bytes, read_u64_le, seal_blake3_frame, verify_blake3_frame},
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

const RING_HEADER_MAGIC: &[u8; 8] = &model::binary::Magic::PoolTelemetryRingHeader.as_8();
pub(super) const RING_HEADER_BYTES: usize = 72;
pub(super) const RECORD_MAGIC: &[u8; 4] = &model::binary::Magic::PoolTelemetryRecord.as_4();
pub(super) const RECORD_HEADER_BYTES: usize = 56;
/// Bytes retained between scan chunks so split magic values are not missed.
pub(super) const RECORD_SCAN_OVERLAP_BYTES: usize = RECORD_MAGIC.len() - 1;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RingHeader {
    pub(super) identity: [u8; 16],
    pub(super) capacity_bytes: u64,
    pub(super) next_seq: u64,
}

#[derive(Clone, Copy)]
pub(super) struct ParsedRecordHeader {
    pub(super) seq: u64,
    pub(super) timestamp_ms: u64,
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
    let seq = state.next_seq;
    let hdr = encode_record_header(seq, timestamp_ms, payload)?;
    // Reserve the sequence durably before any record bytes become visible.
    // Even a failed/partial append may leave a valid record for a later scan,
    // so its sequence must not be reused by a subsequent append.
    state.next_seq = seq.checked_add(1).ok_or_else(|| {
        Error::ResourceExhausted("telemetry.ring sequence space exhausted".into())
    })?;
    write_ring_header(
        &mut state.file,
        state.identity,
        capacity_bytes,
        state.next_seq,
    )?;
    state.file.sync_data()?;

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

    let abs_pos = RING_HEADER_BYTES as u64 + state.write_pos;
    state.file.seek(SeekFrom::Start(abs_pos))?;
    state.file.write_all(&hdr)?;
    state.file.write_all(payload)?;

    state.write_pos += rec_len;
    let end_abs = RING_HEADER_BYTES as u64 + state.write_pos;
    if end_abs > state.file_len {
        state.file_len = end_abs.min(capacity_bytes);
    }

    state.file.sync_data()?;
    Ok(seq)
}

pub(super) fn write_ring_header(
    file: &mut File,
    identity: [u8; 16],
    capacity_bytes: u64,
    next_seq: u64,
) -> Result<()> {
    let buf = encode_ring_header(&RingHeader {
        identity,
        capacity_bytes,
        next_seq,
    });
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&buf)?;
    Ok(())
}

pub(super) fn read_ring_header(file: &mut File) -> Result<RingHeader> {
    let mut buf = [0u8; RING_HEADER_BYTES];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut buf)?;
    decode_ring_header(&buf)
}

fn encode_ring_header(header: &RingHeader) -> Vec<u8> {
    let mut body = [0u8; 32];
    body[..16].copy_from_slice(&header.identity);
    body[16..24].copy_from_slice(&header.capacity_bytes.to_le_bytes());
    body[24..].copy_from_slice(&header.next_seq.to_le_bytes());
    seal_blake3_frame(RING_HEADER_MAGIC, &body)
}

fn decode_ring_header(bytes: &[u8]) -> Result<RingHeader> {
    let body = verify_blake3_frame(bytes, RING_HEADER_MAGIC, 32)?;
    if body.len() != 32 {
        return Err(Error::corruption("invalid telemetry.ring header length"));
    }
    let header = RingHeader {
        identity: read_bytes(&body[..16])?,
        capacity_bytes: read_u64_le(&body[16..24])?,
        next_seq: read_u64_le(&body[24..])?,
    };
    if header.next_seq == 0
        || !(MIN_TELEMETRY_RING_CAPACITY_BYTES as u64..=TELEMETRY_RING_CAPACITY_BYTES as u64)
            .contains(&header.capacity_bytes)
    {
        return Err(Error::corruption("invalid telemetry.ring header metadata"));
    }
    Ok(header)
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
    let checksum = record_checksum(&hdr[..24], payload);
    hdr[24..56].copy_from_slice(checksum.as_bytes());
    Ok(hdr)
}

fn record_checksum(prefix: &[u8], payload: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prefix);
    hasher.update(payload);
    hasher.finalize()
}

pub(super) fn find_record_start(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(RECORD_MAGIC.len())
        .position(|window| window == RECORD_MAGIC)
}

pub(super) struct RecordFrame<'a> {
    pub(super) header: ParsedRecordHeader,
    pub(super) payload: &'a [u8],
    pub(super) end_abs: u64,
}

pub(super) enum RecordRead<'a> {
    Valid(RecordFrame<'a>),
    Corrupt,
    // No later candidate can fit a complete header within this extent.
    TruncatedHeader,
}

/// Reuses a single bounded payload buffer across candidate reads. A malformed
/// frame within the scan extent is recoverable; actual file I/O errors propagate.
pub(super) struct RecordReader {
    payload: Vec<u8>,
}

impl RecordReader {
    pub(super) fn new() -> Self {
        Self {
            payload: vec![0; MAX_RING_RECORD_BYTES],
        }
    }

    pub(super) fn read_at(
        &mut self,
        file: &mut File,
        start: u64,
        effective_len: u64,
    ) -> Result<RecordRead<'_>> {
        let remaining = effective_len.saturating_sub(start);
        if remaining < RECORD_HEADER_BYTES as u64 {
            return Ok(RecordRead::TruncatedHeader);
        }

        let mut hdr = [0u8; RECORD_HEADER_BYTES];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut hdr)?;
        if &hdr[..4] != RECORD_MAGIC {
            return Ok(RecordRead::Corrupt);
        }
        let seq = model::binary::read_u64_le(&hdr[4..12])?;
        let timestamp_ms = model::binary::read_u64_le(&hdr[12..20])?;
        let payload_len = model::binary::read_u32_le(&hdr[20..24])? as usize;
        let frame_len = RECORD_HEADER_BYTES as u64 + payload_len as u64;
        if seq == 0 || payload_len > MAX_RING_RECORD_BYTES || frame_len > remaining {
            return Ok(RecordRead::Corrupt);
        }

        let payload = &mut self.payload[..payload_len];
        file.read_exact(payload)?;
        if record_checksum(&hdr[..24], payload).as_bytes() != &hdr[24..56] {
            return Ok(RecordRead::Corrupt);
        }

        Ok(RecordRead::Valid(RecordFrame {
            header: ParsedRecordHeader { seq, timestamp_ms },
            payload,
            end_abs: start + frame_len,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_reader_preserves_format_and_rejects_each_truncation_and_bit_flip() {
        let payload = b"legacy telemetry";
        let header = encode_record_header(7, 1234, payload).unwrap();
        // Pin the pre-existing on-disk layout independently of the decoder.
        assert_eq!(
            &header[..24],
            b"TR01\x07\0\0\0\0\0\0\0\xd2\x04\0\0\0\0\0\0\x10\0\0\0"
        );
        let mut checksum_input = header[..24].to_vec();
        checksum_input.extend_from_slice(payload);
        assert_eq!(&header[24..], blake3::hash(&checksum_input).as_bytes());
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(payload);
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&bytes).unwrap();
        let mut reader = RecordReader::new();
        let end = bytes.len() as u64;
        {
            let RecordRead::Valid(frame) = reader.read_at(&mut file, 0, end).unwrap() else {
                panic!("existing frame failed to decode");
            };
            assert_eq!(frame.header.seq, 7);
            assert_eq!(frame.header.timestamp_ms, 1234);
            assert_eq!(frame.payload, payload);
            assert_eq!(frame.end_abs, end);
        }
        for limit in 0..end {
            assert!(
                matches!(
                    reader.read_at(&mut file, 0, limit).unwrap(),
                    RecordRead::TruncatedHeader | RecordRead::Corrupt
                ),
                "truncation at {limit}"
            );
        }
        for idx in 0..bytes.len() {
            bytes[idx] ^= 1;
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&bytes).unwrap();
            assert!(
                matches!(
                    reader.read_at(&mut file, 0, end).unwrap(),
                    RecordRead::Corrupt
                ),
                "corruption at {idx}"
            );
            bytes[idx] ^= 1;
        }
    }

    #[test]
    fn record_reader_rejects_invalid_sequence_and_oversized_declared_payload() {
        let mut file = tempfile::tempfile().unwrap();
        let mut reader = RecordReader::new();
        let invalid_records = [
            encode_record_header(0, 1234, &[]).unwrap(),
            encode_record_header(1, 1234, &vec![0; MAX_RING_RECORD_BYTES + 1]).unwrap(),
        ];
        for header in invalid_records {
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&header).unwrap();
            // An extent large enough to contain the declared frame must not
            // bypass the cap (or cause an attempted oversized payload read).
            let end = (RECORD_HEADER_BYTES + MAX_RING_RECORD_BYTES + 1) as u64;
            file.set_len(end).unwrap();
            assert!(matches!(
                reader.read_at(&mut file, 0, end).unwrap(),
                RecordRead::Corrupt
            ));
        }
    }

    #[test]
    fn ring_header_codec_contract() {
        model::binary::contract::assert_codec_contract(
            &RingHeader {
                identity: [7; 16],
                capacity_bytes: MIN_TELEMETRY_RING_CAPACITY_BYTES as u64,
                next_seq: 42,
            },
            |header| Ok(encode_ring_header(header)),
            decode_ring_header,
        );
        model::binary::contract::assert_rejects_legacy_json(decode_ring_header);
    }
}
