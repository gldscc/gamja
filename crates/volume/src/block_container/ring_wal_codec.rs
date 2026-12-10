//! Binary header and frame codecs for [`super::ring_wal::RingWal`].
#![forbid(unsafe_code)]

use super::layout::RegionBounds;
use crate::{Error, PAGE_BYTES, Result};
use model::binary::{
    BLAKE3_TRAILER_LEN, BinaryReader, BinaryWriter, Magic, checked_u32_len, read_u32_be,
    seal_blake3_frame, verify_blake3_frame,
};
use model::crypto::ct_eq;
use std::collections::VecDeque;

pub(super) const RING_DATA_OFFSET: u64 = 2 * PAGE_BYTES as u64;
pub(super) const RING_HEADER_VERSION: u32 = 1;
pub(super) const FRAME_HEADER_BYTES: usize = 8 + 8 + 8 + 4;
pub(super) const WRAP_LEN_SENTINEL: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
pub(super) struct FrameSpan {
    pub seq: u64,
    pub start: u64,
    pub end: u64,
    pub wrapped: bool,
}

pub(super) struct RingState {
    pub delegated: bool,
    pub recovered: bool,
    pub header: RingWalHeader,
    pub write_pos: u64,
    pub last_seq: u64,
    pub used_bytes: u64,
    pub frames: VecDeque<FrameSpan>,
}

impl RingState {
    pub(super) fn new_empty(header: RingWalHeader, delegated: bool) -> Self {
        Self {
            delegated,
            recovered: true,
            header,
            write_pos: 0,
            last_seq: 0,
            used_bytes: 0,
            frames: VecDeque::new(),
        }
    }

    pub(super) fn new_unrecovered(header: RingWalHeader) -> Self {
        let write_pos = header.head_offset;
        let last_seq = header.checkpoint_seq;
        Self {
            delegated: false,
            recovered: false,
            header,
            write_pos,
            last_seq,
            used_bytes: 0,
            frames: VecDeque::new(),
        }
    }

    pub(super) fn pick_snapshot_offset(&self, data_len: u64, snap_padded: u64) -> Result<u64> {
        if self.frames.is_empty() {
            return Ok(0);
        }
        let head = self.header.head_offset;
        if self.write_pos > head {
            if data_len - self.write_pos >= snap_padded {
                return Ok(self.write_pos);
            }
            if head >= snap_padded {
                return Ok(0);
            }
        } else if head - self.write_pos >= snap_padded {
            return Ok(self.write_pos);
        }
        Err(Error::ResourceExhausted(
            "ring WAL snapshot exceeds free ring space".into(),
        ))
    }
}

pub(super) fn validate_lane_bounds(bounds: RegionBounds) -> Result<u64> {
    if !bounds.is_page_aligned() || bounds.len <= RING_DATA_OFFSET {
        return Err(Error::InvalidArgument(
            "ring WAL lane bounds must be 4 KiB-aligned and exceed header pages".into(),
        ));
    }
    Ok(bounds.len - RING_DATA_OFFSET)
}

/// Dual-slot 4 KiB BLAKE3-sealed ring WAL header (`Magic::VolumeRingWalHeader`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingWalHeader {
    pub generation: u64,
    pub epoch: u64,
    pub checkpoint_seq: u64,
    pub head_offset: u64,
    pub tail_offset: u64,
}

impl RingWalHeader {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.generation == 0
            || self.epoch == 0
            || !self.head_offset.is_multiple_of(PAGE_BYTES as u64)
            || !self.tail_offset.is_multiple_of(PAGE_BYTES as u64)
        {
            return Err(Error::InvalidArgument(
                "invalid ring WAL header alignment or generation".into(),
            ));
        }
        let mut w = BinaryWriter::with_capacity(PAGE_BYTES - BLAKE3_TRAILER_LEN);
        w.write_u32_be(RING_HEADER_VERSION);
        w.write_u64_be(self.generation);
        w.write_u64_be(self.epoch);
        w.write_u64_be(self.checkpoint_seq);
        w.write_u64_be(self.head_offset);
        w.write_u64_be(self.tail_offset);
        let body_cap = PAGE_BYTES - Magic::VolumeRingWalHeader.len() - BLAKE3_TRAILER_LEN;
        w.as_mut_vec().resize(body_cap, 0);
        Ok(seal_blake3_frame(
            Magic::VolumeRingWalHeader.as_bytes(),
            w.as_bytes(),
        ))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PAGE_BYTES {
            return Err(Error::Corruption("ring WAL header must be 4 KiB".into()));
        }
        let body = verify_blake3_frame(bytes, Magic::VolumeRingWalHeader.as_bytes(), 44)?;
        let mut r = BinaryReader::new(body, "ring WAL header");
        if read_u32_be(r.read_slice(4)?)? != RING_HEADER_VERSION {
            return Err(Error::Corruption(
                "unsupported ring WAL header version".into(),
            ));
        }
        let generation = r.read_u64_be()?;
        let epoch = r.read_u64_be()?;
        let checkpoint_seq = r.read_u64_be()?;
        let head_offset = r.read_u64_be()?;
        let tail_offset = r.read_u64_be()?;
        if r.remaining().iter().any(|&b| b != 0) {
            return Err(Error::Corruption(
                "nonzero reserved padding in ring WAL header".into(),
            ));
        }
        if generation == 0
            || epoch == 0
            || !head_offset.is_multiple_of(PAGE_BYTES as u64)
            || !tail_offset.is_multiple_of(PAGE_BYTES as u64)
        {
            return Err(Error::Corruption(
                "invalid ring WAL header invariants".into(),
            ));
        }
        Ok(Self {
            generation,
            epoch,
            checkpoint_seq,
            head_offset,
            tail_offset,
        })
    }
}

pub(super) fn frame_padded_len(payload_len: usize) -> Result<usize> {
    let raw = FRAME_HEADER_BYTES
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(BLAKE3_TRAILER_LEN))
        .ok_or_else(|| Error::InvalidArgument("ring WAL frame size overflow".into()))?;
    Ok(raw.next_multiple_of(PAGE_BYTES))
}

pub(super) fn encode_frame(epoch: u64, seq: u64, payload: &[u8]) -> Result<Vec<u8>> {
    let payload_len = checked_u32_len(payload.len(), "ring_wal_payload")?;
    if payload_len == WRAP_LEN_SENTINEL || seq == 0 {
        return Err(Error::InvalidArgument(
            "invalid ring WAL frame metadata".into(),
        ));
    }
    let padded = frame_padded_len(payload.len())?;
    let mut buf = vec![0u8; padded];
    buf[..8].copy_from_slice(Magic::VolumeRingWalFrame.as_bytes());
    buf[8..16].copy_from_slice(&epoch.to_be_bytes());
    buf[16..24].copy_from_slice(&seq.to_be_bytes());
    buf[24..28].copy_from_slice(&payload_len.to_be_bytes());
    let payload_end = FRAME_HEADER_BYTES + payload.len();
    buf[FRAME_HEADER_BYTES..payload_end].copy_from_slice(payload);
    let digest = blake3::hash(&buf[..payload_end]);
    buf[payload_end..payload_end + BLAKE3_TRAILER_LEN].copy_from_slice(digest.as_bytes());
    Ok(buf)
}

pub(super) fn encode_wrap_sentinel(epoch: u64) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; PAGE_BYTES];
    buf[..8].copy_from_slice(Magic::VolumeRingWalFrame.as_bytes());
    buf[8..16].copy_from_slice(&epoch.to_be_bytes());
    buf[16..24].copy_from_slice(&0u64.to_be_bytes());
    buf[24..28].copy_from_slice(&WRAP_LEN_SENTINEL.to_be_bytes());
    let digest = blake3::hash(&buf[..FRAME_HEADER_BYTES]);
    buf[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + BLAKE3_TRAILER_LEN]
        .copy_from_slice(digest.as_bytes());
    Ok(buf)
}

pub(super) fn verify_frame_digest(body: &[u8], expected: &[u8]) -> bool {
    let digest = blake3::hash(body);
    ct_eq(digest.as_bytes(), expected)
}
