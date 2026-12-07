//! Embedded `RingWal` backend adapter for [`super::overlay_wal::OverlayWal`].

use super::{
    delta_overlay::KvOp,
    overlay_wal::{OverlayEntries, decode_wal_ops},
};
use crate::{Error, PAGE_BYTES, Result, block_container::RingWal};
use model::binary::{checked_u32_len, read_u32_le};

pub(super) fn replay_ring(ring: &RingWal) -> Result<(OverlayEntries, u64)> {
    let mut recovered = OverlayEntries::new();
    let mut last_seq = ring.checkpoint_seq();
    for (seq, payload) in ring.replay()? {
        if payload.len() < 4 {
            return Err(Error::Corruption(
                "truncated embedded overlay WAL frame".into(),
            ));
        }
        let op_count = read_u32_le(&payload[..4])? as usize;
        decode_wal_ops(&payload[4..], op_count, &mut recovered)?;
        last_seq = seq;
    }
    Ok((recovered, last_seq))
}

pub(super) fn encode_ring_ops<'a, I>(
    buf: &mut Vec<u8>,
    ops: I,
    op_count: u32,
    body_len: usize,
) -> Result<()>
where
    I: IntoIterator<Item = KvOp<'a>>,
{
    buf.clear();
    buf.reserve(4 + body_len);
    buf.extend_from_slice(&op_count.to_le_bytes());
    for op in ops {
        match op {
            KvOp::Put(key, value) => {
                let key_len = checked_u32_len(key.len(), "overlay_wal_key")?;
                let val_len = checked_u32_len(value.len(), "overlay_wal_value")?;
                buf.push(1);
                buf.extend_from_slice(&key_len.to_le_bytes());
                buf.extend_from_slice(key);
                buf.extend_from_slice(&val_len.to_le_bytes());
                buf.extend_from_slice(value);
            }
            KvOp::Delete(key) => {
                let key_len = checked_u32_len(key.len(), "overlay_wal_key")?;
                buf.push(0);
                buf.extend_from_slice(&key_len.to_le_bytes());
                buf.extend_from_slice(key);
            }
        }
    }
    debug_assert_eq!(buf.len(), 4 + body_len);
    Ok(())
}

pub(super) fn scan_next_wal_frame(
    file: &crate::device::IoFile,
    offset: u64,
    len: u64,
    checkpoint_seq: u64,
    expected_seq: u64,
    body: &mut Vec<u8>,
) -> Result<model::binary::frame::FrameScanStep<usize>> {
    use model::binary::{
        Magic,
        frame::{self, FrameScanStep, TailPolicy},
        read_bytes, read_u32_le, read_u64_le,
    };
    const FRAME_HEADER_BYTES: usize = 60;
    let frame_magic = &Magic::VolumeOverlayWalFrame.as_4();
    if offset + FRAME_HEADER_BYTES as u64 > len {
        return frame::on_tail(
            TailPolicy::Truncate,
            offset,
            "truncated delta overlay WAL frame header",
        );
    }
    let mut header_buf = [0u8; FRAME_HEADER_BYTES];
    file.read_exact_at(&mut header_buf, offset)?;
    if header_buf[0..4] == [0; 4] {
        return frame::on_tail(
            TailPolicy::Truncate,
            offset,
            "zeroed delta overlay WAL tail",
        );
    }
    if &header_buf[0..4] != frame_magic {
        return Err(Error::Corruption(
            "invalid delta overlay WAL frame magic".into(),
        ));
    }
    let frame_ckpt = read_u64_le(&header_buf[4..12])?;
    let frame_seq = read_u64_le(&header_buf[12..20])?;
    let op_count = read_u32_le(&header_buf[20..24])? as usize;
    let body_len = read_u32_le(&header_buf[24..28])? as usize;
    let expected_digest: [u8; 32] = read_bytes(&header_buf[28..60])?;
    if frame_ckpt < checkpoint_seq {
        return frame::on_tail(
            TailPolicy::Truncate,
            PAGE_BYTES as u64,
            "interrupted delta overlay WAL checkpoint",
        );
    }
    if frame_ckpt != checkpoint_seq {
        return Err(Error::Corruption(
            "delta overlay WAL checkpoint epoch mismatch".into(),
        ));
    }
    if frame_seq != expected_seq {
        return Err(Error::Corruption(
            "delta overlay WAL sequence mismatch".into(),
        ));
    }
    if body_len > super::overlay_wal::MAX_WAL_FRAME_BODY {
        return Err(Error::Corruption(
            "delta overlay WAL frame exceeds size limit".into(),
        ));
    }
    let body_offset = offset + FRAME_HEADER_BYTES as u64;
    let frame_end = body_offset + body_len as u64;
    if frame_end > len {
        return frame::on_tail(
            TailPolicy::Truncate,
            offset,
            "truncated delta overlay WAL frame body",
        );
    }
    body.resize(body_len, 0);
    file.read_exact_at(body, body_offset)?;
    if !frame::verify(&header_buf[0..28], body, &expected_digest) {
        return frame::on_tail(
            TailPolicy::Strict,
            offset,
            "delta overlay WAL frame checksum mismatch",
        );
    }
    let padded = (FRAME_HEADER_BYTES + body_len).next_multiple_of(PAGE_BYTES);
    let next_offset = offset
        .checked_add(padded as u64)
        .ok_or_else(|| Error::ResourceExhausted("overlay WAL offset overflow".into()))?;
    Ok(FrameScanStep::Frame {
        header: op_count,
        body_offset,
        body_len,
        next_offset,
    })
}
