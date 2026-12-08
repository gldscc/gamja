//! Reusable BLAKE3-verified length-prefixed framed-log scan and tail-recovery primitives.

use super::{BLAKE3_TRAILER_LEN, checked_u32_len, read_bytes, read_u32_le};
use crate::{Error, Result};
use std::fs::File;

const MAGIC_FRAME_LEN_BYTES: usize = 4;

/// Policy for handling incomplete or corrupt trailing frames during framed-log recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TailPolicy {
    /// Non-final sealed segment: any truncated or corrupt frame is fatal corruption.
    Strict,
    /// Active tail segment: truncate incomplete or corrupt tail frames cleanly on reopen.
    Truncate,
}

impl TailPolicy {
    /// Select the recovery policy for segment `segment_index` out of `segment_count`.
    #[inline]
    pub const fn for_segment_position(segment_index: usize, segment_count: usize) -> Self {
        if segment_index + 1 == segment_count {
            Self::Truncate
        } else {
            Self::Strict
        }
    }

    /// Return `true` when incomplete or corrupt trailing bytes may be truncated on reopen.
    #[inline]
    pub const fn allows_torn_tail(self) -> bool {
        matches!(self, Self::Truncate)
    }
}

/// Outcome of scanning one frame slot during framed-log recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameScanStep<H = ()> {
    /// Verified frame header/payload located; advance the scan cursor to `next_offset`.
    Frame {
        header: H,
        body_offset: u64,
        body_len: usize,
        next_offset: u64,
    },
    /// Incomplete or corrupt trailing bytes encountered under [`TailPolicy::Truncate`].
    TruncateTail { offset: u64 },
}

/// Decide how to handle a truncated or corrupt frame at `offset` under `policy`.
///
/// Under [`TailPolicy::Truncate`], returns [`FrameScanStep::TruncateTail`].
/// Under [`TailPolicy::Strict`], fails closed with [`Error::Corruption`].
#[inline]
pub fn on_tail<H>(
    policy: TailPolicy,
    offset: u64,
    corruption_message: impl Into<String>,
) -> Result<FrameScanStep<H>> {
    match policy {
        TailPolicy::Truncate => Ok(FrameScanStep::TruncateTail { offset }),
        TailPolicy::Strict => Err(Error::Corruption(std::borrow::Cow::Owned(
            corruption_message.into(),
        ))),
    }
}

/// Truncate `file` to `new_len` and flush both file data and inode size metadata durably.
pub fn truncate(file: &File, new_len: u64) -> Result<()> {
    file.set_len(new_len)?;
    file.sync_all()?;
    Ok(())
}

/// Compute the 32-byte BLAKE3 checksum over `header_prefix || body`.
#[inline]
pub fn checksum(header_prefix: &[u8], body: &[u8]) -> [u8; BLAKE3_TRAILER_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header_prefix);
    hasher.update(body);
    *hasher.finalize().as_bytes()
}

/// Verify that `expected` equals the BLAKE3 checksum over `header_prefix || body`.
#[inline]
pub fn verify(header_prefix: &[u8], body: &[u8], expected: &[u8; BLAKE3_TRAILER_LEN]) -> bool {
    checksum(header_prefix, body) == *expected
}

/// Byte length of a `magic || body_len(u32 LE) || blake3(32)` frame header.
#[inline]
pub const fn header_len(magic_len: usize) -> usize {
    magic_len + MAGIC_FRAME_LEN_BYTES + BLAKE3_TRAILER_LEN
}

/// Encode a BLAKE3-verified `magic || body_len(u32 LE) || checksum(32) || body` frame.
pub fn encode(
    magic: &[u8],
    body: &[u8],
    max_body_len: usize,
    field: &'static str,
) -> Result<Vec<u8>> {
    if body.is_empty() || body.len() > max_body_len {
        return Err(Error::InvalidArgument(
            "framed log payload length outside permitted bound".into(),
        ));
    }
    let body_len = checked_u32_len(body.len(), field)?;
    let hdr_len = header_len(magic.len());
    let total_len = hdr_len
        .checked_add(body.len())
        .ok_or(Error::InvalidArgument(
            "framed log frame size overflow".into(),
        ))?;

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(magic);
    frame.extend_from_slice(&body_len.to_le_bytes());
    let sum = checksum(&frame, body);
    frame.extend_from_slice(&sum);
    frame.extend_from_slice(body);
    Ok(frame)
}

/// Scan and verify one `magic || body_len(u32 LE) || checksum(32) || body` frame from `raw[offset..]`.
///
/// Fails closed with [`Error::Corruption`] on offsets past the end of `raw`, non-magic data
/// (such as legacy JSON logs), or mid-file BLAKE3 mismatches. Defers torn-tail
/// header/body/checksum errors to [`on_tail`].
pub fn scan<'a>(
    raw: &'a [u8],
    offset: usize,
    magic: &[u8],
    max_body_len: usize,
    policy: TailPolicy,
) -> Result<FrameScanStep<&'a [u8]>> {
    let remaining = raw
        .len()
        .checked_sub(offset)
        .ok_or_else(|| Error::Corruption("framed log scan offset exceeds input length".into()))?;
    let hdr_len = header_len(magic.len());

    if remaining < magic.len() {
        if magic.starts_with(&raw[offset..]) {
            return on_tail(policy, offset as u64, "truncated framed log magic header");
        }
        return Err(Error::Corruption("invalid framed log magic".into()));
    }
    if &raw[offset..offset + magic.len()] != magic {
        return Err(Error::Corruption("invalid framed log magic".into()));
    }
    if remaining < hdr_len {
        return on_tail(policy, offset as u64, "truncated framed log header");
    }

    let len_start = offset + magic.len();
    let checksum_start = len_start + MAGIC_FRAME_LEN_BYTES;
    let body_len = read_u32_le(&raw[len_start..checksum_start])? as usize;
    let expected_checksum =
        read_bytes::<BLAKE3_TRAILER_LEN>(&raw[checksum_start..offset + hdr_len])?;
    if body_len == 0 || body_len > max_body_len {
        return Err(Error::Corruption(
            "invalid framed log body length in header".into(),
        ));
    }

    let frame_len = hdr_len
        .checked_add(body_len)
        .ok_or_else(|| Error::Corruption("framed log frame length overflow".into()))?;
    if frame_len > remaining {
        return on_tail(policy, offset as u64, "truncated framed log body");
    }

    let body_start = offset + hdr_len;
    let frame_end = offset + frame_len;
    let body = &raw[body_start..frame_end];
    if !verify(&raw[offset..checksum_start], body, &expected_checksum) {
        if frame_end == raw.len() {
            return on_tail(
                policy,
                offset as u64,
                "framed log tail BLAKE3 checksum mismatch",
            );
        }
        return Err(Error::Corruption(
            "framed log mid-file BLAKE3 checksum mismatch".into(),
        ));
    }

    Ok(FrameScanStep::Frame {
        header: body,
        body_offset: body_start as u64,
        body_len,
        next_offset: frame_end as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::OpenOptions, io::Write};

    const TEST_MAGIC: &[u8; 8] = b"TSTFL001";

    #[test]
    fn tail_policy_and_on_tail() {
        assert_eq!(TailPolicy::for_segment_position(0, 3), TailPolicy::Strict);
        assert_eq!(TailPolicy::for_segment_position(2, 3), TailPolicy::Truncate);
        assert!(!TailPolicy::Strict.allows_torn_tail());
        assert!(TailPolicy::Truncate.allows_torn_tail());

        assert_eq!(
            on_tail::<()>(TailPolicy::Truncate, 42, "torn").unwrap(),
            FrameScanStep::TruncateTail { offset: 42 }
        );
        assert!(matches!(
            on_tail::<()>(TailPolicy::Strict, 42, "sealed corrupt"),
            Err(Error::Corruption(msg)) if msg == "sealed corrupt"
        ));
    }

    #[test]
    fn magic_frame_roundtrip_torn_tail_and_corruption_cases() -> Result<()> {
        let mut raw = encode(TEST_MAGIC, b"alpha", 1024, "test_body")?;
        let second = encode(TEST_MAGIC, b"beta", 1024, "test_body")?;
        let first_len = raw.len();
        raw.extend_from_slice(&second);

        // Scan two valid frames cleanly.
        match scan(&raw, 0, TEST_MAGIC, 1024, TailPolicy::Strict)? {
            FrameScanStep::Frame {
                header,
                body_len,
                next_offset,
                ..
            } => {
                assert_eq!(
                    (header, body_len, next_offset),
                    (b"alpha".as_slice(), 5, first_len as u64)
                );
            }
            other => panic!("expected frame, got {other:?}"),
        }
        match scan(&raw, first_len, TEST_MAGIC, 1024, TailPolicy::Strict)? {
            FrameScanStep::Frame {
                header,
                next_offset,
                ..
            } => {
                assert_eq!(
                    (header, next_offset),
                    (b"beta".as_slice(), raw.len() as u64)
                );
            }
            other => panic!("expected frame, got {other:?}"),
        }

        // Legacy JSON / non-magic bytes fail closed even when shorter than header.
        for legacy in [b"{}".as_slice(), br#"{"group":"legacy"}"#.as_slice()] {
            assert!(matches!(
                scan(legacy, 0, TEST_MAGIC, 1024, TailPolicy::Truncate),
                Err(Error::Corruption(_))
            ));
        }

        // Torn tail (truncated body, truncated header, torn magic prefix, bad tail checksum).
        for torn_end in [raw.len() - 2, first_len + 12, first_len + 4] {
            let sliced = &raw[..torn_end];
            assert_eq!(
                scan(sliced, first_len, TEST_MAGIC, 1024, TailPolicy::Truncate)?,
                FrameScanStep::TruncateTail {
                    offset: first_len as u64
                }
            );
            assert!(matches!(
                scan(sliced, first_len, TEST_MAGIC, 1024, TailPolicy::Strict),
                Err(Error::Corruption(_))
            ));
        }

        let mut bad_tail_crc = raw.clone();
        let last_idx = bad_tail_crc.len() - 1;
        bad_tail_crc[last_idx] ^= 0xFF;
        assert_eq!(
            scan(
                &bad_tail_crc,
                first_len,
                TEST_MAGIC,
                1024,
                TailPolicy::Truncate
            )?,
            FrameScanStep::TruncateTail {
                offset: first_len as u64
            }
        );

        // Mid-file corruption always fails closed even under Truncate.
        let mut bad_mid_crc = raw.clone();
        bad_mid_crc[header_len(TEST_MAGIC.len())] ^= 0xFF;
        assert!(matches!(
            scan(&bad_mid_crc, 0, TEST_MAGIC, 1024, TailPolicy::Truncate),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn scan_rejects_offsets_past_input_under_both_policies() -> Result<()> {
        let frame = encode(TEST_MAGIC, b"alpha", 1024, "test_body")?;
        for raw in [b"".as_slice(), frame.as_slice()] {
            for offset in [raw.len() + 1, usize::MAX] {
                for policy in [TailPolicy::Strict, TailPolicy::Truncate] {
                    assert!(matches!(
                        scan(raw, offset, TEST_MAGIC, 1024, policy),
                        Err(Error::Corruption(_))
                    ));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn scan_at_exact_eof_uses_tail_policy() -> Result<()> {
        let frame = encode(TEST_MAGIC, b"alpha", 1024, "test_body")?;
        let offset = frame.len();
        assert_eq!(
            scan(&frame, offset, TEST_MAGIC, 1024, TailPolicy::Truncate)?,
            FrameScanStep::TruncateTail {
                offset: offset as u64
            }
        );
        assert!(matches!(
            scan(&frame, offset, TEST_MAGIC, 1024, TailPolicy::Strict),
            Err(Error::Corruption(message)) if message == "truncated framed log magic header"
        ));
        Ok(())
    }

    #[test]
    fn truncate_truncates_on_disk() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("framed-log-trunc.bin");
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)?;
            file.write_all(b"0123456789")?;
            truncate(&file, 4)?;
        }
        let content = crate::fs::read_bounded(&path, 64)?;
        assert_eq!(content, b"0123");
        Ok(())
    }
}
