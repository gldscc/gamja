//! Reusable BLAKE3-verified length-prefixed framed-log scan and tail-recovery primitives.

use super::{BLAKE3_TRAILER_LEN, checked_u32_len, read_bytes, read_u32_le};
use crate::{Error, Result};
use std::fs::File;

const MAGIC_FRAME_LEN_BYTES: usize = 4;

/// Policy for handling incomplete or corrupt trailing frames during framed-log recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TailRecoveryPolicy {
    /// Non-final sealed segment: any truncated or corrupt frame is fatal corruption.
    StrictSealed,
    /// Active tail segment: truncate incomplete or corrupt tail frames cleanly on reopen.
    TruncateTornTail,
}

impl TailRecoveryPolicy {
    /// Select the recovery policy for segment `segment_index` out of `segment_count`.
    #[inline]
    pub const fn for_segment_position(segment_index: usize, segment_count: usize) -> Self {
        if segment_index + 1 == segment_count {
            Self::TruncateTornTail
        } else {
            Self::StrictSealed
        }
    }

    /// Return `true` when incomplete or corrupt trailing bytes may be truncated on reopen.
    #[inline]
    pub const fn allows_torn_tail(self) -> bool {
        matches!(self, Self::TruncateTornTail)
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
    /// Incomplete or corrupt trailing bytes encountered under [`TailRecoveryPolicy::TruncateTornTail`].
    TruncateTail { offset: u64 },
}

/// Decide how to handle a truncated or corrupt frame at `offset` under `policy`.
///
/// Under [`TailRecoveryPolicy::TruncateTornTail`], returns [`FrameScanStep::TruncateTail`].
/// Under [`TailRecoveryPolicy::StrictSealed`], fails closed with [`Error::Corruption`].
#[inline]
pub fn decide_tail_action<H>(
    policy: TailRecoveryPolicy,
    offset: u64,
    corruption_message: impl Into<String>,
) -> Result<FrameScanStep<H>> {
    match policy {
        TailRecoveryPolicy::TruncateTornTail => Ok(FrameScanStep::TruncateTail { offset }),
        TailRecoveryPolicy::StrictSealed => Err(Error::Corruption(corruption_message.into())),
    }
}

/// Truncate `file` to `new_len` and flush both file data and inode size metadata durably.
pub fn truncate_file_durable(file: &File, new_len: u64) -> Result<()> {
    file.set_len(new_len)?;
    file.sync_all()?;
    Ok(())
}

/// Compute the 32-byte BLAKE3 checksum over `header_prefix || body`.
#[inline]
pub fn frame_blake3_checksum(header_prefix: &[u8], body: &[u8]) -> [u8; BLAKE3_TRAILER_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header_prefix);
    hasher.update(body);
    *hasher.finalize().as_bytes()
}

/// Verify that `expected` equals the BLAKE3 checksum over `header_prefix || body`.
#[inline]
pub fn verify_frame_blake3(
    header_prefix: &[u8],
    body: &[u8],
    expected: &[u8; BLAKE3_TRAILER_LEN],
) -> bool {
    frame_blake3_checksum(header_prefix, body) == *expected
}

/// Byte length of a `magic || body_len(u32 LE) || blake3(32)` frame header.
#[inline]
pub const fn magic_frame_header_len(magic_len: usize) -> usize {
    magic_len + MAGIC_FRAME_LEN_BYTES + BLAKE3_TRAILER_LEN
}

/// Encode a BLAKE3-verified `magic || body_len(u32 LE) || checksum(32) || body` frame.
pub fn encode_magic_frame(
    magic: &[u8],
    body: &[u8],
    max_body_len: usize,
    field: &'static str,
) -> Result<Vec<u8>> {
    if body.is_empty() || body.len() > max_body_len {
        return Err(Error::InvalidArgument(
            "framed log payload length outside permitted bound",
        ));
    }
    let body_len = checked_u32_len(body.len(), field)?;
    let header_len = magic_frame_header_len(magic.len());
    let total_len = header_len
        .checked_add(body.len())
        .ok_or(Error::InvalidArgument("framed log frame size overflow"))?;

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(magic);
    frame.extend_from_slice(&body_len.to_le_bytes());
    let checksum = frame_blake3_checksum(&frame, body);
    frame.extend_from_slice(&checksum);
    frame.extend_from_slice(body);
    Ok(frame)
}

/// Scan and verify one `magic || body_len(u32 LE) || checksum(32) || body` frame from `raw[offset..]`.
///
/// Fails closed with [`Error::Corruption`] on non-magic data (such as legacy JSON logs) or mid-file
/// BLAKE3 mismatches, and defers torn-tail header/body/checksum errors to [`decide_tail_action`].
pub fn scan_magic_frame_slice<'a>(
    raw: &'a [u8],
    offset: usize,
    magic: &[u8],
    max_body_len: usize,
    policy: TailRecoveryPolicy,
) -> Result<FrameScanStep<&'a [u8]>> {
    let remaining = raw.len().saturating_sub(offset);
    let header_len = magic_frame_header_len(magic.len());

    if remaining < magic.len() {
        if magic.starts_with(&raw[offset..]) {
            return decide_tail_action(policy, offset as u64, "truncated framed log magic header");
        }
        return Err(Error::Corruption("invalid framed log magic".into()));
    }
    if &raw[offset..offset + magic.len()] != magic {
        return Err(Error::Corruption("invalid framed log magic".into()));
    }
    if remaining < header_len {
        return decide_tail_action(policy, offset as u64, "truncated framed log header");
    }

    let len_start = offset + magic.len();
    let checksum_start = len_start + MAGIC_FRAME_LEN_BYTES;
    let body_len = read_u32_le(&raw[len_start..checksum_start])? as usize;
    let expected_checksum =
        read_bytes::<BLAKE3_TRAILER_LEN>(&raw[checksum_start..offset + header_len])?;
    if body_len == 0 || body_len > max_body_len {
        return Err(Error::Corruption(
            "invalid framed log body length in header".into(),
        ));
    }

    let frame_len = header_len
        .checked_add(body_len)
        .ok_or_else(|| Error::Corruption("framed log frame length overflow".into()))?;
    if frame_len > remaining {
        return decide_tail_action(policy, offset as u64, "truncated framed log body");
    }

    let body_start = offset + header_len;
    let frame_end = offset + frame_len;
    let body = &raw[body_start..frame_end];
    if !verify_frame_blake3(&raw[offset..checksum_start], body, &expected_checksum) {
        if frame_end == raw.len() {
            return decide_tail_action(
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

    const TEST_MAGIC: &[u8; 8] = b"GJFL0001";

    #[test]
    fn tail_recovery_policy_and_decide_action() {
        assert_eq!(
            TailRecoveryPolicy::for_segment_position(0, 3),
            TailRecoveryPolicy::StrictSealed
        );
        assert_eq!(
            TailRecoveryPolicy::for_segment_position(2, 3),
            TailRecoveryPolicy::TruncateTornTail
        );
        assert!(!TailRecoveryPolicy::StrictSealed.allows_torn_tail());
        assert!(TailRecoveryPolicy::TruncateTornTail.allows_torn_tail());

        assert_eq!(
            decide_tail_action::<()>(TailRecoveryPolicy::TruncateTornTail, 42, "torn").unwrap(),
            FrameScanStep::TruncateTail { offset: 42 }
        );
        assert!(matches!(
            decide_tail_action::<()>(TailRecoveryPolicy::StrictSealed, 42, "sealed corrupt"),
            Err(Error::Corruption(msg)) if msg == "sealed corrupt"
        ));
    }

    #[test]
    fn magic_frame_roundtrip_torn_tail_and_corruption_cases() -> Result<()> {
        let mut raw = encode_magic_frame(TEST_MAGIC, b"alpha", 1024, "test_body")?;
        let second = encode_magic_frame(TEST_MAGIC, b"beta", 1024, "test_body")?;
        let first_len = raw.len();
        raw.extend_from_slice(&second);

        // Scan two valid frames cleanly.
        match scan_magic_frame_slice(&raw, 0, TEST_MAGIC, 1024, TailRecoveryPolicy::StrictSealed)? {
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
        match scan_magic_frame_slice(
            &raw,
            first_len,
            TEST_MAGIC,
            1024,
            TailRecoveryPolicy::StrictSealed,
        )? {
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
                scan_magic_frame_slice(
                    legacy,
                    0,
                    TEST_MAGIC,
                    1024,
                    TailRecoveryPolicy::TruncateTornTail
                ),
                Err(Error::Corruption(_))
            ));
        }

        // Torn tail (truncated body, truncated header, torn magic prefix, bad tail checksum).
        for torn_end in [raw.len() - 2, first_len + 12, first_len + 4] {
            let sliced = &raw[..torn_end];
            assert_eq!(
                scan_magic_frame_slice(
                    sliced,
                    first_len,
                    TEST_MAGIC,
                    1024,
                    TailRecoveryPolicy::TruncateTornTail
                )?,
                FrameScanStep::TruncateTail {
                    offset: first_len as u64
                }
            );
            assert!(matches!(
                scan_magic_frame_slice(
                    sliced,
                    first_len,
                    TEST_MAGIC,
                    1024,
                    TailRecoveryPolicy::StrictSealed
                ),
                Err(Error::Corruption(_))
            ));
        }

        let mut bad_tail_crc = raw.clone();
        let last_idx = bad_tail_crc.len() - 1;
        bad_tail_crc[last_idx] ^= 0xFF;
        assert_eq!(
            scan_magic_frame_slice(
                &bad_tail_crc,
                first_len,
                TEST_MAGIC,
                1024,
                TailRecoveryPolicy::TruncateTornTail
            )?,
            FrameScanStep::TruncateTail {
                offset: first_len as u64
            }
        );

        // Mid-file corruption always fails closed even under TruncateTornTail.
        let mut bad_mid_crc = raw.clone();
        bad_mid_crc[magic_frame_header_len(TEST_MAGIC.len())] ^= 0xFF;
        assert!(matches!(
            scan_magic_frame_slice(
                &bad_mid_crc,
                0,
                TEST_MAGIC,
                1024,
                TailRecoveryPolicy::TruncateTornTail
            ),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn truncate_file_durable_truncates_on_disk() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("gamja-framed-log-trunc-{}.bin", std::process::id()));
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)?;
            file.write_all(b"0123456789")?;
            truncate_file_durable(&file, 4)?;
        }
        let content = std::fs::read(&path)?;
        let _ = std::fs::remove_file(&path);
        assert_eq!(content, b"0123");
        Ok(())
    }
}
