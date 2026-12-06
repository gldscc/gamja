#![forbid(unsafe_code)]
//! `O(log chunks)` seek and direct zero-copy range streaming over [`ProjectedChunkSpan`]s.

use contracts::{
    BlobPort,
    frames::{Bytes, CopyWriter, FrameCredit, FrameSink},
    unified_view::ProjectedChunkSpan,
};
use model::{Error, Result};
use std::io::Write;

const FRAME_BYTES: usize = 64 * 1024;
const ZERO_BUF_BYTES: usize = 64 * 1024;

struct WriteFrameSink<'a> {
    output: &'a mut dyn Write,
}

impl FrameSink for WriteFrameSink<'_> {
    fn frame_bytes(&self) -> usize {
        FRAME_BYTES
    }

    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }

    fn push(&mut self, _credit: FrameCredit, bytes: Bytes) -> Result<()> {
        self.output.write_all(&bytes)?;
        Ok(())
    }

    fn push_copy(&mut self, _credit: FrameCredit, bytes: &[u8]) -> Result<()> {
        self.output.write_all(bytes)?;
        Ok(())
    }
}

/// Stream `[offset .. offset + length)` clamped to `file_size` using `partition_point`
/// binary search over `spans` (`O(log chunks)`), reading ONLY intersecting chunks.
pub(super) fn read_spans_range(
    blob: &dyn BlobPort,
    spans: &[ProjectedChunkSpan],
    file_size: u64,
    offset: u64,
    length: u64,
    output: &mut dyn Write,
) -> Result<u64> {
    if offset >= file_size || length == 0 {
        return Ok(0);
    }
    let take_total = length.min(file_size - offset);
    let req_end = offset
        .checked_add(take_total)
        .ok_or(Error::InvalidArgument(
            "projected read range overflow".into(),
        ))?;

    // O(log chunks) binary search for the first span ending strictly after `offset`.
    let mut idx =
        spans.partition_point(|span| span.logical_offset.saturating_add(span.length) <= offset);
    let mut cursor = offset;

    while cursor < req_end && idx < spans.len() {
        let span = &spans[idx];
        if span.logical_offset >= req_end {
            break;
        }
        if cursor < span.logical_offset {
            let gap = span.logical_offset.min(req_end) - cursor;
            write_zeros(output, gap)?;
            cursor += gap;
            if cursor >= req_end {
                break;
            }
        }
        let span_end = span
            .logical_offset
            .checked_add(span.length)
            .ok_or_else(|| Error::Corruption("projected span offset overflow".into()))?;
        if span_end <= cursor {
            idx += 1;
            continue;
        }
        let ov_start = cursor.max(span.logical_offset);
        let ov_end = req_end.min(span_end);
        let take_len = ov_end - ov_start;
        let (receipt, receipt_offset) = span.decode_receipt()?;
        let blob_offset = receipt_offset
            .checked_add(ov_start - span.logical_offset)
            .ok_or_else(|| Error::Corruption("projected receipt offset overflow".into()))?;

        if let Some(verified) = blob.verified_frames() {
            let mut sink = WriteFrameSink { output };
            verified.read_range_frames(&receipt, blob_offset, take_len, &mut sink)?;
        } else {
            blob.read_range(&receipt, blob_offset, take_len, output)?;
        }
        cursor = ov_end;
        idx += 1;
    }

    if cursor < req_end {
        write_zeros(output, req_end - cursor)?;
    }
    Ok(take_total)
}

/// Stream `[offset .. offset + length)` into a [`FrameSink`] using `O(log chunks)` seek.
pub(super) fn read_spans_frames(
    blob: &dyn BlobPort,
    spans: &[ProjectedChunkSpan],
    file_size: u64,
    offset: u64,
    length: u64,
    sink: &mut dyn FrameSink,
) -> Result<u64> {
    if offset >= file_size || length == 0 {
        return Ok(0);
    }
    let take_total = length.min(file_size - offset);
    let req_end = offset
        .checked_add(take_total)
        .ok_or(Error::InvalidArgument(
            "projected read range overflow".into(),
        ))?;

    let mut idx =
        spans.partition_point(|span| span.logical_offset.saturating_add(span.length) <= offset);
    let mut cursor = offset;

    while cursor < req_end && idx < spans.len() {
        let span = &spans[idx];
        if span.logical_offset >= req_end {
            break;
        }
        if cursor < span.logical_offset {
            let gap = span.logical_offset.min(req_end) - cursor;
            write_zeros(&mut CopyWriter(sink), gap)?;
            cursor += gap;
            if cursor >= req_end {
                break;
            }
        }
        let span_end = span
            .logical_offset
            .checked_add(span.length)
            .ok_or_else(|| Error::Corruption("projected span offset overflow".into()))?;
        if span_end <= cursor {
            idx += 1;
            continue;
        }
        let ov_start = cursor.max(span.logical_offset);
        let ov_end = req_end.min(span_end);
        let take_len = ov_end - ov_start;
        let (receipt, receipt_offset) = span.decode_receipt()?;
        let blob_offset = receipt_offset
            .checked_add(ov_start - span.logical_offset)
            .ok_or_else(|| Error::Corruption("projected receipt offset overflow".into()))?;

        if let Some(verified) = blob.verified_frames() {
            verified.read_range_frames(&receipt, blob_offset, take_len, sink)?;
        } else {
            let mut writer = CopyWriter(sink);
            blob.read_range(&receipt, blob_offset, take_len, &mut writer)?;
        }
        cursor = ov_end;
        idx += 1;
    }

    if cursor < req_end {
        write_zeros(&mut CopyWriter(sink), req_end - cursor)?;
    }
    Ok(take_total)
}

fn write_zeros(output: &mut dyn Write, mut remaining: u64) -> Result<()> {
    static ZEROS: [u8; ZERO_BUF_BYTES] = [0u8; ZERO_BUF_BYTES];
    while remaining > 0 {
        let chunk = remaining.min(ZERO_BUF_BYTES as u64) as usize;
        output.write_all(&ZEROS[..chunk])?;
        remaining -= chunk as u64;
    }
    Ok(())
}
