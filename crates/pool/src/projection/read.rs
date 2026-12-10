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

enum RangeOutput<'a> {
    Writer(&'a mut dyn Write),
    Frames(&'a mut dyn FrameSink),
}

impl RangeOutput<'_> {
    fn with_writer(&mut self, write: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
        match self {
            Self::Writer(output) => write(*output),
            Self::Frames(sink) => write(&mut CopyWriter(*sink)),
        }
    }
}

/// Stream a clamped range into a writer, reading only intersecting chunks.
pub(super) fn read_spans_range(
    blob: &dyn BlobPort,
    spans: &[ProjectedChunkSpan],
    file_size: u64,
    offset: u64,
    length: u64,
    output: &mut dyn Write,
) -> Result<u64> {
    read_spans(
        blob,
        spans,
        file_size,
        offset,
        length,
        RangeOutput::Writer(output),
    )
}

/// Stream a clamped range into a frame sink, retaining ownership of verified frames.
pub(super) fn read_spans_frames(
    blob: &dyn BlobPort,
    spans: &[ProjectedChunkSpan],
    file_size: u64,
    offset: u64,
    length: u64,
    sink: &mut dyn FrameSink,
) -> Result<u64> {
    read_spans(
        blob,
        spans,
        file_size,
        offset,
        length,
        RangeOutput::Frames(sink),
    )
}

fn read_spans(
    blob: &dyn BlobPort,
    spans: &[ProjectedChunkSpan],
    file_size: u64,
    offset: u64,
    length: u64,
    mut output: RangeOutput<'_>,
) -> Result<u64> {
    if offset >= file_size || length == 0 {
        return Ok(0);
    }
    let take_total = length.min(file_size - offset);
    let req_end = offset + take_total;

    // Seek to the first span ending strictly after the offset in O(log chunks).
    let first =
        spans.partition_point(|span| span.logical_offset.saturating_add(span.length) <= offset);
    let mut cursor = offset;

    for span in &spans[first..] {
        if cursor >= req_end || span.logical_offset >= req_end {
            break;
        }
        if cursor < span.logical_offset {
            output.with_writer(|writer| write_zeros(writer, span.logical_offset - cursor))?;
            cursor = span.logical_offset;
        }

        let span_end = span
            .logical_offset
            .checked_add(span.length)
            .ok_or_else(|| Error::Corruption("projected span offset overflow".into()))?;
        if span_end <= cursor {
            continue;
        }
        let read_end = req_end.min(span_end);
        let read_len = read_end - cursor;
        let (receipt, receipt_offset) = span.decode_receipt()?;
        let blob_offset = receipt_offset
            .checked_add(cursor - span.logical_offset)
            .ok_or_else(|| Error::Corruption("projected receipt offset overflow".into()))?;

        if let Some(verified) = blob.verified_frames() {
            let mut adapter;
            let sink: &mut dyn FrameSink = match &mut output {
                RangeOutput::Writer(writer) => {
                    adapter = WriteFrameSink { output: *writer };
                    &mut adapter
                }
                RangeOutput::Frames(sink) => *sink,
            };
            verified.read_range_frames(&receipt, blob_offset, read_len, sink)?;
        } else {
            output
                .with_writer(|writer| blob.read_range(&receipt, blob_offset, read_len, writer))?;
        }
        cursor = read_end;
    }

    if cursor < req_end {
        output.with_writer(|writer| write_zeros(writer, req_end - cursor))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{frames::VerifiedBlobSource, unified_view::encode_receipt_span_bytes};
    use model::{ChunkId, DatasetId, OperationDecision, OperationId, PreparedReceipt};
    use parking_lot::Mutex;
    use std::io::Read;

    const PAYLOAD: &[u8] = b"0123456789";
    type ReadCall = (u128, u64, u64);

    #[derive(Default)]
    struct BlobSpy {
        verified: bool,
        fail_at: Option<u128>,
        reads: Mutex<Vec<ReadCall>>,
    }

    impl BlobSpy {
        fn emit(
            &self,
            receipt: &PreparedReceipt,
            offset: u64,
            length: u64,
            write: impl FnOnce(&'static [u8]) -> Result<()>,
        ) -> Result<()> {
            let operation = receipt.operation_id.0;
            self.reads.lock().push((operation, offset, length));
            let payload = &PAYLOAD[offset as usize..(offset + length) as usize];
            if self.fail_at == Some(operation) {
                write(&payload[..1])?;
                return Err(Error::Corruption("injected payload failure".into()));
            }
            write(payload)
        }
    }

    impl BlobPort for BlobSpy {
        fn verified_frames(&self) -> Option<&dyn VerifiedBlobSource> {
            self.verified.then_some(self)
        }

        fn prepare_with_size(
            &self,
            _: DatasetId,
            _: OperationId,
            _: &mut dyn Read,
        ) -> Result<contracts::PreparedBlob> {
            panic!("projection reads do not prepare blobs");
        }

        fn read_range(
            &self,
            receipt: &PreparedReceipt,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            assert!(!self.verified, "verified reads must never retry via Write");
            self.emit(receipt, offset, length, |bytes| {
                output.write_all(bytes)?;
                Ok(())
            })
        }

        fn apply_decision(&self, _: &OperationDecision) -> Result<()> {
            panic!("projection reads do not apply decisions");
        }
    }

    impl VerifiedBlobSource for BlobSpy {
        fn read_range_frames(
            &self,
            receipt: &PreparedReceipt,
            offset: u64,
            length: u64,
            sink: &mut dyn FrameSink,
        ) -> Result<()> {
            assert!(self.verified);
            self.emit(receipt, offset, length, |bytes| {
                for frame in bytes.chunks(sink.frame_bytes()) {
                    let credit = sink.reserve_credit()?;
                    sink.push(credit, Bytes::from_static(frame))?;
                }
                Ok(())
            })
        }
    }

    struct TestFrameSink<'a>(&'a mut Vec<u8>);

    impl FrameSink for TestFrameSink<'_> {
        fn frame_bytes(&self) -> usize {
            2
        }

        fn reserve_credit(&mut self) -> Result<FrameCredit> {
            Ok(Box::new(()))
        }

        fn push(&mut self, credit: FrameCredit, bytes: Bytes) -> Result<()> {
            self.push_copy(credit, &bytes)
        }

        fn push_copy(&mut self, _credit: FrameCredit, bytes: &[u8]) -> Result<()> {
            assert!(bytes.len() <= self.frame_bytes());
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }

    fn span(
        operation: u128,
        logical_offset: u64,
        length: u64,
        receipt_offset: u64,
    ) -> ProjectedChunkSpan {
        let receipt = PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(operation),
            content_hash: ChunkId([0; 32]),
            logical_bytes: PAYLOAD.len() as u64,
        };
        ProjectedChunkSpan {
            logical_offset,
            length,
            chunk_id: receipt.content_hash.0,
            receipt_bytes: encode_receipt_span_bytes(&receipt, receipt_offset),
        }
    }

    fn fixture() -> [ProjectedChunkSpan; 3] {
        [span(1, 2, 4, 0), span(2, 8, 3, 5), span(3, 11, 2, 1)]
    }

    fn read(
        blob: &BlobSpy,
        spans: &[ProjectedChunkSpan],
        file_size: u64,
        offset: u64,
        length: u64,
        framed: bool,
    ) -> (Result<u64>, Vec<u8>) {
        let mut bytes = Vec::new();
        let result = if framed {
            read_spans_frames(
                blob,
                spans,
                file_size,
                offset,
                length,
                &mut TestFrameSink(&mut bytes),
            )
        } else {
            read_spans_range(blob, spans, file_size, offset, length, &mut bytes)
        };
        (result, bytes)
    }

    #[test]
    fn outputs_agree_on_range_boundaries_and_blob_reads() -> Result<()> {
        let spans = fixture();
        type RangeCase = (u64, u64, &'static [u8], &'static [ReadCall]);
        let cases: &[RangeCase] = &[
            (0, 2, b"\0\0", &[]),
            (2, 4, b"0123", &[(1, 0, 4)]),
            (6, 2, b"\0\0", &[]),
            (5, 5, b"3\0\x0056", &[(1, 3, 1), (2, 5, 2)]),
            (9, 4, b"6712", &[(2, 6, 2), (3, 1, 2)]),
            (11, 2, b"12", &[(3, 1, 2)]),
            (12, u64::MAX, b"2\0\0", &[(3, 2, 1)]),
            (13, 2, b"\0\0", &[]),
            (15, 1, b"", &[]),
            (u64::MAX, 1, b"", &[]),
            (3, 0, b"", &[]),
        ];
        for verified in [false, true] {
            for framed in [false, true] {
                let blob = BlobSpy {
                    verified,
                    ..BlobSpy::default()
                };
                for &(offset, length, expected, reads) in cases {
                    let (result, bytes) = read(&blob, &spans, 15, offset, length, framed);
                    assert_eq!(
                        result?,
                        expected.len() as u64,
                        "offset {offset}, length {length}"
                    );
                    assert_eq!(bytes, expected, "offset {offset}, length {length}");
                    assert_eq!(
                        blob.reads.lock().as_slice(),
                        reads,
                        "offset {offset}, length {length}"
                    );
                    blob.reads.lock().clear();
                }
            }
        }
        Ok(())
    }

    #[test]
    fn stops_after_a_blob_error_with_partial_output() {
        let spans = fixture();
        for verified in [false, true] {
            for framed in [false, true] {
                let blob = BlobSpy {
                    verified,
                    fail_at: Some(2),
                    ..BlobSpy::default()
                };
                let (result, bytes) = read(&blob, &spans, 15, 5, 10, framed);
                assert!(
                    matches!(result, Err(Error::Corruption(message)) if message == "injected payload failure")
                );
                assert_eq!(bytes, b"3\0\x005");
                assert_eq!(*blob.reads.lock(), [(1, 3, 1), (2, 5, 3)]);
            }
        }
    }

    #[test]
    fn rejects_invalid_receipts_only_when_intersected() -> Result<()> {
        let mut spans = fixture();
        spans[1].receipt_bytes.clear();
        for framed in [false, true] {
            let blob = BlobSpy::default();
            let (result, bytes) = read(&blob, &spans, 15, 6, 2, framed);
            assert_eq!(result?, 2);
            assert_eq!(bytes, b"\0\0");

            let (result, bytes) = read(&blob, &spans, 15, 6, 6, framed);
            assert!(matches!(result, Err(Error::InvalidArgument(_))));
            assert_eq!(bytes, b"\0\0");
            assert!(blob.reads.lock().is_empty());
        }
        Ok(())
    }
}
