use super::*;
use std::collections::VecDeque;

enum Step {
    Bytes(usize),
    Interrupted,
    Zero,
    Failure,
}
#[derive(Default)]
struct Scripted {
    steps: VecDeque<Step>,
    output: Vec<u8>,
    scalar_calls: usize,
    vectored_calls: usize,
    flush_calls: usize,
    flush_error: bool,
}
impl Scripted {
    fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            ..Self::default()
        }
    }
    fn next(&mut self, length: usize) -> io::Result<usize> {
        match self.steps.pop_front().unwrap_or(Step::Bytes(usize::MAX)) {
            Step::Bytes(count) => Ok(count.min(length)),
            Step::Interrupted => Err(io::ErrorKind::Interrupted.into()),
            Step::Zero => Ok(0),
            Step::Failure => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}
impl Write for Scripted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.scalar_calls += 1;
        let count = self.next(bytes.len())?;
        self.output.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn write_vectored(&mut self, buffers: &[IoSlice<'_>]) -> io::Result<usize> {
        self.vectored_calls += 1;
        let count = self.next(buffers.iter().map(|bytes| bytes.len()).sum())?;
        let mut remaining = count;
        for buffer in buffers {
            let copied = remaining.min(buffer.len());
            self.output.extend_from_slice(&buffer[..copied]);
            remaining -= copied;
        }
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flush_calls += 1;
        if self.flush_error {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}
fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut expected = ((bytes.len() as u32) | 0x80000000).to_be_bytes().to_vec();
    expected.extend_from_slice(bytes);
    expected
}

#[test]
fn full_marker_and_payload_use_one_vectored_call_and_preserve_record_bytes() {
    for payload in [&b""[..], &b"reply"[..], &vec![7; 65536][..]] {
        let mut output = Scripted::default();
        write_record(&mut output, payload).unwrap();
        assert_eq!(output.output, frame(payload));
        assert_eq!(output.vectored_calls, 1);
        assert_eq!(output.scalar_calls, 0);
        assert_eq!(output.flush_calls, 1);
        assert_eq!(
            read_record(&mut &output.output[..], payload.len())
                .unwrap()
                .unwrap(),
            payload
        );
    }
}

#[test]
fn two_complete_replies_use_one_vectored_write_and_keep_both_record_markers() {
    for (first, second) in [(b"first".as_slice(), b"second".as_slice()), (&[], &[])] {
        let mut output = Scripted::default();
        write_pair(&mut output, first, second).unwrap();
        assert_eq!(output.output, [frame(first), frame(second)].concat());
        assert_eq!(output.vectored_calls, 1);
        assert_eq!(output.flush_calls, 1);
        let mut input = output.output.as_slice();
        assert_eq!(read_record(&mut input, 1024).unwrap().unwrap(), first);
        assert_eq!(read_record(&mut input, 1024).unwrap().unwrap(), second);
        assert!(input.is_empty());
    }
}

#[test]
fn pair_short_writes_cross_both_records_and_retry_interrupted_without_duplication() {
    let mut output = Scripted::new([
        Step::Interrupted,
        Step::Bytes(2),
        Step::Bytes(5),
        Step::Interrupted,
        Step::Bytes(4),
        Step::Bytes(1),
        Step::Bytes(usize::MAX),
    ]);
    write_pair(&mut output, b"first", b"last").unwrap();
    assert_eq!(output.output, [frame(b"first"), frame(b"last")].concat());
    assert_eq!(output.vectored_calls, 7);
    assert_eq!(output.flush_calls, 1);
}

#[test]
fn pair_zero_or_hard_error_after_first_reply_never_duplicates_or_flushes_it() {
    for (step, kind) in [
        (Step::Zero, io::ErrorKind::WriteZero),
        (Step::Failure, io::ErrorKind::BrokenPipe),
    ] {
        let mut output = Scripted::new([Step::Bytes(frame(b"first").len()), step]);
        assert_eq!(
            write_pair(&mut output, b"first", b"second")
                .unwrap_err()
                .kind(),
            kind
        );
        assert_eq!(output.output, frame(b"first"));
        assert_eq!(output.vectored_calls, 2);
        assert_eq!(output.flush_calls, 0);
    }
    let mut output = Scripted {
        flush_error: true,
        ..Scripted::default()
    };
    assert_eq!(
        write_pair(&mut output, b"first", b"second")
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(output.output, [frame(b"first"), frame(b"second")].concat());
    assert_eq!(output.flush_calls, 1);
}

#[test]
fn partial_marker_and_cross_slice_writes_retry_interrupted_without_duplication() {
    let mut output = Scripted::new([
        Step::Interrupted,
        Step::Bytes(1),
        Step::Bytes(2),
        Step::Interrupted,
        Step::Bytes(3),
        Step::Bytes(1),
        Step::Bytes(usize::MAX),
    ]);
    write_record(&mut output, b"reply").unwrap();
    assert_eq!(output.output, frame(b"reply"));
    assert_eq!(output.vectored_calls, 7);
    assert_eq!(output.flush_calls, 1);
}

#[test]
fn zero_and_hard_write_errors_stop_without_flushing_or_retrying_data() {
    for written in [0, 2, 4, 6] {
        for (step, kind) in [
            (Step::Zero, io::ErrorKind::WriteZero),
            (Step::Failure, io::ErrorKind::BrokenPipe),
        ] {
            let mut output = Scripted::new(
                (written != 0)
                    .then_some(Step::Bytes(written))
                    .into_iter()
                    .chain([step]),
            );
            assert_eq!(
                write_record(&mut output, b"reply").unwrap_err().kind(),
                kind
            );
            assert_eq!(output.output, frame(b"reply")[..written]);
            assert_eq!(output.flush_calls, 0);
            assert_eq!(output.vectored_calls, 1 + usize::from(written != 0));
        }
    }
}

#[test]
fn final_flush_error_is_returned_after_the_complete_frame() {
    let mut output = Scripted {
        flush_error: true,
        ..Scripted::default()
    };
    assert_eq!(
        write_record(&mut output, b"reply").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(output.output, frame(b"reply"));
    assert_eq!(output.flush_calls, 1);
}

#[test]
fn writers_with_only_scalar_write_still_complete_marker_and_payload() {
    struct Scalar(Scripted);
    impl Write for Scalar {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    for payload in [&b""[..], &b"reply"[..]] {
        let mut output = Scalar(Scripted::new([
            Step::Bytes(1),
            Step::Interrupted,
            Step::Bytes(1),
        ]));
        write_record(&mut output, payload).unwrap();
        assert_eq!(output.0.output, frame(payload));
        assert_eq!(output.0.vectored_calls, 0);
        assert_eq!(output.0.flush_calls, 1);
        let mut output = Scalar(Scripted::default());
        write_pair(&mut output, payload, b"next").unwrap();
        assert_eq!(output.0.output, [frame(payload), frame(b"next")].concat());
        assert_eq!(output.0.vectored_calls, 0);
        assert_eq!(output.0.flush_calls, 1);
    }
}
