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
    scalar: usize,
    vectored: usize,
    flushes: usize,
    flush_err: bool,
}
impl Scripted {
    fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            ..Default::default()
        }
    }
    fn next(&mut self, len: usize) -> io::Result<usize> {
        match self.steps.pop_front().unwrap_or(Step::Bytes(usize::MAX)) {
            Step::Bytes(n) => Ok(n.min(len)),
            Step::Interrupted => Err(io::ErrorKind::Interrupted.into()),
            Step::Zero => Ok(0),
            Step::Failure => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}
impl Write for Scripted {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.scalar += 1;
        let n = self.next(b.len())?;
        self.output.extend_from_slice(&b[..n]);
        Ok(n)
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.vectored += 1;
        let mut rem = self.next(bufs.iter().map(|b| b.len()).sum())?;
        let mut total = 0;
        for b in bufs {
            let c = rem.min(b.len());
            self.output.extend_from_slice(&b[..c]);
            rem -= c;
            total += c;
        }
        Ok(total)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if self.flush_err {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}
fn frame(b: &[u8]) -> Vec<u8> {
    [&((b.len() as u32) | 0x80000000).to_be_bytes()[..], b].concat()
}

#[test]
fn vectored_scalar_short_interrupted_and_error_writes_preserve_markers() {
    for p in [&b""[..], &b"reply"[..], &vec![7; 65536][..]] {
        let mut o = Scripted::default();
        write_record(&mut o, p).unwrap();
        assert!(o.output == frame(p) && (o.vectored, o.scalar, o.flushes) == (1, 0, 1));
        assert_eq!(
            read_record(&mut &o.output[..], p.len()).unwrap().unwrap(),
            p
        );
    }
    for (a, b) in [(b"first".as_slice(), b"second".as_slice()), (&[], &[])] {
        let mut o = Scripted::default();
        write_pair(&mut o, a, b).unwrap();
        assert!(o.output == [frame(a), frame(b)].concat() && (o.vectored, o.flushes) == (1, 1));
        let mut i = o.output.as_slice();
        assert_eq!(
            (
                read_record(&mut i, 1024).unwrap().unwrap(),
                read_record(&mut i, 1024).unwrap().unwrap()
            ),
            (a.to_vec(), b.to_vec())
        );
        assert!(i.is_empty());
    }
    struct Scalar(Scripted);
    impl Write for Scalar {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    for p in [&b""[..], &b"reply"[..]] {
        let mut o = Scalar(Scripted::new([
            Step::Bytes(1),
            Step::Interrupted,
            Step::Bytes(1),
        ]));
        write_record(&mut o, p).unwrap();
        assert!(o.0.output == frame(p) && (o.0.vectored, o.0.flushes) == (0, 1));
        let mut o = Scalar(Scripted::default());
        write_pair(&mut o, p, b"next").unwrap();
        assert!(
            o.0.output == [frame(p), frame(b"next")].concat()
                && (o.0.vectored, o.0.flushes) == (0, 1)
        );
    }

    let mut s = Scripted::new([
        Step::Interrupted,
        Step::Bytes(1),
        Step::Bytes(2),
        Step::Interrupted,
        Step::Bytes(3),
        Step::Bytes(1),
        Step::Bytes(usize::MAX),
    ]);
    write_record(&mut s, b"reply").unwrap();
    assert!(s.output == frame(b"reply") && (s.vectored, s.flushes) == (7, 1));
    let mut p = Scripted::new([
        Step::Interrupted,
        Step::Bytes(2),
        Step::Bytes(5),
        Step::Interrupted,
        Step::Bytes(4),
        Step::Bytes(1),
        Step::Bytes(usize::MAX),
    ]);
    write_pair(&mut p, b"first", b"last").unwrap();
    assert!(
        p.output == [frame(b"first"), frame(b"last")].concat() && (p.vectored, p.flushes) == (7, 1)
    );

    for (step, kind) in [
        (Step::Zero, io::ErrorKind::WriteZero),
        (Step::Failure, io::ErrorKind::BrokenPipe),
    ] {
        for w in [0, 2, 4, 6] {
            let mut o = Scripted::new((w != 0).then_some(Step::Bytes(w)).into_iter().chain([
                match &step {
                    Step::Zero => Step::Zero,
                    _ => Step::Failure,
                },
            ]));
            assert_eq!(write_record(&mut o, b"reply").unwrap_err().kind(), kind);
            assert!(
                o.output == frame(b"reply")[..w]
                    && (o.flushes, o.vectored) == (0, 1 + usize::from(w != 0))
            );
        }
        let mut o = Scripted::new([Step::Bytes(frame(b"first").len()), step]);
        assert_eq!(
            write_pair(&mut o, b"first", b"second").unwrap_err().kind(),
            kind
        );
        assert!(o.output == frame(b"first") && (o.vectored, o.flushes) == (2, 0));
    }
    let mut o1 = Scripted {
        flush_err: true,
        ..Default::default()
    };
    assert_eq!(
        write_record(&mut o1, b"reply").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(o1.output == frame(b"reply") && o1.flushes == 1);
    let mut o2 = Scripted {
        flush_err: true,
        ..Default::default()
    };
    assert_eq!(
        write_pair(&mut o2, b"first", b"second").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(o2.output == [frame(b"first"), frame(b"second")].concat() && o2.flushes == 1);
}
