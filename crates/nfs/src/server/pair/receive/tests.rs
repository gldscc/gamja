use super::*;
use std::{
    cell::RefCell,
    io::Write,
    net::TcpListener,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Modes {
    changes: RefCell<Vec<bool>>,
    fail_on: Option<bool>,
}
impl Mode for Modes {
    fn nonblocking(&self, enabled: bool) -> io::Result<()> {
        self.changes.borrow_mut().push(enabled);
        if self.fail_on == Some(enabled) {
            Err(io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(())
        }
    }
}
fn sockets() -> (TcpStream, TcpStream) {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let cl = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
    let sv = ln.accept().unwrap().0;
    sv.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    (cl, sv)
}
fn ready(s: &TcpStream, len: usize) {
    let (dl, mut p) = (Instant::now() + Duration::from_secs(1), vec![0; len]);
    while s.peek(&mut p).unwrap() < len {
        assert!(Instant::now() < dl);
        std::thread::yield_now();
    }
}
fn cfg() -> Config {
    Config::with_tables(
        std::sync::Arc::new(crate::server::pair::tests::support::MemoryTableStore::default())
            .client(),
    )
}

#[test]
fn idle_partial_fragmented_cap_bounds_and_nonblocking_peek_errors() {
    let frag = [
        &3u32.to_be_bytes()[..],
        b"abc",
        &0x8000_0002u32.to_be_bytes(),
        b"de",
    ]
    .concat();
    for (wire, exp) in [
        (vec![], None),
        (vec![0x80, 0], None),
        (
            [&(0x8000_1000u32.to_be_bytes())[..], &[8; 7]].concat(),
            None,
        ),
        (frag, Some(b"abcde".as_slice())),
    ] {
        let (mut cl, mut sv) = sockets();
        cl.write_all(&wire).unwrap();
        if !wire.is_empty() {
            ready(&sv, wire.len());
        }
        let (first, t0) = (vec![9u8; 32], Instant::now());
        assert!(
            available(&mut sv, first.capacity(), &cfg())
                .unwrap()
                .is_none()
        );
        assert!(t0.elapsed() < Duration::from_millis(500) && first == [9; 32]);
        if let Some(rec) = exp {
            assert_eq!(
                crate::rpc::read_record(&mut sv, 4096).unwrap().unwrap(),
                rec
            );
        } else if !wire.is_empty() {
            let mut unread = vec![0; wire.len()];
            sv.read_exact(&mut unread).unwrap();
            assert_eq!(unread, wire);
        }
    }

    for kind in [
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
        io::ErrorKind::ConnectionReset,
    ] {
        let m = Modes::default();
        let r: io::Result<()> = nonblocking(&m, || Err(kind.into()));
        assert!(r.unwrap_err().kind() == kind && *m.changes.borrow() == [true, false]);
    }
    for fail_on in [true, false] {
        let m = Modes {
            fail_on: Some(fail_on),
            ..Default::default()
        };
        let called = std::cell::Cell::new(false);
        assert_eq!(
            nonblocking(&m, || {
                called.set(true);
                Ok(())
            })
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(
            called.get() == !fail_on
                && *m.changes.borrow()
                    == if fail_on {
                        vec![true]
                    } else {
                        vec![true, false]
                    }
        );
    }

    // Complete frame consumes one; oversized or overallocated first record leaves second untouched.
    let (mut cl, mut sv) = sockets();
    let frame = [&0x8000_0005u32.to_be_bytes()[..], b"hello", b"tail"].concat();
    cl.write_all(&frame).unwrap();
    ready(&sv, frame.len());
    assert_eq!(
        &available(&mut sv, vec![3u8; 20].capacity(), &cfg())
            .unwrap()
            .unwrap()[4..],
        b"hello"
    );
    let mut tail = [0; 4];
    sv.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"tail");

    let over = [&0x8000_0801u32.to_be_bytes()[..], &[4; 2049]].concat();
    cl.write_all(&over).unwrap();
    ready(&sv, over.len());
    let mut s = cfg();
    (s.max_io_bytes, s.max_record_bytes) = (1024, 2048);
    assert!(available(&mut sv, 1024, &s).unwrap().is_none());
    assert_eq!(
        crate::rpc::read_record(&mut sv, 4096).unwrap().unwrap(),
        [4; 2049]
    );

    let s = cfg();
    let bound = 2 * s.max_record_bytes.min(s.max_io_bytes as usize + 1024);
    let mut first = Vec::with_capacity(bound);
    first.extend_from_slice(&[7u8; 64]);
    let ptr = first.as_ptr();
    let f = [&0x8000_0005u32.to_be_bytes()[..], b"hello"].concat();
    cl.write_all(&f).unwrap();
    ready(&sv, f.len());
    assert!(available(&mut sv, first.capacity(), &s).unwrap().is_none() && first.as_ptr() == ptr);
    assert_eq!(
        crate::rpc::read_record(&mut sv, s.max_record_bytes)
            .unwrap()
            .unwrap(),
        b"hello"
    );

    // Two full 64KiB WRITE RPCs fit within the native record cap.
    let fx = super::super::tests::Fixture::with_io_bytes(true, 65536);
    let s = &fx.server.shared.config;
    let c1 = fx.request(10, 0, 1000, [0; 16], Some(1 << 4));
    let c2 = fx.request(11, 65536, 1000, [0; 16], Some(1 << 4));
    let f1 = [&(0x8000_0000 | c1.len() as u32).to_be_bytes()[..], &c1].concat();
    let first = crate::rpc::read_record(&mut f1.as_slice(), s.max_record_bytes)
        .unwrap()
        .unwrap();
    assert!(
        super::super::shape::parse(&first, s).is_some()
            && super::super::shape::parse(&c2, s).is_some()
    );
    let f2 = [&(0x8000_0000 | c2.len() as u32).to_be_bytes()[..], &c2].concat();
    let (mut cl, mut sv) = sockets();
    cl.write_all(&f2).unwrap();
    ready(&sv, f2.len());
    let rec = available(&mut sv, first.capacity(), s)
        .unwrap()
        .expect("fit pair buffer");
    let bound = 2 * s.max_record_bytes.min(s.max_io_bytes as usize + 1024);
    assert!(&rec[4..] == c2.as_slice() && first.capacity() + rec.capacity() <= bound);
}
