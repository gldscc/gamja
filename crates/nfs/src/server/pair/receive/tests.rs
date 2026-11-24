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
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = listener.accept().unwrap().0;
    server
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    (client, server)
}

fn ready(stream: &TcpStream, length: usize) {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut peek = vec![0; length];
    while stream.peek(&mut peek).unwrap() < length {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
}

fn config() -> Config {
    Config::new(std::path::PathBuf::new())
}

#[test]
fn idle_partial_and_fragmented_second_record_never_wait_or_consume() {
    let fragmented = [
        &3u32.to_be_bytes()[..],
        b"abc",
        &0x8000_0002u32.to_be_bytes(),
        b"de",
    ]
    .concat();
    for (wire, expected_record) in [
        (Vec::new(), None),
        (vec![0x80, 0], None),
        (
            [&(0x8000_1000u32.to_be_bytes())[..], &[8; 7]].concat(),
            None,
        ),
        (fragmented, Some(b"abcde".as_slice())),
    ] {
        let (mut client, mut server) = sockets();
        client.write_all(&wire).unwrap();
        if !wire.is_empty() {
            ready(&server, wire.len());
        }
        let first = vec![9u8; 32];
        let before = Instant::now();
        assert!(
            available(&mut server, first.capacity(), &config())
                .unwrap()
                .is_none()
        );
        assert!(before.elapsed() < Duration::from_millis(500));
        assert_eq!(first, [9; 32]);
        if let Some(record) = expected_record {
            assert_eq!(
                crate::rpc::read_record(&mut server, 4096).unwrap().unwrap(),
                record
            );
        } else if !wire.is_empty() {
            let mut unread = vec![0; wire.len()];
            server.read_exact(&mut unread).unwrap();
            assert_eq!(unread, wire);
        }
    }
}

#[test]
fn record_cap_bounds_and_nonblocking_peek_errors_restore_mode() {
    use crate::wire::Encoder;

    for kind in [
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
        io::ErrorKind::ConnectionReset,
    ] {
        let mode = Modes::default();
        let result: io::Result<()> = nonblocking(&mode, || Err(kind.into()));
        assert_eq!(result.unwrap_err().kind(), kind);
        assert_eq!(*mode.changes.borrow(), [true, false]);
    }
    for fail_on in [true, false] {
        let mode = Modes {
            fail_on: Some(fail_on),
            ..Default::default()
        };
        let called = std::cell::Cell::new(false);
        let result = nonblocking(&mode, || {
            called.set(true);
            Ok(())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(called.get(), !fail_on);
        assert_eq!(
            *mode.changes.borrow(),
            if fail_on {
                vec![true]
            } else {
                vec![true, false]
            }
        );
    }

    // Complete frame consumes exactly one frame; oversized second record is left untouched.
    let (mut client, mut server) = sockets();
    let frame = [&0x8000_0005u32.to_be_bytes()[..], b"hello", b"tail"].concat();
    client.write_all(&frame).unwrap();
    ready(&server, frame.len());
    let first = vec![3u8; 20];
    let received = available(&mut server, first.capacity(), &config())
        .unwrap()
        .unwrap();
    assert_eq!(&received[4..], b"hello");
    let mut tail = [0; 4];
    server.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"tail");

    let oversized = [&0x8000_0801u32.to_be_bytes()[..], &[4; 2049]].concat();
    client.write_all(&oversized).unwrap();
    ready(&server, oversized.len());
    let mut settings = config();
    settings.max_io_bytes = 1024;
    settings.max_record_bytes = 2048;
    assert!(available(&mut server, 1024, &settings).unwrap().is_none());
    assert_eq!(
        crate::rpc::read_record(&mut server, 4096).unwrap().unwrap(),
        [4; 2049]
    );

    // Overallocated first record falls back without consuming the second.
    let settings = config();
    let bound = 2 * settings
        .max_record_bytes
        .min(settings.max_io_bytes as usize + 1024);
    let mut first = Vec::with_capacity(bound);
    first.extend_from_slice(&[7u8; 64]);
    let address = first.as_ptr();
    let frame = [&0x8000_0005u32.to_be_bytes()[..], b"hello"].concat();
    client.write_all(&frame).unwrap();
    ready(&server, frame.len());
    assert!(
        available(&mut server, first.capacity(), &settings)
            .unwrap()
            .is_none()
    );
    assert_eq!(first.as_ptr(), address);
    assert_eq!(
        crate::rpc::read_record(&mut server, settings.max_record_bytes)
            .unwrap()
            .unwrap(),
        b"hello"
    );

    // Two full 64KiB WRITE RPCs fit within the native record cap without raising it.
    let write_call = |xid: u32, offset: u64| {
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.string("test");
        for value in [1000, 1000, 0] {
            auth.u32(value);
        }
        let mut call = Encoder::default();
        for value in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(value);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.opaque(b"probe");
        for value in [0, 3, 22] {
            call.u32(value);
        }
        call.opaque(&[7; 32]);
        call.u32(38);
        call.fixed(&[0; 16]);
        call.u64(offset);
        call.u32(0);
        call.opaque(&vec![xid as u8; 65536]);
        for value in [9, 1, 1 << 4] {
            call.u32(value);
        }
        call.bytes
    };
    let mut settings = config();
    settings.max_io_bytes = 65536;
    settings.max_record_bytes = settings.max_io_bytes as usize + 4096;
    let first_call = write_call(10, 0);
    let first_frame = [
        &(0x8000_0000 | first_call.len() as u32).to_be_bytes()[..],
        &first_call,
    ]
    .concat();
    let first = crate::rpc::read_record(&mut first_frame.as_slice(), settings.max_record_bytes)
        .unwrap()
        .unwrap();
    let second = write_call(11, 65536);
    assert!(super::super::shape::parse(&first, &settings).is_some());
    assert!(super::super::shape::parse(&second, &settings).is_some());
    let second_frame = [
        &(0x8000_0000 | second.len() as u32).to_be_bytes()[..],
        &second,
    ]
    .concat();
    let (mut client, mut server) = sockets();
    client.write_all(&second_frame).unwrap();
    ready(&server, second_frame.len());
    let received = available(&mut server, first.capacity(), &settings)
        .unwrap()
        .expect("both independently bounded full WRITE records must fit the pair buffer");
    assert_eq!(&received[4..], &second);
    let bound = 2 * settings
        .max_record_bytes
        .min(settings.max_io_bytes as usize + 1024);
    assert!(first.capacity() + received.capacity() <= bound);
}
