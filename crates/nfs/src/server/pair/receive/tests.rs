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
#[test]
fn peek_operation_errors_restore_blocking_mode() {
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
}
#[test]
fn mode_change_failures_are_returned_and_never_start_a_blocking_peek() {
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
fn idle_partial_marker_and_partial_body_never_wait_or_consume() {
    for wire in [
        Vec::new(),
        vec![0x80, 0],
        [&(0x8000_1000u32.to_be_bytes())[..], &[8; 7]].concat(),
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
        if !wire.is_empty() {
            let mut unread = vec![0; wire.len()];
            server.read_exact(&mut unread).unwrap();
            assert_eq!(unread, wire);
        }
    }
}
#[test]
fn complete_second_record_consumes_exactly_one_frame_within_aggregate_cap() {
    let (mut client, mut server) = sockets();
    let frame = [&0x8000_0005u32.to_be_bytes()[..], b"hello", b"tail"].concat();
    client.write_all(&frame).unwrap();
    ready(&server, frame.len());
    let first = vec![3u8; 20];
    let received = available(&mut server, first.capacity(), &config())
        .unwrap()
        .unwrap();
    assert_eq!(&first[..20], [3; 20]);
    assert_eq!(&received[4..], b"hello");
    let mut tail = [0; 4];
    server.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"tail");
    let frame = [&0x8000_0801u32.to_be_bytes()[..], &[4; 2049]].concat();
    client.write_all(&frame).unwrap();
    ready(&server, frame.len());
    let mut settings = config();
    settings.max_io_bytes = 1024;
    settings.max_record_bytes = 2048;
    let first = vec![3u8; 1024];
    assert!(
        available(&mut server, first.capacity(), &settings)
            .unwrap()
            .is_none()
    );
    assert_eq!(first.len(), 1024);
    // This second record alone violates its cap even though both would fit the pair buffer.
    assert_eq!(
        crate::rpc::read_record(&mut server, 4096).unwrap().unwrap(),
        [4; 2049]
    );
}
#[test]
fn fragmented_second_record_is_left_to_the_original_bounded_reader() {
    let (mut client, mut server) = sockets();
    let frame = [
        &3u32.to_be_bytes()[..],
        b"abc",
        &0x8000_0002u32.to_be_bytes(),
        b"de",
    ]
    .concat();
    client.write_all(&frame).unwrap();
    ready(&server, frame.len());
    let first = vec![0u8; 8];
    assert!(
        available(&mut server, first.capacity(), &config())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::rpc::read_record(&mut server, 4096).unwrap().unwrap(),
        b"abcde"
    );
}

#[test]
fn small_second_frame_does_not_double_the_first_allocation_beyond_record_cap() {
    let (mut client, mut server) = sockets();
    let frame = [&0x8000_0100u32.to_be_bytes()[..], &[6; 256]].concat();
    client.write_all(&frame).unwrap();
    ready(&server, frame.len());
    let mut settings = config();
    settings.max_record_bytes = settings.max_io_bytes as usize + 1024;
    let first = vec![8u8; settings.max_io_bytes as usize];
    let received = available(&mut server, first.capacity(), &settings)
        .unwrap()
        .unwrap();
    assert_eq!(received[4..], [6; 256]);
    assert!(first.capacity() <= settings.max_record_bytes);
}

#[test]
fn native_record_cap_accepts_two_complete_full_64k_write_rpcs_without_raising_it() {
    use crate::wire::Encoder;
    fn call(xid: u32, offset: u64) -> Vec<u8> {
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
    }
    let mut settings = config();
    settings.max_io_bytes = 65536;
    settings.max_record_bytes = settings.max_io_bytes as usize + 4096;
    let first_call = call(10, 0);
    let first_frame = [
        &(0x8000_0000 | first_call.len() as u32).to_be_bytes()[..],
        &first_call,
    ]
    .concat();
    let first = crate::rpc::read_record(&mut first_frame.as_slice(), settings.max_record_bytes)
        .unwrap()
        .unwrap();
    let first_len = first.len();
    let second = call(11, 65536);
    assert!(super::super::shape::parse(&first, &settings).is_some());
    assert!(super::super::shape::parse(&second, &settings).is_some());
    let frame = [
        &(0x8000_0000 | second.len() as u32).to_be_bytes()[..],
        &second,
    ]
    .concat();
    let (mut client, mut server) = sockets();
    client.write_all(&frame).unwrap();
    ready(&server, frame.len());
    let received = available(&mut server, first.capacity(), &settings)
        .unwrap()
        .expect("both independently bounded full WRITE records must fit the pair buffer");
    assert_eq!(&received[4..], &second);
    assert_eq!(&first[..first_len], call(10, 0));
    assert!(first_len <= settings.max_record_bytes);
    assert!(second.len() <= settings.max_record_bytes);
    let bound = 2 * settings
        .max_record_bytes
        .min(settings.max_io_bytes as usize + 1024);
    assert!(first.len() + received.len() <= bound);
    assert!(first.capacity() + received.capacity() <= bound);
    assert_eq!(settings.max_record_bytes, 69632);
}

#[test]
fn overallocated_first_record_falls_back_without_consuming_the_second() {
    let settings = config();
    let bound = 2 * settings
        .max_record_bytes
        .min(settings.max_io_bytes as usize + 1024);
    // A fragmented read can retain spare capacity beyond its logical record length.
    let mut first = Vec::with_capacity(bound);
    first.extend_from_slice(&[7u8; 64]);
    let address = first.as_ptr();
    let (mut client, mut server) = sockets();
    let frame = [&0x8000_0005u32.to_be_bytes()[..], b"hello"].concat();
    client.write_all(&frame).unwrap();
    ready(&server, frame.len());
    assert!(
        available(&mut server, first.capacity(), &settings)
            .unwrap()
            .is_none()
    );
    assert_eq!(first.as_ptr(), address);
    assert_eq!(first, [7; 64]);
    assert_eq!(
        crate::rpc::read_record(&mut server, settings.max_record_bytes)
            .unwrap()
            .unwrap(),
        b"hello"
    );
}
