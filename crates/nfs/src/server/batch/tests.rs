use super::super::{
    self as server,
    pair::tests::{Fixture, support::MemoryFs},
};
use super::*;
use crate::{
    filesystem::FileSystem,
    state::{Open, OwnerKey},
    wire::*,
};
use nfs_v4::{CompoundRes, ResOpData};
use onc_xdr::Unpack;
use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

fn fixture() -> Fixture {
    let fixture = Fixture::with_io_bytes(true, WRITE_BYTES);
    fixture.fs.batch_limit.store(4, Ordering::Relaxed);
    fixture
        .fs
        .buffers
        .limit
        .store(32 * 1024 * 1024, Ordering::Relaxed);
    fixture
}
fn frame(call: &[u8]) -> Vec<u8> {
    let mut frame = (0x8000_0000 | call.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(call);
    frame
}
fn first(call: &[u8], fixture: &Fixture) -> Vec<u8> {
    rpc::read_record(
        &mut frame(call).as_slice(),
        fixture.server.shared.config.max_record_bytes,
    )
    .unwrap()
    .unwrap()
}
fn call(fixture: &Fixture, index: u32) -> Vec<u8> {
    fixture.request(
        10 + index,
        u64::from(index) * WRITE_BYTES as u64,
        1000,
        [0; 16],
        Some(1 << 4),
    )
}

#[derive(Default)]
struct Incoming {
    frames: VecDeque<Vec<u8>>,
    previews: usize,
    consumed: usize,
    fail_consume: bool,
    pause: bool,
}
impl Incoming {
    fn new(calls: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            frames: calls.into_iter().map(|call| frame(&call)).collect(),
            ..Self::default()
        }
    }
}
impl receive::Input for Incoming {
    fn preview(&mut self, inode: u64, shared: &Shared) -> io::Result<receive::Available> {
        if self.previews == 0 {
            assert!(shared.replays.execution_idle());
            assert!(shared.state.try_lock().is_ok());
        }
        self.previews += 1;
        let Some(bytes) = self.frames.front() else {
            return Ok(receive::Available::MarkerMissing);
        };
        let Some(credit) = shared.extra_record_credits(1) else {
            return Ok(receive::Available::CreditRefused);
        };
        let Some(Ok(lease)) = shared
            .fs
            .reserve_write_buffer(inode, bytes.len() + receive::RECORD_OVERHEAD)
        else {
            return Ok(receive::Available::Refused);
        };
        if self.pause {
            shared.admission.lock().unwrap().paused = true;
        }
        Ok(receive::Available::Frame(receive::Frame {
            bytes: bytes.clone(),
            _lease: lease,
            credit,
        }))
    }
    fn consume(&mut self, value: &mut receive::Frame) -> io::Result<()> {
        if self.fail_consume {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        assert_eq!(value.bytes, self.frames.pop_front().unwrap());
        self.consumed += 1;
        Ok(())
    }
}

fn decode(reply: &[u8]) -> CompoundRes {
    let mut bytes = &reply[24..];
    let result = CompoundRes::unpack(&mut bytes).unwrap().0;
    assert!(bytes.is_empty());
    result
}
fn run(fixture: &Fixture, bytes: Vec<u8>, input: &mut Incoming) -> Vec<bytes::Bytes> {
    let shared = &fixture.server.shared;
    let request = shared.enter().unwrap().unwrap();
    let completed = coordinate(
        input,
        &bytes,
        *blake3::hash(&bytes).as_bytes(),
        bytes.capacity(),
        "127.0.0.1".parse().unwrap(),
        shared,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fixture.fs.buffers.used.load(Ordering::Acquire),
        bytes.capacity() + receive::RECORD_OVERHEAD
    );
    assert_eq!(shared.admission.lock().unwrap().active, 1);
    let replies = completed.finish(bytes, request).unwrap();
    assert_eq!(fixture.fs.buffers.used.load(Ordering::Acquire), 0);
    assert_eq!(shared.admission.lock().unwrap().active, 0);
    replies
}

fn stateful_writer(fixture: &Fixture) -> [u8; 16] {
    let mut state = fixture.server.shared.state.lock().unwrap();
    let (client, confirm) = state.set_client(b"stateful-writer", [7; 8], 1000).unwrap();
    state
        .confirm(client, confirm, 1000, fixture.fs.as_ref())
        .unwrap();
    fixture.fs.open(fixture.inode).unwrap();
    let token = state.token().unwrap();
    state.opens.insert(
        token,
        Open {
            inode: fixture.inode,
            generation: 1,
            owner: OwnerKey {
                kind: 0,
                client,
                uid: 1000,
                name: b"writer".to_vec(),
            },
            access: 3,
            deny: 0,
            sequence: 0,
            confirmed: true,
        },
    );
    let mut out = Encoder::default();
    state.stateid(token, 0).encode(&mut out);
    out.bytes.try_into().unwrap()
}

#[test]
fn four_complete_records_publish_once_stop_at_cap_and_release_raw_before_sender() {
    let fixture = fixture();
    fixture.fs.getattr_calls.store(0, Ordering::Relaxed);
    fixture.fs.fsid_calls.store(0, Ordering::Relaxed);
    fixture.fs.export_calls.store(0, Ordering::Relaxed);
    let masks = [1 << 4, 1 << 8, 1 << 19, 1 << 63];
    let calls: Vec<_> = masks
        .into_iter()
        .enumerate()
        .map(|(index, bits)| {
            fixture.request(
                10 + index as u32,
                index as u64 * WRITE_BYTES as u64,
                1000,
                [0; 16],
                Some(bits),
            )
        })
        .collect();
    let mut incoming = Incoming::new(calls[1..].iter().cloned().chain([call(&fixture, 4)]));
    let replies = run(&fixture, first(&calls[0], &fixture), &mut incoming);
    assert_eq!(
        (incoming.consumed, incoming.previews, incoming.frames.len()),
        (3, 3, 1)
    );
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.fs.pair_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 5);
    assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 5);
    let stats = fixture.server.shared.batches.snapshot();
    assert_eq!(
        (
            stats.preflight_ready,
            stats.groups_committed,
            stats.write_requests_committed,
            stats.max_records
        ),
        (1, 1, 4, 4)
    );
    for reply in &replies {
        let reply = decode(reply);
        assert_eq!(reply.status, OK);
        assert!(matches!(
            reply.results[1].data,
            ResOpData::WriteRes {
                count: 65536,
                committed: 2,
                ..
            }
        ));
        assert_eq!(reply.results[2].op_code, 9);
    }
    struct Sender<'a>(&'a MemoryFs, Vec<u8>);
    impl Write for Sender<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            assert_eq!(self.0.buffers.used.load(Ordering::Acquire), 0);
            self.1.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut sender = Sender(&fixture.fs, Vec::new());
    for reply in replies {
        rpc::write_record(&mut sender, &reply).unwrap();
    }
    {
        let nodes = fixture.fs.nodes.lock().unwrap();
        for index in 0..4 {
            assert!(
                nodes[&fixture.inode].bytes[index * WRITE_BYTES..(index + 1) * WRITE_BYTES]
                    .iter()
                    .all(|byte| *byte == 10 + index as u8)
            );
        }
    }

    // Post-commit snapshot failure only fails that RPC while later suffixes retry cleanly.
    let fixture = self::fixture();
    fixture.fs.getattr_calls.store(0, Ordering::Relaxed);
    fixture.fs.post_getattr_failures.store(1, Ordering::Relaxed);
    let mut incoming = Incoming::new((1..4).map(|index| call(&fixture, index)));
    let replies = run(&fixture, first(&call(&fixture, 0), &fixture), &mut incoming);
    assert_eq!(decode(&replies[0]).status, IO);
    assert!(replies[1..].iter().all(|reply| decode(reply).status == OK));
    assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 6);
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn cross_inode_group_returns_member_results_and_never_splits_an_uncertain_commit() {
    for (reject, lost, expected) in [
        (false, false, [OK, OK]),
        (true, false, [DELAY, ACCESS]),
        (false, true, [IO, IO]),
    ] {
        let mut fixture = fixture();
        Arc::get_mut(&mut fixture.server.shared)
            .unwrap()
            .config
            .cross_inode_write_groups = true;
        fixture.fs.prepare_enabled.store(true, Ordering::Relaxed);
        let other = fixture
            .fs
            .create(1, "other", crate::Kind::File, &Default::default(), None)
            .unwrap();
        let other_handle = server::operations::handle(
            (other, 1),
            &fixture.server.shared.state.lock().unwrap(),
            fixture.fs.export_id(),
        );
        fixture
            .fs
            .late_group_denial
            .store(if reject { other as usize } else { 0 }, Ordering::Relaxed);
        fixture.fs.batch_lost_result.store(lost, Ordering::Relaxed);
        let a = call(&fixture, 0);
        let mut b = fixture.request(11, 0, 1000, [0; 16], Some(1 << 4));
        let handle_at = b
            .windows(fixture.handle.len())
            .position(|bytes| bytes == fixture.handle)
            .unwrap();
        b[handle_at..handle_at + other_handle.len()].copy_from_slice(&other_handle);
        let mut incoming = Incoming::new([b.clone()]);
        let replies = run(&fixture, first(&a, &fixture), &mut incoming);
        assert_eq!(incoming.consumed, 1);
        assert_eq!(
            replies
                .iter()
                .map(|bytes| decode(bytes).status)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 0);
        for (index, bytes) in [a, b].into_iter().enumerate() {
            assert_eq!(
                server::process(
                    &bytes,
                    "127.0.0.1".parse().unwrap(),
                    &fixture.server.shared,
                    None
                )
                .unwrap(),
                replies[index]
            );
        }
        assert_eq!(
            fixture
                .server
                .shared
                .batches
                .snapshot()
                .cross_inode_groups_committed,
            u64::from(!reject && !lost)
        );
        assert_eq!(
            fixture.fs.prepared_publications.load(Ordering::Relaxed),
            usize::from(!reject)
        );
        for (inode, value) in [(fixture.inode, 10), (other, 11)] {
            let mut output = [0];
            assert_eq!(
                fixture.fs.read(inode, 0, &mut output).unwrap(),
                usize::from(!reject)
            );
            if !reject {
                assert_eq!(output, [value]);
            }
        }
    }

    // Invalid batch counts never retry or split and replay exact SERVERFAULT errors.
    let fixture = fixture();
    fixture
        .fs
        .batch_invalid_counts
        .store(true, Ordering::Relaxed);
    let calls: Vec<_> = (0..4).map(|index| call(&fixture, index)).collect();
    let mut incoming = Incoming::new(calls[1..].iter().cloned());
    let replies = run(&fixture, first(&calls[0], &fixture), &mut incoming);
    for (call, reply) in calls.iter().zip(&replies) {
        assert_eq!(decode(reply).status, SERVERFAULT);
        assert_eq!(
            server::process(
                call,
                "127.0.0.1".parse().unwrap(),
                &fixture.server.shared,
                None
            )
            .unwrap(),
            *reply
        );
    }
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.server.shared.batches.snapshot().groups_failed, 1);
}

#[test]
fn reservation_credit_and_socket_preview_denials_stop_before_consumption() {
    use contracts::admission::Credits;
    use model::io::Class;

    // Buffer reservation cap commits only the prefix and keeps peak within budget.
    let fixture = fixture();
    let raw = first(&call(&fixture, 0), &fixture);
    let next = call(&fixture, 1);
    let budget =
        raw.capacity() + receive::RECORD_OVERHEAD + frame(&next).len() + receive::RECORD_OVERHEAD;
    fixture.fs.buffers.limit.store(budget, Ordering::Relaxed);
    let mut incoming = Incoming::new((1..4).map(|index| call(&fixture, index)));
    let replies = run(&fixture, raw, &mut incoming);
    assert_eq!(
        (replies.len(), incoming.consumed, incoming.frames.len()),
        (2, 1, 2)
    );
    assert_eq!(fixture.fs.buffers.peak.load(Ordering::Relaxed), budget);
    let remaining = incoming.frames.pop_front().unwrap();
    let raw = rpc::read_record(
        &mut remaining.as_slice(),
        fixture.server.shared.config.max_record_bytes,
    )
    .unwrap()
    .unwrap();
    assert_eq!(run(&fixture, raw, &mut incoming).len(), 2);
    let stats = fixture.server.shared.batches.snapshot();
    assert_eq!(
        (
            stats.groups_committed,
            stats.write_requests_committed,
            stats.buffer_refusals,
            stats.preview_buffer_refusals
        ),
        (2, 4, 1, 1)
    );

    // Admitted follower holds credit until send(); consume failure releases first charge & guard.
    let mut fixture = self::fixture();
    let credits = Credits::new(2, 16 << 20, WRITE_BYTES, [false, false, true]).unwrap();
    Arc::get_mut(&mut fixture.server.shared)
        .unwrap()
        .config
        .node_credits = Some(credits.clone());
    let _first_credit = credits.acquire(Class::Nfs, 1, WRITE_BYTES).unwrap();
    let first_raw = first(&call(&fixture, 0), &fixture);
    let mut incoming = Incoming::new([call(&fixture, 1)]);
    let shared = &fixture.server.shared;
    let request = shared.enter().unwrap().unwrap();
    let completed = coordinate(
        &mut incoming,
        &first_raw,
        *blake3::hash(&first_raw).as_bytes(),
        first_raw.capacity(),
        "127.0.0.1".parse().unwrap(),
        shared,
    )
    .unwrap()
    .unwrap();
    assert_eq!(incoming.consumed, 1);
    assert_eq!(credits.stats().classes[Class::Nfs as usize].requests, 2);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut socket = listener.accept().unwrap().0;
    completed.send(first_raw, request, &mut socket).unwrap();
    assert_eq!(credits.stats().classes[Class::Nfs as usize].requests, 1);

    let fixture = self::fixture();
    let raw = first(&call(&fixture, 0), &fixture);
    let request = fixture.server.shared.enter().unwrap().unwrap();
    let mut incoming = Incoming::new([call(&fixture, 1)]);
    incoming.fail_consume = true;
    let completed = coordinate(
        &mut incoming,
        &raw,
        *blake3::hash(&raw).as_bytes(),
        raw.capacity(),
        "127.0.0.1".parse().unwrap(),
        &fixture.server.shared,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        completed.finish(raw, request).unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(fixture.fs.buffers.used.load(Ordering::Acquire), 0);
    assert_eq!(fixture.server.shared.admission.lock().unwrap().active, 0);

    // Real TCP socket preview: partial frame, buffer refusal, and credit refusal never consume.
    enum Stop {
        Partial,
        Buffer,
        Credit,
    }
    for stop in [Stop::Partial, Stop::Buffer, Stop::Credit] {
        let mut fixture = self::fixture();
        let first_raw = first(&call(&fixture, 0), &fixture);
        let first_charge = first_raw.capacity() + receive::RECORD_OVERHEAD;
        if matches!(stop, Stop::Buffer) {
            fixture
                .fs
                .buffers
                .limit
                .store(first_charge, Ordering::Relaxed);
        }
        let _first_credit = if matches!(stop, Stop::Credit) {
            let credits = Credits::new(1, 16 << 20, WRITE_BYTES, [false, false, true]).unwrap();
            Arc::get_mut(&mut fixture.server.shared)
                .unwrap()
                .config
                .node_credits = Some(credits.clone());
            Some(credits.acquire(Class::Nfs, 1, WRITE_BYTES).unwrap())
        } else {
            None
        };
        let wire = frame(&call(&fixture, 1));
        let offered = if matches!(stop, Stop::Partial) {
            &wire[..12]
        } else {
            &wire
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut socket = listener.accept().unwrap().0;
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        client.write_all(offered).unwrap();
        let mut seen = vec![0; offered.len()];
        let deadline = Instant::now() + Duration::from_secs(1);
        while socket.peek(&mut seen).unwrap() < offered.len() {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        let start = Instant::now();
        let shared = &fixture.server.shared;
        let completed = dispatch(
            &mut socket,
            &first_raw,
            *blake3::hash(&first_raw).as_bytes(),
            first_raw.capacity(),
            "127.0.0.1".parse().unwrap(),
            shared,
        )
        .unwrap()
        .unwrap();
        let request = shared.enter().unwrap().unwrap();
        assert_eq!(completed.finish(first_raw, request).unwrap().len(), 1);
        let stats = shared.batches.snapshot();
        assert_eq!(
            stats.preview_body_short,
            u64::from(matches!(stop, Stop::Partial))
        );
        assert_eq!(
            stats.preview_buffer_refusals,
            u64::from(matches!(stop, Stop::Buffer))
        );
        assert_eq!(
            stats.follower_credit_refusals,
            u64::from(matches!(stop, Stop::Credit))
        );
        if cfg!(any(target_os = "linux", target_os = "macos")) || !matches!(stop, Stop::Partial) {
            assert_eq!(
                fixture.fs.buffers.peak.load(Ordering::Relaxed),
                first_charge
            );
        }
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(fixture.fs.buffers.used.load(Ordering::Acquire), 0);
        socket.read_exact(&mut seen).unwrap();
        assert_eq!(seen, offered);
    }
}

#[test]
fn malformed_duplicate_paused_or_cached_next_record_is_never_consumed() {
    for mode in 0..6 {
        let fixture = fixture();
        let mut bad = match mode {
            0 => call(&fixture, 0),
            1 => fixture.request(11, 0, 1000, [0; 16], None),
            2 => fixture.request(11, WRITE_BYTES as u64, 2000, [0; 16], None),
            3 => {
                let mut id = [0; 16];
                id[15] = 1;
                fixture.request(11, WRITE_BYTES as u64, 1000, id, None)
            }
            _ => call(&fixture, 1),
        };
        if mode == 4 {
            bad.push(7);
        }
        let mut incoming = Incoming::new([bad.clone(), call(&fixture, 2)]);
        incoming.pause = mode == 5;
        let replies = run(&fixture, first(&call(&fixture, 0), &fixture), &mut incoming);
        assert_eq!(replies.len(), 1);
        assert_eq!(decode(&replies[0]).status, OK);
        assert_eq!(
            (incoming.previews, incoming.consumed, incoming.frames.len()),
            (1, 0, 2)
        );
        assert_eq!(incoming.frames.front().unwrap(), &frame(&bad));
        assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 0);
        let stats = fixture.server.shared.batches.snapshot();
        assert_eq!(
            stats.follower_shape_rejections,
            u64::from(matches!(mode, 0 | 1 | 2 | 4))
        );
        assert_eq!(stats.follower_state_rejections, u64::from(mode == 3));
        fixture.server.shared.admission.lock().unwrap().paused = false;
    }

    // Cached next record is left unconsumed for its exact original reply.
    let fixture = fixture();
    let next = call(&fixture, 1);
    let peer = "127.0.0.1".parse().unwrap();
    let cached = server::process(&next, peer, &fixture.server.shared, None).unwrap();
    let mut incoming = Incoming::new([next.clone(), call(&fixture, 2)]);
    let replies = run(&fixture, first(&call(&fixture, 0), &fixture), &mut incoming);
    assert_eq!(replies.len(), 1);
    assert_eq!(
        (incoming.previews, incoming.consumed, incoming.frames.len()),
        (1, 0, 2)
    );
    assert_eq!(
        server::process(&next, peer, &fixture.server.shared, None).unwrap(),
        cached
    );
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 2);
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn stateful_backend_error_fence_and_prepared_hook_single_publish() {
    // Stateful backend error releases pins cleanly without retry; panic unwind while pinned fences state.
    let fixture = fixture();
    let sid = stateful_writer(&fixture);
    fixture.fs.batch_lost_result.store(true, Ordering::Relaxed);
    let calls: Vec<_> = (0..4)
        .map(|i| fixture.request(10 + i, u64::from(i) * WRITE_BYTES as u64, 1000, sid, None))
        .collect();
    let mut incoming = Incoming::new(calls[1..].iter().cloned());
    let replies = run(&fixture, first(&calls[0], &fixture), &mut incoming);
    assert!(replies.iter().all(|r| decode(r).status == IO));
    assert_eq!(
        fixture.server.shared.state.lock().unwrap().io_pin_count(),
        0
    );
    assert!(
        fixture
            .server
            .shared
            .state
            .lock()
            .unwrap()
            .ensure_serving()
            .is_ok()
    );
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 1);

    let shared = fixture.server.shared.clone();
    let worker = thread::spawn(move || {
        let mut state = shared.state.lock().unwrap();
        let mut input = Decoder::new(&sid);
        let pin = super::super::state_io::Pin::begin(
            &shared,
            &mut state,
            std::iter::once(StateId::decode(&mut input).unwrap()),
        )
        .unwrap();
        drop(state);
        let _pin = pin;
        panic!("backend unwind");
    });
    assert!(worker.join().is_err());
    let state = fixture.server.shared.state.lock().unwrap();
    assert_eq!(state.io_pin_count(), 0);
    assert_eq!(state.ensure_serving(), Err(NfsError(IO)));
    drop(state);

    // Prepared hook publishes once; prepare error never runs sync fallback; late decline falls back once per write.
    for failure in [false, true] {
        let fixture = self::fixture();
        fixture.fs.prepare_enabled.store(true, Ordering::Relaxed);
        fixture.fs.prepare_failure.store(failure, Ordering::Relaxed);
        fixture.fs.batch_decline.store(true, Ordering::Relaxed);
        let mut incoming = Incoming::new((1..4).map(|i| call(&fixture, i)));
        let replies = run(&fixture, first(&call(&fixture, 0), &fixture), &mut incoming);
        assert_eq!(replies.len(), 4);
        assert!(
            replies
                .iter()
                .all(|r| decode(r).status == if failure { IO } else { OK })
        );
        assert_eq!(fixture.fs.prepare_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            fixture.fs.prepared_publications.load(Ordering::Relaxed),
            usize::from(!failure)
        );
        assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.fs.buffers.used.load(Ordering::Relaxed), 0);
    }
    let fixture = self::fixture();
    fixture.fs.batch_decline.store(true, Ordering::Relaxed);
    let mut incoming = Incoming::new((1..4).map(|i| call(&fixture, i)));
    let replies = run(&fixture, first(&call(&fixture, 0), &fixture), &mut incoming);
    assert!(replies.len() == 4 && replies.iter().all(|r| decode(r).status == OK));
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 4);
    assert_eq!(fixture.server.shared.batches.snapshot().fallbacks, 1);
}
