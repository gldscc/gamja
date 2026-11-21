use super::super::{
    self as server,
    pair::tests::{
        Fixture,
        support::{MemoryFs, WriteGate},
    },
};
use super::*;
use crate::{
    filesystem::FileSystem,
    state::{Client, Open, OwnerKey},
};
use nfs_v4::{CompoundRes, ResOpData};
use onc_xdr::Unpack;
use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, mpsc},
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
    fail_preview: bool,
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
        if self.fail_preview {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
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
fn run(fixture: &Fixture, bytes: Vec<u8>, input: &mut Incoming) -> Vec<Vec<u8>> {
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

#[test]
fn four_complete_records_publish_once_stop_at_cap_and_release_raw_before_sender() {
    let fixture = fixture();
    let bytes = first(&call(&fixture, 0), &fixture);
    let mut incoming = Incoming::new((1..=4).map(|index| call(&fixture, index)));
    let replies = run(&fixture, bytes, &mut incoming);
    assert_eq!(incoming.consumed, 3);
    assert_eq!(incoming.previews, 3);
    assert_eq!(incoming.frames.len(), 1);
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.fs.pair_calls.load(Ordering::Relaxed), 0);
    let stats = fixture.server.shared.batches.snapshot();
    assert_eq!(stats.preflight_ready, 1);
    assert_eq!(stats.lock_timing_samples, u64::from(timing_enabled()));
    assert_eq!(
        (
            stats.groups_committed,
            stats.write_requests_committed,
            stats.max_records
        ),
        (1, 4, 4)
    );
    assert_eq!(
        fixture.server.shared.pairs.snapshot(),
        super::super::pair::PairStats::default()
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
    let nodes = fixture.fs.nodes.lock().unwrap();
    for index in 0..4 {
        assert!(
            nodes[&fixture.inode].bytes[index * WRITE_BYTES..(index + 1) * WRITE_BYTES]
                .iter()
                .all(|byte| *byte == 10 + index as u8)
        );
    }
}

#[test]
fn journal_group_error_never_reenters_the_cow_or_single_write_path() {
    let fixture = fixture();
    fixture.fs.prepare_enabled.store(true, Ordering::Relaxed);
    *fixture.fs.journal_group_outcome.lock().unwrap() = Some(Err(NfsError(IO)));
    let bytes = first(&call(&fixture, 0), &fixture);
    let mut incoming = Incoming::new([call(&fixture, 1)]);
    let replies = run(&fixture, bytes, &mut incoming);

    assert_eq!(incoming.consumed, 1);
    assert_eq!(replies.len(), 2);
    assert!(replies.iter().all(|reply| decode(reply).status == IO));
    assert!(fixture.fs.journal_group_outcome.lock().unwrap().is_none());
    assert_eq!(fixture.fs.prepare_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 0);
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
        let groups = fixture.server.shared.batches.snapshot();
        assert_eq!(
            groups.cross_inode_groups_committed,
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
}

#[test]
fn postcommit_attributes_are_shared_while_identity_fields_remain_request_specific() {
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
    let mut incoming = Incoming::new(calls[1..].iter().cloned());
    let replies = run(&fixture, first(&calls[0], &fixture), &mut incoming);
    assert!(replies.iter().all(|reply| decode(reply).status == OK));
    // Four independent pre-write validations remain, followed by one successful post snapshot.
    assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 5);
    assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 1);
    // Four incoming file handles are verified; only the one requested output handle is signed.
    assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 5);
}

#[test]
fn postcommit_snapshot_failure_is_only_that_rpc_and_later_suffixes_retry() {
    let fixture = fixture();
    fixture.fs.getattr_calls.store(0, Ordering::Relaxed);
    fixture.fs.post_getattr_failures.store(1, Ordering::Relaxed);
    let mut incoming = Incoming::new((1..4).map(|index| call(&fixture, index)));
    let replies = run(&fixture, first(&call(&fixture, 0), &fixture), &mut incoming);
    assert_eq!(decode(&replies[0]).status, IO);
    assert!(matches!(
        decode(&replies[0]).results[1].data,
        ResOpData::WriteRes {
            count: 65536,
            committed: 2,
            ..
        }
    ));
    assert!(replies[1..].iter().all(|reply| decode(reply).status == OK));
    assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 6);
    assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn reservation_denial_stops_before_consumption_and_commits_only_the_prefix() {
    let fixture = fixture();
    let raw = first(&call(&fixture, 0), &fixture);
    let next = call(&fixture, 1);
    let budget =
        raw.capacity() + receive::RECORD_OVERHEAD + frame(&next).len() + receive::RECORD_OVERHEAD;
    fixture.fs.buffers.limit.store(budget, Ordering::Relaxed);
    let mut incoming = Incoming::new((1..4).map(|index| call(&fixture, index)));
    let replies = run(&fixture, raw, &mut incoming);
    assert_eq!(replies.len(), 2);
    assert_eq!(incoming.consumed, 1);
    assert_eq!(incoming.frames.len(), 2);
    assert_eq!(fixture.fs.buffers.peak.load(Ordering::Relaxed), budget);
    let next = incoming.frames.pop_front().unwrap();
    let raw = rpc::read_record(
        &mut next.as_slice(),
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
            stats.max_records,
            stats.buffer_refusals
        ),
        (2, 4, 2, 1)
    );
    assert_eq!(stats.preview_buffer_refusals, 1);
    assert_eq!(stats.preview_marker_missing, 1);
}

#[test]
fn unsupported_or_first_reservation_denial_does_not_enter_the_collector() {
    for limit in [0, 2, 4] {
        let fixture = fixture();
        fixture.fs.batch_limit.store(limit, Ordering::Relaxed);
        fixture.fs.buffers.limit.store(0, Ordering::Relaxed);
        let raw = first(&call(&fixture, 0), &fixture);
        let request = fixture.server.shared.enter().unwrap().unwrap();
        let mut incoming = Incoming::new([call(&fixture, 1)]);
        assert!(
            coordinate(
                &mut incoming,
                &raw,
                *blake3::hash(&raw).as_bytes(),
                raw.capacity(),
                "127.0.0.1".parse().unwrap(),
                &fixture.server.shared
            )
            .unwrap()
            .is_none()
        );
        assert_eq!((incoming.previews, incoming.consumed), (0, 0));
        assert_eq!(fixture.fs.buffers.used.load(Ordering::Acquire), 0);
        assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 0);
        let stats = fixture.server.shared.batches.snapshot();
        assert_eq!(stats.batch_limit_unavailable, u64::from(limit == 0));
        assert_eq!(stats.batch_limit_pair_only, u64::from(limit == 2));
        assert_eq!(stats.preview_buffer_refusals, 0);
        drop(request);
    }
}

#[test]
fn follower_credit_denial_is_counted_before_consumption() {
    use contracts::admission::Credits;
    use model::io::Class;

    let mut fixture = fixture();
    let credits = Credits::new(1, 16 << 20, WRITE_BYTES, [false, false, true]).unwrap();
    Arc::get_mut(&mut fixture.server.shared)
        .unwrap()
        .config
        .node_credits = Some(credits.clone());
    let _first_credit = credits.acquire(Class::Nfs, 1, WRITE_BYTES).unwrap();
    let follower = call(&fixture, 1);
    let mut incoming = Incoming::new([follower.clone()]);
    let first = first(&call(&fixture, 0), &fixture);
    let first_charge = first.capacity() + receive::RECORD_OVERHEAD;
    let replies = run(&fixture, first, &mut incoming);
    assert_eq!(replies.len(), 1);
    assert_eq!(incoming.consumed, 0);
    assert_eq!(incoming.frames.front(), Some(&frame(&follower)));
    let stats = fixture.server.shared.batches.snapshot();
    assert_eq!(stats.follower_credit_refusals, 1);
    assert_eq!(
        fixture.fs.buffers.peak.load(Ordering::Relaxed),
        first_charge
    );
    assert_eq!(
        stats.follower_shape_rejections + stats.follower_state_rejections,
        0
    );
}

#[test]
fn admitted_follower_keeps_its_credit_until_the_reply_is_sent() {
    use contracts::admission::Credits;
    use model::io::Class;

    let mut fixture = fixture();
    let credits = Credits::new(2, 16 << 20, WRITE_BYTES, [false, false, true]).unwrap();
    Arc::get_mut(&mut fixture.server.shared)
        .unwrap()
        .config
        .node_credits = Some(credits.clone());
    let _first_credit = credits.acquire(Class::Nfs, 1, WRITE_BYTES).unwrap();
    let first = first(&call(&fixture, 0), &fixture);
    let mut incoming = Incoming::new([call(&fixture, 1)]);
    let shared = &fixture.server.shared;
    let request = shared.enter().unwrap().unwrap();
    let completed = coordinate(
        &mut incoming,
        &first,
        *blake3::hash(&first).as_bytes(),
        first.capacity(),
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
    completed.send(first, request, &mut socket).unwrap();
    assert_eq!(credits.stats().classes[Class::Nfs as usize].requests, 1);
}

#[test]
fn incompatible_duplicate_malformed_or_paused_next_record_is_never_consumed() {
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
}

#[test]
fn some_error_and_invalid_counts_never_retry_or_split_and_all_errors_replay() {
    for invalid in [false, true] {
        let fixture = fixture();
        fixture
            .fs
            .batch_lost_result
            .store(!invalid, Ordering::Relaxed);
        fixture
            .fs
            .batch_invalid_counts
            .store(invalid, Ordering::Relaxed);
        let calls: Vec<_> = (0..4).map(|index| call(&fixture, index)).collect();
        let mut incoming = Incoming::new(calls[1..].iter().cloned());
        let replies = run(&fixture, first(&calls[0], &fixture), &mut incoming);
        for (call, reply) in calls.iter().zip(&replies) {
            assert_eq!(decode(reply).status, if invalid { SERVERFAULT } else { IO });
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
        assert_eq!(
            fixture.fs.getattr(fixture.inode).unwrap().size,
            4 * WRITE_BYTES as u64
        );
        assert_eq!(fixture.server.shared.batches.snapshot().groups_failed, 1);
    }
}

#[test]
fn cached_next_record_is_left_for_its_exact_original_reply() {
    let fixture = fixture();
    let next = call(&fixture, 1);
    let peer = "127.0.0.1".parse().unwrap();
    let cached = server::process(&next, peer, &fixture.server.shared, None).unwrap();
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 1);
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
fn late_unsupported_backend_uses_each_original_write_once() {
    let fixture = fixture();
    fixture.fs.batch_decline.store(true, Ordering::Relaxed);
    let mut incoming = Incoming::new((1..4).map(|index| call(&fixture, index)));
    let replies = run(&fixture, first(&call(&fixture, 0), &fixture), &mut incoming);
    assert_eq!(replies.len(), 4);
    assert!(replies.iter().all(|reply| decode(reply).status == OK));
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.fs.write_calls.load(Ordering::Relaxed), 4);
    let stats = fixture.server.shared.batches.snapshot();
    assert_eq!(
        (stats.groups_committed, stats.groups_failed, stats.fallbacks),
        (0, 0, 1)
    );
}

#[test]
fn consume_failure_keeps_first_charge_until_its_allocation_and_guard_are_released() {
    let fixture = fixture();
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
        fixture.fs.buffers.used.load(Ordering::Acquire),
        raw.capacity() + receive::RECORD_OVERHEAD
    );
    assert_eq!(fixture.server.shared.admission.lock().unwrap().active, 1);
    assert_eq!(
        completed.finish(raw, request).unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(fixture.fs.buffers.used.load(Ordering::Acquire), 0);
    assert_eq!(fixture.server.shared.admission.lock().unwrap().active, 0);
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn first_expiry_failure_closes_once_and_replays_before_handling_preview_error() {
    let fixture = fixture();
    fixture.fs.fail_close.store(true, Ordering::Relaxed);
    {
        let mut state = fixture.server.shared.state.lock().unwrap();
        let touched = Instant::now() - state.lease - Duration::from_secs(1);
        state.clients.insert(
            1,
            Client {
                identity: [1; 32],
                owner_identity: [1; 32],
                confirm: [0; 8],
                uid: 1000,
                confirmed: true,
                touched,
            },
        );
        for token in [1, 2] {
            state.opens.insert(
                token,
                Open {
                    inode: fixture.inode,
                    generation: 1,
                    owner: OwnerKey {
                        kind: 0,
                        client: 1,
                        uid: 1000,
                        name: vec![token as u8],
                    },
                    access: 3,
                    deny: 0,
                    sequence: 0,
                    confirmed: true,
                },
            );
        }
    }
    let first_call = call(&fixture, 0);
    let mut incoming = Incoming::new([call(&fixture, 1)]);
    for attempt in 0..2 {
        incoming.fail_preview = attempt == 1;
        let replies = run(&fixture, first(&first_call, &fixture), &mut incoming);
        let reply = decode(&replies[0]);
        assert_eq!(reply.status, IO);
        assert!(reply.results.is_empty());
        assert_eq!(fixture.fs.close_calls.load(Ordering::Relaxed), 1);
        assert_eq!(incoming.previews, attempt + 1);
        assert_eq!(incoming.consumed, 0);
    }
}

#[test]
fn freeze_waits_for_four_replays_and_first_raw_lease_before_sender() {
    let fixture = fixture();
    let gate = Arc::new(WriteGate::default());
    *fixture.fs.write_gate.lock().unwrap() = Some(gate.clone());
    let raw = first(&call(&fixture, 0), &fixture);
    let mut incoming = Incoming::new((1..4).map(|index| call(&fixture, index)));
    let shared = fixture.server.shared.clone();
    let (prepared_tx, prepared_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let request = shared.enter().unwrap().unwrap();
        let completed = coordinate(
            &mut incoming,
            &raw,
            *blake3::hash(&raw).as_bytes(),
            raw.capacity(),
            "127.0.0.1".parse().unwrap(),
            &shared,
        )
        .unwrap()
        .unwrap();
        prepared_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        completed.finish(raw, request).unwrap()
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while !gate.entered.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert_eq!(fixture.server.shared.admission.lock().unwrap().active, 4);
    let running = server::RunningServer {
        address: fixture.server.local_addr().unwrap(),
        shared: fixture.server.shared.clone(),
        thread: None,
    };
    thread::scope(|scope| {
        let frozen = scope.spawn(|| running.freeze(Duration::from_secs(3)));
        while !fixture.server.shared.admission.lock().unwrap().paused {
            thread::yield_now();
        }
        *gate.released.lock().unwrap() = true;
        gate.changed.notify_all();
        prepared_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(fixture.server.shared.admission.lock().unwrap().active, 1);
        assert!(fixture.fs.buffers.used.load(Ordering::Acquire) > 0);
        assert!(!frozen.is_finished());
        release_tx.send(()).unwrap();
        let replies = worker.join().unwrap();
        assert_eq!(replies.len(), 4);
        assert_eq!(fixture.fs.buffers.used.load(Ordering::Acquire), 0);
        let _token = frozen.join().unwrap().unwrap();
        assert_eq!(
            fixture
                .server
                .shared
                .replays
                .snapshot(|current| Ok(current.len()))
                .unwrap(),
            4
        );
        running.resume().unwrap();
    });
}

#[test]
fn socket_preview_short_or_refused_leaves_follower_unconsumed() {
    use contracts::admission::Credits;
    use model::io::Class;

    enum Stop {
        Partial,
        Buffer,
        Credit,
    }

    for stop in [Stop::Partial, Stop::Buffer, Stop::Credit] {
        let mut fixture = fixture();
        let first = first(&call(&fixture, 0), &fixture);
        let first_charge = first.capacity() + receive::RECORD_OVERHEAD;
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
            &first,
            *blake3::hash(&first).as_bytes(),
            first.capacity(),
            "127.0.0.1".parse().unwrap(),
            shared,
        )
        .unwrap()
        .unwrap();
        let request = shared.enter().unwrap().unwrap();
        assert_eq!(completed.finish(first, request).unwrap().len(), 1);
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
fn socket_lookahead_counts_missing_and_rejected_markers_without_consuming() {
    for (marker, expected) in [
        (None, (1, 0, 0)),
        (Some(0x8000_0001u32), (0, 1, 0)),
        (Some(0x8000_0000 | (2 * WRITE_BYTES) as u32), (0, 0, 1)),
    ] {
        let fixture = fixture();
        let shared = &fixture.server.shared;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut socket = listener.accept().unwrap().0;
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        if let Some(marker) = marker {
            client.write_all(&marker.to_be_bytes()).unwrap();
            let mut bytes = [0; 4];
            let deadline = Instant::now() + Duration::from_secs(1);
            while socket.peek(&mut bytes).unwrap() < 4 {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
        }
        let raw = first(&call(&fixture, 0), &fixture);
        if let Some(completed) = dispatch(
            &mut socket,
            &raw,
            *blake3::hash(&raw).as_bytes(),
            raw.capacity(),
            "127.0.0.1".parse().unwrap(),
            shared,
        )
        .unwrap()
        {
            let request = shared.enter().unwrap().unwrap();
            assert_eq!(completed.finish(raw, request).unwrap().len(), 1);
        }
        let stats = shared.batches.snapshot();
        assert_eq!(
            (
                stats.lookahead_marker_missing,
                stats.lookahead_marker_invalid,
                stats.preview_marker_invalid
            ),
            expected
        );
        if let Some(marker) = marker {
            let mut bytes = [0; 4];
            socket.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, marker.to_be_bytes());
        }
    }
}

#[test]
fn socket_full_frame_is_charged_before_consumption_and_released_with_its_bytes() {
    use receive::Input;
    let fixture = fixture();
    let call = call(&fixture, 1);
    let wire = frame(&call);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut socket = listener.accept().unwrap().0;
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    client.write_all(&wire).unwrap();
    let mut peek = vec![0; wire.len()];
    let deadline = Instant::now() + Duration::from_secs(1);
    while socket.peek(&mut peek).unwrap() < wire.len() {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    let mut input = receive::Socket(&mut socket);
    let receive::Available::Frame(mut pending) = input
        .preview(fixture.inode, &fixture.server.shared)
        .unwrap()
    else {
        panic!("complete native-sized RPC should be previewed");
    };
    assert_eq!(
        fixture.fs.buffers.used.load(Ordering::Acquire),
        pending.bytes.capacity() + receive::RECORD_OVERHEAD
    );
    assert_eq!(pending.body(), call);
    input.consume(&mut pending).unwrap();
    assert_eq!(pending.body(), call);
    drop(pending);
    assert_eq!(fixture.fs.buffers.used.load(Ordering::Acquire), 0);
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 0);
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
fn stateful_backend_io_allows_other_tcp_read_but_serializes_duplicate_writes() {
    use nfs_v4::{ArgOp, CompoundArgs};
    use onc_xdr::Pack;
    let fixture = fixture();
    let sid = stateful_writer(&fixture);
    let other = fixture
        .fs
        .create(
            1,
            "other",
            crate::filesystem::Kind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    fixture.fs.write(other, 0, b"read").unwrap();
    let other_handle = super::super::operations::handle(
        (other, 1),
        &fixture.server.shared.state.lock().unwrap(),
        fixture.fs.export_id(),
    );
    let mut body = Vec::new();
    CompoundArgs {
        tag: "parallel-read".into(),
        minorversion: 0,
        ops: vec![
            ArgOp::Putfh(other_handle),
            ArgOp::Read {
                stateid: [0; 16],
                offset: 0,
                count: 4,
            },
        ],
    }
    .pack(&mut body)
    .unwrap();
    let header = fixture.request(90, 0, 1000, [0; 16], None);
    let decoded = rpc::decode(&header, false).unwrap();
    let mut read_call = header[..header.len() - decoded.body.len()].to_vec();
    read_call.extend(body);
    let calls: Vec<_> = (0..4)
        .map(|i| fixture.request(10 + i, u64::from(i) * WRITE_BYTES as u64, 1000, sid, None))
        .collect();
    let gate = Arc::new(WriteGate::default());
    *fixture.fs.write_gate.lock().unwrap() = Some(gate.clone());
    let (mut writer, writer_thread) = fixture.frames(&calls);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !gate.entered.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    let (mut duplicate, duplicate_thread) = fixture.frames(&calls);
    let (mut reader, reader_thread) = fixture.wire(&frame(&read_call));
    writer
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let no_early_ack = writer.peek(&mut [0; 1]).is_err();
    let read_reply = rpc::read_record(&mut reader, 1 << 20);
    // Release before assertions so a failure never leaves a blocked backend worker behind.
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    writer
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let read_reply = read_reply.unwrap().unwrap();
    assert_eq!(decode(&read_reply).status, OK);
    assert!(
        no_early_ack,
        "neither WRITE may ACK before stable backend completion"
    );
    for _ in 0..4 {
        assert_eq!(
            decode(&rpc::read_record(&mut writer, 1 << 20).unwrap().unwrap()).status,
            OK
        );
    }
    for _ in 0..4 {
        assert_eq!(
            decode(&rpc::read_record(&mut duplicate, 1 << 20).unwrap().unwrap()).status,
            OK
        );
    }
    for stream in [&writer, &duplicate, &reader] {
        stream.shutdown(std::net::Shutdown::Both).unwrap();
    }
    writer_thread.join().unwrap().unwrap();
    duplicate_thread.join().unwrap().unwrap();
    reader_thread.join().unwrap().unwrap();
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 1);
    let stats = fixture.server.shared.batches.snapshot();
    assert_eq!(stats.state_unlocked_groups, 1);
    assert!(stats.backend_ns_total > 0);
    assert_eq!(
        fixture.server.shared.state.lock().unwrap().io_pin_count(),
        0
    );
}

#[test]
fn stateful_backend_error_and_pin_unwind_release_or_fence_without_retry() {
    let fixture = fixture();
    let sid = stateful_writer(&fixture);
    fixture.fs.batch_lost_result.store(true, Ordering::Relaxed);
    let calls: Vec<_> = (0..4)
        .map(|i| fixture.request(10 + i, u64::from(i) * WRITE_BYTES as u64, 1000, sid, None))
        .collect();
    let raw = first(&calls[0], &fixture);
    let mut incoming = Incoming::new(calls[1..].iter().cloned());
    let replies = run(&fixture, raw, &mut incoming);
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
}

#[test]
fn prepared_hook_is_published_once_and_prepare_error_never_runs_sync_fallback() {
    for failure in [false, true] {
        let fixture = fixture();
        fixture.fs.prepare_enabled.store(true, Ordering::Relaxed);
        fixture.fs.prepare_failure.store(failure, Ordering::Relaxed);
        // A successful test cannot accidentally use the legacy batch implementation.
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
}
