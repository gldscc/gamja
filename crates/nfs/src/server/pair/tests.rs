use super::*;
use crate::{
    filesystem::{FileSystem, Kind, SetAttributes},
    rpc,
    server::{self, Config, RunningServer, Server},
    state::{Lock, LockRange, Open, OwnerKey},
};
use nfs_v4::{ArgOp, AttrRequest, CompoundArgs, CompoundRes, ResOpData};
use onc_xdr::{Pack, Unpack};
use std::{
    io::Write,
    net::{Shutdown, TcpListener, TcpStream},
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};
#[path = "../../../tests/support/mod.rs"]
pub(in crate::server) mod support;
use support::{MemoryFs, WriteGate};

const IO_BYTES: usize = 4096;
pub(in crate::server) struct Fixture {
    _directory: tempfile::TempDir,
    pub(in crate::server) server: Server,
    pub(in crate::server) fs: Arc<MemoryFs>,
    pub(in crate::server) inode: u64,
    pub(in crate::server) handle: Vec<u8>,
}
impl Fixture {
    pub(in crate::server) fn new(supported: bool) -> Self {
        Self::with_io_bytes(supported, IO_BYTES)
    }
    pub(in crate::server) fn with_io_bytes(supported: bool, bytes: usize) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let fs = Arc::new(MemoryFs::new());
        fs.pair_supported.store(supported, Ordering::Relaxed);
        let inode = fs
            .create(1, "file", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let mut config = Config::new(directory.path().join("state"));
        config.max_io_bytes = bytes as u32;
        config.max_record_bytes = bytes + 4096;
        let server = Server::bind("127.0.0.1:0", fs.clone(), config).unwrap();
        let handle = operations::handle(
            (inode, 1),
            &server.shared.state.lock().unwrap(),
            fs.export_id(),
        );
        Self {
            _directory: directory,
            server,
            fs,
            inode,
            handle,
        }
    }
    pub(in crate::server) fn request(
        &self,
        xid: u32,
        offset: u64,
        uid: u32,
        stateid: [u8; 16],
        attributes: Option<u64>,
    ) -> Vec<u8> {
        let mut ops = vec![
            ArgOp::Putfh(self.handle.clone()),
            ArgOp::Write {
                stateid,
                offset,
                stable: 0,
                data: vec![xid as u8; self.server.shared.config.max_io_bytes as usize],
            },
        ];
        if let Some(bits) = attributes {
            ops.push(ArgOp::Getattr(AttrRequest {
                words: vec![bits as u32, (bits >> 32) as u32],
            }));
        }
        self.compound(xid, uid, ops)
    }

    fn compound(&self, xid: u32, uid: u32, ops: Vec<ArgOp>) -> Vec<u8> {
        let mut body = Vec::new();
        CompoundArgs {
            tag: format!("pair-{xid}"),
            minorversion: 0,
            ops,
        }
        .pack(&mut body)
        .unwrap();
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.string("test");
        auth.u32(uid);
        auth.u32(uid);
        auth.u32(0);
        let mut call = Encoder::default();
        for value in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(value);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(&body);
        call.bytes
    }
    pub(in crate::server) fn frames(
        &self,
        calls: &[Vec<u8>],
    ) -> (TcpStream, thread::JoinHandle<std::io::Result<()>>) {
        let mut frames = Vec::new();
        for call in calls {
            frames.extend_from_slice(&(0x8000_0000 | call.len() as u32).to_be_bytes());
            frames.extend_from_slice(call);
        }
        self.wire(&frames)
    }
    pub(in crate::server) fn wire(
        &self,
        frames: &[u8],
    ) -> (TcpStream, thread::JoinHandle<std::io::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // The fixture queues the full burst before the server consumes any bytes.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        rustix::net::sockopt::set_socket_recv_buffer_size(&listener, frames.len() * 2).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (stream, peer) = listener.accept().unwrap();
        client.write_all(frames).unwrap();
        // All frames are present before the production connection worker starts.
        let mut peek = vec![0; frames.len()];
        let deadline = Instant::now() + Duration::from_secs(1);
        while stream.peek(&mut peek).unwrap() < frames.len() {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        let shared = self.server.shared.clone();
        let worker = thread::spawn(move || server::connection(stream, peer, &shared));
        (client, worker)
    }
}

#[test]
fn first_reply_never_waits_for_an_idle_or_partially_received_second_request() {
    for partial in [false, true] {
        let fixture = Fixture::new(true);
        let first = fixture.request(10, 0, 1000, [0; 16], None);
        let mut bytes = (0x8000_0000 | first.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(&first);
        if partial {
            let second = fixture.request(11, IO_BYTES as u64, 1000, [0; 16], None);
            bytes.extend_from_slice(&(0x8000_0000 | second.len() as u32).to_be_bytes());
            bytes.extend_from_slice(&second[..8]);
        }
        let (mut client, worker) = fixture.wire(&bytes);
        assert_eq!(response(&mut client).status, OK);
        assert_eq!(writes(&fixture.fs), (0, 1));
        client.shutdown(Shutdown::Both).unwrap();
        let stopped = worker.join().unwrap();
        if partial {
            assert_eq!(
                stopped.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        } else {
            stopped.unwrap();
        }
    }
}
fn response(client: &mut TcpStream) -> CompoundRes {
    let bytes = rpc::read_record(client, 1024 * 1024).unwrap().unwrap();
    let mut input = &bytes[24..];
    let reply = CompoundRes::unpack(&mut input).unwrap().0;
    assert!(input.is_empty());
    reply
}
fn finish(client: TcpStream, worker: thread::JoinHandle<std::io::Result<()>>) {
    client.shutdown(Shutdown::Both).unwrap();
    worker.join().unwrap().unwrap();
}
fn writes(fs: &MemoryFs) -> (usize, usize) {
    (
        fs.pair_calls.load(Ordering::Relaxed),
        fs.write_calls.load(Ordering::Relaxed),
    )
}

#[test]
fn new_singleton_wait_retains_credit_and_cached_replay_skips_capacity_wait() {
    use contracts::admission::Credits;
    use model::io::Class;
    use std::sync::atomic::AtomicUsize;

    let size = 64 * 1024;
    let mut fixture = Fixture::with_io_bytes(true, size);
    let credits = Credits::new(4, 16 * 1024 * 1024, size, [false, false, true]).unwrap();
    let shared = Arc::get_mut(&mut fixture.server.shared).unwrap();
    shared.config.node_credits = Some(credits.clone());
    shared.config.journaled_file_writes = true;
    let first = fixture.request(10, 0, 1000, [0; 16], Some(1 << 4));
    let shared = Arc::downgrade(&fixture.server.shared);
    let inode = fixture.inode;
    let expected_bytes = first.len() + fixture.server.shared.config.max_reply_bytes;
    let waits = Arc::new(AtomicUsize::new(0));
    let observed = waits.clone();
    *fixture.fs.single_write_wait.lock().unwrap() = Some(Box::new(move |target, timeout| {
        assert_eq!(target, inode);
        assert_eq!(timeout, Duration::from_millis(20));
        let shared = shared.upgrade().unwrap();
        assert!(shared.replays.execution_idle());
        assert!(shared.state.try_lock().is_ok());
        let usage = credits.stats().classes[Class::Nfs as usize];
        assert_eq!(usage.requests, 1);
        assert!(usage.bytes >= expected_bytes);
        observed.fetch_add(1, Ordering::Relaxed);
    }));

    for _ in 0..2 {
        let (mut client, worker) = fixture.frames(std::slice::from_ref(&first));
        let reply = response(&mut client);
        assert_eq!(reply.status, OK);
        assert!(matches!(
            reply.results[1].data,
            ResOpData::WriteRes {
                count: 65536,
                committed: 2,
                ..
            }
        ));
        finish(client, worker);
    }
    assert_eq!(waits.load(Ordering::Relaxed), 1);
    assert_eq!(writes(&fixture.fs), (0, 1));

    fixture.fs.batch_limit.store(4, Ordering::Relaxed);
    let paired = [
        fixture.request(11, size as u64, 1000, [0; 16], None),
        fixture.request(12, 2 * size as u64, 1000, [0; 16], None),
    ];
    let (mut client, worker) = fixture.frames(&paired);
    assert_eq!(response(&mut client).status, OK);
    assert_eq!(response(&mut client).status, OK);
    finish(client, worker);
    assert_eq!(fixture.fs.batch_calls.load(Ordering::Relaxed), 1);
    assert_eq!(waits.load(Ordering::Relaxed), 1);

    fixture.handle[31] ^= 1;
    let bad = fixture.request(13, 0, 1000, [0; 16], Some(1 << 4));
    let (mut client, worker) = fixture.frames(&[bad]);
    assert_eq!(response(&mut client).status, BADHANDLE);
    finish(client, worker);
    assert_eq!(waits.load(Ordering::Relaxed), 2);
    assert_eq!(writes(&fixture.fs), (0, 1));
}

#[test]
fn coordinated_cow_singleton_skips_journal_capacity_lookup() {
    use contracts::admission::Credits;

    let size = 64 * 1024;
    let mut fixture = Fixture::with_io_bytes(true, size);
    let shared = Arc::get_mut(&mut fixture.server.shared).unwrap();
    assert!(!shared.config.journaled_file_writes);
    shared.config.node_credits =
        Some(Credits::new(4, 16 * 1024 * 1024, size, [false, false, true]).unwrap());
    *fixture.fs.single_write_wait.lock().unwrap() = Some(Box::new(|_, _| {
        panic!("ordinary COW must not consult the Files journal")
    }));
    let first = fixture.request(10, 0, 1000, [0; 16], None);
    let (mut client, worker) = fixture.frames(&[first]);
    assert_eq!(response(&mut client).status, OK);
    finish(client, worker);
    assert_eq!(writes(&fixture.fs), (0, 1));
}

#[test]
fn singleton_write_waits_when_a_read_is_buffered_behind_it() {
    use contracts::admission::Credits;
    use model::io::Class;
    use std::sync::atomic::AtomicUsize;

    let size = 64 * 1024;
    let mut fixture = Fixture::with_io_bytes(true, size);
    fixture.fs.pinned_reads.store(true, Ordering::Relaxed);
    let credits = Credits::new(4, 16 * 1024 * 1024, size, [false, false, true]).unwrap();
    let shared = Arc::get_mut(&mut fixture.server.shared).unwrap();
    shared.config.node_credits = Some(credits.clone());
    shared.config.journaled_file_writes = true;
    let shared = Arc::downgrade(&fixture.server.shared);
    let inode = fixture.inode;
    let waits = Arc::new(AtomicUsize::new(0));
    let observed = waits.clone();
    *fixture.fs.single_write_wait.lock().unwrap() = Some(Box::new(move |target, timeout| {
        assert_eq!(target, inode);
        assert_eq!(timeout, Duration::from_millis(20));
        let shared = shared.upgrade().unwrap();
        assert!(shared.replays.execution_idle());
        assert!(shared.state.try_lock().is_ok());
        assert_eq!(credits.stats().classes[Class::Nfs as usize].requests, 2);
        observed.fetch_add(1, Ordering::Relaxed);
    }));
    let write = fixture.request(10, 0, 1000, [0; 16], None);
    let read = fixture.compound(
        11,
        1000,
        vec![
            ArgOp::Putfh(fixture.handle.clone()),
            ArgOp::Read {
                stateid: [0; 16],
                offset: 0,
                count: 1,
            },
        ],
    );
    let (mut client, worker) = fixture.frames(&[write, read]);
    let write = response(&mut client);
    assert_eq!(write.status, OK);
    assert!(matches!(
        write.results[1].data,
        ResOpData::WriteRes {
            count: 65536,
            committed: 2,
            ..
        }
    ));
    let read = response(&mut client);
    assert_eq!(read.status, OK);
    assert!(matches!(&read.results[1].data, ResOpData::Read { data, .. } if data == &[10]));
    finish(client, worker);
    assert_eq!(waits.load(Ordering::Relaxed), 1);
    assert_eq!(writes(&fixture.fs), (0, 1));
    assert_eq!(fixture.fs.read_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.server.shared.pairs.snapshot().received_pairs, 1);
}

#[test]
fn complete_pair_is_atomic_file_sync_and_each_reply_is_replayed_exactly_once() {
    let fixture = Fixture::new(true);
    let calls = [
        fixture.request(10, 0, 1000, [0; 16], Some(1 << 4)),
        fixture.request(11, IO_BYTES as u64, 1000, [0; 16], Some(1 << 4)),
    ];
    let (mut client, worker) = fixture.frames(&calls);
    for _ in 0..2 {
        let reply = response(&mut client);
        assert_eq!(reply.status, OK);
        assert!(matches!(
            reply.results[1].data,
            ResOpData::WriteRes {
                count: 4096,
                committed: 2,
                ..
            }
        ));
        assert_eq!(reply.results[2].op_code, 9);
    }
    assert_eq!(writes(&fixture.fs), (1, 0));
    assert_eq!(fixture.server.shared.pairs.snapshot().committed_pairs, 1);
    finish(client, worker);
    let (mut client, worker) = fixture.frames(&calls);
    assert_eq!(response(&mut client).status, OK);
    assert_eq!(response(&mut client).status, OK);
    assert_eq!(writes(&fixture.fs), (1, 0));
    finish(client, worker);
    let nodes = fixture.fs.nodes.lock().unwrap();
    assert_eq!(&nodes[&fixture.inode].bytes[..IO_BYTES], vec![10; IO_BYTES]);
    assert_eq!(&nodes[&fixture.inode].bytes[IO_BYTES..], vec![11; IO_BYTES]);
}

#[test]
fn unsupported_backend_and_duplicate_or_malformed_second_keep_individual_semantics() {
    for mode in 0..4 {
        let fixture = Fixture::new(mode != 0);
        let first = fixture.request(10, 0, 1000, [0; 16], None);
        let mut second = fixture.request(11, IO_BYTES as u64, 1000, [0; 16], None);
        if mode == 1 {
            second = first.clone();
        }
        if mode == 2 {
            second.push(7);
        }
        if mode == 3 {
            second = vec![9; 8];
        }
        let (mut client, worker) = fixture.frames(&[first, second]);
        assert_eq!(response(&mut client).status, OK);
        if mode == 3 {
            let raw = rpc::read_record(&mut client, 1024).unwrap().unwrap();
            assert_eq!(u32::from_be_bytes(raw[20..24].try_into().unwrap()), 4);
        } else {
            let reply = response(&mut client);
            assert_eq!(reply.status, if mode == 2 { BADXDR } else { OK });
        }
        assert_eq!(
            writes(&fixture.fs),
            (0, if mode == 1 || mode == 3 { 1 } else { 2 })
        );
        finish(client, worker);
    }
}

#[test]
fn lost_pair_result_is_never_retried_and_replays_both_errors() {
    let fixture = Fixture::new(true);
    fixture.fs.pair_lost_result.store(true, Ordering::Relaxed);
    let calls = [
        fixture.request(10, 0, 1000, [0; 16], None),
        fixture.request(11, IO_BYTES as u64, 1000, [0; 16], None),
    ];
    for _ in 0..2 {
        let (mut client, worker) = fixture.frames(&calls);
        assert_eq!(response(&mut client).status, IO);
        assert_eq!(response(&mut client).status, IO);
        finish(client, worker);
    }
    assert_eq!(writes(&fixture.fs), (1, 0));
    assert_eq!(
        fixture.fs.getattr(fixture.inode).unwrap().size,
        2 * IO_BYTES as u64
    );
    assert_eq!(fixture.server.shared.pairs.snapshot().failed_pairs, 1);
}

#[test]
fn permissions_state_share_locks_read_only_and_filehandle_generation_cannot_be_batched_away() {
    for mode in 0..6 {
        let mut fixture = Fixture::new(true);
        let mut uid = 1000;
        let mut stateid = [0; 16];
        let expected = match mode {
            0 => {
                uid = 2000;
                ACCESS
            }
            1 => {
                stateid[15] = 1;
                STALE_STATEID
            }
            2 | 3 => {
                let owner = OwnerKey {
                    kind: 0,
                    client: 0,
                    uid: 1000,
                    name: b"other".to_vec(),
                };
                let mut state = fixture.server.shared.state.lock().unwrap();
                if mode == 2 {
                    fixture.fs.open(fixture.inode).unwrap();
                    state.opens.insert(
                        1,
                        Open {
                            inode: fixture.inode,
                            generation: 1,
                            owner,
                            access: 3,
                            deny: 2,
                            sequence: 0,
                            confirmed: true,
                        },
                    );
                } else {
                    state.locks.insert(
                        1,
                        Lock {
                            inode: fixture.inode,
                            owner,
                            open_token: 0,
                            sequence: 0,
                            ranges: vec![LockRange {
                                offset: 0,
                                end: u64::MAX,
                                kind: 2,
                            }],
                        },
                    );
                }
                if mode == 2 { SHARE_DENIED } else { LOCKED }
            }
            4 => {
                Arc::get_mut(&mut fixture.server.shared)
                    .unwrap()
                    .config
                    .read_only = true;
                ROFS
            }
            _ => {
                fixture
                    .fs
                    .nodes
                    .lock()
                    .unwrap()
                    .get_mut(&fixture.inode)
                    .unwrap()
                    .attrs
                    .generation = 2;
                STALE
            }
        };
        let calls = [
            fixture.request(10, 0, uid, stateid, None),
            fixture.request(11, IO_BYTES as u64, uid, stateid, None),
        ];
        let (mut client, worker) = fixture.frames(&calls);
        assert_eq!(response(&mut client).status, expected);
        assert_eq!(response(&mut client).status, expected);
        assert_eq!(writes(&fixture.fs), (0, 0));
        finish(client, worker);
    }
}

#[test]
fn suffix_failure_stays_after_durable_write_and_paused_requests_have_no_effects() {
    for paused in [false, true] {
        let fixture = Fixture::new(true);
        fixture.server.shared.admission.lock().unwrap().paused = paused;
        let calls = [
            fixture.request(10, 0, 1000, [0; 16], Some(1 << 48)),
            fixture.request(11, IO_BYTES as u64, 1000, [0; 16], Some(1 << 48)),
        ];
        let (mut client, worker) = fixture.frames(&calls);
        for _ in 0..2 {
            assert_eq!(
                response(&mut client).status,
                if paused { DELAY } else { INVAL }
            );
        }
        assert_eq!(writes(&fixture.fs), if paused { (0, 0) } else { (1, 0) });
        finish(client, worker);
    }
}

#[test]
fn freeze_waits_for_both_durable_pair_replies_to_enter_the_replay_snapshot() {
    let fixture = Fixture::new(true);
    let gate = Arc::new(WriteGate::default());
    *fixture.fs.write_gate.lock().unwrap() = Some(gate.clone());
    let calls = [
        fixture.request(10, 0, 1000, [0; 16], None),
        fixture.request(11, IO_BYTES as u64, 1000, [0; 16], None),
    ];
    let (mut client, worker) = fixture.frames(&calls);
    let deadline = Instant::now() + Duration::from_secs(1);
    while !gate.entered.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert_eq!(fixture.server.shared.admission.lock().unwrap().active, 2);
    let running = RunningServer {
        address: fixture.server.local_addr().unwrap(),
        shared: fixture.server.shared.clone(),
        thread: None,
    };
    thread::scope(|scope| {
        let frozen = scope.spawn(|| running.freeze(Duration::from_secs(2)));
        while !fixture.server.shared.admission.lock().unwrap().paused {
            thread::yield_now();
        }
        assert!(!frozen.is_finished());
        *gate.released.lock().unwrap() = true;
        gate.changed.notify_all();
        assert_eq!(response(&mut client).status, OK);
        assert_eq!(response(&mut client).status, OK);
        let _token = frozen.join().unwrap().unwrap();
        running.resume().unwrap();
    });
    finish(client, worker);
    assert_eq!(writes(&fixture.fs), (1, 0));
    assert_eq!(
        fixture
            .server
            .shared
            .replays
            .snapshot(|current| Ok(current.entries().len()))
            .unwrap(),
        2
    );
}

#[test]
fn expiry_failure_is_a_cached_first_reply_not_an_optimization_retry() {
    let fixture = Fixture::new(true);
    fixture.fs.fail_close.store(true, Ordering::Relaxed);
    {
        let mut state = fixture.server.shared.state.lock().unwrap();
        let touched = Instant::now() - state.lease - Duration::from_secs(1);
        state.clients.insert(
            1,
            crate::state::Client {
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
    let first = fixture.request(10, 0, 1000, [0; 16], None);
    let second = fixture.request(11, IO_BYTES as u64, 1000, [0; 16], None);
    let peer = "127.0.0.1".parse().unwrap();
    let Ok(Some(Attempt::First(bytes))) = dispatch(
        &first,
        &second,
        *blake3::hash(&first).as_bytes(),
        peer,
        &fixture.server.shared,
    ) else {
        panic!("expected a first-only expiry failure");
    };
    let mut reply = Decoder::new(&bytes[24..]);
    assert_eq!(reply.u32().unwrap(), IO);
    reply.opaque(1024).unwrap();
    assert_eq!(reply.u32().unwrap(), 0);
    reply.finish().unwrap();
    assert_eq!(fixture.fs.close_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        server::process(&first, peer, &fixture.server.shared, None).unwrap(),
        bytes
    );
    assert_eq!(fixture.fs.close_calls.load(Ordering::Relaxed), 1);
    server::process(&second, peer, &fixture.server.shared, None).unwrap();
    assert_eq!(fixture.fs.close_calls.load(Ordering::Relaxed), 2);
    assert_eq!(writes(&fixture.fs), (0, 0));
}
