//! Exact pure READs are revalidated; compound mutations retain complete RPC replay semantics.
mod support;
use nfs::{Config, Server, filesystem::*, wire};
use nfs_v4::{ArgOp, CompoundArgs, CompoundRes, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData};
use onc_xdr::{Pack, Unpack};
use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use support::*;
fn body(ops: Vec<ArgOp>) -> Vec<u8> {
    let mut bytes = Vec::new();
    CompoundArgs {
        tag: "read-replay".into(),
        minorversion: 0,
        ops,
    }
    .pack(&mut bytes)
    .unwrap();
    bytes
}
fn result(bytes: &[u8]) -> CompoundRes {
    CompoundRes::unpack(&mut &bytes[24..]).unwrap().0
}
fn data(bytes: &[u8]) -> Vec<u8> {
    let reply = result(bytes);
    assert_eq!(reply.status, 0, "{reply:?}");
    reply
        .results
        .into_iter()
        .find_map(|op| match op.data {
            ResOpData::Read { data, .. } => Some(data),
            _ => None,
        })
        .unwrap()
}
struct Fixture {
    _directory: tempfile::TempDir,
    fs: Arc<MemoryFs>,
    inode: u64,
    server: nfs::RunningServer,
    client: Client,
    root: Vec<u8>,
    file: Vec<u8>,
    open: nfs_v4::Stateid4,
}
fn fixture_config(dir: &std::path::Path) -> Config {
    let mut config = Config::new(dir.join("state"));
    config.max_reply_bytes = config.max_io_bytes as usize + 4096;
    config.max_record_bytes = config.max_reply_bytes;
    config
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let fs = Arc::new(MemoryFs::new());
    let inode = fs
        .create(
            1,
            "file",
            Kind::File,
            &SetAttributes {
                mode: Some(0o666),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    fs.write(inode, 0, b"first!!").unwrap();
    let server = Server::bind("127.0.0.1:0", fs.clone(), fixture_config(dir.path()))
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(server.local_addr());
    let root = client.root();
    let id = client.identity(b"client");
    let (file, open) = open_existing(&mut client, &root, id, "file", b"owner");
    Fixture {
        _directory: dir,
        fs,
        inode,
        server,
        client,
        root,
        file,
        open,
    }
}

#[test]
fn duplicate_pure_read_reexecutes_current_data_permissions_and_state() {
    let Fixture {
        _directory: _dir,
        fs,
        inode,
        server,
        mut client,
        root: _,
        file,
        open,
    } = fixture();
    let read = body(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Read {
            stateid: state_bytes(open),
            offset: 0,
            count: 7,
        },
    ]);
    assert_eq!(data(&client.raw(&read, Some(101))), b"first!!");
    fs.write(inode, 0, b"changed").unwrap();
    drop(client);
    let mut client = Client::connect(server.local_addr());
    assert_eq!(data(&client.raw(&read, Some(101))), b"changed");
    fs.setattr(
        inode,
        &SetAttributes {
            mode: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    drop(client);
    let mut client = Client::connect(server.local_addr());
    assert_eq!(result(&client.raw(&read, Some(101))).status, wire::ACCESS);
    fs.setattr(
        inode,
        &SetAttributes {
            mode: Some(0o666),
            ..Default::default()
        },
    )
    .unwrap();
    drop(client);
    let mut client = Client::connect(server.local_addr());
    assert_eq!(data(&client.raw(&read, Some(101))), b"changed");
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file),
                ArgOp::Close {
                    seqid: 2,
                    stateid: state_bytes(open)
                }
            ])
            .status,
        0
    );
    drop(client);
    let mut client = Client::connect(server.local_addr());
    assert_eq!(
        result(&client.raw(&read, Some(101))).status,
        wire::BAD_STATEID
    );
    server.shutdown().unwrap();
}

#[test]
fn duplicate_write_and_mixed_open_close_reads_keep_exact_mutation_reply() {
    let Fixture {
        _directory: _dir,
        fs,
        inode,
        server,
        mut client,
        root,
        file,
        open,
    } = fixture();
    let write = body(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Write {
            stateid: state_bytes(open),
            offset: 0,
            stable: 2,
            data: b"network".to_vec(),
        },
    ]);
    let first = client.raw(&write, Some(201));
    assert_eq!(result(&first).status, 0);
    fs.write(inode, 0, b"outside").unwrap();
    assert_eq!(client.raw(&write, Some(201)), first);
    assert_eq!(&fs.nodes.lock().unwrap()[&inode].bytes, b"outside");
    client.uid = 1000;
    let id = client.identity(b"client");
    let mixed = body(vec![
        ArgOp::Putfh(root),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: id,
                owner: b"mixed-owner".to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Null("file".into()),
        },
        ArgOp::Read {
            stateid: [0; 16],
            offset: 0,
            count: 7,
        },
    ]);
    let first = client.raw(&mixed, Some(202));
    assert_eq!(data(&first), b"outside");
    let opened = fs.nodes.lock().unwrap()[&inode].opens;
    fs.write(inode, 0, b"changed").unwrap();
    assert_eq!(client.raw(&mixed, Some(202)), first);
    assert_eq!(fs.nodes.lock().unwrap()[&inode].opens, opened);
    let close = body(vec![
        ArgOp::Putfh(file),
        ArgOp::Close {
            seqid: 2,
            stateid: state_bytes(open),
        },
        ArgOp::Read {
            stateid: [0; 16],
            offset: 0,
            count: 7,
        },
    ]);
    let first = client.raw(&close, Some(203));
    assert_eq!(data(&first), b"changed");
    let opened = fs.nodes.lock().unwrap()[&inode].opens;
    fs.write(inode, 0, b"mutated").unwrap();
    assert_eq!(client.raw(&close, Some(203)), first);
    assert_eq!(fs.nodes.lock().unwrap()[&inode].opens, opened);
    server.shutdown().unwrap();
}

#[test]
fn pinned_read_releases_state_and_survives_the_last_close() {
    let Fixture {
        fs,
        inode,
        server,
        mut client,
        file,
        open,
        _directory,
        ..
    } = fixture();
    fs.pinned_reads.store(true, Ordering::Release);
    fs.remove(1, "file").unwrap();
    let gate = Arc::new(WriteGate::default());
    *fs.read_gate.lock().unwrap() = Some(gate.clone());
    let read_file = file.clone();
    let read = std::thread::spawn(move || {
        client.call(vec![
            ArgOp::Putfh(read_file),
            ArgOp::Read {
                stateid: state_bytes(open),
                offset: 0,
                count: 7,
            },
        ])
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while !gate.entered.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let started = gate.entered.load(Ordering::Acquire);
    let (sender, receiver) = std::sync::mpsc::channel();
    let address = server.local_addr();
    let close = std::thread::spawn(move || {
        let mut client = Client::connect(address);
        let reply = client.call(vec![
            ArgOp::Putfh(file),
            ArgOp::Close {
                seqid: 2,
                stateid: state_bytes(open),
            },
        ]);
        let _ = sender.send(reply.status);
    });
    let closed_before_release = receiver.recv_timeout(Duration::from_secs(1));
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    close.join().unwrap();
    let reply = read.join().unwrap();
    assert!(started);
    assert_eq!(closed_before_release.unwrap(), wire::OK);
    assert!(!fs.nodes.lock().unwrap().contains_key(&inode));
    assert_eq!(reply.status, wire::OK);
    assert!(matches!(&reply.results[1].data, ResOpData::Read { data, .. } if data == b"first!!"));
    server.shutdown().unwrap();
}

#[test]
fn file_sync_keeps_close_ordered_until_its_write_is_stable() {
    let Fixture {
        fs,
        inode,
        server,
        mut client,
        file,
        open,
        _directory,
        ..
    } = fixture();
    let gate = Arc::new(WriteGate::default());
    *fs.write_gate.lock().unwrap() = Some(gate.clone());
    let address = server.local_addr();
    let write_file = file.clone();
    let payload = vec![0x19; 65536];
    let write = std::thread::spawn(move || {
        client.call(vec![
            ArgOp::Putfh(write_file),
            ArgOp::Write {
                stateid: state_bytes(open),
                offset: 0,
                stable: 2,
                data: payload,
            },
        ])
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while !gate.entered.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let entered = gate.entered.load(Ordering::Acquire);
    let (sent, receiving) = std::sync::mpsc::channel();
    let close = std::thread::spawn(move || {
        let mut client = Client::connect(address);
        let closed = client.call(vec![
            ArgOp::Putfh(file),
            ArgOp::Close {
                seqid: 2,
                stateid: state_bytes(open),
            },
        ]);
        sent.send(closed.status).unwrap();
    });
    let close_during_write = receiving.recv_timeout(Duration::from_millis(100));
    let open_during_write = fs.nodes.lock().unwrap()[&inode].opens;
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    let written = write.join().unwrap();
    close.join().unwrap();
    assert!(entered);
    assert_eq!(
        close_during_write,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    );
    assert_eq!(open_during_write, 1);
    assert_eq!(written.status, wire::OK);
    assert_eq!(receiving.try_recv().unwrap(), wire::OK);
    let mut readback = vec![0; 65536];
    assert_eq!(fs.read(inode, 0, &mut readback).unwrap(), readback.len());
    assert!(readback.iter().all(|byte| *byte == 0x19));
    assert_eq!(fs.nodes.lock().unwrap()[&inode].opens, 0);
    server.shutdown().unwrap();
}

#[test]
fn pure_read_stays_in_admission_guard_for_freeze_and_is_not_in_handoff_cache() {
    let Fixture {
        _directory: dir,
        fs,
        inode,
        server,
        mut client,
        root: _,
        file,
        open,
    } = fixture();
    let large = (0..65536).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    fs.write(inode, 0, &large).unwrap();
    let gate = Arc::new(WriteGate::default());
    *fs.read_gate.lock().unwrap() = Some(gate.clone());
    let worker = std::thread::spawn(move || {
        client.call(vec![
            ArgOp::Putfh(file),
            ArgOp::Read {
                stateid: state_bytes(open),
                offset: 0,
                count: 65536,
            },
        ])
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while !gate.entered.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(server.freeze(Duration::from_millis(10)).is_err());
    assert!(server.is_paused());
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    assert_eq!(worker.join().unwrap().status, 0);
    let token = server.freeze(Duration::from_secs(2)).unwrap();
    let snapshot = server.export_handoff(&token).unwrap();
    assert!(
        snapshot.len() < large.len(),
        "pure file READ data must not be retained in handoff replay cache"
    );
    server.shutdown().unwrap();
    let config = fixture_config(dir.path());
    let new = Server::bind_handoff("127.0.0.1:0", fs.clone(), config, token)
        .unwrap()
        .start()
        .unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&inode].opens, 1);
    new.shutdown().unwrap();
}

#[test]
fn ready_reads_overlap_and_keep_the_following_write_in_order() {
    use std::io::Write;
    let Fixture {
        _directory: _dir,
        fs,
        inode,
        server,
        mut client,
        file,
        open,
        ..
    } = fixture();

    let mut frames = Vec::new();
    let mut auth = wire::Encoder::default();
    auth.u32(1);
    auth.string("test");
    auth.u32(client.uid);
    auth.u32(client.uid);
    auth.u32(0);
    let read = |offset, count| ArgOp::Read {
        stateid: state_bytes(open),
        offset,
        count,
    };
    for (index, op) in [
        read(0, 3),
        read(4, 8),
        ArgOp::Write {
            stateid: state_bytes(open),
            offset: 0,
            stable: 2,
            data: b"new".to_vec(),
        },
        read(0, 3),
    ]
    .into_iter()
    .enumerate()
    {
        let mut call = wire::Encoder::default();
        for value in [101 + index as u32, 0, 2, 100003, 4, 1, 1] {
            call.u32(value);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(&body(vec![ArgOp::Putfh(file.clone()), op]));
        nfs::rpc::write_record(&mut frames, &call.bytes).unwrap();
    }

    let gate = Arc::new(WriteGate::default());
    *fs.read_gate.lock().unwrap() = Some(gate.clone());
    fs.read_pressure_at.store(2, Ordering::Release);
    client.socket.write_all(&frames).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while fs.read_calls.load(Ordering::Acquire) < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let overlapped = fs.read_calls.load(Ordering::Acquire);
    let wrote_early = fs.write_calls.load(Ordering::Acquire);
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    assert_eq!(overlapped, 2);
    assert_eq!(wrote_early, 1); // Only the fixture write.
    let mut replies = Vec::new();
    for xid in 101u32..=104 {
        let reply = nfs::rpc::read_record(&mut client.socket, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..4], &xid.to_be_bytes());
        replies.push(reply);
    }
    assert_eq!(data(&replies[0]), b"fir");
    assert_eq!(data(&replies[1]), b"t!!");
    assert_eq!(result(&replies[2]).status, wire::OK);
    assert_eq!(data(&replies[3]), b"new");
    assert_eq!(fs.read_calls.load(Ordering::Acquire), 4);
    assert_eq!(&fs.nodes.lock().unwrap()[&inode].bytes, b"newst!!");
    server.shutdown().unwrap();
}
