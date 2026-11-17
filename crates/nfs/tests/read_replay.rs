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
    let server = Server::bind(
        "127.0.0.1:0",
        fs.clone(),
        Config::new(dir.path().join("state")),
    )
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
    let config = Config::new(dir.path().join("state"));
    let new = Server::bind_handoff("127.0.0.1:0", fs.clone(), config, token)
        .unwrap()
        .start()
        .unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&inode].opens, 1);
    new.shutdown().unwrap();
}
