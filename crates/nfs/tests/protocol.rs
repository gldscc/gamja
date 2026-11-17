//! Independent NFSWolf v4 client codecs exercise the TCP server, not its own request parser.
use nfs::{
    Config, Server,
    filesystem::*,
    wire::{self, Encoder},
};
use nfs_v4::{
    ArgOp, AttrRequest, CompoundArgs, CompoundRes, CreateMode4, OpenClaim4, OpenFlag4, OpenOwner4,
    ResOpData, Stateid4,
};
use onc_xdr::{Pack, Unpack};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
    time::Duration,
};

mod support;
use support::*;

#[test]
fn independent_client_opens_confirms_writes_renames_reads_and_closes() {
    let directory = tempfile::tempdir().unwrap();
    let fs = Arc::new(MemoryFs::new());
    let server = Server::bind(
        "127.0.0.1:0",
        fs.clone(),
        Config::new(directory.path().join("state")),
    )
    .unwrap()
    .start()
    .unwrap();
    let mut client = Client::connect(server.local_addr());
    let root = client.root();
    let id = client.identity(b"client-a");
    let mut empty_attrs = Encoder::default();
    empty_attrs.bitmap(0);
    empty_attrs.opaque(&[]);
    let open = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: id,
                owner: b"owner".to_vec(),
            },
            openhow: OpenFlag4::Create {
                mode: CreateMode4::Guarded,
                attrs: empty_attrs.bytes,
            },
            claim: OpenClaim4::Null("file".into()),
        },
        ArgOp::Getfh,
    ]);
    let open_id = opened(&open);
    let ResOpData::Fh(file) = &open.results[2].data else {
        panic!()
    };
    let file = file.clone();
    let confirmed = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::OpenConfirm {
            stateid: state_bytes(open_id),
            seqid: 1,
        },
    ]);
    assert_eq!(confirmed.status, 0, "{confirmed:?}");
    let ResOpData::Stateid(stateid) = confirmed.results[1].data else {
        panic!()
    };
    let written = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Write {
            stateid: state_bytes(stateid),
            offset: 0,
            stable: 0,
            data: b"hello filesystem".to_vec(),
        },
    ]);
    assert_eq!(written.status, 0);
    assert!(matches!(
        written.results[1].data,
        ResOpData::WriteRes {
            count: 16,
            committed: 2,
            ..
        }
    ));
    let renamed = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Savefh,
        ArgOp::Rename {
            oldname: "file".into(),
            newname: "renamed".into(),
        },
    ]);
    assert_eq!(renamed.status, 0);
    let read = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Read {
            stateid: state_bytes(stateid),
            offset: 6,
            count: 10,
        },
        ArgOp::Getattr(AttrRequest {
            words: vec![(1 << 1) | (1 << 3) | (1 << 4) | (1 << 20), 1 << (33 - 32)],
        }),
    ]);
    assert_eq!(read.status, 0);
    assert!(matches!(&read.results[1].data,ResOpData::Read{data,eof:true}if data==b"filesystem"));
    let list = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Readdir {
            cookie: 0,
            cookieverf: 0,
            dircount: 4096,
            maxcount: 8192,
            attr_request: AttrRequest::empty(),
        },
    ]);
    assert_eq!(list.status, 0);
    assert!(
        matches!(&list.results[1].data,ResOpData::Readdir{entries,eof:true,..}if entries.len()==1&&entries[0].name=="renamed")
    );
    let closed = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Close {
            seqid: 2,
            stateid: state_bytes(stateid),
        },
    ]);
    assert_eq!(closed.status, 0);
    let replay = client.call(vec![
        ArgOp::Putfh(file),
        ArgOp::Close {
            seqid: 2,
            stateid: state_bytes(stateid),
        },
    ]);
    assert_eq!(replay.status, 0);
    drop(client);
    server.shutdown().unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 0);
}

#[test]
fn rejects_minor_version_huge_fragments_and_denied_peers() {
    let dir = tempfile::tempdir().unwrap();
    let fs = Arc::new(MemoryFs::new());
    let server = Server::bind("127.0.0.1:0", fs, Config::new(dir.path().join("state")))
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(server.local_addr());
    let mut body = Vec::new();
    CompoundArgs {
        tag: String::new(),
        minorversion: 1,
        ops: vec![ArgOp::Putrootfh],
    }
    .pack(&mut body)
    .unwrap();
    let reply = client.raw(&body, None);
    let (response, _) = CompoundRes::unpack(&mut &reply[24..]).unwrap();
    assert_eq!(response.status, wire::MINOR_VERS_MISMATCH);
    let mut socket = TcpStream::connect(server.local_addr()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket.write_all(&0xffffffffu32.to_be_bytes()).unwrap();
    let mut byte = [0; 1];
    assert!(matches!(socket.read(&mut byte), Ok(0) | Err(_)));
    drop(client);
    drop(socket);
    server.shutdown().unwrap();
}

#[test]
fn published_nfswolf_client_performs_stateful_file_io() {
    let directory = tempfile::tempdir().unwrap();
    let fs = Arc::new(MemoryFs::new());
    fs.create(
        1,
        "existing",
        Kind::File,
        &SetAttributes {
            mode: Some(0o600),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let server = Server::bind(
        "127.0.0.1:0",
        fs,
        Config::new(directory.path().join("state")),
    )
    .unwrap()
    .start()
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let socket = tokio::net::TcpStream::connect(server.local_addr())
            .await
            .unwrap();
        let transport = onc_rpc_client::DirectTransport::with_auth(
            onc_rpc_client::transport::tokio::TokioIo::new(socket),
            onc_rpc_client::AuthSys::new(1000, 1000, "integration").to_opaque_auth(42),
            onc_rpc_client::rpc::opaque_auth::default(),
        );
        let client = nfs_v4::Nfs4Client::new(transport);
        let root = client.get_root_fh().await.unwrap();
        let session = client
            .establish("published-client", "127.0.0.1.0.0")
            .await
            .unwrap();
        let (open, _) = client.open_rw(&session, &root, "existing").await.unwrap();
        let (count, stable, _) = client
            .write_via_open(&open, 0, 2, b"real client")
            .await
            .unwrap();
        assert_eq!((count, stable), (11, 2));
        let (data, eof) = client.read_via_open(&open, 0, 64).await.unwrap();
        assert_eq!(data, b"real client");
        assert!(eof);
        client.close_file(&session, &open).await.unwrap();
    });
    server.shutdown().unwrap();
}

#[test]
fn locks_conflict_replay_split_and_unlock_using_independent_wire_types() {
    use nfs_v4::{LockOwner4, LockType4, Locker4};
    let dir = tempfile::tempdir().unwrap();
    let fs = Arc::new(MemoryFs::new());
    fs.create(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let server = Server::bind("127.0.0.1:0", fs, Config::new(dir.path().join("state")))
        .unwrap()
        .start()
        .unwrap();
    let mut a = Client::connect(server.local_addr());
    let root = a.root();
    let aid = a.identity(b"a");
    let (file, open) = open_existing(&mut a, &root, aid, "file", b"a-owner");
    let lockop = ArgOp::Lock {
        locktype: LockType4::WriteLt,
        reclaim: false,
        offset: 0,
        length: 100,
        locker: Locker4::NewLockOwner {
            open_seqid: 2,
            open_stateid: open,
            lock_seqid: 0,
            lock_owner: LockOwner4 {
                clientid: aid,
                owner: b"lock-owner".to_vec(),
            },
        },
    };
    let locked = a.call(vec![ArgOp::Putfh(file.clone()), lockop.clone()]);
    assert_eq!(locked.status, 0, "{locked:?}");
    let ResOpData::Stateid(lock) = locked.results[1].data else {
        panic!()
    };
    let replay = a.call(vec![ArgOp::Putfh(file.clone()), lockop]);
    assert_eq!(replay.status, 0);
    assert!(matches!(replay.results[1].data,ResOpData::Stateid(id)if id==lock));
    let mut b = Client::connect(server.local_addr());
    let bid = b.identity(b"b");
    let test = ArgOp::Lockt {
        locktype: LockType4::ReadLt,
        offset: 20,
        length: 10,
        owner: LockOwner4 {
            clientid: bid,
            owner: b"b-lock".to_vec(),
        },
    };
    let denied = b.call(vec![ArgOp::Putfh(file.clone()), test]);
    assert_eq!(denied.status, wire::DENIED);
    let unlocked = a.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Locku {
            locktype: LockType4::WriteLt,
            seqid: 1,
            lock_stateid: lock,
            offset: 25,
            length: 50,
        },
    ]);
    assert_eq!(unlocked.status, 0);
    let ResOpData::Stateid(lock) = unlocked.results[1].data else {
        panic!()
    };
    let free = b.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Lockt {
            locktype: LockType4::WriteLt,
            offset: 30,
            length: 10,
            owner: LockOwner4 {
                clientid: bid,
                owner: b"b-lock".to_vec(),
            },
        },
    ]);
    assert_eq!(free.status, 0);
    let held = b.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Lockt {
            locktype: LockType4::WriteLt,
            offset: 80,
            length: 10,
            owner: LockOwner4 {
                clientid: bid,
                owner: b"b-lock".to_vec(),
            },
        },
    ]);
    assert_eq!(held.status, wire::DENIED);
    assert_eq!(
        a.call(vec![
            ArgOp::Putfh(file.clone()),
            ArgOp::Close {
                seqid: 3,
                stateid: state_bytes(open)
            }
        ])
        .status,
        wire::LOCKS_HELD
    );
    assert_eq!(
        a.call(vec![
            ArgOp::Putfh(file.clone()),
            ArgOp::Locku {
                locktype: LockType4::WriteLt,
                seqid: 2,
                lock_stateid: lock,
                offset: 0,
                length: u64::MAX
            }
        ])
        .status,
        0
    );
    assert_eq!(
        a.call(vec![
            ArgOp::Putfh(file),
            ArgOp::Close {
                seqid: 4,
                stateid: state_bytes(open)
            }
        ])
        .status,
        0
    );
    drop(a);
    drop(b);
    server.shutdown().unwrap();
}

#[test]
fn restart_preserves_filehandles_changes_verifier_and_allows_only_eligible_reclaim() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let fs = Arc::new(MemoryFs::new());
    fs.create(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let server = Server::bind("127.0.0.1:0", fs.clone(), Config::new(&path))
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(server.local_addr());
    let root = client.root();
    let id = client.identity(b"recovering-client");
    let (file, old_state) = open_existing(&mut client, &root, id, "file", b"owner");
    let written = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Write {
            stateid: state_bytes(old_state),
            offset: 0,
            stable: 2,
            data: b"survives".to_vec(),
        },
    ]);
    assert_eq!(written.status, 0);
    let ResOpData::WriteRes {
        writeverf: old_verifier,
        ..
    } = written.results[1].data
    else {
        panic!()
    };
    drop(client);
    server.shutdown().unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 0);
    let server = Server::bind("127.0.0.1:0", fs.clone(), Config::new(&path))
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(server.local_addr());
    assert_eq!(client.root(), root);
    let id = client.identity(b"recovering-client");
    let stale = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Read {
            stateid: state_bytes(old_state),
            offset: 0,
            count: 8,
        },
    ]);
    assert_eq!(stale.status, wire::STALE_STATEID);
    let normal = client.call(vec![
        ArgOp::Putfh(root),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: id,
                owner: b"recovered".to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Null("file".into()),
        },
    ]);
    assert_eq!(normal.status, wire::GRACE);
    let reclaimed = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Open {
            seqid: 1,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: id,
                owner: b"recovered".to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Previous(nfs_v4::OpenDelegationType4::None),
        },
    ]);
    let state = opened(&reclaimed);
    let read = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Read {
            stateid: state_bytes(state),
            offset: 0,
            count: 8,
        },
        ArgOp::Commit {
            offset: 0,
            count: 0,
        },
    ]);
    assert_eq!(read.status, 0);
    assert!(matches!(&read.results[1].data,ResOpData::Read{data,..}if data==b"survives"));
    let ResOpData::CommitVerf(new_verifier) = read.results[2].data else {
        panic!()
    };
    assert_ne!(old_verifier, new_verifier);
    let stranger = client.identity(b"stranger");
    let denied = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: stranger,
                owner: b"stranger-owner".to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Previous(nfs_v4::OpenDelegationType4::None),
        },
    ]);
    assert_eq!(denied.status, wire::RECLAIM_BAD);
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 1);
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file),
                ArgOp::Close {
                    seqid: 2,
                    stateid: state_bytes(state)
                }
            ])
            .status,
        0
    );
    drop(client);
    server.shutdown().unwrap();
}

#[test]
fn rpc_mutation_replay_and_failed_share_open_do_not_repeat_or_truncate() {
    let dir = tempfile::tempdir().unwrap();
    let fs = Arc::new(MemoryFs::new());
    let inode = fs
        .create(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    fs.write(inode, 0, b"keep data").unwrap();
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
    let id = client.identity(b"a");
    let opened_response = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 2,
            owner: OpenOwner4 {
                clientid: id,
                owner: b"exclusive-writer".to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Null("file".into()),
        },
    ]);
    assert_eq!(opened_response.status, 0);
    let other = client.identity(b"b");
    let mut truncate = Encoder::default();
    truncate.bitmap(1 << 4);
    let mut value = Encoder::default();
    value.u64(0);
    truncate.opaque(&value.bytes);
    let refused = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: other,
                owner: b"writer".to_vec(),
            },
            openhow: OpenFlag4::Create {
                mode: CreateMode4::Unchecked,
                attrs: truncate.bytes,
            },
            claim: OpenClaim4::Null("file".into()),
        },
    ]);
    assert_eq!(refused.status, wire::SHARE_DENIED);
    assert_eq!(fs.nodes.lock().unwrap()[&inode].bytes, b"keep data");
    fs.create(1, "remove-me", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let mut body = Vec::new();
    CompoundArgs {
        tag: String::new(),
        minorversion: 0,
        ops: vec![
            ArgOp::Putfh(root),
            ArgOp::Remove {
                target: "remove-me".into(),
            },
        ],
    }
    .pack(&mut body)
    .unwrap();
    let first = client.raw(&body, Some(700));
    let second = client.raw(&body, Some(700));
    assert_eq!(first, second);
    let (removed, _) = CompoundRes::unpack(&mut &first[24..]).unwrap();
    assert_eq!(removed.status, 0);
    drop(client);
    server.shutdown().unwrap();
}

#[test]
fn directory_symlink_hardlink_setattr_and_unlink_while_open_are_real_operations() {
    use nfs_v4::{CreateType4, Fattr4};
    let dir = tempfile::tempdir().unwrap();
    let fs = Arc::new(MemoryFs::new());
    let inode = fs
        .create(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    fs.write(inode, 0, b"abcdefghij").unwrap();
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
    let id = client.identity(b"attributes");
    let (file, state) = open_existing(&mut client, &root, id, "file", b"owner");
    let created = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Create {
            objtype: CreateType4::Dir,
            objname: "directory".into(),
            createattrs: Fattr4::default(),
        },
        ArgOp::Getfh,
    ]);
    assert_eq!(created.status, 0);
    let ResOpData::Fh(directory) = &created.results[2].data else {
        panic!()
    };
    let directory = directory.clone();
    let symlink = client.call(vec![
        ArgOp::Putfh(directory.clone()),
        ArgOp::Create {
            objtype: CreateType4::Lnk("../file".into()),
            objname: "link".into(),
            createattrs: Fattr4::default(),
        },
        ArgOp::Readlink,
    ]);
    assert_eq!(symlink.status, 0);
    assert!(matches!(&symlink.results[2].data,ResOpData::Readlink(target)if target=="../file"));
    let linked = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Savefh,
        ArgOp::Putfh(root.clone()),
        ArgOp::Link {
            newname: "alias".into(),
        },
    ]);
    assert_eq!(linked.status, 0);
    let mut values = Encoder::default();
    values.u64(5);
    values.u32(0o640);
    let set = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Setattr {
            stateid: state,
            obj_attributes: Fattr4 {
                bitmap: AttrRequest {
                    words: vec![1 << 4, 1 << (33 - 32)],
                },
                attrvals: values.bytes,
            },
        },
    ]);
    assert_eq!(set.status, 0);
    assert_eq!(fs.getattr(inode).unwrap().size, 5);
    assert_eq!(fs.getattr(inode).unwrap().mode, 0o640);
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file.clone()),
                ArgOp::Write {
                    stateid: state_bytes(state),
                    offset: 8,
                    stable: 2,
                    data: b"Z".to_vec()
                }
            ])
            .status,
        0
    );
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(root.clone()),
                ArgOp::Remove {
                    target: "alias".into()
                },
                ArgOp::Remove {
                    target: "file".into()
                }
            ])
            .status,
        0
    );
    let read = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Read {
            stateid: state_bytes(state),
            offset: 0,
            count: 20,
        },
    ]);
    assert_eq!(read.status, 0);
    assert!(matches!(&read.results[1].data,ResOpData::Read{data,..}if data==b"abcde\0\0\0Z"));
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file.clone()),
                ArgOp::Close {
                    seqid: 2,
                    stateid: state_bytes(state)
                }
            ])
            .status,
        0
    );
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file),
                ArgOp::Getattr(AttrRequest::empty())
            ])
            .status,
        wire::STALE
    );
    let unsupported = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Setattr {
            stateid: Stateid4::ANONYMOUS,
            obj_attributes: Fattr4 {
                bitmap: AttrRequest {
                    words: vec![1 << 12],
                },
                attrvals: vec![],
            },
        },
    ]);
    assert_eq!(unsupported.status, wire::ATTRNOTSUPP);
    let invalid = client.call(vec![
        ArgOp::Putfh(root),
        ArgOp::Create {
            objtype: CreateType4::Dir,
            objname: "../escape".into(),
            createattrs: Fattr4::default(),
        },
    ]);
    assert_eq!(invalid.status, wire::BADNAME);
    drop(client);
    server.shutdown().unwrap();
}

#[test]
fn auth_export_readonly_and_client_limits_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let fs = Arc::new(MemoryFs::new());
    let inode = fs
        .create(1, "private", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    fs.write(inode, 0, b"secret").unwrap();
    let mut config = Config::new(dir.path().join("state"));
    config.max_clients = 1;
    let server = Server::bind("127.0.0.1:0", fs.clone(), config)
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(server.local_addr());
    let root = client.root();
    client.identity(b"one-client");
    let full = client.call(vec![ArgOp::Setclientid {
        client_verifier: [1; 8],
        client_id: b"second-client".to_vec(),
        cb_program: 0,
        cb_netid: String::new(),
        cb_addr: String::new(),
        callback_ident: 0,
    }]);
    assert_eq!(full.status, wire::RESOURCE);
    let found = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Lookup("private".into()),
        ArgOp::Getfh,
    ]);
    let ResOpData::Fh(private) = &found.results[2].data else {
        panic!()
    };
    let private = private.clone();
    client.uid = 0;
    let denied = client.call(vec![
        ArgOp::Putfh(private.clone()),
        ArgOp::Read {
            stateid: [0; 16],
            offset: 0,
            count: 6,
        },
    ]);
    assert_eq!(denied.status, wire::ACCESS);
    let mut forged = private;
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(
        client.call(vec![ArgOp::Putfh(forged)]).status,
        wire::BADHANDLE
    );
    drop(client);
    server.shutdown().unwrap();
    let mut config = Config::new(dir.path().join("readonly"));
    config.read_only = true;
    let server = Server::bind("127.0.0.1:0", fs.clone(), config)
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(server.local_addr());
    let root = client.root();
    let denied = client.call(vec![
        ArgOp::Putfh(root),
        ArgOp::Lookup("private".into()),
        ArgOp::Write {
            stateid: [0; 16],
            offset: 0,
            stable: 2,
            data: b"alter".to_vec(),
        },
    ]);
    assert_eq!(denied.status, wire::ROFS);
    assert_eq!(fs.nodes.lock().unwrap()[&inode].bytes, b"secret");
    drop(client);
    server.shutdown().unwrap();
    let mut config = Config::new(dir.path().join("restricted"));
    config.allowed_peers = vec!["192.0.2.123".parse().unwrap()];
    let server = Server::bind("127.0.0.1:0", fs, config)
        .unwrap()
        .start()
        .unwrap();
    let mut socket = TcpStream::connect(server.local_addr()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut byte = [0; 1];
    assert!(matches!(socket.read(&mut byte), Ok(0) | Err(_)));
    drop(socket);
    server.shutdown().unwrap();
}

#[test]
fn expired_leases_release_backend_references_without_loading_inode_catalog() {
    use nfs::state::{Open, OwnerKey, State};
    let dir = tempfile::tempdir().unwrap();
    let fs = MemoryFs::new();
    let inode = fs
        .create(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let mut state = State::load(
        &dir.path().join("state"),
        fs.export_id(),
        1,
        2,
        Duration::from_secs(1),
    )
    .unwrap();
    let (client, confirm) = state.set_client(b"client", [1; 8], 1000).unwrap();
    state.confirm(client, confirm, 1000, &fs).unwrap();
    let token = state.token().unwrap();
    fs.open(inode).unwrap();
    state.opens.insert(
        token,
        Open {
            inode,
            generation: 1,
            owner: OwnerKey {
                kind: 0,
                client,
                uid: 1000,
                name: b"owner".to_vec(),
            },
            access: 3,
            deny: 0,
            sequence: 1,
            confirmed: true,
        },
    );
    state.clients.get_mut(&client).unwrap().touched =
        std::time::Instant::now() - Duration::from_secs(2);
    state.expire(&fs).unwrap();
    assert!(state.clients.is_empty());
    assert!(state.opens.is_empty());
    assert_eq!(fs.nodes.lock().unwrap()[&inode].opens, 0);
}
