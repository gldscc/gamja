//! Linux-style machine clientids with independently authenticated AUTH_SYS users.
mod support;
use nfs::{Config, Server, filesystem::*, wire};
use nfs_v4::{
    ArgOp, AttrRequest, Fattr4, LockOwner4, LockType4, Locker4, OpenClaim4, OpenFlag4, OpenOwner4,
    ResOpData, Stateid4,
};
use std::{sync::Arc, time::Duration};
use support::*;

fn filesystem() -> Arc<MemoryFs> {
    let fs = Arc::new(MemoryFs::new());
    fs.create(
        1,
        "file",
        Kind::File,
        &SetAttributes {
            uid: Some(501),
            gid: Some(501),
            mode: Some(0o666),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    fs
}
fn read(client: &mut Client, file: &[u8], stateid: Stateid4) -> u32 {
    client
        .call(vec![
            ArgOp::Putfh(file.to_vec()),
            ArgOp::Read {
                stateid: state_bytes(stateid),
                offset: 0,
                count: 32,
            },
        ])
        .status
}
fn write(client: &mut Client, file: &[u8], stateid: Stateid4) -> u32 {
    client
        .call(vec![
            ArgOp::Putfh(file.to_vec()),
            ArgOp::Write {
                stateid: state_bytes(stateid),
                offset: 0,
                stable: 2,
                data: b"uid501".to_vec(),
            },
        ])
        .status
}
fn lock(client_id: u64, open: Stateid4) -> ArgOp {
    ArgOp::Lock {
        locktype: LockType4::WriteLt,
        reclaim: false,
        offset: 0,
        length: 6,
        locker: Locker4::NewLockOwner {
            open_seqid: 2,
            open_stateid: open,
            lock_seqid: 0,
            lock_owner: LockOwner4 {
                clientid: client_id,
                owner: b"lock".to_vec(),
            },
        },
    }
}

#[test]
fn machine_clientid_opens_as_another_uid_without_cross_uid_state_or_lock_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let fs = filesystem();
    let server = Server::bind("127.0.0.1:0", fs, Config::new(dir.path().join("state")))
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(server.local_addr());
    client.uid = 0;
    let id = client.identity(b"machine");
    let root = client.root();
    client.uid = 501;
    let (file, open) = open_existing(&mut client, &root, id, "file", b"same-owner");
    assert_eq!(write(&mut client, &file, open), 0);
    assert_eq!(read(&mut client, &file, open), 0);
    assert_eq!(client.call(vec![ArgOp::Renew { clientid: id }]).status, 0);
    let locked = client.call(vec![ArgOp::Putfh(file.clone()), lock(id, open)]);
    assert_eq!(locked.status, 0, "{locked:?}");
    let ResOpData::Stateid(lock_state) = locked.results[1].data else {
        panic!()
    };
    client.uid = 502;
    assert_eq!(read(&mut client, &file, open), wire::BAD_STATEID);
    assert_eq!(write(&mut client, &file, open), wire::BAD_STATEID);
    assert_eq!(read(&mut client, &file, lock_state), wire::BAD_STATEID);
    assert_eq!(
        client
            .call(vec![ArgOp::Putfh(file.clone()), lock(id, open)])
            .status,
        wire::BAD_STATEID
    );
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file.clone()),
                ArgOp::Locku {
                    locktype: LockType4::WriteLt,
                    seqid: 1,
                    lock_stateid: lock_state,
                    offset: 0,
                    length: 6
                }
            ])
            .status,
        wire::BAD_STATEID
    );
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file.clone()),
                ArgOp::Close {
                    seqid: 3,
                    stateid: state_bytes(open)
                }
            ])
            .status,
        wire::BAD_STATEID
    );
    let mut attrs = wire::Encoder::default();
    attrs.u64(0);
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file.clone()),
                ArgOp::Setattr {
                    stateid: open,
                    obj_attributes: Fattr4 {
                        bitmap: AttrRequest {
                            words: vec![1 << 4]
                        },
                        attrvals: attrs.bytes
                    }
                }
            ])
            .status,
        wire::BAD_STATEID
    );
    assert_eq!(
        client.call(vec![ArgOp::Renew { clientid: id }]).status,
        wire::ACCESS
    );
    // Same opaque owner under UID502 is a separate open/replay stream, never UID501's cached state.
    let (_, other) = open_existing(&mut client, &root, id, "file", b"same-owner");
    assert_ne!(other, open);
    assert_eq!(
        client
            .call(vec![ArgOp::ReleaseLockowner {
                lock_owner: LockOwner4 {
                    clientid: id,
                    owner: b"lock".to_vec()
                }
            }])
            .status,
        0
    );
    let denied = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Lockt {
            locktype: LockType4::WriteLt,
            offset: 0,
            length: 6,
            owner: LockOwner4 {
                clientid: id,
                owner: b"lock".to_vec(),
            },
        },
    ]);
    assert_eq!(denied.status, wire::DENIED);
    client.uid = 501;
    assert_eq!(read(&mut client, &file, open), 0);
    let unlocked = client.call(vec![
        ArgOp::Putfh(file),
        ArgOp::Locku {
            locktype: LockType4::WriteLt,
            seqid: 1,
            lock_stateid: lock_state,
            offset: 0,
            length: 6,
        },
    ]);
    assert_eq!(unlocked.status, 0);
    let close = ArgOp::Close {
        seqid: 3,
        stateid: state_bytes(open),
    };
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(root.clone()),
                ArgOp::Lookup("file".into()),
                close.clone()
            ])
            .status,
        0
    );
    client.uid = 502;
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(root),
                ArgOp::Lookup("file".into()),
                close
            ])
            .status,
        wire::BAD_STATEID
    );
    server.shutdown().unwrap();
}

#[test]
fn same_machine_owner_name_under_another_uid_cannot_bypass_share_deny() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::bind(
        "127.0.0.1:0",
        filesystem(),
        Config::new(dir.path().join("state")),
    )
    .unwrap()
    .start()
    .unwrap();
    let mut client = Client::connect(server.local_addr());
    client.uid = 0;
    let id = client.identity(b"machine");
    let root = client.root();
    let open = ArgOp::Open {
        seqid: 0,
        share_access: 3,
        share_deny: 2,
        owner: OpenOwner4 {
            clientid: id,
            owner: b"owner".to_vec(),
        },
        openhow: OpenFlag4::NoCreate,
        claim: OpenClaim4::Null("file".into()),
    };
    client.uid = 501;
    assert_eq!(
        client
            .call(vec![ArgOp::Putfh(root.clone()), open.clone()])
            .status,
        0
    );
    client.uid = 502;
    assert_eq!(
        client.call(vec![ArgOp::Putfh(root), open]).status,
        wire::SHARE_DENIED
    );
    server.shutdown().unwrap();
}

#[test]
fn planned_handoff_preserves_user_principal_in_owner_state() {
    let dir = tempfile::tempdir().unwrap();
    let fs = filesystem();
    let config = Config::new(dir.path().join("state"));
    let old = Server::bind("127.0.0.1:0", fs.clone(), config.clone())
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(old.local_addr());
    client.uid = 0;
    let id = client.identity(b"machine");
    let root = client.root();
    client.uid = 501;
    let (file, open) = open_existing(&mut client, &root, id, "file", b"owner");
    assert_eq!(write(&mut client, &file, open), 0);
    let token = old.freeze(Duration::from_secs(2)).unwrap();
    let encoded = old.export_handoff(&token).unwrap();
    assert!(encoded.starts_with(b"GAMJAH02"));
    drop(client);
    old.shutdown().unwrap();
    let new = Server::bind_handoff("127.0.0.1:0", fs, config, token)
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(new.local_addr());
    client.uid = 502;
    assert_eq!(read(&mut client, &file, open), wire::BAD_STATEID);
    client.uid = 501;
    assert_eq!(read(&mut client, &file, open), 0);
    new.shutdown().unwrap();
}
