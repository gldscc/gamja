mod support;

use contracts::state::{MAX_ATOMIC_STATE_BYTES, MAX_STATE_BYTES, MAX_STATE_MUTATIONS};
use contracts::{StateCondition, StateMutation, StatePage, StateStore};
use model::{Error, Result};
use nfs::{
    Config, HandoffToken, Server,
    filesystem::{FileSystem, Kind, SetAttributes},
    wire,
};
use nfs_v4::{ArgOp, CompoundArgs, CreateType4, Fattr4, LockOwner4, LockType4, Locker4, ResOpData};
use onc_xdr::Pack;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use support::*;

#[derive(Default)]
struct MemoryStore {
    values: Mutex<BTreeMap<String, Vec<u8>>>,
    fail_after_apply: AtomicBool,
}
impl StateStore for MemoryStore {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        Ok(self
            .values
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .map(Into::into))
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(Error::ResourceExhausted("state too large".into()));
        }
        self.values
            .lock()
            .unwrap()
            .insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.values.lock().unwrap().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        if limit == 0 || limit > 128 {
            return Err(Error::InvalidArgument("bad list limit"));
        }
        let values = self.values.lock().unwrap();
        let mut keys: Vec<_> = values
            .keys()
            .filter(|key| key.starts_with(prefix) && after.is_none_or(|after| key.as_str() > after))
            .take(limit + 1)
            .cloned()
            .collect();
        let next_cursor = if keys.len() > limit {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage { keys, next_cursor })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        if changes.is_empty()
            || changes.len() > MAX_STATE_MUTATIONS
            || changes.iter().any(|change| {
                change
                    .value
                    .as_ref()
                    .is_some_and(|v| v.len() > MAX_ATOMIC_STATE_BYTES)
            })
        {
            return Err(Error::InvalidArgument("bad atomic batch"));
        }
        let mut values = self.values.lock().unwrap();
        for change in changes {
            let matches = match change.condition {
                StateCondition::Any => true,
                StateCondition::Missing => !values.contains_key(&change.key),
                StateCondition::Revision(expected) => values
                    .get(&change.key)
                    .is_some_and(|value| model::ChunkId::from_bytes(value) == expected),
            };
            if !matches {
                return Err(Error::Conflict("state revision changed".into()));
            }
        }
        for change in changes {
            if let Some(value) = &change.value {
                values.insert(change.key.clone(), value.clone());
            } else {
                values.remove(&change.key);
            }
        }
        if self.fail_after_apply.swap(false, Ordering::SeqCst) {
            return Err(Error::OutcomeUnknown(
                "injected lost durable apply reply".into(),
            ));
        }
        Ok(())
    }
}

fn configuration(store: Arc<MemoryStore>) -> Config {
    Config::with_state_store(store)
}
fn filesystem() -> Arc<MemoryFs> {
    let fs = Arc::new(MemoryFs::new());
    fs.create(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    fs
}

#[test]
fn native_planned_handoff_preserves_identity_locks_verifier_and_exactly_once_reply() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    fs.create(1, "victim", Kind::File, &Default::default(), None)
        .unwrap();
    let forbidden = root.path().join("must-not-be-created");
    let mut config = configuration(store.clone());
    config.state_directory = forbidden.clone();
    let old = Server::bind("127.0.0.1:0", fs.clone(), config.clone())
        .unwrap()
        .start()
        .unwrap();
    let mut a = Client::connect(old.local_addr());
    let root_handle = a.root();
    let aid = a.identity(b"persistent-a");
    let (file, open) = open_existing(&mut a, &root_handle, aid, "file", b"open-owner");
    let write = a.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Write {
            stateid: state_bytes(open),
            offset: 0,
            stable: 2,
            data: b"persistent".to_vec(),
        },
    ]);
    let ResOpData::WriteRes {
        writeverf: verifier,
        ..
    } = write.results[1].data
    else {
        panic!()
    };
    let locked = a.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Lock {
            locktype: LockType4::WriteLt,
            reclaim: false,
            offset: 0,
            length: 10,
            locker: Locker4::NewLockOwner {
                open_seqid: 2,
                open_stateid: open,
                lock_seqid: 0,
                lock_owner: LockOwner4 {
                    clientid: aid,
                    owner: b"lock-owner".to_vec(),
                },
            },
        },
    ]);
    assert_eq!(locked.status, 0);
    let ResOpData::Stateid(lock) = locked.results[1].data else {
        panic!()
    };
    let bid = a.identity(b"persistent-b");
    let mut remove = Vec::new();
    CompoundArgs {
        tag: "replay-after-handoff".into(),
        minorversion: 0,
        ops: vec![
            ArgOp::Putfh(root_handle.clone()),
            ArgOp::Remove {
                target: "victim".into(),
            },
        ],
    }
    .pack(&mut remove)
    .unwrap();
    let removed = a.raw(&remove, Some(700));
    let token = old.freeze(Duration::from_secs(2)).unwrap();
    assert!(old.is_paused());
    assert_eq!(old.freeze(Duration::from_secs(2)).unwrap(), token);
    assert_eq!(HandoffToken::decode(&token.encode()).unwrap(), token);
    let snapshot = old.export_handoff(&token).unwrap();
    assert!(snapshot.len() < MAX_STATE_BYTES);
    assert!(!forbidden.exists());
    assert_eq!(
        a.call(vec![
            ArgOp::Putfh(file.clone()),
            ArgOp::Read {
                stateid: state_bytes(open),
                offset: 0,
                count: 10
            }
        ])
        .status,
        wire::DELAY
    );
    drop(a);
    old.shutdown().unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 0);
    let new = Server::bind_handoff("127.0.0.1:0", fs.clone(), config.clone(), token.clone())
        .unwrap()
        .start()
        .unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 1);
    let mut a = Client::connect(new.local_addr());
    assert_eq!(a.root(), root_handle);
    let read = a.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Read {
            stateid: state_bytes(open),
            offset: 0,
            count: 10,
        },
        ArgOp::Commit {
            offset: 0,
            count: 0,
        },
    ]);
    assert_eq!(read.status, 0);
    assert!(matches!(&read.results[1].data,ResOpData::Read{data,..}if data==b"persistent"));
    assert!(matches!(read.results[2].data,ResOpData::CommitVerf(found)if found==verifier));
    let mut b = Client::connect(new.local_addr());
    let denied = b.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Lockt {
            locktype: LockType4::ReadLt,
            offset: 0,
            length: 1,
            owner: LockOwner4 {
                clientid: bid,
                owner: b"other-owner".to_vec(),
            },
        },
    ]);
    assert_eq!(denied.status, wire::DENIED);
    assert_eq!(
        b.call(vec![
            ArgOp::Putfh(root_handle.clone()),
            ArgOp::Create {
                objtype: CreateType4::Dir,
                objname: "victim".into(),
                createattrs: Fattr4::default()
            }
        ])
        .status,
        0
    );
    assert_eq!(a.raw(&remove, Some(700)), removed);
    assert!(fs.lookup(1, "victim").is_ok());
    assert!(Server::bind_handoff("127.0.0.1:0", fs.clone(), config, token).is_err());
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 1);
    assert_eq!(
        a.call(vec![
            ArgOp::Putfh(file.clone()),
            ArgOp::Locku {
                locktype: LockType4::WriteLt,
                seqid: 1,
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
                seqid: 3,
                stateid: state_bytes(open)
            }
        ])
        .status,
        0
    );
    drop(a);
    drop(b);
    new.shutdown().unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 0);
    assert!(!forbidden.exists());
}

#[test]
fn successor_cas_consumption_prevents_old_owner_from_resuming() {
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let config = configuration(store);
    let old = Server::bind("127.0.0.1:0", fs.clone(), config.clone())
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(old.local_addr());
    let root = client.root();
    let id = client.identity(b"same-process-control-test");
    let (_, state) = open_existing(&mut client, &root, id, "file", b"owner");
    let token = old.freeze(Duration::from_secs(2)).unwrap();
    let new = Server::bind_handoff("127.0.0.1:0", fs.clone(), config, token)
        .unwrap()
        .start()
        .unwrap();
    assert!(old.resume().is_err());
    assert!(old.is_paused());
    assert_eq!(client.call(vec![ArgOp::Putrootfh]).status, wire::DELAY);
    drop(client);
    old.shutdown().unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 1);
    let mut client = Client::connect(new.local_addr());
    let lookup = client.call(vec![
        ArgOp::Putrootfh,
        ArgOp::Lookup("file".into()),
        ArgOp::Read {
            stateid: state_bytes(state),
            offset: 0,
            count: 1,
        },
    ]);
    assert_eq!(lookup.status, 0);
    drop(client);
    new.shutdown().unwrap();
}

#[test]
fn crash_restart_is_not_planned_handoff_and_invalidates_old_stateids() {
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let config = configuration(store);
    let old = Server::bind("127.0.0.1:0", fs.clone(), config.clone())
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(old.local_addr());
    let root = client.root();
    let id = client.identity(b"crash-client");
    let (file, state) = open_existing(&mut client, &root, id, "file", b"owner");
    let old_verifier = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Commit {
            offset: 0,
            count: 0,
        },
    ]);
    let ResOpData::CommitVerf(old_verifier) = old_verifier.results[1].data else {
        panic!()
    };
    let stale_token = old.freeze(Duration::from_secs(2)).unwrap();
    drop(client);
    old.shutdown().unwrap();
    let new = Server::bind("127.0.0.1:0", fs.clone(), config.clone())
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(new.local_addr());
    assert_eq!(client.root(), root);
    let stale = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::Read {
            stateid: state_bytes(state),
            offset: 0,
            count: 1,
        },
    ]);
    assert_eq!(stale.status, wire::STALE_STATEID);
    let verifier = client.call(vec![
        ArgOp::Putfh(file),
        ArgOp::Commit {
            offset: 0,
            count: 0,
        },
    ]);
    let ResOpData::CommitVerf(verifier) = verifier.results[1].data else {
        panic!()
    };
    assert_ne!(verifier, old_verifier);
    assert!(Server::bind_handoff("127.0.0.1:0", fs, config, stale_token).is_err());
    drop(client);
    new.shutdown().unwrap();
}

#[test]
fn exported_snapshot_imports_to_empty_state_store_and_rejects_malformed_lengths() {
    let source = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let config = configuration(source);
    let old = Server::bind("127.0.0.1:0", fs.clone(), config)
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(old.local_addr());
    let root = client.root();
    let id = client.identity(b"exported");
    let (file, state) = open_existing(&mut client, &root, id, "file", b"owner");
    let token = old.freeze(Duration::from_secs(2)).unwrap();
    let snapshot = old.export_handoff(&token).unwrap();
    drop(client);
    old.shutdown().unwrap();
    let target = Arc::new(MemoryStore::default());
    let config = configuration(target.clone());
    let mut corrupted = snapshot.to_vec(); // Deliberately mutable corruption fixture; keep the loaded owner.
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(Server::import_handoff(&config, &token, &corrupted).is_err());
    assert!(target.values.lock().unwrap().is_empty());
    let mut d = wire::Decoder::new(&snapshot[..snapshot.len() - 32]);
    d.fixed(80).unwrap();
    d.opaque(128 + 2048 * 32 + 256).unwrap();
    d.fixed(36).unwrap();
    for _ in 0..2 {
        let n = d.u32().unwrap() as usize;
        d.fixed(n * 32).unwrap();
    }
    let count_offset = d.position();
    let mut malformed = snapshot.to_vec(); // Separate malformed-input fixture, not a load adapter.
    malformed[count_offset..count_offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    let at = malformed.len() - 32;
    let sum = blake3::hash(&malformed[..at]);
    malformed[at..].copy_from_slice(sum.as_bytes());
    let mut bad_token = token.clone();
    bad_token.digest = *blake3::hash(&malformed).as_bytes();
    assert!(Server::import_handoff(&config, &bad_token, &malformed).is_err());
    assert!(target.values.lock().unwrap().is_empty());
    let mut partial = snapshot[..100].to_vec();
    let sum = blake3::hash(&partial);
    partial.extend_from_slice(sum.as_bytes());
    let mut partial_token = token.clone();
    partial_token.digest = *blake3::hash(&partial).as_bytes();
    assert!(Server::import_handoff(&config, &partial_token, &partial).is_err());
    assert!(target.values.lock().unwrap().is_empty());
    Server::import_handoff(&config, &token, &snapshot).unwrap();
    Server::import_handoff(&config, &token, &snapshot).unwrap();
    let mut incompatible = config.clone();
    incompatible.read_only = true;
    assert!(Server::bind_handoff("127.0.0.1:0", fs.clone(), incompatible, token.clone()).is_err());
    let new = Server::bind_handoff("127.0.0.1:0", fs, config, token)
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(new.local_addr());
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putfh(file),
                ArgOp::Read {
                    stateid: state_bytes(state),
                    offset: 0,
                    count: 1
                }
            ])
            .status,
        0
    );
    drop(client);
    new.shutdown().unwrap();
}

#[test]
fn freeze_reply_loss_is_resolved_idempotently_and_cancel_can_resume_same_owner() {
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let config = configuration(store.clone());
    let server = Server::bind("127.0.0.1:0", fs, config)
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(server.local_addr());
    client.identity(b"client");
    store.fail_after_apply.store(true, Ordering::SeqCst);
    assert!(server.freeze(Duration::from_secs(2)).is_err());
    assert!(server.is_paused());
    assert_eq!(client.call(vec![ArgOp::Putrootfh]).status, wire::DELAY);
    let token = server.freeze(Duration::from_secs(2)).unwrap();
    assert_eq!(server.freeze(Duration::from_secs(2)).unwrap(), token);
    server.resume().unwrap();
    assert!(!server.is_paused());
    assert_eq!(client.call(vec![ArgOp::Putrootfh]).status, 0);
    drop(client);
    server.shutdown().unwrap();
}

#[test]
fn freeze_waits_for_current_compound_and_timeout_keeps_admission_paused() {
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let server = Server::bind("127.0.0.1:0", fs.clone(), configuration(store))
        .unwrap()
        .start()
        .unwrap();
    let gate = Arc::new(WriteGate::default());
    *fs.write_gate.lock().unwrap() = Some(gate.clone());
    let address = server.local_addr();
    let worker = std::thread::spawn(move || {
        let mut client = Client::connect(address);
        let root = client.root();
        let id = client.identity(b"in-flight");
        let (file, state) = open_existing(&mut client, &root, id, "file", b"owner");
        client.call(vec![
            ArgOp::Putfh(file),
            ArgOp::Write {
                stateid: state_bytes(state),
                offset: 0,
                stable: 2,
                data: b"drained".to_vec(),
            },
        ])
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !gate.entered.load(Ordering::Acquire) {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        server.freeze(Duration::from_millis(10)).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(server.is_paused());
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    assert_eq!(worker.join().unwrap().status, 0);
    let token = server.freeze(Duration::from_secs(2)).unwrap();
    assert!(!server.export_handoff(&token).unwrap().is_empty());
    server.resume().unwrap();
    let mut client = Client::connect(server.local_addr());
    assert_eq!(
        client
            .call(vec![
                ArgOp::Putrootfh,
                ArgOp::Lookup("file".into()),
                ArgOp::Read {
                    stateid: [0; 16],
                    offset: 0,
                    count: 7
                }
            ])
            .status,
        0
    );
    drop(client);
    server.shutdown().unwrap();
}

#[test]
fn paused_freeze_waiter_is_notified_by_the_last_live_compound() {
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let server = Arc::new(
        Server::bind("127.0.0.1:0", fs.clone(), configuration(store))
            .unwrap()
            .start()
            .unwrap(),
    );
    let gate = Arc::new(WriteGate::default());
    struct Release(Arc<WriteGate>);
    impl Drop for Release {
        fn drop(&mut self) {
            *self.0.released.lock().unwrap() = true;
            self.0.changed.notify_all();
        }
    }
    let _release_on_failure = Release(gate.clone());
    *fs.write_gate.lock().unwrap() = Some(gate.clone());
    let address = server.local_addr();
    let writer = std::thread::spawn(move || {
        let mut client = Client::connect(address);
        let root = client.root();
        let id = client.identity(b"notify-in-flight");
        let (file, state) = open_existing(&mut client, &root, id, "file", b"owner");
        client.call(vec![
            ArgOp::Putfh(file),
            ArgOp::Write {
                stateid: state_bytes(state),
                offset: 0,
                stable: 2,
                data: b"drained".to_vec(),
            },
        ])
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !gate.entered.load(Ordering::Acquire) {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    let freezing = server.clone();
    let (done, result) = std::sync::mpsc::channel();
    let freezer =
        std::thread::spawn(move || done.send(freezing.freeze(Duration::from_secs(3))).unwrap());
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while !server.is_paused() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    // is_paused took the admission mutex only after freeze atomically began waiting.
    assert!(matches!(
        result.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    result
        .recv_timeout(Duration::from_secs(1))
        .expect("last compound must wake freeze before its3s timeout")
        .unwrap();
    assert_eq!(writer.join().unwrap().status, 0);
    freezer.join().unwrap();
    let server = match Arc::try_unwrap(server) {
        Ok(server) => server,
        Err(_) => panic!("freezer retained server"),
    };
    server.resume().unwrap();
    server.shutdown().unwrap();
    assert!(
        fs.nodes
            .lock()
            .unwrap()
            .values()
            .all(|node| node.opens == 0)
    );
}

#[test]
fn failed_open_reference_restore_is_rolled_back_and_token_can_retry() {
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let config = configuration(store);
    let old = Server::bind("127.0.0.1:0", fs.clone(), config.clone())
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(old.local_addr());
    let root = client.root();
    let id = client.identity(b"references");
    open_existing(&mut client, &root, id, "file", b"owner-one");
    open_existing(&mut client, &root, id, "file", b"owner-two");
    let token = old.freeze(Duration::from_secs(2)).unwrap();
    drop(client);
    old.shutdown().unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 0);
    fs.fail_open_at
        .store(fs.open_calls.load(Ordering::SeqCst) + 2, Ordering::SeqCst);
    assert!(
        Server::bind_handoff("127.0.0.1:0", fs.clone(), config.clone(), token.clone()).is_err()
    );
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 0);
    fs.fail_open_at.store(0, Ordering::SeqCst);
    let new = Server::bind_handoff("127.0.0.1:0", fs.clone(), config, token)
        .unwrap()
        .start()
        .unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 2);
    new.shutdown().unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 0);
}

#[test]
fn planned_restore_does_not_extend_an_expired_client_lease() {
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let mut config = configuration(store);
    config.lease = Duration::from_secs(1);
    let old = Server::bind("127.0.0.1:0", fs.clone(), config.clone())
        .unwrap()
        .start()
        .unwrap();
    let mut client = Client::connect(old.local_addr());
    let root = client.root();
    let id = client.identity(b"expires-during-transfer");
    let (file, state) = open_existing(&mut client, &root, id, "file", b"owner");
    let token = old.freeze(Duration::from_secs(2)).unwrap();
    drop(client);
    old.shutdown().unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let new = Server::bind_handoff("127.0.0.1:0", fs.clone(), config, token)
        .unwrap()
        .start()
        .unwrap();
    assert_eq!(fs.nodes.lock().unwrap()[&2].opens, 0);
    let mut client = Client::connect(new.local_addr());
    assert_eq!(
        client.call(vec![ArgOp::Renew { clientid: id }]).status,
        wire::EXPIRED
    );
    assert_ne!(
        client
            .call(vec![
                ArgOp::Putfh(file),
                ArgOp::Read {
                    stateid: state_bytes(state),
                    offset: 0,
                    count: 1
                }
            ])
            .status,
        0
    );
    drop(client);
    new.shutdown().unwrap();
}

#[test]
fn repeated_freeze_refuses_corrupt_snapshot_instead_of_reissuing_a_different_token() {
    let store = Arc::new(MemoryStore::default());
    let fs = filesystem();
    let server = Server::bind("127.0.0.1:0", fs, configuration(store.clone()))
        .unwrap()
        .start()
        .unwrap();
    let token = server.freeze(Duration::from_secs(2)).unwrap();
    {
        let mut values = store.values.lock().unwrap();
        let key = values
            .keys()
            .find(|key| key.contains("/handoff/"))
            .unwrap()
            .clone();
        *values.get_mut(&key).unwrap().last_mut().unwrap() ^= 1;
    }
    assert!(server.freeze(Duration::from_secs(2)).is_err());
    assert!(server.is_paused());
    assert!(server.export_handoff(&token).is_err());
    server.resume().unwrap();
    assert!(!server.is_paused());
    server.shutdown().unwrap();
}
