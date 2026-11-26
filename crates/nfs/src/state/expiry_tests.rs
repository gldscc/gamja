use super::*;
use crate::filesystem::{Attributes, DirectoryPage, Kind, SetAttributes};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Default)]
struct Backend {
    close_attempts: AtomicUsize,
    fail_close: AtomicBool,
    writes: AtomicUsize,
}
fn unused<T>() -> Result<T> {
    Err(NfsError(STALE))
}
impl FileSystem for Backend {
    fn export_id(&self) -> [u8; 16] {
        [7; 16]
    }
    fn root(&self) -> u64 {
        1
    }
    fn getattr(&self, inode: u64) -> Result<Attributes> {
        if inode != 1 {
            return unused();
        }
        Ok(Attributes {
            inode,
            generation: 1,
            kind: Kind::File,
            size: 65536,
            mode: 0o666,
            uid: 501,
            gid: 501,
            nlink: 1,
            change: 1,
            atime: Default::default(),
            mtime: Default::default(),
            ctime: Default::default(),
            exclusive_verifier: None,
        })
    }
    fn lookup(&self, _: u64, _: &str) -> Result<u64> {
        unused()
    }
    fn parent(&self, _: u64) -> Result<u64> {
        unused()
    }
    fn readdir(&self, _: u64, _: u64, _: usize) -> Result<DirectoryPage> {
        unused()
    }
    fn create(
        &self,
        _: u64,
        _: &str,
        _: Kind,
        _: &SetAttributes,
        _: Option<[u8; 8]>,
    ) -> Result<u64> {
        unused()
    }
    fn remove(&self, _: u64, _: &str) -> Result<()> {
        unused()
    }
    fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> Result<()> {
        unused()
    }
    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize> {
        unused()
    }
    fn write(&self, _: u64, _: u64, bytes: &[u8]) -> Result<usize> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(bytes.len())
    }
    fn setattr(&self, _: u64, _: &SetAttributes) -> Result<()> {
        unused()
    }
    fn commit(&self, _: u64, _: u64, _: u32) -> Result<()> {
        unused()
    }
    fn readlink(&self, _: u64) -> Result<String> {
        unused()
    }
    fn link(&self, _: u64, _: u64, _: &str) -> Result<()> {
        unused()
    }
    fn open(&self, _: u64) -> Result<()> {
        Ok(())
    }
    fn close(&self, _: u64) -> Result<()> {
        self.close_attempts.fetch_add(1, Ordering::Relaxed);
        if self.fail_close.load(Ordering::Acquire) {
            return Err(NfsError(IO));
        }
        Ok(())
    }
}

fn state(path: &Path) -> State {
    State::load(path, [7; 16], 8, 16, Duration::from_secs(60)).unwrap()
}
fn client(state: &mut State, fs: &Backend) -> u64 {
    let (id, verifier) = state.set_client(b"client", [1; 8], 501).unwrap();
    state.confirm(id, verifier, 501, fs).unwrap();
    id
}
fn key(client: u64, kind: u8) -> OwnerKey {
    OwnerKey {
        kind,
        client,
        uid: 501,
        name: vec![kind + 1],
    }
}

#[test]
fn expiry_scan_amortization_grace_deadline_and_handoff_hint_invalidation() {
    use crate::{rpc::Principal, server::Config};

    // Scheduled WRITE compounds amortize expiry scans to 1 instead of per-RPC.
    let mut scans = Vec::new();
    for scheduled in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let fs = Backend::default();
        let mut state = state(dir.path());
        let id = client(&mut state, &fs);
        let owner = key(id, 0);
        state.owners.insert(owner.clone(), Owner::default());
        state.opens.insert(
            10,
            Open {
                inode: 1,
                generation: 1,
                owner,
                access: 3,
                deny: 0,
                sequence: 1,
                confirmed: true,
            },
        );
        let principal = Principal {
            uid: 501,
            gid: 501,
            groups: Vec::new(),
        };
        let mut config = Config::new(dir.path());
        config.lease = state.lease;
        let mut handle = Encoder::default();
        handle.u64(1);
        handle.u64(1);
        let mut signed = fs.export_id().to_vec();
        signed.extend_from_slice(&handle.bytes);
        handle.fixed(&blake3::keyed_hash(&state.secret, &signed).as_bytes()[..16]);
        let mut request = Encoder::default();
        request.opaque(b"expiry-test");
        request.u32(0);
        request.u32(3);
        request.u32(22);
        request.opaque(&handle.bytes);
        request.u32(38);
        state.stateid(10, 1).encode(&mut request);
        request.u64(0);
        request.u32(2);
        request.opaque(&[7; 4096]);
        request.u32(9);
        request.bitmap(0);
        for _ in 0..64 {
            if !scheduled {
                state.expire(&fs).unwrap();
            }
            let reply =
                crate::server::test_compound(&request.bytes, &principal, &mut state, &fs, &config);
            assert_eq!(u32::from_be_bytes(reply[..4].try_into().unwrap()), OK);
        }
        assert_eq!(fs.writes.load(Ordering::Relaxed), 64);
        scans.push(state.expiry_scans);
    }
    assert_eq!(scans, [64, 1]);

    // Hot client renewals skip scans without extending authoritative timestamps,
    // and freeze/cancel/restore discard only the advisory hint.
    let dir = tempfile::tempdir().unwrap();
    let fs = Backend::default();
    let mut state = state(dir.path());
    let id = client(&mut state, &fs);
    state.expire_if_due(&fs).unwrap();
    let first_hint = state.next_expiry.unwrap();
    let first_touched = state.clients[&id].touched;
    for _ in 0..64 {
        state.renew(id, 501).unwrap();
        state.expire_if_due(&fs).unwrap();
    }
    assert_eq!(state.expiry_scans, 1);
    assert_eq!(state.next_expiry, Some(first_hint));
    assert!(state.clients[&id].touched >= first_touched);
    assert!(!state.expiry_due(first_hint - Duration::from_nanos(1)));
    assert!(state.expiry_due(first_hint));
    let renewed = state.clients[&id].touched;
    state.next_expiry = Some(Instant::now());
    state.expire_if_due(&fs).unwrap();
    assert_eq!(state.clients[&id].touched, renewed);
    assert_eq!(state.next_expiry, renewed.checked_add(state.lease));

    let mut config = Config::new(dir.path());
    config.lease = state.lease;
    config.max_clients = state.max_clients;
    config.max_states = state.max_states;
    let token = state
        .freeze_snapshot(
            &crate::replay_log::ReplayLog::new(config.max_replay_bytes),
            &config,
        )
        .unwrap();
    assert!(state.next_expiry.is_none());
    assert_eq!(state.ensure_serving(), Err(NfsError(DELAY)));
    state.cancel_handoff().unwrap();
    assert!(state.next_expiry.is_none());
    assert_eq!(state.clients[&id].touched, renewed);
    let second = state
        .freeze_snapshot(
            &crate::replay_log::ReplayLog::new(config.max_replay_bytes),
            &config,
        )
        .unwrap();
    assert_ne!(token, second);
    drop(state);
    let (mut restored, _) = State::restore(
        persistence::Persistence::files(dir.path()).unwrap(),
        &fs,
        &config,
        &second,
    )
    .unwrap();
    assert!(restored.next_expiry.is_none());
    restored.expire_if_due(&fs).unwrap();
    assert_eq!(restored.expiry_scans, 1);
    assert!(restored.clients.contains_key(&id));
    restored.lease = Duration::MAX;
    restored.expire(&fs).unwrap();
    assert!(restored.next_expiry.is_none());
    restored.lease = Duration::from_secs(60);

    // Grace deadline is scheduled and failed close leaves the expiry gate due for retry.
    restored.recovery.insert([9; 32]);
    restored.grace_until = Instant::now() + Duration::from_secs(10);
    restored.expire_if_due(&fs).unwrap();
    assert_eq!(restored.next_expiry, Some(restored.grace_until));
    assert!(!restored.expiry_due(restored.grace_until - Duration::from_nanos(1)));
    assert!(restored.expiry_due(restored.grace_until));
    restored.grace_until = Instant::now() - Duration::from_secs(1);
    restored.next_expiry = Some(restored.grace_until);
    restored.expire_if_due(&fs).unwrap();
    assert!(restored.recovery.is_empty());

    restored.opens.insert(
        10,
        Open {
            inode: 99,
            generation: 1,
            owner: key(id, 0),
            access: 3,
            deny: 0,
            sequence: 1,
            confirmed: true,
        },
    );
    restored.clients.get_mut(&id).unwrap().touched =
        Instant::now() - restored.lease - Duration::from_secs(1);
    restored.next_expiry = restored.clients[&id].touched.checked_add(restored.lease);
    fs.fail_close.store(true, Ordering::Release);
    assert_eq!(restored.expire_if_due(&fs), Err(NfsError(IO)));
    assert!(restored.next_expiry.is_none());
    fs.fail_close.store(false, Ordering::Release);
    let before = restored.expiry_scans;
    restored.expire_if_due(&fs).unwrap();
    assert_eq!(restored.expiry_scans, before + 1);
    assert!(!restored.clients.contains_key(&id));
    assert_eq!(fs.close_attempts.load(Ordering::Relaxed), 1);
}

#[test]
fn write_pins_protect_active_clients_and_sequenced_close_keeps_replay() {
    // Sequenced close invalidates expiry gate, reaps inactive lock owner, and preserves close replay.
    let dir = tempfile::tempdir().unwrap();
    let fs = Backend::default();
    let mut state = state(dir.path());
    let id = client(&mut state, &fs);
    let open_owner = key(id, 0);
    let lock_owner = key(id, 1);
    let old = Instant::now() - state.lease - Duration::from_secs(1);
    for owner in [&open_owner, &lock_owner] {
        state.owners.insert(
            owner.clone(),
            Owner {
                touched: old,
                ..Owner::default()
            },
        );
    }
    state.opens.insert(
        10,
        Open {
            inode: 99,
            generation: 1,
            owner: open_owner.clone(),
            access: 3,
            deny: 0,
            sequence: 1,
            confirmed: true,
        },
    );
    state.locks.insert(
        20,
        Lock {
            inode: 99,
            owner: lock_owner.clone(),
            open_token: 10,
            sequence: 1,
            ranges: Vec::new(),
        },
    );
    state.expire_if_due(&fs).unwrap();
    assert!(state.next_expiry.unwrap() > Instant::now());
    for _ in 0..32 {
        state.client(id).unwrap();
        state.expire_if_due(&fs).unwrap();
    }
    assert_eq!(state.expiry_scans, 1);
    let digest = [3; 32];
    state.sequence(&open_owner, 1, digest).unwrap();
    assert!(state.next_expiry.is_none());
    fs.close(99).unwrap();
    state.opens.remove(&10);
    state.locks.retain(|_, lock| lock.open_token != 10);
    state.cache(
        &open_owner,
        Cached {
            sequence: 1,
            digest,
            status: OK,
            payload: b"close reply".to_vec(),
            current: None,
            token: Some(10),
        },
    );
    state.expire_if_due(&fs).unwrap();
    assert_eq!(state.expiry_scans, 2);
    assert!(!state.owners.contains_key(&lock_owner));
    assert_eq!(state.owner_for_token(10).unwrap(), open_owner);
    assert_eq!(
        state
            .sequence(&open_owner, 1, digest)
            .unwrap()
            .unwrap()
            .payload,
        b"close reply"
    );

    // Write pins protect only active writers, block freeze with DELAY, and restore deadlines on unpin.
    let dir = tempfile::tempdir().unwrap();
    let fs = Backend::default();
    let mut state = self::state(dir.path());
    let writer = client(&mut state, &fs);
    let (other, confirm) = state.set_client(b"other", [2; 8], 501).unwrap();
    state.confirm(other, confirm, 501, &fs).unwrap();
    let mut writer_token = 0;
    for id in [writer, other] {
        let token = state.token().unwrap();
        if id == writer {
            writer_token = token;
        }
        fs.open(1).unwrap();
        state.opens.insert(
            token,
            Open {
                inode: 1,
                generation: 1,
                owner: key(id, 0),
                access: 3,
                deny: 0,
                sequence: 0,
                confirmed: true,
            },
        );
    }
    state.expire_if_due(&fs).unwrap();
    let sid = state.stateid(writer_token, 0);
    let first = state.pin_write_clients(std::iter::once(sid)).unwrap();
    let second = state.pin_write_clients(std::iter::once(sid)).unwrap();
    assert_eq!(state.io_pin_count(), 2);
    state.unpin_write_clients(first, false);
    assert_eq!(state.io_pin_count(), 1);
    let expired = Instant::now() - state.lease - Duration::from_secs(1);
    state.clients.get_mut(&writer).unwrap().touched = expired;
    state.clients.get_mut(&other).unwrap().touched = expired;
    state.expire(&fs).unwrap();
    assert!(state.clients.contains_key(&writer));
    assert!(!state.clients.contains_key(&other));
    assert!(state.opens.contains_key(&writer_token));
    assert_eq!(fs.close_attempts.load(Ordering::Relaxed), 1);

    let scans = state.expiry_scans;
    state.renew(writer, 501).unwrap();
    let renewed = state.clients[&writer].touched;
    state.unpin_write_clients(second, false);
    assert_eq!(state.io_pin_count(), 0);
    assert_eq!(state.expiry_scans, scans);
    assert!(state.next_expiry.unwrap() <= renewed + state.lease);
    state.expire_if_due(&fs).unwrap();
    assert_eq!(state.expiry_scans, scans);

    let pins = state.pin_write_clients(std::iter::once(sid)).unwrap();
    state.clients.get_mut(&writer).unwrap().touched = expired;
    state.expire(&fs).unwrap();
    let config = crate::server::Config::new(dir.path());
    assert_eq!(
        state
            .freeze_snapshot(
                &crate::replay_log::ReplayLog::new(config.max_replay_bytes),
                &config
            )
            .unwrap_err(),
        NfsError(DELAY)
    );
    state.unpin_write_clients(pins, false);
    assert!(state.expiry_due(Instant::now()));
    state.expire_if_due(&fs).unwrap();
    assert!(!state.clients.contains_key(&writer));
    assert_eq!(fs.close_attempts.load(Ordering::Relaxed), 2);
    assert!(
        state
            .pin_write_clients(std::iter::once(StateId {
                sequence: 0,
                other: [0; 12]
            }))
            .is_none()
    );
}

#[test]
fn io_clients_refcounted_pins_scale_beyond_four_concurrent_clients_and_preserve_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let fs = Backend::default();
    let mut state = State::load(dir.path(), [7; 16], 16, 32, Duration::from_secs(60)).unwrap();

    // Register 8 confirmed clients (more than old WRITE_PIN_SLOTS = 4) and open a handle for each.
    let mut sids = Vec::new();
    let mut client_ids = Vec::new();
    for i in 0..8u8 {
        let name = format!("writer-{i}");
        let (cid, confirm) = state.set_client(name.as_bytes(), [i + 1; 8], 501).unwrap();
        state.confirm(cid, confirm, 501, &fs).unwrap();
        let token = state.token().unwrap();
        fs.open(1).unwrap();
        state.opens.insert(
            token,
            Open {
                inode: 1,
                generation: 1,
                owner: key(cid, i),
                access: 3,
                deny: 0,
                sequence: 0,
                confirmed: true,
            },
        );
        sids.push(state.stateid(token, 0));
        client_ids.push(cid);
    }

    // Pin all 8 clients in separate operations + one combined multi-client batch (>4 unique).
    let single_pins: Vec<_> = sids
        .iter()
        .map(|&sid| state.pin_write_clients(std::iter::once(sid)).unwrap())
        .collect();
    // Duplicate StateIds in one call only increment each unique client's refcount once.
    let batch_pin = state
        .pin_write_clients(sids.iter().chain(sids.iter()).copied())
        .unwrap();
    assert_eq!(state.io_pin_count(), 16);

    // Failed pin midway (valid sid followed by anonymous sid) must leave refcounts unchanged.
    assert!(
        state
            .pin_write_clients(
                [
                    sids[0],
                    StateId {
                        sequence: 0,
                        other: [0; 12]
                    }
                ]
                .into_iter()
            )
            .is_none()
    );
    assert_eq!(state.io_pin_count(), 16);

    // Expire all clients' leases; none should be reaped while pinned.
    let expired = Instant::now() - state.lease - Duration::from_secs(1);
    for &cid in &client_ids {
        state.clients.get_mut(&cid).unwrap().touched = expired;
    }
    state.expire(&fs).unwrap();
    assert_eq!(state.clients.len(), 8);

    // Unpin single_pins; batch_pin still keeps all 8 protected with refcount == 1 each.
    for pin in single_pins {
        state.unpin_write_clients(pin, false);
    }
    assert_eq!(state.io_pin_count(), 8);
    state.expire(&fs).unwrap();
    assert_eq!(state.clients.len(), 8);

    // Unpinning the last reference restores next_expiry and lets expire_if_due reap all 8.
    state.unpin_write_clients(batch_pin, false);
    assert_eq!(state.io_pin_count(), 0);
    assert!(state.expiry_due(Instant::now()));
    state.expire_if_due(&fs).unwrap();
    assert!(state.clients.is_empty());
    assert_eq!(fs.close_attempts.load(Ordering::Relaxed), 8);
}
