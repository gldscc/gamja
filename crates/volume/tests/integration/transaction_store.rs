use std::{
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use volume::{
    Error, Limits, PAGE_BYTES, Store,
    device::{FaultAction, FaultInjection, Group},
};

const CAPACITY: u64 = 32 * 1024 * 1024;

fn create(path: &Path, limits: Limits) -> Store {
    Store::new(Group::create_image(path, CAPACITY).unwrap(), limits).unwrap()
}

fn bytes(store: &Store, key: &[u8]) -> Option<Vec<u8>> {
    store.get(key).unwrap().map(|value| value.to_vec())
}

#[test]
fn commits_isolation_aborts_payload_scans_and_prefix_delta() {
    // 1. Atomic root commit, non-blocking snapshot admission, payload boundary, abort reuse, and panic rollback.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let store = create(&path, Limits::default());
    store
        .transaction(|tx| {
            tx.put(b"key", b"old")?;
            tx.put(b"other", b"before")
        })
        .unwrap();
    let old = store.snapshot().unwrap();
    let generation = old.generation();
    let mut tx = store.begin_write().unwrap();
    let payload_addr = tx.append_bytes(b"raw payload").unwrap();
    let mut pending = [0u8; 11];
    tx.read_bytes(payload_addr, &mut pending).unwrap();
    assert_eq!(&pending, b"raw payload");
    assert!(old.read_bytes(payload_addr, &mut pending).is_err());
    tx.put(b"key", b"new").unwrap();
    tx.put(b"other", b"after").unwrap();
    tx.put(b"location", &payload_addr.encode()).unwrap();
    assert_eq!(old.get(b"key").unwrap().unwrap().as_slice(), b"old");
    assert_eq!(tx.get(b"key").unwrap().unwrap().as_slice(), b"new");

    let (send, receive) = mpsc::channel();
    let reader = store.clone();
    let worker = thread::spawn(move || send.send(reader.snapshot()).unwrap());
    let read_during_write = receive.recv_timeout(Duration::from_secs(2));
    assert_eq!(tx.commit().unwrap(), generation + 1);
    worker.join().unwrap();
    let during = read_during_write
        .expect("snapshot blocked on writer")
        .unwrap();
    assert_eq!(during.generation(), generation);
    assert_eq!(during.get(b"key").unwrap().unwrap().as_slice(), b"old");
    assert_eq!(bytes(&store, b"key").unwrap(), b"new");
    let checkpoint = store.checkpoint().unwrap();
    assert_eq!(store.snapshot().unwrap().generation(), checkpoint);

    // Aborted tails are reused without poisoning cache; closure errors & panics roll back cleanly.
    let root = store.root().unwrap();
    let gen_before = store.generation().unwrap();
    let abandoned = {
        let mut tx = store.begin_write().unwrap();
        tx.put(b"unstable", b"wrong").unwrap();
        assert_eq!(tx.get(b"unstable").unwrap().unwrap().as_slice(), b"wrong");
        tx.root()
    };
    assert_eq!(
        (store.root().unwrap(), store.generation().unwrap()),
        (root, gen_before)
    );
    assert_eq!(bytes(&store, b"unstable"), None);
    let reused = store
        .transaction(|tx| {
            tx.put(b"unstable", b"right")?;
            Ok(tx.root())
        })
        .unwrap();
    assert_eq!(abandoned, reused);
    assert_eq!(bytes(&store, b"unstable").unwrap(), b"right");
    assert!(matches!(
        store.transaction::<()>(|tx| {
            tx.put(b"no", b"publish")?;
            Err(Error::InvalidArgument("injected abort"))
        }),
        Err(Error::InvalidArgument(_))
    ));
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = store.transaction::<()>(|tx| {
            tx.put(b"no", b"unacked")?;
            panic!("injected callback panic")
        });
    }));
    assert!(panic.is_err());
    assert!(!store.is_fenced());
    assert_eq!(bytes(&store, b"no"), None);
    drop((old, during, store));

    // Reopen retains committed payload + metadata together.
    let reopened = Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap();
    assert_eq!(
        volume::Address::decode(&reopened.get(b"location").unwrap().unwrap()).unwrap(),
        payload_addr
    );
    let mut output = [0u8; 11];
    reopened.read_bytes(payload_addr, &mut output).unwrap();
    assert_eq!(&output, b"raw payload");

    // 2. Pinned prefix delta + forward/reverse paged scans and budgeted export.
    let delta_store = create(&dir.path().join("delta"), Limits::default());
    delta_store
        .transaction(|tx| {
            tx.put(b"block", b"old header")?;
            tx.put(b"block/a", &[42; PAGE_BYTES])?;
            tx.put(b"block/b", &[7; PAGE_BYTES])?;
            tx.put(b"block/c", &[8; PAGE_BYTES])?;
            tx.put(b"other", &[9; PAGE_BYTES])
        })
        .unwrap();
    let baseline = delta_store.snapshot().unwrap();
    delta_store
        .transaction(|tx| {
            tx.put(b"block", b"new header")?;
            tx.put(b"block/b", &[11; PAGE_BYTES])?;
            tx.delete(b"block/c")?;
            tx.put(b"block/d", &[12; PAGE_BYTES])?;
            tx.delete(b"other")
        })
        .unwrap();
    let next = delta_store.snapshot().unwrap();
    let mut changed = Vec::new();
    next.visit_prefix_changes(&baseline, b"block", |key, value| {
        changed.push((key.to_vec(), value.map(<[u8]>::to_vec)));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        changed,
        [
            (b"block/b".to_vec(), Some(vec![11; PAGE_BYTES])),
            (b"block/c".to_vec(), None),
            (b"block/d".to_vec(), Some(vec![12; PAGE_BYTES])),
        ]
    );
    assert!(
        baseline
            .visit_prefix_changes(&next, b"block", |_, _| Ok(()))
            .is_err()
    );
    let foreign = create(&dir.path().join("foreign"), Limits::default());
    assert!(
        next.visit_prefix_changes(&foreign.snapshot().unwrap(), b"block", |_, _| Ok(()))
            .is_err()
    );

    let scan_store = create(&dir.path().join("scan"), Limits::default());
    scan_store
        .transaction(|tx| {
            for index in 0..150u16 {
                let value = [index as u8; 1000];
                let length = if index % 2 == 0 { 16 } else { value.len() };
                tx.put(&index.to_be_bytes(), &value[..length])?;
            }
            Ok(())
        })
        .unwrap();
    let available = scan_store.limits().memory_bytes - scan_store.budget_stats().used_bytes;
    let _pressure = scan_store.reserve_memory(available - 800 * 1024).unwrap();
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = scan_store.scan(cursor.as_deref(), 7).unwrap();
        assert!(page.entries.len() <= 7);
        seen.extend(
            page.entries
                .iter()
                .map(|(k, _)| u16::from_be_bytes(k.as_slice().try_into().unwrap())),
        );
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, (0..150).collect::<Vec<_>>());
    let rev = scan_store
        .scan_reverse(Some(&80u16.to_be_bytes()), 5)
        .unwrap();
    assert_eq!(
        rev.entries
            .iter()
            .map(|(k, _)| u16::from_be_bytes(k.as_slice().try_into().unwrap()))
            .collect::<Vec<_>>(),
        vec![79, 78, 77, 76, 75]
    );
    drop(rev);
    let snapshot = scan_store.snapshot().unwrap();
    let before_cursor = scan_store.budget_stats().used_bytes;
    let mut export = snapshot.export(None).unwrap();
    assert!(scan_store.budget_stats().used_bytes - before_cursor <= 512 * 1024);
    let mut count = 0;
    while let Some(row) = export.next_row().unwrap() {
        assert_eq!(row.key(), &(count as u16).to_be_bytes());
        let length = if count % 2 == 0 { 16 } else { 1000 };
        assert_eq!(row.value(), &[count as u8; 1000][..length]);
        count += 1;
    }
    assert_eq!(count, 150);
    assert!(scan_store.scan(None, 0).is_err());
    assert!(scan_store.scan(None, 129).is_err());
}

#[test]
fn memory_budget_batch_limits_and_retained_views_are_enforced() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Bounded scratch headroom for large and small point lookups + global reservation accounting.
    {
        let limits = Limits {
            cache_bytes: 0,
            ..Limits::default()
        };
        let store = create(&dir.path().join("point"), limits.clone());
        let key = vec![0x31; volume::tree::MAX_KEY_BYTES];
        let value = vec![0x42; volume::tree::MAX_VALUE_BYTES];
        store
            .transaction(|tx| {
                tx.put(&key, &value)?;
                tx.put(b"small", b"value")?;
                tx.put(b"large", &vec![7; 65536])
            })
            .unwrap();
        let used = store.budget_stats().used_bytes;
        let held = store
            .reserve_memory(limits.memory_bytes - used - (256 << 10))
            .unwrap();
        assert_eq!(store.get(&key).unwrap().unwrap().as_ref(), value);
        let mut missing = key.clone();
        missing[0] += 1;
        assert!(store.get(&missing).unwrap().is_none());
        drop(held);

        let held = store
            .reserve_memory(limits.memory_bytes - store.budget_stats().used_bytes - (80 << 10))
            .unwrap();
        assert_eq!(store.get(b"small").unwrap().unwrap().as_ref(), b"value");
        assert!(matches!(
            store.get(b"large"),
            Err(Error::ResourceExhausted(_))
        ));
        drop(held);
        assert_eq!(store.get(b"large").unwrap().unwrap().len(), 65536);

        let baseline = store.budget_stats().used_bytes;
        let mut work = store.reserve_memory(1024 * 1024).unwrap();
        let retained_key = store.retain_bytes(b"range-bound").unwrap();
        assert!(store.budget_stats().used_bytes >= baseline + 1024 * 1024 + retained_key.len());
        work.resize(32).unwrap();
        drop((work, retained_key));
        let snap = store.snapshot().unwrap();
        let snap_key = snap.retain_bytes(b"snapshot cursor").unwrap();
        assert_eq!(snap_key.as_slice(), b"snapshot cursor");
        drop((snap_key, snap));
        let tx = store.begin_write().unwrap();
        let tx_key = tx.retain_bytes(b"writer key").unwrap();
        assert_eq!(tx_key.as_slice(), b"writer key");
        drop((tx_key, tx));
        assert_eq!(store.budget_stats().used_bytes, baseline);
    }

    // 2. Failed batch limits poison the transaction; write byte bounds reject overflow pages.
    {
        let store = create(
            &dir.path().join("ops"),
            Limits {
                max_write_operations: 1,
                ..Default::default()
            },
        );
        let mut tx = store.begin_write().unwrap();
        tx.put(b"one", b"value").unwrap();
        assert!(matches!(
            tx.put(b"two", b"value"),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(tx.commit(), Err(Error::Conflict(_))));
        assert_eq!(bytes(&store, b"one"), None);

        let store = create(
            &dir.path().join("pages"),
            Limits {
                max_write_bytes: PAGE_BYTES,
                ..Default::default()
            },
        );
        let mut tx = store.begin_write().unwrap();
        tx.put(b"one", b"a").unwrap();
        tx.put(b"two", b"b").unwrap();
        tx.commit().unwrap();
        let mut tx = store.begin_write().unwrap();
        tx.put(b"three", &vec![7; 3500]).unwrap();
        assert!(matches!(tx.commit(), Err(Error::ResourceExhausted(_))));
        assert!(!store.is_fenced());
    }

    // 3. Retained results are charged until drop and read view count is bounded.
    let limits = Limits {
        memory_bytes: 3 * 1024 * 1024,
        cache_bytes: 0,
        max_result_bytes: 1024 * 1024,
        max_read_views: 2,
        ..Default::default()
    };
    let store = create(&dir.path().join("views"), limits.clone());
    store
        .transaction(|tx| tx.put(b"large", &vec![3u8; 65536]))
        .unwrap();
    let first = store.snapshot().unwrap();
    let second = store.snapshot().unwrap();
    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
    drop((first, second));
    let baseline = store.budget_stats().used_bytes;
    let mut values = Vec::new();
    loop {
        match store.get(b"large") {
            Ok(Some(value)) => values.push(value),
            Err(Error::ResourceExhausted(_)) => break,
            other => panic!("unexpected lookup {other:?}"),
        }
    }
    assert!(!values.is_empty());
    assert!(store.budget_stats().peak_bytes <= limits.memory_bytes);
    drop(values);
    assert_eq!(store.budget_stats().used_bytes, baseline);
}

#[test]
fn writer_waiters_drain_notifications_and_geometry_drain_lifecycle() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Bounded write waiters, transaction_wait admission + durable commit, and drain waking queued writers.
    {
        let path = dir.path().join("waiters");
        let store = create(
            &path,
            Limits {
                max_write_waiters: 1,
                ..Limits::default()
            },
        );
        store
            .transaction(|tx| tx.put(b"stable", b"before"))
            .unwrap();
        let generation = store.generation().unwrap();
        let mut held = store.begin_write().unwrap();
        held.put(b"stable", b"held commit").unwrap();
        let waiting = store.clone();
        let (finished, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let outcome = waiting.transaction_wait(Duration::from_secs(2), |tx| {
                assert_eq!(tx.get(b"stable")?.unwrap().as_slice(), b"held commit");
                let address = tx.append_bytes(b"queued payload")?;
                tx.put(b"queued", &address.encode())?;
                Ok(address)
            });
            finished.send(outcome).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while store.activity().write_waiters != 1 {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert!(matches!(
            store.begin_write_wait(Duration::ZERO),
            Err(Error::ResourceExhausted(_))
        ));
        held.commit().unwrap();
        let address = result
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
        assert_eq!(store.generation().unwrap(), generation + 2);

        // Drain wakes a queued writer and finishes once the held writer exits.
        let held = store.begin_write().unwrap();
        let queued = store.clone();
        let (writer_done, writer_result) = mpsc::channel();
        let writer = thread::spawn(move || {
            writer_done
                .send(
                    queued
                        .begin_write_wait(Duration::from_secs(3))
                        .map(|tx| tx.abort()),
                )
                .unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while store.activity().write_waiters != 1 {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        let draining = store.clone();
        let (done, drain_result) = mpsc::channel();
        let drainer =
            thread::spawn(move || done.send(draining.drain(Duration::from_secs(3))).unwrap());
        assert!(matches!(
            writer_result.recv_timeout(Duration::from_secs(1)).unwrap(),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            drain_result.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        held.abort().unwrap();
        drain_result
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        writer.join().unwrap();
        drainer.join().unwrap();
        assert_eq!(store.activity().write_waiters, 0);
        drop(store);

        let reopened = Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap();
        assert_eq!(bytes(&reopened, b"stable").unwrap(), b"held commit");
        let mut payload = [0; 14];
        reopened.read_bytes(address, &mut payload).unwrap();
        assert_eq!(&payload, b"queued payload");
    }

    // 2. Blocked drain is notified on final snapshot clone drop, and offline geometry requires drain.
    let path = dir.path().join("control");
    let added = dir.path().join("added");
    let store = create(&path, Limits::default());
    let id = store.id();
    store.transaction(|tx| tx.put(b"key", b"value")).unwrap();
    assert!(matches!(
        store.join_image(&added, CAPACITY),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(!added.exists());

    let first = store.snapshot().unwrap();
    let last = first.try_clone().unwrap();
    let draining = store.clone();
    let (done, result) = mpsc::channel();
    let worker = thread::spawn(move || done.send(draining.drain(Duration::from_secs(3))).unwrap());
    let deadline = Instant::now() + Duration::from_secs(1);
    while !store.is_draining() {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert!(store.get(b"key").is_err());
    assert_eq!(first.get(b"key").unwrap().unwrap().as_slice(), b"value");
    drop(first);
    assert!(result.recv_timeout(Duration::from_millis(20)).is_err());
    drop(last);
    result
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .unwrap();
    worker.join().unwrap();

    let device = store.join_image(&added, CAPACITY).unwrap();
    assert_eq!(device, 1);
    store.grow_image(device, CAPACITY * 2).unwrap();
    assert_eq!(store.stats().unwrap().devices[1].capacity, CAPACITY * 2);
    assert!(store.snapshot().is_err());
    drop(store);
    let reopened = Store::new(Group::open(&[path, added]).unwrap(), Limits::default()).unwrap();
    assert_eq!(reopened.id(), id);
    assert_eq!(bytes(&reopened, b"key").unwrap(), b"value");
}

#[test]
fn ambiguous_commit_fences_and_transaction_wait_errors_or_panics_roll_back() {
    let dir = tempfile::tempdir().unwrap();

    // 1. transaction_wait timeout, callback error, and callback panic roll back cleanly without leaking admission or fencing.
    {
        let path = dir.path().join("wait-errors");
        let limits = Limits {
            cache_bytes: 0,
            max_write_waiters: 1,
            ..Limits::default()
        };
        let store = create(&path, limits.clone());
        store
            .transaction(|tx| tx.put(b"stable", b"before"))
            .unwrap();
        let baseline = store.budget_stats().used_bytes;
        let root = store.root().unwrap();
        let generation = store.generation().unwrap();

        // Timeout does not run callback or leak budget.
        let held = store.begin_write().unwrap();
        let called = std::cell::Cell::new(false);
        assert!(matches!(
            store.transaction_wait(Duration::from_millis(20), |tx| {
                called.set(true);
                tx.put(b"timed out", b"no")
            }),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(!called.get());
        drop(held);
        assert_eq!(store.budget_stats().used_bytes, baseline);

        // Callback error discards payload and metadata.
        let mut abandoned = None;
        assert!(matches!(
            store.transaction_wait::<()>(Duration::from_secs(1), |tx| {
                abandoned = Some(tx.append_bytes(b"discard")?);
                tx.put(b"stable", b"unacked")?;
                Err(Error::InvalidArgument("injected"))
            }),
            Err(Error::InvalidArgument("injected"))
        ));
        assert!(store.read_bytes(abandoned.unwrap(), &mut [0; 7]).is_err());

        // Callback panic rolls back before resuming unwind.
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = store.transaction_wait::<()>(Duration::from_secs(1), |tx| {
                tx.append_bytes(b"discard")?;
                tx.put(b"stable", b"unacked")?;
                panic!("injected waiting callback panic")
            });
        }));
        assert!(panic.is_err());
        assert!(!store.is_fenced());
        assert_eq!(
            (store.root().unwrap(), store.generation().unwrap()),
            (root, generation)
        );
        assert_eq!(store.budget_stats().used_bytes, baseline);
        store
            .transaction_wait(Duration::ZERO, |tx| tx.put(b"after", b"usable"))
            .unwrap();
        drop(store);
        let reopened = Store::new(Group::open(&[path]).unwrap(), limits).unwrap();
        assert_eq!(bytes(&reopened, b"stable").unwrap(), b"before");
        assert_eq!(bytes(&reopened, b"after").unwrap(), b"usable");
    }

    // 2. Ambiguous commit fences new operations while old snapshots remain valid.
    let path = dir.path().join("ambiguous");
    let store = create(&path, Limits::default());
    store
        .transaction(|tx| {
            tx.put(b"a", b"old")?;
            tx.put(b"b", b"old")
        })
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let mut tx = store.begin_write().unwrap();
    tx.put(b"a", b"new").unwrap();
    tx.put(b"b", b"new").unwrap();
    tx.inject_fault(Some(FaultInjection {
        event: 4,
        action: FaultAction::FailAfter,
    }))
    .unwrap();
    assert!(matches!(tx.commit(), Err(Error::OutcomeUnknown(_))));
    assert!(store.is_fenced());
    assert!(matches!(store.begin_write(), Err(Error::OutcomeUnknown(_))));
    assert!(matches!(store.snapshot(), Err(Error::OutcomeUnknown(_))));
    assert_eq!(snapshot.get(b"a").unwrap().unwrap().as_slice(), b"old");
    drop((snapshot, store));
    let reopened = Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap();
    let a = bytes(&reopened, b"a").unwrap();
    let b = bytes(&reopened, b"b").unwrap();
    assert_eq!(a, b);
    assert!(a == b"old" || a == b"new");
}

#[cfg(unix)]
#[test]
fn corrupted_chosen_tree_root_is_rejected_instead_of_falling_back() {
    use std::os::unix::fs::FileExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let store = create(&path, Limits::default());
    store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
    store.transaction(|tx| tx.put(b"key", b"new")).unwrap();
    let root = store.root().unwrap().unwrap();
    drop(store);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let offset = volume::format::DATA_START
        + root.segment * volume::SEGMENT_BYTES
        + root.offset as u64
        + 100;
    let mut byte = [0u8; 1];
    file.read_exact_at(&mut byte, offset).unwrap();
    byte[0] ^= 0x80;
    file.write_all_at(&byte, offset).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let group = Group::open(&[path]).expect("superblocks and witnesses remain intact");
    assert_eq!(group.root(), Some(root));
    assert!(matches!(
        Store::new(group, Limits::default()),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn auto_floor_20mib_store_and_elastic_reclaim_serve_general_pressure_without_oom() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits::for_memory_budget(volume::MIN_AUTO_MEMORY_BYTES).unwrap();
    assert_eq!(limits.memory_bytes, 20 * 1024 * 1024);
    assert_eq!(limits.cache_bytes, 12 * 1024 * 1024);
    let store = create(&dir.path().join("elastic-20m"), limits.clone());

    for batch in 0u32..10 {
        store
            .transaction(|tx| {
                for j in 0u32..100 {
                    let id = batch * 100 + j;
                    let key = format!("elastic/{id:06}");
                    tx.put(key.as_bytes(), &[id as u8; 512])?;
                }
                Ok(())
            })
            .unwrap();
    }
    let snapshot = store.snapshot().unwrap();
    for id in 0u32..1000 {
        let key = format!("elastic/{id:06}");
        assert_eq!(snapshot.get(key.as_bytes()).unwrap().unwrap().len(), 512);
    }
    drop(snapshot);

    let before = store.budget_stats();
    assert!(before.cache_bytes > 64 * 1024);
    assert!(before.used_bytes <= limits.memory_bytes);

    let target = limits.memory_bytes - (before.used_bytes - before.cache_bytes) - (1024 * 1024);
    let lease = store.reserve_memory(target).unwrap();
    let during = store.budget_stats();
    assert!(during.used_bytes <= limits.memory_bytes);
    assert!(during.cache_bytes < before.cache_bytes);
    assert!(during.peak_bytes <= limits.memory_bytes);
    drop(lease);

    assert_eq!(store.get(b"elastic/000000").unwrap().unwrap().len(), 512);
    assert_eq!(store.get(b"elastic/000999").unwrap().unwrap().len(), 512);

    let system_limits = Limits::from_system();
    system_limits.validate().unwrap();
}

#[test]
fn delta_overlay_two_tier_reads_bounded_auto_flush_and_rpo_zero_recovery() {
    use std::collections::BTreeMap;
    use volume::OverlayOp;

    // 1. Two-tier lock-free reads (`get`, `scan`, `scan_reverse`, `export`) with puts,
    // overwrites, tombstones, and >64 delta compaction + pinned snapshot isolation.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("overlay-reads.img");
        let store = create(&path, Limits::default());

        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        store
            .transaction(|tx| {
                for i in 0u16..100 {
                    let key = format!("k/{i:04}").into_bytes();
                    let val = format!("base-{i:04}").into_bytes();
                    tx.put(&key, &val)?;
                    model.insert(key, val);
                }
                Ok(())
            })
            .unwrap();
        let gen_base = store.generation().unwrap();
        let snap_before = store.snapshot().unwrap();

        // Apply >64 overlay mutations (triggers internal delta->base compaction) mixing
        // overwrites, tombstones, and new keys.
        for i in 0u16..120 {
            let key = format!("k/{i:04}").into_bytes();
            if i % 5 == 0 {
                store.delete_overlay(&key).unwrap();
                model.remove(&key);
            } else if i % 2 == 0 || i >= 100 {
                let val = format!("overlay-{i:04}").into_bytes();
                store.put_overlay(&key, &val).unwrap();
                model.insert(key, val);
            }
        }
        // Further delta writes on top of compacted overlay base (delete-after-put & put-after-delete).
        store
            .apply_overlay_batch(&[
                OverlayOp::Put(b"k/0000", b"resurrected-0000"),
                OverlayOp::Delete(b"k/0002"),
                OverlayOp::Put(b"k/0119", b"updated-0119"),
            ])
            .unwrap();
        model.insert(b"k/0000".to_vec(), b"resurrected-0000".to_vec());
        model.remove(b"k/0002".as_slice());
        model.insert(b"k/0119".to_vec(), b"updated-0119".to_vec());

        // Still buffered in overlay without committing to the B+Tree yet.
        assert_eq!(store.generation().unwrap(), gen_base);
        assert!(store.overlay_pending_ops() > 0);
        assert_eq!(
            snap_before.get(b"k/0000").unwrap().unwrap().as_slice(),
            b"base-0000"
        );
        assert_eq!(
            snap_before.get(b"k/0002").unwrap().unwrap().as_slice(),
            b"base-0002"
        );
        assert!(snap_before.get(b"k/0119").unwrap().is_none());

        // Fresh snapshot sees exact 2-tier merged state across get, forward scan, reverse scan, and export.
        let snap_merged = store.snapshot().unwrap();
        assert_eq!(
            snap_merged.get(b"k/0000").unwrap().unwrap().as_slice(),
            b"resurrected-0000"
        );
        assert!(snap_merged.get(b"k/0002").unwrap().is_none());
        assert!(snap_merged.get(b"k/0005").unwrap().is_none());
        assert_eq!(
            snap_merged.get(b"k/0003").unwrap().unwrap().as_slice(),
            b"base-0003"
        );
        assert_eq!(
            snap_merged.get(b"k/0119").unwrap().unwrap().as_slice(),
            b"updated-0119"
        );

        let expected: Vec<(Vec<u8>, Vec<u8>)> =
            model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut forward = Vec::new();
        let mut cursor = None;
        loop {
            let page = snap_merged.scan(cursor.as_deref(), 13).unwrap();
            forward.extend(page.entries.clone());
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(forward, expected);

        let mut reverse = Vec::new();
        let mut rev_cursor = None;
        loop {
            let page = snap_merged.scan_reverse(rev_cursor.as_deref(), 11).unwrap();
            reverse.extend(page.entries.clone());
            rev_cursor = page.next_cursor.clone();
            if rev_cursor.is_none() {
                break;
            }
        }
        let mut expected_rev = expected.clone();
        expected_rev.reverse();
        assert_eq!(reverse, expected_rev);

        let mut exported = Vec::new();
        let mut export = snap_merged.try_clone().unwrap().export(None).unwrap();
        while let Some(row) = export.next_row().unwrap() {
            exported.push((row.key().to_vec(), row.value().to_vec()));
        }
        assert_eq!(exported, expected);

        // Explicit Bulk COW Merge flushes overlay into B+Tree in one generation bump and clears overlay.
        let stats = store.flush_delta_overlay().unwrap();
        assert!(stats.flushed_ops > 0);
        assert!(stats.flushed_bytes > 0);
        assert_eq!(stats.generation, gen_base + 1);
        assert_eq!(store.overlay_pending_ops(), 0);
        assert_eq!(store.overlay_pending_bytes(), 0);
        assert_eq!(store.flush_delta_overlay().unwrap().flushed_ops, 0);

        // Old pinned snapshot still sees pre-overlay state; fresh snapshot sees flushed B+Tree.
        assert_eq!(
            snap_before.get(b"k/0002").unwrap().unwrap().as_slice(),
            b"base-0002"
        );
        assert!(store.get(b"k/0002").unwrap().is_none());
        assert_eq!(
            store.get(b"k/0000").unwrap().unwrap().as_slice(),
            b"resurrected-0000"
        );
    }

    // 2. Bounded MemoryLease auto-triggers Bulk COW Merge when `overlay.bytes >= flush_threshold_bytes`.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("overlay-autoflush.img");
        let limits = Limits::for_memory_budget(4 * 1024 * 1024).unwrap();
        let store = create(&path, limits.clone());
        assert_eq!(store.overlay_flush_threshold_bytes(), 256 * 1024);

        store.set_overlay_flush_threshold_bytes(16 * 1024).unwrap();
        let baseline = store.budget_stats();
        let baseline_general = baseline.used_bytes - baseline.cache_bytes;
        let gen0 = store.generation().unwrap();

        let payload = vec![0x5Au8; 2048];
        for i in 0u32..4 {
            let key = format!("auto/{i:04}");
            store.put_overlay(key.as_bytes(), &payload).unwrap();
        }
        assert_eq!(store.generation().unwrap(), gen0);
        assert_eq!(store.overlay_pending_ops(), 4);
        assert!(
            store.budget_stats().used_bytes - store.budget_stats().cache_bytes > baseline_general
        );

        // Pushing past 16 KiB automatically triggers Bulk COW Merge into the B+Tree.
        for i in 4u32..10 {
            let key = format!("auto/{i:04}");
            store.put_overlay(key.as_bytes(), &payload).unwrap();
        }
        assert!(store.generation().unwrap() > gen0);
        assert!(store.overlay_pending_bytes() < 16 * 1024);
        for i in 0u32..10 {
            let key = format!("auto/{i:04}");
            assert_eq!(
                store.get(key.as_bytes()).unwrap().unwrap().as_slice(),
                payload
            );
        }
        store.flush_delta_overlay().unwrap();
        assert_eq!(store.overlay_pending_ops(), 0);
        let after = store.budget_stats();
        assert_eq!(after.used_bytes - after.cache_bytes, baseline_general);
    }

    // 3. RPO=0 crash/reopen recovery (including durable WAL sync under GAMJA_TEST_FAST_SYNC=0).
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("overlay-rpo0.img");
        let store = create(&path, Limits::default());
        store
            .transaction(|tx| {
                tx.put(b"base/keep", b"from-tree")?;
                tx.put(b"base/overwrite", b"stale-tree")?;
                tx.put(b"base/delete", b"doomed-tree")
            })
            .unwrap();

        store
            .apply_overlay_batch(&[
                OverlayOp::Put(b"base/overwrite", b"fresh-overlay"),
                OverlayOp::Delete(b"base/delete"),
                OverlayOp::Put(b"wal/only-1", &[0xCD; 8192]),
            ])
            .unwrap();
        store.put_overlay(b"wal/only-2", b"second-batch").unwrap();
        assert!(store.overlay_pending_ops() > 0);
        // Simulate ungraceful crash by dropping Store without flush_delta_overlay() or drain().
        drop(store);

        let reopened = Store::open(std::slice::from_ref(&path), Limits::default()).unwrap();
        assert_eq!(
            reopened.get(b"base/keep").unwrap().unwrap().as_slice(),
            b"from-tree"
        );
        assert_eq!(
            reopened.get(b"base/overwrite").unwrap().unwrap().as_slice(),
            b"fresh-overlay"
        );
        assert!(reopened.get(b"base/delete").unwrap().is_none());
        assert_eq!(
            reopened.get(b"wal/only-1").unwrap().unwrap().as_slice(),
            &[0xCD; 8192]
        );
        assert_eq!(
            reopened.get(b"wal/only-2").unwrap().unwrap().as_slice(),
            b"second-batch"
        );

        let scan = reopened.scan(None, 16).unwrap();
        let keys: Vec<Vec<u8>> = scan.entries.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(
            keys,
            vec![
                b"base/keep".to_vec(),
                b"base/overwrite".to_vec(),
                b"wal/only-1".to_vec(),
                b"wal/only-2".to_vec(),
            ]
        );

        // Flush, write another WAL batch, crash again, and verify second-epoch WAL recovery.
        reopened.flush_delta_overlay().unwrap();
        reopened.put_overlay(b"wal/epoch-2", b"after-ckpt").unwrap();
        drop(reopened);

        let reopened2 = Store::open(std::slice::from_ref(&path), Limits::default()).unwrap();
        assert_eq!(
            reopened2.get(b"wal/epoch-2").unwrap().unwrap().as_slice(),
            b"after-ckpt"
        );
        assert_eq!(
            reopened2.get(b"wal/only-1").unwrap().unwrap().as_slice(),
            &[0xCD; 8192]
        );
        assert!(reopened2.get(b"base/delete").unwrap().is_none());
    }
}

#[test]
fn delta_overlay_bulk_writes_memory_lease_consistency_and_cow_flush() {
    use std::collections::BTreeMap;
    use volume::OverlayOp;

    const ENTRY_OVERHEAD_BYTES: usize = 64;

    fn expected_overlay_charge(overlay: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> usize {
        overlay
            .iter()
            .map(|(k, v)| ENTRY_OVERHEAD_BYTES + k.len() + v.as_ref().map_or(0, Vec::len))
            .sum()
    }

    fn drain_forward(snap: &volume::Snapshot) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let page = snap.scan(cursor.as_deref(), 64).unwrap();
            out.extend(page.entries.clone());
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
        out
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-bulk-500.img");
    let limits = Limits::for_memory_budget(16 * 1024 * 1024).unwrap();
    let store = create(&path, limits);

    let mut effective_model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    store
        .transaction(|tx| {
            for i in 0u32..100 {
                let key = format!("bulk/{i:04}").into_bytes();
                let val = format!("tree-base-{i:04}").into_bytes();
                tx.put(&key, &val)?;
                effective_model.insert(key, val);
            }
            Ok(())
        })
        .unwrap();

    let gen_before = store.generation().unwrap();
    let baseline = store.budget_stats();
    let baseline_general = baseline.used_bytes - baseline.cache_bytes;
    let mut overlay_model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

    // Execute >500 overlay operations spanning multiple amortized doubling compactions
    // (64 -> 128 -> 256 -> 512), including overwrites and deletes.
    let mut snap_after_150 = None;
    let mut model_after_150 = None;
    let mut snap_after_350 = None;
    let mut model_after_350 = None;

    for step in 0u32..560 {
        let key = format!("bulk/{step:04}").into_bytes();
        let val = vec![(step % 251) as u8; 48 + (step as usize % 64)];
        store.put_overlay(&key, &val).unwrap();
        overlay_model.insert(key.clone(), Some(val.clone()));
        effective_model.insert(key, val);

        // Mix in overwrites and deletes against both compacted `base` and active `delta`.
        if step > 10 && step % 7 == 0 {
            let victim = format!("bulk/{:04}", step - 5).into_bytes();
            store.delete_overlay(&victim).unwrap();
            overlay_model.insert(victim.clone(), None);
            effective_model.remove(&victim);
        }
        if step > 20 && step % 9 == 0 {
            let target = format!("bulk/{:04}", step - 12).into_bytes();
            let updated = format!("updated-{step:04}-payload").into_bytes();
            store.put_overlay(&target, &updated).unwrap();
            overlay_model.insert(target.clone(), Some(updated.clone()));
            effective_model.insert(target, updated);
        }

        if step == 149 {
            snap_after_150 = Some(store.snapshot().unwrap());
            model_after_150 = Some(effective_model.clone());
        }
        if step == 349 {
            snap_after_350 = Some(store.snapshot().unwrap());
            model_after_350 = Some(effective_model.clone());
        }
    }

    // Batch with same-batch overwrite + delete + resurrection.
    store
        .apply_overlay_batch(&[
            OverlayOp::Put(b"bulk/0000", b"batch-first"),
            OverlayOp::Put(b"bulk/0000", b"batch-second"),
            OverlayOp::Delete(b"bulk/0001"),
            OverlayOp::Put(b"bulk/0002", b"resurrect-2"),
            OverlayOp::Delete(b"bulk/0002"),
        ])
        .unwrap();
    overlay_model.insert(b"bulk/0000".to_vec(), Some(b"batch-second".to_vec()));
    effective_model.insert(b"bulk/0000".to_vec(), b"batch-second".to_vec());
    overlay_model.insert(b"bulk/0001".to_vec(), None);
    effective_model.remove(b"bulk/0001".as_slice());
    overlay_model.insert(b"bulk/0002".to_vec(), None);
    effective_model.remove(b"bulk/0002".as_slice());

    // Overlay has not auto-flushed; verify exact MemoryLease accounting with zero 2x-3x drift.
    assert_eq!(store.generation().unwrap(), gen_before);
    let expected_bytes = expected_overlay_charge(&overlay_model);
    assert_eq!(store.overlay_pending_ops(), overlay_model.len());
    assert_eq!(store.overlay_pending_bytes(), expected_bytes);

    // Point-in-time snapshot consistency across compactions before dropping snapshots.
    let s150 = snap_after_150.take().unwrap();
    let m150 = model_after_150.unwrap();
    assert_eq!(
        drain_forward(&s150),
        m150.into_iter().collect::<Vec<(Vec<u8>, Vec<u8>)>>()
    );
    drop(s150);

    let s350 = snap_after_350.take().unwrap();
    let m350 = model_after_350.unwrap();
    assert_eq!(
        drain_forward(&s350),
        m350.into_iter().collect::<Vec<(Vec<u8>, Vec<u8>)>>()
    );
    drop(s350);

    let after_writes = store.budget_stats();
    assert_eq!(
        after_writes.used_bytes - after_writes.cache_bytes - baseline_general,
        expected_bytes
    );

    let snap_merged = store.snapshot().unwrap();
    let expected_effective: Vec<(Vec<u8>, Vec<u8>)> = effective_model.clone().into_iter().collect();
    assert_eq!(drain_forward(&snap_merged), expected_effective);

    // Flush via 2-way streaming merge into COW B+Tree.
    let stats = store.flush_delta_overlay().unwrap();
    assert_eq!(stats.flushed_ops, overlay_model.len());
    assert_eq!(stats.flushed_bytes, expected_bytes);
    assert_eq!(stats.generation, gen_before + 1);
    assert_eq!(store.overlay_pending_ops(), 0);
    assert_eq!(store.overlay_pending_bytes(), 0);

    // Snapshot captured before flush remains consistent; dropping it restores exact baseline lease.
    assert_eq!(drain_forward(&snap_merged), expected_effective);
    drop(snap_merged);
    let after_flush = store.budget_stats();
    assert_eq!(
        after_flush.used_bytes - after_flush.cache_bytes,
        baseline_general
    );

    // Verify flushed COW B+Tree state via fresh snapshot.
    let snap_flushed = store.snapshot().unwrap();
    assert_eq!(drain_forward(&snap_flushed), expected_effective);
    assert!(snap_flushed.get(b"bulk/0001").unwrap().is_none());
    assert!(snap_flushed.get(b"bulk/0002").unwrap().is_none());
    assert_eq!(
        snap_flushed.get(b"bulk/0000").unwrap().unwrap().as_slice(),
        b"batch-second"
    );
}

#[test]
fn delta_overlay_soft_watermark_distributed_flush_and_crash_recovery() {
    use std::collections::BTreeMap;
    use volume::OverlayOp;

    fn drain_forward(snap: &volume::Snapshot) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let page = snap.scan(cursor.as_deref(), 64).unwrap();
            out.extend(page.entries.clone());
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
        out
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-soft-watermark-recovery.img");
    let limits = Limits::for_memory_budget(4 * 1024 * 1024).unwrap();
    let store = create(&path, limits.clone());
    store.set_overlay_flush_threshold_bytes(32 * 1024).unwrap();
    assert_eq!(store.overlay_soft_watermark_bytes(), 24 * 1024);

    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    store
        .transaction(|tx| {
            for i in 0u32..8 {
                let key = format!("swr/{i:04}").into_bytes();
                let val = format!("base-{i:04}").into_bytes();
                tx.put(&key, &val).unwrap();
                model.insert(key, val);
            }
            Ok(())
        })
        .unwrap();

    let baseline = store.budget_stats();
    let baseline_general = baseline.used_bytes - baseline.cache_bytes;
    let gen0 = store.generation().unwrap();

    // Push past 75% soft watermark (24 KiB) so the sorted prefix is durably committed to the
    // COW B+Tree while the remaining tail stays buffered in the un-checkpointed WAL.
    let payload = vec![0x5Eu8; 2048];
    for i in 0u32..12 {
        let key = format!("swr/{i:04}").into_bytes();
        store.put_overlay(&key, &payload).unwrap();
        model.insert(key, payload.clone());
    }
    assert!(store.generation().unwrap() > gen0);
    assert!(store.overlay_pending_ops() > 0);
    assert!(store.overlay_pending_bytes() < 24 * 1024);

    // Overwrite and tombstone keys that were already flushed in the earlier prefix chunk.
    store
        .apply_overlay_batch(&[
            OverlayOp::Put(b"swr/0000", b"post-prefix-overwrite"),
            OverlayOp::Delete(b"swr/0001"),
            OverlayOp::Put(b"swr/0099", b"tail-new"),
        ])
        .unwrap();
    model.insert(b"swr/0000".to_vec(), b"post-prefix-overwrite".to_vec());
    model.remove(b"swr/0001".as_slice());
    model.insert(b"swr/0099".to_vec(), b"tail-new".to_vec());

    let stats_mid = store.budget_stats();
    assert_eq!(
        stats_mid.used_bytes - stats_mid.cache_bytes - baseline_general,
        store.overlay_pending_bytes()
    );

    // Crash mid-drain without explicit flush or drain().
    drop(store);

    let reopened = Store::open(std::slice::from_ref(&path), limits.clone()).unwrap();
    let expected: Vec<(Vec<u8>, Vec<u8>)> =
        model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let snap = reopened.snapshot().unwrap();
    assert_eq!(drain_forward(&snap), expected);
    drop(snap);

    // Recovered entries are below default soft watermark, so proactive flush stays idle until
    // threshold is lowered past the 75% watermark, then drains cleanly to WAL checkpoint.
    assert!(
        reopened
            .try_flush_delta_overlay_proactive()
            .unwrap()
            .is_none()
    );
    reopened
        .set_overlay_flush_threshold_bytes(16 * 1024)
        .unwrap();
    while reopened.overlay_pending_ops() > 0 {
        reopened
            .try_flush_delta_overlay_proactive()
            .unwrap()
            .unwrap();
    }
    assert_eq!(reopened.overlay_pending_bytes(), 0);
    let after_drain = reopened.budget_stats();
    assert_eq!(
        after_drain.used_bytes - after_drain.cache_bytes,
        baseline_general
    );

    // Second epoch after WAL checkpoint, followed by another ungraceful crash.
    reopened
        .put_overlay(b"swr/epoch2", b"survives-second-crash")
        .unwrap();
    model.insert(b"swr/epoch2".to_vec(), b"survives-second-crash".to_vec());
    drop(reopened);

    let reopened2 = Store::open(std::slice::from_ref(&path), limits).unwrap();
    let expected2: Vec<(Vec<u8>, Vec<u8>)> = model.into_iter().collect();
    let snap2 = reopened2.snapshot().unwrap();
    assert_eq!(drain_forward(&snap2), expected2);
}

#[test]
fn delta_overlay_concurrent_group_commit_zero_copy_and_soft_watermark_lease_accuracy() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Barrier};
    use volume::OverlayOp;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-concurrent-zc-sw.img");
    let limits = Limits::for_memory_budget(4 * 1024 * 1024).unwrap();
    let store = Arc::new(create(&path, limits.clone()));
    store.set_overlay_flush_threshold_bytes(32 * 1024).unwrap();

    let baseline = store.budget_stats();
    let baseline_general = baseline.used_bytes - baseline.cache_bytes;

    let threads = 8usize;
    let ops_per_thread = 16usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for step in 0..ops_per_thread {
                let key = format!("cgc/{tid:02}/{step:03}");
                if step % 4 == 3 {
                    let victim = format!("cgc/{tid:02}/{:03}", step - 1);
                    store
                        .apply_overlay_batch(&[
                            OverlayOp::Put(key.as_bytes(), b"batch-live"),
                            OverlayOp::Delete(victim.as_bytes()),
                        ])
                        .unwrap();
                } else {
                    let val = vec![(tid * 17 + step) as u8; 768];
                    store.put_overlay(key.as_bytes(), &val).unwrap();
                }
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let after_writes = store.budget_stats();
    assert_eq!(
        after_writes.used_bytes - after_writes.cache_bytes - baseline_general,
        store.overlay_pending_bytes()
    );
    assert!(store.overlay_pending_bytes() < 32 * 1024);

    store.flush_delta_overlay().unwrap();
    assert_eq!(store.overlay_pending_ops(), 0);
    assert_eq!(store.overlay_pending_bytes(), 0);
    let after_flush = store.budget_stats();
    assert_eq!(
        after_flush.used_bytes - after_flush.cache_bytes,
        baseline_general
    );

    let mut expected: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for tid in 0..threads {
        for step in 0..ops_per_thread {
            let key = format!("cgc/{tid:02}/{step:03}").into_bytes();
            if step % 4 == 2 {
                continue;
            } else if step % 4 == 3 {
                expected.insert(key, b"batch-live".to_vec());
            } else {
                expected.insert(key, vec![(tid * 17 + step) as u8; 768]);
            }
        }
    }

    for (k, v) in &expected {
        assert_eq!(store.get(k).unwrap().unwrap().as_slice(), v.as_slice());
    }
    for tid in 0..threads {
        for step in (2..ops_per_thread).step_by(4) {
            let victim = format!("cgc/{tid:02}/{step:03}");
            assert!(store.get(victim.as_bytes()).unwrap().is_none());
        }
    }

    drop(store);
    let reopened = Store::open(std::slice::from_ref(&path), limits).unwrap();
    for (k, v) in &expected {
        assert_eq!(reopened.get(k).unwrap().unwrap().as_slice(), v.as_slice());
    }
}
