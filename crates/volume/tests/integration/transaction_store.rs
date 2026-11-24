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
