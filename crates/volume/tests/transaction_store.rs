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
fn pinned_prefix_delta_streams_updates_and_tombstones_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("source"), Limits::default());
    let sector = [42; PAGE_BYTES];
    store
        .transaction(|tx| {
            tx.put(b"block", b"old header")?;
            tx.put(b"block/a", &sector)?;
            tx.put(b"block/b", &[7; PAGE_BYTES])?;
            tx.put(b"block/c", &[8; PAGE_BYTES])?;
            tx.put(b"other", &[9; PAGE_BYTES])
        })
        .unwrap();
    let baseline = store.snapshot().unwrap();
    store
        .transaction(|tx| {
            tx.put(b"block", b"new header")?;
            tx.put(b"block/b", &[11; PAGE_BYTES])?;
            tx.delete(b"block/c")?;
            tx.put(b"block/d", &[12; PAGE_BYTES])?;
            tx.delete(b"other")
        })
        .unwrap();
    let next = store.snapshot().unwrap();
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
}

#[test]
fn point_lookup_with_large_keys_and_values_works_with_bounded_scratch_headroom() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        cache_bytes: 0,
        ..Limits::default()
    };
    let store = create(&dir.path().join("image"), limits.clone());
    let key = vec![0x31; volume::tree::MAX_KEY_BYTES];
    let value = vec![0x42; volume::tree::MAX_VALUE_BYTES];
    store.transaction(|tx| tx.put(&key, &value)).unwrap();
    let used = store.budget_stats().used_bytes;
    let held = store
        .reserve_memory(limits.memory_bytes - used - (256 << 10))
        .unwrap();
    assert_eq!(store.get(&key).unwrap().unwrap().as_ref(), value);
    let mut missing = key.clone();
    missing[0] += 1;
    assert!(store.get(&missing).unwrap().is_none());
    drop(held);
}

#[test]
fn small_point_results_do_not_reserve_the_maximum_value_size() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        cache_bytes: 0,
        ..Limits::default()
    };
    let store = create(&dir.path().join("image"), limits.clone());
    store
        .transaction(|tx| {
            tx.put(b"small", b"value")?;
            tx.put(b"large", &vec![7; 65536])
        })
        .unwrap();
    let held = store
        .reserve_memory(limits.memory_bytes - store.budget_stats().used_bytes - (80 << 10))
        .unwrap();
    assert_eq!(store.get(b"small").unwrap().unwrap().as_ref(), b"value");
    assert!(store.get(b"missing").unwrap().is_none());
    assert!(matches!(
        store.get(b"large"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(store.get(b"small").unwrap().unwrap().as_ref(), b"value");
    drop(held);
    assert_eq!(store.get(b"large").unwrap().unwrap().len(), 65536);
}

#[test]
fn commits_one_root_and_snapshot_admission_does_not_wait_for_writer() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("image"), Limits::default());
    store
        .transaction(|tx| {
            tx.put(b"key", b"old")?;
            tx.put(b"other", b"before")
        })
        .unwrap();
    let old = store.snapshot().unwrap();
    let generation = old.generation();
    let mut tx = store.begin_write().unwrap();
    tx.put(b"key", b"new").unwrap();
    tx.put(b"other", b"after").unwrap();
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
    assert_eq!(during.get(b"other").unwrap().unwrap().as_slice(), b"before");
    assert_eq!(bytes(&store, b"key").unwrap(), b"new");
    assert_eq!(bytes(&store, b"other").unwrap(), b"after");
    assert_eq!(old.get(b"key").unwrap().unwrap().as_slice(), b"old");
    assert_eq!(old.get(b"other").unwrap().unwrap().as_slice(), b"before");
    let checkpoint = store.checkpoint().unwrap();
    assert_eq!(store.snapshot().unwrap().generation(), checkpoint);
    assert_eq!(during.generation(), generation);
}

#[test]
fn aborted_tails_can_be_reused_without_poisoning_committed_page_cache() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("image"), Limits::default());
    store.transaction(|tx| tx.put(b"stable", b"value")).unwrap();
    let root = store.root().unwrap();
    let generation = store.generation().unwrap();
    let abandoned = {
        let mut tx = store.begin_write().unwrap();
        tx.put(b"unstable", b"wrong").unwrap();
        assert_eq!(tx.get(b"unstable").unwrap().unwrap().as_slice(), b"wrong");
        tx.root()
    };
    assert_eq!(store.root().unwrap(), root);
    assert_eq!(store.generation().unwrap(), generation);
    assert_eq!(bytes(&store, b"unstable"), None);
    let reused = store
        .transaction(|tx| {
            tx.put(b"unstable", b"right")?;
            Ok(tx.root())
        })
        .unwrap();
    assert_eq!(abandoned, reused);
    assert_eq!(bytes(&store, b"unstable").unwrap(), b"right");
    let error = store.transaction::<()>(|tx| {
        tx.put(b"no", b"publish")?;
        Err(Error::InvalidArgument("injected abort"))
    });
    assert!(matches!(error, Err(Error::InvalidArgument(_))));
    assert_eq!(bytes(&store, b"no"), None);
    assert!(!store.is_fenced());
}

#[test]
fn appended_payload_and_metadata_share_the_same_commit_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let store = create(&path, Limits::default());
    let old = store.snapshot().unwrap();
    let address = store
        .transaction(|tx| {
            let address = tx.append_bytes(b"raw payload")?;
            let mut pending = [0u8; 11];
            tx.read_bytes(address, &mut pending)?;
            assert_eq!(&pending, b"raw payload");
            tx.put(b"location", &address.encode())?;
            Ok(address)
        })
        .unwrap();
    let mut output = [0u8; 11];
    assert!(old.read_bytes(address, &mut output).is_err());
    store.read_bytes(address, &mut output).unwrap();
    assert_eq!(&output, b"raw payload");
    drop(old);
    drop(store);
    let store = Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap();
    let retained = store.get(b"location").unwrap().unwrap();
    assert_eq!(volume::Address::decode(&retained).unwrap(), address);
    store.read_bytes(address, &mut output).unwrap();
    assert_eq!(&output, b"raw payload");
}

#[test]
fn failed_batch_limits_cannot_be_caught_and_then_committed() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_write_operations: 1,
        ..Default::default()
    };
    let store = create(&dir.path().join("ops"), limits);
    let mut tx = store.begin_write().unwrap();
    tx.put(b"one", b"value").unwrap();
    assert!(matches!(
        tx.put(b"two", b"value"),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(tx.commit(), Err(Error::Conflict(_))));
    assert_eq!(bytes(&store, b"one"), None);
    assert_eq!(bytes(&store, b"two"), None);
    let limits = Limits {
        max_write_bytes: PAGE_BYTES,
        ..Default::default()
    };
    let store = create(&dir.path().join("pages"), limits);
    let mut tx = store.begin_write().unwrap();
    tx.put(b"one", b"a").unwrap();
    tx.put(b"two", b"b").unwrap();
    tx.commit().unwrap(); // Both tiny mutations share one final metadata page.
    assert_eq!(bytes(&store, b"one"), Some(b"a".to_vec()));
    assert_eq!(bytes(&store, b"two"), Some(b"b".to_vec()));
    let store = create(
        &dir.path().join("overflow-pages"),
        Limits {
            max_write_bytes: PAGE_BYTES,
            ..Limits::default()
        },
    );
    let mut tx = store.begin_write().unwrap();
    tx.put(b"one", b"a").unwrap();
    tx.put(b"two", &vec![7; 3500]).unwrap();
    assert!(matches!(tx.commit(), Err(Error::ResourceExhausted(_))));
    assert_eq!(bytes(&store, b"one"), None);
    assert_eq!(bytes(&store, b"two"), None);
    assert!(!store.is_fenced());
}

#[test]
fn retained_results_are_charged_until_drop_and_view_count_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        memory_bytes: 3 * 1024 * 1024,
        cache_bytes: 0,
        max_result_bytes: 1024 * 1024,
        max_read_views: 2,
        ..Default::default()
    };
    let store = create(&dir.path().join("image"), limits.clone());
    store
        .transaction(|tx| tx.put(b"large", &vec![3u8; 65536]))
        .unwrap();
    let first = store.snapshot().unwrap();
    let second = store.snapshot().unwrap();
    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
    drop(store.reserve_memory(128).unwrap());
    drop(first);
    drop(second);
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
    assert!(store.budget_stats().used_bytes > baseline);
    assert!(store.budget_stats().peak_bytes <= limits.memory_bytes);
    drop(values);
    assert_eq!(store.budget_stats().used_bytes, baseline);
    assert_eq!(store.get(b"large").unwrap().unwrap().len(), 65536);
}

#[test]
fn forward_reverse_scans_and_export_are_paged_and_budgeted() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("image"), Limits::default());
    store
        .transaction(|tx| {
            for index in 0..150u16 {
                let value = [index as u8; 1000];
                let length = if index % 2 == 0 { 16 } else { value.len() };
                tx.put(&index.to_be_bytes(), &value[..length])?;
            }
            Ok(())
        })
        .unwrap();
    let available = store.limits().memory_bytes - store.budget_stats().used_bytes;
    let _pressure = store.reserve_memory(available - 800 * 1024).unwrap();
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = store.scan(cursor.as_deref(), 7).unwrap();
        assert!(page.entries.len() <= 7);
        seen.extend(
            page.entries
                .iter()
                .map(|(key, _)| u16::from_be_bytes(key.as_slice().try_into().unwrap())),
        );
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, (0..150).collect::<Vec<_>>());
    let page = store.scan_reverse(Some(&80u16.to_be_bytes()), 5).unwrap();
    assert_eq!(
        page.entries
            .iter()
            .map(|(key, _)| u16::from_be_bytes(key.as_slice().try_into().unwrap()))
            .collect::<Vec<_>>(),
        vec![79, 78, 77, 76, 75]
    );
    drop(page);
    let snapshot = store.snapshot().unwrap();
    let before_cursor = store.budget_stats().used_bytes;
    let mut export = snapshot.export(None).unwrap();
    assert!(store.budget_stats().used_bytes - before_cursor <= 512 * 1024);
    let mut count = 0;
    while let Some(row) = export.next_row().unwrap() {
        assert_eq!(row.key(), &(count as u16).to_be_bytes());
        let length = if count % 2 == 0 { 16 } else { 1000 };
        assert_eq!(row.value(), &[count as u8; 1000][..length]);
        count += 1;
    }
    assert_eq!(count, 150);
    assert!(store.scan(None, 0).is_err());
    assert!(store.scan(None, 129).is_err());
}

#[test]
fn writer_waiters_are_bounded_and_drain_timeout_keeps_admission_closed() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_write_waiters: 1,
        ..Default::default()
    };
    let store = create(&dir.path().join("image"), limits);
    let held = store.begin_write().unwrap();
    let waiting = store.clone();
    let (ready, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        ready.send(()).unwrap();
        let mut tx = waiting.begin_write_wait(Duration::from_secs(2))?;
        tx.put(b"queued", b"value")?;
        tx.commit()
    });
    rx.recv().unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while store.activity().write_waiters != 1 {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert!(matches!(
        store.begin_write_wait(Duration::ZERO),
        Err(Error::ResourceExhausted(_))
    ));
    drop(held);
    worker.join().unwrap().unwrap();
    assert_eq!(bytes(&store, b"queued").unwrap(), b"value");
    let snapshot = store.snapshot().unwrap();
    let generation = snapshot.generation();
    assert!(matches!(
        store.drain(Duration::ZERO),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(store.is_draining());
    assert!(matches!(
        store.get(b"queued"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        snapshot.get(b"queued").unwrap().unwrap().as_slice(),
        b"value"
    );
    drop(snapshot);
    assert_eq!(store.drain(Duration::from_secs(1)).unwrap(), generation + 1);
    assert!(store.snapshot().is_err());
}

#[test]
fn ambiguous_commit_fences_new_operations_but_old_snapshot_remains_valid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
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
        event: 4, // Deferred COW page, candidate root, combined flush, then witness A.
        action: FaultAction::FailAfter,
    }))
    .unwrap();
    assert!(matches!(tx.commit(), Err(Error::OutcomeUnknown(_))));
    assert!(store.is_fenced());
    assert!(matches!(store.begin_write(), Err(Error::OutcomeUnknown(_))));
    assert!(matches!(store.snapshot(), Err(Error::OutcomeUnknown(_))));
    assert_eq!(snapshot.get(b"a").unwrap().unwrap().as_slice(), b"old");
    drop(snapshot);
    drop(store);
    let reopened = Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap();
    let a = bytes(&reopened, b"a").unwrap();
    let b = bytes(&reopened, b"b").unwrap();
    assert_eq!(a, b);
    assert!(a == b"old" || a == b"new");
}

#[test]
fn closure_panic_rolls_back_before_resuming_unwind() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("image"), Limits::default());
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = store.transaction::<()>(|tx| {
            tx.put(b"key", b"unacked")?;
            panic!("injected callback panic")
        });
    }));
    assert!(panic.is_err());
    assert!(!store.is_fenced());
    assert_eq!(bytes(&store, b"key"), None);
    store.transaction(|tx| tx.put(b"after", b"usable")).unwrap();
}

#[test]
fn geometry_changes_require_full_drain_and_keep_admission_closed() {
    let dir = tempfile::tempdir().unwrap();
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
    let snapshot = store.snapshot().unwrap();
    assert!(store.drain(Duration::ZERO).is_err());
    assert!(store.join_image(&added, CAPACITY).is_err());
    drop(snapshot);
    store.drain(Duration::from_secs(1)).unwrap();
    let device = store.join_image(&added, CAPACITY).unwrap();
    assert_eq!(device, 1);
    assert_eq!(store.id(), id);
    assert_eq!(store.stats().unwrap().devices.len(), 2);
    store.grow_image(device, CAPACITY * 2).unwrap();
    assert_eq!(store.stats().unwrap().devices[1].capacity, CAPACITY * 2);
    assert!(store.snapshot().is_err());
    drop(store);
    let reopened = Store::new(Group::open(&[path, added]).unwrap(), Limits::default()).unwrap();
    assert_eq!(reopened.id(), id);
    assert_eq!(bytes(&reopened, b"key").unwrap(), b"value");
}

#[test]
fn caller_codec_reservations_and_retained_bounds_share_global_budget() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("image"), Limits::default());
    let baseline = store.budget_stats().used_bytes;
    let mut work = store.reserve_memory(1024 * 1024).unwrap();
    assert_eq!(work.bytes(), 1024 * 1024);
    let key = store.retain_bytes(b"range-bound").unwrap();
    assert_eq!(key.as_slice(), b"range-bound");
    assert!(store.budget_stats().used_bytes >= baseline + 1024 * 1024 + key.len());
    work.resize(32).unwrap();
    drop(work);
    drop(key);
    assert_eq!(store.budget_stats().used_bytes, baseline);
    let snapshot = store.snapshot().unwrap();
    let held = snapshot.retain_bytes(b"snapshot cursor").unwrap();
    assert_eq!(held.as_slice(), b"snapshot cursor");
    drop(held);
    drop(snapshot);
    let transaction = store.begin_write().unwrap();
    let owned = transaction.retain_bytes(b"writer key").unwrap();
    assert_eq!(owned.as_slice(), b"writer key");
    drop(owned);
    drop(transaction);
    assert_eq!(store.budget_stats().used_bytes, baseline);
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
fn transaction_wait_admits_after_held_writer_and_commits_durably() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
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
    let (entered, callback) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let worker = thread::spawn(move || {
        let outcome = waiting.transaction_wait(Duration::from_secs(2), |tx| {
            entered.send(()).unwrap();
            assert_eq!(tx.get(b"stable")?.unwrap().as_slice(), b"held commit");
            let address = tx.append_bytes(b"queued payload")?;
            tx.put(b"queued", &address.encode())?;
            Ok(address)
        });
        finished.send(outcome).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(1);
    while store.activity().write_waiters != 1 {
        assert!(
            Instant::now() < deadline,
            "transaction never entered writer wait"
        );
        thread::yield_now();
    }
    assert!(matches!(
        callback.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    assert!(matches!(result.try_recv(), Err(mpsc::TryRecvError::Empty)));
    held.commit().unwrap();
    let address = result
        .recv_timeout(Duration::from_secs(3))
        .unwrap()
        .unwrap();
    worker.join().unwrap();
    callback.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(store.generation().unwrap(), generation + 2);
    assert_eq!(store.activity().transactions, 0);
    assert_eq!(store.activity().write_waiters, 0);
    drop(store);

    let reopened = Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap();
    assert_eq!(bytes(&reopened, b"stable").unwrap(), b"held commit");
    assert_eq!(
        volume::Address::decode(&bytes(&reopened, b"queued").unwrap()).unwrap(),
        address
    );
    let mut payload = [0; 14];
    reopened.read_bytes(address, &mut payload).unwrap();
    assert_eq!(&payload, b"queued payload");
}

#[test]
fn blocked_drain_is_notified_when_the_final_read_view_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("image"), Limits::default());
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
    // is_draining acquired the same mutex after the drainer registered its wait.
    assert!(matches!(result.try_recv(), Err(mpsc::TryRecvError::Empty)));
    drop(first);
    assert!(result.recv_timeout(Duration::from_millis(20)).is_err());
    drop(last);
    result
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .unwrap();
    worker.join().unwrap();
    assert!(store.snapshot().is_err());
}

#[test]
fn draining_wakes_a_queued_writer_and_finishes_after_the_held_writer_exits() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("image"), Limits::default());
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
    let (done, result) = mpsc::channel();
    let drainer = thread::spawn(move || done.send(draining.drain(Duration::from_secs(3))).unwrap());
    assert!(matches!(
        writer_result.recv_timeout(Duration::from_secs(1)).unwrap(),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(result.try_recv(), Err(mpsc::TryRecvError::Empty)));
    held.abort().unwrap();
    result
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .unwrap();
    writer.join().unwrap();
    drainer.join().unwrap();
    assert_eq!(store.activity().write_waiters, 0);
    assert_eq!(store.activity().transactions, 0);
}

#[test]
fn transaction_wait_timeout_does_not_run_callback_or_leak_admission() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(
        &dir.path().join("image"),
        Limits {
            cache_bytes: 0,
            max_write_waiters: 1,
            ..Limits::default()
        },
    );
    store
        .transaction(|tx| tx.put(b"stable", b"before"))
        .unwrap();
    let generation = store.generation().unwrap();
    let root = store.root().unwrap();
    let idle_bytes = store.budget_stats().used_bytes;
    let held = store.begin_write().unwrap();
    let held_bytes = store.budget_stats().used_bytes;
    let called = std::cell::Cell::new(false);
    let timeout = Duration::from_millis(30);
    let started = Instant::now();
    let result = store.transaction_wait(timeout, |tx| {
        called.set(true);
        tx.put(b"timed out", b"must not publish")
    });
    assert!(matches!(result, Err(Error::ResourceExhausted(_))));
    assert!(started.elapsed() >= timeout);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!called.get());
    assert_eq!(store.activity().transactions, 1);
    assert_eq!(store.activity().write_waiters, 0);
    assert_eq!(store.budget_stats().used_bytes, held_bytes);
    drop(held);
    assert_eq!(store.activity().transactions, 0);
    assert_eq!(store.budget_stats().used_bytes, idle_bytes);
    assert_eq!(store.generation().unwrap(), generation);
    assert_eq!(store.root().unwrap(), root);
    assert_eq!(bytes(&store, b"timed out"), None);
    assert_eq!(bytes(&store, b"stable").unwrap(), b"before");
    store
        .transaction_wait(Duration::ZERO, |tx| tx.put(b"retry", b"admitted"))
        .unwrap();
    assert_eq!(bytes(&store, b"retry").unwrap(), b"admitted");
    assert_eq!(store.activity().write_waiters, 0);
    assert!(!store.is_fenced());
}

#[test]
fn transaction_wait_callback_error_discards_payload_and_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(
        &dir.path().join("image"),
        Limits {
            cache_bytes: 0,
            ..Limits::default()
        },
    );
    store
        .transaction(|tx| tx.put(b"stable", b"before"))
        .unwrap();
    let root = store.root().unwrap();
    let generation = store.generation().unwrap();
    let baseline = store.budget_stats().used_bytes;
    let mut abandoned = None;
    let result = store.transaction_wait::<()>(Duration::from_secs(1), |tx| {
        abandoned = Some(tx.append_bytes(b"discard")?);
        tx.put(b"stable", b"unacknowledged")?;
        tx.put(b"new", b"unacknowledged")?;
        Err(Error::InvalidArgument("injected waiting transaction error"))
    });
    assert!(matches!(
        result,
        Err(Error::InvalidArgument("injected waiting transaction error"))
    ));
    assert_eq!(store.root().unwrap(), root);
    assert_eq!(store.generation().unwrap(), generation);
    assert_eq!(bytes(&store, b"stable").unwrap(), b"before");
    assert_eq!(bytes(&store, b"new"), None);
    assert!(store.read_bytes(abandoned.unwrap(), &mut [0; 7]).is_err());
    assert_eq!(store.activity().transactions, 0);
    assert_eq!(store.activity().write_waiters, 0);
    assert_eq!(store.budget_stats().used_bytes, baseline);
    assert!(!store.is_fenced());
    store
        .transaction_wait(Duration::ZERO, |tx| tx.put(b"after", b"usable"))
        .unwrap();
    assert_eq!(bytes(&store, b"after").unwrap(), b"usable");
}

#[test]
fn transaction_wait_callback_panic_rolls_back_before_resuming_unwind() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let limits = Limits {
        cache_bytes: 0,
        ..Limits::default()
    };
    let store = create(&path, limits.clone());
    store
        .transaction(|tx| tx.put(b"stable", b"before"))
        .unwrap();
    let root = store.root().unwrap();
    let generation = store.generation().unwrap();
    let baseline = store.budget_stats().used_bytes;
    let mut abandoned = None;
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = store.transaction_wait::<()>(Duration::from_secs(1), |tx| {
            abandoned = Some(tx.append_bytes(b"discard")?);
            tx.put(b"stable", b"unacknowledged")?;
            tx.put(b"new", b"unacknowledged")?;
            panic!("injected waiting callback panic")
        });
    }));
    assert!(panic.is_err());
    assert!(!store.is_fenced());
    assert_eq!(store.root().unwrap(), root);
    assert_eq!(store.generation().unwrap(), generation);
    assert_eq!(bytes(&store, b"stable").unwrap(), b"before");
    assert_eq!(bytes(&store, b"new"), None);
    assert!(store.read_bytes(abandoned.unwrap(), &mut [0; 7]).is_err());
    assert_eq!(store.activity().transactions, 0);
    assert_eq!(store.activity().write_waiters, 0);
    assert_eq!(store.budget_stats().used_bytes, baseline);
    store
        .transaction_wait(Duration::ZERO, |tx| tx.put(b"after", b"usable"))
        .unwrap();
    drop(store);
    let reopened = Store::new(Group::open(&[path]).unwrap(), limits).unwrap();
    assert_eq!(bytes(&reopened, b"stable").unwrap(), b"before");
    assert_eq!(bytes(&reopened, b"new"), None);
    assert_eq!(bytes(&reopened, b"after").unwrap(), b"usable");
}

#[test]
fn auto_floor_20mib_store_and_elastic_reclaim_serve_general_pressure_without_oom() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits::for_memory_budget(volume::MIN_AUTO_MEMORY_BYTES).unwrap();
    assert_eq!(limits.memory_bytes, 20 * 1024 * 1024);
    assert_eq!(limits.cache_bytes, 12 * 1024 * 1024);
    let store = create(&dir.path().join("elastic-20m"), limits.clone());

    // Populate and warm the smart cache with multi-page B+Tree data.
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

    // Reserve a large General lease that requires reclaiming cached pages to fit under 20 MiB.
    let target = limits.memory_bytes - (before.used_bytes - before.cache_bytes) - (1024 * 1024);
    let lease = store.reserve_memory(target).unwrap();
    let during = store.budget_stats();
    assert!(during.used_bytes <= limits.memory_bytes);
    assert!(during.cache_bytes < before.cache_bytes);
    assert!(during.peak_bytes <= limits.memory_bytes);
    drop(lease);

    // Store remains fully readable after elastic reclaim.
    assert_eq!(store.get(b"elastic/000000").unwrap().unwrap().len(), 512);
    assert_eq!(store.get(b"elastic/000999").unwrap().unwrap().len(), 512);

    // System auto-sizing produces a valid, directly usable Store Limits.
    let system_limits = Limits::from_system();
    system_limits.validate().unwrap();
}
