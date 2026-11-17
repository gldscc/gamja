use super::*;

#[test]
fn bounded_inline_and_missing_loads_do_not_acquire_serialization() {
    use std::{sync::mpsc, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("pool.img"),
        64 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let records = Arc::new(
        Records::new(
            pool.raw_store(),
            pool.protocol_objects("inline").unwrap(),
            "inline",
        )
        .unwrap(),
    );
    records.save("empty", b"").unwrap();
    records.save("small", b"small").unwrap();
    records
        .save("limit", &vec![7; MAX_ATOMIC_STATE_BYTES])
        .unwrap();
    let serial = records.lock().unwrap();
    let (send, receive) = mpsc::channel();
    let reader = records.clone();
    let worker = std::thread::spawn(move || {
        let rows = ["empty", "small", "limit", "absent"].map(|key| reader.load(key));
        send.send(rows).unwrap();
    });
    let rows = receive.recv_timeout(Duration::from_secs(2));
    drop(serial);
    worker.join().unwrap();
    let [empty, small, limit, absent] = rows.expect("inline reads waited for serialization");
    assert_eq!(empty.unwrap(), Some(Vec::new()));
    assert_eq!(small.unwrap().unwrap(), b"small");
    assert_eq!(limit.unwrap().unwrap(), vec![7; MAX_ATOMIC_STATE_BYTES]);
    assert!(absent.unwrap().is_none());
}

#[test]
fn large_pointer_load_reloads_after_serialization_before_using_a_retired_reference() {
    use std::{sync::mpsc, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let records = Arc::new(
        Records::new(
            pool.raw_store(),
            pool.protocol_objects("pointer").unwrap(),
            "pointer",
        )
        .unwrap(),
    );
    for replacement in [Some(b"replacement".as_slice()), None] {
        records
            .save("value", &vec![9; MAX_ATOMIC_STATE_BYTES + 1])
            .unwrap();
        let serial = records.lock().unwrap();
        let (send, receive) = mpsc::channel();
        let (started, start) = mpsc::channel();
        let reader = records.clone();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            send.send(reader.load("value")).unwrap();
        });
        start.recv().unwrap();
        assert!(receive.recv_timeout(Duration::from_millis(50)).is_err());
        pool.raw_store()
            .transaction(|tx| {
                let key = records.key("value", false)?;
                let previous = tx.get(&key)?.unwrap();
                records.retire(tx, &key, &previous)?;
                match replacement {
                    Some(bytes) => tx.put(&key, &Records::inline(bytes)),
                    None => tx.delete(&key),
                }
            })
            .unwrap();
        records.clean_pending().unwrap();
        drop(serial);
        assert_eq!(
            receive
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap(),
            replacement.map(<[u8]>::to_vec)
        );
        worker.join().unwrap();
    }
}

#[test]
fn inline_fast_load_preserves_envelope_length_bounds_and_hash_validation() {
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("pool.img"),
        64 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let records = Records::new(
        pool.raw_store(),
        pool.protocol_objects("invalid").unwrap(),
        "invalid",
    )
    .unwrap();
    let valid = Records::inline(b"value");
    let mut cases = vec![Vec::new()];
    for (offset, value) in [(0, 2), (1, 2), (2, valid[2] ^ 1)] {
        let mut row = valid.clone();
        row[offset] = value;
        cases.push(row);
    }
    let mut wrong_length = valid.clone();
    wrong_length.push(0);
    cases.push(wrong_length);
    let mut oversized = valid;
    oversized[34..42].copy_from_slice(&(MAX_STATE_BYTES as u64 + 1).to_be_bytes());
    cases.push(oversized);
    for row in cases {
        pool.raw_store()
            .transaction(|tx| tx.put(&records.key("bad", false)?, &row))
            .unwrap();
        assert!(matches!(records.load("bad"), Err(Error::Corruption(_))));
    }
}

#[test]
fn concurrent_inline_replacement_and_remove_return_only_complete_committed_values() {
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let records = Arc::new(
        Records::new(
            pool.raw_store(),
            pool.protocol_objects("racing").unwrap(),
            "racing",
        )
        .unwrap(),
    );
    let writer_records = records.clone();
    let worker = std::thread::spawn(move || {
        for n in 0..32u8 {
            writer_records
                .save("value", &vec![n; MAX_ATOMIC_STATE_BYTES])
                .unwrap();
            writer_records.remove("value").unwrap();
        }
    });
    while !worker.is_finished() {
        if let Some(bytes) = records.load("value").unwrap() {
            assert_eq!(bytes.len(), MAX_ATOMIC_STATE_BYTES);
            assert!(bytes.iter().all(|byte| *byte == bytes[0]));
        }
        std::thread::yield_now();
    }
    worker.join().unwrap();
    assert!(records.load("value").unwrap().is_none());
}

#[test]
fn atomic_records_wait_for_an_existing_writer_then_check_cas() {
    use std::{sync::mpsc, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("pool.img"),
        64 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let records = Arc::new(
        Records::new(
            pool.raw_store(),
            pool.protocol_objects("records-writer-admission").unwrap(),
            "writer-admission",
        )
        .unwrap(),
    );
    records.save("revision", b"before").unwrap();
    let store = pool.raw_store();
    let mut held = store.begin_write().unwrap();
    // Change the same record while apply is waiting. Its condition must be
    // checked inside the acquired transaction, against this newer revision.
    held.put(
        &records.key("revision", false).unwrap(),
        &Records::inline(b"newer"),
    )
    .unwrap();
    let (started, starting) = mpsc::channel();
    let (finished, finishing) = mpsc::channel();
    let worker_records = records.clone();
    let worker = std::thread::spawn(move || {
        started.send(()).unwrap();
        finished
            .send(worker_records.apply(&[StateMutation {
                key: "revision".into(),
                condition: StateCondition::Revision(ChunkId::from_bytes(b"before")),
                value: Some(b"stale".to_vec()),
            }]))
            .unwrap();
    });
    starting.recv().unwrap();
    assert!(finishing.recv_timeout(Duration::from_millis(50)).is_err());
    held.commit().unwrap();
    assert!(matches!(
        finishing.recv_timeout(Duration::from_secs(3)).unwrap(),
        Err(Error::Conflict(_))
    ));
    worker.join().unwrap();
    assert_eq!(records.load("revision").unwrap().unwrap(), b"newer");
    records
        .apply(&[StateMutation {
            key: "revision".into(),
            condition: StateCondition::Revision(ChunkId::from_bytes(b"newer")),
            value: Some(b"after".to_vec()),
        }])
        .unwrap();
    assert_eq!(records.load("revision").unwrap().unwrap(), b"after");
    assert!(!store.is_fenced());
}

#[test]
fn replaced_and_removed_large_records_release_private_namespace_roots() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pool.img");
    let pool =
        crate::Pool::create_image(&path, 256 * 1024 * 1024, volume::Limits::default()).unwrap();
    let records = pool.protocol_records("snapshots").unwrap();
    let same = pool.protocol_records("snapshots").unwrap();
    assert!(Arc::ptr_eq(&records, &same));
    let backing = pool.protocol_objects("records-snapshots").unwrap();
    for byte in 0..4 {
        records.save("nfs", &vec![byte; 80_000]).unwrap();
        assert_eq!(same.load("nfs").unwrap().unwrap(), vec![byte; 80_000]);
        assert_eq!(
            backing
                .list_objects(SYSTEM_DATASET, "records/", None, 128)
                .unwrap()
                .objects
                .len(),
            1
        );
    }
    records.save("nfs", b"small").unwrap();
    assert!(
        backing
            .list_objects(SYSTEM_DATASET, "records/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
    records.save("nfs", &vec![5; 80_000]).unwrap();
    records.remove("nfs").unwrap();
    assert!(
        backing
            .list_objects(SYSTEM_DATASET, "records/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
}

#[test]
fn reopen_removes_interrupted_body_but_preserves_published_pointer() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pool.img");
    {
        let pool =
            crate::Pool::create_image(&path, 256 * 1024 * 1024, volume::Limits::default()).unwrap();
        let backing = pool.protocol_objects("records-test").unwrap();
        let records = Records::new(pool.raw_store(), backing.clone(), "test").unwrap();
        records.save("owner", &vec![7; 80_000]).unwrap();
        let target = records.key("owner", false).unwrap();
        let unpublished = records.reserve_body(&target).unwrap();
        backing
            .put_object(
                SYSTEM_DATASET,
                &unpublished,
                &mut Cursor::new(vec![9; 80_000]),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        assert_eq!(
            backing
                .list_objects(SYSTEM_DATASET, "records/", None, 128)
                .unwrap()
                .objects
                .len(),
            2
        );
        // Simulate interruption after body ACK, before the state pointer transaction.
    }
    let pool = crate::Pool::open(&[path], volume::Limits::default()).unwrap();
    let records = pool.protocol_records("test").unwrap();
    assert_eq!(records.load("owner").unwrap().unwrap(), vec![7; 80_000]);
    let backing = pool.protocol_objects("records-test").unwrap();
    assert_eq!(
        backing
            .list_objects(SYSTEM_DATASET, "records/", None, 128)
            .unwrap()
            .objects
            .len(),
        1
    );
}

#[test]
fn mismatched_cleanup_target_cannot_delete_another_records_body() {
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("pool.img"),
        256 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let backing = pool.protocol_objects("records-test").unwrap();
    let records = Records::new(pool.raw_store(), backing.clone(), "test").unwrap();
    let target = records.key("original", false).unwrap();
    let body = records.reserve_body(&target).unwrap();
    backing
        .put_object(
            SYSTEM_DATASET,
            &body,
            &mut Cursor::new(vec![1; 80_000]),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    for target in [
        b"wrong-prefix".to_vec(),
        records.key("wrong-target", false).unwrap(),
    ] {
        pool.raw_store()
            .transaction(|tx| tx.put(&records.cleanup_key(&body), &target))
            .unwrap();
        assert!(matches!(records.clean_pending(), Err(Error::Corruption(_))));
        assert!(backing.head_object(SYSTEM_DATASET, &body).is_ok());
    }
}

#[test]
fn empty_cleanup_ignores_large_successors_under_a_small_result_budget() {
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("pool.img"),
        128 << 20,
        volume::Limits {
            max_result_bytes: 128 * 1024,
            ..Default::default()
        },
    )
    .unwrap();
    let backing = pool.protocol_objects("empty-cleanup").unwrap();
    let records = Records::new(pool.raw_store(), backing.clone(), "empty-cleanup").unwrap();
    let store = pool.raw_store();
    let generation = store.generation().unwrap();
    records.clean_pending().unwrap(); // No successor at all.
    assert_eq!(store.generation().unwrap(), generation);
    let mut successor = records.prefix.clone();
    successor[0] = 0x83;
    let value = vec![0; 60 * 1024];
    for index in 0u8..32 {
        let mut key = successor.clone();
        key.push(index);
        store.transaction(|tx| tx.put(&key, &value)).unwrap();
    }
    let mut prefix = records.prefix.clone();
    prefix[0] = 0x82;
    // The previous scan cannot fit these unrelated rows in the configured result budget.
    assert!(matches!(
        store.snapshot().unwrap().scan(Some(&prefix), 32),
        Err(Error::ResourceExhausted(_))
    ));
    let generation = store.generation().unwrap();
    records.clean_pending().unwrap();
    assert_eq!(store.generation().unwrap(), generation);
    let reopened = Records::new(store.clone(), backing, "empty-cleanup").unwrap();
    reopened.save("value", b"kept").unwrap();
    assert_eq!(reopened.load("value").unwrap(), Some(b"kept".to_vec()));
    assert_eq!(store.generation().unwrap(), generation + 1);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.activity().transactions, 0);
}
