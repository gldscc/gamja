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
    assert_eq!(empty.unwrap(), Some(contracts::StateValue::new()));
    assert_eq!(small.unwrap().unwrap().as_ref(), b"small");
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
            replacement.map(contracts::StateValue::copy_from_slice)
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
        let before = general_bytes(&pool.raw_store());
        assert!(matches!(records.load("bad"), Err(Error::Corruption(_))));
        assert_eq!(general_bytes(&pool.raw_store()), before);
        assert_eq!(pool.raw_store().activity().read_views, 0);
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
    assert_eq!(
        records.load("revision").unwrap().unwrap().as_ref(),
        b"newer"
    );
    records
        .apply(&[StateMutation {
            key: "revision".into(),
            condition: StateCondition::Revision(ChunkId::from_bytes(b"newer")),
            value: Some(b"after".to_vec()),
        }])
        .unwrap();
    assert_eq!(
        records.load("revision").unwrap().unwrap().as_ref(),
        b"after"
    );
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
    assert_eq!(
        reopened.load("value").unwrap(),
        Some(contracts::StateValue::from_static(b"kept"))
    );
    assert_eq!(store.generation().unwrap(), generation + 1);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.activity().transactions, 0);
}

fn general_bytes(store: &Store) -> usize {
    let stats = store.budget_stats();
    stats.used_bytes - stats.cache_bytes
}
#[test]
fn returned_state_clone_and_slice_keep_budget_without_pinning_owner_or_gc() {
    use std::time::Duration;
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("retained.img"),
        512 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store();
    let records = pool.protocol_records("retained").unwrap();
    records.save("large", &vec![7; MAX_STATE_BYTES]).unwrap();
    records.save("empty", &[]).unwrap();
    drop(records.load("large").unwrap()); // Warm metadata cache, not a retained payload cache.
    let baseline = general_bytes(&store);
    let empty = records.load("empty").unwrap().unwrap();
    let empty_clone = empty.clone();
    drop(empty);
    assert!(empty_clone.is_empty());
    assert_eq!(general_bytes(&store), baseline);
    drop(empty_clone);
    let loaded = records.load("large").unwrap().unwrap();
    let charged = general_bytes(&store) - baseline;
    assert!((MAX_STATE_BYTES..=MAX_STATE_BYTES + 512).contains(&charged));
    let cloned = loaded.clone();
    let slice = cloned.slice(17..20);
    drop(loaded);
    drop(cloned);
    assert_eq!(slice.as_ref(), &[7; 3]);
    assert_eq!(general_bytes(&store) - baseline, charged);
    assert_eq!(store.activity().read_views, 0);
    let allocations = value::allocation_attempts();
    assert!(matches!(
        records.load("large"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        value::allocation_attempts(),
        allocations,
        "admission must fail before a second16MiB allocation"
    );
    assert_eq!(general_bytes(&store) - baseline, charged);
    drop(slice);
    assert_eq!(general_bytes(&store), baseline);
    let survivor = records.load("large").unwrap().unwrap().slice(100..104);
    records.remove("large").unwrap();
    assert_eq!(store.activity().read_views, 0);
    pool.drain(Duration::from_secs(2)).unwrap();
    crate::gc::collect(&pool, crate::gc::Options::default()).unwrap();
    assert_eq!(survivor.as_ref(), &[7; 4]);
    let weak = Arc::downgrade(&store);
    drop(records);
    drop(store);
    drop(pool);
    assert!(
        weak.upgrade().is_none(),
        "returned bytes must not retain a Store or Snapshot"
    );
    assert_eq!(survivor.as_ref(), &[7; 4]);
    drop(survivor);
}

struct InvalidBody(&'static str);
impl ObjectService for InvalidBody {
    fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
        unreachable!()
    }
    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn std::io::Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<ObjectInfo> {
        unreachable!()
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        unreachable!()
    }
    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        unreachable!()
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        unreachable!()
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        _: u64,
        _: u64,
        output: &mut dyn std::io::Write,
    ) -> Result<()> {
        match self.0 {
            "overlong" => {
                // An invalid backend may even swallow the bounded writer error.
                for _ in 0..object.size.div_ceil(4096) {
                    let _ = output.write_all(&[7; 4096]);
                }
                Ok(())
            }
            "truncated" => {
                output.write_all(&[7; 16])?;
                Ok(())
            }
            "error" => {
                output.write_all(&[7; 16])?;
                Err(Error::Io(std::io::Error::other("body failed")))
            }
            "digest" => {
                let mut left = object.size as usize;
                while left != 0 {
                    let count = left.min(4096);
                    output.write_all(&[9; 4096][..count])?;
                    left -= count;
                }
                Ok(())
            }
            _ => unreachable!(),
        }
    }
}
#[test]
fn invalid_body_overflow_truncation_digest_and_backend_errors_release_the_reservation() {
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("errors.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store();
    let length = 80_000usize;
    let hash = ChunkId::from_bytes(&vec![7; length]);
    let mut row = vec![1, 1];
    row.extend(hash.0);
    row.extend((length as u64).to_be_bytes());
    row.extend(SYSTEM_DATASET.0.to_be_bytes());
    row.extend(1u128.to_be_bytes());
    row.extend(hash.0);
    row.extend((length as u64).to_be_bytes());
    row.extend(1u64.to_be_bytes());
    row.extend(1u16.to_be_bytes());
    row.push(b'x');
    for mode in ["overlong", "truncated", "error", "digest"] {
        let records = Records::new(store.clone(), Arc::new(InvalidBody(mode)), mode).unwrap();
        store
            .transaction(|tx| tx.put(&records.key("value", false)?, &row))
            .unwrap();
        let before = general_bytes(&store);
        let result = records.load("value");
        if mode == "error" {
            assert!(matches!(result, Err(Error::Io(_))));
        } else {
            assert!(matches!(result, Err(Error::Corruption(_))), "{mode}");
        }
        assert_eq!(general_bytes(&store), before, "{mode}");
        assert_eq!(store.activity().read_views, 0);
    }
}

#[test]
fn inline_transfer_reuses_the_row_pointer_and_lease_until_the_last_slice() {
    use std::time::Duration;
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("inline-owner.img"),
        512 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store();
    let records = Records::new(
        store.clone(),
        pool.protocol_objects("inline-owner").unwrap(),
        "inline-owner",
    )
    .unwrap();
    let expected = vec![11; MAX_ATOMIC_STATE_BYTES];
    records.save("value", &expected).unwrap();
    records.save("empty", &[]).unwrap();
    let baseline = general_bytes(&store);
    let row = store
        .get(&records.key("value", false).unwrap())
        .unwrap()
        .unwrap();
    let pointer = row.as_ptr().wrapping_add(42);
    let charge = general_bytes(&store) - baseline;
    assert!(charge >= row.len());
    let allocations = value::allocation_attempts();
    let loaded = records.load_row(row).unwrap();
    assert_eq!(
        loaded.as_ptr(),
        pointer,
        "inline payload must remain in the original row allocation"
    );
    assert_eq!(loaded.as_ref(), expected.as_slice());
    assert_eq!(
        value::allocation_attempts(),
        allocations,
        "no second output Vec allocation"
    );
    assert_eq!(general_bytes(&store) - baseline, charge);
    let cloned = loaded.clone();
    let slice = cloned.slice(3..7);
    drop(loaded);
    drop(cloned);
    assert_eq!(general_bytes(&store) - baseline, charge);
    assert_eq!(store.activity().read_views, 0);
    drop(slice);
    assert_eq!(general_bytes(&store), baseline);
    let empty = records.load("empty").unwrap().unwrap();
    assert!(empty.is_empty());
    assert_eq!(general_bytes(&store), baseline);
    drop(empty);
    let survivor = records.load("value").unwrap().unwrap().slice(0..4);
    records.remove("value").unwrap();
    pool.drain(Duration::from_secs(2)).unwrap();
    crate::gc::collect(&pool, crate::gc::Options::default()).unwrap();
    assert_eq!(survivor.as_ref(), &[11; 4]);
    let weak = Arc::downgrade(&store);
    drop(records);
    drop(store);
    drop(pool);
    assert!(weak.upgrade().is_none());
    assert_eq!(survivor.as_ref(), &[11; 4]);
}
