use super::*;

fn general_bytes(store: &Store) -> usize {
    let stats = store.budget_stats();
    stats.used_bytes - stats.cache_bytes
}

#[test]
fn inline_loads_bypass_serialization_validate_envelope_and_reuse_row_lease() {
    use std::{sync::mpsc, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("pool.img"),
        320 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store();
    let records = Arc::new(
        Records::new(
            store.clone(),
            pool.protocol_objects("inline").unwrap(),
            "inline",
        )
        .unwrap(),
    );

    // 1. Bounded inline & missing loads do not acquire serialization lock.
    let expected_limit = vec![7; MAX_ATOMIC_STATE_BYTES];
    records.save("empty", b"").unwrap();
    records.save("small", b"small").unwrap();
    records.save("limit", &expected_limit).unwrap();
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
    assert_eq!(limit.unwrap().unwrap(), expected_limit);
    assert!(absent.unwrap().is_none());

    // 2. Inline fast load rejects corrupt version, kind, digest, length, and oversized envelopes.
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
        store
            .transaction(|tx| tx.put(&records.key("bad", false)?, &row))
            .unwrap();
        let before = general_bytes(&store);
        assert!(matches!(records.load("bad"), Err(Error::Corruption(_))));
        assert_eq!(general_bytes(&store), before);
        assert_eq!(store.activity().read_views, 0);
    }
    store
        .transaction(|tx| tx.delete(&records.key("bad", false)?))
        .unwrap();

    // 3. Inline transfer reuses the row allocation & lease until the last slice drops,
    //    and concurrent replacement/remove always observe complete committed values.
    let baseline = general_bytes(&store);
    let row = store
        .get(&records.key("limit", false).unwrap())
        .unwrap()
        .unwrap();
    let pointer = row.as_ptr().wrapping_add(42);
    let charge = general_bytes(&store) - baseline;
    assert!(charge >= row.len());
    let allocations = value::allocation_attempts();
    let loaded = records.load_row(row).unwrap();
    assert_eq!(loaded.as_ptr(), pointer);
    assert_eq!(loaded.as_ref(), expected_limit.as_slice());
    assert_eq!(value::allocation_attempts(), allocations);
    assert_eq!(general_bytes(&store) - baseline, charge);
    let cloned = loaded.clone();
    let slice = cloned.slice(3..7);
    drop((loaded, cloned));
    assert_eq!(general_bytes(&store) - baseline, charge);
    assert_eq!(store.activity().read_views, 0);
    drop(slice);
    assert_eq!(general_bytes(&store), baseline);

    let writer_records = records.clone();
    let mutator = std::thread::spawn(move || {
        for n in 0..16u8 {
            writer_records
                .save("racing", &vec![n; MAX_ATOMIC_STATE_BYTES])
                .unwrap();
            writer_records.remove("racing").unwrap();
        }
    });
    while !mutator.is_finished() {
        if let Some(bytes) = records.load("racing").unwrap() {
            assert_eq!(bytes.len(), MAX_ATOMIC_STATE_BYTES);
            assert!(bytes.iter().all(|byte| *byte == bytes[0]));
        }
        std::thread::yield_now();
    }
    mutator.join().unwrap();
    assert!(records.load("racing").unwrap().is_none());

    let survivor = records.load("limit").unwrap().unwrap().slice(0..4);
    records.remove("limit").unwrap();
    pool.drain(Duration::from_secs(2)).unwrap();
    crate::gc::collect(&pool, crate::gc::Options::default()).unwrap();
    let weak = Arc::downgrade(&store);
    drop((records, store, pool));
    assert!(weak.upgrade().is_none());
    assert_eq!(survivor.as_ref(), &[7; 4]);
}

#[test]
fn serialized_pointer_reload_cas_admission_and_large_record_cleanup_guards() {
    use std::{sync::mpsc, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pool.img");
    let pool = crate::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap();
    let store = pool.raw_store();

    // 1. Large pointer load reloads after serialization when replaced or deleted while waiting.
    let pointer_records = Arc::new(
        Records::new(
            store.clone(),
            pool.protocol_objects("pointer").unwrap(),
            "pointer",
        )
        .unwrap(),
    );
    for replacement in [Some(b"replacement".as_slice()), None] {
        pointer_records
            .save("value", &vec![9; MAX_ATOMIC_STATE_BYTES + 1])
            .unwrap();
        let serial = pointer_records.lock().unwrap();
        let (send, receive) = mpsc::channel();
        let (started, start) = mpsc::channel();
        let reader = pointer_records.clone();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            send.send(reader.load("value")).unwrap();
        });
        start.recv().unwrap();
        assert!(receive.recv_timeout(Duration::from_millis(50)).is_err());
        store
            .transaction(|tx| {
                let key = pointer_records.key("value", false)?;
                let previous = tx.get(&key)?.unwrap();
                pointer_records.retire(tx, &key, &previous)?;
                match replacement {
                    Some(bytes) => tx.put(&key, &Records::inline(bytes)),
                    None => tx.delete(&key),
                }
            })
            .unwrap();
        pointer_records.clean_pending().unwrap();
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

    // 2. Atomic records wait for an existing writer, then re-evaluate CAS against the committed row.
    pointer_records.save("revision", b"before").unwrap();
    let mut held = store.begin_write().unwrap();
    held.put(
        &pointer_records.key("revision", false).unwrap(),
        &Records::inline(b"newer"),
    )
    .unwrap();
    let (started, starting) = mpsc::channel();
    let (finished, finishing) = mpsc::channel();
    let worker_records = pointer_records.clone();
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
    pointer_records
        .apply(&[StateMutation {
            key: "revision".into(),
            condition: StateCondition::Revision(ChunkId::from_bytes(b"newer")),
            value: Some(b"after".to_vec()),
        }])
        .unwrap();
    assert_eq!(
        pointer_records.load("revision").unwrap().unwrap().as_ref(),
        b"after"
    );
    assert!(!store.is_fenced());

    // 3. Large record replacement/removal releases private namespace roots, mismatched cleanup fails
    //    closed, and reopen removes interrupted unpublished bodies while keeping published pointers.
    let records = pool.protocol_records("snapshots").unwrap();
    let same = pool.protocol_records("snapshots").unwrap();
    assert!(Arc::ptr_eq(&records, &same));
    let backing = pool.protocol_objects("records-snapshots").unwrap();
    for byte in 0..3u8 {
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
    records.save("nfs", &vec![7; 80_000]).unwrap();
    let direct = Records::new(store.clone(), backing.clone(), "snapshots").unwrap();
    let target = direct.key("nfs", false).unwrap();
    let unpublished = direct.reserve_body(&target).unwrap();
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

    let guard_backing = pool.protocol_objects("records-guard").unwrap();
    let guard = Records::new(store.clone(), guard_backing.clone(), "guard").unwrap();
    let guard_body = guard
        .reserve_body(&guard.key("original", false).unwrap())
        .unwrap();
    guard_backing
        .put_object(
            SYSTEM_DATASET,
            &guard_body,
            &mut Cursor::new(vec![1; 80_000]),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    for wrong_target in [
        b"wrong-prefix".to_vec(),
        guard.key("wrong-target", false).unwrap(),
    ] {
        store
            .transaction(|tx| tx.put(&guard.cleanup_key(&guard_body), &wrong_target))
            .unwrap();
        assert!(matches!(guard.clean_pending(), Err(Error::Corruption(_))));
        assert!(
            guard_backing
                .head_object(SYSTEM_DATASET, &guard_body)
                .is_ok()
        );
    }
    drop((
        direct,
        guard,
        guard_backing,
        records,
        same,
        backing,
        pointer_records,
        store,
        pool,
    ));

    let reopened = crate::Pool::open(&[path], volume::Limits::default()).unwrap();
    let records = reopened.protocol_records("snapshots").unwrap();
    assert_eq!(records.load("nfs").unwrap().unwrap(), vec![7; 80_000]);
    let backing = reopened.protocol_objects("records-snapshots").unwrap();
    assert_eq!(
        backing
            .list_objects(SYSTEM_DATASET, "records/", None, 128)
            .unwrap()
            .objects
            .len(),
        1
    );
    records.remove("nfs").unwrap();
    assert!(
        backing
            .list_objects(SYSTEM_DATASET, "records/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );

    // 4. Empty cleanup ignores large successors under a tight result budget.
    let small_budget = crate::Pool::create_image(
        directory.path().join("tight.img"),
        32 << 20,
        volume::Limits {
            max_result_bytes: 128 * 1024,
            ..Default::default()
        },
    )
    .unwrap();
    let tight_backing = small_budget.protocol_objects("empty-cleanup").unwrap();
    let tight_records = Records::new(
        small_budget.raw_store(),
        tight_backing.clone(),
        "empty-cleanup",
    )
    .unwrap();
    let tight_store = small_budget.raw_store();
    let mut successor = tight_records.prefix.clone();
    successor[0] = 0x83;
    let big_val = vec![0; 60 * 1024];
    for index in 0u8..32 {
        let mut key = successor.clone();
        key.push(index);
        tight_store
            .transaction(|tx| tx.put(&key, &big_val))
            .unwrap();
    }
    let mut prefix = tight_records.prefix.clone();
    prefix[0] = 0x82;
    assert!(matches!(
        tight_store.snapshot().unwrap().scan(Some(&prefix), 32),
        Err(Error::ResourceExhausted(_))
    ));
    let generation = tight_store.generation().unwrap();
    tight_records.clean_pending().unwrap();
    assert_eq!(tight_store.generation().unwrap(), generation);
    let reopened = Records::new(tight_store.clone(), tight_backing, "empty-cleanup").unwrap();
    reopened.save("value", b"kept").unwrap();
    assert_eq!(
        reopened.load("value").unwrap(),
        Some(contracts::StateValue::from_static(b"kept"))
    );
    assert_eq!(tight_store.activity().read_views, 0);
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
fn returned_state_budget_admission_and_invalid_body_errors_release_leases() {
    use std::time::Duration;
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("retained.img"),
        320 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store();

    // 1. Invalid body overflow, truncation, digest, and backend errors release reservation & views.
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
        store
            .transaction(|tx| tx.delete(&records.key("value", false)?))
            .unwrap();
    }

    // 2. Returned large state clone/slice keeps memory budget, rejects second 16MiB load before
    //    allocation, and never pins the Store or blocks GC.
    let records = pool.protocol_records("retained").unwrap();
    records.save("large", &vec![7; MAX_STATE_BYTES]).unwrap();
    records.save("empty", &[]).unwrap();
    drop(records.load("large").unwrap());
    let baseline = general_bytes(&store);
    let empty = records.load("empty").unwrap().unwrap();
    assert!(empty.clone().is_empty());
    drop(empty);
    assert_eq!(general_bytes(&store), baseline);

    let loaded = records.load("large").unwrap().unwrap();
    let charged = general_bytes(&store) - baseline;
    assert!((MAX_STATE_BYTES..=MAX_STATE_BYTES + 512).contains(&charged));
    let cloned = loaded.clone();
    let slice = cloned.slice(17..20);
    drop((loaded, cloned));
    assert_eq!(slice.as_ref(), &[7; 3]);
    assert_eq!(general_bytes(&store) - baseline, charged);
    assert_eq!(store.activity().read_views, 0);
    let allocations = value::allocation_attempts();
    assert!(matches!(
        records.load("large"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(value::allocation_attempts(), allocations);
    drop(slice);
    assert_eq!(general_bytes(&store), baseline);

    let survivor = records.load("large").unwrap().unwrap().slice(100..104);
    records.remove("large").unwrap();
    pool.drain(Duration::from_secs(2)).unwrap();
    crate::gc::collect(&pool, crate::gc::Options::default()).unwrap();
    let weak = Arc::downgrade(&store);
    drop((records, store, pool));
    assert!(weak.upgrade().is_none());
    assert_eq!(survivor.as_ref(), &[7; 4]);
}
