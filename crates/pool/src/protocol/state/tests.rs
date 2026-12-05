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

    let expected_limit = vec![7; MAX_ATOMIC_STATE_BYTES];
    records.save("empty", b"").unwrap();
    records.save("small", b"small").unwrap();
    records.save("limit", &expected_limit).unwrap();
    let serial = records.lock().unwrap();
    let (send, receive) = mpsc::channel();
    let reader = records.clone();
    let worker = std::thread::spawn(move || {
        send.send(["empty", "small", "limit", "absent"].map(|k| reader.load(k)))
            .unwrap()
    });
    let rows = receive.recv_timeout(Duration::from_secs(2));
    drop(serial);
    worker.join().unwrap();
    let [empty, small, limit, absent] = rows.expect("inline reads waited for serialization");
    assert_eq!(empty.unwrap(), Some(contracts::StateValue::new()));
    assert_eq!(small.unwrap().unwrap().as_ref(), b"small");
    assert_eq!(limit.unwrap().unwrap(), expected_limit);
    assert!(absent.unwrap().is_none());

    let valid = Records::inline(b"value");
    let mut cases = vec![Vec::new()];
    for (off, val) in [(0, 2), (1, 2), (2, valid[2] ^ 1)] {
        let mut r = valid.clone();
        r[off] = val;
        cases.push(r);
    }
    let mut wrong_len = valid.clone();
    wrong_len.push(0);
    cases.push(wrong_len);
    let mut oversized = valid;
    oversized[34..42].copy_from_slice(&(MAX_STATE_BYTES as u64 + 1).to_be_bytes());
    cases.push(oversized);
    for row in cases {
        store
            .transaction(|tx| tx.put(&records.key("bad", false)?, &row))
            .unwrap();
        let before = general_bytes(&store);
        assert!(matches!(records.load("bad"), Err(Error::Corruption(_))));
        assert_eq!(
            (general_bytes(&store), store.activity().read_views),
            (before, 0)
        );
    }
    store
        .transaction(|tx| tx.delete(&records.key("bad", false)?))
        .unwrap();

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
    assert_eq!(
        (
            loaded.as_ptr(),
            loaded.as_ref(),
            value::allocation_attempts()
        ),
        (pointer, expected_limit.as_slice(), allocations)
    );
    assert_eq!(general_bytes(&store) - baseline, charge);
    let slice = loaded.clone().slice(3..7);
    drop(loaded);
    assert_eq!(
        (
            general_bytes(&store) - baseline,
            store.activity().read_views
        ),
        (charge, 0)
    );
    drop(slice);
    assert_eq!(general_bytes(&store), baseline);

    let wr = records.clone();
    let mutator = std::thread::spawn(move || {
        for n in 0..16u8 {
            wr.save("racing", &vec![n; MAX_ATOMIC_STATE_BYTES]).unwrap();
            wr.remove("racing").unwrap();
        }
    });
    while !mutator.is_finished() {
        if let Some(bytes) = records.load("racing").unwrap() {
            assert_eq!(bytes.len(), MAX_ATOMIC_STATE_BYTES);
            assert!(bytes.iter().all(|b| *b == bytes[0]));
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
        let ((send, receive), (started, start)) = (mpsc::channel(), mpsc::channel());
        let reader = pointer_records.clone();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            send.send(reader.load("value")).unwrap();
        });
        start.recv().unwrap();
        assert!(receive.recv_timeout(Duration::from_millis(50)).is_err());
        pointer_records
            .apply_locked(&[StateMutation {
                key: "value".into(),
                condition: StateCondition::Any,
                value: replacement.map(<[u8]>::to_vec),
            }])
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

    pointer_records.save("revision", b"before").unwrap();
    let held = pointer_records.lock().unwrap();
    let ((started, starting), (finished, finishing)) = (mpsc::channel(), mpsc::channel());
    let wr = pointer_records.clone();
    let worker = std::thread::spawn(move || {
        started.send(()).unwrap();
        finished
            .send(wr.apply(&[StateMutation {
                key: "revision".into(),
                condition: StateCondition::Revision(ChunkId::from_bytes(b"before")),
                value: Some(b"stale".to_vec()),
            }]))
            .unwrap();
    });
    starting.recv().unwrap();
    assert!(finishing.recv_timeout(Duration::from_millis(50)).is_err());
    pointer_records
        .apply_locked(&[StateMutation {
            key: "revision".into(),
            condition: StateCondition::Any,
            value: Some(b"newer".to_vec()),
        }])
        .unwrap();
    drop(held);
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
    let unpublished = direct
        .reserve_body(&direct.key("nfs", false).unwrap())
        .unwrap();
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
    for wrong in [
        b"wrong-prefix".to_vec(),
        guard.key("wrong-target", false).unwrap(),
    ] {
        store
            .transaction(|tx| tx.put(&guard.cleanup_key(&guard_body), &wrong))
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
    let backing = reopened.protocol_objects("records-snapshots").unwrap();
    assert_eq!(records.load("nfs").unwrap().unwrap(), vec![7; 80_000]);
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

    let tight_pool = crate::Pool::create_image(
        directory.path().join("tight.img"),
        32 << 20,
        volume::Limits {
            max_result_bytes: 128 * 1024,
            ..Default::default()
        },
    )
    .unwrap();
    let tight_backing = tight_pool.protocol_objects("empty-cleanup").unwrap();
    let tight_records = Records::new(
        tight_pool.raw_store(),
        tight_backing.clone(),
        "empty-cleanup",
    )
    .unwrap();
    let tight_store = tight_pool.raw_store();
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
            "truncated" => output.write_all(&[7; 16]).map_err(Into::into),
            "error" => {
                output.write_all(&[7; 16])?;
                Err(Error::Io(std::io::Error::other("body failed")))
            }
            "digest" => {
                let mut left = object.size as usize;
                while left != 0 {
                    let c = left.min(4096);
                    output.write_all(&[9; 4096][..c])?;
                    left -= c;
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
        let res = records.load("value");
        assert!(
            if mode == "error" {
                matches!(res, Err(Error::Io(_)))
            } else {
                matches!(res, Err(Error::Corruption(_)))
            },
            "{mode}"
        );
        assert_eq!(
            (general_bytes(&store), store.activity().read_views),
            (before, 0)
        );
        store
            .transaction(|tx| tx.delete(&records.key("value", false)?))
            .unwrap();
    }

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
    let slice = loaded.clone().slice(17..20);
    drop(loaded);
    assert_eq!(
        (
            slice.as_ref(),
            general_bytes(&store) - baseline,
            store.activity().read_views
        ),
        (&[7; 3][..], charged, 0)
    );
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
    assert!(weak.upgrade().is_none() && survivor.as_ref() == [7; 4]);
}

#[test]
fn inline_apply_uses_wal_without_cow_generation_bumps_and_skips_cleanup_scans() {
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("wal-inline.img"),
        64 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store();
    let records = Records::new(
        store.clone(),
        pool.protocol_objects("wal-inline").unwrap(),
        "wal-inline",
    )
    .unwrap();
    assert!(!records.has_pending_cleanup.load(Ordering::Acquire));

    let gen_before = store.generation().unwrap();
    for idx in 0..16u32 {
        let key = format!("k-{idx}");
        let initial = format!("v-{idx}-0");
        let updated = format!("v-{idx}-1");
        records
            .apply(&[StateMutation {
                key: key.clone(),
                condition: StateCondition::Missing,
                value: Some(initial.as_bytes().to_vec()),
            }])
            .unwrap();
        assert!(!records.has_pending_cleanup.load(Ordering::Acquire));
        records
            .apply(&[StateMutation {
                key: key.clone(),
                condition: StateCondition::Revision(ChunkId::from_bytes(initial.as_bytes())),
                value: Some(updated.as_bytes().to_vec()),
            }])
            .unwrap();
        assert!(!records.has_pending_cleanup.load(Ordering::Acquire));
    }
    records.remove("k-0").unwrap();
    assert!(!records.has_pending_cleanup.load(Ordering::Acquire));

    assert_eq!(store.generation().unwrap(), gen_before);
    assert!(store.overlay_pending_ops() > 0);
    assert!(records.load("k-0").unwrap().is_none());
    assert_eq!(records.load("k-1").unwrap().unwrap().as_ref(), b"v-1-1");
    let page = records.list("k-", None, 32).unwrap();
    assert_eq!(page.keys.len(), 15);

    // Prove clean_pending() performs 0 B+Tree scans when has_pending_cleanup is false:
    // a synthetic cleanup marker committed directly behind Records' back is skipped until
    // has_pending_cleanup becomes true.
    let sentinel = records.cleanup_key("records/deadbeef/0000000000000001");
    let target = records.key("k-1", false).unwrap();
    store
        .commit_kv_ops(
            &[volume::KvOp::Put(&sentinel, &target)],
            crate::blob::WRITER_WAIT,
        )
        .unwrap();
    records
        .apply(&[StateMutation {
            key: "k-1".into(),
            condition: StateCondition::Any,
            value: Some(b"v-1-2".to_vec()),
        }])
        .unwrap();
    assert!(!records.has_pending_cleanup.load(Ordering::Acquire));
    assert!(store.get(&sentinel).unwrap().is_some());
}

#[test]
fn inline_apply_recovers_via_rpo0_wal_across_reopen_without_flush() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("wal-rpo0.img");
    {
        let pool = crate::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap();
        let store = pool.raw_store();
        let records = pool.protocol_records("wal-rpo0").unwrap();
        let gen_before = store.generation().unwrap();

        records
            .apply(&[
                StateMutation {
                    key: "alpha".into(),
                    condition: StateCondition::Missing,
                    value: Some(b"first".to_vec()),
                },
                StateMutation {
                    key: "beta".into(),
                    condition: StateCondition::Missing,
                    value: Some(b"temp".to_vec()),
                },
            ])
            .unwrap();
        records
            .apply(&[
                StateMutation {
                    key: "alpha".into(),
                    condition: StateCondition::Revision(ChunkId::from_bytes(b"first")),
                    value: Some(b"second".to_vec()),
                },
                StateMutation {
                    key: "beta".into(),
                    condition: StateCondition::Any,
                    value: None,
                },
            ])
            .unwrap();
        assert_eq!(store.generation().unwrap(), gen_before);
        assert!(store.overlay_pending_ops() > 0);
        // Drop without calling pool.drain() or flushing the delta overlay.
    }

    let reopened = crate::Pool::open(&[path], volume::Limits::default()).unwrap();
    let records = reopened.protocol_records("wal-rpo0").unwrap();
    assert_eq!(records.load("alpha").unwrap().unwrap().as_ref(), b"second");
    assert!(records.load("beta").unwrap().is_none());
    let listed = records.list("", None, 16).unwrap();
    assert_eq!(listed.keys, vec!["alpha".to_owned()]);
}

struct FailFirstDelete {
    inner: Arc<dyn ObjectService>,
    fail_next_delete: AtomicBool,
    deletes: std::sync::atomic::AtomicUsize,
}

impl ObjectService for FailFirstDelete {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.inner.head_object(dataset, key)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        body: &mut dyn std::io::Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.inner
            .put_object(dataset, key, body, condition, metadata)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        if self.fail_next_delete.swap(false, Ordering::AcqRel) {
            return Err(Error::Io(std::io::Error::other(
                "injected cleanup delete failure",
            )));
        }
        self.deletes.fetch_add(1, Ordering::AcqRel);
        self.inner.delete_object(dataset, key, condition)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }
    fn rename_object(&self, dataset: DatasetId, from: &str, to: &str) -> Result<()> {
        self.inner.rename_object(dataset, from, to)
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        len: u64,
        output: &mut dyn std::io::Write,
    ) -> Result<()> {
        self.inner.get_range(object, offset, len, output)
    }
}

#[test]
fn large_body_reserve_and_retire_toggle_has_pending_cleanup_and_drain() {
    let directory = tempfile::tempdir().unwrap();
    let pool = crate::Pool::create_image(
        directory.path().join("large-cleanup.img"),
        64 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store();
    let backing = Arc::new(FailFirstDelete {
        inner: pool.protocol_objects("large-cleanup").unwrap(),
        fail_next_delete: AtomicBool::new(false),
        deletes: std::sync::atomic::AtomicUsize::new(0),
    });
    let records = Records::new(store.clone(), backing.clone(), "large-cleanup").unwrap();
    assert!(!records.has_pending_cleanup.load(Ordering::Acquire));

    let _reserved = records
        .reserve_body(&records.key("unpub", false).unwrap())
        .unwrap();
    assert!(records.has_pending_cleanup.load(Ordering::Acquire));
    records.clean_pending().unwrap();
    assert!(!records.has_pending_cleanup.load(Ordering::Acquire));

    let large = vec![5u8; MAX_ATOMIC_STATE_BYTES + 1];
    records.save("big", &large).unwrap();
    assert!(!records.has_pending_cleanup.load(Ordering::Acquire));
    assert_eq!(
        backing
            .list_objects(SYSTEM_DATASET, "records/", None, 16)
            .unwrap()
            .objects
            .len(),
        1
    );

    // Inject one delete failure so apply() publishes the inline replacement while
    // leaving the retired large body queued for the next cleanup pass.
    backing.fail_next_delete.store(true, Ordering::Release);
    records
        .apply(&[StateMutation {
            key: "big".into(),
            condition: StateCondition::Revision(ChunkId::from_bytes(&large)),
            value: Some(b"inline-now".to_vec()),
        }])
        .unwrap();
    assert!(records.has_pending_cleanup.load(Ordering::Acquire));
    assert_eq!(
        records.load("big").unwrap().unwrap().as_ref(),
        b"inline-now"
    );

    // Next write triggers clean_pending() and drains the retired large body back to false.
    records
        .apply(&[StateMutation {
            key: "other".into(),
            condition: StateCondition::Missing,
            value: Some(b"ok".to_vec()),
        }])
        .unwrap();
    assert!(!records.has_pending_cleanup.load(Ordering::Acquire));
    assert_eq!(backing.deletes.load(Ordering::Acquire), 1);
    assert!(
        backing
            .list_objects(SYSTEM_DATASET, "records/", None, 16)
            .unwrap()
            .objects
            .is_empty()
    );
}
