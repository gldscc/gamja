use crate::support::{create_image, pattern_bytes, read_object, run_online_gc};
use contracts::DecisionOutbox;
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::{Pool, QuotaDecision, QuotaEnforcer, QuotaRule, QuotaScope};
use std::{
    collections::BTreeMap,
    io::{Cursor, ErrorKind},
    time::Duration,
};
use volume::{
    Limits, PAGE_BYTES,
    device::{FaultAction, FaultInjection, Group},
};

const BUCKET: DatasetId = DatasetId(41);

fn is_space_exhausted(err: &Error) -> bool {
    err.is_reserve_exhausted()
        || matches!(
            err,
            Error::ResourceExhausted(msg)
                if msg.contains("capacity limit exceeded") || msg.contains("no free slots")
        )
        || matches!(err, Error::Io(io_err) if io_err.kind() == ErrorKind::StorageFull)
}

#[test]
fn enospc_storage_full_fails_closed_preserves_data_and_recovers_after_grow() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("enospc.img");
    let limits = Limits::default();
    let pool = Pool::create_image(&path, 16 << 20, limits.clone())?;
    let objects = pool.offline_user_objects();

    let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (idx, key) in ["anchor/a", "anchor/b"].into_iter().enumerate() {
        let payload = pattern_bytes(32 * 1024, (idx + 1) as u64);
        objects.put_object_bytes(BUCKET, key, &payload, ObjectCondition::Missing, b"anchor")?;
        expected.insert(key.to_owned(), payload);
    }

    // Fill the bounded 4 MiB image/slab capacity using real objects until capacity exhaustion.
    const FILL_BUCKET: DatasetId = DatasetId(42);
    let mut rejected_key = None;
    let mut rejected_payload = Vec::new();
    let mut gen_before_enospc = pool
        .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .generation()?;
    for seq in 0u64..512 {
        let key = format!("fill/{seq:03}");
        let payload = pattern_bytes(64 * 1024, 1000 + seq);
        gen_before_enospc = pool
            .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .generation()?;
        let fill_res = objects.put_object_bytes(
            FILL_BUCKET,
            &key,
            &payload,
            ObjectCondition::Missing,
            b"fill",
        );
        match fill_res {
            Ok(_) => {}
            Err(err) if is_space_exhausted(&err) => {
                rejected_key = Some(key);
                rejected_payload = payload;
                break;
            }
            Err(other) => return Err(other),
        }
    }
    let rejected_key =
        rejected_key.expect("bounded 4 MiB image must hit ENOSPC/capacity exhaustion");

    // Fail-closed invariants: rejected write never indexed, generation did not silently commit it,
    // all previously committed objects read back intact, and store is NOT poisoned/fenced.
    assert!(matches!(
        objects.head_object(FILL_BUCKET, &rejected_key),
        Err(Error::NotFound)
    ));
    assert_eq!(
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .generation()?,
        gen_before_enospc
    );
    assert!(
        !pool
            .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .is_fenced()
    );

    let listed = objects.list_objects(BUCKET, "", None, 128)?;
    let listed_keys: Vec<String> = listed.objects.iter().map(|o| o.key.clone()).collect();
    let expected_keys: Vec<String> = expected.keys().cloned().collect();
    assert_eq!(listed_keys, expected_keys);
    for (key, payload) in &expected {
        let info = objects.head_object(BUCKET, key)?;
        assert_eq!(read_object(objects.as_ref(), &info), *payload);
    }

    // Close and reopen before recovery to verify crash/restart consistency while disk-full.
    drop(objects);
    drop(pool);
    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let objects = pool.offline_user_objects();
    assert!(matches!(
        objects.head_object(FILL_BUCKET, &rejected_key),
        Err(Error::NotFound)
    ));
    for (key, payload) in &expected {
        let info = objects.head_object(BUCKET, key)?;
        assert_eq!(read_object(objects.as_ref(), &info), *payload);
    }

    // Restore space by deleting temporary fill objects and running GC + slab compaction,
    // then retry the previously rejected write.
    let mut cursor = None;
    loop {
        let page = objects.list_objects(FILL_BUCKET, "", cursor.as_deref(), 128)?;
        for obj in &page.objects {
            objects.delete_object(FILL_BUCKET, &obj.key, ObjectCondition::Any)?;
        }
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    drop(objects);
    let extra = dir.path().join("enospc-grow.img");
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .join_online_image(&extra, 256 << 20)?;
    assert!(run_online_gc(&pool)?.ran);
    let _ = pool.blob().slab().compact()?;
    drop(pool);

    let pool = Pool::open(&[path.clone(), extra.clone()], limits.clone())?;
    let objects = pool.offline_user_objects();
    objects.put_object_bytes(
        BUCKET,
        &rejected_key,
        &rejected_payload,
        ObjectCondition::Missing,
        b"recovered",
    )?;
    expected.insert(rejected_key, rejected_payload);

    let extra_payload = pattern_bytes(96 * 1024, 9999);
    objects.put_object(
        BUCKET,
        "post-grow/ok",
        &mut Cursor::new(&extra_payload),
        ObjectCondition::Missing,
        b"after-grow",
    )?;
    expected.insert("post-grow/ok".into(), extra_payload);
    drop(objects);
    drop(pool);

    // Final reopen proves both pre-ENOSPC and post-recovery objects are durably intact.
    let pool = Pool::open(&[path, extra], limits)?;
    let objects = pool.offline_user_objects();
    for (key, payload) in &expected {
        let info = objects.head_object(BUCKET, key)?;
        assert_eq!(read_object(objects.as_ref(), &info), *payload);
    }
    assert!(pool.metadata().scan_outbox(None, 128)?.is_empty());
    Ok(())
}

#[test]
fn segment_reserve_exhaustion_fails_closed_and_recovers_after_gc_reclaim() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("reserve.img");
    let limits = Limits::default();
    let capacity = 768 << 20;

    let live_a = pattern_bytes(64 * 1024, 11);
    let live_b = pattern_bytes(64 * 1024, 22);
    {
        let pool = Pool::create_image(&path, capacity, limits.clone())?;
        let objects = pool.offline_user_objects();
        objects.put_object_bytes(BUCKET, "live/a", &live_a, ObjectCondition::Missing, b"a")?;
        objects.put_object_bytes(BUCKET, "live/b", &live_b, ObjectCondition::Missing, b"b")?;
        drop(objects);
        pool.drain(Duration::from_secs(2))?;
    }

    // Deterministically consume segment capacity down to the strict 2-segment reserve floor.
    {
        let mut group = Group::open(std::slice::from_ref(&path))?;
        let root = group.root();
        loop {
            match group.append_page(&[0; PAGE_BYTES]) {
                Ok(_) => {}
                Err(err) if err.is_reserve_exhausted() => break,
                Err(err) => return Err(err),
            }
        }
        assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 2);
        group.commit(root)?;
    }

    // Reopen pool at the reserve floor: ordinary writes MUST fail closed with segment reserve error.
    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let objects = pool.offline_user_objects();
    let gen_before = pool
        .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .generation()?;
    let blocked_payload = pattern_bytes(48 * 1024, 33);
    let err = objects
        .put_object_bytes(
            BUCKET,
            "blocked/by-reserve",
            &blocked_payload,
            ObjectCondition::Missing,
            b"blocked",
        )
        .unwrap_err();
    assert!(
        err.is_reserve_exhausted(),
        "expected segment_reserve_exhausted, got {err:?}"
    );
    assert_eq!(
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .generation()?,
        gen_before
    );
    assert!(matches!(
        objects.head_object(BUCKET, "blocked/by-reserve"),
        Err(Error::NotFound)
    ));
    assert_eq!(
        read_object(objects.as_ref(), &objects.head_object(BUCKET, "live/a")?),
        live_a
    );
    assert_eq!(
        read_object(objects.as_ref(), &objects.head_object(BUCKET, "live/b")?),
        live_b
    );

    // Recover space with the conservative physical sweep: the reserve was consumed by unindexed
    // physical pages, which only `sweep_indexed` (not logical online GC) reclaims.
    drop(objects);
    pool.drain(Duration::from_secs(2))?;
    let swept = pool::gc::sweep_indexed(&pool)?;
    assert!(
        swept.free_segments >= 1,
        "physical sweep must reclaim dead segments: {swept:?}"
    );
    drop(pool);

    // After GC reclaim, writes succeed cleanly and all live objects survive reopen.
    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let objects = pool.offline_user_objects();
    let recovered = objects
        .put_object_bytes(
            BUCKET,
            "blocked/by-reserve",
            &blocked_payload,
            ObjectCondition::Missing,
            b"recovered-after-gc",
        )?
        .into_info();
    assert_eq!(read_object(objects.as_ref(), &recovered), blocked_payload);
    assert_eq!(
        read_object(objects.as_ref(), &objects.head_object(BUCKET, "live/a")?),
        live_a
    );
    assert_eq!(
        read_object(objects.as_ref(), &objects.head_object(BUCKET, "live/b")?),
        live_b
    );
    Ok(())
}

#[test]
fn memory_budget_and_write_limit_exhaustion_fails_closed_and_recovers_on_release() -> Result<()> {
    let dir = tempfile::tempdir()?;

    // 1. Live memory budget saturation via explicit MemoryLease holds -> fail-closed -> clean recovery on drop.
    let tight_budget = 8 * 1024 * 1024;
    let tight_limits = Limits::for_memory_budget(tight_budget)?;
    let mem_path = create_image(dir.path(), "mem-cap.img", 16 << 20, tight_limits.clone())
        .expect("create mem-cap image");
    {
        let pool = Pool::open(std::slice::from_ref(&mem_path), tight_limits.clone())
            .expect("open mem-cap pool");
        let objects = pool.offline_user_objects();
        let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
        let seed_payload = pattern_bytes(16 * 1024, 51);
        objects
            .put_object_bytes(
                BUCKET,
                "seed/1",
                &seed_payload,
                ObjectCondition::Missing,
                b"s1",
            )
            .expect("seed put under 8 MiB budget");

        let gen_before = store.generation()?;

        // Exhaust available working memory budget deterministically down to < 4 KiB headroom.
        let mut leases = Vec::new();
        for chunk in [128 * 1024, 32 * 1024, 8 * 1024, 4 * 1024] {
            while let Ok(lease) = store.reserve_memory(chunk) {
                leases.push(lease);
            }
        }
        assert!(
            !leases.is_empty(),
            "must hold memory leases to saturate tight budget"
        );

        // Both object put and raw transaction MUST fail closed with ResourceExhausted without fencing.
        let blocked_payload = pattern_bytes(32 * 1024, 52);
        assert!(matches!(
            objects.put_object_bytes(
                BUCKET,
                "budget/denied",
                &blocked_payload,
                ObjectCondition::Missing,
                b"denied",
            ),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            store.transaction(|tx| tx.put(b"budget/raw-denied", b"value")),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(!store.is_fenced());
        assert!(store.budget_stats().peak_bytes <= tight_limits.memory_bytes);

        // Releasing held memory immediately restores read/write admission; verify neither
        // denied write advanced generation or left half-committed metadata before retrying.
        drop(leases);
        assert_eq!(store.generation()?, gen_before);
        assert!(matches!(
            objects.head_object(BUCKET, "budget/denied"),
            Err(Error::NotFound)
        ));
        assert!(store.get(b"budget/raw-denied")?.is_none());

        let ok = objects
            .put_object_bytes(
                BUCKET,
                "budget/denied",
                &blocked_payload,
                ObjectCondition::Missing,
                b"restored",
            )?
            .into_info();
        assert_eq!(read_object(objects.as_ref(), &ok), blocked_payload);
        assert_eq!(
            read_object(objects.as_ref(), &objects.head_object(BUCKET, "seed/1")?),
            seed_payload
        );
    }

    // 2. Strict max_write_operations and max_write_bytes caps fail closed without corrupting state.
    let batch_limits = Limits {
        max_write_operations: 4,
        max_write_bytes: 32 * 1024,
        ..Limits::default()
    };
    let batch_path = create_image(dir.path(), "batch-cap.img", 16 << 20, Limits::default())?;
    {
        let pool = Pool::open(&[batch_path], batch_limits)?;
        let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
        store.transaction(|tx| tx.put(b"cap/base", b"baseline"))?;
        let gen_before = store.generation()?;

        // Exceed operation cap (5 > 4).
        let op_err = store
            .transaction(|tx| {
                for i in 0..5u8 {
                    tx.put(&[b'k', i], b"v")?;
                }
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(op_err, Error::ResourceExhausted(_)));

        // Exceed byte cap (40 KiB > 32 KiB).
        let big_val = vec![0xAB; 40 * 1024];
        let byte_err = store
            .transaction(|tx| tx.put(b"cap/oversized", &big_val))
            .unwrap_err();
        assert!(matches!(byte_err, Error::ResourceExhausted(_)));

        assert!(!store.is_fenced());
        assert_eq!(store.generation()?, gen_before);
        assert_eq!(
            store.get(b"cap/base")?.as_deref(),
            Some(b"baseline".as_slice())
        );
        assert!(store.get(b"cap/oversized")?.is_none());
        assert!(store.get(&[b'k', 0])?.is_none());

        // In-budget write immediately succeeds.
        store.transaction(|tx| tx.put(b"cap/ok", &vec![0xCD; 8 * 1024]))?;
        assert_eq!(store.get(b"cap/ok")?.unwrap().len(), 8 * 1024);
    }

    // 3. Hard QuotaEnforcer cap fails closed and recovers after deletion + usage credit.
    let quota_path = create_image(dir.path(), "quota-cap.img", 16 << 20, Limits::default())?;
    {
        let pool = Pool::open(&[quota_path], Limits::default())?;
        let objects = pool.offline_user_objects();
        let enforcer = QuotaEnforcer::new();
        let scope = QuotaScope::bucket("strict-cap");
        enforcer.set_rule(
            scope.clone(),
            QuotaRule {
                soft_bytes: Some(192 * 1024),
                hard_bytes: Some(256 * 1024),
                max_iops: None,
                max_bandwidth_bps: None,
                warn_at_pct: 75,
            },
            1_000,
        )?;

        let chunk_sz = 128 * 1024u64;
        for (i, key) in ["q/1", "q/2"].into_iter().enumerate() {
            let adm = enforcer.admit_write(&scope, chunk_sz, chunk_sz, chunk_sz, 1_000)?;
            assert!(adm.is_allowed());
            let data = pattern_bytes(chunk_sz as usize, 70 + i as u64);
            objects.put_object_bytes(BUCKET, key, &data, ObjectCondition::Missing, b"q")?;
            enforcer.apply_usage_delta(&scope, chunk_sz as i64, chunk_sz as i64)?;
        }

        // 3rd object exceeds hard cap -> fail closed before touching pool.
        let denied = enforcer.admit_write(&scope, chunk_sz, chunk_sz, chunk_sz, 1_000)?;
        assert_eq!(denied.capacity, QuotaDecision::RejectHardLimit);
        assert!(!denied.is_allowed());
        assert!(matches!(
            objects.head_object(BUCKET, "q/3"),
            Err(Error::NotFound)
        ));

        // Free space by deleting q/1 and crediting usage -> q/3 admitted and committed cleanly.
        objects.delete_object(BUCKET, "q/1", ObjectCondition::Any)?;
        enforcer.apply_usage_delta(&scope, -(chunk_sz as i64), -(chunk_sz as i64))?;
        let allowed = enforcer.admit_write(&scope, chunk_sz, chunk_sz, chunk_sz, 1_000)?;
        assert!(allowed.is_allowed());
        let data3 = pattern_bytes(chunk_sz as usize, 73);
        let obj3 = objects
            .put_object_bytes(BUCKET, "q/3", &data3, ObjectCondition::Missing, b"q3")?
            .into_info();
        enforcer.apply_usage_delta(&scope, chunk_sz as i64, chunk_sz as i64)?;
        assert_eq!(read_object(objects.as_ref(), &obj3), data3);
        assert_eq!(enforcer.usage(&scope)?.logical_bytes, 2 * chunk_sz);
    }
    Ok(())
}

#[test]
fn injected_io_faults_during_object_publication_fence_and_recover_atomically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let v1 = pattern_bytes(48 * 1024, 301);
    let v2 = pattern_bytes(48 * 1024, 302);
    let v3 = pattern_bytes(32 * 1024, 303);

    for (label, event, action) in [
        ("fail-before-1", 1, FaultAction::FailBefore),
        ("fail-after-1", 1, FaultAction::FailAfter),
        ("tear-1", 1, FaultAction::Tear { bytes: 17 }),
    ] {
        let path = dir.path().join(format!("io-fault-{label}.img"));
        {
            let pool = Pool::create_image(&path, 16 << 20, limits.clone())?;
            let objects = pool.offline_user_objects();
            objects.put_object_bytes(BUCKET, "alpha", &v1, ObjectCondition::Missing, b"v1")?;

            // Arm deterministic device I/O fault on the next write transaction.
            {
                let raw = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
                let mut tx = raw.begin_write()?;
                tx.inject_fault(Some(FaultInjection { event, action }))?;
                tx.abort()?;
            }

            let res = objects
                .put_object_bytes(BUCKET, "alpha", &v2, ObjectCondition::Any, b"v2")
                .and_then(|_| {
                    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                        .flush_delta_overlay()
                });
            assert!(res.is_err(), "expected I/O fault failure for {label}");
            assert!(
                pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .is_fenced(),
                "store must fail-closed and fence writer after I/O fault: {label}"
            );
            // Any follow-up write on the fenced handle MUST be rejected.
            assert!(
                objects
                    .put_object_bytes(BUCKET, "beta", &v3, ObjectCondition::Missing, b"beta")
                    .is_err(),
                "fenced pool must refuse subsequent writes: {label}"
            );
        }

        // Reopen pool cleanly: "alpha" is atomically either v1 or v2 (never torn/corrupted),
        // "beta" does not exist, and new writes resume cleanly!
        let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
        let objects = pool.offline_user_objects();
        let alpha = objects.head_object(BUCKET, "alpha")?;
        let actual = read_object(objects.as_ref(), &alpha);
        assert!(
            actual == v1 || actual == v2,
            "recovered object must be atomically v1 or v2: {label}"
        );
        assert!(matches!(
            objects.head_object(BUCKET, "beta"),
            Err(Error::NotFound)
        ));

        let beta = objects
            .put_object_bytes(
                BUCKET,
                "beta",
                &v3,
                ObjectCondition::Missing,
                b"post-recovery",
            )?
            .into_info();
        assert_eq!(read_object(objects.as_ref(), &beta), v3);
        assert!(pool.metadata().scan_outbox(None, 128)?.is_empty());
    }
    Ok(())
}
