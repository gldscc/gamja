use contracts::{
    BlobPort,
    branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
    security_shield::ShieldPolicy,
};
use model::{DatasetId, Error, ObjectCondition, ObjectReference};
use pool::{
    BackupObjectInput, Pool, SealWormSnapshotReq, ShieldDetector,
    branch::BranchStore,
    gc::{
        Options as GcOptions, collect,
        online::{OnlineGcConfig, OnlineGcEngine},
    },
};
use std::{io::Cursor, sync::Arc, time::Duration};

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push(x as u8);
    }
    out
}

#[test]
fn worm_lock_fail_closed_immutability_tamper_detection_and_reopen_durability() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("worm.img");
    let clean_a = b"invoice_id,amount\n1001,45000\n1002,89000\n".repeat(64);
    let clean_b = vec![0x42u8; 96 * 1024]; // multi-block (> 32 KiB)

    {
        let pool = Pool::create_image(&img, 128 << 20, volume::Limits::default()).unwrap();
        let worm = pool.worm_lock_store();
        let base_gen = worm.capture_baseline_snapshot().unwrap();

        let lock = worm
            .seal_worm_snapshot(&SealWormSnapshotReq {
                lock_id: "worm-inc-1".into(),
                scope: "bucket:finance".into(),
                snapshot_id: "snap-pre-attack".into(),
                branch_id: None,
                base_generation: base_gen,
                sealed_at_ms: 1_000_000,
                retain_secs: 3600,
                reason: "ransomware suspected".into(),
                principal_id: "user:mallory".into(),
                sealed_by: "native-decision-engine".into(),
                objects: vec![
                    BackupObjectInput {
                        dataset_id: 1,
                        key: "ledger/2026.csv".into(),
                        generation: 1,
                        payload: clean_a.clone(),
                    },
                    BackupObjectInput {
                        dataset_id: 1,
                        key: "ledger/archive.bin".into(),
                        generation: 2,
                        payload: clean_b.clone(),
                    },
                ],
                pinned_receipts: Vec::new(),
            })
            .unwrap();

        assert_eq!(lock.retain_until_ms, 4_600_000);
        assert!(!lock.can_expire_at(4_599_999));
        assert!(lock.can_expire_at(4_600_000));

        // WORM cannot be overwritten once sealed.
        let dup_err = worm
            .seal_worm_snapshot(&SealWormSnapshotReq {
                lock_id: "worm-inc-1".into(),
                scope: "bucket:finance".into(),
                snapshot_id: "snap-other".into(),
                branch_id: None,
                base_generation: base_gen,
                sealed_at_ms: 1_000_100,
                retain_secs: 10,
                reason: "overwrite attempt".into(),
                principal_id: "user:mallory".into(),
                sealed_by: "attacker".into(),
                objects: Vec::new(),
                pinned_receipts: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(dup_err, Error::Conflict(_)));

        // Fail-closed deletion before retain_until_ms.
        assert!(matches!(
            worm.delete_or_expire_worm_lock("worm-inc-1", 1_000_000),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            worm.delete_or_expire_worm_lock("worm-inc-1", 4_599_999),
            Err(Error::Unauthorized)
        ));
    }

    // Reopen Pool: lock survives, still refuses early delete, and restores losslessly.
    let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let worm = pool.worm_lock_store();
    assert!(matches!(
        worm.delete_or_expire_worm_lock("worm-inc-1", 4_599_999),
        Err(Error::Unauthorized)
    ));

    let restored = worm.restore_from_worm_lock("worm-inc-1").unwrap();
    assert_eq!(restored.verified_objects, 2);
    assert_eq!(restored.objects[0].key, "ledger/2026.csv");
    assert_eq!(restored.objects[0].payload, clean_a);
    assert_eq!(restored.objects[1].key, "ledger/archive.bin");
    assert_eq!(restored.objects[1].payload, clean_b);

    // Tamper 1 byte in a stored WORM block -> restore MUST fail closed with Error::Corruption.
    let snap = pool.raw_store().snapshot().unwrap();
    let blk_page = snap.scan_prefix(b"\x82worm_blk/", None, 4).unwrap();
    let (blk_key, mut blk_val) = blk_page.entries[0].clone();
    drop(blk_page);
    drop(snap);
    blk_val[0] ^= 0xFF;
    pool.raw_store()
        .transaction(|tx| tx.put(&blk_key, &blk_val))
        .unwrap();
    assert!(matches!(
        worm.restore_from_worm_lock("worm-inc-1"),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn worm_lock_protects_receipts_and_branches_from_offline_and_online_gc_until_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("worm-gc.img");
    let pool = Pool::create_image(&img, 320 << 20, volume::Limits::default()).unwrap();
    let objects = pool.user_objects();

    let clean_payload = pseudo_random_bytes(256 * 1024, 9001);
    let obj_info = objects
        .put_object(
            DatasetId(1),
            "critical/db.sqlite",
            &mut Cursor::new(&clean_payload),
            ObjectCondition::Missing,
            b"clean",
        )
        .unwrap();
    let ObjectReference::Blob(clean_receipt) = obj_info.reference else {
        panic!("expected native Blob receipt");
    };

    let worm = pool.worm_lock_store();
    let base_gen = worm.capture_baseline_snapshot().unwrap();

    // Also test WORM-locked COW branch protection against delete_branch.
    let branch_store = BranchStore::new(pool.raw_store());
    let recovery_branch = BranchId::parse("worm/pre-attack").unwrap();
    branch_store
        .create_branch(&CreateBranchReq {
            branch_id: recovery_branch.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("finance".into()),
            as_of: None,
        })
        .unwrap();

    worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: "worm-gc-1".into(),
        scope: "bucket:finance".into(),
        snapshot_id: "snap-gc-1".into(),
        branch_id: Some(recovery_branch.as_str().to_owned()),
        base_generation: base_gen,
        sealed_at_ms: 10_000,
        retain_secs: 60,
        reason: "worm gc pin test".into(),
        principal_id: "user:mallory".into(),
        sealed_by: "native-decision-engine".into(),
        objects: vec![BackupObjectInput {
            dataset_id: 1,
            key: "critical/db.sqlite".into(),
            generation: obj_info.generation,
            payload: clean_payload.clone(),
        }],
        pinned_receipts: vec![clean_receipt.clone()],
    })
    .unwrap();

    // Attacker deletes/overwrites the live object on main so metadata drops clean_receipt.
    objects
        .put_object(
            DatasetId(1),
            "critical/db.sqlite",
            &mut Cursor::new(b"ENCRYPTED_BY_RANSOMWARE"),
            ObjectCondition::Any,
            b"evil",
        )
        .unwrap();

    // Branch deletion is fail-closed while WORM lock is active.
    assert!(matches!(
        branch_store.delete_branch(&DeleteBranchReq {
            branch_id: recovery_branch.clone(),
        }),
        Err(Error::Unauthorized)
    ));

    // Online GC must NOT reclaim clean_receipt while WORM lock is active.
    let online_gc = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default()).unwrap();
    let online_report = online_gc
        .run_once(contracts::agent::OnlineGcRequest::default())
        .unwrap();
    assert!(online_report.ran);

    // Offline GC must ALSO retain clean_receipt while WORM lock is active.
    drop((online_gc, objects, branch_store, worm));
    pool.drain(Duration::from_secs(2)).unwrap();
    collect(&pool, GcOptions::default()).unwrap();
    drop(pool);

    // Reopen the pool after drain/collect to inspect retained data and later expire the WORM lock.
    let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let mut read_back = Vec::new();
    pool.blob()
        .read_range(
            &clean_receipt,
            0,
            clean_receipt.logical_bytes,
            &mut read_back,
        )
        .unwrap();
    assert_eq!(read_back, clean_payload);

    let worm = pool.worm_lock_store();
    let branch_store = BranchStore::new(pool.raw_store());

    // Once retention expires (now_ms >= 70_000), WORM lock deletes cleanly and GC reclaims receipt.
    assert!(matches!(
        worm.delete_or_expire_worm_lock("worm-gc-1", 69_999),
        Err(Error::Unauthorized)
    ));
    worm.delete_or_expire_worm_lock("worm-gc-1", 70_000)
        .unwrap();

    branch_store
        .delete_branch(&DeleteBranchReq {
            branch_id: recovery_branch,
        })
        .unwrap();

    drop((branch_store, worm));
    pool.drain(Duration::from_secs(2)).unwrap();
    collect(&pool, GcOptions::default()).unwrap();
    drop(pool);

    let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    assert!(matches!(
        pool.blob().read_range(
            &clean_receipt,
            0,
            clean_receipt.logical_bytes,
            &mut Vec::new()
        ),
        Err(Error::NotFound)
    ));
}

#[test]
fn end_to_end_shield_detection_worm_seal_and_lossless_pool_restore() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("e2e-restore.img");
    let pool = Arc::new(Pool::create_image(&img, 128 << 20, volume::Limits::default()).unwrap());
    let objects = pool.user_objects();

    // 1. Write clean compressible files.
    let clean_files: Vec<(String, Vec<u8>)> = (0..12)
        .map(|i| {
            let key = format!("docs/report-{i:02}.csv");
            let body = format!("row,val\nalpha,{i}\nbeta,{}\n", i * 100)
                .repeat(128)
                .into_bytes();
            objects
                .put_object(
                    DatasetId(1),
                    &key,
                    &mut Cursor::new(&body),
                    ObjectCondition::Missing,
                    b"text/csv",
                )
                .unwrap();
            (key, body)
        })
        .collect();

    // Capture pre-infection baseline.
    let worm = pool.worm_lock_store();
    let pre_infection_gen = worm.capture_baseline_snapshot().unwrap();
    let baseline_inputs: Vec<BackupObjectInput> = clean_files
        .iter()
        .map(|(k, v)| BackupObjectInput {
            dataset_id: 1,
            key: k.clone(),
            generation: pre_infection_gen,
            payload: v.clone(),
        })
        .collect();

    // 2. Simulate AES-encrypted overwrite burst -> ShieldDetector triggers alert.
    let detector = ShieldDetector::new(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 8,
        min_burst_bytes: 256 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: Vec::new(),
    })
    .unwrap();
    detector.set_pre_infection_generation(pre_infection_gen);

    let mut alert = None;
    for (idx, (key, _)) in clean_files.iter().enumerate() {
        let encrypted = pseudo_random_bytes(64 * 1024, 700 + idx as u64);
        objects
            .put_object(
                DatasetId(1),
                key,
                &mut Cursor::new(&encrypted),
                ObjectCondition::Any,
                b"encrypted",
            )
            .unwrap();
        if alert.is_none() {
            alert = detector.record_write(contracts::shield::WriteObservation {
                principal: "user:attacker",
                bucket: "docs",
                key,
                magic: &encrypted[..4],
                raw_bytes: encrypted.len() as u64,
                compressed_bytes: encrypted.len() as u64,
                is_overwrite_or_delete: true,
                now_ms: 2_000_000 + idx as u64 * 5,
            });
        }
    }
    let alert = alert.expect("encrypted overwrite burst must trigger ransomware alert");
    assert_eq!(alert.pre_infection_generation, pre_infection_gen);

    // 3. Seal WORM snapshot over pre-infection baseline and verify 100% lossless restore into Pool.
    worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: "worm-e2e-1".into(),
        scope: "bucket:docs".into(),
        snapshot_id: "snap-e2e-pre".into(),
        branch_id: None,
        base_generation: alert.pre_infection_generation,
        sealed_at_ms: alert.detected_at_ms,
        retain_secs: 86_400,
        reason: "ransomware suspected".into(),
        principal_id: alert.principal_id,
        sealed_by: "native-decision-engine".into(),
        objects: baseline_inputs,
        pinned_receipts: Vec::new(),
    })
    .unwrap();

    let restored = worm
        .restore_into_object_service("worm-e2e-1", objects.as_ref())
        .unwrap();
    assert_eq!(restored.verified_objects, clean_files.len());

    for (key, expected) in &clean_files {
        let info = objects.head_object(DatasetId(1), key).unwrap();
        let mut actual = Vec::new();
        objects.get_range(&info, 0, info.size, &mut actual).unwrap();
        assert_eq!(&actual, expected, "lossless restore mismatch for {key}");
    }
}

#[test]
fn shield_boundaries_zero_fp_creates_and_definite_delete_locked_worm_seal() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("shield-boundaries.img");
    let pool = Arc::new(Pool::create_image(&img, 128 << 20, volume::Limits::default()).unwrap());
    let objects = pool.user_objects();
    let worm = pool.worm_lock_store();

    let clean_files: Vec<(String, Vec<u8>)> = (0..8)
        .map(|i| {
            let key = format!("finance/ledger-{i:02}.csv");
            let body = format!("acct,amount\nA{i},{}\n", i * 500)
                .repeat(128)
                .into_bytes();
            objects
                .put_object(
                    DatasetId(1),
                    &key,
                    &mut Cursor::new(&body),
                    ObjectCondition::Missing,
                    b"text/csv",
                )
                .unwrap();
            (key, body)
        })
        .collect();
    let pre_infection_gen = worm.capture_baseline_snapshot().unwrap();
    let baseline_inputs: Vec<BackupObjectInput> = clean_files
        .iter()
        .map(|(k, v)| BackupObjectInput {
            dataset_id: 1,
            key: k.clone(),
            generation: pre_infection_gen,
            payload: v.clone(),
        })
        .collect();

    let detector = ShieldDetector::new(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 8,
        min_burst_bytes: 256 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: vec!["svc:restic-backup".into()],
        exempt_buckets: vec!["cold-archives".into()],
    })
    .unwrap();
    detector.set_pre_infection_generation(pre_infection_gen);

    // 1. Bulk new encrypted archive Create -> 0 alerts.
    for i in 0..16u64 {
        let encrypted = pseudo_random_bytes(64 * 1024, 10 + i);
        assert!(
            detector
                .record_write(contracts::shield::WriteObservation {
                    principal: "user:backup-agent",
                    bucket: "finance",
                    key: &format!("restic/data/{i:02x}/chunk-{i}.bin"),
                    magic: &encrypted[..4],
                    raw_bytes: encrypted.len() as u64,
                    compressed_bytes: encrypted.len() as u64,
                    is_overwrite_or_delete: false,
                    now_ms: 1_000_000 + i,
                })
                .is_none()
        );
    }

    // 2. Normal compressible document overwrites -> 0 alerts.
    for (i, (key, body)) in clean_files.iter().enumerate() {
        assert!(
            detector
                .record_write(contracts::shield::WriteObservation {
                    principal: "user:editor",
                    bucket: "finance",
                    key,
                    magic: &body[..4],
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 8 * 1024,
                    is_overwrite_or_delete: true,
                    now_ms: 1_010_000 + i as u64,
                })
                .is_none()
        );
    }

    // 3. Exempt principal & exempt bucket -> 0 alerts even on destructive .locked burst.
    for i in 0..10u64 {
        assert!(
            detector
                .record_write(contracts::shield::WriteObservation {
                    principal: "svc:restic-backup",
                    bucket: "finance",
                    key: &format!("vault/item-{i}.locked"),
                    magic: b"\xab\xcd\xef\x01",
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 64 * 1024,
                    is_overwrite_or_delete: true,
                    now_ms: 1_020_000 + i,
                })
                .is_none()
        );
        assert!(
            detector
                .record_write(contracts::shield::WriteObservation {
                    principal: "user:anyone",
                    bucket: "cold-archives",
                    key: &format!("snap-{i}.locked"),
                    magic: b"\xab\xcd\xef\x01",
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 64 * 1024,
                    is_overwrite_or_delete: true,
                    now_ms: 1_020_100 + i,
                })
                .is_none()
        );
    }
    assert_eq!(detector.suspected_alerts_total(), 0);

    // 4. Definite ransomware: DELETE originals + upload .locked new keys -> alert + WORM seal + restore.
    let mut alert = None;
    for (idx, (key, _)) in clean_files.iter().enumerate() {
        objects
            .delete_object(DatasetId(1), key, ObjectCondition::Any)
            .unwrap();
        detector.record_delete("user:mallory", "finance", key, 2_000_000 + idx as u64);

        let locked_key = format!("{key}.locked");
        let encrypted = pseudo_random_bytes(64 * 1024, 500 + idx as u64);
        objects
            .put_object(
                DatasetId(1),
                &locked_key,
                &mut Cursor::new(&encrypted),
                ObjectCondition::Missing,
                b"locked",
            )
            .unwrap();
        if alert.is_none() {
            alert = detector.record_write(contracts::shield::WriteObservation {
                principal: "user:mallory",
                bucket: "finance",
                key: &locked_key,
                magic: &encrypted[..4],
                raw_bytes: encrypted.len() as u64,
                compressed_bytes: encrypted.len() as u64,
                is_overwrite_or_delete: false,
                now_ms: 2_000_100 + idx as u64,
            });
        }
    }

    let alert = alert.expect("delete + .locked chain must emit definite ransomware alert");
    assert!(alert.has_definite_ransomware_signal());
    assert_eq!(alert.delete_ops, 8);
    assert_eq!(alert.extension_mutated_ops, 8);

    worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: "worm-definite-1".into(),
        scope: "bucket:finance".into(),
        snapshot_id: "snap-definite-pre".into(),
        branch_id: None,
        base_generation: alert.pre_infection_generation,
        sealed_at_ms: alert.detected_at_ms,
        retain_secs: 86_400,
        reason: "definite ransomware signal".into(),
        principal_id: alert.principal_id,
        sealed_by: "native-decision-engine".into(),
        objects: baseline_inputs,
        pinned_receipts: Vec::new(),
    })
    .unwrap();

    let restored = worm
        .restore_into_object_service("worm-definite-1", objects.as_ref())
        .unwrap();
    assert_eq!(restored.verified_objects, clean_files.len());
    for (key, expected) in &clean_files {
        let info = objects.head_object(DatasetId(1), key).unwrap();
        let mut actual = Vec::new();
        objects.get_range(&info, 0, info.size, &mut actual).unwrap();
        assert_eq!(&actual, expected);
    }
}
