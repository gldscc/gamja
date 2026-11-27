use model::{DatasetId, Error, ObjectCondition};
use pool::{
    BackupObjectInput, IlmAction, IlmEvaluator, IlmObject, IlmRule, IlmStorageClass,
    IncrementalBackupEngine, OPS_KEY_PREFIX, PitrTarget, Pool, QuotaDecision, QuotaEnforcer,
    QuotaRule, QuotaScope, RateLimitDecision, RollupResolution, SnapshotRecord,
    SnapshotScheduleEvaluator, SnapshotSchedulePolicy, TELEMETRY_RING_CAPACITY_BYTES,
    TelemetryRingBuffer, TelemetryRollupStore, TelemetrySample,
};
use std::{
    fs::{self, OpenOptions},
    io::{Cursor, Seek, SeekFrom, Write},
    sync::Arc,
    thread,
};

#[test]
fn telemetry_ring_default_ceiling_and_pool_ops_namespace_coexist_with_objects_and_gc() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default()).unwrap();

    // Put a user object and verify Pool + Rollups under b"\x82ops/" coexist cleanly.
    let body = vec![0x55u8; 4096];
    pool.user_objects()
        .put_object(
            DatasetId(1),
            "tenant-a/report.bin",
            &mut Cursor::new(&body),
            ObjectCondition::Missing,
            b"meta",
        )
        .unwrap();

    let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("telemetry-state")).unwrap());
    assert_eq!(ring.capacity_bytes(), TELEMETRY_RING_CAPACITY_BYTES);
    assert_eq!(TELEMETRY_RING_CAPACITY_BYTES, 32 * 1024 * 1024);

    let store = pool.raw_store();
    let rollups = TelemetryRollupStore::new(store.clone(), ring);
    rollups
        .record_sample(TelemetrySample::point("pool_ops_bytes", 120_000, 4096))
        .unwrap();
    let report = rollups.downsample_and_prune(180_000).unwrap();
    assert_eq!(report.flushed_1m, 1);
    assert_eq!(report.written_5m, 1);
    assert_eq!(report.written_1h, 1);

    // Verify keys live strictly under b"\x82ops/".
    let snap = store.snapshot().unwrap();
    let mut rows = snap.export(Some(OPS_KEY_PREFIX)).unwrap();
    let mut ops_keys = 0usize;
    while let Some(row) = rows.next_row().unwrap() {
        if !row.key().starts_with(OPS_KEY_PREFIX) {
            break;
        }
        ops_keys += 1;
    }
    assert_eq!(ops_keys, 3);
    drop(rows);

    // Online/offline Pool scrub & roots traversal must tolerate b"\x82ops/" cleanly.
    let scrubber = pool::BitRotScrubber::new(store).unwrap();
    let scrub_report = scrubber.scrub_extents().unwrap();
    assert_eq!(scrub_report.corruptions_detected, 0);
}

#[test]
fn incremental_backup_chain_from_pool_objects_pitr_and_manifest_tamper_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let engine = IncrementalBackupEngine::open(dir.path().join("backups"), 512).unwrap();

    let v1_a = vec![1u8; 1536];
    let v1_b = vec![2u8; 512];
    let m1 = engine
        .create_backup(
            "snap-001",
            None,
            10_000,
            &[
                BackupObjectInput {
                    dataset_id: 1,
                    key: "alpha".into(),
                    generation: 1,
                    payload: v1_a.clone(),
                },
                BackupObjectInput {
                    dataset_id: 1,
                    key: "beta".into(),
                    generation: 1,
                    payload: v1_b.clone(),
                },
            ],
        )
        .unwrap();
    assert_eq!(m1.copied_chunk_count, 2); // 3 identical 512B blocks of 1u8 dedup to 1 + 1 block of 2u8

    let mut v2_a = v1_a.clone();
    v2_a[512..1024].fill(9);
    let m2 = engine
        .create_backup(
            "snap-002",
            Some("snap-001"),
            20_000,
            &[
                BackupObjectInput {
                    dataset_id: 1,
                    key: "alpha".into(),
                    generation: 2,
                    payload: v2_a.clone(),
                },
                BackupObjectInput {
                    dataset_id: 1,
                    key: "beta".into(),
                    generation: 1,
                    payload: v1_b.clone(),
                },
            ],
        )
        .unwrap();
    assert_eq!(m2.copied_chunk_count, 1);
    assert_eq!(m2.inherited_chunk_count, 3);

    let restored = engine
        .restore_pitr(PitrTarget::TimestampMs(25_000))
        .unwrap();
    assert_eq!(restored.snapshot_id, "snap-002");
    assert_eq!(restored.objects[0].payload, v2_a);
    assert_eq!(restored.objects[1].payload, v1_b);

    // Tamper manifest timestamp -> must fail closed with Error::Corruption.
    let manifest_path = engine.snapshot_dir("snap-002").join("manifest.json");
    let raw = fs::read_to_string(&manifest_path).unwrap();
    let tampered = raw.replace("20000", "20001");
    fs::write(&manifest_path, tampered).unwrap();
    assert!(matches!(
        engine.verify_backup("snap-002"),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        engine.restore_pitr(PitrTarget::SnapshotId("snap-002".into())),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn quota_concurrent_token_bucket_and_schedule_ilm_integration() {
    let enforcer = Arc::new(QuotaEnforcer::new());
    let scope = QuotaScope::tenant("t-100");
    enforcer
        .set_rule(
            scope.clone(),
            QuotaRule {
                soft_bytes: Some(10_000),
                hard_bytes: Some(12_000),
                max_iops: Some(10),
                max_bandwidth_bps: Some(10_000),
                warn_at_pct: 80,
            },
            1_000,
        )
        .unwrap();

    // 4 threads race to consume 10 available IOPS tokens at t=1_000; exact sum of allowed == 10.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let e = enforcer.clone();
        let s = scope.clone();
        handles.push(thread::spawn(move || {
            let mut ok = 0usize;
            for _ in 0..5 {
                let adm = e.admit_write(&s, 100, 100, 100, 1_000).unwrap();
                if adm.is_allowed() {
                    ok += 1;
                } else {
                    assert!(matches!(
                        adm.iops_limit,
                        RateLimitDecision::Throttled { .. }
                    ));
                }
            }
            ok
        }));
    }
    let total_allowed: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(total_allowed, 10);

    enforcer.apply_usage_delta(&scope, 8_000, 8_000).unwrap();
    assert_eq!(
        enforcer.check_capacity(&scope, 100, 100).unwrap(),
        QuotaDecision::WarnNearSoft
    );
    assert_eq!(
        enforcer.check_capacity(&scope, 4_001, 4_001).unwrap(),
        QuotaDecision::RejectHardLimit
    );

    let policy = SnapshotSchedulePolicy {
        policy_id: "hourly".into(),
        dataset_id: 42,
        interval_secs: 3600,
        keep_last: 1,
        max_age_secs: None,
        enabled: true,
    };
    let eval = SnapshotScheduleEvaluator::evaluate(
        &policy,
        &[SnapshotRecord {
            snapshot_id: "s1".into(),
            dataset_id: 42,
            created_at_ms: 0,
            generation: 1,
            size_bytes: 512,
        }],
        3_600_000,
    )
    .unwrap();
    assert!(eval.due);
    assert_eq!(eval.retain_ids, vec!["s1"]);

    let ilm = IlmEvaluator::evaluate(
        &[IlmRule {
            id: "cold-7d".into(),
            prefix: "".into(),
            action: IlmAction::TransitionCold { after_days: 7 },
            enabled: true,
        }],
        &[
            IlmObject {
                dataset_id: 42,
                key: "\u{0082}ops/5m/bucket".into(),
                created_at_ms: 0,
                size_bytes: 10,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 42,
                key: "user/data.parquet".into(),
                created_at_ms: 0,
                size_bytes: 4096,
                storage_class: IlmStorageClass::Hot,
            },
        ],
        8 * 86_400_000,
    );
    assert_eq!(ilm.skipped_internal, 1);
    assert_eq!(ilm.to_cold.len(), 1);
    assert_eq!(ilm.to_cold[0].key, "user/data.parquet");
}

#[test]
fn rollup_store_downsamples_1m_5m_1h_prunes_ttl_and_falls_back_nonblocking() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("ops.img"),
        64 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let store = pool.raw_store();
    let ring = Arc::new(
        TelemetryRingBuffer::open_with_capacity(dir.path().join("state"), 64 * 1024).unwrap(),
    );
    let rollups = TelemetryRollupStore::new(store.clone(), ring.clone());

    rollups
        .record_sample(TelemetrySample::point("s3_get_latency_us", 60_000, 100))
        .unwrap();
    rollups
        .record_sample(TelemetrySample::point("s3_get_latency_us", 65_000, 200))
        .unwrap();
    rollups
        .record_sample(TelemetrySample::point("s3_get_latency_us", 120_000, 300))
        .unwrap();

    let r1 = rollups.downsample_and_prune(180_000).unwrap();
    assert_eq!(r1.flushed_1m, 2);
    assert_eq!(r1.written_5m, 1);
    assert_eq!(r1.written_1h, 1);

    let b1 = rollups
        .query(
            RollupResolution::OneMinute,
            Some("s3_get_latency_us"),
            0,
            200_000,
            10,
        )
        .unwrap();
    assert_eq!(b1.len(), 2);
    assert_eq!(b1[0].sum, 300);
    assert_eq!(b1[0].count, 2);

    let b5 = rollups
        .query(
            RollupResolution::FiveMinutes,
            Some("s3_get_latency_us"),
            0,
            300_000,
            10,
        )
        .unwrap();
    assert_eq!(b5.len(), 1);
    assert_eq!(b5[0].sum, 600);
    assert_eq!(b5[0].count, 3);
    assert_eq!(b5[0].min, 100);
    assert_eq!(b5[0].max, 300);

    let b1h = rollups
        .query(
            RollupResolution::OneHour,
            Some("s3_get_latency_us"),
            0,
            3_600_000,
            10,
        )
        .unwrap();
    assert_eq!(b1h.len(), 1);
    assert_eq!(b1h[0].sum, 600);

    // Non-blocking fallback to telemetry.ring when store writer is congested!
    let _active_tx = store.begin_write().unwrap();
    rollups
        .record_sample(TelemetrySample::point("s3_put_iops", 240_000, 42))
        .unwrap();
    let fallback = rollups.flush_pending().unwrap();
    assert_eq!(fallback.flushed_to_store, 0);
    assert_eq!(fallback.spilled_to_ring, 1);
    assert_eq!(ring.read_recent(10).unwrap().len(), 1);
    drop(_active_tx);

    // Next flush drains ring fallback into Store and TTL prune removes expired 1m at 24h.
    let after_24h = 180_000 + pool::telemetry_ring::ROLLUP_1M_TTL_SECS * 1000;
    let r2 = rollups.downsample_and_prune(after_24h).unwrap();
    assert!(r2.pruned_1m >= 2);
    assert!(
        rollups
            .query(
                RollupResolution::OneMinute,
                Some("s3_get_latency_us"),
                0,
                200_000,
                10,
            )
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        rollups
            .query(
                RollupResolution::FiveMinutes,
                Some("s3_get_latency_us"),
                0,
                300_000,
                10,
            )
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        rollups
            .query(
                RollupResolution::OneHour,
                Some("s3_get_latency_us"),
                0,
                3_600_000,
                10,
            )
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn telemetry_ring_enforces_ceiling_wraps_cleanly_and_recovers_corrupted_tail() {
    let dir = tempfile::tempdir().unwrap();
    let cap = 4096usize;
    let ring = TelemetryRingBuffer::open_with_capacity(dir.path(), cap).unwrap();
    assert_eq!(ring.capacity_bytes(), cap);

    for i in 1..=80u64 {
        let payload = vec![(i & 0xff) as u8; 200];
        let seq = ring.append(1_000 + i, &payload).unwrap();
        assert_eq!(seq, i);
        assert!(ring.file_len().unwrap() <= cap as u64);
    }
    assert!(fs::metadata(ring.path()).unwrap().len() <= cap as u64);

    let recent = ring.read_recent(100).unwrap();
    assert!(!recent.is_empty());
    assert_eq!(recent.last().unwrap().seq, 80);
    assert!(recent.first().unwrap().seq > 1);
    for pair in recent.windows(2) {
        assert!(pair[0].seq < pair[1].seq);
    }
    drop(ring);

    let ring_path = dir.path().join("telemetry.ring");
    {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ring_path)
            .unwrap();
        file.seek(SeekFrom::End(0)).unwrap();
        file.write_all(b"TR01corrupt-partial-tail-bytes-that-must-be-skipped")
            .unwrap();
        file.sync_data().unwrap();
    }
    let reopened = TelemetryRingBuffer::open_with_capacity(dir.path(), cap).unwrap();
    assert!(reopened.file_len().unwrap() <= cap as u64);
    assert!(reopened.recovery_stats().corrupted_tails_skipped >= 1);
    let recovered = reopened.read_recent(100).unwrap();
    assert_eq!(recovered.last().unwrap().seq, 80);
    let next = reopened.append(9_999, b"after-recovery").unwrap();
    assert_eq!(next, 81);
}
