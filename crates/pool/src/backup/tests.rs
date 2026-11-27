use super::*;

#[test]
fn schedule_evaluator_is_due_and_prunes_by_count_and_age() -> Result<()> {
    let policy = SnapshotSchedulePolicy {
        policy_id: "daily-vol".into(),
        dataset_id: 7,
        interval_secs: 3600,
        keep_last: 2,
        max_age_secs: Some(7200),
        enabled: true,
    };
    let snaps = vec![
        SnapshotRecord {
            snapshot_id: "s-old-1".into(),
            dataset_id: 7,
            created_at_ms: 1_000_000,
            generation: 1,
            size_bytes: 100,
        },
        SnapshotRecord {
            snapshot_id: "s-mid-2".into(),
            dataset_id: 7,
            created_at_ms: 5_000_000,
            generation: 2,
            size_bytes: 100,
        },
        SnapshotRecord {
            snapshot_id: "s-new-3".into(),
            dataset_id: 7,
            created_at_ms: 8_000_000,
            generation: 3,
            size_bytes: 100,
        },
        SnapshotRecord {
            snapshot_id: "other-ds".into(),
            dataset_id: 99,
            created_at_ms: 100,
            generation: 1,
            size_bytes: 100,
        },
    ];

    // At now_ms = 11_600_000 (3600s after s-new-3), snapshot is due, and s-old-1 is pruned.
    let eval = SnapshotScheduleEvaluator::evaluate(&policy, &snaps, 11_600_000)?;
    assert!(eval.due);
    assert_eq!(eval.retain_ids, vec!["s-new-3", "s-mid-2"]);
    assert_eq!(eval.prune_ids, vec!["s-old-1"]);

    // At now_ms = 12_200_000, s-mid-2 (5_000_000) is 7_200_000ms old -> pruned by max_age_secs.
    let eval2 = SnapshotScheduleEvaluator::evaluate(&policy, &snaps, 12_200_000)?;
    assert_eq!(eval2.retain_ids, vec!["s-new-3"]);
    assert_eq!(eval2.prune_ids, vec!["s-mid-2", "s-old-1"]);
    Ok(())
}

#[test]
fn incremental_backup_dedups_delta_verifies_and_fails_closed_on_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let engine = IncrementalBackupEngine::open(dir.path(), 1024)?;

    let mut payload_v1 = vec![0xAAu8; 3072]; // 3 blocks of 1024 bytes
    payload_v1[1024..2048].fill(0xBB);
    payload_v1[2048..3072].fill(0xCC);

    let m1 = engine.create_backup(
        "snap-1",
        None,
        1_000,
        &[BackupObjectInput {
            dataset_id: 1,
            key: "db/data.bin".into(),
            generation: 1,
            payload: payload_v1.clone(),
        }],
    )?;
    assert_eq!(m1.copied_chunk_count, 3);
    assert_eq!(m1.inherited_chunk_count, 0);
    assert_eq!(m1.copied_bytes, 3072);

    // Mutate only block 1 in v2; blocks 0 and 2 must be inherited without copying!
    let mut payload_v2 = payload_v1.clone();
    payload_v2[1024..2048].fill(0xDD);
    let m2 = engine.create_backup(
        "snap-2",
        Some("snap-1"),
        2_000,
        &[BackupObjectInput {
            dataset_id: 1,
            key: "db/data.bin".into(),
            generation: 2,
            payload: payload_v2.clone(),
        }],
    )?;
    assert_eq!(m2.inherited_chunk_count, 2);
    assert_eq!(m2.copied_chunk_count, 1);
    assert_eq!(m2.copied_bytes, 1024);

    let vr = engine.verify_backup("snap-2")?;
    assert_eq!(vr.verified_snapshots, 2);
    assert_eq!(vr.verified_chunks, 4);

    // PITR restore at timestamp 1_500 -> restores snap-1; at 2_500 -> restores snap-2.
    let r1 = engine.restore_pitr(PitrTarget::TimestampMs(1_500))?;
    assert_eq!(r1.snapshot_id, "snap-1");
    assert_eq!(r1.objects[0].payload, payload_v1);

    let r2 = engine.restore_pitr(PitrTarget::TimestampMs(2_500))?;
    assert_eq!(r2.snapshot_id, "snap-2");
    assert_eq!(r2.objects[0].payload, payload_v2);

    // Corrupt 1 byte inside snap-1's chunks.bundle -> both verify_backup and restore_pitr MUST fail closed!
    let bundle_path = engine.snapshot_dir("snap-1").join("chunks.bundle");
    let mut bytes = fs::read(&bundle_path)?;
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&bundle_path, bytes)?;

    assert!(matches!(
        engine.verify_backup("snap-2"),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        engine.restore_pitr(PitrTarget::SnapshotId("snap-2".into())),
        Err(Error::Corruption(_))
    ));
    Ok(())
}
