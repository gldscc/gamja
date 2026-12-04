#![allow(clippy::disallowed_methods)]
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
    let snap = |id: &str, dataset_id, created_at_ms, generation| SnapshotRecord {
        snapshot_id: id.into(),
        dataset_id,
        created_at_ms,
        generation,
        size_bytes: 100,
    };
    let snaps = [
        snap("s-old-1", 7, 1_000_000, 1),
        snap("s-mid-2", 7, 5_000_000, 2),
        snap("s-new-3", 7, 8_000_000, 3),
        snap("other-ds", 99, 100, 1),
    ];

    let eval = SnapshotScheduleEvaluator::evaluate(&policy, &snaps, 11_600_000)?;
    assert_eq!(
        (
            eval.due,
            eval.retain_ids.as_slice(),
            eval.prune_ids.as_slice()
        ),
        (
            true,
            &["s-new-3".into(), "s-mid-2".into()][..],
            &["s-old-1".into()][..]
        )
    );
    let eval2 = SnapshotScheduleEvaluator::evaluate(&policy, &snaps, 12_200_000)?;
    assert_eq!(
        (eval2.retain_ids.as_slice(), eval2.prune_ids.as_slice()),
        (
            &["s-new-3".into()][..],
            &["s-mid-2".into(), "s-old-1".into()][..]
        )
    );
    Ok(())
}

#[test]
fn incremental_backup_dedups_delta_verifies_and_fails_closed_on_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let engine = IncrementalBackupEngine::open(dir.path(), 1024)?;

    let mut payload_v1 = vec![0xAAu8; 3072];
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
    assert_eq!(
        (
            m1.copied_chunk_count,
            m1.inherited_chunk_count,
            m1.copied_bytes
        ),
        (3, 0, 3072)
    );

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
    assert_eq!(
        (
            m2.inherited_chunk_count,
            m2.copied_chunk_count,
            m2.copied_bytes
        ),
        (2, 1, 1024)
    );

    let vr = engine.verify_backup("snap-2")?;
    assert_eq!((vr.verified_snapshots, vr.verified_chunks), (2, 4));

    for (ts, id, expected) in [
        (1_500, "snap-1", &payload_v1),
        (2_500, "snap-2", &payload_v2),
    ] {
        let r = engine.restore_pitr(PitrTarget::TimestampMs(ts))?;
        assert_eq!(
            (r.snapshot_id.as_str(), &r.objects[0].payload),
            (id, expected)
        );
    }

    let bundle = engine.snapshot_dir("snap-1").join("chunks.bundle");
    #[allow(clippy::disallowed_methods)]
    let mut bytes = fs::read(&bundle)?;
    *bytes.last_mut().unwrap() ^= 0xFF;
    fs::write(&bundle, bytes)?;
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
