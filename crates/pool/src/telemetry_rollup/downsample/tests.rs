use super::{
    DIRTY_1H_PREFIX, DIRTY_5M_PREFIX, DIRTY_BACKFILL_KEY, DirtyBackfill,
    MAX_BACKFILL_ROWS_PER_TICK, Window, backfill::BACKFILL_COMPLETE_TAG, encode_pruned_key,
};
use crate::{
    Pool, TelemetryRingBuffer, TelemetrySample,
    telemetry_rollup::{
        RollupBucket, RollupResolution, TelemetryRollupStore, encode_rollup_key,
        retirement::{RETIREMENT_KEY, Retirement},
        types::{encode_bucket, version_one_frame_for_test},
    },
};
use model::{
    Result,
    binary::{Magic, contract::assert_codec_contract, seal_blake3_frame},
};
use std::sync::Arc;

fn read_backfill(rollups: &TelemetryRollupStore) -> Result<Option<DirtyBackfill>> {
    rollups
        .store()
        .snapshot()?
        .get_with(DIRTY_BACKFILL_KEY, DirtyBackfill::decode)
}

#[test]
fn dirty_backfill_state_codec_contract() {
    for state in [
        DirtyBackfill::Scan {
            resolution: RollupResolution::OneMinute,
            after: None,
        },
        DirtyBackfill::Scan {
            resolution: RollupResolution::FiveMinutes,
            after: Some(encode_rollup_key(RollupResolution::FiveMinutes, 0, "m")),
        },
        DirtyBackfill::Complete,
    ] {
        assert_codec_contract(&state, |s| Ok(s.encode()), DirtyBackfill::decode);
    }
    assert!(DirtyBackfill::decode(&seal_blake3_frame(&[], &[BACKFILL_COMPLETE_TAG, 0])).is_err());
    assert!(
        DirtyBackfill::decode(&seal_blake3_frame(
            &[],
            &[RollupResolution::OneHour.to_wire_tag()]
        ))
        .is_err()
    );
    assert!(DirtyBackfill::decode(&seal_blake3_frame(&[], &[0, b'x'])).is_err());
}

#[test]
fn completed_old_v2_store_backfills_unpropagated_1m_and_5m_rows_without_new_samples() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("upgraded-v2.img");
    let ring_dir = dir.path().join("ring");
    let minute = RollupResolution::OneMinute;
    let five = RollupResolution::FiveMinutes;
    let hour = RollupResolution::OneHour;
    let start = hour.bucket_ms();

    // Simulate an already-retired v2 store (`rollup_retirement_v2 = Complete`,
    // no `rollup_dirty_backfill_v1`, no `dirty/` markers) with:
    // 1) an unpropagated 1m row ("m_1m") whose 5m & 1h parents were never materialized;
    // 2) an unpropagated 5m row ("m_5m_new") whose 1h parent was never materialized;
    // 3) a 5m row ("m_5m_stale") whose 1h parent exists with an older stale summary
    //    (pre-upgrade crash between 5m write and 1h write).
    {
        let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
        let store = pool.raw_store();
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(Arc::clone(&store), ring);
        // Complete retirement first, then delete the backfill marker to simulate
        // a store created by the prior release before dirty-window markers existed.
        assert!(rollups.ensure_current_bucket_format()?);
        assert!(
            store
                .snapshot()?
                .get_with(RETIREMENT_KEY, |_| Ok(()))?
                .is_some()
        );

        let b_1m = RollupBucket::from_sample(minute, &TelemetrySample::point("m_1m", start, 42));
        let b_5m_new =
            RollupBucket::from_sample(five, &TelemetrySample::point("m_5m_new", start, 77));
        let b_5m_stale_slot0 =
            RollupBucket::from_sample(five, &TelemetrySample::point("m_5m_stale", start, 10));
        let b_5m_stale_slot1 = RollupBucket::from_sample(
            five,
            &TelemetrySample::point("m_5m_stale", start + five.bucket_ms(), 30),
        );
        let stale_1h =
            RollupBucket::from_sample(hour, &TelemetrySample::point("m_5m_stale", start, 10));
        let empty_1h_base = Window {
            source: five,
            target: hour,
            start,
            metric: "m_5m_stale",
        }
        .empty_base();

        store.transaction(|tx| {
            tx.put(
                &encode_rollup_key(minute, start, "m_1m"),
                &encode_bucket(&b_1m)?,
            )?;
            tx.put(
                &encode_rollup_key(five, start, "m_5m_new"),
                &encode_bucket(&b_5m_new)?,
            )?;
            tx.put(
                &encode_rollup_key(five, start, "m_5m_stale"),
                &encode_bucket(&b_5m_stale_slot0)?,
            )?;
            tx.put(
                &encode_rollup_key(five, start + five.bucket_ms(), "m_5m_stale"),
                &encode_bucket(&b_5m_stale_slot1)?,
            )?;
            tx.put(
                &encode_rollup_key(hour, start, "m_5m_stale"),
                &encode_bucket(&stale_1h)?,
            )?;
            tx.put(
                &encode_pruned_key(hour, start, "m_5m_stale").unwrap(),
                &encode_bucket(&empty_1h_base)?,
            )?;
            tx.delete(DIRTY_BACKFILL_KEY)?;
            Ok(())
        })?;
        assert_eq!(read_backfill(&rollups)?, None);
    }

    // Reopen and tick well BEFORE any TTL, with ZERO new samples.
    {
        let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        let report = rollups.downsample_and_prune(start + 2 * five.bucket_ms())?;
        assert_eq!(read_backfill(&rollups)?, Some(DirtyBackfill::Complete));
        assert_eq!(report.flushed_1m, 0);
        assert_eq!(report.pruned_1m, 0);
        assert_eq!(report.pruned_5m, 0);
        assert_eq!(report.written_5m, 1);
        assert_eq!(report.written_1h, 3);

        // All three metrics now have exact 5m / 1h summaries without waiting for TTL.
        let m1_5m = rollups.query(five, Some("m_1m"), start, start, 2)?;
        assert_eq!(m1_5m.len(), 1);
        assert_eq!((m1_5m[0].count, m1_5m[0].sum), (1, 42));
        let m1_1h = rollups.query(hour, Some("m_1m"), start, start, 2)?;
        assert_eq!(m1_1h.len(), 1);
        assert_eq!((m1_1h[0].count, m1_1h[0].sum), (1, 42));

        let m5_1h = rollups.query(hour, Some("m_5m_new"), start, start, 2)?;
        assert_eq!(m5_1h.len(), 1);
        assert_eq!((m5_1h[0].count, m5_1h[0].sum), (1, 77));

        let stale_1h = rollups.query(hour, Some("m_5m_stale"), start, start, 2)?;
        assert_eq!(stale_1h.len(), 1);
        assert_eq!(
            (
                stale_1h[0].count,
                stale_1h[0].sum,
                stale_1h[0].min,
                stale_1h[0].max
            ),
            (2, 40, 10, 30)
        );

        // Subsequent tick is O(1): zero visited windows, zero visited source rows, zero writes.
        let idle = rollups.downsample_and_prune(start + 3 * five.bucket_ms())?;
        assert_eq!(
            (
                idle.visited_5m_windows,
                idle.visited_1h_windows,
                idle.visited_source_rows,
                idle.written_5m,
                idle.written_1h,
            ),
            (0, 0, 0, 0, 0)
        );
    }
    Ok(())
}

#[test]
fn partially_retired_and_large_upgraded_store_backfills_bounded_across_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("partial-backfill.img");
    let ring_dir = dir.path().join("ring");
    let minute = RollupResolution::OneMinute;
    let five = RollupResolution::FiveMinutes;
    let hour = RollupResolution::OneHour;
    let start = hour.bucket_ms();
    let total = MAX_BACKFILL_ROWS_PER_TICK + 30;

    {
        let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
        let store = pool.raw_store();
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(Arc::clone(&store), ring);
        assert!(rollups.ensure_current_bucket_format()?);

        // Seed > MAX_BACKFILL_ROWS_PER_TICK unpropagated 1m v2 rows with no dirty markers
        // and no backfill cursor, plus a non-bucket key under `1m/`.
        for chunk_start in (0..total).step_by(32) {
            store.transaction(|tx| {
                for idx in chunk_start..(chunk_start + 32).min(total) {
                    let metric = format!("up-{idx:04}");
                    let bucket = RollupBucket::from_sample(
                        minute,
                        &TelemetrySample::point(&metric, start, idx as u64 + 1),
                    );
                    tx.put(
                        &encode_rollup_key(minute, start, &metric),
                        &encode_bucket(&bucket)?,
                    )?;
                }
                Ok(())
            })?;
        }
        store.transaction(|tx| {
            tx.put(b"\x82ops/1m/unrelated-keep", b"keep")?;
            tx.delete(DIRTY_BACKFILL_KEY)?;
            Ok(())
        })?;
    }

    // First tick processes at most MAX_BACKFILL_ROWS_PER_TICK rows and persists a durable cursor.
    {
        let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        let first = rollups.downsample_and_prune(start + five.bucket_ms())?;
        assert_eq!(first.written_5m, MAX_BACKFILL_ROWS_PER_TICK);
        assert_eq!(first.written_1h, MAX_BACKFILL_ROWS_PER_TICK);
        assert!(matches!(
            read_backfill(&rollups)?,
            Some(DirtyBackfill::Scan {
                resolution: RollupResolution::OneMinute,
                after: Some(_),
            })
        ));
    }

    // Reopen and finish remaining backfill ticks until Complete; unrelated key stays intact.
    {
        let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        let mut total_written_5m = MAX_BACKFILL_ROWS_PER_TICK;
        let mut total_written_1h = MAX_BACKFILL_ROWS_PER_TICK;
        for _ in 0..8 {
            let report = rollups.downsample_and_prune(start + five.bucket_ms())?;
            total_written_5m += report.written_5m;
            total_written_1h += report.written_1h;
            if read_backfill(&rollups)? == Some(DirtyBackfill::Complete) {
                break;
            }
        }
        assert_eq!(read_backfill(&rollups)?, Some(DirtyBackfill::Complete));
        assert_eq!(total_written_5m, total);
        assert_eq!(total_written_1h, total);

        let snap = rollups.store().snapshot()?;
        assert_eq!(
            snap.get_with(b"\x82ops/1m/unrelated-keep", |b| Ok(b.to_vec()))?,
            Some(b"keep".to_vec())
        );
        for prefix in [DIRTY_5M_PREFIX, DIRTY_1H_PREFIX] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
    }
    Ok(())
}

#[test]
fn partially_retired_store_whose_cursor_passed_surviving_v2_rows_still_backfills_them() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("partial-retire-backfill.img");
    let ring_dir = dir.path().join("ring");
    let minute = RollupResolution::OneMinute;
    let five = RollupResolution::FiveMinutes;
    let hour = RollupResolution::OneHour;
    let start = hour.bucket_ms();

    // Simulate a partially retired store whose `rollup_retirement_v2` cursor
    // ALREADY moved past surviving v2 rows ("a_before_cursor" in 1m and
    // "a_5m_before_cursor" in 5m) before this upgrade, while an obsolete v1
    // row ("z_obsolete") still sits behind the retirement cursor.
    {
        let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
        let store = pool.raw_store();
        let b_1m = RollupBucket::from_sample(
            minute,
            &TelemetrySample::point("a_before_cursor", start, 19),
        );
        let b_5m = RollupBucket::from_sample(
            five,
            &TelemetrySample::point("a_5m_before_cursor", start, 53),
        );
        let b_v1 =
            RollupBucket::from_sample(minute, &TelemetrySample::point("z_obsolete", start, 999));
        let v1_bytes = version_one_frame_for_test(
            &encode_bucket(&b_v1)?,
            &Magic::PoolTelemetryRollupBucket.as_4(),
        )?;
        let cursor_after_surviving = encode_rollup_key(minute, start, "a_before_cursor");
        let partial_retirement = Retirement::Scan {
            resolution: minute,
            after: Some(cursor_after_surviving),
        };
        store.transaction(|tx| {
            tx.put(
                &encode_rollup_key(minute, start, "a_before_cursor"),
                &encode_bucket(&b_1m)?,
            )?;
            tx.put(
                &encode_rollup_key(five, start, "a_5m_before_cursor"),
                &encode_bucket(&b_5m)?,
            )?;
            tx.put(&encode_rollup_key(minute, start, "z_obsolete"), &v1_bytes)?;
            tx.put(RETIREMENT_KEY, &partial_retirement.encode())?;
            Ok(())
        })?;
    }

    // Reopen and tick before TTL with zero new samples: retirement deletes
    // `z_obsolete` and completes, then the separately versioned dirty backfill
    // scans from the start of 1m/ and 5m/ so both passed v2 rows propagate.
    let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
    let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
    let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
    let report = rollups.downsample_and_prune(start + five.bucket_ms())?;
    assert_eq!(read_backfill(&rollups)?, Some(DirtyBackfill::Complete));
    assert_eq!(
        (report.flushed_1m, report.written_5m, report.written_1h),
        (0, 1, 2)
    );

    assert!(
        rollups
            .query(minute, Some("z_obsolete"), start, start, 2)?
            .is_empty()
    );
    let row_5m = rollups.query(five, Some("a_before_cursor"), start, start, 2)?;
    assert_eq!(row_5m.len(), 1);
    assert_eq!((row_5m[0].count, row_5m[0].sum), (1, 19));
    let row_1h_from_1m = rollups.query(hour, Some("a_before_cursor"), start, start, 2)?;
    assert_eq!(row_1h_from_1m.len(), 1);
    assert_eq!((row_1h_from_1m[0].count, row_1h_from_1m[0].sum), (1, 19));
    let row_1h_from_5m = rollups.query(hour, Some("a_5m_before_cursor"), start, start, 2)?;
    assert_eq!(row_1h_from_5m.len(), 1);
    assert_eq!((row_1h_from_5m[0].count, row_1h_from_5m[0].sum), (1, 53));
    Ok(())
}
