//! One-way retirement of v1 telemetry bucket frames. The durable cursor is
//! owned by Pool, outside all rollup resolution prefixes. No v1 values are
//! decoded, and no v2 merges or downsampling can start until retirement finishes.

use super::{
    RollupResolution, TelemetryRollupStore,
    downsample::{encode_dirty_key, parent_resolution},
    types::{decode_rollup_key_ref, is_obsolete_bucket_frame},
};
use model::{
    Error, Result,
    binary::{seal_blake3_frame, verify_blake3_frame},
};
use std::{collections::BTreeSet, time::Duration};
use volume::{KvGuard, KvOp, Snapshot};

const RETIREMENT_KEY: &[u8] = b"\x82ops/rollup_retirement_v2";
const COMPLETE_TAG: u8 = u8::MAX;
/// Limit work per background flush even on a large existing store.
const PAGES_PER_FLUSH: usize = 8;

#[derive(Debug, PartialEq, Eq)]
enum Retirement {
    Scan {
        resolution: RollupResolution,
        after: Option<Vec<u8>>,
    },
    Complete,
}

impl Retirement {
    fn start() -> Self {
        Self::Scan {
            resolution: RollupResolution::OneMinute,
            after: None,
        }
    }

    fn next_resolution(resolution: RollupResolution) -> Self {
        let resolution = match resolution {
            RollupResolution::OneMinute => RollupResolution::FiveMinutes,
            RollupResolution::FiveMinutes => RollupResolution::OneHour,
            RollupResolution::OneHour => return Self::Complete,
        };
        Self::Scan {
            resolution,
            after: None,
        }
    }

    fn encode(&self) -> Vec<u8> {
        // The dedicated Store key identifies the sealed record type.
        let mut body = Vec::new();
        match self {
            Self::Scan { resolution, after } => {
                body.push(resolution.to_wire_tag());
                if let Some(key) = after {
                    body.extend_from_slice(key);
                }
            }
            Self::Complete => body.push(COMPLETE_TAG),
        }
        seal_blake3_frame(&[], &body)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &[], 1)?;
        let (tag, key) = body
            .split_first()
            .ok_or_else(|| Error::corruption("missing telemetry retirement state"))?;
        if *tag == COMPLETE_TAG && key.is_empty() {
            return Ok(Self::Complete);
        }
        let resolution = RollupResolution::from_wire_tag(*tag)?;
        if key.len() > volume::tree::MAX_KEY_BYTES
            || (!key.is_empty() && !key.starts_with(resolution.prefix()))
        {
            return Err(Error::corruption("invalid telemetry retirement cursor"));
        }
        Ok(Self::Scan {
            resolution,
            after: (!key.is_empty()).then(|| key.to_vec()),
        })
    }
}

impl TelemetryRollupStore {
    /// Ensure the v2 hard cut is durable before accessing buckets or replaying
    /// ring payloads. An interrupted or ambiguous commit is resumed from Store
    /// state, never an in-memory claim. A store with no old rows passes through
    /// the same protocol once, and a completed store needs only a point read.
    pub(super) fn ensure_current_bucket_format(&self) -> Result<bool> {
        // On a first open, one iteration is spent persisting intent.
        for _ in 0..PAGES_PER_FLUSH {
            let snap = self.store.snapshot()?;
            match snap.get_with(RETIREMENT_KEY, Retirement::decode)? {
                Some(Retirement::Complete) => return Ok(true),
                Some(state) => {
                    if self.retire_page(snap, &state)? {
                        return Ok(true);
                    }
                }
                None => {
                    drop(snap);
                    self.begin_retirement()?;
                }
            }
        }
        Ok(false)
    }

    /// Persist intent before the first destructive mutation, even on a fresh
    /// Store. Concurrent handles cannot overwrite progress or reset completion.
    fn begin_retirement(&self) -> Result<()> {
        let value = Retirement::start().encode();
        self.store.commit_kv_ops_checked(
            &[KvGuard::Absent(RETIREMENT_KEY)],
            &[KvOp::Put(RETIREMENT_KEY, &value)],
            Duration::ZERO,
        )?;
        Ok(())
    }

    fn retirement_page_limit(&self) -> usize {
        // Leave one write operation for the cursor in the same atomic commit.
        volume::tree::MAX_SCAN.min(
            self.store
                .limits()
                .max_write_operations
                .saturating_sub(1)
                .max(1),
        )
    }

    fn retire_page(&self, snap: Snapshot, state: &Retirement) -> Result<bool> {
        let Retirement::Scan { resolution, after } = state else {
            return Ok(true);
        };
        // One bounded, prefix-scoped page; the durable cursor is the
        // pagination authority, so restarting does not rescan deleted rows.
        let page = snap.scan_prefix(
            resolution.prefix(),
            after.as_deref(),
            self.retirement_page_limit(),
        )?;
        let mut obsolete = Vec::new();
        let mut dirty_parents = BTreeSet::new();
        for (key, value) in &page.entries {
            if let Some((ts, metric)) = decode_rollup_key_ref(*resolution, key) {
                if is_obsolete_bucket_frame(value)? {
                    obsolete.push(key.clone());
                } else if let Some(parent) = parent_resolution(*resolution)
                    && let Some(dirty_key) = encode_dirty_key(parent, parent.align_ts(ts), metric)
                {
                    dirty_parents.insert(dirty_key);
                }
            }
        }
        let next = match &page.next_cursor {
            Some(cursor) => Retirement::Scan {
                resolution: *resolution,
                after: Some(cursor.clone()),
            },
            None => Retirement::next_resolution(*resolution),
        };
        drop(page);
        drop(snap);

        // Guard the exact observed intent/cursor. A competing handle might
        // have finished retirement and begun writing v2 since our scan; a
        // stale guard cannot delete any of those fresh buckets. Cursor advance,
        // deletes, and dirty markers for surviving v2 rows commit atomically
        // through the canonical KV WAL lane.
        let expected = state.encode();
        let value = next.encode();
        let mut ops: Vec<_> = obsolete.iter().map(|key| KvOp::Delete(key)).collect();
        for dirty_key in &dirty_parents {
            ops.push(KvOp::Put(dirty_key, &[]));
        }
        ops.push(KvOp::Put(RETIREMENT_KEY, &value));
        let committed = self.store.commit_kv_ops_checked(
            &[KvGuard::Equal(RETIREMENT_KEY, &expected)],
            &ops,
            Duration::ZERO,
        )?;
        Ok(committed && next == Retirement::Complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Pool, RollupBucket, TelemetryRingBuffer, TelemetrySample,
        telemetry_rollup::{
            encode_rollup_key,
            types::{
                RingRollupEnvelope, encode_bucket, encode_ring_envelope, version_one_frame_for_test,
            },
        },
    };
    use model::binary::{Magic, contract::assert_codec_contract};
    use std::sync::Arc;

    const RESOLUTIONS: [RollupResolution; 3] = [
        RollupResolution::OneMinute,
        RollupResolution::FiveMinutes,
        RollupResolution::OneHour,
    ];

    fn old_bucket(bucket: &RollupBucket) -> Result<Vec<u8>> {
        version_one_frame_for_test(
            &encode_bucket(bucket)?,
            &Magic::PoolTelemetryRollupBucket.as_4(),
        )
    }

    fn old_ring_record(bucket: RollupBucket) -> Result<Vec<u8>> {
        version_one_frame_for_test(
            &encode_ring_envelope(&RingRollupEnvelope { kind: 1, bucket })?,
            &Magic::PoolTelemetryRingEnvelope.as_4(),
        )
    }

    fn read_state(rollups: &TelemetryRollupStore) -> Result<Option<Retirement>> {
        rollups
            .store
            .snapshot()?
            .get_with(RETIREMENT_KEY, Retirement::decode)
    }

    #[test]
    fn retirement_state_codec_contract() {
        for state in [
            Retirement::start(),
            Retirement::Scan {
                resolution: RollupResolution::FiveMinutes,
                after: Some(encode_rollup_key(RollupResolution::FiveMinutes, 0, "m")),
            },
            Retirement::Complete,
        ] {
            assert_codec_contract(&state, |state| Ok(state.encode()), Retirement::decode);
        }
        assert!(Retirement::decode(&seal_blake3_frame(&[], &[COMPLETE_TAG, 0])).is_err());
        assert!(Retirement::decode(&seal_blake3_frame(&[], &[0, b'x'])).is_err());
    }

    #[test]
    fn stale_retirement_scan_cannot_delete_fresh_v2_bucket() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("concurrent.img"),
            64 << 20,
            volume::Limits::default(),
        )?;
        let store = pool.raw_store();
        let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
        let first = TelemetryRollupStore::new(Arc::clone(&store), Arc::clone(&ring));
        let second = TelemetryRollupStore::new(Arc::clone(&store), ring);
        let minute = RollupResolution::OneMinute;
        let key = encode_rollup_key(minute, 60_000, "m");
        let bucket = RollupBucket::from_sample(minute, &TelemetrySample::point("m", 60_000, 99));
        store.transaction(|tx| tx.put(&key, &old_bucket(&bucket)?))?;

        first.begin_retirement()?;
        let stale = store.snapshot()?;
        let state = stale.get_with(RETIREMENT_KEY, Retirement::decode)?.unwrap();
        assert!(second.ensure_current_bucket_format()?);
        second.record_sample(TelemetrySample::point("m", 65_000, 4))?;
        assert_eq!(second.flush_pending()?.flushed_to_store, 1);
        // This snapshot still contains v1 at exactly the key now storing v2.
        assert_eq!(stale.get_with(&key, is_obsolete_bucket_frame)?, Some(true));
        assert!(!first.retire_page(stale, &state)?);
        assert_eq!(read_state(&first)?, Some(Retirement::Complete));
        let rows = first.query(minute, Some("m"), 60_000, 60_000, 1)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].count, rows[0].sum, rows[0].last_observed_at_ms),
            (1, 4, 65_000)
        );
        Ok(())
    }

    #[test]
    fn damaged_obsolete_frame_fails_closed_without_advancing_cursor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("corrupt.img"),
            64 << 20,
            volume::Limits::default(),
        )?;
        let store = pool.raw_store();
        let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
        let rollups = TelemetryRollupStore::new(Arc::clone(&store), ring);
        let minute = RollupResolution::OneMinute;
        let key = encode_rollup_key(minute, 60_000, "m");
        let bucket = RollupBucket::from_sample(minute, &TelemetrySample::point("m", 60_000, 99));
        let mut damaged = old_bucket(&bucket)?;
        *damaged.last_mut().unwrap() ^= 1;
        store.transaction(|tx| tx.put(&key, &damaged))?;
        rollups.record_sample(TelemetrySample::point("m", 65_000, 4))?;
        assert!(matches!(rollups.flush_pending(), Err(Error::Corruption(_))));
        assert_eq!(read_state(&rollups)?, Some(Retirement::start()));
        assert_eq!(
            store
                .snapshot()?
                .get_with(&key, |bytes| Ok(bytes.to_vec()))?,
            Some(damaged)
        );
        assert_eq!(rollups.pending.lock().len(), 1);
        Ok(())
    }

    #[test]
    fn existing_store_retires_only_obsolete_buckets_and_resumes_after_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("existing.img");
        let ring_dir = dir.path().join("ring");
        let unrelated = [
            (b"user/keep".as_slice(), b"user data".as_slice()),
            (b"\x82ops/ilm/keep".as_slice(), b"other ops data".as_slice()),
            (
                b"\x82ops/1m/not-a-bucket".as_slice(),
                b"not a bucket".as_slice(),
            ),
        ];
        let existing_v2 = RollupBucket::from_sample(
            RollupResolution::OneMinute,
            &TelemetrySample::point("keep", 62_000, 17),
        );
        let retained_key = encode_rollup_key(
            existing_v2.resolution,
            existing_v2.bucket_start_ms,
            &existing_v2.metric,
        );
        let old_sample = TelemetrySample::point("m", 60_000, 99);
        let old_minute_key = encode_rollup_key(RollupResolution::OneMinute, 60_000, "m");

        // A pre-upgrade store has v1 rows in every tier, including a minute
        // key that will receive a fresh v2 sample. Seed more than a single
        // retirement page, plus unrelated keys and an already valid v2 row.
        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let store = pool.raw_store();
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(Arc::clone(&store), Arc::clone(&ring));
            let minute = RollupResolution::OneMinute;
            let total = rollups.retirement_page_limit() + 1;
            for start in (0..total).step_by(16) {
                store.transaction(|tx| {
                    for index in start..(start + 16).min(total) {
                        let sample =
                            TelemetrySample::point(format!("obsolete-{index:03}"), 60_000, 1);
                        let bucket = RollupBucket::from_sample(minute, &sample);
                        let key = encode_rollup_key(minute, bucket.bucket_start_ms, &bucket.metric);
                        tx.put(&key, &old_bucket(&bucket)?)?;
                    }
                    Ok(())
                })?;
            }
            store.transaction(|tx| {
                for resolution in RESOLUTIONS {
                    let bucket = RollupBucket::from_sample(resolution, &old_sample);
                    let key = encode_rollup_key(resolution, bucket.bucket_start_ms, &bucket.metric);
                    tx.put(&key, &old_bucket(&bucket)?)?;
                }
                for (key, value) in unrelated {
                    tx.put(key, value)?;
                }
                tx.put(&retained_key, &encode_bucket(&existing_v2)?)?;
                Ok(())
            })?;
            // Pending v1 ring envelope: do not reconstruct its missing
            // observation time. Keep the ring and its normal replay checkpoint.
            assert_eq!(
                ring.try_append(
                    old_sample.timestamp_ms,
                    &old_ring_record(RollupBucket::from_sample(minute, &old_sample))?,
                )?,
                Some(1)
            );
            ring.flush()?;

            // Persist only intent, then close before the first destructive write.
            rollups.begin_retirement()?;
            assert_eq!(read_state(&rollups)?, Some(Retirement::start()));
            assert_eq!(
                store
                    .snapshot()?
                    .get_with(&old_minute_key, is_obsolete_bucket_frame)?,
                Some(true)
            );
        }

        // Resume from the durable intent and commit only one bounded page.
        // Close again with a partial cursor, before allowing v2 bucket writes.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            let state = read_state(&rollups)?.unwrap();
            assert_eq!(state, Retirement::start());
            assert!(!rollups.retire_page(rollups.store.snapshot()?, &state)?);
            assert!(matches!(
                read_state(&rollups)?,
                Some(Retirement::Scan {
                    resolution: RollupResolution::OneMinute,
                    after: Some(_)
                })
            ));
            let page = rollups.store.snapshot()?.scan_prefix(
                RollupResolution::OneMinute.prefix(),
                None,
                volume::tree::MAX_SCAN,
            )?;
            let remaining = page
                .entries
                .iter()
                .filter(|(_, value)| is_obsolete_bucket_frame(value).unwrap())
                .count();
            assert!(remaining > 0 && remaining < rollups.retirement_page_limit());
        }

        // Reopen with incomplete retirement. Admission refusal must not
        // perform downsampling or discard the new sample: it spills a v2 ring
        // record, which remains replayable alongside the obsolete envelope.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
            let state = read_state(&rollups)?;
            let active_tx = rollups.store.begin_write()?;
            rollups.record_sample(TelemetrySample::point("m", 65_000, 5))?;
            let report = rollups.downsample_and_prune(66_000)?;
            assert_eq!(
                (report.spilled_to_ring, report.written_5m, report.written_1h),
                (1, 0, 0)
            );
            drop(active_tx);
            assert_eq!(read_state(&rollups)?, state);
            assert_eq!(ring.read_recent(10)?.len(), 2);
            ring.flush()?;
        }

        // Finish the hard cut on an ordinary reopen. The old ring record is
        // acknowledged as unsupported; its valid v2 successor and fresh direct
        // write merge once. Both coarser tiers must be rebuilt from v2 only.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            rollups.record_sample(TelemetrySample::point("m", 66_000, 2))?;
            let report = rollups.downsample_and_prune(67_000)?;
            assert_eq!(read_state(&rollups)?, Some(Retirement::Complete));
            assert_eq!(
                (
                    report.flushed_1m,
                    report.corrupt_ring_envelopes,
                    report.written_5m,
                    report.written_1h
                ),
                (2, 1, 2, 2)
            );
            for resolution in RESOLUTIONS {
                let rows = rollups.query(resolution, None, 0, 120_000, 10)?;
                assert_eq!(rows.len(), 2);
                let fresh = rows.iter().find(|row| row.metric == "m").unwrap();
                assert_eq!(
                    (
                        fresh.count,
                        fresh.sum,
                        fresh.last,
                        fresh.last_observed_at_ms
                    ),
                    (2, 7, 2, 66_000)
                );
                let keep = rows.iter().find(|row| row.metric == "keep").unwrap();
                assert_eq!(
                    (keep.count, keep.sum, keep.last_observed_at_ms),
                    (1, 17, 62_000)
                );
            }
            assert_eq!(rollups.flush_pending()?, Default::default());
            for (key, value) in unrelated {
                assert_eq!(
                    rollups
                        .store
                        .snapshot()?
                        .get_with(key, |bytes| Ok(bytes.to_vec()))?,
                    Some(value.to_vec())
                );
            }
        }

        // A further reopen must neither reset valid v2 data nor replay the
        // old ring. Expire all tiers and check exact zero residual bucket rows.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
            assert_eq!(
                rollups.query(RollupResolution::OneMinute, Some("m"), 0, 120_000, 10)?[0].count,
                2
            );
            let report =
                rollups.downsample_and_prune(RollupResolution::OneHour.ttl_ms() + 120_000)?;
            assert_eq!(
                (report.pruned_1m, report.pruned_5m, report.pruned_1h),
                (2, 2, 2)
            );
            let snap = rollups.store.snapshot()?;
            for resolution in RESOLUTIONS {
                let rows = snap.scan_prefix(resolution.prefix(), None, volume::tree::MAX_SCAN)?;
                assert!(
                    rows.entries
                        .iter()
                        .all(|(key, _)| decode_rollup_key_ref(resolution, key).is_none())
                );
                assert!(rows.next_cursor.is_none());
            }
            for (key, value) in unrelated {
                assert_eq!(
                    snap.get_with(key, |bytes| Ok(bytes.to_vec()))?,
                    Some(value.to_vec())
                );
            }
        }
        Ok(())
    }
}
