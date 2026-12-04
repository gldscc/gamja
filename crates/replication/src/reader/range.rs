use super::{
    CountingHashingWriter, ErasureReader, HashingWriter, ReadReport, ReaderScratch, ReportTracker,
    ShardFetchFailure, VerifiedShardBuffer,
};
use contracts::replication::{ShardKey, StripeManifest};
use model::{Error, Result};
use std::{collections::BTreeSet, io::Write};

const MAX_PARALLEL_RANGE_SHARDS: usize = 4;

struct DirectShardSlice {
    shard_idx: usize,
    local_len: u64,
    buf: VerifiedShardBuffer,
    fetched: u64,
    ok: bool,
}

struct ShardSliceSpec {
    shard_idx: usize,
    local_start: u64,
    local_len: u64,
}

impl ShardSliceSpec {
    fn from_range(offset: u64, end: u64, shard_bytes: u64, shard_idx: usize) -> Self {
        let shard_start = (shard_idx as u64) * shard_bytes;
        let local_start = offset.saturating_sub(shard_start);
        let local_end = (end - shard_start).min(shard_bytes);
        Self {
            shard_idx,
            local_start,
            local_len: local_end - local_start,
        }
    }
}

struct DirectRangeState {
    buf: VerifiedShardBuffer,
    hasher: blake3::Hasher,
    range_bytes_fetched: u64,
    shards: BTreeSet<u8>,
}

struct DirectRangeSpan<'a> {
    manifest: &'a StripeManifest,
    first_shard: usize,
    last_shard: usize,
    offset: u64,
    end: u64,
}

impl<'a> ErasureReader<'a> {
    /// Read and verify `[offset .. offset + length)` from the immutable segment into `output`.
    /// Never writes unverified bytes to `output`.
    pub fn read_range(
        &self,
        manifest: &StripeManifest,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ReadReport> {
        manifest.validate()?;
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= manifest.segment_bytes)
            .ok_or(Error::InvalidArgument(
                "Tier 2 read range exceeds segment_bytes".into(),
            ))?;
        if length == 0 {
            return Ok(ReadReport::default());
        }

        let shard_bytes = manifest.shard_bytes;
        let first_shard = (offset / shard_bytes) as usize;
        let last_shard = ((end - 1) / shard_bytes) as usize;

        let mut tracker = ReportTracker::new(manifest.scheme.total_shards());
        let mut scratch_guard = self.scratch.acquire();
        let scratch = scratch_guard.get_mut();

        if first_shard == last_shard {
            let slice = ShardSliceSpec::from_range(offset, end, shard_bytes, first_shard);
            let res = self.fetch_verified_shard(manifest, first_shard as u8);
            self.emit_or_repair_shard(manifest, &slice, res, &mut tracker, scratch, output)?;
            return Ok(tracker.finish());
        }

        for batch_start in (first_shard..=last_shard).step_by(MAX_PARALLEL_RANGE_SHARDS) {
            let batch_end = (batch_start + MAX_PARALLEL_RANGE_SHARDS - 1).min(last_shard);
            let mut fetched = self.fetch_verified_shard_batch(manifest, batch_start, batch_end);
            if let Some(pos) = fetched
                .iter()
                .position(|(_, res)| matches!(res, Err(ShardFetchFailure::Fatal(_))))
            {
                let (_, res) = fetched.swap_remove(pos);
                if let Err(ShardFetchFailure::Fatal(err)) = res {
                    return Err(err);
                }
            }
            for &(shard_idx, ref res) in &fetched {
                match res {
                    Err(ShardFetchFailure::Corrupt) => tracker.mark_corrupt(shard_idx as u8),
                    Err(ShardFetchFailure::Missing) => tracker.mark_missing(shard_idx as u8),
                    Ok(_) | Err(ShardFetchFailure::Fatal(_)) => {}
                }
            }
            for (shard_idx, res) in fetched {
                let slice = ShardSliceSpec::from_range(offset, end, shard_bytes, shard_idx);
                self.emit_or_repair_shard(manifest, &slice, res, &mut tracker, scratch, output)?;
            }
        }

        Ok(tracker.finish())
    }

    fn fetch_verified_shard_batch(
        &self,
        manifest: &StripeManifest,
        batch_start: usize,
        batch_end: usize,
    ) -> Vec<(
        usize,
        std::result::Result<VerifiedShardBuffer, ShardFetchFailure>,
    )> {
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(batch_end - batch_start + 1);
            for shard_idx in batch_start..=batch_end {
                handles.push((
                    shard_idx,
                    scope.spawn(move || self.fetch_verified_shard(manifest, shard_idx as u8)),
                ));
            }
            handles
                .into_iter()
                .map(|(shard_idx, handle)| {
                    let res = handle.join().unwrap_or_else(|_| {
                        Err(ShardFetchFailure::Fatal(Error::OutcomeUnknown(
                            "Tier 2 shard fetch worker panicked".into(),
                        )))
                    });
                    (shard_idx, res)
                })
                .collect()
        })
    }

    fn emit_or_repair_shard(
        &self,
        manifest: &StripeManifest,
        slice: &ShardSliceSpec,
        res: std::result::Result<VerifiedShardBuffer, ShardFetchFailure>,
        tracker: &mut ReportTracker,
        scratch: &mut ReaderScratch,
        output: &mut dyn Write,
    ) -> Result<()> {
        match res {
            Ok(mut buf) => {
                tracker.shards_read.insert(slice.shard_idx as u8);
                buf.copy_range(
                    slice.local_start,
                    slice.local_len,
                    output,
                    &self.store,
                    scratch,
                )
            }
            Err(ShardFetchFailure::Corrupt) | Err(ShardFetchFailure::Missing) => {
                if matches!(res, Err(ShardFetchFailure::Corrupt)) {
                    tracker.mark_corrupt(slice.shard_idx as u8);
                } else {
                    tracker.mark_missing(slice.shard_idx as u8);
                }
                let mut repaired =
                    self.reconstruct_one_shard(manifest, slice.shard_idx as u8, tracker, scratch)?;
                repaired.copy_range(
                    slice.local_start,
                    slice.local_len,
                    output,
                    &self.store,
                    scratch,
                )
            }
            Err(ShardFetchFailure::Fatal(error)) => Err(error),
        }
    }

    /// Stream only overlapping data-shard byte slices via `ShardStore::get_shard_range`,
    /// verify `expected_digest` (if supplied) via BLAKE3 before writing anything to `output`,
    /// and fall back transparently to `read_range` (including LRC local-group XOR repair)
    /// when any overlapping shard is missing, fails, or fails BLAKE3 verification.
    pub fn read_range_direct(
        &self,
        manifest: &StripeManifest,
        offset: u64,
        length: u64,
        expected_digest: Option<[u8; 32]>,
        output: &mut dyn Write,
    ) -> Result<ReadReport> {
        manifest.validate()?;
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= manifest.segment_bytes)
            .ok_or(Error::InvalidArgument(
                "Tier 2 read range exceeds segment_bytes".into(),
            ))?;
        if length == 0 {
            if let Some(expected) = expected_digest
                && *blake3::hash(&[]).as_bytes() != expected
            {
                return Err(Error::Corruption(
                    "Tier 2 empty range failed BLAKE3 verification".into(),
                ));
            }
            return Ok(ReadReport::default());
        }

        let shard_bytes = manifest.shard_bytes;
        let first_shard = (offset / shard_bytes) as usize;
        let last_shard = ((end - 1) / shard_bytes) as usize;

        let mut state = DirectRangeState {
            buf: VerifiedShardBuffer::new(&self.store, length)?,
            hasher: blake3::Hasher::new(),
            range_bytes_fetched: 0,
            shards: BTreeSet::new(),
        };
        let span = DirectRangeSpan {
            manifest,
            first_shard,
            last_shard,
            offset,
            end,
        };

        let direct_ok = if first_shard == last_shard {
            self.fetch_direct_single_shard(&span, &mut state)
        } else {
            self.fetch_direct_multi_shard_batches(&span, &mut state)?
        };

        if direct_ok {
            let digest_matches = expected_digest
                .is_none_or(|expected| *state.hasher.finalize().as_bytes() == expected);
            if digest_matches {
                let mut scratch_guard = self.scratch.acquire();
                let scratch = scratch_guard.get_mut();
                state
                    .buf
                    .copy_range(0, length, output, &self.store, scratch)?;
                return Ok(ReadReport {
                    degraded: false,
                    local_lrc_repair: false,
                    corrupted_shards: Vec::new(),
                    missing_shards: Vec::new(),
                    shards_read: state.shards.into_iter().collect(),
                    range_bytes_fetched: state.range_bytes_fetched,
                });
            }
        }

        let range_bytes_fetched = state.range_bytes_fetched;
        drop(state);

        let mut fallback_buf = VerifiedShardBuffer::new(&self.store, length)?;
        let mut fallback_writer = HashingWriter {
            inner: &mut fallback_buf,
            hasher: blake3::Hasher::new(),
        };
        let mut report = self.read_range(manifest, offset, length, &mut fallback_writer)?;
        let actual = *fallback_writer.hasher.finalize().as_bytes();
        drop(fallback_writer);
        if let Some(expected) = expected_digest
            && actual != expected
        {
            return Err(Error::Corruption(
                "Tier 2 range failed BLAKE3 verification after erasure recovery".into(),
            ));
        }
        report.range_bytes_fetched = range_bytes_fetched;
        let mut scratch_guard = self.scratch.acquire();
        let scratch = scratch_guard.get_mut();
        fallback_buf.copy_range(0, length, output, &self.store, scratch)?;
        Ok(report)
    }

    fn fetch_direct_single_shard(
        &self,
        span: &DirectRangeSpan<'_>,
        state: &mut DirectRangeState,
    ) -> bool {
        let shard_bytes = span.manifest.shard_bytes;
        let slice =
            ShardSliceSpec::from_range(span.offset, span.end, shard_bytes, span.first_shard);
        let placement = &span.manifest.shards[slice.shard_idx];
        let Some(client) = self.stores.as_map().get(&placement.replica) else {
            return false;
        };
        let key = ShardKey {
            segment: span.manifest.segment,
            shard_index: slice.shard_idx as u8,
        };
        let mut writer = CountingHashingWriter {
            inner: &mut state.buf,
            hasher: &mut state.hasher,
            written: 0,
        };
        let res = client.get_shard_range(key, slice.local_start, slice.local_len, &mut writer);
        let fetched = writer.written;
        state.range_bytes_fetched = state.range_bytes_fetched.saturating_add(fetched);
        match res {
            Ok(meta)
                if meta.len == shard_bytes
                    && meta.digest == placement.digest
                    && fetched == slice.local_len =>
            {
                state.shards.insert(slice.shard_idx as u8);
                true
            }
            Ok(_) | Err(_) => false,
        }
    }

    fn fetch_direct_multi_shard_batches(
        &self,
        span: &DirectRangeSpan<'_>,
        state: &mut DirectRangeState,
    ) -> Result<bool> {
        let shard_bytes = span.manifest.shard_bytes;
        let stores = self.stores.as_map();
        let mut scratch_guard = self.scratch.acquire();
        let scratch = scratch_guard.get_mut();

        for batch_start in (span.first_shard..=span.last_shard).step_by(MAX_PARALLEL_RANGE_SHARDS) {
            let batch_end = (batch_start + MAX_PARALLEL_RANGE_SHARDS - 1).min(span.last_shard);
            let batch: Vec<Result<DirectShardSlice>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(batch_end - batch_start + 1);
                for shard_idx in batch_start..=batch_end {
                    let slice =
                        ShardSliceSpec::from_range(span.offset, span.end, shard_bytes, shard_idx);
                    let placement = &span.manifest.shards[shard_idx];
                    let client = stores.get(&placement.replica);
                    let key = ShardKey {
                        segment: span.manifest.segment,
                        shard_index: shard_idx as u8,
                    };
                    handles.push(scope.spawn(move || -> Result<DirectShardSlice> {
                        let mut buf = VerifiedShardBuffer::new(&self.store, slice.local_len)?;
                        let Some(client) = client else {
                            return Ok(DirectShardSlice {
                                shard_idx,
                                local_len: slice.local_len,
                                buf,
                                fetched: 0,
                                ok: false,
                            });
                        };
                        let mut dummy_hasher = blake3::Hasher::new();
                        let mut writer = CountingHashingWriter {
                            inner: &mut buf,
                            hasher: &mut dummy_hasher,
                            written: 0,
                        };
                        let res = client.get_shard_range(
                            key,
                            slice.local_start,
                            slice.local_len,
                            &mut writer,
                        );
                        let fetched = writer.written;
                        let ok = matches!(
                            res,
                            Ok(meta)
                                if meta.len == shard_bytes
                                    && meta.digest == placement.digest
                                    && fetched == slice.local_len
                        );
                        Ok(DirectShardSlice {
                            shard_idx,
                            local_len: slice.local_len,
                            buf,
                            fetched,
                            ok,
                        })
                    }));
                }
                handles
                    .into_iter()
                    .map(|handle| {
                        handle.join().map_err(|_| {
                            Error::OutcomeUnknown("Tier 2 direct range worker panicked".into())
                        })?
                    })
                    .collect()
            });

            let mut batch_ok = true;
            for slice_res in batch {
                let mut slice = slice_res?;
                state.range_bytes_fetched = state.range_bytes_fetched.saturating_add(slice.fetched);
                if !slice.ok {
                    batch_ok = false;
                } else if batch_ok {
                    let mut writer = CountingHashingWriter {
                        inner: &mut state.buf,
                        hasher: &mut state.hasher,
                        written: 0,
                    };
                    slice
                        .buf
                        .copy_range(0, slice.local_len, &mut writer, &self.store, scratch)?;
                    state.shards.insert(slice.shard_idx as u8);
                }
            }
            if !batch_ok {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
