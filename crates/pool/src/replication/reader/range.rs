use super::{
    CountingHashingWriter, ErasureReader, HashingWriter, ReadReport, ReportTracker, ScratchGuard,
    ShardFetchFailure, VerifiedShardBuffer,
};
use contracts::replication::{ShardKey, StripeManifest};
use model::{Error, Result};
use std::{collections::BTreeSet, io::Write};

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
                "Tier 2 read range exceeds segment_bytes",
            ))?;
        if length == 0 {
            return Ok(ReadReport::default());
        }

        let shard_bytes = manifest.shard_bytes;
        let first_shard = (offset / shard_bytes) as usize;
        let last_shard = ((end - 1) / shard_bytes) as usize;

        let mut tracker = ReportTracker::new(manifest.scheme.total_shards());
        let mut scratch_guard = ScratchGuard::acquire(&self.scratch);
        let scratch = scratch_guard.get_mut();

        for shard_idx in first_shard..=last_shard {
            let shard_start = (shard_idx as u64) * shard_bytes;
            let local_start = offset.saturating_sub(shard_start);
            let local_end = (end - shard_start).min(shard_bytes);
            let local_len = local_end - local_start;

            match self.fetch_verified_shard(manifest, shard_idx as u8) {
                Ok(mut buf) => {
                    tracker.shards_read.insert(shard_idx as u8);
                    buf.copy_range(local_start, local_len, output, &self.store, scratch)?;
                }
                Err(ShardFetchFailure::Corrupt) => {
                    tracker.mark_corrupt(shard_idx as u8);
                    let mut repaired = self.reconstruct_one_shard(
                        manifest,
                        shard_idx as u8,
                        &mut tracker,
                        scratch,
                    )?;
                    repaired.copy_range(local_start, local_len, output, &self.store, scratch)?;
                }
                Err(ShardFetchFailure::Missing) => {
                    tracker.mark_missing(shard_idx as u8);
                    let mut repaired = self.reconstruct_one_shard(
                        manifest,
                        shard_idx as u8,
                        &mut tracker,
                        scratch,
                    )?;
                    repaired.copy_range(local_start, local_len, output, &self.store, scratch)?;
                }
                Err(ShardFetchFailure::Fatal(error)) => return Err(error),
            }
        }

        Ok(tracker.finish())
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
                "Tier 2 read range exceeds segment_bytes",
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
        let stores = self.stores.as_map();

        let mut direct_buf = VerifiedShardBuffer::new(&self.store, length)?;
        let mut range_bytes_fetched = 0u64;
        let mut direct_shards = BTreeSet::new();
        let mut direct_ok = true;
        let mut hasher = blake3::Hasher::new();

        for shard_idx in first_shard..=last_shard {
            let shard_start = (shard_idx as u64) * shard_bytes;
            let local_start = offset.saturating_sub(shard_start);
            let local_end = (end - shard_start).min(shard_bytes);
            let local_len = local_end - local_start;
            let placement = &manifest.shards[shard_idx];
            let Some(client) = stores.get(&placement.replica) else {
                direct_ok = false;
                break;
            };
            let key = ShardKey {
                segment: manifest.segment,
                shard_index: shard_idx as u8,
            };
            let mut writer = CountingHashingWriter {
                inner: &mut direct_buf,
                hasher: &mut hasher,
                written: 0,
            };
            let res = client.get_shard_range(key, local_start, local_len, &mut writer);
            let fetched = writer.written;
            range_bytes_fetched = range_bytes_fetched.saturating_add(fetched);
            match res {
                Ok(meta)
                    if meta.len == shard_bytes
                        && meta.digest == placement.digest
                        && fetched == local_len =>
                {
                    direct_shards.insert(shard_idx as u8);
                }
                Ok(_) | Err(_) => {
                    direct_ok = false;
                    break;
                }
            }
        }

        if direct_ok {
            let digest_matches =
                expected_digest.is_none_or(|expected| *hasher.finalize().as_bytes() == expected);
            if digest_matches {
                let mut scratch_guard = ScratchGuard::acquire(&self.scratch);
                let scratch = scratch_guard.get_mut();
                direct_buf.copy_range(0, length, output, &self.store, scratch)?;
                return Ok(ReadReport {
                    degraded: false,
                    local_lrc_repair: false,
                    corrupted_shards: Vec::new(),
                    missing_shards: Vec::new(),
                    shards_read: direct_shards.into_iter().collect(),
                    range_bytes_fetched,
                });
            }
        }

        drop(direct_buf);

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
        let mut scratch_guard = ScratchGuard::acquire(&self.scratch);
        let scratch = scratch_guard.get_mut();
        fallback_buf.copy_range(0, length, output, &self.store, scratch)?;
        Ok(report)
    }
}
