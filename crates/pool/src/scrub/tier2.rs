use super::{
    BitRotScrubber, MAX_IN_MEMORY_REPAIR_BYTES, ScrubFinding, ScrubPassSummary, ScrubReport,
};
use crate::PoolStorageAccess;
use contracts::replication::{
    ReplicaId, ShardDigest, ShardKey, ShardStore, StripeManifest, StripeState,
};
use model::{
    Error, Result, STRIPE_CHUNK_BYTES,
    exec::global_fanout_pool,
    io::{self, Blake3Sink},
};
use replication::{ErasureReader, ManifestStore};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::Arc,
};
use volume::budget::MemoryLease;

impl BitRotScrubber {
    pub(super) fn scrub_tier2_stripes_inner(
        &self,
        manifests: &dyn ManifestStore,
        stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    ) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        if self.storage.is_fenced() || self.storage.is_draining() {
            return Ok(report);
        }

        let after = self.cursors.lock().stripe_after;

        let mut batch = manifests.list_manifests(after, self.config.max_stripes_per_tick)?;
        if batch.is_empty() && after.is_some() {
            batch = manifests.list_manifests(None, self.config.max_stripes_per_tick)?;
        }
        let pass_finished = batch.len() < self.config.max_stripes_per_tick;
        let next_cursor = if pass_finished {
            None
        } else {
            batch.last().map(|m| m.segment)
        };
        self.cursors.lock().stripe_after = next_cursor;

        let reader = ErasureReader::borrowed(self.storage.raw_volume_store(), stores);
        for manifest in batch {
            if manifest.state == StripeState::Retired {
                continue;
            }
            manifest.validate()?;
            self.scrub_one_stripe(&reader, &manifest, stores, &mut report)?;
        }

        if pass_finished {
            let finding = ScrubFinding::PassCompleted(ScrubPassSummary::Tier2Stripes {
                shards_checked: report.shards_checked,
                corruptions_detected: report.corruptions_detected,
                corruptions_repaired: report.corruptions_repaired,
            });
            self.record_finding(&mut report, finding)?;
        }

        Ok(report)
    }

    fn scrub_one_stripe(
        &self,
        reader: &ErasureReader<'_>,
        manifest: &StripeManifest,
        stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
        report: &mut ScrubReport,
    ) -> Result<()> {
        let mut corrupt_indices = Vec::new();
        let mut bad_shards = BTreeSet::new();

        for (shard_index, health) in verify_stripe_shards(manifest, stores)? {
            report.shards_checked += 1;
            match health {
                ShardHealthCheck::Healthy => {}
                ShardHealthCheck::Corrupt => {
                    corrupt_indices.push(shard_index);
                    bad_shards.insert(shard_index);
                }
                ShardHealthCheck::Unavailable => {
                    bad_shards.insert(shard_index);
                }
            }
        }

        for shard_idx in corrupt_indices {
            report.corruptions_detected += 1;
            let placement = &manifest.shards[usize::from(shard_idx)];
            let Some(shard_store) = stores.get(&placement.replica) else {
                continue;
            };

            let mut repair_buf =
                ScrubRepairBuffer::new(self.storage.as_ref(), manifest.shard_bytes)?;
            let repair_res = if bad_shards.len() <= 1 {
                reader.read_shard_repaired(manifest, shard_idx, &mut repair_buf)
            } else {
                let mut excluded = bad_shards.clone();
                excluded.remove(&shard_idx);
                reader.read_shard_repaired_excluding(
                    manifest,
                    shard_idx,
                    &excluded,
                    &mut repair_buf,
                )
            };
            if repair_res.is_err() {
                continue;
            }

            let meta = manifest.shard_meta(shard_idx)?;
            let mut repair_reader = repair_buf.into_reader()?;
            if shard_store.put_shard(meta, &mut repair_reader).is_err() {
                continue;
            }

            // Confirm clean readback and BLAKE3 verification after atomic replacement.
            let verified_head = shard_store
                .head_shard(meta.key, true)
                .is_ok_and(|h| h.len == meta.len && h.digest == meta.digest);
            let verified_read = matches!(
                verify_shard_integrity(
                    shard_store.as_ref(),
                    meta.key,
                    manifest.shard_bytes,
                    placement.digest
                ),
                ShardHealthCheck::Healthy
            );
            if verified_head && verified_read {
                bad_shards.remove(&shard_idx);
                report.corruptions_repaired += 1;
                self.record_finding(
                    report,
                    ScrubFinding::Tier2ShardRepaired {
                        segment: manifest.segment.to_hex(),
                        shard_index: shard_idx,
                        replica: placement.replica.to_string(),
                        node: placement.node.clone(),
                        digest: placement.digest.to_hex(),
                        shard_bytes: manifest.shard_bytes,
                    },
                )?;
            }
        }

        Ok(())
    }
}

enum ShardHealthCheck {
    Healthy,
    Corrupt,
    Unavailable,
}

struct ShardCheckJob {
    shard_index: u8,
    store: Option<Arc<dyn ShardStore>>,
    key: ShardKey,
    shard_bytes: u64,
    digest: ShardDigest,
    io_class: io::Class,
}

fn run_shard_check_job(job: ShardCheckJob) -> (u8, ShardHealthCheck) {
    let Some(shard_store) = job.store else {
        return (job.shard_index, ShardHealthCheck::Unavailable);
    };
    let health = io::with_class(job.io_class, || {
        verify_shard_integrity(shard_store.as_ref(), job.key, job.shard_bytes, job.digest)
    });
    (job.shard_index, health)
}

fn verify_stripe_shards(
    manifest: &StripeManifest,
    stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
) -> Result<Vec<(u8, ShardHealthCheck)>> {
    let io_class = io::current();
    let jobs: Vec<ShardCheckJob> = manifest
        .shards
        .iter()
        .map(|placement| ShardCheckJob {
            shard_index: placement.shard_index,
            store: stores.get(&placement.replica).cloned(),
            key: ShardKey {
                segment: manifest.segment,
                shard_index: placement.shard_index,
            },
            shard_bytes: manifest.shard_bytes,
            digest: placement.digest,
            io_class,
        })
        .collect();

    if jobs.len() <= 1 {
        return Ok(jobs.into_iter().map(run_shard_check_job).collect());
    }
    global_fanout_pool().map(jobs, run_shard_check_job)
}

fn verify_shard_integrity(
    shard_store: &dyn ShardStore,
    key: ShardKey,
    expected_len: u64,
    expected_digest: ShardDigest,
) -> ShardHealthCheck {
    let mut sink = Blake3Sink::new();
    match shard_store.get_shard(key, &mut sink) {
        Ok(meta)
            if meta.len == expected_len
                && meta.digest == expected_digest
                && sink.bytes_written() == expected_len
                && ShardDigest(sink.finalize()) == expected_digest =>
        {
            ShardHealthCheck::Healthy
        }
        Ok(_) | Err(Error::Corruption(_)) => ShardHealthCheck::Corrupt,
        Err(_) => ShardHealthCheck::Unavailable,
    }
}

const SCRUB_REPAIR_TMP_PREFIX: &str = "gamja-scrub-repair-";
const SCRUB_REPAIR_TMP_SUFFIX: &str = ".tmp";
const STALE_SCRUB_TMP_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Sweep stale `gamja-scrub-repair-*.tmp` files older than `max_age` in `dir`.
pub(super) fn sweep_stale_repair_temps_in(dir: &std::path::Path, max_age: std::time::Duration) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now_ms = model::time::now_ms();
    let max_age_ms = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with(SCRUB_REPAIR_TMP_PREFIX) || !name.ends_with(SCRUB_REPAIR_TMP_SUFFIX) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let is_stale = max_age_ms == 0
            || meta
                .modified()
                .ok()
                .and_then(|mtime| mtime.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|dur| u64::try_from(dur.as_millis()).ok())
                .is_some_and(|mtime_ms| now_ms.saturating_sub(mtime_ms) >= max_age_ms);
        if is_stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub(super) struct TempRepairFile {
    file: Option<File>,
    path: PathBuf,
}

impl TempRepairFile {
    fn create_in(dir: &std::path::Path) -> Result<Self> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = dir.join(format!(
            "{SCRUB_REPAIR_TMP_PREFIX}{:016x}{SCRUB_REPAIR_TMP_SUFFIX}",
            u64::from_be_bytes(nonce)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self {
            file: Some(file),
            path,
        })
    }

    fn file_mut(&mut self) -> std::io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("scrub temp file closed"))
    }
}

impl Drop for TempRepairFile {
    fn drop(&mut self) {
        let _ = self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) enum ScrubRepairBuffer {
    Memory { bytes: Vec<u8>, _lease: MemoryLease },
    TempFile(TempRepairFile),
}

impl ScrubRepairBuffer {
    fn new(storage: &dyn PoolStorageAccess, shard_bytes: u64) -> Result<Self> {
        Self::new_in(storage, shard_bytes, &std::env::temp_dir())
    }

    pub(super) fn new_in(
        storage: &dyn PoolStorageAccess,
        shard_bytes: u64,
        dir: &std::path::Path,
    ) -> Result<Self> {
        if shard_bytes <= MAX_IN_MEMORY_REPAIR_BYTES
            && let Ok(lease) = storage.reserve_memory(shard_bytes as usize)
        {
            return Ok(Self::Memory {
                bytes: Vec::with_capacity(shard_bytes as usize),
                _lease: lease,
            });
        }
        sweep_stale_repair_temps_in(dir, STALE_SCRUB_TMP_AGE);
        Ok(Self::TempFile(TempRepairFile::create_in(dir)?))
    }

    fn into_reader(mut self) -> Result<ScrubRepairReader> {
        match &mut self {
            Self::Memory { .. } => {
                let Self::Memory { bytes, _lease } = self else {
                    unreachable!();
                };
                Ok(ScrubRepairReader::Memory {
                    cursor: std::io::Cursor::new(bytes),
                    _lease,
                })
            }
            Self::TempFile(temp) => {
                let file = temp.file_mut()?;
                file.flush()?;
                file.seek(SeekFrom::Start(0))?;
                let Self::TempFile(temp) = self else {
                    unreachable!();
                };
                Ok(ScrubRepairReader::TempFile(temp))
            }
        }
    }
}

impl Write for ScrubRepairBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Memory { bytes, .. } => {
                bytes.extend_from_slice(buf);
                Ok(buf.len())
            }
            Self::TempFile(temp) => temp.file_mut()?.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Memory { .. } => Ok(()),
            Self::TempFile(temp) => temp.file_mut()?.flush(),
        }
    }
}

enum ScrubRepairReader {
    Memory {
        cursor: std::io::Cursor<Vec<u8>>,
        _lease: MemoryLease,
    },
    TempFile(TempRepairFile),
}

impl Read for ScrubRepairReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cap = buf.len().min(STRIPE_CHUNK_BYTES);
        match self {
            Self::Memory { cursor, .. } => cursor.read(&mut buf[..cap]),
            Self::TempFile(temp) => temp.file_mut()?.read(&mut buf[..cap]),
        }
    }
}
