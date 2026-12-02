use super::{BitRotScrubber, MAX_IN_MEMORY_REPAIR_BYTES, ScrubReport};
use crate::{
    PoolStorageAccess,
    replication::{ErasureReader, ManifestStore},
};
use contracts::{
    events::EventSeverity,
    replication::{
        ReplicaId, STRIPE_CHUNK_BYTES, ShardDigest, ShardKey, ShardStore, StripeManifest,
        StripeState,
    },
};
use model::{ChunkId, Error, Result};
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

        let after = {
            let cursors = self
                .cursors
                .lock()
                .map_err(|_| Error::OutcomeUnknown("scrub cursor lock poisoned".into()))?;
            cursors.stripe_after
        };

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
        {
            let mut cursors = self
                .cursors
                .lock()
                .map_err(|_| Error::OutcomeUnknown("scrub cursor lock poisoned".into()))?;
            cursors.stripe_after = next_cursor;
        }

        let reader = ErasureReader::borrowed(self.storage.raw_volume_store(), stores);
        for manifest in batch {
            if manifest.state == StripeState::Retired {
                continue;
            }
            manifest.validate()?;
            self.scrub_one_stripe(&reader, &manifest, stores, &mut report)?;
        }

        if pass_finished {
            report.events.push(self.make_event(
                "scrub.pass_completed",
                EventSeverity::Info,
                "tier2-stripes",
                serde_json::json!({
                    "scope": "tier2_stripes",
                    "shards_checked": report.shards_checked,
                    "corruptions_detected": report.corruptions_detected,
                    "corruptions_repaired": report.corruptions_repaired,
                }),
            ));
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

        for placement in &manifest.shards {
            report.shards_checked += 1;
            let Some(shard_store) = stores.get(&placement.replica) else {
                bad_shards.insert(placement.shard_index);
                continue;
            };
            let key = ShardKey {
                segment: manifest.segment,
                shard_index: placement.shard_index,
            };
            match verify_shard_integrity(
                shard_store.as_ref(),
                key,
                manifest.shard_bytes,
                placement.digest,
            ) {
                ShardHealthCheck::Healthy => {}
                ShardHealthCheck::Corrupt => {
                    corrupt_indices.push(placement.shard_index);
                    bad_shards.insert(placement.shard_index);
                }
                ShardHealthCheck::Unavailable => {
                    bad_shards.insert(placement.shard_index);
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
                report.events.push(self.make_event(
                    "scrub.corruption_repaired",
                    EventSeverity::Warning,
                    format!("{}:{}", manifest.segment, shard_idx),
                    serde_json::json!({
                        "segment": manifest.segment.to_hex(),
                        "shard_index": shard_idx,
                        "replica": placement.replica.to_string(),
                        "node": placement.node,
                        "digest": placement.digest.to_hex(),
                        "shard_bytes": manifest.shard_bytes,
                    }),
                ));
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

fn verify_shard_integrity(
    shard_store: &dyn ShardStore,
    key: ShardKey,
    expected_len: u64,
    expected_digest: ShardDigest,
) -> ShardHealthCheck {
    let mut sink = HashingSink::default();
    match shard_store.get_shard(key, &mut sink) {
        Ok(meta)
            if meta.len == expected_len
                && meta.digest == expected_digest
                && sink.written == expected_len
                && sink.digest() == expected_digest =>
        {
            ShardHealthCheck::Healthy
        }
        Ok(_) | Err(Error::Corruption(_)) => ShardHealthCheck::Corrupt,
        Err(_) => ShardHealthCheck::Unavailable,
    }
}

#[derive(Default)]
struct HashingSink {
    hasher: blake3::Hasher,
    written: u64,
}

impl HashingSink {
    fn digest(&self) -> ShardDigest {
        ShardDigest(ChunkId(*self.hasher.finalize().as_bytes()))
    }
}

impl Write for HashingSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum ScrubRepairBuffer {
    Memory { bytes: Vec<u8>, _lease: MemoryLease },
    TempFile { file: File, path: PathBuf },
}

impl ScrubRepairBuffer {
    fn new(storage: &dyn PoolStorageAccess, shard_bytes: u64) -> Result<Self> {
        if shard_bytes <= MAX_IN_MEMORY_REPAIR_BYTES
            && let Ok(lease) = storage.reserve_memory(shard_bytes as usize)
        {
            return Ok(Self::Memory {
                bytes: Vec::with_capacity(shard_bytes as usize),
                _lease: lease,
            });
        }
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = std::env::temp_dir().join(format!(
            "gamja-scrub-repair-{:016x}.tmp",
            u64::from_be_bytes(nonce)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self::TempFile { file, path })
    }

    fn into_reader(self) -> Result<ScrubRepairReader> {
        match self {
            Self::Memory { bytes, _lease } => Ok(ScrubRepairReader::Memory {
                cursor: std::io::Cursor::new(bytes),
                _lease,
            }),
            Self::TempFile { mut file, path } => {
                file.flush()?;
                file.seek(SeekFrom::Start(0))?;
                Ok(ScrubRepairReader::TempFile { file, path })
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
            Self::TempFile { file, .. } => file.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Memory { .. } => Ok(()),
            Self::TempFile { file, .. } => file.flush(),
        }
    }
}

enum ScrubRepairReader {
    Memory {
        cursor: std::io::Cursor<Vec<u8>>,
        _lease: MemoryLease,
    },
    TempFile {
        file: File,
        path: PathBuf,
    },
}

impl Read for ScrubRepairReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cap = buf.len().min(STRIPE_CHUNK_BYTES);
        match self {
            Self::Memory { cursor, .. } => cursor.read(&mut buf[..cap]),
            Self::TempFile { file, .. } => file.read(&mut buf[..cap]),
        }
    }
}

impl Drop for ScrubRepairReader {
    fn drop(&mut self) {
        if let Self::TempFile { path, .. } = self {
            let _ = fs::remove_file(path);
        }
    }
}
