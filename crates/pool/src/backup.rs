//! Phase 13B Snapshot schedule evaluator and BLAKE3-verified incremental backup / PITR engine.
#![forbid(unsafe_code)]

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub const DEFAULT_BACKUP_BLOCK_SIZE: usize = 64 * 1024;
const MIN_BACKUP_BLOCK_SIZE: usize = 512;
const MAX_BACKUP_BLOCK_SIZE: usize = 4 * 1024 * 1024;
const BUNDLE_MAGIC: &[u8; 8] = b"GJBK0001";
const CHUNK_RECORD_HEADER_BYTES: usize = 32 + 4; // blake3[32] + len[u32 le]
const MAX_ID_BYTES: usize = 128;

/// Metadata record describing an existing committed snapshot for schedule/retention evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    pub dataset_id: u64,
    pub created_at_ms: u64,
    pub generation: u64,
    pub size_bytes: u64,
}

/// Deterministic snapshot schedule and retention policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSchedulePolicy {
    pub policy_id: String,
    pub dataset_id: u64,
    pub interval_secs: u64,
    /// Maximum number of most-recent snapshots to retain.
    pub keep_last: usize,
    /// Optional maximum snapshot age in seconds; snapshots at or older than `max_age_secs` are pruned.
    pub max_age_secs: Option<u64>,
    pub enabled: bool,
}

impl SnapshotSchedulePolicy {
    pub fn validate(&self) -> Result<()> {
        if self.policy_id.is_empty() || self.policy_id.len() > MAX_ID_BYTES {
            return Err(Error::InvalidArgument("invalid snapshot policy_id"));
        }
        if self.interval_secs == 0 {
            return Err(Error::InvalidArgument(
                "snapshot interval_secs must be >= 1",
            ));
        }
        if self.keep_last == 0 && self.max_age_secs.is_none() {
            return Err(Error::InvalidArgument(
                "snapshot retention requires keep_last >= 1 or max_age_secs",
            ));
        }
        Ok(())
    }
}

/// Output of [`SnapshotScheduleEvaluator::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleEvaluation {
    pub due: bool,
    pub next_due_at_ms: u64,
    pub overdue_ms: u64,
    pub retain_ids: Vec<String>,
    pub prune_ids: Vec<String>,
}

/// Pure deterministic snapshot schedule due calculator and retention pruner.
pub struct SnapshotScheduleEvaluator;

impl SnapshotScheduleEvaluator {
    /// Compute whether a scheduled snapshot is due at `now_ms`, and the next due timestamp.
    pub fn is_due(
        policy: &SnapshotSchedulePolicy,
        last_snapshot_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<(bool, u64)> {
        policy.validate()?;
        if !policy.enabled {
            return Ok((false, u64::MAX));
        }
        let interval_ms = policy.interval_secs.saturating_mul(1000);
        match last_snapshot_at_ms {
            None => Ok((true, now_ms)),
            Some(last_ms) => {
                let next_due = last_ms.saturating_add(interval_ms);
                Ok((now_ms >= next_due, next_due))
            }
        }
    }

    /// Deterministically partition snapshots for `policy.dataset_id` into `(retain_ids, prune_ids)`.
    /// Retains at most `keep_last` newest snapshots that are also younger than `max_age_secs`.
    pub fn plan_retention(
        policy: &SnapshotSchedulePolicy,
        snapshots: &[SnapshotRecord],
        now_ms: u64,
    ) -> Result<(Vec<String>, Vec<String>)> {
        policy.validate()?;
        let mut matching: Vec<&SnapshotRecord> = snapshots
            .iter()
            .filter(|s| s.dataset_id == policy.dataset_id)
            .collect();
        // Newest first, deterministic tie-breakers.
        matching.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| b.generation.cmp(&a.generation))
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });

        let age_cutoff = policy
            .max_age_secs
            .and_then(|secs| now_ms.checked_sub(secs.saturating_mul(1000)));

        let mut retain_ids = Vec::new();
        let mut prune_ids = Vec::new();
        for (rank, snap) in matching.into_iter().enumerate() {
            let within_count = rank < policy.keep_last;
            let expired_by_age = age_cutoff.is_some_and(|cutoff| snap.created_at_ms <= cutoff);
            if within_count && !expired_by_age {
                retain_ids.push(snap.snapshot_id.clone());
            } else {
                prune_ids.push(snap.snapshot_id.clone());
            }
        }
        Ok((retain_ids, prune_ids))
    }

    /// Evaluate both schedule due status and retention pruning deterministically.
    pub fn evaluate(
        policy: &SnapshotSchedulePolicy,
        snapshots: &[SnapshotRecord],
        now_ms: u64,
    ) -> Result<ScheduleEvaluation> {
        policy.validate()?;
        let last_ts = snapshots
            .iter()
            .filter(|s| s.dataset_id == policy.dataset_id)
            .map(|s| s.created_at_ms)
            .max();
        let (due, next_due_at_ms) = Self::is_due(policy, last_ts, now_ms)?;
        let overdue_ms = if due {
            now_ms.saturating_sub(next_due_at_ms)
        } else {
            0
        };
        let (retain_ids, prune_ids) = Self::plan_retention(policy, snapshots, now_ms)?;
        Ok(ScheduleEvaluation {
            due,
            next_due_at_ms,
            overdue_ms,
            retain_ids,
            prune_ids,
        })
    }
}

/// Input object/blob passed to [`IncrementalBackupEngine::create_backup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupObjectInput {
    pub dataset_id: u64,
    pub key: String,
    pub generation: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockExtent {
    pub offset: u64,
    pub len: u32,
    pub blake3_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupObjectEntry {
    pub dataset_id: u64,
    pub key: String,
    pub generation: u64,
    pub total_bytes: u64,
    pub content_blake3_hex: String,
    pub extents: Vec<BlockExtent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupChunkMeta {
    pub blake3_hex: String,
    pub len: u32,
    pub bundle_offset: u64,
}

/// Self-contained verifiable manifest for a full or incremental backup snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: u32,
    pub snapshot_id: String,
    pub base_snapshot_id: Option<String>,
    pub created_at_ms: u64,
    pub block_size: usize,
    pub objects: Vec<BackupObjectEntry>,
    pub bundled_chunks: Vec<BackupChunkMeta>,
    pub inherited_chunk_count: u64,
    pub copied_chunk_count: u64,
    pub copied_bytes: u64,
    pub bundle_blake3_hex: String,
    pub manifest_checksum_hex: String,
}

impl BackupManifest {
    fn compute_checksum(&self) -> Result<String> {
        let mut canonical = self.clone();
        canonical.manifest_checksum_hex.clear();
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|_| Error::InvalidArgument("failed to encode backup manifest"))?;
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }

    fn seal(&mut self) -> Result<()> {
        self.manifest_checksum_hex = self.compute_checksum()?;
        Ok(())
    }

    fn verify_checksum(&self) -> Result<()> {
        if self.version != 1 {
            return Err(Error::Corruption(
                "unsupported backup manifest version".into(),
            ));
        }
        let expected = self.compute_checksum()?;
        if self.manifest_checksum_hex != expected {
            return Err(Error::Corruption(
                "backup manifest checksum mismatch".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PitrTarget {
    SnapshotId(String),
    TimestampMs(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupVerifyReport {
    pub snapshot_id: String,
    pub verified_snapshots: usize,
    pub verified_chunks: usize,
    pub verified_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredObject {
    pub dataset_id: u64,
    pub key: String,
    pub generation: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredSnapshot {
    pub snapshot_id: String,
    pub created_at_ms: u64,
    pub objects: Vec<RestoredObject>,
}

type VerifiedSnapshotChain = Vec<(BackupManifest, BTreeMap<String, Vec<u8>>)>;

/// Content-addressed BLAKE3-chunked incremental backup & PITR restore engine.
pub struct IncrementalBackupEngine {
    root_dir: PathBuf,
    block_size: usize,
}

impl IncrementalBackupEngine {
    pub fn open(root_dir: impl AsRef<Path>, block_size: usize) -> Result<Self> {
        if !(MIN_BACKUP_BLOCK_SIZE..=MAX_BACKUP_BLOCK_SIZE).contains(&block_size) {
            return Err(Error::InvalidArgument(
                "backup block_size must be between 512 B and 4 MiB",
            ));
        }
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(root_dir.join("snapshots"))?;
        Ok(Self {
            root_dir,
            block_size,
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub const fn block_size(&self) -> usize {
        self.block_size
    }

    pub fn snapshot_dir(&self, snapshot_id: &str) -> PathBuf {
        self.root_dir.join("snapshots").join(snapshot_id)
    }

    /// Create a full (`base_snapshot_id = None`) or incremental delta backup.
    /// When `base_snapshot_id` is provided, blocks already verified in the base snapshot chain
    /// are referenced by BLAKE3 extent without copying their bytes into the new chunk bundle.
    pub fn create_backup(
        &self,
        snapshot_id: &str,
        base_snapshot_id: Option<&str>,
        created_at_ms: u64,
        objects: &[BackupObjectInput],
    ) -> Result<BackupManifest> {
        validate_snapshot_id(snapshot_id)?;
        let snap_dir = self.snapshot_dir(snapshot_id);
        if snap_dir.exists() {
            return Err(Error::Conflict(format!(
                "backup snapshot '{snapshot_id}' already exists"
            )));
        }

        let mut known_base_chunks = HashSet::new();
        if let Some(base_id) = base_snapshot_id {
            validate_snapshot_id(base_id)?;
            if base_id == snapshot_id {
                return Err(Error::InvalidArgument(
                    "base_snapshot_id cannot equal snapshot_id",
                ));
            }
            let chain = self.load_verified_chain(base_id)?;
            for (manifest, _) in chain {
                for chunk in manifest.bundled_chunks {
                    known_base_chunks.insert(chunk.blake3_hex);
                }
            }
        }

        let mut sorted_objects: Vec<&BackupObjectInput> = objects.iter().collect();
        sorted_objects.sort_by(|a, b| {
            a.dataset_id
                .cmp(&b.dataset_id)
                .then_with(|| a.key.cmp(&b.key))
        });
        for pair in sorted_objects.windows(2) {
            if pair[0].dataset_id == pair[1].dataset_id && pair[0].key == pair[1].key {
                return Err(Error::InvalidArgument(
                    "duplicate (dataset_id, key) in backup snapshot input",
                ));
            }
        }

        let tmp_dir = self
            .root_dir
            .join("snapshots")
            .join(format!(".tmp-{snapshot_id}"));
        if tmp_dir.exists() {
            fs::remove_dir_all(&tmp_dir)?;
        }
        fs::create_dir_all(&tmp_dir)?;

        let result = self.write_backup_dir(
            &tmp_dir,
            snapshot_id,
            base_snapshot_id,
            created_at_ms,
            &sorted_objects,
            &known_base_chunks,
        );
        match result {
            Ok(manifest) => {
                fs::rename(&tmp_dir, &snap_dir)?;
                Ok(manifest)
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&tmp_dir);
                Err(err)
            }
        }
    }

    fn write_backup_dir(
        &self,
        dir: &Path,
        snapshot_id: &str,
        base_snapshot_id: Option<&str>,
        created_at_ms: u64,
        sorted_objects: &[&BackupObjectInput],
        known_base_chunks: &HashSet<String>,
    ) -> Result<BackupManifest> {
        let bundle_path = dir.join("chunks.bundle");
        let mut bundle = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&bundle_path)?;
        bundle.write_all(BUNDLE_MAGIC)?;
        let mut bundle_offset = BUNDLE_MAGIC.len() as u64;

        let mut new_chunks_seen = HashSet::new();
        let mut bundled_chunks = Vec::new();
        let mut object_entries = Vec::with_capacity(sorted_objects.len());
        let mut inherited_chunk_count = 0u64;
        let mut copied_chunk_count = 0u64;
        let mut copied_bytes = 0u64;

        for obj in sorted_objects {
            let content_hash = blake3::hash(&obj.payload);
            let mut extents = Vec::new();
            let mut offset = 0u64;
            for block in obj.payload.chunks(self.block_size) {
                let hash = blake3::hash(block);
                let hex = hash.to_hex().to_string();
                let len = block.len() as u32;
                extents.push(BlockExtent {
                    offset,
                    len,
                    blake3_hex: hex.clone(),
                });
                offset += u64::from(len);

                if known_base_chunks.contains(&hex) {
                    inherited_chunk_count += 1;
                } else if new_chunks_seen.insert(hex.clone()) {
                    bundle.write_all(hash.as_bytes())?;
                    bundle.write_all(&len.to_le_bytes())?;
                    bundle.write_all(block)?;
                    bundled_chunks.push(BackupChunkMeta {
                        blake3_hex: hex,
                        len,
                        bundle_offset,
                    });
                    bundle_offset += CHUNK_RECORD_HEADER_BYTES as u64 + u64::from(len);
                    copied_chunk_count += 1;
                    copied_bytes += u64::from(len);
                }
            }
            object_entries.push(BackupObjectEntry {
                dataset_id: obj.dataset_id,
                key: obj.key.clone(),
                generation: obj.generation,
                total_bytes: obj.payload.len() as u64,
                content_blake3_hex: content_hash.to_hex().to_string(),
                extents,
            });
        }
        bundle.sync_data()?;
        let bundle_blake3_hex = hash_file_blake3(&bundle_path)?;

        let mut manifest = BackupManifest {
            version: 1,
            snapshot_id: snapshot_id.to_owned(),
            base_snapshot_id: base_snapshot_id.map(str::to_owned),
            created_at_ms,
            block_size: self.block_size,
            objects: object_entries,
            bundled_chunks,
            inherited_chunk_count,
            copied_chunk_count,
            copied_bytes,
            bundle_blake3_hex,
            manifest_checksum_hex: String::new(),
        };
        manifest.seal()?;

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|_| Error::InvalidArgument("failed to encode backup manifest"))?;
        let manifest_path = dir.join("manifest.json");
        let mut mf = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&manifest_path)?;
        mf.write_all(&manifest_bytes)?;
        mf.sync_data()?;
        Ok(manifest)
    }

    /// Verify `snapshot_id`'s manifest checksum, chunk bundle digest, every chunk BLAKE3 digest,
    /// and its full `base_snapshot_id` ancestor chain. Fails closed on any corruption.
    pub fn verify_backup(&self, snapshot_id: &str) -> Result<BackupVerifyReport> {
        validate_snapshot_id(snapshot_id)?;
        let chain = self.load_verified_chain(snapshot_id)?;
        let mut chunk_set = HashMap::<String, u32>::new();
        let mut verified_chunks = 0usize;
        let mut verified_bytes = 0u64;
        for (manifest, chunks) in &chain {
            for (hex, data) in chunks {
                chunk_set.insert(hex.clone(), data.len() as u32);
                verified_chunks += 1;
                verified_bytes += data.len() as u64;
            }
            // Verify every extent in the manifest is backed by a verified chunk with matching size.
            for obj in &manifest.objects {
                for ext in &obj.extents {
                    let Some(&len) = chunk_set.get(&ext.blake3_hex) else {
                        return Err(Error::Corruption(format!(
                            "snapshot '{}' object '{}' missing chunk {}",
                            manifest.snapshot_id, obj.key, ext.blake3_hex
                        )));
                    };
                    if len != ext.len {
                        return Err(Error::Corruption(format!(
                            "snapshot '{}' chunk {} length mismatch",
                            manifest.snapshot_id, ext.blake3_hex
                        )));
                    }
                }
            }
        }
        Ok(BackupVerifyReport {
            snapshot_id: snapshot_id.to_owned(),
            verified_snapshots: chain.len(),
            verified_chunks,
            verified_bytes,
        })
    }

    /// Point-in-time restore (`SnapshotId` or latest snapshot `<= TimestampMs`).
    /// Verifies every manifest, bundle, chunk BLAKE3, and whole-object digest; fails closed on any corruption.
    pub fn restore_pitr(&self, target: PitrTarget) -> Result<RestoredSnapshot> {
        let target_id = match target {
            PitrTarget::SnapshotId(id) => {
                validate_snapshot_id(&id)?;
                if !self.snapshot_dir(&id).exists() {
                    return Err(Error::NotFound);
                }
                id
            }
            PitrTarget::TimestampMs(ts) => self.resolve_snapshot_at_or_before(ts)?,
        };

        let chain = self.load_verified_chain(&target_id)?;
        let target_manifest = &chain.last().ok_or(Error::NotFound)?.0;

        let mut chunk_data = HashMap::<String, Vec<u8>>::new();
        for (_, chunks) in &chain {
            for (hex, bytes) in chunks {
                chunk_data.insert(hex.clone(), bytes.clone());
            }
        }

        let mut restored_objects = Vec::with_capacity(target_manifest.objects.len());
        for obj in &target_manifest.objects {
            let mut buf = Vec::with_capacity(obj.total_bytes as usize);
            let mut expected_offset = 0u64;
            for ext in &obj.extents {
                if ext.offset != expected_offset {
                    return Err(Error::Corruption(format!(
                        "non-contiguous extent offset in '{}'",
                        obj.key
                    )));
                }
                let chunk = chunk_data.get(&ext.blake3_hex).ok_or_else(|| {
                    Error::Corruption(format!(
                        "missing verified chunk {} for '{}'",
                        ext.blake3_hex, obj.key
                    ))
                })?;
                if chunk.len() != ext.len as usize {
                    return Err(Error::Corruption(format!(
                        "chunk length mismatch for '{}'",
                        obj.key
                    )));
                }
                buf.extend_from_slice(chunk);
                expected_offset += u64::from(ext.len);
            }
            if buf.len() as u64 != obj.total_bytes {
                return Err(Error::Corruption(format!(
                    "restored object '{}' byte length mismatch",
                    obj.key
                )));
            }
            let actual_hash = blake3::hash(&buf).to_hex().to_string();
            if actual_hash != obj.content_blake3_hex {
                return Err(Error::Corruption(format!(
                    "restored object '{}' content BLAKE3 mismatch",
                    obj.key
                )));
            }
            restored_objects.push(RestoredObject {
                dataset_id: obj.dataset_id,
                key: obj.key.clone(),
                generation: obj.generation,
                payload: buf,
            });
        }

        Ok(RestoredSnapshot {
            snapshot_id: target_manifest.snapshot_id.clone(),
            created_at_ms: target_manifest.created_at_ms,
            objects: restored_objects,
        })
    }

    fn resolve_snapshot_at_or_before(&self, ts_ms: u64) -> Result<String> {
        let snaps_dir = self.root_dir.join("snapshots");
        let mut best: Option<(u64, String)> = None;
        for entry in fs::read_dir(&snaps_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name.to_str() else {
                continue;
            };
            if id.starts_with(".tmp-") || !entry.file_type()?.is_dir() {
                continue;
            }
            let manifest = read_and_verify_manifest(&entry.path().join("manifest.json"))?;
            if manifest.created_at_ms <= ts_ms {
                let candidate = (manifest.created_at_ms, manifest.snapshot_id);
                if best.as_ref().is_none_or(|b| candidate > *b) {
                    best = Some(candidate);
                }
            }
        }
        best.map(|(_, id)| id).ok_or(Error::NotFound)
    }

    /// Load and verify the chain from root ancestor down to `snapshot_id`.
    fn load_verified_chain(&self, snapshot_id: &str) -> Result<VerifiedSnapshotChain> {
        let mut visited = HashSet::new();
        let mut reverse_chain = Vec::new();
        let mut cursor = Some(snapshot_id.to_owned());

        while let Some(id) = cursor {
            if !visited.insert(id.clone()) {
                return Err(Error::Corruption(
                    "backup base_snapshot_id cycle detected".into(),
                ));
            }
            let dir = self.snapshot_dir(&id);
            if !dir.exists() {
                return Err(Error::NotFound);
            }
            let manifest = read_and_verify_manifest(&dir.join("manifest.json"))?;
            if manifest.snapshot_id != id {
                return Err(Error::Corruption(
                    "backup manifest snapshot_id mismatch".into(),
                ));
            }
            let chunks = read_and_verify_bundle(&dir.join("chunks.bundle"), &manifest)?;
            cursor = manifest.base_snapshot_id.clone();
            reverse_chain.push((manifest, chunks));
        }

        reverse_chain.reverse();
        Ok(reverse_chain)
    }
}

fn read_and_verify_manifest(path: &Path) -> Result<BackupManifest> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
        Err(err) => return Err(err.into()),
    };
    let manifest: BackupManifest = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Corruption("corrupt backup manifest JSON".into()))?;
    manifest.verify_checksum()?;
    Ok(manifest)
}

fn read_and_verify_bundle(
    path: &Path,
    manifest: &BackupManifest,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let actual_bundle_hash = hash_file_blake3(path).map_err(|err| match err {
        Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            Error::Corruption("missing backup chunks.bundle".into())
        }
        other => other,
    })?;
    if actual_bundle_hash != manifest.bundle_blake3_hex {
        return Err(Error::Corruption(
            "backup chunks.bundle BLAKE3 mismatch".into(),
        ));
    }

    let mut file = File::open(path)?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|_| Error::Corruption("truncated backup chunks.bundle header".into()))?;
    if &magic != BUNDLE_MAGIC {
        return Err(Error::Corruption(
            "invalid backup chunks.bundle magic".into(),
        ));
    }

    let mut chunks = BTreeMap::new();
    for meta in &manifest.bundled_chunks {
        file.seek(SeekFrom::Start(meta.bundle_offset))
            .map_err(|_| Error::Corruption("invalid chunk offset in chunks.bundle".into()))?;
        let mut hdr = [0u8; CHUNK_RECORD_HEADER_BYTES];
        file.read_exact(&mut hdr)
            .map_err(|_| Error::Corruption("truncated chunk record header".into()))?;
        let stored_len = u32::from_le_bytes(hdr[32..36].try_into().unwrap());
        if stored_len != meta.len || stored_len as usize > MAX_BACKUP_BLOCK_SIZE {
            return Err(Error::Corruption("chunk length mismatch in bundle".into()));
        }
        let mut payload = vec![0u8; stored_len as usize];
        file.read_exact(&mut payload)
            .map_err(|_| Error::Corruption("truncated chunk payload in bundle".into()))?;
        let actual = blake3::hash(&payload);
        if actual.as_bytes() != &hdr[0..32] || actual.to_hex().as_str() != meta.blake3_hex {
            return Err(Error::Corruption(format!(
                "corrupted chunk BLAKE3 mismatch for {}",
                meta.blake3_hex
            )));
        }
        chunks.insert(meta.blake3_hex.clone(), payload);
    }
    Ok(chunks)
}

fn hash_file_blake3(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn validate_snapshot_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > MAX_ID_BYTES
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument("invalid snapshot_id"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
}
