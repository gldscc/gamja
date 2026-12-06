//! Phase 13B Snapshot schedule evaluator and BLAKE3-verified incremental backup / PITR engine.
#![forbid(unsafe_code)]

mod schedule;
mod verify;
pub mod worm;

#[cfg(test)]
mod tests;

pub use schedule::{
    ScheduleEvaluation, SnapshotRecord, SnapshotScheduleEvaluator, SnapshotSchedulePolicy,
};
pub use worm::{
    RestoredWormSnapshot, SealWormSnapshotReq, WORM_PIN_PREFIX, WORM_RCPT_PREFIX, WormLockStore,
    WormObjectInput, is_branch_worm_locked, max_worm_pin_generation, visit_worm_live_receipts,
    worm_pin_count,
};

use model::{
    Error, Result,
    crypto::ct_eq,
    fs::{atomic_write, ensure_dir},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Write},
    path::{Path, PathBuf},
};

pub const DEFAULT_BACKUP_BLOCK_SIZE: usize = 64 * 1024;
const MIN_BACKUP_BLOCK_SIZE: usize = 512;
const MAX_BACKUP_BLOCK_SIZE: usize = 4 * 1024 * 1024;
const BUNDLE_MAGIC: &[u8; 8] = &model::binary::Magic::PoolBackupBundle.as_8();
const CHUNK_RECORD_HEADER_BYTES: usize = 32 + 4; // blake3[32] + len[u32 le]
const MAX_ID_BYTES: usize = 128;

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
            .map_err(|_| Error::InvalidArgument("failed to encode backup manifest".into()))?;
        Ok(model::hex::encode(blake3::hash(&bytes).as_bytes()))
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
        if !ct_eq(self.manifest_checksum_hex.as_bytes(), expected.as_bytes()) {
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
    pub application_metadata: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredSnapshot {
    pub snapshot_id: String,
    pub created_at_ms: u64,
    pub objects: Vec<RestoredObject>,
}

struct BundleWriter {
    writer: BufWriter<File>,
    hasher: blake3::Hasher,
}

impl BundleWriter {
    fn create(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        Ok(Self {
            writer: BufWriter::new(file),
            hasher: blake3::Hasher::new(),
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write_all(bytes)?;
        self.hasher.update(bytes);
        Ok(())
    }

    fn finish(self) -> Result<String> {
        let file = self
            .writer
            .into_inner()
            .map_err(|err| Error::from(err.into_error()))?;
        file.sync_data()?;
        Ok(model::hex::encode(self.hasher.finalize().as_bytes()))
    }
}

/// Content-addressed BLAKE3-chunked incremental backup & PITR restore engine.
pub struct IncrementalBackupEngine {
    root_dir: PathBuf,
    block_size: usize,
}

impl IncrementalBackupEngine {
    pub fn open(root_dir: impl AsRef<Path>, block_size: usize) -> Result<Self> {
        if !(MIN_BACKUP_BLOCK_SIZE..=MAX_BACKUP_BLOCK_SIZE).contains(&block_size) {
            return Err(Error::InvalidArgument(
                "backup block_size must be between 512 B and 4 MiB".into(),
            ));
        }
        let root_dir = root_dir.as_ref().to_path_buf();
        ensure_dir(
            &root_dir.join("snapshots"),
            "backup root must be a directory",
        )?;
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
            return Err(Error::Conflict(
                format!("backup snapshot '{snapshot_id}' already exists").into(),
            ));
        }

        let mut known_base_chunks = HashSet::<[u8; 32]>::new();
        if let Some(base_id) = base_snapshot_id {
            validate_snapshot_id(base_id)?;
            if base_id == snapshot_id {
                return Err(Error::InvalidArgument(
                    "base_snapshot_id cannot equal snapshot_id".into(),
                ));
            }
            let chain = self.load_verified_manifest_chain(base_id)?;
            for manifest in chain {
                for chunk in manifest.bundled_chunks {
                    known_base_chunks.insert(decode_hash_hex(&chunk.blake3_hex, "backup chunk")?);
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
                    "duplicate (dataset_id, key) in backup snapshot input".into(),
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
        ensure_dir(&tmp_dir, "backup staging path must be a directory")?;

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
                model::fs::atomic_rename(&tmp_dir, &snap_dir)?;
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
        known_base_chunks: &HashSet<[u8; 32]>,
    ) -> Result<BackupManifest> {
        let bundle_path = dir.join("chunks.bundle");
        let mut bundle = BundleWriter::create(&bundle_path)?;
        bundle.write_all(BUNDLE_MAGIC)?;
        let mut bundle_offset = BUNDLE_MAGIC.len() as u64;

        let mut new_chunks_seen = HashSet::<[u8; 32]>::new();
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
                let hash_bytes = *hash.as_bytes();
                let hash_hex = model::hex::encode(&hash_bytes);
                let len = model::binary::checked_u32_len(block.len(), "backup chunk")?;
                extents.push(BlockExtent {
                    offset,
                    len,
                    blake3_hex: hash_hex.clone(),
                });
                offset += u64::from(len);

                if known_base_chunks.contains(&hash_bytes) {
                    inherited_chunk_count += 1;
                } else if new_chunks_seen.insert(hash_bytes) {
                    bundle.write_all(&hash_bytes)?;
                    bundle.write_all(&len.to_le_bytes())?;
                    bundle.write_all(block)?;
                    bundled_chunks.push(BackupChunkMeta {
                        blake3_hex: hash_hex,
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
                content_blake3_hex: model::hex::encode(content_hash.as_bytes()),
                extents,
            });
        }
        let bundle_blake3_hex = bundle.finish()?;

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
            .map_err(|_| Error::InvalidArgument("failed to encode backup manifest".into()))?;
        atomic_write(&dir.join("manifest.json"), &manifest_bytes, None)?;
        Ok(manifest)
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

        let chain = self.load_verified_manifest_chain(&target_id)?;
        let target_manifest = chain.last().ok_or(Error::NotFound)?;

        let mut bundle_files = Vec::with_capacity(chain.len());
        let mut chunk_locations = HashMap::<[u8; 32], (usize, u32, u64)>::new();
        for (snap_idx, manifest) in chain.iter().enumerate() {
            let bundle_path = self
                .snapshot_dir(&manifest.snapshot_id)
                .join("chunks.bundle");
            let file = verify::open_verified_bundle(&bundle_path, manifest)?;
            bundle_files.push(file);
            for meta in &manifest.bundled_chunks {
                let hash = decode_hash_hex(&meta.blake3_hex, "backup chunk")?;
                chunk_locations.insert(hash, (snap_idx, meta.len, meta.bundle_offset));
            }
        }

        let mut restored_objects = Vec::with_capacity(target_manifest.objects.len());
        for obj in &target_manifest.objects {
            let total_bytes = usize::try_from(obj.total_bytes).map_err(|_| {
                Error::InvalidArgument("restored object size exceeds address space".into())
            })?;
            let mut buf = Vec::with_capacity(total_bytes);
            let mut expected_offset = 0u64;
            for ext in &obj.extents {
                if ext.offset != expected_offset {
                    return Err(Error::Corruption(
                        format!("non-contiguous extent offset in '{}'", obj.key).into(),
                    ));
                }
                let ext_hash = decode_hash_hex(&ext.blake3_hex, "backup extent")?;
                let &(snap_idx, meta_len, bundle_offset) =
                    chunk_locations.get(&ext_hash).ok_or_else(|| {
                        Error::Corruption(
                            format!(
                                "missing verified chunk {} for '{}'",
                                ext.blake3_hex, obj.key
                            )
                            .into(),
                        )
                    })?;
                if meta_len != ext.len {
                    return Err(Error::Corruption(
                        format!("chunk length mismatch for '{}'", obj.key).into(),
                    ));
                }
                let start = buf.len();
                buf.resize(start + ext.len as usize, 0);
                verify::read_and_verify_chunk_at(
                    &bundle_files[snap_idx],
                    &ext_hash,
                    ext.len,
                    bundle_offset,
                    &mut buf[start..],
                )?;
                expected_offset += u64::from(ext.len);
            }
            if buf.len() as u64 != obj.total_bytes {
                return Err(Error::Corruption(
                    format!("restored object '{}' byte length mismatch", obj.key).into(),
                ));
            }
            let expected_content = decode_hash_hex(&obj.content_blake3_hex, "object content")?;
            if !ct_eq(blake3::hash(&buf).as_bytes(), &expected_content) {
                return Err(Error::Corruption(
                    format!("restored object '{}' content BLAKE3 mismatch", obj.key).into(),
                ));
            }
            restored_objects.push(RestoredObject {
                dataset_id: obj.dataset_id,
                key: obj.key.clone(),
                generation: obj.generation,
                payload: buf,
                application_metadata: Vec::new(),
            });
        }

        Ok(RestoredSnapshot {
            snapshot_id: target_manifest.snapshot_id.clone(),
            created_at_ms: target_manifest.created_at_ms,
            objects: restored_objects,
        })
    }
}

pub(super) fn decode_hash_hex(hex_str: &str, label: &'static str) -> Result<[u8; 32]> {
    model::hex::decode_array_lower::<32>(hex_str, label)
        .map_err(|_| Error::Corruption(format!("invalid {label} blake3 hex").into()))
}

pub(super) fn hash_file_blake3(path: &Path) -> Result<[u8; 32]> {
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
    Ok(*hasher.finalize().as_bytes())
}

pub(super) fn validate_snapshot_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > MAX_ID_BYTES
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument("invalid snapshot_id".into()));
    }
    Ok(())
}
