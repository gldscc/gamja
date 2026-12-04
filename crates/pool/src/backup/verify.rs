use super::{
    BUNDLE_MAGIC, BackupManifest, BackupVerifyReport, CHUNK_RECORD_HEADER_BYTES,
    IncrementalBackupEngine, MAX_BACKUP_BLOCK_SIZE, VerifiedSnapshotChain, hash_file_blake3,
    validate_snapshot_id,
};
use model::{Error, Result, binary::read_u32_le};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::Path,
};

impl IncrementalBackupEngine {
    /// Verify `snapshot_id`'s manifest checksum, chunk bundle digest, every chunk BLAKE3 digest,
    /// and its full `base_snapshot_id` ancestor chain. Fails closed on any corruption.
    pub fn verify_backup(&self, snapshot_id: &str) -> Result<BackupVerifyReport> {
        validate_snapshot_id(snapshot_id)?;
        let chain = self.load_verified_chain(snapshot_id)?;
        let mut chunk_set = HashMap::<&str, u32>::new();
        let mut verified_chunks = 0usize;
        let mut verified_bytes = 0u64;
        for (manifest, chunks) in &chain {
            for (hex, data) in chunks {
                let chunk_len = model::binary::checked_u32_len(data.len(), "backup chunk")?;
                chunk_set.insert(hex.as_str(), chunk_len);
                verified_chunks += 1;
                verified_bytes += data.len() as u64;
            }
            // Verify every extent in the manifest is backed by a verified chunk with matching size.
            for obj in &manifest.objects {
                for ext in &obj.extents {
                    let Some(&len) = chunk_set.get(ext.blake3_hex.as_str()) else {
                        return Err(Error::Corruption(
                            format!(
                                "snapshot '{}' object '{}' missing chunk {}",
                                manifest.snapshot_id, obj.key, ext.blake3_hex
                            )
                            .into(),
                        ));
                    };
                    if len != ext.len {
                        return Err(Error::Corruption(
                            format!(
                                "snapshot '{}' chunk {} length mismatch",
                                manifest.snapshot_id, ext.blake3_hex
                            )
                            .into(),
                        ));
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

    pub(super) fn resolve_snapshot_at_or_before(&self, ts_ms: u64) -> Result<String> {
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
    pub(super) fn load_verified_chain(&self, snapshot_id: &str) -> Result<VerifiedSnapshotChain> {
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

const MAX_BACKUP_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

fn read_and_verify_manifest(path: &Path) -> Result<BackupManifest> {
    let bytes = match model::fs::read_bounded(path, MAX_BACKUP_MANIFEST_BYTES) {
        Ok(b) => b,
        Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::NotFound);
        }
        Err(err) => return Err(err),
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
        let stored_len = read_u32_le(&hdr[32..36])?;
        if stored_len != meta.len || stored_len as usize > MAX_BACKUP_BLOCK_SIZE {
            return Err(Error::Corruption("chunk length mismatch in bundle".into()));
        }
        let mut payload = vec![0u8; stored_len as usize];
        file.read_exact(&mut payload)
            .map_err(|_| Error::Corruption("truncated chunk payload in bundle".into()))?;
        let actual = blake3::hash(&payload);
        if actual.as_bytes() != &hdr[0..32] || actual.to_hex().as_str() != meta.blake3_hex {
            return Err(Error::Corruption(
                format!("corrupted chunk BLAKE3 mismatch for {}", meta.blake3_hex).into(),
            ));
        }
        chunks.insert(meta.blake3_hex.clone(), payload);
    }
    Ok(chunks)
}
