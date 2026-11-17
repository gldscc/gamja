use crate::{
    compression,
    format::{self, corrupt},
    index::Location,
};
use model::{ChunkId, DatasetId, OperationId, Result};
use std::{
    fs::{File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub(crate) const HEADER_BYTES: usize = 96;

pub(crate) fn path(root: &Path, _dataset: DatasetId, operation: OperationId) -> PathBuf {
    root.join(format!("{:02x}.pack", operation.0))
}
pub(crate) struct Writer {
    file: File,
    parent: PathBuf,
    dataset: DatasetId,
    operation: OperationId,
}
impl Writer {
    pub fn open(root: &Path, dataset: DatasetId, operation: OperationId) -> Result<Self> {
        if operation.0 >= 256 {
            return Err(corrupt("invalid shared Pack shard"));
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path(root, dataset, operation))?;
        Ok(Self {
            file,
            parent: root.to_path_buf(),
            dataset,
            operation,
        })
    }
    pub fn append(
        &mut self,
        hash: ChunkId,
        logical: u32,
        codec: u8,
        payload: &[u8],
    ) -> Result<Location> {
        let offset = self.file.seek(SeekFrom::End(0))?;
        let mut header = [0u8; HEADER_BYTES];
        header[..8].copy_from_slice(b"GAMJAK02");
        header[8..12].copy_from_slice(&2u32.to_le_bytes());
        header[12..20].copy_from_slice(&self.dataset.0.to_le_bytes());
        header[20..52].copy_from_slice(&hash.0);
        header[52..56].copy_from_slice(&logical.to_le_bytes());
        header[56..60].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        header[60] = codec;
        let mut checksum = blake3::Hasher::new();
        checksum.update(&header[..64]);
        checksum.update(payload);
        header[64..].copy_from_slice(checksum.finalize().as_bytes());
        self.file.write_all(&header)?;
        self.file.write_all(payload)?;
        self.file.sync_all()?;
        // The index must never publish a location until the Pack name and bytes are durable.
        format::sync_directory(&self.parent)?;
        Ok(Location {
            pack: self.operation,
            offset,
            stored: payload.len() as u32,
            logical,
            codec,
        })
    }
}

pub(crate) fn read(
    root: &Path,
    dataset: DatasetId,
    hash: ChunkId,
    location: Location,
) -> Result<Vec<u8>> {
    let mut file = File::open(path(root, dataset, location.pack))?;
    file.seek(SeekFrom::Start(location.offset))?;
    let mut header = [0u8; HEADER_BYTES];
    format::read_exact(&mut file, &mut header)?;
    if &header[..8] != b"GAMJAK02"
        || header[8..12] != 2u32.to_le_bytes()
        || u64::from_le_bytes(header[12..20].try_into().unwrap()) != dataset.0
        || header[20..52] != hash.0
        || u32::from_le_bytes(header[52..56].try_into().unwrap()) != location.logical
        || u32::from_le_bytes(header[56..60].try_into().unwrap()) != location.stored
        || header[60] != location.codec
    {
        return Err(corrupt("Pack chunk header differs from index"));
    }
    if location.stored as usize > crate::chunking::MAX_BYTES
        || location.logical == 0
        || location.logical as usize > crate::chunking::MAX_BYTES
    {
        return Err(corrupt("Pack chunk exceeds bounded length"));
    }
    let mut payload = vec![0u8; location.stored as usize];
    format::read_exact(&mut file, &mut payload)?;
    let mut checksum = blake3::Hasher::new();
    checksum.update(&header[..64]);
    checksum.update(&payload);
    if checksum.finalize().as_bytes() != &header[64..] {
        return Err(corrupt("Pack chunk checksum mismatch"));
    }
    let raw = compression::decode_owned(location.codec, payload, location.logical as usize)?;
    if blake3::hash(&raw).as_bytes() != &hash.0 {
        return Err(corrupt("uncompressed chunk digest mismatch"));
    }
    Ok(raw)
}
