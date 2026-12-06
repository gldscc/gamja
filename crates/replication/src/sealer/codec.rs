use contracts::replication::{ErasureScheme, SegmentId, ShardDigest};
use erasure::{LocalReconstructionCode, ReedSolomon};
pub(super) use model::fs::private_dir as ensure_dir;
use model::{ChunkId, Error, Result, STRIPE_CHUNK_BYTES};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use volume::Store;

pub(crate) enum Codec {
    Rs(ReedSolomon),
    Lrc(LocalReconstructionCode),
}

impl Codec {
    pub(crate) fn from_scheme(scheme: ErasureScheme) -> Result<Self> {
        scheme.validate()?;
        match scheme {
            ErasureScheme::Rs {
                data_shards,
                parity_shards,
            } => Ok(Self::Rs(ReedSolomon::new(
                usize::from(data_shards),
                usize::from(parity_shards),
            )?)),
            ErasureScheme::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => Ok(Self::Lrc(LocalReconstructionCode::new(
                usize::from(data_shards),
                usize::from(local_parities),
                usize::from(global_parities),
            )?)),
        }
    }

    pub(crate) fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
    ) -> Result<()> {
        match self {
            Self::Rs(rs) => rs.encode(data, parity),
            Self::Lrc(lrc) => lrc.encode(data, parity),
        }
    }
}

pub(super) struct PaddedShardReader {
    file: File,
    remaining_file: u64,
    remaining_pad: u64,
}

impl PaddedShardReader {
    pub(super) fn new(
        mut file: File,
        segment_bytes: u64,
        shard_bytes: u64,
        shard_idx: usize,
    ) -> Result<Self> {
        let start = (shard_idx as u64).saturating_mul(shard_bytes);
        let available = segment_bytes.saturating_sub(start).min(shard_bytes);
        if available > 0 {
            file.seek(SeekFrom::Start(start))?;
        }
        Ok(Self {
            file,
            remaining_file: available,
            remaining_pad: shard_bytes - available,
        })
    }
}

impl Read for PaddedShardReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining_file > 0 {
            let limit = self.remaining_file.min(buf.len() as u64) as usize;
            let n = self.file.read(&mut buf[..limit])?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "source segment shrank during Tier 2 seal",
                ));
            }
            self.remaining_file -= n as u64;
            return Ok(n);
        }
        if self.remaining_pad > 0 {
            let n = self.remaining_pad.min(buf.len() as u64) as usize;
            buf[..n].fill(0);
            self.remaining_pad -= n as u64;
            return Ok(n);
        }
        Ok(0)
    }
}

pub(super) fn read_padded_data_slice(
    file: &mut File,
    segment_bytes: u64,
    shard_bytes: u64,
    shard_idx: usize,
    chunk_off: u64,
    dst: &mut [u8],
) -> Result<()> {
    let abs_start = (shard_idx as u64)
        .saturating_mul(shard_bytes)
        .saturating_add(chunk_off);
    let available = segment_bytes
        .saturating_sub(abs_start)
        .min(dst.len() as u64) as usize;
    if available > 0 {
        file.seek(SeekFrom::Start(abs_start))?;
        file.read_exact(&mut dst[..available])?;
    }
    if available < dst.len() {
        dst[available..].fill(0);
    }
    Ok(())
}

pub(super) fn hash_file_blake3(
    path: &Path,
    expected_len: u64,
    store: &Store,
) -> Result<ShardDigest> {
    let _mem = store.reserve_memory(STRIPE_CHUNK_BYTES)?;
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
    let mut hasher = blake3::Hasher::new();
    let mut remaining = expected_len;
    while remaining > 0 {
        let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
        file.read_exact(&mut buf[..to_read])?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(ShardDigest(ChunkId(*hasher.finalize().as_bytes())))
}

pub(crate) fn random_nonce_u64() -> Result<u64> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
    Ok(u64::from_be_bytes(nonce))
}

/// Sweep any leftover crash-orphan files or subdirectories inside a dedicated Tier-2 scratch dir.
pub(crate) fn sweep_scratch_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

pub(crate) struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub(crate) fn create(root: &Path, segment: SegmentId) -> Result<Self> {
        let nonce = random_nonce_u64()?;
        let path = root.join(format!("{}-{nonce:016x}", segment.to_hex()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
