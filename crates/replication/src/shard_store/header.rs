//! Shard file header codec, validation, and filename parsing (`GJSHD001`).

use contracts::replication::{
    MAX_SEGMENT_BYTES, MAX_SHARDS_PER_STRIPE, SegmentId, ShardDigest, ShardKey, ShardMeta,
};
use model::{ChunkId, Error, Result};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

pub(super) const HEADER_BYTES: usize = 4096;
const HEADER_MAGIC: &[u8; 8] = &model::binary::Magic::ReplicationShardHeader.as_8();

/// Metadata snapshot of one committed `.shard` file discovered on disk by
/// [`super::LocalShardStore::list_local_shards`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalShardEntry {
    pub key: ShardKey,
    /// Payload byte length excluding the 4 KiB `GJSHD001` header.
    pub payload_bytes: u64,
    /// Total on-disk file length in bytes (header + payload).
    pub file_bytes: u64,
    /// File modification timestamp in milliseconds since `UNIX_EPOCH` (`0` if unavailable).
    pub mtime_unix_ms: u64,
    /// BLAKE3 digest stored in the verified header (`None` if header is corrupt/truncated).
    pub digest: Option<ShardDigest>,
    /// Manifest epoch stored in the verified header (`None` if header is corrupt/truncated).
    pub manifest_epoch: Option<u64>,
}

impl LocalShardEntry {
    /// Age of this local shard in milliseconds relative to `now_unix_ms` (saturating at 0).
    pub const fn age_ms(&self, now_unix_ms: u64) -> u64 {
        now_unix_ms.saturating_sub(self.mtime_unix_ms)
    }
}

pub(super) fn read_header_and_check_len(file: &mut File, expected: ShardKey) -> Result<ShardMeta> {
    let file_len = file.metadata()?.len();
    if file_len < HEADER_BYTES as u64 {
        return Err(Error::Corruption(
            "shard file truncated before header".into(),
        ));
    }
    let mut header = [0u8; HEADER_BYTES];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut header)?;
    let meta = decode_header(&header)?;
    if meta.key != expected {
        return Err(Error::Corruption(
            "shard file header key disagrees with requested ShardKey".into(),
        ));
    }
    let expected_len = HEADER_BYTES as u64 + meta.len;
    if file_len != expected_len {
        return Err(Error::Corruption(
            format!("shard file length {file_len} disagrees with header length {expected_len}")
                .into(),
        ));
    }
    Ok(meta)
}

pub(super) fn parse_shard_filename(name: &str) -> Option<ShardKey> {
    let stem = name.strip_suffix(".shard")?;
    let (seg_hex, idx_hex) = stem.split_once('-')?;
    if seg_hex.len() != 32 || idx_hex.len() != 2 {
        return None;
    }
    if !idx_hex
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let segment = SegmentId::from_hex(seg_hex).ok()?;
    let shard_index = u8::from_str_radix(idx_hex, 16).ok()?;
    let key = ShardKey {
        segment,
        shard_index,
    };
    key.validate().ok()?;
    Some(key)
}

pub(super) fn encode_header(meta: &ShardMeta) -> [u8; HEADER_BYTES] {
    let mut header = [0u8; HEADER_BYTES];
    header[..8].copy_from_slice(HEADER_MAGIC);
    header[8..24].copy_from_slice(&meta.key.segment.0);
    header[24] = meta.key.shard_index;
    header[32..40].copy_from_slice(&meta.len.to_be_bytes());
    header[40..48].copy_from_slice(&meta.manifest_epoch.to_be_bytes());
    header[48..80].copy_from_slice(meta.digest.as_bytes());
    let seal = *blake3::hash(&header[..HEADER_BYTES - 32]).as_bytes();
    header[HEADER_BYTES - 32..].copy_from_slice(&seal);
    header
}

pub(super) fn decode_header(header: &[u8; HEADER_BYTES]) -> Result<ShardMeta> {
    if &header[..8] != HEADER_MAGIC {
        return Err(Error::Corruption("invalid shard file header magic".into()));
    }
    let expected_seal = &header[HEADER_BYTES - 32..];
    if blake3::hash(&header[..HEADER_BYTES - 32]).as_bytes() != expected_seal {
        return Err(Error::Corruption(
            "shard file header failed BLAKE3 seal verification".into(),
        ));
    }
    if header[25..32].iter().any(|&b| b != 0)
        || header[80..HEADER_BYTES - 32].iter().any(|&b| b != 0)
    {
        return Err(Error::Corruption(
            "noncanonical reserved bytes in shard file header".into(),
        ));
    }
    let segment = SegmentId(model::binary::read_bytes::<16>(&header[8..24])?);
    let shard_index = header[24];
    let len = model::binary::read_u64_be(&header[32..40])?;
    let manifest_epoch = model::binary::read_u64_be(&header[40..48])?;
    let digest = ShardDigest(ChunkId(model::binary::read_bytes::<32>(&header[48..80])?));
    if usize::from(shard_index) >= MAX_SHARDS_PER_STRIPE
        || len == 0
        || len > MAX_SEGMENT_BYTES
        || manifest_epoch == 0
    {
        return Err(Error::Corruption(
            "invalid shard header metadata bounds".into(),
        ));
    }
    let meta = ShardMeta {
        key: ShardKey {
            segment,
            shard_index,
        },
        len,
        digest,
        manifest_epoch,
    };
    meta.validate()
        .map_err(|_| Error::Corruption("invalid shard header metadata".into()))?;
    Ok(meta)
}
