//! Hexagonal `SlabFabric` storage port and compact binary `ExtentPtr` contract.
//!
//! Pure contracts only: zero dependency on `replication`, `erasure`, `pool`,
//! `volume`, or `placement`.

use bytes::Bytes;
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, Magic},
    cdc::SuperFeatureSketch,
    io::Blake3Sink,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    io::{Read, Write},
};

/// Maximum logical plaintext chunk size accepted for non-zero slab extents (`1 MiB`).
pub const MAX_SLAB_CHUNK_BYTES: u32 = 1024 * 1024;

/// Maximum logical size of one `64 MiB` slab segment (`u32` offset space).
pub const SLAB_SEGMENT_CAPACITY_BYTES: u32 = 64 * 1024 * 1024;

/// Encoded byte length of a non-delta inline [`ExtentPtr`] (`<= 64` bytes).
pub const EXTENT_PTR_INLINE_BYTES: usize = 61;

/// Encoded byte length of a `Depth-1` delta [`ExtentPtr`].
pub const EXTENT_PTR_DELTA_BYTES: usize = 114;

/// Monotonic slab segment identifier (`0` reserved for `ZERO_EXTENT`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct SlabId(pub u64);

impl SlabId {
    /// Sentinel slab identifier for `ZERO_EXTENT`.
    pub const ZERO: Self = Self(0);

    pub const fn get(self) -> u64 {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for SlabId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "slab-{}", self.0)
    }
}

/// Canonical zero-filled static buffer in `.bss` for zero-copy zero-extent reads & hashing (`SF-48`).
pub static ZERO_SLAB_BYTES: [u8; MAX_SLAB_CHUNK_BYTES as usize] =
    [0u8; MAX_SLAB_CHUNK_BYTES as usize];

static ZERO_ID_4K: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();
static ZERO_ID_16K: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();
static ZERO_ID_64K: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();
static ZERO_ID_256K: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();
static ZERO_ID_1M: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();

/// Content-addressed BLAKE3-256 digest of the raw plaintext chunk prior to compression.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ContentId(pub [u8; 32]);

impl ContentId {
    /// Canonical all-zero digest used by [`ExtentPtr::ZERO_EXTENT`].
    pub const ZERO: Self = Self([0u8; 32]);

    /// Compute the canonical BLAKE3-256 digest of a raw plaintext chunk.
    pub fn from_bytes(raw: &[u8]) -> Self {
        Self(ChunkId::from_bytes(raw).0)
    }

    /// Compute the BLAKE3-256 digest of `raw_len` zero bytes without heap allocation (`SF-48`).
    pub fn of_zeros(raw_len: u32) -> Self {
        let len = raw_len as usize;
        if len == 0 {
            return Self::ZERO;
        }
        let cached = match len {
            4096 => Some(&ZERO_ID_4K),
            16384 => Some(&ZERO_ID_16K),
            65536 => Some(&ZERO_ID_64K),
            262144 => Some(&ZERO_ID_256K),
            1_048_576 => Some(&ZERO_ID_1M),
            _ => None,
        };
        if let Some(slot) = cached {
            return *slot.get_or_init(|| Self::from_bytes(&ZERO_SLAB_BYTES[..len]));
        }
        if len <= ZERO_SLAB_BYTES.len() {
            return Self::from_bytes(&ZERO_SLAB_BYTES[..len]);
        }
        let mut sink = Blake3Sink::new();
        let mut remaining = len;
        while remaining > 0 {
            let take = remaining.min(ZERO_SLAB_BYTES.len());
            let _ = sink.write(&ZERO_SLAB_BYTES[..take]);
            remaining -= take;
        }
        Self(sink.finalize_bytes())
    }

    pub const fn as_chunk_id(self) -> ChunkId {
        ChunkId(self.0)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        model::hex::encode(&self.0)
    }

    pub fn from_hex(input: &str) -> Result<Self> {
        let bytes = model::hex::decode_array_lower::<32>(
            input,
            "ContentId must be 64 lowercase hex digits",
        )?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for ContentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Payload encoding stored inside a slab stripe for an [`ExtentPtr`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SlabCodec {
    Zero = 0,
    Raw = 1,
    Zstd = 2,
    ZstdDeltaDepth1 = 3,
}

impl SlabCodec {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Zero),
            1 => Some(Self::Raw),
            2 => Some(Self::Zstd),
            3 => Some(Self::ZstdDeltaDepth1),
            _ => None,
        }
    }
}

/// Restricted codec for a `Depth-1` delta base chunk (`Raw` or `Zstd` only).
///
/// Structurally forbids `Depth >= 2` delta chaining at the type level.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BaseSlabCodec {
    Raw = 1,
    Zstd = 2,
}

impl BaseSlabCodec {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Raw),
            2 => Some(Self::Zstd),
            _ => None,
        }
    }

    pub const fn as_slab_codec(self) -> SlabCodec {
        match self {
            Self::Raw => SlabCodec::Raw,
            Self::Zstd => SlabCodec::Zstd,
        }
    }
}

/// Immutable non-delta base chunk pointer referenced by a `ZstdDeltaDepth1` extent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaBasePtr {
    pub content_id: ContentId,
    pub slab_id: SlabId,
    pub byte_offset: u32,
    pub stored_len: u32,
    pub raw_len: u32,
    pub codec: BaseSlabCodec,
}

impl DeltaBasePtr {
    /// Convert this base pointer into a standalone non-delta [`ExtentPtr`].
    pub const fn into_extent_ptr(self) -> ExtentPtr {
        ExtentPtr {
            content_id: self.content_id,
            slab_id: self.slab_id,
            byte_offset: self.byte_offset,
            stored_len: self.stored_len,
            raw_len: self.raw_len,
            codec: self.codec.as_slab_codec(),
            delta_base: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.slab_id.is_zero() {
            return Err(Error::Corruption(
                "delta base slab_id must be nonzero".into(),
            ));
        }
        if self.raw_len == 0 || self.raw_len > MAX_SLAB_CHUNK_BYTES {
            return Err(Error::Corruption(
                "delta base raw_len out of valid bounds".into(),
            ));
        }
        if self.stored_len == 0 || self.stored_len > MAX_SLAB_CHUNK_BYTES {
            return Err(Error::Corruption(
                "delta base stored_len out of valid bounds".into(),
            ));
        }
        if self.codec == BaseSlabCodec::Raw && self.stored_len != self.raw_len {
            return Err(Error::Corruption(
                "delta base Raw codec requires stored_len == raw_len".into(),
            ));
        }
        if self
            .byte_offset
            .checked_add(self.stored_len)
            .is_none_or(|end| end > SLAB_SEGMENT_CAPACITY_BYTES)
        {
            return Err(Error::Corruption(
                "delta base range exceeds slab segment capacity".into(),
            ));
        }
        Ok(())
    }
}

/// Compact content-addressed descriptor stored in metadata B+Trees instead of bulk bytes.
///
/// Non-delta extents (`Zero`, `Raw`, `Zstd`) encode into 61 bytes (`<= 64` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtentPtr {
    pub content_id: ContentId,
    pub slab_id: SlabId,
    pub byte_offset: u32,
    pub stored_len: u32,
    pub raw_len: u32,
    pub codec: SlabCodec,
    pub delta_base: Option<DeltaBasePtr>,
}

impl ExtentPtr {
    /// Canonical zero-byte sentinel for empty/all-zero ranges (`0` stored bytes).
    pub const ZERO_EXTENT: Self = Self {
        content_id: ContentId::ZERO,
        slab_id: SlabId::ZERO,
        byte_offset: 0,
        stored_len: 0,
        raw_len: 0,
        codec: SlabCodec::Zero,
        delta_base: None,
    };

    /// Construct a canonical all-zero extent descriptor for `raw_len` bytes (`0` stored bytes).
    pub fn zero(raw_len: u32) -> Self {
        if raw_len == 0 {
            return Self::ZERO_EXTENT;
        }
        Self {
            content_id: ContentId::of_zeros(raw_len),
            slab_id: SlabId::ZERO,
            byte_offset: 0,
            stored_len: 0,
            raw_len,
            codec: SlabCodec::Zero,
            delta_base: None,
        }
    }

    /// Attempt to convert this extent into a [`DeltaBasePtr`]; returns `None` for `Zero` and
    /// `ZstdDeltaDepth1`, enforcing `Depth == 1` structurally.
    pub const fn try_as_delta_base(&self) -> Option<DeltaBasePtr> {
        let codec = match self.codec {
            SlabCodec::Raw => BaseSlabCodec::Raw,
            SlabCodec::Zstd => BaseSlabCodec::Zstd,
            SlabCodec::Zero | SlabCodec::ZstdDeltaDepth1 => return None,
        };
        Some(DeltaBasePtr {
            content_id: self.content_id,
            slab_id: self.slab_id,
            byte_offset: self.byte_offset,
            stored_len: self.stored_len,
            raw_len: self.raw_len,
            codec,
        })
    }

    /// Validate structural invariants of this descriptor.
    pub fn validate(&self) -> Result<()> {
        match self.codec {
            SlabCodec::Zero => {
                if !self.slab_id.is_zero()
                    || self.byte_offset != 0
                    || self.stored_len != 0
                    || self.delta_base.is_some()
                {
                    return Err(Error::Corruption(
                        "SlabCodec::Zero extent has noncanonical slab location or base".into(),
                    ));
                }
                if self.raw_len == 0 && self.content_id != ContentId::ZERO {
                    return Err(Error::Corruption(
                        "zero-length ZERO_EXTENT must carry ContentId::ZERO".into(),
                    ));
                }
            }
            SlabCodec::Raw => {
                if self.slab_id.is_zero()
                    || self.raw_len == 0
                    || self.raw_len > MAX_SLAB_CHUNK_BYTES
                    || self.stored_len != self.raw_len
                    || self.delta_base.is_some()
                {
                    return Err(Error::Corruption(
                        "SlabCodec::Raw extent violates length or delta invariants".into(),
                    ));
                }
                self.validate_range()?;
            }
            SlabCodec::Zstd => {
                if self.slab_id.is_zero()
                    || self.raw_len == 0
                    || self.raw_len > MAX_SLAB_CHUNK_BYTES
                    || self.stored_len == 0
                    || self.stored_len > MAX_SLAB_CHUNK_BYTES
                    || self.delta_base.is_some()
                {
                    return Err(Error::Corruption(
                        "SlabCodec::Zstd extent violates length or delta invariants".into(),
                    ));
                }
                self.validate_range()?;
            }
            SlabCodec::ZstdDeltaDepth1 => {
                if self.slab_id.is_zero()
                    || self.raw_len == 0
                    || self.raw_len > MAX_SLAB_CHUNK_BYTES
                    || self.stored_len == 0
                    || self.stored_len > MAX_SLAB_CHUNK_BYTES
                {
                    return Err(Error::Corruption(
                        "SlabCodec::ZstdDeltaDepth1 extent violates length bounds".into(),
                    ));
                }
                self.validate_range()?;
                let base = self.delta_base.as_ref().ok_or_else(|| {
                    Error::Corruption("ZstdDeltaDepth1 extent missing DeltaBasePtr".into())
                })?;
                base.validate()?;
            }
        }
        Ok(())
    }

    fn validate_range(&self) -> Result<()> {
        if self
            .byte_offset
            .checked_add(self.stored_len)
            .is_none_or(|end| end > SLAB_SEGMENT_CAPACITY_BYTES)
        {
            return Err(Error::Corruption(
                "ExtentPtr byte range exceeds slab segment capacity".into(),
            ));
        }
        Ok(())
    }

    /// Append this descriptor directly into `out` protected by `Magic::SlabExtentPtr` and a
    /// 4-byte BLAKE3 integrity tag, returning the number of bytes written (`0` intermediate allocs).
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<usize> {
        self.validate()?;
        let total_len = if self.delta_base.is_some() {
            EXTENT_PTR_DELTA_BYTES
        } else {
            EXTENT_PTR_INLINE_BYTES
        };
        out.reserve(total_len);
        let start = out.len();
        out.extend_from_slice(&Magic::SlabExtentPtr.as_4());
        out.push(self.codec as u8);
        out.extend_from_slice(&self.slab_id.0.to_be_bytes());
        out.extend_from_slice(&self.byte_offset.to_be_bytes());
        out.extend_from_slice(&self.stored_len.to_be_bytes());
        out.extend_from_slice(&self.raw_len.to_be_bytes());
        out.extend_from_slice(&self.content_id.0);
        if let Some(base) = &self.delta_base {
            out.push(base.codec as u8);
            out.extend_from_slice(&base.slab_id.0.to_be_bytes());
            out.extend_from_slice(&base.byte_offset.to_be_bytes());
            out.extend_from_slice(&base.stored_len.to_be_bytes());
            out.extend_from_slice(&base.raw_len.to_be_bytes());
            out.extend_from_slice(&base.content_id.0);
        }
        let digest = ChunkId::from_bytes(&out[start..]);
        out.extend_from_slice(&digest.0[..4]);
        debug_assert_eq!(out.len() - start, total_len);
        Ok(total_len)
    }

    /// Encode this descriptor into its deterministic fixed-size binary representation
    /// protected by `Magic::SlabExtentPtr` and a 4-byte BLAKE3 integrity tag.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let cap = if self.delta_base.is_some() {
            EXTENT_PTR_DELTA_BYTES
        } else {
            EXTENT_PTR_INLINE_BYTES
        };
        let mut out = Vec::with_capacity(cap);
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Decode and verify an [`ExtentPtr`] fail-closed with [`Error::Corruption`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != EXTENT_PTR_INLINE_BYTES && bytes.len() != EXTENT_PTR_DELTA_BYTES {
            return Err(Error::Corruption("invalid ExtentPtr byte length".into()));
        }
        let split = bytes.len() - 4;
        let (body, tag) = bytes.split_at(split);
        let expected_tag = ChunkId::from_bytes(body);
        if !model::crypto::ct_eq(tag, &expected_tag.0[..4]) {
            return Err(Error::Corruption(
                "ExtentPtr failed BLAKE3 integrity tag check".into(),
            ));
        }

        let mut reader = BinaryReader::new(body, "ExtentPtr");
        reader.expect_magic(&Magic::SlabExtentPtr.as_4())?;
        let codec_raw = reader.read_u8()?;
        let codec = SlabCodec::from_u8(codec_raw)
            .ok_or_else(|| Error::Corruption("unknown SlabCodec in ExtentPtr".into()))?;
        let slab_id = SlabId(reader.read_u64_be()?);
        let byte_offset = reader.read_u32_be()?;
        let stored_len = reader.read_u32_be()?;
        let raw_len = reader.read_u32_be()?;
        let content_id = ContentId(reader.read_bytes::<32>()?);

        let delta_base = match (codec, bytes.len()) {
            (SlabCodec::ZstdDeltaDepth1, EXTENT_PTR_DELTA_BYTES) => {
                let base_codec_raw = reader.read_u8()?;
                let base_codec = BaseSlabCodec::from_u8(base_codec_raw).ok_or_else(|| {
                    Error::Corruption("invalid Depth-1 DeltaBasePtr codec".into())
                })?;
                let base_slab_id = SlabId(reader.read_u64_be()?);
                let base_byte_offset = reader.read_u32_be()?;
                let base_stored_len = reader.read_u32_be()?;
                let base_raw_len = reader.read_u32_be()?;
                let base_content_id = ContentId(reader.read_bytes::<32>()?);
                Some(DeltaBasePtr {
                    content_id: base_content_id,
                    slab_id: base_slab_id,
                    byte_offset: base_byte_offset,
                    stored_len: base_stored_len,
                    raw_len: base_raw_len,
                    codec: base_codec,
                })
            }
            (SlabCodec::ZstdDeltaDepth1, _) | (_, EXTENT_PTR_DELTA_BYTES) => {
                return Err(Error::Corruption(
                    "ExtentPtr length does not match SlabCodec".into(),
                ));
            }
            _ => None,
        };
        reader.finish()?;

        let ptr = Self {
            content_id,
            slab_id,
            byte_offset,
            stored_len,
            raw_len,
            codec,
            delta_base,
        };
        ptr.validate()?;
        Ok(ptr)
    }
}

/// One shard's placement inside a [`SlabLocation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlabShardLocation {
    pub shard_index: u8,
    pub replica_id: [u8; 16],
    pub node_id: String,
}

/// Shard placement descriptor for a slab segment, including `Shard-0` primary hint for `1-hop` reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlabLocation {
    pub slab_id: SlabId,
    pub primary_shard_0_node: String,
    pub primary_shard_0_replica: [u8; 16],
    pub shards: Vec<SlabShardLocation>,
}

/// Summary returned by [`SlabPort::compact_eligible_slabs`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlabCompactReport {
    pub scanned_slabs: usize,
    pub eligible_slabs: Vec<SlabId>,
    pub compacted_slabs: usize,
    pub reclaimed_bytes: u64,
    pub relocated_extents: usize,
}

/// Hexagonal port for universal KV-separated content-addressed `SlabFabric` storage.
///
/// Implemented by `replication::SlabFabric` and consumed by `table`, `filesystem`,
/// and `pool` across Waves 6b-6c with zero upward or sibling DAG dependencies.
pub trait SlabPort: Send + Sync {
    /// Store one raw chunk through `CAS -> Entropy/Delta/Zstd -> StripePacker -> EC`.
    fn put_chunk(&self, raw: &[u8]) -> Result<ExtentPtr>;

    /// Store a batch of `(raw_chunk, SuperFeatureSketch)` slices into packed `64 KiB` stripes.
    fn put_chunks(&self, chunks: &[(&[u8], SuperFeatureSketch)]) -> Result<Vec<ExtentPtr>>;

    /// Slice `input` via single-pass `FastCDC` (`16/64/256 KiB`) + `SuperFeatureSketch` and store.
    fn put_stream_fastcdc(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>>;

    /// Slice `raw` into aligned `frame_bytes` (`4 KiB` or `64 KiB`) frames and store.
    fn put_aligned_frame(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>>;

    /// Pin an existing live CAS extent without reading or decompressing its payload.
    fn pin_extent(&self, ptr: &ExtentPtr) -> Result<ExtentPtr>;

    /// Read and BLAKE3-verify one extent (`S3-FIFO` cache -> `1-hop` systematic -> hedged EC repair).
    fn get_extent(&self, ptr: &ExtentPtr) -> Result<Bytes>;

    /// Read and BLAKE3-verify multiple extents in parallel via bounded `FanoutPool`.
    fn get_extents_parallel(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>>;

    /// Release one logical reference to `ptr` (decrementing live bytes & CAS refcounts).
    fn release_extent(&self, ptr: &ExtentPtr) -> Result<()>;

    /// Compact slabs with `< 50%` live bytes using non-cache-polluting reads.
    fn compact_eligible_slabs(&self) -> Result<SlabCompactReport>;

    /// Optional shard placement hint (including `Shard-0` primary affinity) for `1-hop` routing.
    fn slab_location(&self, slab_id: SlabId) -> Option<SlabLocation> {
        let _ = slab_id;
        None
    }
}

macro_rules! delegate_slab_port {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl<T: SlabPort + ?Sized> SlabPort for $ty {
                fn put_chunk(&self, raw: &[u8]) -> Result<ExtentPtr> { (**self).put_chunk(raw) }
                fn put_chunks(&self, chunks: &[(&[u8], SuperFeatureSketch)]) -> Result<Vec<ExtentPtr>> {
                    (**self).put_chunks(chunks)
                }
                fn put_stream_fastcdc(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
                    (**self).put_stream_fastcdc(input)
                }
                fn put_aligned_frame(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
                    (**self).put_aligned_frame(raw, frame_bytes)
                }
                fn pin_extent(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> { (**self).pin_extent(ptr) }
                fn get_extent(&self, ptr: &ExtentPtr) -> Result<Bytes> { (**self).get_extent(ptr) }
                fn get_extents_parallel(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
                    (**self).get_extents_parallel(ptrs)
                }
                fn release_extent(&self, ptr: &ExtentPtr) -> Result<()> { (**self).release_extent(ptr) }
                fn compact_eligible_slabs(&self) -> Result<SlabCompactReport> {
                    (**self).compact_eligible_slabs()
                }
                fn slab_location(&self, slab_id: SlabId) -> Option<SlabLocation> {
                    (**self).slab_location(slab_id)
                }
            }
        )+
    };
}

delegate_slab_port!(std::sync::Arc<T>, &T);

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn extent_ptr_codec_contract_and_size_bounds() {
        let zero = ExtentPtr::ZERO_EXTENT;
        assert_eq!(zero.encode().unwrap().len(), EXTENT_PTR_INLINE_BYTES);
        const { assert!(EXTENT_PTR_INLINE_BYTES <= 64) };

        let zero_64k = ExtentPtr::zero(65_536);
        assert_eq!(
            zero_64k.content_id,
            ContentId::from_bytes(&vec![0u8; 65_536])
        );

        let raw_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"hello-slab"),
            slab_id: SlabId(7),
            byte_offset: 4096,
            stored_len: 10,
            raw_len: 10,
            codec: SlabCodec::Raw,
            delta_base: None,
        };
        let zstd_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"compressed-slab"),
            slab_id: SlabId(9),
            byte_offset: 8192,
            stored_len: 512,
            raw_len: 4096,
            codec: SlabCodec::Zstd,
            delta_base: None,
        };
        let base = zstd_ptr
            .try_as_delta_base()
            .expect("Zstd extent must be usable as Depth-1 base");
        let delta_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"delta-child"),
            slab_id: SlabId(10),
            byte_offset: 0,
            stored_len: 64,
            raw_len: 4096,
            codec: SlabCodec::ZstdDeltaDepth1,
            delta_base: Some(base),
        };
        // Depth-2 chaining is structurally impossible at the type level.
        assert!(delta_ptr.try_as_delta_base().is_none());
        assert!(zero.try_as_delta_base().is_none());

        for sample in [&zero, &zero_64k, &raw_ptr, &zstd_ptr, &delta_ptr] {
            assert_codec_contract(sample, ExtentPtr::encode, ExtentPtr::decode);
            assert_rejects_legacy_json(ExtentPtr::decode);
        }
    }
}
