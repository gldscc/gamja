//! Stage C: Zero-extent gate, `< 50 ns` entropy gate, sharded `ZstdCodecPool`,
//! and `Depth-1` Super-Feature `Zstd` dictionary delta compression.
#![forbid(unsafe_code)]

use bytes::Bytes;
use contracts::slab::{DeltaBasePtr, MAX_SLAB_CHUNK_BYTES, SlabCodec};
use model::{CachePadded, Error, Result, cache::ClockCache, cdc::SuperFeatureSketch};
use parking_lot::{Mutex, RwLock};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU8, AtomicUsize, Ordering},
};

const POOL_SHARDS: usize = 8;
const POOL_SHARD_MASK: usize = POOL_SHARDS - 1;
const MAX_SHARD_ENTRIES: usize = 8;
pub const MAX_POOL_ENTRIES: usize = POOL_SHARDS * MAX_SHARD_ENTRIES;
pub const MAX_RETAINED_OUTPUT_BYTES: usize = 256 * 1024;
const DEFAULT_SF_CACHE_CAPACITY: usize = 512;

static NEXT_POOL_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static POOL_SHARD: usize = NEXT_POOL_SHARD.fetch_add(1, Ordering::Relaxed) & POOL_SHARD_MASK;
}

#[inline]
fn current_pool_shard() -> usize {
    POOL_SHARD.try_with(|&idx| idx).unwrap_or(0)
}

/// Fast `is_all_zero` check operating on aligned `u64` words before any compression or I/O.
#[inline]
pub fn is_all_zero(bytes: &[u8]) -> bool {
    let align_off = (8 - (bytes.as_ptr() as usize & 7)) & 7;
    let pre_end = align_off.min(bytes.len());
    let (pre, rest) = bytes.split_at(pre_end);
    let (words, suffix) = rest.as_chunks::<8>();
    if pre.iter().any(|&b| b != 0) {
        return false;
    }
    for word in words {
        if u64::from_ne_bytes(*word) != 0 {
            return false;
        }
    }
    suffix.iter().all(|&b| b == 0)
}

/// Fast `< 50 ns` sample-based compressibility/entropy gate.
///
/// Probes 4 strided 32-byte windows (128 bytes total = 32 4-byte words) with a tiny
/// stack repeat filter and unique-byte bitmask to skip `Zstd` on encrypted/media/random
/// payloads with near-zero CPU overhead.
#[inline]
pub fn should_try_compress(bytes: &[u8]) -> bool {
    const WINDOWS: usize = 4;
    const WINDOW: usize = 32;
    if bytes.len() < 4096 {
        return bytes.len() >= 64;
    }
    let mut symbols = [0u64; 4];
    let mut words = [0u64; 64];
    let span = bytes.len() - WINDOW;
    for index in 0..WINDOWS {
        let at = (index * span) / (WINDOWS - 1);
        for word in bytes[at..at + WINDOW].as_chunks::<4>().0 {
            let value = u32::from_le_bytes(*word);
            let slot = ((value.wrapping_mul(0x9e37_79b9)) >> 26) as usize;
            let entry = u64::from(value) + 1;
            if words[slot] == entry {
                return true;
            }
            words[slot] = entry;
            for &byte in word {
                symbols[usize::from(byte >> 6)] |= 1 << (byte & 63);
            }
        }
    }
    let distinct: u32 = symbols.iter().map(|v| v.count_ones()).sum();
    // 128 random bytes typically hit ~95..112 distinct byte values out of 256.
    distinct < 88
}

trait ReusableCodec: Sized {
    fn output_mut(&mut self) -> &mut Vec<u8>;
}

fn shrink_oversized_output(output: &mut Vec<u8>) {
    output.clear();
    if output.capacity() > MAX_RETAINED_OUTPUT_BYTES {
        output.shrink_to(MAX_RETAINED_OUTPUT_BYTES);
    }
}

struct CompressorState {
    context: zstd::bulk::Compressor<'static>,
    output: Vec<u8>,
}

impl ReusableCodec for CompressorState {
    fn output_mut(&mut self) -> &mut Vec<u8> {
        &mut self.output
    }
}

struct DecoderState {
    context: zstd::bulk::Decompressor<'static>,
    output: Vec<u8>,
}

impl ReusableCodec for DecoderState {
    fn output_mut(&mut self) -> &mut Vec<u8> {
        &mut self.output
    }
}

struct ShardedSlotPool<T> {
    non_empty_mask: CachePadded<AtomicU8>,
    allocations_created: CachePadded<AtomicUsize>,
    shards: [CachePadded<Mutex<Vec<T>>>; POOL_SHARDS],
}

impl<T: ReusableCodec> ShardedSlotPool<T> {
    fn new() -> Self {
        Self {
            non_empty_mask: CachePadded::new(AtomicU8::new(0)),
            allocations_created: CachePadded::new(AtomicUsize::new(0)),
            shards: std::array::from_fn(|_| CachePadded::new(Mutex::new(Vec::new()))),
        }
    }

    fn checkout(&self, init: impl FnOnce() -> Result<T>) -> Result<T> {
        let mask = self.non_empty_mask.load(Ordering::Acquire);
        if mask != 0 {
            let start = current_pool_shard();
            let mut remaining = mask.rotate_right(start as u32);
            while remaining != 0 {
                let offset = remaining.trailing_zeros() as usize;
                remaining &= remaining - 1;
                let idx = (start + offset) & POOL_SHARD_MASK;
                let mut shard = self.shards[idx].lock();
                if let Some(entry) = shard.pop() {
                    if shard.is_empty() {
                        self.non_empty_mask
                            .fetch_and(!(1u8 << idx), Ordering::Release);
                    }
                    return Ok(entry);
                }
            }
        }
        let created = init()?;
        self.allocations_created.fetch_add(1, Ordering::Relaxed);
        Ok(created)
    }

    fn checkin(&self, mut entry: T) {
        shrink_oversized_output(entry.output_mut());
        let idx = current_pool_shard();
        let mut shard = self.shards[idx].lock();
        if shard.len() < MAX_SHARD_ENTRIES {
            shard.push(entry);
            self.non_empty_mask.fetch_or(1u8 << idx, Ordering::Release);
        }
    }
}

/// Bounded 8-shard pool of warm `zstd::bulk::{Compressor, Decompressor}` contexts (`64` cap each).
pub struct ZstdCodecPool {
    compressors: ShardedSlotPool<CompressorState>,
    decoders: ShardedSlotPool<DecoderState>,
}

impl Default for ZstdCodecPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdCodecPool {
    pub fn new() -> Self {
        Self {
            compressors: ShardedSlotPool::new(),
            decoders: ShardedSlotPool::new(),
        }
    }

    pub fn checkout_compressor(&self) -> Result<PooledCompressor<'_>> {
        let state = self.compressors.checkout(|| {
            Ok(CompressorState {
                context: zstd::bulk::Compressor::new(1)?,
                output: Vec::new(),
            })
        })?;
        Ok(PooledCompressor {
            pool: self,
            state: Some(state),
        })
    }

    pub fn checkout_decoder(&self) -> Result<PooledDecoder<'_>> {
        let state = self.decoders.checkout(|| {
            Ok(DecoderState {
                context: zstd::bulk::Decompressor::new()?,
                output: Vec::new(),
            })
        })?;
        Ok(PooledDecoder {
            pool: self,
            state: Some(state),
        })
    }
}

static GLOBAL_SLAB_CODEC_POOL: OnceLock<ZstdCodecPool> = OnceLock::new();

pub fn global_codec_pool() -> &'static ZstdCodecPool {
    GLOBAL_SLAB_CODEC_POOL.get_or_init(ZstdCodecPool::new)
}

pub struct PooledCompressor<'a> {
    pool: &'a ZstdCodecPool,
    state: Option<CompressorState>,
}

impl PooledCompressor<'_> {
    pub fn compress(&mut self, source: &[u8]) -> Result<Vec<u8>> {
        let max_len = MAX_SLAB_CHUNK_BYTES as usize;
        if source.len() > max_len {
            return Err(Error::InvalidArgument(
                "compression input exceeds MAX_SLAB_CHUNK_BYTES".into(),
            ));
        }
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("pooled compressor already returned".into()))?;
        state.output.clear();
        state
            .output
            .try_reserve_exact(zstd::zstd_safe::compress_bound(source.len()))
            .map_err(|_| Error::ResourceExhausted("compression output allocation failed".into()))?;
        state
            .context
            .compress_to_buffer(source, &mut state.output)?;
        Ok(state.output.clone())
    }

    pub fn encode_slice<'b>(&'b mut self, source: &'b [u8]) -> Result<(bool, &'b [u8])> {
        let max_len = MAX_SLAB_CHUNK_BYTES as usize;
        if source.len() > max_len {
            return Err(Error::InvalidArgument(
                "compression input exceeds MAX_SLAB_CHUNK_BYTES".into(),
            ));
        }
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("pooled compressor already returned".into()))?;
        state.output.clear();
        state
            .output
            .try_reserve_exact(zstd::zstd_safe::compress_bound(source.len()))
            .map_err(|_| Error::ResourceExhausted("compression output allocation failed".into()))?;
        state
            .context
            .compress_to_buffer(source, &mut state.output)?;
        if state.output.len() < source.len() {
            Ok((true, state.output.as_slice()))
        } else {
            Ok((false, source))
        }
    }
}

impl Drop for PooledCompressor<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            self.pool.compressors.checkin(state);
        }
    }
}

pub struct PooledDecoder<'a> {
    pool: &'a ZstdCodecPool,
    state: Option<DecoderState>,
}

impl PooledDecoder<'_> {
    pub fn decompress(&mut self, bytes: &[u8], logical_len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(logical_len);
        self.decompress_into(bytes, logical_len, &mut out)?;
        Ok(out)
    }

    pub fn decompress_into(
        &mut self,
        bytes: &[u8],
        logical_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("pooled decoder already returned".into()))?;
        out.clear();
        out.try_reserve(logical_len).map_err(|_| {
            Error::ResourceExhausted("decompression output allocation failed".into())
        })?;
        let written = state
            .context
            .decompress_to_buffer(bytes, out)
            .map_err(|err| Error::Corruption(format!("invalid Zstd chunk: {err}").into()))?;
        if written != logical_len || out.len() != logical_len {
            return Err(Error::Corruption("decoded Zstd length mismatch".into()));
        }
        Ok(())
    }
}

impl Drop for PooledDecoder<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            self.pool.decoders.checkin(state);
        }
    }
}

/// Compress `source` using `dict_base` as a Zstd dictionary (`Depth-1` delta).
pub fn compress_with_dictionary(source: &[u8], dict_base: &[u8]) -> Result<Vec<u8>> {
    let mut comp = zstd::bulk::Compressor::with_dictionary(1, dict_base)?;
    let bound = zstd::zstd_safe::compress_bound(source.len());
    let mut out = Vec::with_capacity(bound);
    comp.compress_to_buffer(source, &mut out)?;
    Ok(out)
}

/// Decompress a `Depth-1` delta payload using `dict_base` as the Zstd dictionary.
pub fn decompress_with_dictionary(
    delta_bytes: &[u8],
    dict_base: &[u8],
    logical_len: usize,
) -> Result<Vec<u8>> {
    let mut dec = zstd::bulk::Decompressor::with_dictionary(dict_base).map_err(|err| {
        Error::Corruption(format!("invalid Zstd dictionary decoder: {err}").into())
    })?;
    let mut out = Vec::with_capacity(logical_len);
    let written = dec
        .decompress_to_buffer(delta_bytes, &mut out)
        .map_err(|err| Error::Corruption(format!("invalid Zstd delta chunk: {err}").into()))?;
    if written != logical_len || out.len() != logical_len {
        return Err(Error::Corruption(
            "decoded Zstd delta length mismatch".into(),
        ));
    }
    Ok(out)
}

/// Immutable base candidate stored in the bounded Super-Feature `ClockCache`.
#[derive(Clone, Debug)]
pub struct SuperFeatureBase {
    pub ptr: DeltaBasePtr,
    pub raw_bytes: Bytes,
}

/// Bounded `model::cache::ClockCache` indexing `(feature_group, super_feature)` -> immutable base.
pub struct SuperFeatureIndex {
    cache: RwLock<ClockCache<(u8, u64), Arc<SuperFeatureBase>>>,
}

impl Default for SuperFeatureIndex {
    fn default() -> Self {
        Self::new(DEFAULT_SF_CACHE_CAPACITY)
    }
}

impl SuperFeatureIndex {
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: RwLock::new(ClockCache::new(capacity.max(3))),
        }
    }

    /// Probe all 3 super-features for a matching immutable base candidate.
    pub fn probe(&self, sketch: SuperFeatureSketch) -> Option<Arc<SuperFeatureBase>> {
        if sketch == SuperFeatureSketch::ZERO {
            return None;
        }
        let cache = self.cache.read();
        for (idx, &sf) in sketch.as_array().iter().enumerate() {
            if let Some(hit) = cache.get(&(idx as u8, sf)) {
                return Some(Arc::clone(hit));
            }
        }
        None
    }

    /// Register a non-delta (`Raw | Zstd`) chunk into the Super-Feature index.
    ///
    /// Rejects `Zero` and `ZstdDeltaDepth1` structurally via `BaseSlabCodec`.
    pub fn insert_base(&self, sketch: SuperFeatureSketch, ptr: DeltaBasePtr, raw_bytes: Bytes) {
        if sketch == SuperFeatureSketch::ZERO {
            return;
        }
        let entry = Arc::new(SuperFeatureBase { ptr, raw_bytes });
        let mut cache = self.cache.write();
        for (idx, &sf) in sketch.as_array().iter().enumerate() {
            cache.insert((idx as u8, sf), Arc::clone(&entry));
        }
    }

    /// Evict stale base entries when a slab begins draining.
    pub fn invalidate_slab(&self, slab_id: contracts::slab::SlabId) {
        let mut cache = self.cache.write();
        cache.retain(|_, base| base.ptr.slab_id != slab_id);
    }
}

/// Result of Stage C encoding for a unique plaintext chunk.
#[derive(Clone, Debug)]
pub enum EncodedChunk {
    Zero {
        raw_len: u32,
    },
    Payload {
        codec: SlabCodec,
        stored_bytes: Vec<u8>,
        raw_len: u32,
        delta_base: Option<DeltaBasePtr>,
    },
}

/// Encode `raw` through Stage C (`Zero -> Entropy Gate -> Depth-1 Super-Feature Delta / Zstd -> Raw`).
pub fn encode_chunk(
    raw: &[u8],
    sketch: SuperFeatureSketch,
    sf_index: &SuperFeatureIndex,
    can_use_base: impl Fn(&DeltaBasePtr) -> bool,
) -> Result<EncodedChunk> {
    let raw_len = u32::try_from(raw.len())
        .ok()
        .filter(|&n| n > 0 && n <= MAX_SLAB_CHUNK_BYTES)
        .ok_or_else(|| {
            Error::InvalidArgument("chunk length must be 1..=MAX_SLAB_CHUNK_BYTES".into())
        })?;

    if is_all_zero(raw) {
        return Ok(EncodedChunk::Zero { raw_len });
    }

    // 1. Check Depth-1 Super-Feature dictionary delta candidate first if present.
    let base_hit = sf_index
        .probe(sketch)
        .filter(|candidate| can_use_base(&candidate.ptr));

    let try_zstd = should_try_compress(raw) || base_hit.is_some();
    if !try_zstd {
        return Ok(EncodedChunk::Payload {
            codec: SlabCodec::Raw,
            stored_bytes: raw.to_vec(),
            raw_len,
            delta_base: None,
        });
    }

    let standalone = {
        let mut comp = global_codec_pool().checkout_compressor()?;
        comp.compress(raw)?
    };
    let standalone_ok = standalone.len().saturating_mul(100) <= raw.len().saturating_mul(95);

    if let Some(base) = base_hit {
        let delta = compress_with_dictionary(raw, &base.raw_bytes)?;
        let threshold = (standalone.len() / 4).max(1);
        if delta.len() <= threshold && delta.len() < raw.len() {
            return Ok(EncodedChunk::Payload {
                codec: SlabCodec::ZstdDeltaDepth1,
                stored_bytes: delta,
                raw_len,
                delta_base: Some(base.ptr),
            });
        }
    }

    if standalone_ok {
        Ok(EncodedChunk::Payload {
            codec: SlabCodec::Zstd,
            stored_bytes: standalone,
            raw_len,
            delta_base: None,
        })
    } else {
        Ok(EncodedChunk::Payload {
            codec: SlabCodec::Raw,
            stored_bytes: raw.to_vec(),
            raw_len,
            delta_base: None,
        })
    }
}

/// Decode `stored_bytes` using `codec` (and optional `base_raw` for `ZstdDeltaDepth1`).
pub fn decode_chunk_bytes(
    codec: SlabCodec,
    stored_bytes: &[u8],
    raw_len: u32,
    base_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let logical_len = raw_len as usize;
    match codec {
        SlabCodec::Zero => Ok(vec![0u8; logical_len]),
        SlabCodec::Raw => {
            if stored_bytes.len() != logical_len {
                return Err(Error::Corruption("Raw slab chunk length mismatch".into()));
            }
            Ok(stored_bytes.to_vec())
        }
        SlabCodec::Zstd => {
            let mut dec = global_codec_pool().checkout_decoder()?;
            dec.decompress(stored_bytes, logical_len)
        }
        SlabCodec::ZstdDeltaDepth1 => {
            let dict = base_raw.ok_or_else(|| {
                Error::Corruption("ZstdDeltaDepth1 decode missing base dictionary bytes".into())
            })?;
            decompress_with_dictionary(stored_bytes, dict, logical_len)
        }
    }
}
