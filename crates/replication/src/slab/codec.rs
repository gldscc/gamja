//! Stage C: Zero-extent gate, `< 50 ns` entropy gate, sharded [`CodecPool`],
//! and `Depth-1` Super-Feature `Zstd` dictionary delta compression.
#![forbid(unsafe_code)]

use contracts::slab::{BasePtr, Codec, MAX_CHUNK_BYTES};
use model::{CachePadded, Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::sync::{
    OnceLock,
    atomic::{AtomicU8, AtomicUsize, Ordering},
};

pub use super::delta::{DeltaBase, DeltaIndex};

const POOL_SHARDS: usize = 8;
const POOL_SHARD_MASK: usize = POOL_SHARDS - 1;
const MAX_SHARD_ENTRIES: usize = 8;
pub const MAX_POOL_ENTRIES: usize = POOL_SHARDS * MAX_SHARD_ENTRIES;
pub const MAX_RETAINED_OUTPUT_BYTES: usize = 256 * 1024;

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
    context: zstd::zstd_safe::CCtx<'static>,
    output: Vec<u8>,
}

impl ReusableCodec for CompressorState {
    fn output_mut(&mut self) -> &mut Vec<u8> {
        &mut self.output
    }
}

struct DecoderState {
    context: zstd::zstd_safe::DCtx<'static>,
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

/// Bounded 8-shard pool of warm `zstd` compression/decompression contexts (`64` cap each).
pub struct CodecPool {
    compressors: ShardedSlotPool<CompressorState>,
    decoders: ShardedSlotPool<DecoderState>,
}

impl Default for CodecPool {
    fn default() -> Self {
        Self::new()
    }
}

impl CodecPool {
    pub fn new() -> Self {
        Self {
            compressors: ShardedSlotPool::new(),
            decoders: ShardedSlotPool::new(),
        }
    }

    pub fn compressor(&self) -> Result<PooledCompressor<'_>> {
        let state = self.compressors.checkout(|| {
            let context = zstd::zstd_safe::CCtx::try_create()
                .ok_or_else(|| Error::ResourceExhausted("zstd CCtx allocation failed".into()))?;
            Ok(CompressorState {
                context,
                output: Vec::new(),
            })
        })?;
        Ok(PooledCompressor {
            pool: self,
            state: Some(state),
        })
    }

    pub fn decoder(&self) -> Result<PooledDecoder<'_>> {
        let state = self.decoders.checkout(|| {
            let context = zstd::zstd_safe::DCtx::try_create()
                .ok_or_else(|| Error::ResourceExhausted("zstd DCtx allocation failed".into()))?;
            Ok(DecoderState {
                context,
                output: Vec::new(),
            })
        })?;
        Ok(PooledDecoder {
            pool: self,
            state: Some(state),
        })
    }
}

static GLOBAL_SLAB_CODEC_POOL: OnceLock<CodecPool> = OnceLock::new();

pub fn global_codec_pool() -> &'static CodecPool {
    GLOBAL_SLAB_CODEC_POOL.get_or_init(CodecPool::new)
}

pub struct PooledCompressor<'a> {
    pool: &'a CodecPool,
    state: Option<CompressorState>,
}

impl PooledCompressor<'_> {
    /// Compress `source` into the pooled reusable buffer, returning `(compressed_smaller, slice)`.
    pub fn encode_slice<'b>(&'b mut self, source: &'b [u8]) -> Result<(bool, &'b [u8])> {
        if source.len() > MAX_CHUNK_BYTES as usize {
            return Err(Error::InvalidArgument(
                "compression input exceeds MAX_CHUNK_BYTES".into(),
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
            .compress(&mut state.output, source, 1)
            .map_err(|code| {
                Error::backend_message(format!(
                    "zstd compress error: {}",
                    zstd::zstd_safe::get_error_name(code)
                ))
            })?;
        if state.output.len() < source.len() {
            Ok((true, state.output.as_slice()))
        } else {
            Ok((false, source))
        }
    }

    /// Compress `source` using a prepared `EncoderDictionary` into the pooled reusable buffer.
    pub fn encode_slice_with_dict(
        &mut self,
        source: &[u8],
        dict: &zstd::dict::EncoderDictionary<'_>,
    ) -> Result<&[u8]> {
        if source.len() > MAX_CHUNK_BYTES as usize {
            return Err(Error::InvalidArgument(
                "compression input exceeds MAX_CHUNK_BYTES".into(),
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
            .compress_using_cdict(&mut state.output, source, dict.as_cdict())
            .map_err(|code| {
                Error::backend_message(format!(
                    "zstd delta compress error: {}",
                    zstd::zstd_safe::get_error_name(code)
                ))
            })?;
        Ok(state.output.as_slice())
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
    pool: &'a CodecPool,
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
        let written = state.context.decompress(out, bytes).map_err(|code| {
            Error::Corruption(
                format!(
                    "invalid Zstd chunk: {}",
                    zstd::zstd_safe::get_error_name(code)
                )
                .into(),
            )
        })?;
        if written != logical_len || out.len() != logical_len {
            return Err(Error::Corruption("decoded Zstd length mismatch".into()));
        }
        Ok(())
    }

    pub fn decompress_with_dict(
        &mut self,
        bytes: &[u8],
        dict: &zstd::dict::DecoderDictionary<'_>,
        logical_len: usize,
    ) -> Result<Vec<u8>> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("pooled decoder already returned".into()))?;
        let mut out = Vec::with_capacity(logical_len);
        let written = state
            .context
            .decompress_using_ddict(&mut out, bytes, dict.as_ddict())
            .map_err(|code| {
                Error::Corruption(
                    format!(
                        "invalid Zstd delta chunk: {}",
                        zstd::zstd_safe::get_error_name(code)
                    )
                    .into(),
                )
            })?;
        if written != logical_len || out.len() != logical_len {
            return Err(Error::Corruption(
                "decoded Zstd delta length mismatch".into(),
            ));
        }
        Ok(out)
    }
}

impl Drop for PooledDecoder<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            self.pool.decoders.checkin(state);
        }
    }
}

/// Prepared or raw dictionary source for [`decode_chunk_bytes`].
pub enum DeltaDict<'a> {
    Prepared(&'a zstd::dict::DecoderDictionary<'static>),
    Raw(&'a [u8]),
}

/// Result of Stage C encoding for a unique plaintext chunk.
#[derive(Clone, Debug)]
pub enum EncodedChunk {
    Zero {
        raw_len: u32,
    },
    Payload {
        codec: Codec,
        stored_bytes: Vec<u8>,
        raw_len: u32,
        delta_base: Option<BasePtr>,
    },
}

fn payload_chunk(
    codec: Codec,
    stored_bytes: Vec<u8>,
    raw_len: u32,
    delta_base: Option<BasePtr>,
) -> EncodedChunk {
    EncodedChunk::Payload {
        codec,
        stored_bytes,
        raw_len,
        delta_base,
    }
}

/// Encode `raw` through Stage C (`Zero -> Entropy Gate -> Depth-1 Delta / Zstd -> Raw`).
pub fn encode_chunk(
    raw: &[u8],
    sketch: Sketch,
    delta_index: &DeltaIndex,
    can_use_base: impl Fn(&BasePtr) -> bool,
) -> Result<EncodedChunk> {
    let raw_len = u32::try_from(raw.len())
        .ok()
        .filter(|&n| n > 0 && n <= MAX_CHUNK_BYTES)
        .ok_or_else(|| Error::InvalidArgument("chunk length must be 1..=MAX_CHUNK_BYTES".into()))?;
    if is_all_zero(raw) {
        return Ok(EncodedChunk::Zero { raw_len });
    }

    let mut comp = global_codec_pool().compressor()?;
    let try_standalone = |comp: &mut PooledCompressor<'_>, input: &[u8]| -> Result<EncodedChunk> {
        if !should_try_compress(input) {
            return Ok(payload_chunk(Codec::Raw, input.to_vec(), raw_len, None));
        }
        let (smaller, slice) = comp.encode_slice(input)?;
        if smaller && slice.len().saturating_mul(100) <= input.len().saturating_mul(95) {
            Ok(payload_chunk(Codec::Zstd, slice.to_vec(), raw_len, None))
        } else {
            Ok(payload_chunk(Codec::Raw, input.to_vec(), raw_len, None))
        }
    };

    if let Some(base) = delta_index
        .probe(sketch)
        .filter(|candidate| can_use_base(&candidate.ptr))
    {
        let delta = comp
            .encode_slice_with_dict(raw, base.encoder_dict())?
            .to_vec();
        // Fast gate (`SF-4`): obvious `>= 5x` delta win skips redundant standalone Zstd.
        if delta.len() <= (raw.len() / 5).max(1) && delta.len() < raw.len() {
            return Ok(payload_chunk(Codec::Delta, delta, raw_len, Some(base.ptr)));
        }
        let standalone = try_standalone(&mut comp, raw)?;
        let standalone_len = match &standalone {
            EncodedChunk::Payload { stored_bytes, .. } => stored_bytes.len(),
            EncodedChunk::Zero { .. } => 0,
        };
        if delta.len() <= (standalone_len / 4).max(1) && delta.len() < raw.len() {
            return Ok(payload_chunk(Codec::Delta, delta, raw_len, Some(base.ptr)));
        }
        return Ok(standalone);
    }
    try_standalone(&mut comp, raw)
}

/// Decode `stored_bytes` using `codec` and pooled `CodecPool` contexts.
pub fn decode_chunk_bytes(
    codec: Codec,
    stored_bytes: &[u8],
    raw_len: u32,
    delta_dict: Option<DeltaDict<'_>>,
) -> Result<Vec<u8>> {
    let logical_len = raw_len as usize;
    match codec {
        Codec::Zero => Ok(vec![0u8; logical_len]),
        Codec::Raw => {
            if stored_bytes.len() != logical_len {
                return Err(Error::Corruption("Raw slab chunk length mismatch".into()));
            }
            Ok(stored_bytes.to_vec())
        }
        Codec::Zstd => {
            let mut dec = global_codec_pool().decoder()?;
            dec.decompress(stored_bytes, logical_len)
        }
        Codec::Delta => {
            let mut dec = global_codec_pool().decoder()?;
            match delta_dict {
                Some(DeltaDict::Prepared(ddict)) => {
                    dec.decompress_with_dict(stored_bytes, ddict, logical_len)
                }
                Some(DeltaDict::Raw(raw)) => {
                    let owned = zstd::dict::DecoderDictionary::copy(raw);
                    dec.decompress_with_dict(stored_bytes, &owned, logical_len)
                }
                None => Err(Error::Corruption(
                    "Codec::Delta decode missing base dictionary".into(),
                )),
            }
        }
    }
}
