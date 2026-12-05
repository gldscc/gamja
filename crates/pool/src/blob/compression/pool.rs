use super::{MAX_BYTES, RAW, validate};
use model::{CachePadded, Error, Result};
use parking_lot::Mutex;
use std::sync::{
    OnceLock,
    atomic::{AtomicU8, AtomicUsize, Ordering},
};

const POOL_SHARDS: usize = 8;
const POOL_SHARD_MASK: usize = POOL_SHARDS - 1;
const MAX_SHARD_ENTRIES: usize = 8;
/// Hard cap on warm contexts retained per codec pool (`8` shards × `8` entries = `64`).
pub const MAX_POOL_ENTRIES: usize = POOL_SHARDS * MAX_SHARD_ENTRIES;
/// Reusable output buffers larger than `256 KiB` are shrunk on return to prevent memory retention.
pub const MAX_RETAINED_OUTPUT_BYTES: usize = 256 * 1024;

static NEXT_POOL_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static POOL_SHARD: usize = NEXT_POOL_SHARD.fetch_add(1, Ordering::Relaxed) & POOL_SHARD_MASK;
}

#[inline]
fn current_pool_shard() -> usize {
    POOL_SHARD.try_with(|&idx| idx).unwrap_or(0)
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
            return;
        }
        drop(shard);
        drop(entry);
    }

    fn allocations_created(&self) -> usize {
        self.allocations_created.load(Ordering::Relaxed)
    }

    fn cached_count(&self) -> usize {
        self.shards.iter().map(|shard| shard.lock().len()).sum()
    }
}

/// Bounded 8-shard pool of warm Zstd compressor and decoder contexts (`64` contexts hard cap each).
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

    pub fn compressor_allocations_created(&self) -> usize {
        self.compressors.allocations_created()
    }

    pub fn decoder_allocations_created(&self) -> usize {
        self.decoders.allocations_created()
    }

    pub fn cached_compressors(&self) -> usize {
        self.compressors.cached_count()
    }

    pub fn cached_decoders(&self) -> usize {
        self.decoders.cached_count()
    }
}

static GLOBAL_CODEC_POOL: OnceLock<ZstdCodecPool> = OnceLock::new();

/// Process-wide bounded sharded Zstd compressor/decoder pool.
pub fn global_codec_pool() -> &'static ZstdCodecPool {
    GLOBAL_CODEC_POOL.get_or_init(ZstdCodecPool::new)
}

/// Check out a warm compressor guard from the process-wide pool.
pub fn checkout_compressor() -> Result<PooledCompressor<'static>> {
    global_codec_pool().checkout_compressor()
}

/// Check out a warm decoder guard from the process-wide pool.
pub fn checkout_decoder() -> Result<PooledDecoder<'static>> {
    global_codec_pool().checkout_decoder()
}

/// RAII guard borrowing a warm `zstd::bulk::Compressor` and returning it on `Drop`.
pub struct PooledCompressor<'a> {
    pool: &'a ZstdCodecPool,
    state: Option<CompressorState>,
}

impl PooledCompressor<'_> {
    pub fn encode<'b>(&'b mut self, source: &'b [u8]) -> Result<(u8, &'b [u8])> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("pooled compressor already returned".into()))?;
        super::encode_into(&mut state.context, &mut state.output, source)
    }

    #[cfg(test)]
    pub(crate) fn output_capacity(&self) -> usize {
        self.state.as_ref().map_or(0, |s| s.output.capacity())
    }

    #[cfg(test)]
    pub(crate) fn reserve_output_for_test(&mut self, bytes: usize) {
        if let Some(state) = &mut self.state {
            state.output.reserve_exact(bytes);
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

/// RAII guard borrowing a warm `zstd::bulk::Decompressor` and returning it on `Drop`.
pub struct PooledDecoder<'a> {
    pool: &'a ZstdCodecPool,
    state: Option<DecoderState>,
}

impl PooledDecoder<'_> {
    pub fn decompress_vec(&mut self, bytes: &[u8], logical: usize) -> Result<Vec<u8>> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("pooled decoder already returned".into()))?;
        let mut out = Vec::with_capacity(logical);
        let length = state
            .context
            .decompress_to_buffer(bytes, &mut out)
            .map_err(|error| Error::Corruption(format!("invalid Zstd chunk: {error}").into()))?;
        if length != logical || out.len() != logical {
            return Err(Error::Corruption("decoded length mismatch".into()));
        }
        Ok(out)
    }

    pub(super) fn decompress_into(
        &mut self,
        bytes: &[u8],
        dest: &mut [u8],
        logical: usize,
    ) -> Result<()> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("pooled decoder already returned".into()))?;
        let length = state
            .context
            .decompress_to_buffer(bytes, dest)
            .map_err(|error| Error::Corruption(format!("invalid Zstd chunk: {error}").into()))?;
        if length != logical {
            return Err(Error::Corruption("decoded length mismatch".into()));
        }
        Ok(())
    }

    pub fn decode<'b>(
        &'b mut self,
        codec: u8,
        bytes: &'b [u8],
        logical: usize,
    ) -> Result<&'b [u8]> {
        validate(codec, bytes.len(), logical)?;
        if codec == RAW {
            return Ok(bytes);
        }
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("pooled decoder already returned".into()))?;
        if logical > state.output.capacity() {
            let capacity = logical.next_power_of_two().min(MAX_BYTES);
            state.output.reserve_exact(capacity - state.output.len());
        }
        state.output.resize(logical, 0);
        let length = state
            .context
            .decompress_to_buffer(bytes, &mut state.output[..])
            .map_err(|error| Error::Corruption(format!("invalid Zstd chunk: {error}").into()))?;
        if length != logical {
            return Err(Error::Corruption("decoded length mismatch".into()));
        }
        Ok(&state.output)
    }

    #[cfg(test)]
    pub(crate) fn output_capacity(&self) -> usize {
        self.state.as_ref().map_or(0, |s| s.output.capacity())
    }

    #[cfg(test)]
    pub(crate) fn reserve_output_for_test(&mut self, bytes: usize) {
        if let Some(state) = &mut self.state {
            state.output.reserve_exact(bytes);
        }
    }
}

impl Drop for PooledDecoder<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            self.pool.decoders.checkin(state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn pooled_compress_and_decompress_reuse_single_context_across_50_ops() -> Result<()> {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<Vec<CompressorState>>>>(),
            model::CACHE_LINE_ALIGN
        );
        let pool = ZstdCodecPool::new();
        let payload = b"gamja-pooled-zstd-context-reuse-".repeat(2048);

        let mut last_encoded = Vec::new();
        for _ in 0..50 {
            let mut compressor = pool.checkout_compressor()?;
            let (codec, encoded) = compressor.encode(&payload)?;
            assert_eq!(codec, super::super::ZSTD);
            last_encoded.clear();
            last_encoded.extend_from_slice(encoded);
        }
        assert_eq!(pool.compressor_allocations_created(), 1);
        assert_eq!(pool.cached_compressors(), 1);

        for _ in 0..50 {
            let mut decoder = pool.checkout_decoder()?;
            let decoded = decoder.decompress_vec(&last_encoded, payload.len())?;
            assert_eq!(decoded, payload);
        }
        assert_eq!(pool.decoder_allocations_created(), 1);
        assert_eq!(pool.cached_decoders(), 1);
        Ok(())
    }

    #[test]
    fn oversized_output_buffers_shrink_on_return_and_pool_never_exceeds_64_entries() -> Result<()> {
        let pool = Arc::new(ZstdCodecPool::new());

        {
            let mut compressor = pool.checkout_compressor()?;
            compressor.reserve_output_for_test(512 * 1024);
            assert!(compressor.output_capacity() > MAX_RETAINED_OUTPUT_BYTES);
        }
        let rechecked_comp = pool.checkout_compressor()?;
        assert!(rechecked_comp.output_capacity() <= MAX_RETAINED_OUTPUT_BYTES);
        drop(rechecked_comp);

        {
            let mut decoder = pool.checkout_decoder()?;
            decoder.reserve_output_for_test(512 * 1024);
            assert!(decoder.output_capacity() > MAX_RETAINED_OUTPUT_BYTES);
        }
        let rechecked_dec = pool.checkout_decoder()?;
        assert!(rechecked_dec.output_capacity() <= MAX_RETAINED_OUTPUT_BYTES);
        drop(rechecked_dec);

        // Saturate across multiple threads holding > 64 simultaneous contexts, then return all.
        let threads = 12usize;
        let per_thread = 10usize; // 120 simultaneous contexts > 64 cap
        let barrier = Arc::new(Barrier::new(threads));
        std::thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::with_capacity(threads);
            for _ in 0..threads {
                let pool = Arc::clone(&pool);
                let barrier = Arc::clone(&barrier);
                handles.push(scope.spawn(move || -> Result<()> {
                    let mut comps = Vec::with_capacity(per_thread);
                    let mut decs = Vec::with_capacity(per_thread);
                    for _ in 0..per_thread {
                        comps.push(pool.checkout_compressor()?);
                        decs.push(pool.checkout_decoder()?);
                    }
                    barrier.wait();
                    drop(comps);
                    drop(decs);
                    assert!(pool.cached_compressors() <= MAX_POOL_ENTRIES);
                    assert!(pool.cached_decoders() <= MAX_POOL_ENTRIES);
                    Ok(())
                }));
            }
            for h in handles {
                h.join().expect("codec pool worker panicked")?;
            }
            Ok(())
        })?;
        assert!(pool.cached_compressors() <= MAX_POOL_ENTRIES);
        assert!(pool.cached_decoders() <= MAX_POOL_ENTRIES);
        Ok(())
    }
}
