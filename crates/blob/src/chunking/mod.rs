mod scan;
pub use scan::Scanner;

use std::io::Read;

use model::{
    Error, Result,
    cdc::{MAX_BYTES, MIN_BYTES, TARGET_BYTES, stream_chunks_with},
};

/// Chunk an already resident immutable input without a streaming window or tail compaction.
pub fn slice(source: &[u8], mut consume: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    for chunk in fastcdc::v2020::FastCDC::new(source, MIN_BYTES, TARGET_BYTES, MAX_BYTES) {
        consume(&source[chunk.offset..chunk.offset + chunk.length])?;
    }
    Ok(())
}

pub fn first(source: &[u8]) -> Result<usize> {
    fastcdc::v2020::FastCDC::new(source, MIN_BYTES, TARGET_BYTES, MAX_BYTES)
        .next()
        .map(|chunk| chunk.length)
        .ok_or_else(|| Error::Corruption("FastCDC did not produce a chunk".into()))
}

/// FastCDC with one reusable maximum-size buffer and no per-chunk allocation.
pub fn stream(input: &mut dyn Read, consume: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    stream_chunks_with(input, MAX_BYTES, first, consume)
}

#[cfg(test)]
mod tests;
