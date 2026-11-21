mod scan;
pub use scan::Scanner;

use std::io::{self, Read};

use model::{Error, Result};

pub const MIN_BYTES: usize = 16 * 1024;
pub const TARGET_BYTES: usize = 64 * 1024;
pub const MAX_BYTES: usize = 256 * 1024;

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
pub fn stream(input: &mut dyn Read, mut consume: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let mut buffer = vec![0u8; MAX_BYTES];
    let mut length = 0;
    let mut eof = false;
    while !eof || length != 0 {
        while !eof && length < MAX_BYTES {
            match input.read(&mut buffer[length..]) {
                Ok(0) => eof = true,
                Ok(read) => length += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Io(error)),
            }
        }
        if length == 0 {
            break;
        }
        let cut = first(&buffer[..length])?;
        consume(&buffer[..cut])?;
        buffer.copy_within(cut..length, 0);
        length -= cut;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
