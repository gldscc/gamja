//! Deterministic streams; no object-sized input/output allocation.
use std::io::{self, Read, Write};

pub fn generator(seed: u64, group: usize, offset: u64) -> blake3::OutputReader {
    let mut hash = blake3::Hasher::new();
    hash.update(b"gamja-bench-xof-v1");
    hash.update(&seed.to_le_bytes());
    hash.update(&(group as u64).to_le_bytes());
    let mut reader = hash.finalize_xof();
    reader.set_position(offset);
    reader
}
pub fn range_offset(seed: u64, iteration: usize, length: u64, range: u64) -> u64 {
    let mut hash = blake3::Hasher::new();
    hash.update(b"gamja-bench-range-v1");
    hash.update(&seed.to_le_bytes());
    hash.update(&(iteration as u64).to_le_bytes());
    let bytes = hash.finalize();
    let raw = bytes.as_bytes();
    u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]) % (length - range + 1)
}
pub struct Verifier {
    expected: blake3::OutputReader,
    remaining: u64,
}
impl Verifier {
    pub fn new(seed: u64, group: usize, offset: u64, length: u64) -> Self {
        Self {
            expected: generator(seed, group, offset),
            remaining: length,
        }
    }
    pub fn finish(self) -> io::Result<()> {
        if self.remaining == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "backend returned too few bytes",
            ))
        }
    }
}
impl Write for Verifier {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backend returned excess bytes",
            ));
        }
        let mut expected = [0u8; 64 * 1024];
        let mut start = 0;
        while start < bytes.len() {
            let count = (bytes.len() - start).min(expected.len());
            self.expected.read_exact(&mut expected[..count])?;
            if bytes[start..start + count] != expected[..count] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "read verification failed",
                ));
            }
            start += count;
        }
        self.remaining -= bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
