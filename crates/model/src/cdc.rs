//! Zero-dependency pure-Rust FastCDC Gear-hash content-defined chunking primitives.
//!
//! Shared across `crates/blob`, `crates/registry`, and `crates/table` so all CDC
//! subsystems use one canonical parameter set, Gear-hash mask pair, single-buffer
//! streaming driver, and resumable pair scanner.

use crate::{Error, Result};
use std::io::{self, Read};

/// Default minimum FastCDC chunk length (`16 KiB`).
pub const MIN_BYTES: usize = 16 * 1024;
/// Default target FastCDC chunk length (`64 KiB`).
pub const TARGET_BYTES: usize = 64 * 1024;
/// Default maximum FastCDC chunk length (`256 KiB`).
pub const MAX_BYTES: usize = 256 * 1024;

/// 17-bit strict Gear-hash mask (~1/131072) applied over `[min_bytes..target_bytes)`.
pub const STRICT_MASK: u64 = 0x0000_0000_5935_b353;
/// 15-bit relaxed Gear-hash mask (~1/32768) applied over `[target_bytes..max_bytes)`.
pub const RELAXED_MASK: u64 = 0x0000_0000_5935_3351;

/// Variable-length FastCDC chunking boundaries (`64 <= min_bytes <= target_bytes <= max_bytes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastCdcParams {
    pub min_bytes: usize,
    pub target_bytes: usize,
    pub max_bytes: usize,
}

impl FastCdcParams {
    /// Default FastCDC window (`16 KiB` min, `64 KiB` target, `256 KiB` max).
    pub const DEFAULT: Self = Self {
        min_bytes: MIN_BYTES,
        target_bytes: TARGET_BYTES,
        max_bytes: MAX_BYTES,
    };

    /// Construct bounded FastCDC parameters (`64 <= min_bytes <= target_bytes <= max_bytes`).
    pub fn new(min_bytes: usize, target_bytes: usize, max_bytes: usize) -> Self {
        let min_b = min_bytes.max(64);
        let target_b = target_bytes.max(min_b);
        let max_b = max_bytes.max(target_b);
        Self {
            min_bytes: min_b,
            target_bytes: target_b,
            max_bytes: max_b,
        }
    }
}

impl Default for FastCdcParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const DEFAULT_GEAR_SEED: u64 = 0x9e37_79b9_7f4a_7c15;

const fn default_gear_array() -> [u64; 256] {
    let mut gear = [0u64; 256];
    let mut state = DEFAULT_GEAR_SEED;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        gear[i] = z ^ (z >> 31);
        i += 1;
    }
    gear
}

/// Canonical deterministic 256-entry 64-bit Gear-hash lookup table for FastCDC boundary scanning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GearTable {
    gear: [u64; 256],
}

impl Default for GearTable {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl GearTable {
    /// Canonical workspace-wide deterministic Gear-hash lookup table.
    pub const DEFAULT: Self = Self::from_array(default_gear_array());

    /// Return a `'static` reference to the canonical deterministic Gear-hash table.
    pub fn default_gear_table() -> &'static Self {
        &Self::DEFAULT
    }

    /// Wrap a precomputed 256-entry Gear-hash table.
    pub const fn from_array(gear: [u64; 256]) -> Self {
        Self { gear }
    }

    /// Build a deterministic Gear-hash table by evaluating `entry_fn` for each byte `0..=255`.
    pub fn from_generator(mut entry_fn: impl FnMut(u8) -> u64) -> Self {
        let mut gear = [0u64; 256];
        for (i, slot) in gear.iter_mut().enumerate() {
            *slot = entry_fn(i as u8);
        }
        Self { gear }
    }

    /// Derive a domain-separated Gear-hash table using BLAKE3 (`blake3(domain || [byte])`).
    pub fn from_blake3_domain(domain: &[u8]) -> Self {
        Self::from_generator(|byte| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(domain);
            hasher.update(&[byte]);
            let digest = hasher.finalize();
            let b = digest.as_bytes();
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        })
    }

    /// Borrow the underlying 256-entry Gear-hash lookup table.
    pub const fn as_array(&self) -> &[u64; 256] {
        &self.gear
    }

    /// Find the next FastCDC cut length in `input` (`0..=input.len().min(params.max_bytes)`).
    pub fn cut_next(&self, input: &[u8], params: FastCdcParams) -> usize {
        let len = input.len().min(params.max_bytes);
        if len <= params.min_bytes {
            return len;
        }
        let gear = &self.gear;
        let mut hash = 0u64;
        let normal_end = len.min(params.target_bytes);
        for (idx, &byte) in input[params.min_bytes..normal_end].iter().enumerate() {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            if (hash & STRICT_MASK) == 0 {
                return params.min_bytes + idx + 1;
            }
        }
        for (idx, &byte) in input[normal_end..len].iter().enumerate() {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            if (hash & RELAXED_MASK) == 0 {
                return normal_end + idx + 1;
            }
        }
        len
    }

    /// Stream `input` through a single reusable `params.max_bytes` buffer, yielding FastCDC chunks.
    pub fn stream_chunks(
        &self,
        input: &mut dyn Read,
        params: FastCdcParams,
        on_chunk: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        stream_chunks_with(
            input,
            params.max_bytes,
            |buf| Ok(self.cut_next(buf, params)),
            on_chunk,
        )
    }
}

/// Stream `input` through one reusable `max_bytes` buffer with zero per-chunk allocation.
pub fn stream_chunks_with(
    input: &mut dyn Read,
    max_bytes: usize,
    mut next_cut: impl FnMut(&[u8]) -> Result<usize>,
    mut on_chunk: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut buffer = vec![0u8; max_bytes];
    let mut length = 0usize;
    let mut eof = false;
    while !eof || length != 0 {
        while !eof && length < max_bytes {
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
        let cut = next_cut(&buffer[..length])?;
        if cut == 0 || cut > length {
            return Err(Error::Corruption(
                "FastCDC produced an invalid cut length".into(),
            ));
        }
        on_chunk(&buffer[..cut])?;
        buffer.copy_within(cut..length, 0);
        length -= cut;
    }
    Ok(())
}

/// Precomputed pair-scan Gear-hash parameters (regular + left-shifted lookup tables and masks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairGearTable {
    pub strict: u64,
    pub relaxed: u64,
    pub gear: [u64; 256],
    pub shifted: [u64; 256],
}

impl PairGearTable {
    /// Construct a pair-scan parameter set from masks and regular/shifted 256-entry Gear tables.
    pub const fn new(strict: u64, relaxed: u64, gear: [u64; 256], shifted: [u64; 256]) -> Self {
        Self {
            strict,
            relaxed,
            gear,
            shifted,
        }
    }
}

/// Resumable 8-byte-unrolled FastCDC pair scanner over a growing uncut prefix.
#[derive(Clone, Debug)]
pub struct PairScanner {
    offset: usize,
    hash: u64,
    params: FastCdcParams,
    table: &'static PairGearTable,
}

impl PairScanner {
    /// Create a fresh resumable pair scanner for `table` and `params`.
    pub const fn new(table: &'static PairGearTable, params: FastCdcParams) -> Self {
        Self {
            offset: params.min_bytes,
            hash: 0,
            params,
            table,
        }
    }

    /// Pass the same uncut prefix with any newly received suffix appended.
    ///
    /// A returned cut resets internal state for the next chunk prefix.
    pub fn cut(&mut self, input: &[u8], eof: bool) -> Option<usize> {
        let len = input.len().min(self.params.max_bytes);
        let even = len & !1;
        let cut = self
            .scan_to(input, even.min(self.params.target_bytes), self.table.strict)
            .or_else(|| self.scan_to(input, even, self.table.relaxed))
            .or_else(|| (len == self.params.max_bytes || (eof && len != 0)).then_some(len));
        if cut.is_some() {
            self.offset = self.params.min_bytes;
            self.hash = 0;
        }
        cut
    }

    fn scan_to(&mut self, input: &[u8], end: usize, mask: u64) -> Option<usize> {
        if self.offset >= end {
            return None;
        }
        let shifted_mask = mask << 1;
        let mut hash = self.hash;
        let mut offset = self.offset;
        let gear = &self.table.gear;
        let shifted = &self.table.shifted;
        let (blocks, remainder) = input[offset..end].as_chunks::<8>();
        for &[a, b, c, d, e, f, g, h] in blocks {
            let h0 = (hash << 2).wrapping_add(shifted[a as usize]);
            let h1 = h0.wrapping_add(gear[b as usize]);
            let h2 = (h1 << 2).wrapping_add(shifted[c as usize]);
            let h3 = h2.wrapping_add(gear[d as usize]);
            let h4 = (h3 << 2).wrapping_add(shifted[e as usize]);
            let h5 = h4.wrapping_add(gear[f as usize]);
            let h6 = (h5 << 2).wrapping_add(shifted[g as usize]);
            let h7 = h6.wrapping_add(gear[h as usize]);
            if h0 & shifted_mask == 0 {
                return Some(offset);
            }
            if h1 & mask == 0 {
                return Some(offset + 1);
            }
            if h2 & shifted_mask == 0 {
                return Some(offset + 2);
            }
            if h3 & mask == 0 {
                return Some(offset + 3);
            }
            if h4 & shifted_mask == 0 {
                return Some(offset + 4);
            }
            if h5 & mask == 0 {
                return Some(offset + 5);
            }
            if h6 & shifted_mask == 0 {
                return Some(offset + 6);
            }
            if h7 & mask == 0 {
                return Some(offset + 7);
            }
            offset += 8;
            hash = h7;
        }
        for &[a, b] in remainder.as_chunks::<2>().0 {
            hash = (hash << 2).wrapping_add(shifted[a as usize]);
            if hash & shifted_mask == 0 {
                return Some(offset);
            }
            hash = hash.wrapping_add(gear[b as usize]);
            if hash & mask == 0 {
                return Some(offset + 1);
            }
            offset += 2;
        }
        self.offset = offset;
        self.hash = hash;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChunkId;

    fn pseudo_random(len: usize) -> Vec<u8> {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        (0..len)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s as u8
            })
            .collect()
    }

    #[test]
    fn default_gear_table_is_deterministic_and_non_degenerate() {
        let a = GearTable::DEFAULT;
        let b = GearTable::default_gear_table();
        assert_eq!(&a, b);
        assert_eq!(GearTable::default(), a);
        let distinct: std::collections::BTreeSet<u64> = a.as_array().iter().copied().collect();
        assert_eq!(distinct.len(), 256);
        assert!(!distinct.contains(&0));
    }

    #[test]
    fn gear_table_cut_next_matches_stream_chunks_and_resyncs_after_prefix_edit() {
        let table = GearTable::default_gear_table();
        let base = pseudo_random(512 * 1024);

        let mut slice_cuts = Vec::new();
        let mut offset = 0;
        while offset < base.len() {
            let cut = table.cut_next(&base[offset..], FastCdcParams::DEFAULT);
            assert!(cut >= MIN_BYTES || offset + cut == base.len());
            assert!(cut <= MAX_BYTES);
            slice_cuts.push((cut, ChunkId::from_bytes(&base[offset..offset + cut])));
            offset += cut;
        }

        let mut streamed = Vec::new();
        table
            .stream_chunks(&mut io::Cursor::new(&base), FastCdcParams::DEFAULT, |c| {
                streamed.push((c.len(), ChunkId::from_bytes(c)));
                Ok(())
            })
            .unwrap();
        assert_eq!(streamed, slice_cuts);

        let mut modified = vec![0x5Au8; 4096];
        modified.extend_from_slice(&base);
        let mut mod_hashes = Vec::new();
        table
            .stream_chunks(
                &mut io::Cursor::new(&modified),
                FastCdcParams::DEFAULT,
                |c| {
                    mod_hashes.push(ChunkId::from_bytes(c));
                    Ok(())
                },
            )
            .unwrap();
        let base_hashes: Vec<ChunkId> = slice_cuts.iter().map(|(_, h)| *h).collect();
        let shared = mod_hashes
            .iter()
            .filter(|h| base_hashes.contains(h))
            .count();
        assert!(shared >= base_hashes.len().saturating_sub(2));
    }

    #[test]
    fn fastcdc_params_clamps_bounds() {
        assert_eq!(
            FastCdcParams::new(1, 10, 20),
            FastCdcParams::new(64, 64, 64)
        );
        assert_eq!(
            FastCdcParams::new(1024, 512, 256),
            FastCdcParams {
                min_bytes: 1024,
                target_bytes: 1024,
                max_bytes: 1024,
            }
        );
    }
}
