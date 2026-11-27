//! Resume the canonical FastCDC v2020 pair scan over a growing chunk prefix.
use super::{MAX_BYTES, MIN_BYTES, TARGET_BYTES};
use fastcdc::v2020::{Normalization, get_gear_with_seed, select_masks};
use std::sync::OnceLock;

struct Parameters {
    strict: u64,
    relaxed: u64,
    gear: [u64; 256],
    shifted: [u64; 256],
}

pub struct Scanner {
    offset: usize,
    hash: u64,
    parameters: &'static Parameters,
}

impl Default for Scanner {
    fn default() -> Self {
        static PARAMETERS: OnceLock<Parameters> = OnceLock::new();
        let parameters = PARAMETERS.get_or_init(|| {
            let (strict, relaxed) = select_masks(TARGET_BYTES, Normalization::Level1);
            let (gear_src, shifted_src) = get_gear_with_seed(0);
            let mut gear = [0u64; 256];
            let mut shifted = [0u64; 256];
            for (dst, src) in gear.iter_mut().zip(gear_src.iter()) {
                *dst = *src;
            }
            for (dst, src) in shifted.iter_mut().zip(shifted_src.iter()) {
                *dst = *src;
            }
            Parameters {
                strict,
                relaxed,
                gear,
                shifted,
            }
        });
        Self {
            offset: MIN_BYTES,
            hash: 0,
            parameters,
        }
    }
}

impl Scanner {
    /// Pass the same uncut prefix, with any newly received suffix appended.
    /// A returned cut resets the state for the next prefix.
    pub fn cut(&mut self, input: &[u8], eof: bool) -> Option<usize> {
        let len = input.len().min(MAX_BYTES);
        let even = len & !1;
        let cut = self
            .scan_to(input, even.min(TARGET_BYTES), self.parameters.strict)
            .or_else(|| self.scan_to(input, even, self.parameters.relaxed))
            .or_else(|| (len == MAX_BYTES || (eof && len != 0)).then_some(len));
        if cut.is_some() {
            self.offset = MIN_BYTES;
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
        let gear = &self.parameters.gear;
        let shifted = &self.parameters.shifted;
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
    use model::Result;

    #[test]
    fn every_fragment_size_preserves_canonical_chunk_boundaries() -> Result<()> {
        let mut content = vec![0; 3 * MAX_BYTES + 1];
        for pattern in 0..3 {
            if pattern == 1 {
                blake3::Hasher::new()
                    .update(b"incremental-cdc")
                    .finalize_xof()
                    .fill(&mut content);
            } else if pattern == 2 {
                content
                    .iter_mut()
                    .enumerate()
                    .for_each(|(i, b)| *b = (i % 127) as u8);
            }
            let mut expected = Vec::new();
            super::super::slice(&content, |chunk| {
                expected.push(chunk.len());
                Ok(())
            })?;
            for fragment in [
                1,
                7,
                8,
                17,
                2047,
                16385,
                65536,
                65539,
                MAX_BYTES - 1,
                MAX_BYTES,
            ] {
                let mut scanner = Scanner::default();
                let mut start = 0;
                let mut cuts = Vec::new();
                for end in (fragment..content.len())
                    .step_by(fragment)
                    .chain([content.len()])
                {
                    while let Some(cut) = scanner.cut(&content[start..end], end == content.len()) {
                        start += cut;
                        cuts.push(cut);
                    }
                }
                assert_eq!(cuts, expected);
            }
        }
        Ok(())
    }
}
