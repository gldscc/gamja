//! Resume the canonical FastCDC v2020 pair scan over a growing chunk prefix.

use fastcdc::v2020::{Normalization, get_gear_with_seed, select_masks};
use model::cdc::{FastCdcParams, PairGearTable, PairScanner, TARGET_BYTES};
use std::sync::OnceLock;

fn v2020_pair_table() -> &'static PairGearTable {
    static TABLE: OnceLock<PairGearTable> = OnceLock::new();
    TABLE.get_or_init(|| {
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
        PairGearTable::new(strict, relaxed, gear, shifted)
    })
}

/// Resumable FastCDC v2020 pair scanner delegating to [`model::cdc::PairScanner`].
pub struct Scanner {
    inner: PairScanner,
}

impl Default for Scanner {
    fn default() -> Self {
        Self {
            inner: PairScanner::new(v2020_pair_table(), FastCdcParams::DEFAULT),
        }
    }
}

impl Scanner {
    /// Pass the same uncut prefix, with any newly received suffix appended.
    /// A returned cut resets the state for the next prefix.
    pub fn cut(&mut self, input: &[u8], eof: bool) -> Option<usize> {
        self.inner.cut(input, eof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{Result, cdc::MAX_BYTES};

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
