#![forbid(unsafe_code)]
//! Pure-Rust FastCDC Gear-hash chunker (`16 KiB .. 256 KiB`, `64 KiB` target)
//! backed by [`model::cdc`].

use model::{
    Result,
    cdc::{FastCdcParams, GearTable},
};
use sha2::{Digest, Sha256};
use std::{io::Read, sync::OnceLock};

fn gear_table() -> &'static GearTable {
    static TABLE: OnceLock<GearTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        GearTable::from_generator(|byte| {
            let mut hasher = Sha256::new();
            hasher.update(b"gamja/registry/fastcdc-gear/v1/");
            hasher.update([byte]);
            let digest = hasher.finalize();
            u64::from_le_bytes([
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                digest[7],
            ])
        })
    })
}

/// Find the next FastCDC cut length in `input` (`0..=input.len().min(MAX_BYTES)`).
#[cfg(test)]
pub(crate) fn cut_next(input: &[u8]) -> usize {
    gear_table().cut_next(input, FastCdcParams::DEFAULT)
}

/// Stream `input` through a single reusable `MAX_BYTES` buffer, yielding FastCDC chunks.
pub(crate) fn stream_chunks(
    input: &mut dyn Read,
    on_chunk: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    gear_table().stream_chunks(input, FastCdcParams::DEFAULT, on_chunk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastcdc_boundaries_resynchronize_after_prefix_edit() {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let base: Vec<u8> = (0..512 * 1024)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s as u8
            })
            .collect();
        let mut modified = vec![0x5Au8; 4096];
        modified.extend_from_slice(&base);
        let hashes = |data: &[u8]| -> Vec<[u8; 32]> {
            let mut out = Vec::new();
            stream_chunks(&mut std::io::Cursor::new(data), |c| {
                out.push(Sha256::digest(c).into());
                Ok(())
            })
            .unwrap();
            out
        };
        let (hb, hm) = (hashes(&base), hashes(&modified));
        let shared = hm.iter().filter(|h| hb.contains(h)).count();
        assert!(shared >= hb.len().saturating_sub(2));
    }

    #[test]
    fn cut_next_and_stream_chunks_produce_identical_deterministic_boundaries() {
        let mut s = 0x1234_5678_9abc_def0u64;
        let payload: Vec<u8> = (0..384 * 1024)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s as u8
            })
            .collect();

        let mut slice_cuts = Vec::new();
        let mut off = 0;
        while off < payload.len() {
            let len = cut_next(&payload[off..]);
            slice_cuts.push(len);
            off += len;
        }

        let mut streamed_cuts = Vec::new();
        stream_chunks(&mut std::io::Cursor::new(&payload), |c| {
            streamed_cuts.push(c.len());
            Ok(())
        })
        .unwrap();
        assert_eq!(streamed_cuts, slice_cuts);
        assert_eq!(streamed_cuts.iter().sum::<usize>(), payload.len());
    }
}
