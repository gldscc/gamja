#![forbid(unsafe_code)]
//! Pure-Rust FastCDC v2020 Gear-hash chunker (`16 KiB .. 256 KiB`, `64 KiB` target).

use model::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read},
    sync::OnceLock,
};

pub(crate) const MIN_BYTES: usize = 16 * 1024;
pub(crate) const TARGET_BYTES: usize = 64 * 1024;
pub(crate) const MAX_BYTES: usize = 256 * 1024;

// 17-bit strict mask (~1/131072) for [MIN..TARGET) and 15-bit relaxed mask (~1/32768) for [TARGET..MAX).
const STRICT_MASK: u64 = 0x0000_0000_5935_b353;
const RELAXED_MASK: u64 = 0x0000_0000_5935_3351;

struct GearTables {
    gear: [u64; 256],
}

fn gear_tables() -> &'static GearTables {
    static TABLES: OnceLock<GearTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut gear = [0u64; 256];
        for (i, slot) in gear.iter_mut().enumerate() {
            let mut hasher = Sha256::new();
            hasher.update(b"gamja/registry/fastcdc-gear/v1/");
            hasher.update([i as u8]);
            let digest = hasher.finalize();
            *slot = u64::from_le_bytes([
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                digest[7],
            ]);
        }
        GearTables { gear }
    })
}

/// Find the next FastCDC cut length in `input` (`1..=input.len().min(MAX_BYTES)`).
pub(crate) fn cut_next(input: &[u8]) -> usize {
    let len = input.len().min(MAX_BYTES);
    if len <= MIN_BYTES {
        return len;
    }
    let gear = &gear_tables().gear;
    let mut hash = 0u64;
    let normal_end = len.min(TARGET_BYTES);
    for (idx, &byte) in input[MIN_BYTES..normal_end].iter().enumerate() {
        hash = (hash << 1).wrapping_add(gear[byte as usize]);
        if (hash & STRICT_MASK) == 0 {
            return MIN_BYTES + idx + 1;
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

/// Stream `input` through a single reusable `MAX_BYTES` buffer, yielding FastCDC chunks.
pub(crate) fn stream_chunks(
    input: &mut dyn Read,
    mut on_chunk: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut buffer = vec![0u8; MAX_BYTES];
    let mut length = 0usize;
    let mut eof = false;
    while !eof || length > 0 {
        while !eof && length < MAX_BYTES {
            match input.read(&mut buffer[length..]) {
                Ok(0) => eof = true,
                Ok(n) => length += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(Error::Io(err)),
            }
        }
        if length == 0 {
            break;
        }
        let cut = if eof && length <= MIN_BYTES {
            length
        } else if !eof && length < MAX_BYTES {
            continue;
        } else {
            cut_next(&buffer[..length])
        };
        on_chunk(&buffer[..cut])?;
        buffer.copy_within(cut..length, 0);
        length -= cut;
    }
    Ok(())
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
}
