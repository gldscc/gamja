#![forbid(unsafe_code)]
//! Deterministic FastCDC Gear-hash source chunking and BLAKE3 incremental diffing.

use std::collections::HashSet;
use std::sync::OnceLock;

/// Default minimum FastCDC source chunk length (`16 KiB`).
pub const FASTCDC_MIN_BYTES: usize = 16 * 1024;
/// Default target FastCDC source chunk length (`64 KiB`).
pub const FASTCDC_TARGET_BYTES: usize = 64 * 1024;
/// Default maximum FastCDC source chunk length (`256 KiB`).
pub const FASTCDC_MAX_BYTES: usize = 256 * 1024;

// 17-bit strict mask (~1/131072) for [min..target) and 15-bit relaxed mask (~1/32768) for [target..max).
const STRICT_MASK: u64 = 0x0000_0000_5935_b353;
const RELAXED_MASK: u64 = 0x0000_0000_5935_3351;

/// Variable-length FastCDC chunking boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastCdcParams {
    pub min_bytes: usize,
    pub target_bytes: usize,
    pub max_bytes: usize,
}

impl Default for FastCdcParams {
    fn default() -> Self {
        Self {
            min_bytes: FASTCDC_MIN_BYTES,
            target_bytes: FASTCDC_TARGET_BYTES,
            max_bytes: FASTCDC_MAX_BYTES,
        }
    }
}

impl FastCdcParams {
    /// Construct bounded FastCDC parameters (`1 <= min_bytes <= target_bytes <= max_bytes`).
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

struct GearTables {
    gear: [u64; 256],
}

fn gear_tables() -> &'static GearTables {
    static TABLES: OnceLock<GearTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut gear = [0u64; 256];
        for (i, slot) in gear.iter_mut().enumerate() {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"gamja/table/auto-rag-fastcdc-gear/v1/");
            hasher.update(&[i as u8]);
            let digest = hasher.finalize();
            let b = digest.as_bytes();
            *slot = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        }
        GearTables { gear }
    })
}

/// Compute BLAKE3 lowercase hex digest for a byte slice.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Find the next FastCDC cut length in `input` (`1..=input.len().min(params.max_bytes)`).
pub fn cut_next(input: &[u8], params: FastCdcParams) -> usize {
    let len = input.len().min(params.max_bytes);
    if len <= params.min_bytes {
        return len;
    }
    let gear = &gear_tables().gear;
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

fn snap_cut_to_utf8_boundary(text: &str, cut: usize) -> usize {
    let mut pos = cut.min(text.len());
    while pos < text.len() && !text.is_char_boundary(pos) {
        pos += 1;
    }
    pos
}

/// Borrowed FastCDC or pre-split source chunk paired with its deterministic BLAKE3 hex digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceChunk<'a> {
    pub index: usize,
    pub bytes: &'a [u8],
    pub blake3_hex: String,
}

/// Split `input` deterministically into FastCDC source chunks with BLAKE3 hex digests.
///
/// When `input` is valid UTF-8, cut points snap forward at most 3 bytes to the next UTF-8
/// character boundary so multi-byte CJK/emoji sequences are never torn across source chunks.
pub fn split_fastcdc_source_chunks<'a>(
    input: &'a [u8],
    params: FastCdcParams,
) -> Vec<SourceChunk<'a>> {
    if input.is_empty() {
        return Vec::new();
    }
    let utf8_text = std::str::from_utf8(input).ok();
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut idx = 0usize;
    while offset < input.len() {
        let raw_cut = cut_next(&input[offset..], params);
        let cut = match utf8_text {
            Some(s) => snap_cut_to_utf8_boundary(&s[offset..], raw_cut),
            None => raw_cut,
        }
        .max(1);
        let end = (offset + cut).min(input.len());
        let slice = &input[offset..end];
        out.push(SourceChunk {
            index: idx,
            bytes: slice,
            blake3_hex: blake3_hex(slice),
        });
        offset = end;
        idx += 1;
    }
    out
}

/// Build [`SourceChunk`] entries directly from caller-supplied object chunks (e.g. Pool/S3 chunks).
pub fn from_exact_source_chunks<'a>(chunks: &'a [Vec<u8>]) -> Vec<SourceChunk<'a>> {
    chunks
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.is_empty())
        .map(|(index, c)| SourceChunk {
            index,
            bytes: c.as_slice(),
            blake3_hex: blake3_hex(c),
        })
        .collect()
}

/// Result of comparing new source chunk digests against previously indexed hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceChunkDiff {
    pub exact_match: bool,
    pub new_hashes: Vec<String>,
    pub unchanged_flags: Vec<bool>,
    pub changed_count: usize,
    pub unchanged_count: usize,
}

/// Diff `new_chunks` BLAKE3 digests against stored `old_hashes`.
pub fn diff_source_chunks(
    old_hashes: &[String],
    new_chunks: &[SourceChunk<'_>],
) -> SourceChunkDiff {
    let new_hashes: Vec<String> = new_chunks.iter().map(|c| c.blake3_hex.clone()).collect();
    if old_hashes == new_hashes.as_slice() {
        let len = new_hashes.len();
        return SourceChunkDiff {
            exact_match: true,
            new_hashes,
            unchanged_flags: vec![true; len],
            changed_count: 0,
            unchanged_count: len,
        };
    }

    let old_set: HashSet<&str> = old_hashes.iter().map(String::as_str).collect();
    let mut unchanged_flags = Vec::with_capacity(new_chunks.len());
    let mut unchanged_count = 0usize;
    let mut changed_count = 0usize;

    for chunk in new_chunks {
        let same = old_set.contains(chunk.blake3_hex.as_str());
        unchanged_flags.push(same);
        if same {
            unchanged_count += 1;
        } else {
            changed_count += 1;
        }
    }

    SourceChunkDiff {
        exact_match: false,
        new_hashes,
        unchanged_flags,
        changed_count,
        unchanged_count,
    }
}
