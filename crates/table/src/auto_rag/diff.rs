#![forbid(unsafe_code)]
//! Deterministic FastCDC Gear-hash source chunking and BLAKE3 incremental diffing
//! backed by [`model::cdc`].

use model::cdc::{FastCdcParams, GearTable};
use std::{collections::HashSet, sync::OnceLock};

fn gear_table() -> &'static GearTable {
    static TABLE: OnceLock<GearTable> = OnceLock::new();
    TABLE.get_or_init(|| GearTable::from_blake3_domain(b"gamja/table/auto-rag-fastcdc-gear/v1/"))
}

/// Compute BLAKE3 lowercase hex digest for a byte slice.
pub fn blake3_hex(bytes: &[u8]) -> String {
    model::hex::encode(blake3::hash(bytes).as_bytes())
}

/// Find the next FastCDC cut length in `input` (`0..=input.len().min(params.max_bytes)`).
pub fn cut_next(input: &[u8], params: FastCdcParams) -> usize {
    gear_table().cut_next(input, params)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastcdc_source_chunk_boundaries_are_deterministic_and_utf8_safe() {
        let doc: String = (0..180)
            .map(|i| format!("## 섹션 {i:03}\n감자 스토리지 FastCDC 문서 본문 {i:04} 🚀\n\n"))
            .collect();
        let params = FastCdcParams::new(1024, 2048, 4096);
        let first = split_fastcdc_source_chunks(doc.as_bytes(), params);
        let second = split_fastcdc_source_chunks(doc.as_bytes(), params);
        assert_eq!(first, second);
        assert!(first.len() >= 3);
        let reassembled: Vec<u8> = first.iter().flat_map(|c| c.bytes.iter().copied()).collect();
        assert_eq!(reassembled, doc.as_bytes());
        for chunk in &first {
            assert!(std::str::from_utf8(chunk.bytes).is_ok());
        }
    }
}
