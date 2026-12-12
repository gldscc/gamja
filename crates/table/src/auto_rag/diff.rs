#![forbid(unsafe_code)]
//! Deterministic FastCDC Gear-hash source chunking and BLAKE3 incremental diffing
//! backed by [`model::cdc`].

use model::cdc::{FastCdcParams, GearTable};
use std::borrow::Cow;
use std::{collections::HashMap, sync::OnceLock};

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

fn utf8_char_width(first_byte: u8) -> usize {
    match first_byte {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

/// Shared non-binary UTF-8 stream validator for both FastCDC and exact caller-chunk paths.
///
/// Matches [`crate::auto_rag::chunker::is_likely_binary`] by rejecting NUL bytes within the
/// first 8 KiB of the stream and requiring the concatenated byte stream to be valid UTF-8.
fn is_valid_utf8_text_stream<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> bool {
    const NUL_SCAN_LIMIT: usize = 8192;
    let mut nul_scanned = 0usize;
    let mut carry = [0u8; 4];
    let mut carry_len = 0usize;

    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        if nul_scanned < NUL_SCAN_LIMIT {
            let check_len = (NUL_SCAN_LIMIT - nul_scanned).min(chunk.len());
            if chunk[..check_len].contains(&0) {
                return false;
            }
            nul_scanned += check_len;
        }

        let mut slice = chunk;
        if carry_len > 0 {
            let needed = utf8_char_width(carry[0]);
            if needed <= carry_len {
                return false;
            }
            let take = (needed - carry_len).min(slice.len());
            carry[carry_len..carry_len + take].copy_from_slice(&slice[..take]);
            carry_len += take;
            slice = &slice[take..];
            if carry_len < needed {
                continue;
            }
            if std::str::from_utf8(&carry[..carry_len]).is_err() {
                return false;
            }
            carry_len = 0;
        }

        match std::str::from_utf8(slice) {
            Ok(_) => {}
            Err(err) if err.error_len().is_some() => return false,
            Err(err) => {
                let tail = &slice[err.valid_up_to()..];
                if tail.len() >= carry.len() {
                    return false;
                }
                carry[..tail.len()].copy_from_slice(tail);
                carry_len = tail.len();
            }
        }
    }

    carry_len == 0
}

/// Given a non-empty `prefix` starting on a UTF-8 character boundary within a validated
/// UTF-8 stream, return how many additional bytes (`0..=3`) are needed past `prefix` to
/// finish its trailing codepoint.
fn utf8_boundary_extension(prefix: &[u8]) -> usize {
    if prefix.is_empty() {
        return 0;
    }
    let mut start = prefix.len() - 1;
    while start > 0 && (prefix[start] & 0xC0) == 0x80 {
        start -= 1;
    }
    let width = utf8_char_width(prefix[start]);
    let present = prefix.len() - start;
    width.saturating_sub(present)
}

/// Borrowed or UTF-8-boundary-normalized source chunk paired with its deterministic BLAKE3 hex digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceChunk<'a> {
    pub index: usize,
    pub bytes: Cow<'a, [u8]>,
    pub blake3_hex: String,
    utf8_text: bool,
}

impl<'a> SourceChunk<'a> {
    fn new(index: usize, bytes: Cow<'a, [u8]>, utf8_text: bool) -> Self {
        let blake3_hex = blake3_hex(&bytes);
        Self {
            index,
            bytes,
            blake3_hex,
            utf8_text,
        }
    }

    /// Borrow this chunk as UTF-8 text when the source document passed UTF-8 boundary
    /// normalization, or `None` when the document is binary or invalid UTF-8.
    pub fn as_text(&self) -> Option<&str> {
        if !self.utf8_text {
            return None;
        }
        std::str::from_utf8(&self.bytes).ok()
    }
}

/// Split `input` deterministically into FastCDC source chunks with BLAKE3 hex digests.
///
/// When `input` is valid non-binary UTF-8, cut points snap forward at most 3 bytes to the next
/// UTF-8 character boundary so multi-byte CJK/emoji sequences are never torn across source chunks.
pub fn split_fastcdc_source_chunks<'a>(
    input: &'a [u8],
    params: FastCdcParams,
) -> Vec<SourceChunk<'a>> {
    if input.is_empty() {
        return Vec::new();
    }
    let is_utf8_text = is_valid_utf8_text_stream(std::iter::once(input));
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut idx = 0usize;
    while offset < input.len() {
        let raw_cut = cut_next(&input[offset..], params).max(1);
        let raw_end = (offset + raw_cut).min(input.len());
        let end = if is_utf8_text {
            let extra = utf8_boundary_extension(&input[offset..raw_end]);
            (raw_end + extra).min(input.len())
        } else {
            raw_end
        };
        let slice = &input[offset..end];
        out.push(SourceChunk::new(idx, Cow::Borrowed(slice), is_utf8_text));
        offset = end;
        idx += 1;
    }
    out
}

/// Build [`SourceChunk`] entries from caller-supplied object chunks (e.g. Pool/S3 chunks).
///
/// When the concatenated chunk stream is valid non-binary UTF-8, boundaries that split a
/// multi-byte codepoint snap forward at most 3 bytes to the next UTF-8 character boundary
/// using the same authority as [`split_fastcdc_source_chunks`]. Already-aligned chunks are
/// borrowed without copying.
pub fn from_exact_source_chunks<'a>(chunks: &'a [Vec<u8>]) -> Vec<SourceChunk<'a>> {
    let is_utf8_text = is_valid_utf8_text_stream(chunks.iter().map(Vec::as_slice));
    if !is_utf8_text {
        return chunks
            .iter()
            .filter(|c| !c.is_empty())
            .enumerate()
            .map(|(index, c)| SourceChunk::new(index, Cow::Borrowed(c.as_slice()), false))
            .collect();
    }

    let mut out = Vec::with_capacity(chunks.len());
    let mut chunk_idx = 0usize;
    let mut byte_offset = 0usize;
    while chunk_idx < chunks.len() {
        let cur = &chunks[chunk_idx][byte_offset..];
        if cur.is_empty() {
            chunk_idx += 1;
            byte_offset = 0;
            continue;
        }

        let mut missing = utf8_boundary_extension(cur);
        if missing == 0 {
            out.push(SourceChunk::new(out.len(), Cow::Borrowed(cur), true));
            chunk_idx += 1;
            byte_offset = 0;
            continue;
        }

        let mut owned = Vec::with_capacity(cur.len() + missing);
        owned.extend_from_slice(cur);
        chunk_idx += 1;
        byte_offset = 0;
        while missing > 0 && chunk_idx < chunks.len() {
            let next = chunks[chunk_idx].as_slice();
            if next.is_empty() {
                chunk_idx += 1;
                continue;
            }
            let take = missing.min(next.len());
            owned.extend_from_slice(&next[..take]);
            missing -= take;
            if take == next.len() {
                chunk_idx += 1;
                byte_offset = 0;
            } else {
                byte_offset = take;
            }
        }
        debug_assert_eq!(missing, 0);
        out.push(SourceChunk::new(out.len(), Cow::Owned(owned), true));
    }
    out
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

    // Track remaining per-hash multiplicity so extra repeated occurrences are not
    // misclassified as unchanged when only fewer copies existed previously.
    let mut remaining_old: HashMap<&str, usize> = HashMap::with_capacity(old_hashes.len());
    for hash in old_hashes {
        *remaining_old.entry(hash.as_str()).or_insert(0) += 1;
    }
    let mut unchanged_flags = Vec::with_capacity(new_chunks.len());
    let mut unchanged_count = 0usize;
    let mut changed_count = 0usize;

    for chunk in new_chunks {
        let same = match remaining_old.get_mut(chunk.blake3_hex.as_str()) {
            Some(count) if *count > 0 => {
                *count -= 1;
                true
            }
            _ => false,
        };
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
    fn exact_source_chunks_normalize_mid_codepoint_splits_and_keep_aligned_borrowed() {
        // 3-byte CJK + 4-byte emoji + 2-byte accented characters.
        let doc = "가나다라 감자 스토리지 🚀 café";
        let raw = doc.as_bytes();

        // Split at every single byte position across two chunks (including inside 2/3/4-byte chars).
        for split in 1..raw.len() {
            let chunks = [raw[..split].to_vec(), raw[split..].to_vec()];
            let normalized = from_exact_source_chunks(&chunks);
            assert_eq!(normalized, from_exact_source_chunks(&chunks));
            let reassembled: String = normalized
                .iter()
                .map(|c| c.as_text().expect("valid UTF-8 chunk"))
                .collect();
            assert_eq!(reassembled, doc, "split={split}");
            for (expected_idx, chunk) in normalized.iter().enumerate() {
                assert_eq!(chunk.index, expected_idx);
                assert_eq!(chunk.blake3_hex, blake3_hex(&chunk.bytes));
            }
            if doc.is_char_boundary(split) {
                assert!(
                    normalized
                        .iter()
                        .all(|c| matches!(c.bytes, Cow::Borrowed(_))),
                    "already-aligned split={split} should stay zero-copy"
                );
            }
        }

        // Chained mid-codepoint splits + 4-byte emoji split into 1-byte chunks with empty chunks.
        let han = "한".as_bytes();
        let emoji = "🚀".as_bytes();
        let geul = "글".as_bytes();
        let chained = [
            vec![],
            han[..2].to_vec(),
            [&han[2..], &emoji[..1]].concat(),
            vec![],
            vec![emoji[1]],
            vec![emoji[2]],
            [&emoji[3..], &geul[..1]].concat(),
            geul[1..].to_vec(),
            vec![],
        ];
        let normalized = from_exact_source_chunks(&chained);
        let reassembled: String = normalized
            .iter()
            .map(|c| c.as_text().expect("valid UTF-8 chunk"))
            .collect();
        assert_eq!(reassembled, "한🚀글");
        for (expected_idx, chunk) in normalized.iter().enumerate() {
            assert_eq!(chunk.index, expected_idx);
            assert_eq!(chunk.blake3_hex, blake3_hex(&chunk.bytes));
        }
    }

    #[test]
    fn exact_and_fastcdc_reject_truncated_invalid_utf8_and_binary_consistently() {
        let params = FastCdcParams::new(8, 16, 32);

        // Empty inputs produce no chunks on either path.
        assert!(split_fastcdc_source_chunks(b"", params).is_empty());
        assert!(from_exact_source_chunks(&[]).is_empty());
        assert!(from_exact_source_chunks(&[vec![], vec![]]).is_empty());

        // Chunk ending mid-codepoint at EOF (truncated 3-byte CJK character).
        let truncated = "한글".as_bytes()[..5].to_vec();
        let truncated_split = [truncated[..2].to_vec(), truncated[2..].to_vec()];
        for chunks in [
            split_fastcdc_source_chunks(&truncated, params),
            from_exact_source_chunks(std::slice::from_ref(&truncated)),
            from_exact_source_chunks(&truncated_split),
        ] {
            assert!(!chunks.is_empty());
            assert!(chunks.iter().all(|c| c.as_text().is_none()));
        }

        // Invalid UTF-8 bytes in a later chunk must mark the whole stream non-text (no partial
        // silent skipping) while preserving raw bytes and BLAKE3 digests for diffing.
        let valid_prefix = b"valid prefix paragraph for testing".to_vec();
        let invalid_suffix = vec![0xFF, 0xFE, 0x80];
        let combined_invalid = [valid_prefix.as_slice(), invalid_suffix.as_slice()].concat();
        let invalid_chunks = [valid_prefix.clone(), invalid_suffix];
        let exact_invalid = from_exact_source_chunks(&invalid_chunks);
        assert_eq!(exact_invalid.len(), 2);
        assert!(exact_invalid.iter().all(|c| c.as_text().is_none()));
        assert_eq!(exact_invalid[0].blake3_hex, blake3_hex(&valid_prefix));
        let fastcdc_invalid = split_fastcdc_source_chunks(&combined_invalid, params);
        assert!(!fastcdc_invalid.is_empty());
        assert!(fastcdc_invalid.iter().all(|c| c.as_text().is_none()));

        // NUL byte inside the first 8 KiB marks the whole stream binary on both paths.
        let nul_chunks = [b"hello".to_vec(), b"world\0tail".to_vec()];
        let exact_nul = from_exact_source_chunks(&nul_chunks);
        assert_eq!(exact_nul.len(), 2);
        assert!(exact_nul.iter().all(|c| c.as_text().is_none()));
        let fastcdc_nul = split_fastcdc_source_chunks(b"helloworld\0tail", params);
        assert!(!fastcdc_nul.is_empty());
        assert!(fastcdc_nul.iter().all(|c| c.as_text().is_none()));
    }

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
            assert!(chunk.as_text().is_some());
            assert!(std::str::from_utf8(&chunk.bytes).is_ok());
        }
    }

    #[test]
    fn diff_source_chunks_tracks_per_occurrence_multiplicity() {
        let a = b"boilerplate section alpha".to_vec();
        let b = b"inserted paragraph beta".to_vec();
        let h_a = blake3_hex(&a);

        // Single occurrence -> duplicated occurrence: second copy must be marked changed.
        let dup_raw = [a.clone(), a.clone()];
        let dup_chunks = from_exact_source_chunks(&dup_raw);
        let dup_diff = diff_source_chunks(std::slice::from_ref(&h_a), &dup_chunks);
        assert!(!dup_diff.exact_match);
        assert_eq!(dup_diff.unchanged_flags, vec![true, false]);
        assert_eq!(dup_diff.unchanged_count, 1);
        assert_eq!(dup_diff.changed_count, 1);

        // Two prior identical occurrences -> insert distinct section between them.
        let inserted_raw = [a.clone(), b.clone(), a.clone()];
        let inserted_chunks = from_exact_source_chunks(&inserted_raw);
        let inserted_diff = diff_source_chunks(&[h_a.clone(), h_a.clone()], &inserted_chunks);
        assert!(!inserted_diff.exact_match);
        assert_eq!(inserted_diff.unchanged_flags, vec![true, false, true]);
        assert_eq!(inserted_diff.unchanged_count, 2);
        assert_eq!(inserted_diff.changed_count, 1);

        // Two prior identical occurrences -> insert distinct section AND add a third copy.
        let grown_raw = [a.clone(), b, a.clone(), a.clone()];
        let grown_chunks = from_exact_source_chunks(&grown_raw);
        let grown_diff = diff_source_chunks(&[h_a.clone(), h_a.clone()], &grown_chunks);
        assert!(!grown_diff.exact_match);
        assert_eq!(grown_diff.unchanged_flags, vec![true, false, true, false]);
        assert_eq!(grown_diff.unchanged_count, 2);
        assert_eq!(grown_diff.changed_count, 2);

        // Shrinking from two copies to one copy marks the remaining copy unchanged.
        let shrunk_chunks = from_exact_source_chunks(std::slice::from_ref(&a));
        let shrunk_diff = diff_source_chunks(&[h_a.clone(), h_a.clone()], &shrunk_chunks);
        assert!(!shrunk_diff.exact_match);
        assert_eq!(shrunk_diff.unchanged_flags, vec![true]);
        assert_eq!(shrunk_diff.unchanged_count, 1);
        assert_eq!(shrunk_diff.changed_count, 0);

        // Exact match with repeated hashes and empty boundary cases.
        let exact_diff = diff_source_chunks(&[h_a.clone(), h_a.clone()], &dup_chunks);
        assert!(exact_diff.exact_match);
        assert_eq!(exact_diff.unchanged_flags, vec![true, true]);
        assert_eq!(exact_diff.unchanged_count, 2);
        assert_eq!(exact_diff.changed_count, 0);

        let empty_exact = diff_source_chunks(&[], &[]);
        assert!(empty_exact.exact_match);
        assert!(empty_exact.unchanged_flags.is_empty());
        assert_eq!(empty_exact.unchanged_count, 0);
        assert_eq!(empty_exact.changed_count, 0);

        let cleared = diff_source_chunks(&[h_a], &[]);
        assert!(!cleared.exact_match);
        assert!(cleared.unchanged_flags.is_empty());
        assert_eq!(cleared.unchanged_count, 0);
        assert_eq!(cleared.changed_count, 0);
    }
}
