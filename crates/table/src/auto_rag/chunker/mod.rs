#![forbid(unsafe_code)]
//! Pure-Rust format-aware streaming UTF-8 text chunker.

mod markdown;
mod split;

use contracts::auto_rag::AutoRagPolicy;
use markdown::segment_text;
use model::{Error, Result};
use split::{TokenUnit, flush_unit_window, retain_overlap_units, token_units};
use std::io::{self, Read};

/// Detected document format guiding logical boundary splitting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentFormat {
    Markdown,
    Json,
    Code,
    PlainText,
}

impl ContentFormat {
    /// Infer [`ContentFormat`] from optional MIME `content_type` and `object_key` extension.
    pub fn detect(content_type: Option<&str>, object_key: &str) -> Self {
        if let Some(ct) = content_type {
            let mime = ct.split(';').next().unwrap_or("").trim();
            if mime.eq_ignore_ascii_case("text/markdown")
                || mime.eq_ignore_ascii_case("text/x-markdown")
            {
                return Self::Markdown;
            }
            if any_eq_ignore_ascii_case(
                mime,
                &[
                    "application/json",
                    "application/x-ndjson",
                    "application/ld+json",
                ],
            ) || (mime.len() >= 5
                && mime.as_bytes()[mime.len() - 5..].eq_ignore_ascii_case(b"+json"))
            {
                return Self::Json;
            }
            if any_eq_ignore_ascii_case(
                mime,
                &[
                    "application/javascript",
                    "application/typescript",
                    "text/javascript",
                    "text/x-python",
                    "text/x-rust",
                    "text/x-go",
                    "text/x-sql",
                    "application/x-yaml",
                    "text/yaml",
                ],
            ) {
                return Self::Code;
            }
        }
        if let Some((_, ext)) = object_key.rsplit_once('.') {
            if any_eq_ignore_ascii_case(ext, &["md", "mdx", "markdown"]) {
                return Self::Markdown;
            }
            if any_eq_ignore_ascii_case(ext, &["json", "jsonl", "ndjson"]) {
                return Self::Json;
            }
            if any_eq_ignore_ascii_case(
                ext,
                &[
                    "rs", "ts", "tsx", "js", "jsx", "py", "go", "java", "c", "cpp", "cc", "h",
                    "hpp", "sql", "yaml", "yml", "toml", "sh", "bash",
                ],
            ) {
                return Self::Code;
            }
        }
        Self::PlainText
    }
}

#[inline]
fn any_eq_ignore_ascii_case(candidate: &str, patterns: &[&str]) -> bool {
    patterns
        .iter()
        .any(|pattern| candidate.eq_ignore_ascii_case(pattern))
}

/// Single UTF-8-safe text chunk produced by the Auto-RAG chunker.
///
/// The half-open byte range in the original source selects exactly `text`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextChunk {
    pub index: usize,
    pub text: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Estimate approximate token count for English, CJK/Korean, code, and emoji text.
pub fn approx_token_count(text: &str) -> usize {
    token_units(text, 0).map(|unit| unit.tokens).sum()
}

/// Check if raw bytes look like binary (NUL bytes or invalid UTF-8) rather than indexable text.
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.iter().take(8192).any(|&b| b == 0) {
        return true;
    }
    std::str::from_utf8(bytes).is_err()
}

/// Stream from `reader` under `policy.max_object_bytes` cap and chunk into UTF-8 [`TextChunk`]s.
pub fn stream_chunk_reader(
    reader: &mut dyn Read,
    content_type: Option<&str>,
    object_key: &str,
    policy: &AutoRagPolicy,
) -> Result<Vec<TextChunk>> {
    policy.validate()?;
    let cap = usize::try_from(policy.max_object_bytes).map_err(|_| {
        Error::InvalidArgument("max_object_bytes exceeds addressable memory".into())
    })?;
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut scratch = [0u8; 8192];
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > cap {
                    return Err(Error::InvalidArgument(
                        "object payload exceeds policy max_object_bytes".into(),
                    ));
                }
                buf.extend_from_slice(&scratch[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(Error::Io(err)),
        }
    }
    chunk_bytes(&buf, content_type, object_key, policy)
}

/// Validate `max_object_bytes`, skip binary/empty payloads safely, and chunk UTF-8 text.
pub fn chunk_bytes(
    bytes: &[u8],
    content_type: Option<&str>,
    object_key: &str,
    policy: &AutoRagPolicy,
) -> Result<Vec<TextChunk>> {
    policy.validate()?;
    if (bytes.len() as u64) > policy.max_object_bytes {
        return Err(Error::InvalidArgument(
            "object payload exceeds policy max_object_bytes".into(),
        ));
    }
    if bytes.is_empty() || is_likely_binary(bytes) {
        return Ok(Vec::new());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(Vec::new());
    };
    let format = ContentFormat::detect(content_type, object_key);
    Ok(chunk_text(
        text,
        format,
        policy.chunk_tokens,
        policy.chunk_overlap,
    ))
}

fn collect_gap_units(text: &str, cur_units: &[TokenUnit], next_start: usize) -> Vec<TokenUnit> {
    let Some(last) = cur_units.last() else {
        return Vec::new();
    };
    if next_start <= last.end {
        return Vec::new();
    }
    token_units(&text[last.end..next_start], last.end).collect()
}

/// Split UTF-8 `text` into format-aware overlapping chunks strictly on UTF-8 char boundaries.
pub fn chunk_text(
    text: &str,
    format: ContentFormat,
    chunk_tokens: usize,
    chunk_overlap: usize,
) -> Vec<TextChunk> {
    if text.trim().is_empty() || chunk_tokens == 0 {
        return Vec::new();
    }
    let overlap = chunk_overlap.min(chunk_tokens.saturating_sub(1));
    let spans = segment_text(text, format);
    let mut raw_windows: Vec<(usize, usize, String)> = Vec::new();
    let mut cur_units: Vec<TokenUnit> = Vec::new();
    let mut cur_tokens = 0usize;

    for (seg_start, seg_end) in spans {
        let seg = &text[seg_start..seg_end];
        let seg_units: Vec<TokenUnit> = token_units(seg, seg_start).collect();
        if seg_units.is_empty() {
            continue;
        }
        let seg_toks: usize = seg_units.iter().map(|u| u.tokens).sum();

        if seg_toks > chunk_tokens {
            if !cur_units.is_empty() {
                flush_unit_window(text, &cur_units, &mut raw_windows);
                let first_unit = seg_units[0];
                let gap_units = collect_gap_units(text, &cur_units, first_unit.start);
                let gap_toks: usize = gap_units.iter().map(|u| u.tokens).sum();
                let max_retained =
                    chunk_tokens.saturating_sub(first_unit.tokens.saturating_add(gap_toks));
                cur_units = retain_overlap_units(&cur_units, overlap, max_retained);
                cur_tokens = cur_units.iter().map(|u| u.tokens).sum();
                if !cur_units.is_empty() && !gap_units.is_empty() {
                    cur_tokens = cur_tokens.saturating_add(gap_toks);
                    cur_units.extend(gap_units);
                }
            }
            for unit in seg_units {
                if cur_tokens.saturating_add(unit.tokens) > chunk_tokens && !cur_units.is_empty() {
                    flush_unit_window(text, &cur_units, &mut raw_windows);
                    let max_retained = chunk_tokens.saturating_sub(unit.tokens);
                    cur_units = retain_overlap_units(&cur_units, overlap, max_retained);
                    cur_tokens = cur_units.iter().map(|u| u.tokens).sum();
                }
                cur_tokens = cur_tokens.saturating_add(unit.tokens);
                cur_units.push(unit);
            }
            continue;
        }

        let gap_units = collect_gap_units(text, &cur_units, seg_units[0].start);
        let gap_toks: usize = gap_units.iter().map(|u| u.tokens).sum();
        if cur_tokens.saturating_add(gap_toks).saturating_add(seg_toks) > chunk_tokens
            && !cur_units.is_empty()
        {
            flush_unit_window(text, &cur_units, &mut raw_windows);
            let max_retained = chunk_tokens.saturating_sub(seg_toks.saturating_add(gap_toks));
            cur_units = retain_overlap_units(&cur_units, overlap, max_retained);
            cur_tokens = cur_units.iter().map(|u| u.tokens).sum();
        }
        if !cur_units.is_empty() && !gap_units.is_empty() {
            cur_tokens = cur_tokens.saturating_add(gap_toks);
            cur_units.extend(gap_units);
        }
        cur_tokens = cur_tokens.saturating_add(seg_toks);
        cur_units.extend(seg_units);
    }

    if !cur_units.is_empty() {
        flush_unit_window(text, &cur_units, &mut raw_windows);
    }

    raw_windows
        .into_iter()
        .enumerate()
        .map(|(index, (byte_start, byte_end, chunk_str))| TextChunk {
            index,
            text: chunk_str,
            byte_start,
            byte_end,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{ContentFormat, chunk_text};

    #[test]
    fn padded_chunk_offsets_match_returned_text() {
        let expected = "café 한";
        for (leading, trailing) in [
            (" \t", "\r\n"),
            ("\u{2003}", "\u{00a0}"),
            (" \u{2003}", "\u{00a0}\t"),
            ("", "\u{00a0}"),
            ("\u{2003}", ""),
            ("", ""),
        ] {
            let source = format!("{leading}{expected}{trailing}");
            let chunks = chunk_text(&source, ContentFormat::PlainText, 16, 0);
            assert_eq!(chunks.len(), 1);
            let chunk = &chunks[0];
            assert_eq!(chunk.text, expected);
            let start = leading.len();
            let end = start + expected.len();
            assert_eq!(
                (chunk.byte_start, chunk.byte_end),
                (start, end),
                "{source:?}"
            );
            assert_eq!(&source[chunk.byte_start..chunk.byte_end], chunk.text);
        }
    }

    #[test]
    fn separate_chunk_offsets_are_absolute_after_trimming() {
        let first = "café 한";
        let second = "東京";
        let leading = "\t";
        let between = "\u{2003}\n\n\u{00a0} ";
        let source = format!("{leading}{first}{between}{second}\t");
        let chunks = chunk_text(&source, ContentFormat::PlainText, 2, 0);
        assert_eq!(chunks.len(), 2);
        let second_start = leading.len() + first.len() + between.len();
        for (chunk, (start, expected)) in chunks
            .iter()
            .zip([(leading.len(), first), (second_start, second)])
        {
            assert_eq!(chunk.text, expected);
            assert_eq!(
                (chunk.byte_start, chunk.byte_end),
                (start, start + expected.len())
            );
            assert_eq!(&source[chunk.byte_start..chunk.byte_end], chunk.text);
        }
    }

    #[test]
    fn whitespace_only_input_produces_no_chunk() {
        assert!(chunk_text(" \t\u{2003}\u{00a0}\n", ContentFormat::PlainText, 16, 0).is_empty());
    }

    #[test]
    fn detect_content_format_is_case_insensitive_for_mime_and_extensions() {
        assert_eq!(
            ContentFormat::detect(Some("TEXT/MARKDOWN"), "docs/readme.txt"),
            ContentFormat::Markdown
        );
        assert_eq!(
            ContentFormat::detect(Some(" Text/X-Markdown ; charset=UTF-8 "), "docs/readme"),
            ContentFormat::Markdown
        );
        assert_eq!(
            ContentFormat::detect(Some("APPLICATION/JSON"), "docs/data"),
            ContentFormat::Json
        );
        assert_eq!(
            ContentFormat::detect(Some("Application/Problem+JSON; charset=utf-8"), "docs/err"),
            ContentFormat::Json
        );
        assert_eq!(
            ContentFormat::detect(Some("Application/Ld+JsOn"), "docs/meta"),
            ContentFormat::Json
        );
        assert_eq!(
            ContentFormat::detect(Some("TEXT/X-RUST; charset=utf-8"), "docs/snippet"),
            ContentFormat::Code
        );
        assert_eq!(
            ContentFormat::detect(Some("Application/TypeScript"), "docs/app"),
            ContentFormat::Code
        );

        // Extension detection is case-insensitive, including fallback from text/plain.
        assert_eq!(
            ContentFormat::detect(None, "docs/README.MD"),
            ContentFormat::Markdown
        );
        assert_eq!(
            ContentFormat::detect(Some("TEXT/PLAIN"), "docs/guide.MdX"),
            ContentFormat::Markdown
        );
        assert_eq!(
            ContentFormat::detect(None, "docs/notes.Markdown"),
            ContentFormat::Markdown
        );
        assert_eq!(
            ContentFormat::detect(Some("application/octet-stream"), "data/payload.JSON"),
            ContentFormat::Json
        );
        assert_eq!(
            ContentFormat::detect(None, "data/events.NdJson"),
            ContentFormat::Json
        );
        assert_eq!(
            ContentFormat::detect(None, "src/LIB.RS"),
            ContentFormat::Code
        );
        assert_eq!(
            ContentFormat::detect(None, "web/App.TSX"),
            ContentFormat::Code
        );
        assert_eq!(
            ContentFormat::detect(None, "deploy/Values.YAML"),
            ContentFormat::Code
        );
        assert_eq!(
            ContentFormat::detect(None, "scripts/Run.SH"),
            ContentFormat::Code
        );
        assert_eq!(
            ContentFormat::detect(Some("TEXT/PLAIN"), "notes/plain.TXT"),
            ContentFormat::PlainText
        );
        assert_eq!(
            ContentFormat::detect(None, "notes/no_extension"),
            ContentFormat::PlainText
        );
    }

    #[test]
    fn detect_content_format_handles_short_and_non_ascii_mime_safely() {
        assert_eq!(
            ContentFormat::detect(Some(""), "a.txt"),
            ContentFormat::PlainText
        );
        assert_eq!(
            ContentFormat::detect(Some("   ; charset=utf-8"), "a.txt"),
            ContentFormat::PlainText
        );
        assert_eq!(
            ContentFormat::detect(Some("+JSON"), "a.txt"),
            ContentFormat::Json
        );
        assert_eq!(
            ContentFormat::detect(Some("한글+JSON"), "a.txt"),
            ContentFormat::Json
        );
        assert_eq!(
            ContentFormat::detect(Some("한글"), "a.txt"),
            ContentFormat::PlainText
        );
    }

    fn assert_chunk_budget_invariants(
        source: &str,
        format: ContentFormat,
        chunk_tokens: usize,
        chunk_overlap: usize,
    ) -> Vec<super::TextChunk> {
        let chunks = chunk_text(source, format, chunk_tokens, chunk_overlap);
        let max_overlap = chunk_overlap.min(chunk_tokens.saturating_sub(1));
        assert!(!chunks.is_empty(), "expected non-empty chunks");
        for (i, chunk) in chunks.iter().enumerate() {
            assert_eq!(chunk.index, i);
            assert!(source.is_char_boundary(chunk.byte_start));
            assert!(source.is_char_boundary(chunk.byte_end));
            assert_eq!(&source[chunk.byte_start..chunk.byte_end], chunk.text);
            let toks = super::approx_token_count(&chunk.text);
            assert!(
                (1..=chunk_tokens).contains(&toks),
                "chunk {i} ({:?}) has {toks} tokens > budget {chunk_tokens}",
                chunk.text
            );
            if i > 0 {
                let prev = &chunks[i - 1];
                assert!(
                    prev.byte_end < chunk.byte_end,
                    "chunk {i} failed forward progress: prev={prev:?}, curr={chunk:?}"
                );
                assert!(prev.byte_start <= chunk.byte_start);
                if chunk.byte_start < prev.byte_end {
                    let overlap_toks =
                        super::approx_token_count(&source[chunk.byte_start..prev.byte_end]);
                    assert!(
                        overlap_toks <= max_overlap,
                        "overlap between chunks {} and {} is {overlap_toks} > cap {max_overlap}",
                        i - 1,
                        i
                    );
                }
            }
        }
        chunks
    }

    #[test]
    fn token_units_and_approx_token_count_share_single_authority() {
        let samples = [
            "a bb ccc dddd eeeee ffffffff_gggg",
            "fn main() -> Result<(), Error> { x += 1; /* !@#$%^&*() */ }",
            "감자(Gamja) 스토리지 🚀 東京タワー12345!!!",
            "   \t\n  ",
        ];
        for sample in samples {
            let units: Vec<_> = super::token_units(sample, 0).collect();
            assert_eq!(super::approx_token_count(sample), units.len());
            for unit in units {
                assert_eq!(unit.tokens, 1);
                assert!(sample.is_char_boundary(unit.start));
                assert!(sample.is_char_boundary(unit.end));
                assert_eq!(super::approx_token_count(&sample[unit.start..unit.end]), 1);
            }
        }
    }

    #[test]
    fn chunk_text_respects_token_and_overlap_budgets_across_scripts() {
        let cases = [
            (
                ContentFormat::PlainText,
                "alpha beta gamma delta epsilon zeta eta theta.\n\n\
                 iota kappa lambda mu nu xi omicron pi rho sigma.\n\n\
                 tau upsilon phi chi psi omega supercalifragilisticexpialidocious.",
            ),
            (
                ContentFormat::Code,
                "fn parse(a: &str, b: &[u8]) -> Result<Vec<(usize, usize)>, Err> {\n\
                 let x = \"a!b@c#d$e%f^g&h*i(j)k-l+m=n[o]{p};:,'\\\",.<>/?\";\n\
                 Ok(vec![(0, 1), (2, 3), (4, 5), (6, 7)])\n\
                 }\n\n\
                 fn next_step(v: usize) -> usize { v.saturating_add(1) ^ 0xff }",
            ),
            (
                ContentFormat::Markdown,
                "# 감자 스토리지 아키텍처 🚀\n\n\
                 감자(Gamja)는 Rust 기반 분산 스토리지 엔진입니다. 서울역과 부산역 데이터를 안전하게 저장합니다.\n\n\
                 ## 東京とソウル\n\n\
                 日本語と한국어とEnglish!!!???:::;;;混在テストです。",
            ),
            (
                ContentFormat::Json,
                r#"["alpha","beta","gamma",{"k":"v!@#$%^&*()","cjk":"가나다라마바사"},1234567890]"#,
            ),
        ];

        for (format, text) in cases {
            for (chunk_tokens, chunk_overlap) in [(1, 0), (2, 1), (5, 2), (8, 3), (12, 4), (16, 16)]
            {
                let chunks =
                    assert_chunk_budget_invariants(text, format, chunk_tokens, chunk_overlap);
                if super::approx_token_count(text) > chunk_tokens {
                    assert!(chunks.len() >= 2);
                }
            }
        }
    }

    #[test]
    fn overlap_retention_budgets_against_next_segment_and_cap() {
        // Three adjacent paragraphs: 12 tokens, 10 tokens, and 12 tokens under budget=12, overlap=4.
        let p1 = "aa bb cc dd ee ff gg hh ii jj kk ll";
        let p2 = "mm nn oo pp qq rr ss tt uu vv";
        let p3 = "w1 w2 w3 w4 w5 w6 w7 w8 w9 w0 x1 x2";
        assert_eq!(super::approx_token_count(p1), 12);
        assert_eq!(super::approx_token_count(p2), 10);
        assert_eq!(super::approx_token_count(p3), 12);

        let doc = format!("{p1}\n\n{p2}\n\n{p3}");
        let chunks = assert_chunk_budget_invariants(&doc, ContentFormat::PlainText, 12, 4);
        assert_eq!(chunks.len(), 3);
        // Chunk 1 can retain at most 12 - 10 = 2 tokens of p1, even though overlap cap is 4.
        assert_eq!(
            super::approx_token_count(&doc[chunks[1].byte_start..chunks[0].byte_end]),
            2
        );
        // Chunk 2 takes a full 12-token paragraph, so retained overlap must drop to 0.
        assert!(chunks[2].byte_start >= chunks[1].byte_end);
    }
}
