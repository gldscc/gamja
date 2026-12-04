#![forbid(unsafe_code)]
//! Pure-Rust format-aware streaming UTF-8 text chunker.

use contracts::auto_rag::AutoRagPolicy;
use model::{Error, Result};
use std::io::{self, Read};
use vector::sparse::is_cjk;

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextChunk {
    pub index: usize,
    pub text: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub approx_tokens: usize,
}

/// Estimate approximate token count for English, CJK/Korean, code, and emoji text.
pub fn approx_token_count(text: &str) -> usize {
    let mut tokens = 0usize;
    let mut word_chars = 0usize;
    for ch in text.chars() {
        if is_cjk(ch) {
            if word_chars > 0 {
                tokens = tokens.saturating_add(word_chars.div_ceil(4));
                word_chars = 0;
            }
            tokens = tokens.saturating_add(1);
        } else if ch.is_whitespace() {
            if word_chars > 0 {
                tokens = tokens.saturating_add(word_chars.div_ceil(4));
                word_chars = 0;
            }
        } else if ch.is_alphanumeric() || ch == '_' {
            word_chars = word_chars.saturating_add(1);
        } else {
            if word_chars > 0 {
                tokens = tokens.saturating_add(word_chars.div_ceil(4));
                word_chars = 0;
            }
            tokens = tokens.saturating_add(1);
        }
    }
    if word_chars > 0 {
        tokens = tokens.saturating_add(word_chars.div_ceil(4));
    }
    tokens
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
    let mut cur_units: Vec<(usize, usize, usize)> = Vec::new();
    let mut cur_tokens = 0usize;

    for (seg_start, seg_end) in spans {
        let seg = &text[seg_start..seg_end];
        if seg.trim().is_empty() {
            continue;
        }
        let seg_toks = approx_token_count(seg).max(1);
        if seg_toks > chunk_tokens {
            if !cur_units.is_empty() {
                flush_unit_window(text, &cur_units, &mut raw_windows);
                cur_units = retain_overlap_units(&cur_units, overlap);
                cur_tokens = cur_units.iter().map(|u| u.2).sum();
            }
            let sub_units = split_to_token_units(text, seg_start, seg_end);
            for unit in sub_units {
                if cur_tokens + unit.2 > chunk_tokens && !cur_units.is_empty() {
                    flush_unit_window(text, &cur_units, &mut raw_windows);
                    cur_units = retain_overlap_units(&cur_units, overlap);
                    cur_tokens = cur_units.iter().map(|u| u.2).sum();
                }
                cur_tokens = cur_tokens.saturating_add(unit.2);
                cur_units.push(unit);
            }
            continue;
        }

        if cur_tokens + seg_toks > chunk_tokens && !cur_units.is_empty() {
            flush_unit_window(text, &cur_units, &mut raw_windows);
            cur_units = retain_overlap_units(&cur_units, overlap);
            cur_tokens = cur_units.iter().map(|u| u.2).sum();
        }
        cur_tokens = cur_tokens.saturating_add(seg_toks);
        cur_units.push((seg_start, seg_end, seg_toks));
    }

    if !cur_units.is_empty() {
        flush_unit_window(text, &cur_units, &mut raw_windows);
    }

    raw_windows
        .into_iter()
        .enumerate()
        .map(|(index, (byte_start, byte_end, chunk_str))| {
            let approx_tokens = approx_token_count(&chunk_str);
            TextChunk {
                index,
                text: chunk_str,
                byte_start,
                byte_end,
                approx_tokens,
            }
        })
        .collect()
}

fn flush_unit_window(
    text: &str,
    units: &[(usize, usize, usize)],
    out: &mut Vec<(usize, usize, String)>,
) {
    let (Some(first), Some(last)) = (units.first(), units.last()) else {
        return;
    };
    let slice = text[first.0..last.1].trim();
    if slice.is_empty() {
        return;
    }
    if let Some(prev) = out.last()
        && prev.0 == first.0
        && prev.1 == last.1
    {
        return;
    }
    out.push((first.0, last.1, slice.to_owned()));
}

fn retain_overlap_units(
    units: &[(usize, usize, usize)],
    overlap: usize,
) -> Vec<(usize, usize, usize)> {
    if overlap == 0 || units.is_empty() {
        return Vec::new();
    }
    let mut kept_tokens = 0usize;
    let mut keep_from = units.len();
    for idx in (0..units.len()).rev() {
        let t = units[idx].2;
        if kept_tokens > 0 && kept_tokens + t > overlap {
            break;
        }
        kept_tokens = kept_tokens.saturating_add(t);
        keep_from = idx;
        if kept_tokens >= overlap {
            break;
        }
    }
    units[keep_from..].to_vec()
}

fn split_to_token_units(text: &str, start: usize, end: usize) -> Vec<(usize, usize, usize)> {
    let mut units = Vec::new();
    let sub = &text[start..end];
    let mut token_start: Option<usize> = None;
    let mut token_chars = 0usize;

    for (rel_idx, ch) in sub.char_indices() {
        let abs_idx = start + rel_idx;
        let ch_len = ch.len_utf8();
        if is_cjk(ch) {
            if let Some(ts) = token_start.take() {
                units.push((ts, abs_idx, token_chars.div_ceil(4).max(1)));
                token_chars = 0;
            }
            units.push((abs_idx, abs_idx + ch_len, 1));
        } else if ch.is_whitespace() {
            if let Some(ts) = token_start.take() {
                units.push((ts, abs_idx, token_chars.div_ceil(4).max(1)));
                token_chars = 0;
            }
        } else {
            if token_start.is_none() {
                token_start = Some(abs_idx);
            }
            token_chars = token_chars.saturating_add(1);
            if token_chars >= 16 {
                units.push((token_start.unwrap_or(abs_idx), abs_idx + ch_len, 4));
                token_start = None;
                token_chars = 0;
            }
        }
    }
    if let Some(ts) = token_start {
        units.push((ts, end, token_chars.div_ceil(4).max(1)));
    }
    units
}

fn segment_text(text: &str, format: ContentFormat) -> Vec<(usize, usize)> {
    match format {
        ContentFormat::Markdown => segment_markdown(text),
        ContentFormat::Json => segment_json(text),
        ContentFormat::Code => segment_code(text),
        ContentFormat::PlainText => segment_plain(text),
    }
}

fn segment_markdown(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut seg_start = 0usize;
    let mut offset = 0usize;
    let mut in_fence = false;

    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        let is_fence = trimmed.starts_with("```") || trimmed.starts_with("~~~");
        let is_heading = !in_fence
            && trimmed.starts_with('#')
            && trimmed.trim_start_matches('#').starts_with(' ');

        if is_heading && offset > seg_start {
            spans.push((seg_start, offset));
            seg_start = offset;
        } else if !in_fence && trimmed.is_empty() && offset > seg_start {
            spans.push((seg_start, offset));
            seg_start = offset + raw_line.len();
        }
        if is_fence {
            in_fence = !in_fence;
        }
        offset += raw_line.len();
    }
    if seg_start < text.len() {
        spans.push((seg_start, text.len()));
    }
    spans
}

struct JsonScanState {
    depth: usize,
    in_string: bool,
    escaped: bool,
    item_start: Option<usize>,
    is_array: bool,
}

impl JsonScanState {
    fn step(
        &mut self,
        abs_idx: usize,
        rel_idx: usize,
        trimmed_len: usize,
        ch: char,
        spans: &mut Vec<(usize, usize)>,
    ) {
        if self.in_string {
            if self.escaped {
                self.escaped = false;
            } else if ch == '\\' {
                self.escaped = true;
            } else if ch == '"' {
                self.in_string = false;
            }
            return;
        }
        match ch {
            '"' => {
                if self.depth == 1 && !self.is_array && self.item_start.is_none() {
                    self.item_start = Some(abs_idx);
                }
                self.in_string = true;
            }
            '{' | '[' => {
                if self.depth == 1 && self.is_array && self.item_start.is_none() {
                    self.item_start = Some(abs_idx);
                }
                self.depth += 1;
            }
            '}' | ']' => {
                if self.depth == 1
                    && let Some(st) = self.item_start.take()
                    && abs_idx > st
                {
                    spans.push((st, abs_idx));
                }
                self.depth = self.depth.saturating_sub(1);
                if self.depth == 0 && !self.is_array && rel_idx + ch.len_utf8() < trimmed_len {
                    // NDJSON: continue scanning subsequent objects.
                    self.item_start = None;
                }
            }
            ',' if self.depth == 1 => {
                if let Some(st) = self.item_start.take()
                    && abs_idx > st
                {
                    spans.push((st, abs_idx));
                }
            }
            c if self.depth == 1
                && self.is_array
                && !c.is_whitespace()
                && self.item_start.is_none() =>
            {
                self.item_start = Some(abs_idx);
            }
            _ => {}
        }
    }
}

fn segment_json(text: &str) -> Vec<(usize, usize)> {
    let trimmed = text.trim_start();
    let lead_ws = text.len() - trimmed.len();
    if !(trimmed.starts_with('[') || trimmed.starts_with('{')) {
        return segment_plain(text);
    }

    let mut spans = Vec::new();
    let mut state = JsonScanState {
        depth: 0,
        in_string: false,
        escaped: false,
        item_start: None,
        is_array: trimmed.starts_with('['),
    };
    for (rel_idx, ch) in trimmed.char_indices() {
        state.step(lead_ws + rel_idx, rel_idx, trimmed.len(), ch, &mut spans);
    }
    if spans.is_empty() {
        return segment_plain(text);
    }
    spans
}

fn segment_code(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut seg_start = 0usize;
    let mut offset = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let trimmed = raw_line.trim_start();
        let is_decl = trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("async fn ")
            || trimmed.starts_with("struct ")
            || trimmed.starts_with("pub struct ")
            || trimmed.starts_with("enum ")
            || trimmed.starts_with("impl ")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("class ")
            || trimmed.starts_with("func ")
            || trimmed.starts_with("export ")
            || trimmed.starts_with("function ");

        if is_decl && offset > seg_start {
            spans.push((seg_start, offset));
            seg_start = offset;
        } else if trimmed.is_empty() && offset > seg_start {
            spans.push((seg_start, offset));
            seg_start = offset + raw_line.len();
        }
        offset += raw_line.len();
    }
    if seg_start < text.len() {
        spans.push((seg_start, text.len()));
    }
    spans
}

fn segment_plain(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut seg_start = 0usize;
    let mut offset = 0usize;

    for raw_line in text.split_inclusive('\n') {
        if raw_line.trim().is_empty() {
            if offset > seg_start {
                spans.push((seg_start, offset));
            }
            seg_start = offset + raw_line.len();
        }
        offset += raw_line.len();
    }
    if seg_start < text.len() {
        spans.push((seg_start, text.len()));
    }
    if spans.len() <= 1 && text.contains('\n') {
        spans.clear();
        let mut off = 0usize;
        for raw_line in text.split_inclusive('\n') {
            let end = off + raw_line.len();
            if !raw_line.trim().is_empty() {
                spans.push((off, end));
            }
            off = end;
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::ContentFormat;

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
}
