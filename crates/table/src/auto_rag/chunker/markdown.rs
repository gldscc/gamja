#![forbid(unsafe_code)]
//! Format-specific logical segmentation (Markdown, JSON, code, and plain text).

use super::ContentFormat;

pub(super) fn segment_text(text: &str, format: ContentFormat) -> Vec<(usize, usize)> {
    match format {
        ContentFormat::Markdown => segment_markdown(text),
        ContentFormat::Json => segment_json(text),
        ContentFormat::Code => segment_code(text),
        ContentFormat::PlainText => segment_plain(text),
    }
}

const MAX_FENCE_INDENT_COLS: usize = 3;

/// Strip up to three CommonMark leading indentation columns (`' '` = 1, `'\t'` = tab stop 4).
/// Returns `None` when the line is indented four or more columns (an indented code line),
/// which can neither open nor close a fenced code block.
fn strip_fence_indent(line: &str) -> Option<&str> {
    let mut cols = 0usize;
    for (idx, byte) in line.bytes().enumerate() {
        match byte {
            b' ' => cols += 1,
            b'\t' => cols += 4 - (cols % 4),
            _ => return Some(&line[idx..]),
        }
        if cols > MAX_FENCE_INDENT_COLS {
            return None;
        }
    }
    Some("")
}

fn parse_fence_run(line: &str) -> Option<(u8, usize, &str)> {
    let rest = strip_fence_indent(line)?;
    let first = *rest.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let len = rest.bytes().take_while(|&b| b == first).count();
    if len < 3 {
        return None;
    }
    Some((first, len, &rest[len..]))
}

fn update_fence_state(active_fence: &mut Option<(u8, usize)>, line: &str) {
    let Some((marker, len, rest)) = parse_fence_run(line) else {
        return;
    };
    match *active_fence {
        None => {
            if marker == b'~' || !rest.as_bytes().contains(&b'`') {
                *active_fence = Some((marker, len));
            }
        }
        Some((open_marker, open_len)) => {
            if marker == open_marker
                && len >= open_len
                && rest.bytes().all(|b| b == b' ' || b == b'\t')
            {
                *active_fence = None;
            }
        }
    }
}

fn segment_markdown(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut seg_start = 0usize;
    let mut offset = 0usize;
    let mut active_fence: Option<(u8, usize)> = None;

    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        let in_fence = active_fence.is_some();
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
        update_fence_state(&mut active_fence, line);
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
    use super::segment_markdown;
    use crate::auto_rag::chunker::{ContentFormat, chunk_text};

    #[test]
    fn longer_backtick_fence_keeps_nested_shorter_fences_and_headings_together() {
        let doc = concat!(
            "# Intro\n\n",
            "````markdown\n",
            "```rust\n",
            "# Not a heading\n\n",
            "fn main() {}\n",
            "```\n",
            "~~~\n",
            "## Also not a heading\n",
            "~~~\n",
            "````\n\n",
            "# After\n",
            "Body text.\n",
        );

        let spans = segment_markdown(doc);
        let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

        assert_eq!(
            slices,
            vec![
                "# Intro\n",
                concat!(
                    "````markdown\n",
                    "```rust\n",
                    "# Not a heading\n\n",
                    "fn main() {}\n",
                    "```\n",
                    "~~~\n",
                    "## Also not a heading\n",
                    "~~~\n",
                    "````\n",
                ),
                "# After\nBody text.\n",
            ]
        );
    }

    #[test]
    fn mixed_delimiter_and_shorter_tilde_fences_do_not_close_enclosing_fence() {
        let doc = concat!(
            "~~~~md\n",
            "````\n",
            "# Inside tilde fence\n\n",
            "~~~\n",
            "still inside\n",
            "~~~~~\n\n",
            "# Outside\n",
        );

        let spans = segment_markdown(doc);
        let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

        assert_eq!(
            slices,
            vec![
                concat!(
                    "~~~~md\n",
                    "````\n",
                    "# Inside tilde fence\n\n",
                    "~~~\n",
                    "still inside\n",
                    "~~~~~\n",
                ),
                "# Outside\n",
            ]
        );
    }

    #[test]
    fn closing_fence_requires_empty_trailing_info_and_inline_backticks_do_not_open() {
        let doc = concat!(
            "```inline```\n",
            "# Real Heading\n",
            "````markdown\n",
            "````rust\n",
            "# Still inside fence\n",
            "````   \r\n",
            "# After Heading\n",
        );

        let spans = segment_markdown(doc);
        let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

        assert_eq!(
            slices,
            vec![
                "```inline```\n",
                concat!(
                    "# Real Heading\n",
                    "````markdown\n",
                    "````rust\n",
                    "# Still inside fence\n",
                    "````   \r\n",
                ),
                "# After Heading\n",
            ]
        );
    }

    #[test]
    fn nested_fences_preserve_utf8_boundaries_and_chunk_spans() {
        let doc = concat!(
            "# 한글 제목 🚀\n\n",
            "````markdown\n",
            "```python\n",
            "# 주석 제목 — 분할 금지\n\n",
            "print(\"안녕하세요 🎉\")\n",
            "```\n",
            "~~~\n",
            "끝\n",
            "````\n\n",
            "# 다음 섹션\n",
            "본문입니다.\n",
        );

        let spans = segment_markdown(doc);
        assert_eq!(spans.len(), 3);
        for &(start, end) in &spans {
            assert!(doc.is_char_boundary(start));
            assert!(doc.is_char_boundary(end));
            assert!(start < end);
        }
        assert!(doc[spans[1].0..spans[1].1].contains("# 주석 제목 — 분할 금지"));
        assert!(doc[spans[1].0..spans[1].1].contains("print(\"안녕하세요 🎉\")"));

        let chunks = chunk_text(doc, ContentFormat::Markdown, 256, 0);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].byte_start, 0);
        assert_eq!(chunks[0].byte_end, doc.len());
        assert_eq!(chunks[0].text, doc.trim());
    }

    #[test]
    fn indented_code_fence_literals_do_not_open_fence_and_resume_at_heading() {
        let doc = concat!(
            "# Markdown Guide\n\n",
            "    ```python\n",
            "    ~~~python\n\n",
            "# Next section\n",
            "First paragraph.\n\n",
            "Second paragraph.\n",
        );

        let spans = segment_markdown(doc);
        let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

        assert_eq!(
            slices,
            vec![
                "# Markdown Guide\n",
                "    ```python\n    ~~~python\n",
                "# Next section\nFirst paragraph.\n",
                "Second paragraph.\n",
            ]
        );

        let tab_doc = concat!(
            "# Tab Guide\n\n",
            "\t```python\n",
            " \t~~~python\n\n",
            "# After tab examples\n",
            "Resumed paragraph.\n",
        );

        let tab_spans = segment_markdown(tab_doc);
        let tab_slices: Vec<&str> = tab_spans.iter().map(|&(s, e)| &tab_doc[s..e]).collect();

        assert_eq!(
            tab_slices,
            vec![
                "# Tab Guide\n",
                "\t```python\n \t~~~python\n",
                "# After tab examples\nResumed paragraph.\n",
            ]
        );
    }

    #[test]
    fn indented_closing_fence_requires_fewer_than_four_columns() {
        let doc = concat!(
            "# Intro\n\n",
            "   ```rust\n",
            "   # Not a heading\n\n",
            "    ```\n",
            "\t```\n",
            "   # Still inside fence\n",
            "  ```\n\n",
            "# After\n",
            "Body text.\n",
        );

        let spans = segment_markdown(doc);
        let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

        assert_eq!(
            slices,
            vec![
                "# Intro\n",
                concat!(
                    "   ```rust\n",
                    "   # Not a heading\n\n",
                    "    ```\n",
                    "\t```\n",
                    "   # Still inside fence\n",
                    "  ```\n",
                ),
                "# After\nBody text.\n",
            ]
        );
    }
}
