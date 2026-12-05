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
