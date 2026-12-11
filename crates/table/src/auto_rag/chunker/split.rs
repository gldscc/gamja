#![forbid(unsafe_code)]
//! Token-unit window flushing, overlap retention, and char-boundary sub-splitting.

use vector::sparse::is_cjk;

pub(super) fn flush_unit_window(
    text: &str,
    units: &[(usize, usize, usize)],
    out: &mut Vec<(usize, usize, String)>,
) {
    let (Some(first), Some(last)) = (units.first(), units.last()) else {
        return;
    };
    let window = &text[first.0..last.1];
    let left_trimmed = window.trim_start();
    let slice = left_trimmed.trim_end();
    if slice.is_empty() {
        return;
    }
    let byte_start = first.0 + (window.len() - left_trimmed.len());
    let byte_end = byte_start + slice.len();
    if let Some(prev) = out.last()
        && prev.0 == byte_start
        && prev.1 == byte_end
    {
        return;
    }
    out.push((byte_start, byte_end, slice.to_owned()));
}

pub(super) fn retain_overlap_units(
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

pub(super) fn split_to_token_units(
    text: &str,
    start: usize,
    end: usize,
) -> Vec<(usize, usize, usize)> {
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
