#![forbid(unsafe_code)]
//! Canonical token-unit iterator, window flushing, and budget-aware overlap retention.

use std::str::CharIndices;
use vector::sparse::is_cjk;

const WORD_CHARS_PER_TOKEN: usize = 4;

/// Single canonical token unit spanning a non-empty UTF-8 byte range in the source text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TokenUnit {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) tokens: usize,
}

/// Canonical token-unit iterator governing both token estimation and chunk splitting.
///
/// Every yielded [`TokenUnit`] carries `tokens == 1` and covers:
/// - one CJK character,
/// - up to 4 contiguous non-CJK alphanumeric/underscore characters, or
/// - one punctuation/symbol/emoji character.
///
/// Whitespace delimits word runs and yields no token units.
pub(super) struct TokenUnits<'a> {
    chars: CharIndices<'a>,
    base_offset: usize,
    pending: Option<(usize, char)>,
}

impl<'a> TokenUnits<'a> {
    pub(super) fn new(text: &'a str, base_offset: usize) -> Self {
        Self {
            chars: text.char_indices(),
            base_offset,
            pending: None,
        }
    }
}

#[inline]
fn is_word_char(ch: char) -> bool {
    !is_cjk(ch) && (ch.is_alphanumeric() || ch == '_')
}

impl Iterator for TokenUnits<'_> {
    type Item = TokenUnit;

    fn next(&mut self) -> Option<Self::Item> {
        let (rel_idx, ch) = loop {
            let next = self.pending.take().or_else(|| self.chars.next())?;
            if !next.1.is_whitespace() {
                break next;
            }
        };

        let start = self.base_offset + rel_idx;
        let mut end = start + ch.len_utf8();

        if is_word_char(ch) {
            let mut word_chars = 1usize;
            while word_chars < WORD_CHARS_PER_TOKEN {
                match self.chars.next() {
                    Some((next_rel, next_ch)) if is_word_char(next_ch) => {
                        end = self.base_offset + next_rel + next_ch.len_utf8();
                        word_chars += 1;
                    }
                    Some(other) => {
                        self.pending = Some(other);
                        break;
                    }
                    None => break,
                }
            }
        }

        Some(TokenUnit {
            start,
            end,
            tokens: 1,
        })
    }
}

pub(super) fn token_units(text: &str, base_offset: usize) -> TokenUnits<'_> {
    TokenUnits::new(text, base_offset)
}

pub(super) fn flush_unit_window(
    text: &str,
    units: &[TokenUnit],
    out: &mut Vec<(usize, usize, String)>,
) {
    let (Some(first), Some(last)) = (units.first(), units.last()) else {
        return;
    };
    let window = &text[first.start..last.end];
    let left_trimmed = window.trim_start();
    let slice = left_trimmed.trim_end();
    if slice.is_empty() {
        return;
    }
    let byte_start = first.start + (window.len() - left_trimmed.len());
    let byte_end = byte_start + slice.len();
    if let Some(prev) = out.last()
        && prev.0 == byte_start
        && prev.1 == byte_end
    {
        return;
    }
    out.push((byte_start, byte_end, slice.to_owned()));
}

/// Retain trailing units from a flushed window in place without exceeding either `overlap`
/// or `max_retained_tokens` (the remaining budget after incoming units and any gap).
///
/// Returns the total token count of the retained units.
pub(super) fn retain_overlap_units(
    units: &mut Vec<TokenUnit>,
    overlap: usize,
    max_retained_tokens: usize,
) -> usize {
    let budget = overlap.min(max_retained_tokens);
    if budget == 0 || units.is_empty() {
        units.clear();
        return 0;
    }
    let mut kept_tokens = 0usize;
    let mut keep_from = units.len();
    for idx in (0..units.len()).rev() {
        let t = units[idx].tokens;
        if kept_tokens.saturating_add(t) > budget {
            break;
        }
        kept_tokens = kept_tokens.saturating_add(t);
        keep_from = idx;
        if kept_tokens >= budget {
            break;
        }
    }
    units.drain(..keep_from);
    kept_tokens
}
