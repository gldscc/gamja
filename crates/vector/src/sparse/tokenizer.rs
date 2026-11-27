//! Pure-Rust Unicode word and CJK 2-gram tokenizer producing deterministic `u32` term IDs.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// Returns `true` if `ch` belongs to Han, Hangul, or Kana Unicode blocks.
#[inline]
pub fn is_cjk(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{309F}' // Hiragana
            | '\u{30A0}'..='\u{30FF}' // Katakana
            | '\u{3130}'..='\u{318F}' // Hangul Compatibility Jamo
            | '\u{31F0}'..='\u{31FF}' // Katakana Phonetic Extensions
            | '\u{3400}'..='\u{4DBF}' // CJK Unified Ideographs Extension A
            | '\u{4E00}'..='\u{9FFF}' // CJK Unified Ideographs
            | '\u{1100}'..='\u{11FF}' // Hangul Jamo
            | '\u{A960}'..='\u{A97F}' // Hangul Jamo Extended-A
            | '\u{AC00}'..='\u{D7AF}' // Hangul Syllables
            | '\u{D7B0}'..='\u{D7FF}' // Hangul Jamo Extended-B
            | '\u{F900}'..='\u{FAFF}' // CJK Compatibility Ideographs
            | '\u{FF65}'..='\u{FF9F}' // Halfwidth Katakana
            | '\u{20000}'..='\u{2A6DF}' // CJK Extension B
            | '\u{2A700}'..='\u{2B73F}' // CJK Extension C
            | '\u{2B740}'..='\u{2B81F}' // CJK Extension D
            | '\u{2B820}'..='\u{2CEAF}' // CJK Extension E
            | '\u{2F800}'..='\u{2FA1F}' // CJK Compatibility Supplement
    )
}

#[inline]
fn normalize_fullwidth(ch: char) -> char {
    match ch {
        '\u{3000}' => ' ',
        '\u{FF01}'..='\u{FF5E}' => char::from_u32((ch as u32) - 0xFEE0).unwrap_or(ch),
        _ => ch,
    }
}

/// Computes a deterministic platform-independent `u32` term ID for a normalized token.
#[inline]
pub fn term_id(token: &str) -> u32 {
    let hash = blake3::hash(token.as_bytes());
    let b = hash.as_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn flush_word(buf: &mut String, out: &mut Vec<String>) {
    if !buf.is_empty() {
        out.push(std::mem::take(buf));
    }
}

fn flush_cjk(cjk_buf: &mut Vec<char>, out: &mut Vec<String>) {
    if cjk_buf.is_empty() {
        return;
    }
    if cjk_buf.len() == 1 {
        let mut s = String::with_capacity(4);
        s.push(cjk_buf[0]);
        out.push(s);
    } else {
        for pair in cjk_buf.windows(2) {
            let mut bigram = String::with_capacity(8);
            bigram.push(pair[0]);
            bigram.push(pair[1]);
            out.push(bigram);
        }
    }
    cjk_buf.clear();
}

/// Extracts normalized lowercase Unicode word tokens and CJK 2-grams (with unigram fallback
/// for single-character CJK spans) in document order.
pub fn tokenize_unicode_cjk_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut word_buf = String::new();
    let mut cjk_buf: Vec<char> = Vec::new();

    for raw_ch in text.chars() {
        let ch = normalize_fullwidth(raw_ch);
        if is_cjk(ch) {
            flush_word(&mut word_buf, &mut tokens);
            cjk_buf.push(ch);
        } else if ch.is_alphanumeric() {
            flush_cjk(&mut cjk_buf, &mut tokens);
            for lc in ch.to_lowercase() {
                word_buf.push(lc);
            }
        } else {
            flush_word(&mut word_buf, &mut tokens);
            flush_cjk(&mut cjk_buf, &mut tokens);
        }
    }
    flush_word(&mut word_buf, &mut tokens);
    flush_cjk(&mut cjk_buf, &mut tokens);
    tokens
}

/// Tokenizes `text` into sorted `(term_id, term_frequency)` pairs suitable for BM25 indexing
/// and querying.
pub fn tokenize_unicode_cjk(text: &str) -> Vec<(u32, u32)> {
    tokenize_for_bm25(text).0
}

/// Tokenizes `text` into `(sorted (term_id, tf) pairs, total_token_count)` for BM25 indexing.
pub fn tokenize_for_bm25(text: &str) -> (Vec<(u32, u32)>, u32) {
    let mut counts: BTreeMap<u32, u32> = BTreeMap::new();
    let mut total_tokens = 0u32;

    let mut word_buf = String::new();
    let mut cjk_buf: Vec<char> = Vec::new();

    let mut emit = |tok: &str| {
        let tid = term_id(tok);
        let entry = counts.entry(tid).or_insert(0);
        *entry = entry.saturating_add(1);
        total_tokens = total_tokens.saturating_add(1);
    };

    let mut scratch = String::with_capacity(8);

    for raw_ch in text.chars() {
        let ch = normalize_fullwidth(raw_ch);
        if is_cjk(ch) {
            if !word_buf.is_empty() {
                emit(&word_buf);
                word_buf.clear();
            }
            cjk_buf.push(ch);
        } else if ch.is_alphanumeric() {
            if !cjk_buf.is_empty() {
                emit_cjk(&mut cjk_buf, &mut scratch, &mut emit);
            }
            for lc in ch.to_lowercase() {
                word_buf.push(lc);
            }
        } else {
            if !word_buf.is_empty() {
                emit(&word_buf);
                word_buf.clear();
            }
            if !cjk_buf.is_empty() {
                emit_cjk(&mut cjk_buf, &mut scratch, &mut emit);
            }
        }
    }
    if !word_buf.is_empty() {
        emit(&word_buf);
    }
    if !cjk_buf.is_empty() {
        emit_cjk(&mut cjk_buf, &mut scratch, &mut emit);
    }

    (counts.into_iter().collect(), total_tokens)
}

fn emit_cjk<F: FnMut(&str)>(cjk_buf: &mut Vec<char>, scratch: &mut String, emit: &mut F) {
    if cjk_buf.len() == 1 {
        scratch.clear();
        scratch.push(cjk_buf[0]);
        emit(scratch);
    } else {
        for pair in cjk_buf.windows(2) {
            scratch.clear();
            scratch.push(pair[0]);
            scratch.push(pair[1]);
            emit(scratch);
        }
    }
    cjk_buf.clear();
}
