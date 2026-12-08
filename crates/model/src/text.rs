//! Char-boundary-safe UTF-8 text truncation primitives.

/// Truncate `s` to at most `max_bytes` UTF-8 bytes without splitting a scalar value.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Truncate `s` to at most `max_bytes` UTF-8 bytes and return an owned [`String`].
pub fn truncate_utf8_owned(s: &str, max_bytes: usize) -> String {
    truncate_utf8(s, max_bytes).to_owned()
}

/// Truncate `s` in place to at most `max_bytes` UTF-8 bytes without splitting a scalar value.
pub fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) {
    let end = truncate_utf8(s, max_bytes).len();
    s.truncate(end);
}

/// Truncate `s` to at most `max_bytes` UTF-8 bytes, appending `suffix` when truncated,
/// and return `(result, was_truncated)`.
pub fn truncate_utf8_with_suffix(s: &str, max_bytes: usize, suffix: &str) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let prefix = truncate_utf8(s, max_bytes);
    let mut out = String::with_capacity(prefix.len() + suffix.len());
    out.push_str(prefix);
    out.push_str(suffix);
    (out, true)
}

/// Iterates over trimmed, non-empty comma-separated values in input order.
pub fn csv_entries(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// Splits a comma-separated string into trimmed, non-empty owned values.
pub fn split_csv(raw: &str) -> Vec<String> {
    csv_entries(raw).map(str::to_owned).collect()
}

/// Append `candidate` to `out` if non-empty and not already present (preserving insertion order).
pub fn push_unique(out: &mut Vec<String>, candidate: &str) {
    if !candidate.is_empty() && !out.iter().any(|existing| existing == candidate) {
        out.push(candidate.to_owned());
    }
}

/// Append `candidate.trim()` to `out` if non-empty and not already present.
pub fn push_unique_trimmed(out: &mut Vec<String>, candidate: &str) {
    push_unique(out, candidate.trim());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_handles_ascii_multibyte_zero_and_exact_boundaries() {
        assert_eq!(truncate_utf8("hello", 10), "hello");
        assert_eq!(truncate_utf8("hello", 5), "hello");
        assert_eq!(truncate_utf8("hello", 3), "hel");
        assert_eq!(truncate_utf8("hello", 0), "");

        // Korean Hangul: each syllable is 3 UTF-8 bytes.
        let ko = "감자스토리지";
        assert_eq!(ko.len(), 18);
        assert_eq!(truncate_utf8(ko, 0), "");
        assert_eq!(truncate_utf8(ko, 1), "");
        assert_eq!(truncate_utf8(ko, 2), "");
        assert_eq!(truncate_utf8(ko, 3), "감");
        assert_eq!(truncate_utf8(ko, 4), "감");
        assert_eq!(truncate_utf8(ko, 5), "감");
        assert_eq!(truncate_utf8(ko, 6), "감자");

        // 4-byte emoji scalar values must never be split mid-codepoint.
        let emoji = "a🚀b🥔c";
        assert_eq!(truncate_utf8(emoji, 1), "a");
        assert_eq!(truncate_utf8(emoji, 2), "a");
        assert_eq!(truncate_utf8(emoji, 4), "a");
        assert_eq!(truncate_utf8(emoji, 5), "a🚀");
        assert_eq!(truncate_utf8(emoji, 6), "a🚀b");
        assert_eq!(truncate_utf8(emoji, 9), "a🚀b");
        assert_eq!(truncate_utf8(emoji, 10), "a🚀b🥔");
    }

    #[test]
    fn owned_in_place_and_suffix_variants_preserve_utf8_boundaries() {
        let mut owned = "감자🚀ok".to_owned();
        assert_eq!(truncate_utf8_owned(&owned, 7), "감자");
        truncate_utf8_in_place(&mut owned, 7);
        assert_eq!(owned, "감자");

        assert_eq!(
            truncate_utf8_with_suffix("abc", 3, "...[truncated]"),
            ("abc".to_owned(), false)
        );
        assert_eq!(
            truncate_utf8_with_suffix("감자🚀", 4, "...[truncated]"),
            ("감...[truncated]".to_owned(), true)
        );
    }

    #[test]
    fn split_csv_trims_and_skips_empty_items() {
        assert!(split_csv(" , , ").is_empty());
        assert_eq!(
            split_csv(" alpha, ,beta,gamma "),
            vec!["alpha", "beta", "gamma"]
        );
    }
}
