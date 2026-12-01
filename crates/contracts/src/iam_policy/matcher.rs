//! Pre-compiled zero-allocation `*`/`?` glob matcher for IAM actions and resource ARNs.

/// Pre-compiled zero-allocation `*`/`?` glob matcher.
#[derive(Clone, Debug)]
pub enum GlobMatcher {
    Any,
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    PrefixSuffix {
        prefix: String,
        suffix: String,
    },
    Segments {
        leading_star: bool,
        trailing_star: bool,
        segments: Vec<Segment>,
    },
}

#[derive(Clone, Debug)]
pub enum Segment {
    Literal(String),
    Pattern { tokens: Vec<Token>, char_len: usize },
}

#[derive(Clone, Debug)]
pub enum Token {
    Literal(String),
    AnyChar(usize),
}

impl GlobMatcher {
    /// Compile a `*`/`?` glob pattern once for repeated zero-allocation matching.
    pub fn compile(pattern: &str) -> Self {
        if !pattern.contains(['*', '?']) {
            return Self::Exact(pattern.to_owned());
        }
        let leading_star = pattern.starts_with('*');
        let trailing_star = pattern.ends_with('*');
        if !pattern.contains('?') {
            let mut parts = pattern.split('*').filter(|part| !part.is_empty());
            match (parts.next(), parts.next(), parts.next()) {
                (None, _, _) => return Self::Any,
                (Some(part), None, _) => {
                    return match (leading_star, trailing_star) {
                        (true, true) => Self::Contains(part.to_owned()),
                        (false, true) => Self::Prefix(part.to_owned()),
                        (true, false) => Self::Suffix(part.to_owned()),
                        (false, false) => Self::Exact(part.to_owned()),
                    };
                }
                (Some(prefix), Some(suffix), None) if !leading_star && !trailing_star => {
                    return Self::PrefixSuffix {
                        prefix: prefix.to_owned(),
                        suffix: suffix.to_owned(),
                    };
                }
                _ => {}
            }
        }
        let segments: Vec<Segment> = pattern
            .split('*')
            .filter(|segment| !segment.is_empty())
            .map(Segment::compile)
            .collect();
        if segments.is_empty() {
            return Self::Any;
        }
        Self::Segments {
            leading_star,
            trailing_star,
            segments,
        }
    }

    /// Match `text` against this compiled glob pattern without allocating.
    pub fn matches<const IGNORE_ASCII_CASE: bool>(&self, text: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(literal) => equals::<IGNORE_ASCII_CASE>(text, literal),
            Self::Prefix(prefix) => strip_prefix::<IGNORE_ASCII_CASE>(text, prefix).is_some(),
            Self::Suffix(suffix) => strip_suffix::<IGNORE_ASCII_CASE>(text, suffix).is_some(),
            Self::Contains(needle) => find_literal::<IGNORE_ASCII_CASE>(text, needle).is_some(),
            Self::PrefixSuffix { prefix, suffix } => {
                text.len() >= prefix.len() + suffix.len()
                    && strip_prefix::<IGNORE_ASCII_CASE>(text, prefix).is_some()
                    && strip_suffix::<IGNORE_ASCII_CASE>(text, suffix).is_some()
            }
            Self::Segments {
                leading_star,
                trailing_star,
                segments,
            } => {
                let mut slice = text;
                let mut start = 0;
                let mut end = segments.len();

                if !leading_star {
                    let Some(rest) = segments[0].match_prefix::<IGNORE_ASCII_CASE>(slice) else {
                        return false;
                    };
                    slice = rest;
                    start = 1;
                }

                if !trailing_star {
                    if start == end {
                        return slice.is_empty();
                    }
                    let Some(rest) = segments[end - 1].match_suffix::<IGNORE_ASCII_CASE>(slice)
                    else {
                        return false;
                    };
                    slice = rest;
                    end -= 1;
                }

                for segment in &segments[start..end] {
                    let Some(rest) = segment.find_and_advance::<IGNORE_ASCII_CASE>(slice) else {
                        return false;
                    };
                    slice = rest;
                }
                true
            }
        }
    }

    pub(super) fn covers_s3_bucket_objects(&self, bucket: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Prefix(prefix) => {
                prefix == "arn:aws:s3:::"
                    || prefix
                        .strip_prefix("arn:aws:s3:::")
                        .and_then(|tail| tail.strip_prefix(bucket))
                        == Some("/")
            }
            _ => false,
        }
    }
}

impl Segment {
    fn compile(raw: &str) -> Self {
        if !raw.contains('?') {
            return Self::Literal(raw.to_owned());
        }
        let mut tokens = Vec::new();
        let mut char_len = 0;
        let mut rest = raw;
        while !rest.is_empty() {
            if rest.starts_with('?') {
                let count = rest.bytes().take_while(|&b| b == b'?').count();
                tokens.push(Token::AnyChar(count));
                char_len += count;
                rest = &rest[count..];
            } else {
                let next_q = rest.find('?').unwrap_or(rest.len());
                let literal = &rest[..next_q];
                char_len += literal.chars().count();
                tokens.push(Token::Literal(literal.to_owned()));
                rest = &rest[next_q..];
            }
        }
        Self::Pattern { tokens, char_len }
    }

    fn match_prefix<'a, const IGNORE_ASCII_CASE: bool>(
        &self,
        mut text: &'a str,
    ) -> Option<&'a str> {
        match self {
            Self::Literal(literal) => strip_prefix::<IGNORE_ASCII_CASE>(text, literal),
            Self::Pattern { tokens, .. } => {
                for token in tokens {
                    match token {
                        Token::Literal(literal) => {
                            text = strip_prefix::<IGNORE_ASCII_CASE>(text, literal)?;
                        }
                        Token::AnyChar(count) => {
                            let mut chars = text.chars();
                            for _ in 0..*count {
                                chars.next()?;
                            }
                            text = chars.as_str();
                        }
                    }
                }
                Some(text)
            }
        }
    }

    fn match_suffix<'a, const IGNORE_ASCII_CASE: bool>(&self, text: &'a str) -> Option<&'a str> {
        match self {
            Self::Literal(literal) => strip_suffix::<IGNORE_ASCII_CASE>(text, literal),
            Self::Pattern { char_len, .. } => {
                let target = char_len.checked_sub(1)?;
                let (start, _) = text.char_indices().rev().nth(target)?;
                let rest = self.match_prefix::<IGNORE_ASCII_CASE>(&text[start..])?;
                debug_assert!(rest.is_empty());
                Some(&text[..start])
            }
        }
    }

    fn find_and_advance<'a, const IGNORE_ASCII_CASE: bool>(
        &self,
        text: &'a str,
    ) -> Option<&'a str> {
        match self {
            Self::Literal(literal) => {
                let pos = find_literal::<IGNORE_ASCII_CASE>(text, literal)?;
                Some(&text[pos + literal.len()..])
            }
            Self::Pattern { tokens, .. } => {
                if let Some(Token::Literal(first)) = tokens.first() {
                    let mut cursor = 0;
                    while let Some(rel) = find_literal::<IGNORE_ASCII_CASE>(&text[cursor..], first)
                    {
                        let pos = cursor + rel;
                        if let Some(rest) = self.match_prefix::<IGNORE_ASCII_CASE>(&text[pos..]) {
                            return Some(rest);
                        }
                        let ch = text[pos..].chars().next()?;
                        cursor = pos + ch.len_utf8();
                    }
                    None
                } else {
                    for (pos, _) in text.char_indices() {
                        if let Some(rest) = self.match_prefix::<IGNORE_ASCII_CASE>(&text[pos..]) {
                            return Some(rest);
                        }
                    }
                    None
                }
            }
        }
    }
}

#[inline]
fn equals<const IGNORE_ASCII_CASE: bool>(text: &str, literal: &str) -> bool {
    if IGNORE_ASCII_CASE {
        text.eq_ignore_ascii_case(literal)
    } else {
        text == literal
    }
}

#[inline]
fn strip_prefix<'a, const IGNORE_ASCII_CASE: bool>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if IGNORE_ASCII_CASE {
        (text.len() >= prefix.len()
            && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()))
        .then(|| &text[prefix.len()..])
    } else {
        text.strip_prefix(prefix)
    }
}

#[inline]
fn strip_suffix<'a, const IGNORE_ASCII_CASE: bool>(text: &'a str, suffix: &str) -> Option<&'a str> {
    if IGNORE_ASCII_CASE {
        let start = text.len().checked_sub(suffix.len())?;
        text.as_bytes()[start..]
            .eq_ignore_ascii_case(suffix.as_bytes())
            .then(|| &text[..start])
    } else {
        text.strip_suffix(suffix)
    }
}

#[inline]
pub(super) fn find_literal<const IGNORE_ASCII_CASE: bool>(
    text: &str,
    needle: &str,
) -> Option<usize> {
    if IGNORE_ASCII_CASE {
        let n = needle.as_bytes();
        if n.is_empty() {
            return Some(0);
        }
        let h = text.as_bytes();
        h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
    } else {
        text.find(needle)
    }
}
