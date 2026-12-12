//! Redis SCAN patterns operate on arbitrary bytes, including non-UTF-8 keys.

use super::schema::MAX_KEY_BYTES;

enum Token {
    Star,
    Any,
    Literal(u8),
    Class(usize),
}

#[derive(Default)]
struct Class([u64; 4]);

impl Class {
    fn insert(&mut self, byte: u8) {
        self.0[usize::from(byte / 64)] |= 1 << (byte % 64);
    }

    fn contains(&self, byte: u8) -> bool {
        #[cfg(test)]
        PROBES.update(|n| n + 1);
        self.0[usize::from(byte / 64)] & (1 << (byte % 64)) != 0
    }

    // Consume the closing bracket only on success. An unmatched '[' is literal.
    fn parse(mut rest: &[u8]) -> Option<(Self, &[u8])> {
        #[cfg(test)]
        PARSES.update(|n| n + 1);
        let negate = rest.starts_with(b"^");
        rest = &rest[usize::from(negate)..];
        let mut mask = Self::default();
        loop {
            match rest {
                [] => return None,
                [b']', tail @ ..] => {
                    if negate {
                        for word in &mut mask.0 {
                            *word = !*word;
                        }
                    }
                    return Some((mask, tail));
                }
                [b'\\', _, ..] => rest = &rest[1..],
                _ => {}
            }
            if let [start, b'-', end, tail @ ..] = rest
                && *end != b']'
            {
                for byte in *start..=*end {
                    mask.insert(byte);
                }
                rest = tail;
            } else {
                mask.insert(rest[0]);
                rest = &rest[1..];
            }
        }
    }
}

#[derive(Default)]
pub(super) struct ScanPattern {
    tokens: Vec<Token>,
    classes: Vec<Class>,
    min_len: usize,
}

impl ScanPattern {
    pub(super) fn compile(mut rest: &[u8]) -> Self {
        let mut pattern = Self::default();
        let mut last_bracket = None;
        while let Some((&byte, tail)) = rest.split_first() {
            rest = tail;
            if byte == b'*' {
                if !matches!(pattern.tokens.last(), Some(Token::Star)) {
                    pattern.tokens.push(Token::Star);
                }
                continue;
            }
            // Each non-star consumes one key byte. Even with interleaved stars,
            // no legal key can require more than 2 * MAX_KEY_BYTES + 1 tokens.
            pattern.min_len += 1;
            if pattern.min_len > MAX_KEY_BYTES {
                break;
            }
            let token = match byte {
                b'?' => Token::Any,
                b'\\' if !rest.is_empty() => {
                    let literal = rest[0];
                    rest = &rest[1..];
                    Token::Literal(literal)
                }
                b'[' if rest.len()
                    > *last_bracket.get_or_insert_with(|| {
                        // Skip all unmatched openers beyond the last possible terminator.
                        rest.iter()
                            .rev()
                            .position(|&b| b == b']')
                            .unwrap_or(rest.len())
                    }) =>
                {
                    if let Some((mask, tail)) = Class::parse(rest) {
                        rest = tail;
                        pattern.classes.push(mask);
                        Token::Class(pattern.classes.len() - 1)
                    } else {
                        Token::Literal(byte)
                    }
                }
                _ => Token::Literal(byte),
            };
            pattern.tokens.push(token);
        }
        pattern
    }

    pub(super) fn matches(&self, key: &[u8]) -> bool {
        if key.len() < self.min_len || key.len() > MAX_KEY_BYTES {
            return false;
        }
        let (mut p, mut t) = (0, 0);
        let mut star = None;
        while t < key.len() {
            let matched = match self.tokens.get(p) {
                Some(Token::Star) => {
                    p += 1;
                    if p == self.tokens.len() {
                        return true;
                    }
                    star = Some((p, t));
                    continue;
                }
                Some(Token::Any) => true,
                Some(Token::Literal(byte)) => *byte == key[t],
                Some(Token::Class(index)) => self.classes[*index].contains(key[t]),
                None => false,
            };
            if matched {
                p += 1;
                t += 1;
            } else if let Some((resume, offset)) = star {
                p = resume;
                t = offset + 1;
                star = Some((p, t));
            } else {
                return false;
            }
        }
        matches!(&self.tokens[p..], [] | [Token::Star])
    }
}

#[cfg(test)]
thread_local! {
    static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_work_per_page_is_independent_of_class_length() {
        let keys = [[0xff; MAX_KEY_BYTES]; 32];
        for len in [1, 256, 65536] {
            let mut source = b"*[".to_vec();
            source.extend(std::iter::repeat_n(b'a', len));
            source.push(b']');
            PARSES.set(0);
            let pattern = ScanPattern::compile(&source);
            assert_eq!(pattern.classes.len(), 1);
            PROBES.set(0);
            assert!(keys.iter().all(|key| !pattern.matches(key)));
            assert_eq!(PARSES.get(), 1);
            assert_eq!(PROBES.get(), keys.len() * MAX_KEY_BYTES);
        }
    }

    #[test]
    fn binary_ranges_negation_and_escapes() {
        let pattern = ScanPattern::compile(b"**[\0-\x3f\x80-\xff][^x]\\*\\?\\[\\");
        for byte in 0..=255 {
            let mut key = [byte, 0xff, b'*', b'?', b'[', b'\\'];
            assert_eq!(pattern.matches(&key), !(64..128).contains(&byte));
            key[1] = b'x';
            assert!(!pattern.matches(&key));
        }
        assert!(ScanPattern::compile(br"*[a\]]?").matches(b"ab]\0"));
        assert!(ScanPattern::compile(br"[\a-c]").matches(b"b"));
        assert!(!ScanPattern::compile(b"[z-a]").matches(b"z"));
    }

    #[test]
    fn malformed_classes_and_empty_inputs() {
        assert!(ScanPattern::compile(b"[a*").matches(b"[abc"));
        assert!(!ScanPattern::compile(b"[]").matches(b"]"));
        assert!(ScanPattern::compile(b"[^]").matches(b"\0"));
        assert!(ScanPattern::compile(b"***").matches(b""));
        assert!(ScanPattern::compile(b"").matches(b""));
        assert!(!ScanPattern::compile(b"?").matches(b""));
        assert!(ScanPattern::compile(b"*a*b[0-9]*").matches(b"aabb2"));
    }

    #[test]
    fn compilation_is_bounded_by_legal_key_width() {
        let key = [0; MAX_KEY_BYTES];
        let mut source = b"*?".repeat(MAX_KEY_BYTES);
        source.push(b'*');
        assert!(ScanPattern::compile(&source).matches(&key));
        source.extend(b"[a]".repeat(MAX_KEY_BYTES));
        let pattern = ScanPattern::compile(&source);
        assert!(!pattern.matches(&key));
        assert_eq!(pattern.tokens.len(), 2 * MAX_KEY_BYTES + 1);
        assert!(pattern.classes.is_empty());
    }
}
