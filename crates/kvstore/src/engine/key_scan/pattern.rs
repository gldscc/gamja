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
    fn parse<'a>(mut rest: &'a [u8], failed: &mut FailedPaths<'a>) -> Option<(Self, &'a [u8])> {
        #[cfg(test)]
        PARSES.update(|n| n + 1);
        let negate = rest.starts_with(b"^");
        rest = &rest[usize::from(negate)..];
        #[cfg(test)]
        VISITS.update(|n| n + usize::from(negate));
        failed.advance_to(rest);
        let mut probe = *failed;
        let mut mask = Self::default();
        while !rest.is_empty() {
            probe.advance_to(rest);
            if probe.starts_here() {
                break;
            }
            if let [b']', tail @ ..] = rest {
                #[cfg(test)]
                VISITS.update(|n| n + 1);
                if negate {
                    for word in &mut mask.0 {
                        *word = !*word;
                    }
                }
                return Some((mask, tail));
            }
            let (range, tail) = Self::item(rest);
            for byte in range {
                mask.insert(byte);
            }
            rest = tail;
        }
        failed.offsets |= 1;
        None
    }

    // A nonempty class item consumes at most four bytes (escaped start, '-', end).
    fn item(rest: &[u8]) -> (std::ops::RangeInclusive<u8>, &[u8]) {
        let bytes = match rest {
            [b'\\', _, ..] => &rest[1..],
            _ => rest,
        };
        let item = match bytes {
            [start, b'-', end, tail @ ..] if *end != b']' => (*start..=*end, tail),
            _ => (bytes[0]..=bytes[0], &bytes[1..]),
        };
        #[cfg(test)]
        VISITS.update(|n| n + rest.len() - item.1.len());
        item
    }
}

// Bit i marks a known failing class body at rest[i..]. Each failed path
// advances deterministically by one item, so only four offsets can be live.
// A speculative parse stops on joining any failed path. Thus failed probes
// visit disjoint item starts, and successful probes consume disjoint spans.
#[derive(Clone, Copy, Default)]
struct FailedPaths<'a> {
    rest: &'a [u8],
    offsets: u8,
}

impl<'a> FailedPaths<'a> {
    fn starts_here(&self) -> bool {
        self.offsets & 1 != 0
    }

    fn advance_to(&mut self, target: &'a [u8]) {
        if self.offsets == 0 {
            self.rest = target;
            return;
        }
        while self.rest.len() > target.len() {
            if self.starts_here() {
                let (_, tail) = Class::item(self.rest);
                self.offsets |= 1 << (self.rest.len() - tail.len());
            }
            self.offsets >>= 1;
            self.rest = &self.rest[1..];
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
        let mut failed = FailedPaths::default();
        while let Some((&byte, tail)) = rest.split_first() {
            #[cfg(test)]
            VISITS.update(|n| n + 1);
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
                    #[cfg(test)]
                    VISITS.update(|n| n + 1);
                    let literal = rest[0];
                    rest = &rest[1..];
                    Token::Literal(literal)
                }
                b'[' => {
                    if let Some((mask, tail)) = Class::parse(rest, &mut failed) {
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
    static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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
    fn failed_classes_share_the_escaped_suffix() {
        for openers in [1, 32, MAX_KEY_BYTES] {
            let mut source = vec![b'['; openers];
            source.extend(std::iter::repeat_n(b'a', 65536));
            source.extend_from_slice(br"\]");
            VISITS.set(0);
            let pattern = ScanPattern::compile(&source);
            assert!(pattern.classes.is_empty());
            assert!(VISITS.get() <= 3 * source.len(), "{}", VISITS.get());
        }

        assert!(ScanPattern::compile(br"[[\]").matches(b"[[]"));
        // The outer range consumes A, but the inner range consumes the
        // backslash instead, making the closing bracket a terminator.
        assert!(ScanPattern::compile(br"[[-A-\]").matches(b"[B"));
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
