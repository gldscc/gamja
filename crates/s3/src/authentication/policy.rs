use serde::Deserialize;

/// Supported identity-policy subset. Conditions, principals and negated fields are rejected.
#[derive(Clone)]
pub struct Policy {
    statements: Vec<CompiledStatement>,
}

#[derive(Clone)]
struct CompiledStatement {
    effect: Effect,
    actions: Vec<GlobMatcher>,
    resources: Vec<GlobMatcher>,
}

#[derive(Clone)]
enum GlobMatcher {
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

#[derive(Clone)]
enum Segment {
    Literal(String),
    Pattern { tokens: Vec<Token>, char_len: usize },
}

#[derive(Clone)]
enum Token {
    Literal(String),
    AnyChar(usize),
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Document {
    version: Option<String>,
    statement: OneOrMore<Statement>,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum OneOrMore<T> {
    One(T),
    Many(Vec<T>),
}
impl<T> OneOrMore<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Statement {
    sid: Option<String>,
    effect: Effect,
    action: OneOrMore<String>,
    resource: OneOrMore<String>,
}
#[derive(Clone, Copy, Deserialize, PartialEq)]
enum Effect {
    Allow,
    Deny,
}

impl Policy {
    pub fn from_json(json: &str) -> model::Result<Self> {
        if json.len() > 64 * 1024 {
            return Err(model::Error::InvalidArgument("S3 policy exceeds 64 KiB"));
        }
        let document: Document = serde_json::from_str(json).map_err(|_| {
            model::Error::InvalidArgument("invalid or unsupported S3 policy fields")
        })?;
        if document
            .version
            .as_deref()
            .is_some_and(|version| version != "2012-10-17")
        {
            return Err(model::Error::InvalidArgument(
                "unsupported S3 policy version",
            ));
        }
        let statements = document.statement.into_vec();
        if statements.is_empty() || statements.len() > 128 {
            return Err(model::Error::InvalidArgument(
                "S3 policy requires 1..=128 statements",
            ));
        }
        let mut compiled = Vec::with_capacity(statements.len());
        for statement in statements {
            if statement.sid.as_ref().is_some_and(|sid| sid.len() > 256) {
                return Err(model::Error::InvalidArgument("S3 policy Sid too long"));
            }
            let mut raw_actions = statement.action.into_vec();
            if raw_actions.is_empty() || raw_actions.len() > 128 {
                return Err(model::Error::InvalidArgument(
                    "invalid S3 policy action count",
                ));
            }
            let mut actions = Vec::with_capacity(raw_actions.len());
            for action in &mut raw_actions {
                action.make_ascii_lowercase();
                if action.len() > 128 || !(action.starts_with("s3:") || action == "*") {
                    return Err(model::Error::InvalidArgument("unsupported policy action"));
                }
                actions.push(GlobMatcher::compile(action));
            }
            let raw_resources = statement.resource.into_vec();
            if raw_resources.is_empty()
                || raw_resources.len() > 128
                || raw_resources.iter().any(|resource| {
                    resource.len() > 4096
                        || !(resource.starts_with("arn:aws:s3:::") || resource == "*")
                })
            {
                return Err(model::Error::InvalidArgument("invalid S3 policy resource"));
            }
            let resources = raw_resources
                .iter()
                .map(|resource| GlobMatcher::compile(resource))
                .collect();
            compiled.push(CompiledStatement {
                effect: statement.effect,
                actions,
                resources,
            });
        }
        Ok(Self {
            statements: compiled,
        })
    }

    pub(crate) fn allows(&self, action: &str, resource: &str) -> bool {
        let mut allowed = false;
        for statement in &self.statements {
            if statement
                .actions
                .iter()
                .any(|matcher| matcher.matches::<true>(action))
                && statement
                    .resources
                    .iter()
                    .any(|matcher| matcher.matches::<false>(resource))
            {
                if statement.effect == Effect::Deny {
                    return false;
                }
                allowed = true;
            }
        }
        allowed
    }
}

impl GlobMatcher {
    fn compile(pattern: &str) -> Self {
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

    fn matches<const IGNORE_ASCII_CASE: bool>(&self, text: &str) -> bool {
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
                let (start, _) = text.char_indices().rev().nth(*char_len - 1)?;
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
fn find_literal<const IGNORE_ASCII_CASE: bool>(text: &str, needle: &str) -> Option<usize> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_glob(pattern: &str, text: &str) -> bool {
        let (mut p, mut t, mut star, mut checkpoint) = (0, 0, None, 0);
        while t < text.len() {
            let pc = pattern[p..].chars().next();
            let tc = text[t..].chars().next().unwrap();
            if pc == Some('?') || pc == Some(tc) {
                p += pc.unwrap().len_utf8();
                t += tc.len_utf8();
            } else if pc == Some('*') {
                star = Some(p);
                p += 1;
                checkpoint = t;
            } else if let Some(position) = star {
                if checkpoint >= text.len() {
                    return false;
                }
                checkpoint += text[checkpoint..].chars().next().unwrap().len_utf8();
                t = checkpoint;
                p = position + 1;
            } else {
                return false;
            }
        }
        while pattern[p..].starts_with('*') {
            p += 1;
        }
        p == pattern.len()
    }

    #[test]
    fn deny_wins_and_unsupported_constructs_are_rejected() {
        let policy=Policy::from_json(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::bucket/*"},{"Effect":"Deny","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::bucket/private/*"}]}"#).unwrap();
        assert!(policy.allows("s3:GetObject", "arn:aws:s3:::bucket/public/file"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::bucket/private/file"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::other/file"));
        assert!(
            Policy::from_json(
                r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{}}}"#
            )
            .is_err()
        );
        assert!(
            Policy::from_json(
                r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Principal":"*"}}"#
            )
            .is_err()
        );
        assert!(GlobMatcher::compile("a/*/?.txt").matches::<false>("a/long/path/감.txt"));
    }

    #[test]
    fn compiled_matcher_matches_reference_glob_across_variants_and_escapes() {
        let patterns = [
            "",
            "*",
            "***",
            "?",
            "??",
            "*?",
            "?*",
            "*?*",
            "literal",
            "prefix*",
            "prefix***",
            "*suffix",
            "***suffix",
            "*contains*",
            "**contains**",
            "pre*suf",
            "ab*bc",
            "a*b*c",
            "*a*b*",
            "a/*/?.txt",
            "a/**/?.txt",
            "?a?b?",
            "*?a*b?*",
            "s3:getobject",
            "s3:*object",
            "s3:get*",
            "s3:*get*object*",
            "s3:?et*obj??t",
            // Escape/regex-metacharacter literals must match literally, not as escapes or regex.
            r"arn:aws:s3:::bucket/dir\file",
            r"arn:aws:s3:::bucket/\*\?",
            r"arn:aws:s3:::bucket/[a-z]+(1).{2}$^*",
            "arn:aws:s3:::bucket/감*다/?/힣",
            "arn:aws:s3:::bucket/aa?b",
            "arn:aws:s3:::bucket/*aa?b*",
        ];
        let texts = [
            "",
            "a",
            "ab",
            "abc",
            "abbc",
            "axxxb",
            "axbxc",
            "literal",
            "Literal",
            "prefix",
            "prefix123",
            "123suffix",
            "suffix",
            "xxcontainsyy",
            "contains",
            "pre_mid_suf",
            "presuf",
            "a/long/path/감.txt",
            "a//감.txt",
            "a/감.txt",
            "a/long/path/ab.txt",
            "감",
            "감나",
            "s3:GetObject",
            "S3:GETOBJECT",
            "s3:PutObject",
            "s3:ListBucket",
            "s3:GetObjectAcl",
            "s3:xet123objABt",
            r"arn:aws:s3:::bucket/dir\file",
            r"arn:aws:s3:::bucket/dirfile",
            r"arn:aws:s3:::bucket/\*\?",
            r"arn:aws:s3:::bucket/\anything\?",
            r"arn:aws:s3:::bucket/[a-z]+(1).{2}$^tail",
            r"arn:aws:s3:::bucket/a",
            "arn:aws:s3:::bucket/감나다/x/힣",
            "arn:aws:s3:::bucket/감다/x/힣",
            "arn:aws:s3:::bucket/감다//힣",
            "arn:aws:s3:::bucket/aaaab",
            "arn:aws:s3:::bucket/zzaaaabzz",
        ];

        for pattern in patterns {
            let matcher = GlobMatcher::compile(pattern);
            let lower_pattern = pattern.to_ascii_lowercase();
            for text in texts {
                assert_eq!(
                    matcher.matches::<false>(text),
                    reference_glob(pattern, text),
                    "case-sensitive mismatch for pattern={pattern:?} text={text:?}"
                );
                assert_eq!(
                    matcher.matches::<true>(text),
                    reference_glob(&lower_pattern, &text.to_ascii_lowercase()),
                    "case-insensitive mismatch for pattern={pattern:?} text={text:?}"
                );
            }
        }
    }

    #[test]
    fn policy_evaluation_semantics_precedence_and_bounds() {
        // Explicit Deny overrides Allow regardless of statement order.
        let deny_first = Policy::from_json(
            r#"{
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "DenyPrivate", "Effect": "Deny", "Action": ["s3:Get*"], "Resource": "arn:aws:s3:::b/priv/*"},
                    {"Sid": "AllowAll", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}
                ]
            }"#,
        )
        .unwrap();
        assert!(deny_first.allows("S3:GetObject", "arn:aws:s3:::b/pub/k"));
        assert!(!deny_first.allows("S3:GetObject", "arn:aws:s3:::b/priv/k"));
        assert!(deny_first.allows("s3:PutObject", "arn:aws:s3:::b/priv/k"));

        // Default deny when no statement matches.
        assert!(!deny_first.allows("iam:PassRole", "arn:aws:s3:::b/pub/k"));

        // Literal escape characters and UTF-8 `?` matching.
        let escape_policy = Policy::from_json(
            r#"{
                "Statement": {
                    "Effect": "Allow",
                    "Action": ["s3:?etObject", "s3:List*"],
                    "Resource": [
                        "arn:aws:s3:::b/dir\\file",
                        "arn:aws:s3:::b/[literal]/?/end",
                        "arn:aws:s3:::b/multi/*/?.bin"
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(escape_policy.allows("s3:GetObject", r"arn:aws:s3:::b/dir\file"));
        assert!(!escape_policy.allows("s3:GetObject", "arn:aws:s3:::b/dirfile"));
        assert!(escape_policy.allows("s3:listbucket", "arn:aws:s3:::b/[literal]/감/end"));
        assert!(!escape_policy.allows("s3:ListBucket", "arn:aws:s3:::b/[literal]/ab/end"));
        assert!(escape_policy.allows("s3:GetObject", "arn:aws:s3:::b/multi/x/y/힣.bin"));
        assert!(!escape_policy.allows("s3:GetObject", "arn:aws:s3:::b/multi/x/y/ab.bin"));

        // Bounds checks remain intact.
        let too_many_statements = format!(
            r#"{{"Statement":[{}]}}"#,
            vec![r#"{"Effect":"Allow","Action":"*","Resource":"*"}"#; 129].join(",")
        );
        assert!(Policy::from_json(&too_many_statements).is_err());

        let max_statements = format!(
            r#"{{"Statement":[{}]}}"#,
            vec![
                r#"{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}"#;
                128
            ]
            .join(",")
        );
        let max_policy = Policy::from_json(&max_statements).unwrap();
        assert!(max_policy.allows("s3:GetObject", "arn:aws:s3:::b/k"));
    }

    #[test]
    fn compiled_matcher_hot_path_sanity() {
        let policy = Policy::from_json(
            r#"{
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": ["arn:aws:s3:::bucket/public/*", "arn:aws:s3:::bucket/*/?.txt"]},
                    {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/public/secret/*"}
                ]
            }"#,
        )
        .unwrap();
        for _ in 0..10_000 {
            assert!(policy.allows("s3:GetObject", "arn:aws:s3:::bucket/public/readme.md"));
            assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::bucket/public/secret/key"));
            assert!(policy.allows("s3:ListBucket", "arn:aws:s3:::bucket/a/b/1.txt"));
        }
    }

    #[test]
    fn zero_alloc_case_insensitive_glob_mixed_case_and_unicode() {
        let mixed_patterns = [
            "S3:GetObject",
            "S3:Get*Object",
            "S3:?et*Obj??t",
            "*GET*",
            "S3:*",
            "S3:???*",
            "arn:aws:s3:::Bucket/감*다/?/É",
        ];
        let inputs = [
            "s3:getobject",
            "S3:GETOBJECT",
            "s3:GetObject",
            "s3:GetMultipartObject",
            "s3:xet123objABt",
            "arn:aws:s3:::bucket/감나다/힣/É",
            "arn:aws:s3:::Bucket/감나다/힣/É",
            "arn:aws:s3:::Bucket/감나다/힣/é",
            "arn:aws:s3:::Bucket/감나다/ab/É",
        ];

        for pattern in mixed_patterns {
            let matcher = GlobMatcher::compile(pattern);
            let lower_pattern = pattern.to_ascii_lowercase();
            for text in inputs {
                assert_eq!(
                    matcher.matches::<true>(text),
                    reference_glob(&lower_pattern, &text.to_ascii_lowercase()),
                    "case-insensitive mismatch for pattern={pattern:?} text={text:?}"
                );
                assert_eq!(
                    matcher.matches::<false>(text),
                    reference_glob(pattern, text),
                    "case-sensitive mismatch for pattern={pattern:?} text={text:?}"
                );
            }
        }

        // Empty needle guard in find_literal must not panic.
        assert_eq!(find_literal::<true>("abc", ""), Some(0));
        assert_eq!(find_literal::<false>("abc", ""), Some(0));

        // Non-ASCII characters are not case-folded (ASCII-only semantics) and `?` matches 1 char.
        assert!(!GlobMatcher::compile("É").matches::<true>("é"));
        assert!(GlobMatcher::compile("?").matches::<true>("감"));
        assert!(!GlobMatcher::compile("?").matches::<true>("ab"));

        // Policy actions are normalized once and matched case-insensitively; resources stay case-sensitive.
        let policy = Policy::from_json(
            r#"{
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["S3:Get*", "S3:?utObject"],
                        "Resource": "arn:aws:s3:::MyBucket/Prefix/*/?.txt"
                    }
                ]
            }"#,
        )
        .unwrap();
        assert!(policy.allows("S3:GETOBJECT", "arn:aws:s3:::MyBucket/Prefix/sub/감.txt"));
        assert!(policy.allows("s3:putobject", "arn:aws:s3:::MyBucket/Prefix/sub/a.txt"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::mybucket/Prefix/sub/감.txt"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::MyBucket/prefix/sub/감.txt"));
    }
}
