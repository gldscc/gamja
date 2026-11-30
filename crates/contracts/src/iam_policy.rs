//! Pre-compiled IAM JSON policy parser and strict Deny-wins evaluator.
//!
//! Shared across S3, Auth, and Table gateways so policy validation, glob compilation,
//! and Deny-wins semantics live in one contract-owned implementation with zero
//! per-request heap allocations.

use model::{Error, Result};
use serde::Deserialize;

/// Structural bounds enforced while parsing and compiling an IAM JSON policy document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyLimits {
    pub max_json_bytes: usize,
    pub max_statements: usize,
    pub max_sid_bytes: usize,
    pub max_actions: usize,
    pub max_action_bytes: usize,
    pub max_resources: usize,
    pub max_resource_bytes: usize,
}

impl PolicyLimits {
    /// Bounds enforced by `s3` identity policies.
    pub const S3: Self = Self {
        max_json_bytes: 64 * 1024,
        max_statements: 128,
        max_sid_bytes: 256,
        max_actions: 128,
        max_action_bytes: 128,
        max_resources: 128,
        max_resource_bytes: 4096,
    };

    /// Bounds enforced by `auth` external permission mapping policies.
    pub const AUTH: Self = Self {
        max_json_bytes: 16 * 1024,
        max_statements: 64,
        max_sid_bytes: 128,
        max_actions: 64,
        max_action_bytes: 128,
        max_resources: 64,
        max_resource_bytes: 2048,
    };

    /// Bounds enforced by general multi-service IAM policies (e.g. `gw-table`).
    pub const GENERAL: Self = Self {
        max_json_bytes: 64 * 1024,
        max_statements: 128,
        max_sid_bytes: 256,
        max_actions: 128,
        max_action_bytes: 128,
        max_resources: 128,
        max_resource_bytes: 4096,
    };

    /// Bounds enforced by STS session policies.
    pub const SESSION: Self = Self {
        max_json_bytes: 2048,
        max_statements: 32,
        max_sid_bytes: 128,
        max_actions: 32,
        max_action_bytes: 128,
        max_resources: 32,
        max_resource_bytes: 2048,
    };
}

/// Action and resource namespace constraints enforced during policy compilation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyScope {
    /// Only S3 actions (`s3:*` or `*`) and S3 ARNs (`arn:aws:s3:::*` or `*`) are permitted.
    S3,
    /// Actions and ARNs scoped to S3, DynamoDB tables, GamjaVector, STS AssumeRole/GetCallerIdentity, or IAM roles.
    MultiService,
    /// Any non-empty action and resource patterns are permitted (e.g. DynamoDB / Vector).
    Any,
}

/// Pre-compiled IAM identity policy with explicit `Deny`-wins evaluation.
///
/// Conditions, principals, and negated fields (`NotAction`, `NotResource`, `NotPrincipal`)
/// are rejected at parse time via `#[serde(deny_unknown_fields)]`.
#[derive(Clone, Debug)]
pub struct CompiledIamPolicy {
    statements: Vec<CompiledStatement>,
}

#[derive(Clone, Debug)]
struct CompiledStatement {
    effect: Effect,
    actions: Vec<GlobMatcher>,
    resources: Vec<GlobMatcher>,
}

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

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Document {
    #[serde(default)]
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
    #[serde(default)]
    sid: Option<String>,
    effect: Effect,
    action: OneOrMore<String>,
    resource: OneOrMore<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
enum Effect {
    Allow,
    Deny,
}

impl CompiledIamPolicy {
    /// Parse, validate against `limits` and `scope`, and pre-compile an IAM JSON policy.
    pub fn from_json(json: &str, limits: PolicyLimits, scope: PolicyScope) -> Result<Self> {
        if json.len() > limits.max_json_bytes {
            return Err(Error::InvalidArgument("IAM policy exceeds maximum size"));
        }
        let document: Document = serde_json::from_str(json)
            .map_err(|_| Error::InvalidArgument("invalid or unsupported IAM policy fields"))?;
        if document
            .version
            .as_deref()
            .is_some_and(|version| version != "2012-10-17")
        {
            return Err(Error::InvalidArgument("unsupported IAM policy version"));
        }
        let statements = document.statement.into_vec();
        if statements.is_empty() || statements.len() > limits.max_statements {
            return Err(Error::InvalidArgument(
                "IAM policy statement count out of bounds",
            ));
        }
        let mut compiled = Vec::with_capacity(statements.len());
        for statement in statements {
            if statement
                .sid
                .as_ref()
                .is_some_and(|sid| sid.len() > limits.max_sid_bytes)
            {
                return Err(Error::InvalidArgument(
                    "IAM policy Sid exceeds maximum length",
                ));
            }
            let actions = compile_actions(statement.action.into_vec(), limits, scope)?;
            let resources = compile_resources(statement.resource.into_vec(), limits, scope)?;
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

    /// Strict IAM Deny-wins evaluation: any matching `Deny` rejects immediately; else requires >= 1 `Allow`.
    /// Actions are matched ASCII case-insensitively without heap allocation; resources stay case-sensitive.
    pub fn allows(&self, action: &str, resource: &str) -> bool {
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

    /// True when the compiled policy contains at least one explicit `Deny` statement.
    pub fn has_deny(&self) -> bool {
        self.statements
            .iter()
            .any(|statement| statement.effect == Effect::Deny)
    }

    /// True only when the policy has no `Deny` statements and explicitly allows `s3:GetObject`
    /// across every object in `bucket` (never treating `?` wildcards as whole-bucket coverage).
    pub fn covers_s3_bucket_objects(&self, bucket: &str) -> bool {
        if self.has_deny() {
            return false;
        }
        self.statements.iter().any(|statement| {
            statement.effect == Effect::Allow
                && statement
                    .actions
                    .iter()
                    .any(|matcher| matcher.matches::<true>("s3:getobject"))
                && statement
                    .resources
                    .iter()
                    .any(|matcher| matcher.covers_s3_bucket_objects(bucket))
        })
    }
}

fn compile_actions(
    raw_actions: Vec<String>,
    limits: PolicyLimits,
    scope: PolicyScope,
) -> Result<Vec<GlobMatcher>> {
    if raw_actions.is_empty() || raw_actions.len() > limits.max_actions {
        return Err(Error::InvalidArgument("invalid IAM policy action count"));
    }
    let mut actions = Vec::with_capacity(raw_actions.len());
    for mut action in raw_actions {
        action.make_ascii_lowercase();
        let valid_scope = match scope {
            PolicyScope::S3 => action.starts_with("s3:") || action == "*",
            PolicyScope::MultiService => is_multi_service_action(&action),
            PolicyScope::Any => true,
        };
        if action.is_empty() || action.len() > limits.max_action_bytes || !valid_scope {
            return Err(Error::InvalidArgument("unsupported IAM policy action"));
        }
        actions.push(GlobMatcher::compile(&action));
    }
    Ok(actions)
}

fn compile_resources(
    raw_resources: Vec<String>,
    limits: PolicyLimits,
    scope: PolicyScope,
) -> Result<Vec<GlobMatcher>> {
    if raw_resources.is_empty() || raw_resources.len() > limits.max_resources {
        return Err(Error::InvalidArgument("invalid IAM policy resource count"));
    }
    let mut resources = Vec::with_capacity(raw_resources.len());
    for resource in raw_resources {
        let valid_scope = match scope {
            PolicyScope::S3 => resource.starts_with("arn:aws:s3:::") || resource == "*",
            PolicyScope::MultiService => is_multi_service_resource(&resource),
            PolicyScope::Any => true,
        };
        if resource.is_empty() || resource.len() > limits.max_resource_bytes || !valid_scope {
            return Err(Error::InvalidArgument("invalid IAM policy resource"));
        }
        resources.push(GlobMatcher::compile(&resource));
    }
    Ok(resources)
}

fn is_multi_service_action(action: &str) -> bool {
    action == "*"
        || action.starts_with("s3:")
        || action.starts_with("dynamodb:")
        || action.starts_with("gamjavector:")
        || action == "sts:assumerole"
        || action == "sts:getcalleridentity"
}

fn is_multi_service_resource(resource: &str) -> bool {
    resource == "*"
        || resource.starts_with("arn:aws:s3:::")
        || (resource.starts_with("arn:aws:dynamodb:") && resource.contains(":table/"))
        || resource.starts_with("arn:aws:gamjavector:")
        || (resource.starts_with("arn:aws:iam:") && resource.contains(":role/"))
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

    fn covers_s3_bucket_objects(&self, bucket: &str) -> bool {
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

        assert_eq!(find_literal::<true>("abc", ""), Some(0));
        assert_eq!(find_literal::<false>("abc", ""), Some(0));

        assert!(!GlobMatcher::compile("É").matches::<true>("é"));
        assert!(GlobMatcher::compile("?").matches::<true>("감"));
        assert!(!GlobMatcher::compile("?").matches::<true>("ab"));
    }

    #[test]
    fn scope_and_limits_enforce_service_boundaries() {
        let ddb_json = r#"{
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "arn:aws:dynamodb:*:*:table/t*"},
                {"Effect": "Deny", "Action": "dynamodb:DeleteItem", "Resource": "arn:aws:dynamodb:*:*:table/t_priv*"}
            ]
        }"#;
        assert!(CompiledIamPolicy::from_json(ddb_json, PolicyLimits::S3, PolicyScope::S3).is_err());
        let general =
            CompiledIamPolicy::from_json(ddb_json, PolicyLimits::GENERAL, PolicyScope::Any)
                .unwrap();
        assert!(general.allows(
            "DynamoDB:PutItem",
            "arn:aws:dynamodb:us-east-1:0:table/t_pub"
        ));
        assert!(!general.allows(
            "DYNAMODB:DELETEITEM",
            "arn:aws:dynamodb:us-east-1:0:table/t_priv_1"
        ));

        let too_many_for_auth = format!(
            r#"{{"Statement":[{}]}}"#,
            vec![r#"{"Effect":"Allow","Action":"*","Resource":"*"}"#; 65].join(",")
        );
        assert!(
            CompiledIamPolicy::from_json(&too_many_for_auth, PolicyLimits::AUTH, PolicyScope::S3)
                .is_err()
        );
        assert!(
            CompiledIamPolicy::from_json(&too_many_for_auth, PolicyLimits::S3, PolicyScope::S3)
                .is_ok()
        );

        let oversized_auth = format!(
            r#"{{"Statement":[{{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::b/{}"}}]}}"#,
            "a".repeat(16 * 1024)
        );
        assert!(
            CompiledIamPolicy::from_json(&oversized_auth, PolicyLimits::AUTH, PolicyScope::S3)
                .is_err()
        );
    }

    #[test]
    fn covers_s3_bucket_objects_checks_deny_and_wildcards() {
        let star = CompiledIamPolicy::from_json(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::*"}]}"#,
            PolicyLimits::AUTH,
            PolicyScope::S3,
        )
        .unwrap();
        assert!(star.covers_s3_bucket_objects("shared"));

        let whole = CompiledIamPolicy::from_json(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"}]}"#,
            PolicyLimits::AUTH,
            PolicyScope::S3,
        )
        .unwrap();
        assert!(whole.covers_s3_bucket_objects("shared"));
        assert!(!whole.covers_s3_bucket_objects("other"));

        let qmark = CompiledIamPolicy::from_json(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/?"}]}"#,
            PolicyLimits::AUTH,
            PolicyScope::S3,
        )
        .unwrap();
        assert!(!qmark.covers_s3_bucket_objects("shared"));

        let prefix_star = CompiledIamPolicy::from_json(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared*"}]}"#,
            PolicyLimits::AUTH,
            PolicyScope::S3,
        )
        .unwrap();
        assert!(!prefix_star.covers_s3_bucket_objects("shared"));
    }

    #[test]
    fn multi_service_scope_and_session_limits_enforce_strict_boundaries() {
        let valid_json = r#"{
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["S3:GetObject", "DynamoDB:PutItem", "GamjaVector:Query", "STS:AssumeRole", "sts:GetCallerIdentity"],
                    "Resource": [
                        "arn:aws:s3:::data/*",
                        "arn:aws:dynamodb:*:*:table/orders*",
                        "arn:aws:gamjavector:*:*:index/docs",
                        "arn:aws:iam::123456789012:role/app-role"
                    ]
                },
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*"
                },
                {
                    "Effect": "Deny",
                    "Action": "s3:DeleteObject",
                    "Resource": "arn:aws:s3:::data/locked/*"
                }
            ]
        }"#;
        let policy = CompiledIamPolicy::from_json(
            valid_json,
            PolicyLimits::SESSION,
            PolicyScope::MultiService,
        )
        .unwrap();
        assert!(policy.allows("s3:getobject", "arn:aws:s3:::data/a.txt"));
        assert!(policy.allows(
            "DYNAMODB:PUTITEM",
            "arn:aws:dynamodb:us-east-1:0:table/orders_1"
        ));
        assert!(policy.allows(
            "gamjavector:query",
            "arn:aws:gamjavector:us-east-1:0:index/docs"
        ));
        assert!(policy.allows("sts:assumerole", "arn:aws:iam::123456789012:role/app-role"));
        assert!(policy.allows("STS:GETCALLERIDENTITY", "*"));
        assert!(!policy.allows("S3:DeleteObject", "arn:aws:s3:::data/locked/x"));

        for bad_action in [
            "ec2:*",
            "ec2:DescribeInstances",
            "iam:*",
            "iam:CreateUser",
            "sts:*",
            "sts:foo",
            "sts:AssumeRoleWithWebIdentity",
            "",
        ] {
            let json = format!(
                r#"{{"Statement":[{{"Effect":"Allow","Action":{bad_action:?},"Resource":"*"}}]}}"#
            );
            assert!(
                CompiledIamPolicy::from_json(
                    &json,
                    PolicyLimits::SESSION,
                    PolicyScope::MultiService
                )
                .is_err(),
                "expected action {bad_action:?} to be rejected"
            );
        }

        for bad_resource in [
            "arn:aws:ec2:us-east-1:123:instance/i-1",
            "arn:aws:iam::123:user/x",
            "arn:aws:dynamodb:us-east-1:123:index/idx",
            "arn:aws:s3:us-east-1:123:accesspoint/ap",
            "bucket/key",
            "",
        ] {
            let json = format!(
                r#"{{"Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":{bad_resource:?}}}]}}"#
            );
            assert!(
                CompiledIamPolicy::from_json(
                    &json,
                    PolicyLimits::SESSION,
                    PolicyScope::MultiService
                )
                .is_err(),
                "expected resource {bad_resource:?} to be rejected"
            );
        }

        let prefix =
            r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::b/"#;
        let suffix = r#""}]}"#;
        let at_limit_fill = 2048 - prefix.len() - suffix.len();
        let at_limit = format!("{prefix}{}{suffix}", "a".repeat(at_limit_fill));
        assert_eq!(at_limit.len(), 2048);
        assert!(
            CompiledIamPolicy::from_json(
                &at_limit,
                PolicyLimits::SESSION,
                PolicyScope::MultiService
            )
            .is_ok()
        );

        let over_limit = format!("{prefix}{}{suffix}", "a".repeat(at_limit_fill + 1));
        assert_eq!(over_limit.len(), 2049);
        assert!(
            CompiledIamPolicy::from_json(
                &over_limit,
                PolicyLimits::SESSION,
                PolicyScope::MultiService
            )
            .is_err()
        );
    }
}
