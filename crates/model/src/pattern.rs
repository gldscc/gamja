//! Zero-allocation wildcard and glob matching primitives.

/// Match `value` against `pattern` supporting `*` (zero or more scalar values) and `?`
/// (exactly one Unicode scalar value) with zero heap allocations.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let (mut p, mut v, mut star, mut checkpoint) = (0usize, 0usize, None, 0usize);
    while let Some(vc) = value[v..].chars().next() {
        let pc = pattern[p..].chars().next();
        if let Some(ch) = pc
            && (ch == '?' || ch == vc)
        {
            p += ch.len_utf8();
            v += vc.len_utf8();
        } else if pc == Some('*') {
            star = Some(p);
            p += 1;
            checkpoint = v;
        } else if let Some(star_pos) = star {
            let Some(skip) = value[checkpoint..].chars().next() else {
                return false;
            };
            checkpoint += skip.len_utf8();
            v = checkpoint;
            p = star_pos + 1;
        } else {
            return false;
        }
    }
    while pattern[p..].starts_with('*') {
        p += 1;
    }
    p == pattern.len()
}

/// Match `value` against `pattern` supporting `*` wildcards only (`?` is treated literally)
/// in linear time with zero heap allocations.
pub fn glob_star_match(pattern: &str, value: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == value;
    }
    let mut parts = pattern.split('*').peekable();
    let Some(first) = parts.next() else {
        return false;
    };
    let mut rest = if pattern.starts_with('*') {
        value
    } else {
        let Some(stripped) = value.strip_prefix(first) else {
            return false;
        };
        stripped
    };
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            return pattern.ends_with('*') || rest.ends_with(part);
        }
        if part.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(part) else {
            return false;
        };
        rest = &rest[pos + part.len()..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_star_match_ascii_and_stars() {
        assert!(glob_star_match("", ""));
        assert!(glob_star_match("*", ""));
        assert!(glob_star_match("***", ""));
        assert!(glob_star_match("*", "anything"));
        assert!(glob_star_match("io.gamja.node.*", "io.gamja.node.degraded"));
        assert!(glob_star_match("*.degraded", "io.gamja.node.degraded"));
        assert!(glob_star_match("*node*", "io.gamja.node.degraded"));
        assert!(glob_star_match("a**b*c", "axxxbyyyc"));
        assert!(glob_star_match("a*b*c", "abc"));
        assert!(glob_star_match("a*b*c", "abbbc"));
        assert!(glob_star_match("*a*a", "aaa"));
        assert!(glob_star_match("a?c", "a?c"));

        assert!(!glob_star_match("", "a"));
        assert!(!glob_star_match("a?c", "abc"));
        assert!(!glob_star_match("ab*ba", "aba"));
        assert!(!glob_star_match(
            "io.gamja.node.*",
            "io.gamja.pool.degraded"
        ));
        assert!(!glob_star_match("*.degraded", "io.gamja.node.healthy"));
        assert!(!glob_star_match("a**b*c", "axxxbyyy"));
        assert!(!glob_star_match("exact", "exact-extra"));
    }

    #[test]
    fn glob_star_match_multibyte_utf8() {
        assert!(glob_star_match("노드-*", "노드-서울-01"));
        assert!(glob_star_match("*-장애-*", "클러스터-장애-발생"));
        assert!(glob_star_match("*한글*", "prefix-한글-suffix"));
        assert!(glob_star_match("alert-🚨-*", "alert-🚨-critical"));
        assert!(glob_star_match("*-🚀", "deploy-🚀"));
        assert!(glob_star_match("노드-*-🚀-*", "노드-42-🚀-완료"));
        assert!(glob_star_match("é*é", "éé"));

        assert!(!glob_star_match("노드-*", "풀-서울-01"));
        assert!(!glob_star_match("*-🚀", "deploy-🛸"));
        assert!(!glob_star_match("한글", "한굴"));
        assert!(!glob_star_match("🚨*", "🚧-warn"));
    }

    #[test]
    fn glob_match_supports_question_mark_on_utf8_scalars() {
        assert!(glob_match("", ""));
        assert!(glob_match("*", ""));
        assert!(glob_match("?", "a"));
        assert!(glob_match("?", "한"));
        assert!(glob_match("노드-?", "노드-가"));
        assert!(glob_match("a*?", "a한"));
        assert!(glob_match(
            "arn:aws:s3:::bucket/item-??",
            "arn:aws:s3:::bucket/item-01"
        ));
        assert!(glob_match("a*b?d", "axxxb한d"));

        assert!(!glob_match("?", ""));
        assert!(!glob_match("?", "ab"));
        assert!(!glob_match("노드-?", "노드-가나"));
        assert!(!glob_match("a*b?d", "axxxbd"));
    }
}
