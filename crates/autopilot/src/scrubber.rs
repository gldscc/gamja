//! Deterministic outbound secret & PII scrubber (`[REDACTED:<KIND>]`) for LLM payloads.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Categories of secrets or PII scrubbed before any payload leaves to an LLM endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RedactionKind {
    PemPrivateKey,
    UrlUserinfo,
    BearerToken,
    Jwt,
    ApiKey,
    GithubToken,
    AwsKey,
    Secret,
    Email,
    Ssn,
    CreditCard,
}

impl RedactionKind {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::PemPrivateKey => "[REDACTED:PEM_PRIVATE_KEY]",
            Self::UrlUserinfo => "[REDACTED:URL_USERINFO]",
            Self::BearerToken => "[REDACTED:BEARER_TOKEN]",
            Self::Jwt => "[REDACTED:JWT]",
            Self::ApiKey => "[REDACTED:API_KEY]",
            Self::GithubToken => "[REDACTED:GITHUB_TOKEN]",
            Self::AwsKey => "[REDACTED:AWS_KEY]",
            Self::Secret => "[REDACTED:SECRET]",
            Self::Email => "[REDACTED:EMAIL]",
            Self::Ssn => "[REDACTED:SSN]",
            Self::CreditCard => "[REDACTED:CREDIT_CARD]",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::PemPrivateKey => "PEM_PRIVATE_KEY",
            Self::UrlUserinfo => "URL_USERINFO",
            Self::BearerToken => "BEARER_TOKEN",
            Self::Jwt => "JWT",
            Self::ApiKey => "API_KEY",
            Self::GithubToken => "GITHUB_TOKEN",
            Self::AwsKey => "AWS_KEY",
            Self::Secret => "SECRET",
            Self::Email => "EMAIL",
            Self::Ssn => "SSN",
            Self::CreditCard => "CREDIT_CARD",
        }
    }
}

/// Summary of redactions applied to an outbound diagnostic or prompt payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubReport {
    pub total_redactions: usize,
    pub counts_by_kind: BTreeMap<String, usize>,
}

impl ScrubReport {
    pub fn record(&mut self, kind: RedactionKind, count: usize) {
        if count == 0 {
            return;
        }
        self.total_redactions += count;
        *self
            .counts_by_kind
            .entry(kind.name().to_owned())
            .or_insert(0) += count;
    }

    pub fn merge(&mut self, other: &Self) {
        self.total_redactions += other.total_redactions;
        for (k, v) in &other.counts_by_kind {
            *self.counts_by_kind.entry(k.clone()).or_insert(0) += *v;
        }
    }

    pub fn had_redactions(&self) -> bool {
        self.total_redactions > 0
    }
}

/// Result of running [`scrub_outbound`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubOutcome {
    pub sanitized: String,
    pub report: ScrubReport,
}

/// Deterministically redact credentials, tokens, keys, URL userinfo, JWTs, and PII
/// into `[REDACTED:<KIND>]` placeholders before any payload can leave to an LLM client.
pub fn scrub_outbound(input: &str) -> ScrubOutcome {
    let mut report = ScrubReport::default();
    let mut text = redact_pem_private_keys(input, &mut report);
    text = redact_url_userinfo(&text, &mut report);
    text = redact_bearer_tokens(&text, &mut report);
    text = redact_jwts(&text, &mut report);
    text = redact_prefixed_keys(&text, &mut report);
    text = redact_kv_secrets(&text, &mut report);
    text = redact_emails(&text, &mut report);
    text = redact_ssns(&text, &mut report);
    text = redact_credit_cards(&text, &mut report);
    ScrubOutcome {
        sanitized: text,
        report,
    }
}

/// Recursively scrub all string values inside a JSON value.
pub fn scrub_json_value(value: &serde_json::Value) -> (serde_json::Value, ScrubReport) {
    let mut report = ScrubReport::default();
    let scrubbed = scrub_json_inner(value, &mut report);
    (scrubbed, report)
}

fn scrub_json_inner(value: &serde_json::Value, report: &mut ScrubReport) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            let outcome = scrub_outbound(s);
            report.merge(&outcome.report);
            serde_json::Value::String(outcome.sanitized)
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.iter()
                .map(|item| scrub_json_inner(item, report))
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let k_out = scrub_outbound(k);
                report.merge(&k_out.report);
                let v_out = if is_sensitive_json_key(k) {
                    redact_sensitive_json_value(v, report)
                } else {
                    scrub_json_inner(v, report)
                };
                out.insert(k_out.sanitized, v_out);
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn is_sensitive_json_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "api_key"
            | "apikey"
            | "authorization"
            | "private_key"
            | "access_key"
            | "secret_key"
            | "client_secret"
            | "bearer_token"
    )
}

fn redact_sensitive_json_value(
    value: &serde_json::Value,
    report: &mut ScrubReport,
) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            if s.is_empty() || s.starts_with("[REDACTED:") {
                serde_json::Value::String(s.clone())
            } else {
                report.record(RedactionKind::Secret, 1);
                serde_json::Value::String(RedactionKind::Secret.tag().to_owned())
            }
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.iter()
                .map(|item| redact_sensitive_json_value(item, report))
                .collect(),
        ),
        serde_json::Value::Object(_) => scrub_json_inner(value, report),
        other => other.clone(),
    }
}

fn redact_pem_private_keys(input: &str, report: &mut ScrubReport) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[start..];
        let Some(header_end_rel) = after_begin.find("-----") else {
            break;
        };
        let header_end = start + header_end_rel;
        let after_first_dashes = &rest[header_end + 5..];
        let Some(close_header_rel) = after_first_dashes.find("-----") else {
            break;
        };
        let header_title = &rest[start + 11..start + 11 + close_header_rel];
        if !header_title.contains("PRIVATE KEY") {
            let advance = header_end + 5 + close_header_rel + 5;
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
            continue;
        }
        let body_start = start + 11 + close_header_rel + 5;
        let body_rest = &rest[body_start..];
        if let Some(end_marker_rel) = body_rest.find("-----END ") {
            let after_end_prefix = &body_rest[end_marker_rel + 9..];
            if let Some(end_dashes_rel) = after_end_prefix.find("-----") {
                out.push_str(&rest[..start]);
                out.push_str(RedactionKind::PemPrivateKey.tag());
                report.record(RedactionKind::PemPrivateKey, 1);
                let total_end = body_start + end_marker_rel + 9 + end_dashes_rel + 5;
                rest = &rest[total_end..];
                continue;
            }
        }
        // Unterminated PEM private key block: redact to end to fail closed.
        out.push_str(&rest[..start]);
        out.push_str(RedactionKind::PemPrivateKey.tag());
        report.record(RedactionKind::PemPrivateKey, 1);
        rest = "";
        break;
    }
    out.push_str(rest);
    out
}

fn redact_url_userinfo(input: &str, report: &mut ScrubReport) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if input[i..].starts_with("://") && i > 0 {
            let authority_start = i + 3;
            let mut authority_end = authority_start;
            while authority_end < bytes.len() {
                let b = bytes[authority_end];
                if matches!(
                    b,
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}'
                ) || b.is_ascii_whitespace()
                {
                    break;
                }
                authority_end += 1;
            }
            let authority = &input[authority_start..authority_end];
            if let Some(at_rel) = authority.rfind('@') {
                let userinfo = &authority[..at_rel];
                if !userinfo.is_empty() && userinfo != RedactionKind::UrlUserinfo.tag() {
                    out.push_str(&input[i..authority_start]);
                    out.push_str(RedactionKind::UrlUserinfo.tag());
                    report.record(RedactionKind::UrlUserinfo, 1);
                    i = authority_start + at_rel;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_bearer_tokens(input: &str, report: &mut ScrubReport) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes.len().saturating_sub(i) >= 7
            && input.is_char_boundary(i)
            && input.is_char_boundary(i + 7)
            && input[i..i + 7].eq_ignore_ascii_case("bearer ")
            && is_boundary_before(bytes, i)
        {
            let mut tok_start = i + 7;
            while tok_start < bytes.len() && bytes[tok_start] == b' ' {
                tok_start += 1;
            }
            let mut tok_end = tok_start;
            while tok_end < bytes.len() && is_token_char(bytes[tok_end]) {
                tok_end += 1;
            }
            if tok_end > tok_start && !input[tok_start..tok_end].starts_with("[REDACTED:") {
                out.push_str(RedactionKind::BearerToken.tag());
                report.record(RedactionKind::BearerToken, 1);
                i = tok_end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_jwts(input: &str, report: &mut ScrubReport) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if input[i..].starts_with("eyJ")
            && is_boundary_before(bytes, i)
            && let Some(end) = match_jwt_end(bytes, i)
        {
            out.push_str(RedactionKind::Jwt.tag());
            report.record(RedactionKind::Jwt, 1);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_jwt_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let seg1_end = scan_b64url(bytes, pos);
    if seg1_end - pos < 6 || seg1_end >= bytes.len() || bytes[seg1_end] != b'.' {
        return None;
    }
    pos = seg1_end + 1;
    if !bytes[pos..].starts_with(b"eyJ") {
        return None;
    }
    let seg2_end = scan_b64url(bytes, pos);
    if seg2_end - pos < 6 || seg2_end >= bytes.len() || bytes[seg2_end] != b'.' {
        return None;
    }
    let seg3_end = scan_b64url(bytes, seg2_end + 1);
    Some(seg3_end)
}

fn scan_b64url(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b'_')
    {
        pos += 1;
    }
    pos
}

fn redact_prefixed_keys(input: &str, report: &mut ScrubReport) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_boundary_before(bytes, i) && bytes[i] != b'-' {
            if input[i..].starts_with("sk-or-") {
                let end = scan_key_tail(bytes, i + 6);
                if end - (i + 6) >= 6 {
                    out.push_str(RedactionKind::ApiKey.tag());
                    report.record(RedactionKind::ApiKey, 1);
                    i = end;
                    continue;
                }
            } else if input[i..].starts_with("sk-") {
                let end = scan_key_tail(bytes, i + 3);
                if end - (i + 3) >= 10 {
                    out.push_str(RedactionKind::ApiKey.tag());
                    report.record(RedactionKind::ApiKey, 1);
                    i = end;
                    continue;
                }
            } else if input[i..].starts_with("ghp_") {
                let end = scan_alnum_underscore(bytes, i + 4);
                if end - (i + 4) >= 10 {
                    out.push_str(RedactionKind::GithubToken.tag());
                    report.record(RedactionKind::GithubToken, 1);
                    i = end;
                    continue;
                }
            } else if input[i..].starts_with("AKIA") {
                let end = scan_upper_alnum(bytes, i + 4);
                if end - (i + 4) >= 12 && is_boundary_after(bytes, end) {
                    out.push_str(RedactionKind::AwsKey.tag());
                    report.record(RedactionKind::AwsKey, 1);
                    i = end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_kv_secrets(input: &str, report: &mut ScrubReport) -> String {
    const KEYS: [&str; 5] = ["password", "passwd", "secret", "token", "api_key"];
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_boundary_before(bytes, i) && bytes[i] != b'_' {
            let mut matched = None;
            let key_quoted = i > 0 && matches!(bytes[i - 1], b'"' | b'\'');
            for key in KEYS {
                let klen = key.len();
                if i + klen < bytes.len()
                    && input.is_char_boundary(i)
                    && input.is_char_boundary(i + klen)
                    && input[i..i + klen].eq_ignore_ascii_case(key)
                {
                    let mut p = i + klen;
                    if key_quoted && p < bytes.len() && bytes[p] == bytes[i - 1] {
                        p += 1;
                    }
                    while p < bytes.len() && bytes[p] == b' ' {
                        p += 1;
                    }
                    if p < bytes.len() && (bytes[p] == b'=' || bytes[p] == b':') {
                        matched = Some(p + 1);
                        break;
                    }
                }
            }
            if let Some(mut val_start) = matched {
                while val_start < bytes.len() && bytes[val_start] == b' ' {
                    val_start += 1;
                }
                if val_start < bytes.len() {
                    let quote = match bytes[val_start] {
                        b'"' | b'\'' => Some(bytes[val_start]),
                        _ => None,
                    };
                    let (inner_start, val_end) = if let Some(q) = quote {
                        let s = val_start + 1;
                        let mut e = s;
                        while e < bytes.len() && bytes[e] != q {
                            e += 1;
                        }
                        let after = if e < bytes.len() { e + 1 } else { e };
                        (s, after)
                    } else {
                        let mut e = val_start;
                        while e < bytes.len() && is_kv_value_char(bytes[e]) {
                            e += 1;
                        }
                        (val_start, e)
                    };
                    let inner = &input[inner_start..val_end.min(bytes.len())];
                    if !inner.is_empty() && !inner.starts_with("[REDACTED:") {
                        out.push_str(&input[i..val_start]);
                        if let Some(q) = quote {
                            out.push(q as char);
                            out.push_str(RedactionKind::Secret.tag());
                            out.push(q as char);
                        } else {
                            out.push_str(RedactionKind::Secret.tag());
                        }
                        report.record(RedactionKind::Secret, 1);
                        i = val_end;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_emails(input: &str, report: &mut ScrubReport) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_email_local_char(bytes[i])
            && (i == 0 || !is_email_local_char(bytes[i - 1]))
            && !(i > 0 && bytes[i - 1] == b'[')
            && let Some((end, _)) = match_email_at(bytes, i)
        {
            out.push_str(RedactionKind::Email.tag());
            report.record(RedactionKind::Email, 1);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_email_at(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut pos = start;
    while pos < bytes.len() && is_email_local_char(bytes[pos]) {
        pos += 1;
    }
    if pos == start || pos >= bytes.len() || bytes[pos] != b'@' {
        return None;
    }
    let at_pos = pos;
    pos += 1;
    let domain_start = pos;
    let mut has_dot = false;
    let mut last_dot = 0;
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'.' || bytes[pos] == b'-')
    {
        if bytes[pos] == b'.' {
            if pos == domain_start || bytes[pos - 1] == b'.' {
                return None;
            }
            has_dot = true;
            last_dot = pos;
        }
        pos += 1;
    }
    if !has_dot || pos == last_dot + 1 {
        return None;
    }
    let tld = &bytes[last_dot + 1..pos];
    if tld.len() < 2 || !tld.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    Some((pos, at_pos))
}

fn redact_ssns(input: &str, report: &mut ScrubReport) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 11 <= bytes.len()
            && is_boundary_before(bytes, i)
            && bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3] == b'-'
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6] == b'-'
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit()
            && bytes[i + 10].is_ascii_digit()
            && is_boundary_after_digit_sep(bytes, i + 11)
            && !(i > 0 && bytes[i - 1] == b'-')
        {
            out.push_str(RedactionKind::Ssn.tag());
            report.record(RedactionKind::Ssn, 1);
            i += 11;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_credit_cards(input: &str, report: &mut ScrubReport) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && is_boundary_before(bytes, i)
            && let Some(end) = match_credit_card(bytes, i)
        {
            out.push_str(RedactionKind::CreditCard.tag());
            report.record(RedactionKind::CreditCard, 1);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_credit_card(bytes: &[u8], start: usize) -> Option<usize> {
    // Pattern 1: 4-4-4-4 grouped with '-' or ' '
    if start + 19 <= bytes.len() {
        let sep = bytes[start + 4];
        if (sep == b'-' || sep == b' ')
            && bytes[start + 9] == sep
            && bytes[start + 14] == sep
            && [0, 1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13, 15, 16, 17, 18]
                .into_iter()
                .all(|off| bytes[start + off].is_ascii_digit())
            && is_boundary_after_digit_sep(bytes, start + 19)
        {
            return Some(start + 19);
        }
    }
    // Pattern 2: 13..=19 contiguous digits passing Luhn check
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    let len = end - start;
    if (13..=19).contains(&len)
        && is_boundary_after_digit_sep(bytes, end)
        && luhn_valid(&bytes[start..end])
    {
        return Some(end);
    }
    None
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.iter().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn is_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn is_boundary_after(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || !bytes[idx].is_ascii_alphanumeric()
}

fn is_boundary_after_digit_sep(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || (!bytes[idx].is_ascii_alphanumeric() && bytes[idx] != b'-')
}

fn is_token_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>')
}

fn is_kv_value_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';' | b'&' | b')' | b']' | b'}')
}

fn scan_key_tail(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b'_')
    {
        pos += 1;
    }
    pos
}

fn scan_alnum_underscore(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
        pos += 1;
    }
    pos
}

fn scan_upper_alnum(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && (bytes[pos].is_ascii_uppercase() || bytes[pos].is_ascii_digit()) {
        pos += 1;
    }
    pos
}

fn is_email_local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_all_secret_and_pii_categories() {
        let input = concat!(
            "auth=Bearer tok_abc123_xyz\n",
            "openai=sk-proj-1234567890abcdef\n",
            "openrouter=sk-or-v1-abcdef1234567890\n",
            "github=ghp_1234567890abcdefghij\n",
            "aws=AKIAIOSFODNN7EXAMPLE\n",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n",
            "password=MySecretPass99 secret=\"topsecretval\" token=tok999\n",
            "db=https://dbadmin:hunter2@db.internal:5432/gamja\n",
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig123\n",
            "contact=alice.ops@example.com ssn=123-45-6789 cc=4111-1111-1111-1111"
        );
        let outcome = scrub_outbound(input);
        for leaked in [
            "tok_abc123_xyz",
            "sk-proj-1234567890abcdef",
            "sk-or-v1-abcdef1234567890",
            "ghp_1234567890abcdefghij",
            "AKIAIOSFODNN7EXAMPLE",
            "MIIEowIBAAKCAQEAtest",
            "MySecretPass99",
            "topsecretval",
            "tok999",
            "dbadmin:hunter2",
            "eyJhbGciOiJIUzI1NiJ9",
            "alice.ops@example.com",
            "123-45-6789",
            "4111-1111-1111-1111",
        ] {
            assert!(
                !outcome.sanitized.contains(leaked),
                "leaked {leaked} in {}",
                outcome.sanitized
            );
        }
        assert!(outcome.report.had_redactions());
        assert!(
            outcome
                .sanitized
                .contains("https://[REDACTED:URL_USERINFO]@db.internal:5432/gamja")
        );
    }
}
