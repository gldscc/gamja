//! Lexer-safe SQL statement splitting, COPY direction detection, and session option helpers.

use contracts::{branch::AsOfPoint, rdb::RdbSessionContext};
use std::collections::BTreeMap;

/// Direction of a PostgreSQL `COPY` statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyDirection {
    FromStdin,
    ToStdout,
}

/// Split semicolon-separated SQL statements while respecting single/double quotes,
/// dollar-quoted strings (`$$...$$` / `$tag$...$tag$`), `--` comments, and `/* ... */` comments.
pub fn split_sql_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                i = skip_quoted(bytes, i, b'\'');
            }
            b'"' => {
                i = skip_quoted(bytes, i, b'"');
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                i = skip_line_comment(bytes, i + 2);
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = skip_block_comment(bytes, i + 2);
            }
            b'$' => {
                if let Some(after) = try_skip_dollar_quote(bytes, i) {
                    i = after;
                } else {
                    i += 1;
                }
            }
            b';' => {
                let seg = sql[start..i].trim();
                if !seg.is_empty() {
                    out.push(seg);
                }
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }

    let tail = sql[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Count the highest `$N` positional parameter placeholder referenced in `sql`.
pub fn count_positional_params(sql: &str) -> usize {
    let bytes = sql.as_bytes();
    let mut max_idx = 0usize;
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' => i = skip_quoted(bytes, i, b'\''),
            b'"' => i = skip_quoted(bytes, i, b'"'),
            b'-' if bytes.get(i + 1) == Some(&b'-') => i = skip_line_comment(bytes, i + 2),
            b'/' if bytes.get(i + 1) == Some(&b'*') => i = skip_block_comment(bytes, i + 2),
            b'$' => {
                if let Some(after) = try_skip_dollar_quote(bytes, i) {
                    i = after;
                } else {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len() && bytes[end].is_ascii_digit() {
                        end += 1;
                    }
                    if end > start
                        && let Ok(n) = sql[start..end].parse::<usize>()
                    {
                        max_idx = max_idx.max(n);
                    }
                    i = end.max(i + 1);
                }
            }
            _ => i += 1,
        }
    }
    max_idx
}

/// Detect whether `sql` is a `COPY ... FROM STDIN` or `COPY ... TO STDOUT` command.
pub fn classify_copy(sql: &str) -> Option<CopyDirection> {
    let upper = sql.trim().to_ascii_uppercase();
    if !upper.starts_with("COPY ") && !upper.starts_with("COPY\t") && !upper.starts_with("COPY\n") {
        return None;
    }
    if upper.contains(" FROM STDIN") || upper.ends_with(" FROM STDIN") {
        return Some(CopyDirection::FromStdin);
    }
    if upper.contains(" TO STDOUT") || upper.ends_with(" TO STDOUT") {
        return Some(CopyDirection::ToStdout);
    }
    None
}

/// Return `true` when `sql` is a read-only statement that can safely be pre-executed on `Describe`.
pub fn is_describable_query(sql: &str) -> bool {
    let trimmed = sql.trim_start();
    let first = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(first.as_str(), "SELECT" | "SHOW" | "EXPLAIN" | "VALUES")
}

/// Apply PostgreSQL startup parameters (including `database`, `user`, `application_name`,
/// `options` like `-c branch=pr_123 -c as_of=42`, or direct `branch` / `as_of` params).
///
/// Moves the remaining parameter map directly into `session.params` when empty so no
/// overlapping `BTreeMap` allocation occurs during session conversion.
pub fn apply_startup_params(mut params: BTreeMap<String, String>, session: &mut RdbSessionContext) {
    if let Some(v) = params.remove("user")
        && !v.is_empty()
    {
        session.user = v;
    }
    if let Some(v) = params.remove("database")
        && !v.is_empty()
    {
        session.database = v;
    }
    if let Some(v) = params.remove("branch")
        && !v.is_empty()
    {
        session.branch = Some(v);
    }
    if let Some(v) = params.remove("as_of")
        && let Ok(seq) = v.parse::<u64>()
    {
        session.as_of = Some(AsOfPoint::Generation(seq));
    }
    let options = params.remove("options");
    if session.params.is_empty() {
        session.params = params;
    } else {
        session.params.extend(params);
    }
    if let Some(v) = options {
        parse_pg_options(&v, session);
    }
    if session.database.is_empty() && !session.user.is_empty() {
        session.database = "postgres".to_owned();
    }
}

fn parse_pg_options(options: &str, session: &mut RdbSessionContext) {
    let mut tokens = options.split_whitespace().peekable();
    while let Some(tok) = tokens.next() {
        let kv = if let Some(rest) = tok.strip_prefix("-c") {
            if rest.is_empty() {
                tokens.next().unwrap_or("")
            } else {
                rest
            }
        } else if let Some(rest) = tok.strip_prefix("--") {
            rest
        } else {
            continue;
        };
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        apply_session_kv(k, v, session);
    }
}

/// Best-effort local session state update when client executes `SET <key> = <val>`.
pub fn apply_set_statement(sql: &str, session: &mut RdbSessionContext) {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let rest = if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("SET ") {
        trimmed[4..].trim()
    } else {
        return;
    };
    let (key, val) = if let Some((k, v)) = rest.split_once('=') {
        (k.trim(), v.trim())
    } else if let Some(idx) = rest.to_ascii_uppercase().find(" TO ") {
        (rest[..idx].trim(), rest[idx + 4..].trim())
    } else {
        return;
    };
    let clean_val = val.trim_matches('\'').trim_matches('"');
    apply_session_kv(key, clean_val, session);
}

fn apply_session_kv(key: &str, val: &str, session: &mut RdbSessionContext) {
    match key.to_ascii_lowercase().as_str() {
        "search_path" => {
            let paths: Vec<String> = val
                .split(',')
                .map(|s| s.trim().trim_matches('"').to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            if !paths.is_empty() {
                session.schema = paths[0].clone();
                session.search_path = paths;
            }
        }
        "branch" => {
            session.branch = (!val.is_empty()).then(|| val.to_owned());
        }
        "as_of" => {
            if let Ok(seq) = val.parse::<u64>() {
                session.as_of = Some(AsOfPoint::Generation(seq));
            }
        }
        other => {
            session.params.insert(other.to_owned(), val.to_owned());
        }
    }
}

fn skip_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    while i + 1 < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i.min(bytes.len())
}

fn try_skip_dollar_quote(bytes: &[u8], start: usize) -> Option<usize> {
    let mut end = start + 1;
    while end < bytes.len() && bytes[end] != b'$' {
        let b = bytes[end];
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        end += 1;
    }
    if end >= bytes.len() {
        return None;
    }
    // `$1` is a positional parameter, not a dollar quote (dollar quote tags cannot start with a digit).
    if end > start + 1 && bytes[start + 1].is_ascii_digit() {
        return None;
    }
    let tag = &bytes[start..=end];
    let mut pos = end + 1;
    while pos + tag.len() <= bytes.len() {
        if &bytes[pos..pos + tag.len()] == tag {
            return Some(pos + tag.len());
        }
        pos += 1;
    }
    Some(bytes.len())
}
